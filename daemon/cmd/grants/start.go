package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// This file is the part of grants init that starts a project: it writes a
// grants.edn where there is none. The secrets come from the project's .env
// when it has one, so nothing has to be typed again, and otherwise from
// the owner naming them.

// chosen is one secret the new file will hold a grant for.
type chosen struct {
	Variable string // the environment variable, such as DATABASE_URL
	Grant    string // the grant's name, such as database-url
	Bound    string
	Value    string // from the .env file, or "" when it will be asked for
}

// left is a variable of the .env file that stays there, and why.
type left struct {
	Variable string
	Why      string
}

var (
	variableName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	keywordName  = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
)

// grantFor turns a variable's name into a grant's: DATABASE_URL becomes
// database-url. It reports false for a name that has no such form, and for
// one :env may not set.
func grantFor(variable string) (string, bool) {
	if !variableName.MatchString(variable) || strings.HasPrefix(variable, "GRANTS_") {
		return "", false
	}
	name := strings.Trim(strings.ReplaceAll(strings.ToLower(variable), "_", "-"), "-")
	return name, keywordName.MatchString(name)
}

// appFor suggests an application's name from its directory's.
func appFor(dir string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(filepath.Base(dir)) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9' && b.Len() > 0:
			b.WriteRune(r)
		case b.Len() > 0 && !strings.HasSuffix(b.String(), "-"):
			b.WriteByte('-')
		}
	}
	name := strings.TrimRight(b.String(), "-")
	if len(name) > 63 {
		name = strings.TrimRight(name[:63], "-")
	}
	if name == "" {
		return "app"
	}
	return name
}

// dotenvVar is one assignment in a .env file.
type dotenvVar struct {
	Name  string
	Value string
}

// parseDotenv reads the assignments of a .env file, in order, with a later
// one replacing an earlier one of the same name. It reads the common
// subset of the format and expands nothing:
//
//	NAME=value            up to the end of the line, or to " #"
//	NAME="value"          with \n, \r, \t, \\ and \" as escapes
//	NAME='value'          taken as written
//	export NAME=value
//
// A quoted value may run over several lines. The numbers of the lines it
// can't read are returned, so the owner is told what was passed over. The
// lines themselves aren't, because one may hold a secret.
func parseDotenv(data string) (vars []dotenvVar, unread []int) {
	set := func(name, value string) {
		for n := range vars {
			if vars[n].Name == name {
				vars[n].Value = value
				return
			}
		}
		vars = append(vars, dotenvVar{name, value})
	}
	data = strings.ReplaceAll(data, "\r\n", "\n")
	rest := data
	for rest != "" {
		number := 1 + strings.Count(data[:len(data)-len(rest)], "\n")
		line, after, _ := strings.Cut(rest, "\n")
		rest = after
		text := strings.TrimSpace(line)
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		text = strings.TrimSpace(strings.TrimPrefix(text, "export "))
		name, value, ok := strings.Cut(text, "=")
		name = strings.TrimSpace(name)
		if !ok || !variableName.MatchString(name) {
			unread = append(unread, number)
			continue
		}
		value = strings.TrimLeft(value, " \t")
		switch {
		case strings.HasPrefix(value, `"`):
			// The value may hold line breaks, so look for its end in
			// everything that is left, not only on this line.
			body, tail, closed := cutQuoted(value[1:]+"\n"+rest, '"', true)
			if !closed {
				unread = append(unread, number)
				continue
			}
			set(name, body)
			_, rest, _ = strings.Cut(tail, "\n")
		case strings.HasPrefix(value, `'`):
			body, tail, closed := cutQuoted(value[1:]+"\n"+rest, '\'', false)
			if !closed {
				unread = append(unread, number)
				continue
			}
			set(name, body)
			_, rest, _ = strings.Cut(tail, "\n")
		default:
			if before, _, found := strings.Cut(value, " #"); found {
				value = before
			}
			set(name, strings.TrimSpace(value))
		}
	}
	return vars, unread
}

// cutQuoted reads a quoted value whose opening quote has been taken off.
// It returns the value, what follows the closing quote, and whether there
// was one.
func cutQuoted(s string, quote byte, escapes bool) (value, tail string, closed bool) {
	var b strings.Builder
	for n := 0; n < len(s); n++ {
		c := s[n]
		switch {
		case c == quote:
			return b.String(), s[n+1:], true
		case escapes && c == '\\' && n+1 < len(s):
			n++
			switch s[n] {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case '\\', '"':
				b.WriteByte(s[n])
			default:
				b.WriteByte('\\')
				b.WriteByte(s[n])
			}
		default:
			b.WriteByte(c)
		}
	}
	return "", "", false
}

const boundsHelp = `For each one, say what limits it at its provider. The file records the
answer, so a reader can see what a leak of that secret would cost.

  t  test       a sandbox or test key that touches no real data
  c  capped     a key with a spend cap set at its provider
  r  read-only  a key that can read and can't change anything
  l  live       none of those
`

// askBound asks what limits one secret. skip is true when the owner says
// it isn't a secret, which is only offered when skipping makes sense.
func askBound(in *bufio.Reader, out io.Writer, variable string, canSkip bool) (bound string, skip bool, err error) {
	options := "[t]est, [c]apped, [r]ead-only, [l]ive"
	if canSkip {
		options += ", or [s]kip it"
	}
	for {
		fmt.Fprintf(out, "%s  %s: ", variable, options)
		line, rerr := in.ReadString('\n')
		if rerr != nil && line == "" {
			return "", false, errors.New("the input ended")
		}
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "t", "test":
			return "test", false, nil
		case "c", "capped":
			return "capped", false, nil
		case "r", "read-only", "readonly":
			return "read-only", false, nil
		case "l", "live":
			return "live", false, nil
		case "s", "skip":
			if canSkip {
				return "", true, nil
			}
		}
	}
}

// holdsLiveKeys reports whether this build can seal a key with no limit at
// its provider. Neither build can yet. The signed build will, behind a
// fingerprint.
func holdsLiveKeys() bool { return false }

const liveStays = "it's live, and this build can't hold a live key yet"

// chooseFromDotenv asks about each variable of a .env file and returns the
// ones to seal and the ones that stay.
func chooseFromDotenv(in *bufio.Reader, out io.Writer, vars []dotenvVar) ([]chosen, []left, error) {
	var picked []chosen
	var stay []left
	taken := map[string]string{}
	for _, v := range vars {
		grant, ok := grantFor(v.Name)
		switch {
		case v.Value == "":
			stay = append(stay, left{v.Name, "it has no value"})
			continue
		case !ok:
			stay = append(stay, left{v.Name, "its name can't be made into a grant's"})
			continue
		case taken[grant] != "":
			stay = append(stay, left{v.Name, "its grant would have the same name as " + taken[grant] + "'s"})
			continue
		}
		bound, skip, err := askBound(in, out, v.Name, true)
		switch {
		case err != nil:
			return nil, nil, err
		case skip:
			stay = append(stay, left{v.Name, "skipped"})
		case bound == "live" && !holdsLiveKeys():
			stay = append(stay, left{v.Name, liveStays})
		default:
			taken[grant] = v.Name
			picked = append(picked, chosen{Variable: v.Name, Grant: grant, Bound: bound, Value: v.Value})
		}
	}
	return picked, stay, nil
}

// chooseByName asks the owner to name the variables the application reads
// its secrets from, for a project with no .env to start from.
func chooseByName(in *bufio.Reader, out io.Writer) ([]chosen, error) {
	var picked []chosen
	taken := map[string]bool{}
	prompt := "Name a variable the application reads a secret from, such as DATABASE_URL (blank when there are no more): "
	for {
		fmt.Fprint(out, prompt)
		line, err := in.ReadString('\n')
		if err != nil && line == "" {
			return nil, errors.New("the input ended")
		}
		name := strings.TrimSpace(line)
		if name == "" {
			return picked, nil
		}
		grant, ok := grantFor(name)
		switch {
		case !ok:
			fmt.Fprintf(out, "%q can't be used. A variable's name is letters, digits and underscores, doesn't start with a digit, and doesn't start with GRANTS_.\n", name)
			continue
		case taken[grant]:
			fmt.Fprintf(out, "%s is already listed.\n", name)
			continue
		}
		bound, _, err := askBound(in, out, name, false)
		if err != nil {
			return nil, err
		}
		if bound == "live" && !holdsLiveKeys() {
			fmt.Fprintf(out, "%s is left out: %s.\n", name, liveStays)
		} else {
			taken[grant] = true
			picked = append(picked, chosen{Variable: name, Grant: grant, Bound: bound})
		}
		prompt = "Another (blank when there are no more): "
	}
}

const fileHeader = `;; grants.edn says which secrets this application uses and what each one is
;; for. It holds no values, so commit it.
;;
;; A :value grant is a secret the application reads. :bound says what
;; limits it at its provider: :test, :capped, :read-only, or :live. :env
;; names the variable each one is set as when the application starts
;; through: grants run -- <command>
;;
;; A key for an HTTP API can go through the local gateway instead, which
;; attaches it to each request, so the application never holds it:
;;
;;   :mail {:provider :http
;;          :host     "api.example.com"
;;          :bound    :test
;;          :attach   {"authorization" ["Bearer " :key]}
;;          :allow    [[:post "/v1/emails"]]}
;;
;; After a change here, run grants init again. It asks for whatever value
;; is still missing.
`

// renderFile writes the new grants.edn: one :value grant for each secret,
// and the variable it is set as.
func renderFile(app string, secrets []chosen) string {
	var b strings.Builder
	b.WriteString(fileHeader)
	fmt.Fprintf(&b, "{:app %q\n\n :grants\n {", app)
	width := 0
	for _, s := range secrets {
		width = max(width, len(s.Grant))
	}
	for n, s := range secrets {
		if n > 0 {
			b.WriteString("\n  ")
		}
		fmt.Fprintf(&b, ":%-*s {:provider :value :bound :%s}", width, s.Grant, s.Bound)
	}
	b.WriteString("}\n\n :env\n {")
	width = 0
	for _, s := range secrets {
		width = max(width, len(s.Variable))
	}
	for n, s := range secrets {
		if n > 0 {
			b.WriteString("\n  ")
		}
		fmt.Fprintf(&b, "%-*s :%s", width+2, `"`+s.Variable+`"`, s.Grant)
	}
	b.WriteString("}}\n")
	return b.String()
}

// started is what starting a project leaves for the rest of init to do and
// to say.
type started struct {
	Secrets []chosen
	Left    []left
	From    string // the .env file the secrets came from, or ""
}

// startProject writes a grants.edn in dir, after asking what goes in it.
// from names the .env file to read. When it is empty, dir's own .env is
// read if there is one.
func startProject(in *bufio.Reader, out io.Writer, dir, from string) (*started, error) {
	target := filepath.Join(dir, "grants.edn")
	fmt.Fprintf(out, "There's no grants.edn in %s or any directory above it.\n", dir)
	if !confirmTo(in, out, "Start one here?") {
		return nil, errors.New("nothing was written")
	}

	suggested := appFor(dir)
	app := suggested
	for {
		fmt.Fprintf(out, "The application's name [%s]: ", suggested)
		line, err := in.ReadString('\n')
		if err != nil && line == "" {
			return nil, errors.New("the input ended")
		}
		if app = strings.TrimSpace(line); app == "" {
			app = suggested
		}
		if keywordName.MatchString(app) {
			break
		}
		fmt.Fprintln(out, "A name starts with a lower-case letter and holds at most 63 lower-case letters, digits and hyphens.")
	}

	st := &started{}
	explicit := from != ""
	if !explicit {
		from = filepath.Join(dir, ".env")
	}
	data, err := os.ReadFile(from)
	switch {
	case err == nil:
		vars, unread := parseDotenv(string(data))
		fmt.Fprintf(out, "\n%s sets %d variables. Each secret among them becomes a grant, and its value is\nsealed straight from the file.\n\n%s\n", from, len(vars), boundsHelp+"  s  skip       not a secret, or one to leave where it is\n")
		for _, number := range unread {
			st.Left = append(st.Left, left{fmt.Sprintf("line %d", number), "it couldn't be read"})
		}
		picked, stay, err := chooseFromDotenv(in, out, vars)
		if err != nil {
			return nil, err
		}
		st.Secrets, st.Left, st.From = picked, append(stay, st.Left...), from
	case explicit || !errors.Is(err, os.ErrNotExist):
		return nil, fmt.Errorf("couldn't read %s: %w", from, err)
	default:
		fmt.Fprintf(out, "\n%s\n", boundsHelp)
		if st.Secrets, err = chooseByName(in, out); err != nil {
			return nil, err
		}
	}

	// O_EXCL, so a file that appeared since the search isn't replaced.
	f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return nil, err
	}
	if _, err := f.WriteString(renderFile(app, st.Secrets)); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	fmt.Fprintf(out, "\nWrote %s. It holds no values, so commit it.\n", target)
	return st, nil
}

// sealStarted seals the values that came from the .env file, so the owner
// doesn't type them again. A value the issuer refuses is said and left for
// the owner.
func sealStarted(out io.Writer, conn *client, dir string, st *started) {
	for n, s := range st.Secrets {
		if s.Value == "" {
			continue
		}
		err := conn.call(15*time.Second, nil, "seal", "dir", dir, "grant", s.Grant, "values", map[string]string{"value": s.Value})
		var refused *refusal
		switch {
		case errors.As(err, &refused):
			fmt.Fprintf(out, "Couldn't seal %s. %s\n", s.Variable, refused.Message)
		case err != nil:
			fmt.Fprintf(out, "Couldn't seal %s: %v\n", s.Variable, err)
		default:
			fmt.Fprintf(out, "Sealed %s as :%s.\n", s.Variable, s.Grant)
		}
		// The value has gone where it is going.
		st.Secrets[n].Value = ""
	}
}

// nextSteps says how to use what init set up, once it has reported on each
// grant.
func nextSteps(out io.Writer, st *started) {
	var names []string
	for _, s := range st.Secrets {
		names = append(names, s.Variable)
	}
	if len(names) == 0 && len(st.Left) == 0 {
		fmt.Fprintln(out, "\ngrants.edn has no grants yet. Add them to the file and run grants init again.")
		return
	}
	if len(names) > 0 {
		fmt.Fprintf(out, "\nStart the application through grants, and it gets %s:\n\n  grants run -- <your command>\n", strings.Join(names, ", "))
	}
	if st.From == "" {
		return
	}
	if len(names) > 0 {
		fmt.Fprintf(out, "\nWhen that works, delete those lines from %s. Until then they are still there in the clear.\n", st.From)
	}
	if len(st.Left) > 0 {
		fmt.Fprintf(out, "\nLeft in %s:\n", st.From)
		for _, l := range st.Left {
			fmt.Fprintf(out, "  %s  (%s)\n", l.Variable, l.Why)
		}
	}
}

// confirmTo is confirm, with its question written to out.
func confirmTo(in *bufio.Reader, out io.Writer, question string) bool {
	fmt.Fprintf(out, "%s [y/N]: ", question)
	line, err := in.ReadString('\n')
	if err != nil && line == "" {
		return false
	}
	answer := strings.TrimSpace(line)
	return strings.EqualFold(answer, "y") || strings.EqualFold(answer, "yes")
}
