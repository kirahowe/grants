package main

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGrantFor(t *testing.T) {
	for variable, want := range map[string]string{
		"DATABASE_URL":      "database-url",
		"STRIPE_SECRET_KEY": "stripe-secret-key",
		"apiKey":            "apikey",
		"_PRIVATE":          "private",
		"S3_BUCKET_KEY_2":   "s3-bucket-key-2",
	} {
		if got, ok := grantFor(variable); !ok || got != want {
			t.Errorf("grantFor(%q) = %q, %v, want %q", variable, got, ok, want)
		}
	}
	for _, variable := range []string{"", "2FA_SECRET", "GRANTS_TASK_URL", "WITH-HYPHEN", "WITH SPACE", "_", "_9", strings.Repeat("A", 64)} {
		if got, ok := grantFor(variable); ok {
			t.Errorf("grantFor(%q) = %q, want none", variable, got)
		}
	}
}

func TestAppFor(t *testing.T) {
	for dir, want := range map[string]string{
		"/Users/kira/code/finance-aggregator": "finance-aggregator",
		"/srv/My App (v2)":                    "my-app-v2",
		"/tmp/2024_project":                   "project",
		"/tmp/---":                            "app",
		"/":                                   "app",
		"/tmp/" + strings.Repeat("x", 80):     strings.Repeat("x", 63),
	} {
		if got := appFor(dir); got != want || !keywordName.MatchString(got) {
			t.Errorf("appFor(%q) = %q, want %q", dir, got, want)
		}
	}
}

func TestParseDotenv(t *testing.T) {
	vars, unread := parseDotenv(strings.Join([]string{
		"# a comment",
		"",
		"PLAIN=value",
		"  SPACED = padded value  ",
		"export EXPORTED=yes",
		`DOUBLE="two words \"quoted\" and a\ttab"`,
		`SINGLE='kept $AS \n written'`,
		"INLINE=before # a comment",
		"HASH=abc#def",
		"EMPTY=",
		"URL=postgres://app:p@ss=w0rd@db.example/app?sslmode=require",
		`MULTI="-----BEGIN KEY-----`,
		`line two`,
		`-----END KEY-----"`,
		"AFTER=still read",
		"not an assignment",
		"2BAD=x",
		`OPEN="never closed`,
		"PLAIN=replaced",
	}, "\r\n"))
	want := []dotenvVar{
		{"PLAIN", "replaced"},
		{"SPACED", "padded value"},
		{"EXPORTED", "yes"},
		{"DOUBLE", "two words \"quoted\" and a\ttab"},
		{"SINGLE", `kept $AS \n written`},
		{"INLINE", "before"},
		{"HASH", "abc#def"},
		{"EMPTY", ""},
		{"URL", "postgres://app:p@ss=w0rd@db.example/app?sslmode=require"},
		{"MULTI", "-----BEGIN KEY-----\nline two\n-----END KEY-----"},
		{"AFTER", "still read"},
	}
	if len(vars) != len(want) {
		t.Fatalf("read %d variables, want %d: %+v", len(vars), len(want), vars)
	}
	for n := range want {
		if vars[n] != want[n] {
			t.Errorf("variable %d: %+v, want %+v", n, vars[n], want[n])
		}
	}
	// The lines that couldn't be read, by number. PLAIN=replaced comes
	// after an unclosed quote, which only spoils its own line.
	if len(unread) != 3 || unread[0] != 16 || unread[1] != 17 || unread[2] != 18 {
		t.Errorf("unread lines %v, want 16, 17 and 18", unread)
	}
}

func TestRenderFile(t *testing.T) {
	got := renderFile("shop", []chosen{
		{Variable: "DATABASE_URL", Grant: "database-url", Bound: "test"},
		{Variable: "STRIPE_SECRET_KEY", Grant: "stripe-secret-key", Bound: "capped"},
	})
	want := `{:app "shop"

 :grants
 {:database-url      {:provider :value :bound :test}
  :stripe-secret-key {:provider :value :bound :capped}}

 :env
 {"DATABASE_URL"      :database-url
  "STRIPE_SECRET_KEY" :stripe-secret-key}}
`
	if !strings.HasSuffix(got, want) || !strings.HasPrefix(got, ";; grants.edn says") {
		t.Errorf("rendered:\n%s", got)
	}
	if empty := renderFile("shop", nil); !strings.HasSuffix(empty, "{:app \"shop\"\n\n :grants\n {}\n\n :env\n {}}\n") {
		t.Errorf("with no secrets:\n%s", empty)
	}
}

func answers(lines ...string) *bufio.Reader {
	return bufio.NewReader(strings.NewReader(strings.Join(lines, "\n") + "\n"))
}

func TestChooseByName(t *testing.T) {
	var out bytes.Buffer
	picked, err := chooseByName(answers(
		"DATABASE_URL", "t",
		"database_url",                  // the same grant again
		"2FA",                           // not a name
		"SIGNING_KEY", "x", "read-only", // an answer that isn't one, then one that is
		"PROD_KEY", "l", // live, which this build leaves out
		"",
	), &out)
	if err != nil {
		t.Fatal(err)
	}
	want := []chosen{
		{Variable: "DATABASE_URL", Grant: "database-url", Bound: "test"},
		{Variable: "SIGNING_KEY", Grant: "signing-key", Bound: "read-only"},
	}
	if len(picked) != 2 || picked[0] != want[0] || picked[1] != want[1] {
		t.Errorf("picked %+v", picked)
	}
	for _, said := range []string{"already listed", `"2FA" can't be used`, "PROD_KEY is left out"} {
		if !strings.Contains(out.String(), said) {
			t.Errorf("the owner wasn't told %q:\n%s", said, out.String())
		}
	}
	if _, err := chooseByName(bufio.NewReader(strings.NewReader("")), &out); err == nil {
		t.Error("input that ends was taken as an answer")
	}
}

// TestStartFromDotenv is grants init in a directory with a .env and no
// grants.edn, apart from the terminal: the file is written, the values are
// sealed from the .env without being typed again, and the application gets
// them through grants run.
func TestStartFromDotenv(t *testing.T) {
	m := newMachine(t)
	t.Setenv("GRANTS_DIR", m.dir)
	dir := t.TempDir()
	m.project = dir
	dotenv := strings.Join([]string{
		"# local settings",
		"PORT=3000",
		"DATABASE_URL=postgres://app:pw@localhost/app_dev",
		`SESSION_SECRET="s3ss ion"`,
		"STRIPE_LIVE_KEY=sk_live_never",
		"GRANTS_DEBUG=1",
		"EMPTY=",
		"broken line",
		"database_url=postgres://other",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(dotenv), 0o600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	st, err := startProject(answers("y", "", "s", "t", "c", "l"), &out, dir, "")
	if err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	written, err := os.ReadFile(filepath.Join(dir, "grants.edn"))
	if err != nil {
		t.Fatal(err)
	}
	wantFile := `{:app "` + appFor(dir) + `"

 :grants
 {:database-url   {:provider :value :bound :test}
  :session-secret {:provider :value :bound :capped}}

 :env
 {"DATABASE_URL"   :database-url
  "SESSION_SECRET" :session-secret}}
`
	if !strings.HasSuffix(string(written), wantFile) {
		t.Errorf("grants.edn:\n%s", written)
	}
	for _, secret := range []string{"postgres://", "s3ss ion", "sk_live_never"} {
		if strings.Contains(string(written), secret) || strings.Contains(out.String(), secret) {
			t.Errorf("%q is in the file or was printed:\n%s", secret, out.String())
		}
	}
	stays := map[string]string{}
	for _, l := range st.Left {
		stays[l.Variable] = l.Why
	}
	for variable, why := range map[string]string{
		"PORT": "skipped", "STRIPE_LIVE_KEY": liveStays, "GRANTS_DEBUG": "its name can't be made into a grant's",
		"EMPTY": "it has no value", "line 8": "it couldn't be read", "database_url": "its grant would have the same name as DATABASE_URL's",
	} {
		if stays[variable] != why {
			t.Errorf("%s stays because %q, want %q", variable, stays[variable], why)
		}
	}
	if len(st.Left) != 6 || st.From != filepath.Join(dir, ".env") {
		t.Errorf("left %+v, from %s", st.Left, st.From)
	}

	// A second start doesn't replace the file.
	if _, err := startProject(answers("y", "other"), &out, dir, ""); err == nil {
		t.Error("a second start replaced grants.edn")
	}

	conn, err := connect()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	out.Reset()
	sealStarted(&out, conn, dir, st)
	for _, said := range []string{"Sealed DATABASE_URL as :database-url.", "Sealed SESSION_SECRET as :session-secret."} {
		if !strings.Contains(out.String(), said) {
			t.Errorf("no %q:\n%s", said, out.String())
		}
	}
	for _, s := range st.Secrets {
		if s.Value != "" {
			t.Errorf("%s's value was kept after sealing", s.Variable)
		}
	}
	var report status
	if err := conn.call(5*time.Second, &report, "status", "dir", dir); err != nil {
		t.Fatal(err)
	}
	for _, g := range report.Grants {
		if !g.Ready {
			t.Errorf(":%s isn't ready: %+v", g.Name, g.Problem)
		}
	}

	out.Reset()
	nextSteps(&out, st)
	for _, said := range []string{"grants run -- <your command>", "DATABASE_URL, SESSION_SECRET", "delete those lines from " + st.From, "STRIPE_LIVE_KEY  (" + liveStays + ")", "PORT  (skipped)"} {
		if !strings.Contains(out.String(), said) {
			t.Errorf("the next steps don't say %q:\n%s", said, out.String())
		}
	}

	// The application gets the sealed values, and its own .env loader
	// still finds the rest in the file.
	got, code := m.grants("", "run", "--", "sh", "-c", `printf '[%s][%s][%s]' "$DATABASE_URL" "$SESSION_SECRET" "${PORT-unset}"`)
	if code != 0 || got != "[postgres://app:pw@localhost/app_dev][s3ss ion][unset]" {
		t.Errorf("run: status %d\n%s", code, got)
	}
	m.noTrace("app_dev")
	m.noTrace("s3ss ion")
}

// A project with no .env is started by naming its variables. Their values
// are asked for afterwards, by the same step that seals any grant.
func TestStartByName(t *testing.T) {
	m := newMachine(t)
	t.Setenv("GRANTS_DIR", m.dir)
	dir := t.TempDir()
	var out bytes.Buffer

	if _, err := startProject(answers("n"), &out, dir, ""); err == nil {
		t.Error("a file was started after the owner said no")
	}
	if _, err := os.Stat(filepath.Join(dir, "grants.edn")); err == nil {
		t.Fatal("grants.edn was written after the owner said no")
	}
	if _, err := startProject(answers("y", "shop"), &out, dir, filepath.Join(dir, "missing.env")); err == nil {
		t.Error("a .env file that was named and isn't there was passed over")
	}

	st, err := startProject(answers("yes", "My Shop", "shop", "API_TOKEN", "r", ""), &out, dir, "")
	if err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if len(st.Secrets) != 1 || st.Secrets[0] != (chosen{Variable: "API_TOKEN", Grant: "api-token", Bound: "read-only"}) || st.From != "" {
		t.Errorf("started %+v", st)
	}
	if !strings.Contains(out.String(), "A name starts with a lower-case letter") {
		t.Errorf("a name that can't be used wasn't explained:\n%s", out.String())
	}

	conn, err := connect()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var report status
	if err := conn.call(5*time.Second, &report, "status", "dir", dir); err != nil {
		t.Fatalf("the daemon doesn't accept the file that was written: %v", err)
	}
	if report.App != "shop" || len(report.Grants) != 1 || report.Grants[0].Name != "api-token" || report.Grants[0].Problem.Code != "not_sealed" {
		t.Errorf("status %+v", report)
	}

	// With nothing chosen the file is still one the daemon accepts.
	empty := t.TempDir()
	if _, err := startProject(answers("y", "", ""), &out, empty, ""); err != nil {
		t.Fatal(err)
	}
	if err := conn.call(5*time.Second, &report, "status", "dir", empty); err != nil {
		t.Errorf("the daemon doesn't accept a file with no grants: %v", err)
	}
	out.Reset()
	nextSteps(&out, &started{})
	if !strings.Contains(out.String(), "has no grants yet") {
		t.Errorf("next steps for an empty file:\n%s", out.String())
	}
}
