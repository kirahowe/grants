package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

const (
	// maxTypedValue is the longest value taken from a terminal prompt. A
	// terminal passes a line on only up to a limit, 1024 bytes on macOS,
	// and drops what is typed or pasted past it. A value near that length
	// may have been cut short, so it is refused and has to be piped in.
	maxTypedValue = 1000

	// maxPipedInput is the most that is read from standard input when it
	// isn't a terminal.
	maxPipedInput = 64 << 10
)

// emptyValue is the owner giving nothing for a slot. Seal treats it as an
// error and init as a grant to skip.
type emptyValue struct{ slot string }

func (e *emptyValue) Error() string {
	return fmt.Sprintf("no value was given for :%s, so nothing was sealed", e.slot)
}

// sealCommand is grants seal: it asks for a grant's values, hands them to
// the issuer to encrypt, and tries the grant.
func sealCommand(args []string) error {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: grants seal <grant>")
		return exitStatus(2)
	}
	name := strings.TrimPrefix(args[0], ":")
	dir, err := projectDir()
	if err != nil {
		return err
	}
	conn, err := connect()
	if err != nil {
		return err
	}
	defer conn.Close()
	var st status
	if err := conn.call(5*time.Second, &st, "status", "dir", dir); err != nil {
		return err
	}
	g, err := findGrant(st, name)
	if err != nil {
		return err
	}
	describeSeal(st.App, g)
	values, err := readValues(bufio.NewReader(os.Stdin), onTerminal(), g)
	if err != nil {
		return err
	}
	if err := sealValues(conn, dir, g, values); err != nil {
		return err
	}
	fmt.Println("Sealed.")
	tested, err := testGrant(conn, dir, g.Name)
	if err != nil {
		return err
	}
	printGrant(tested)
	if !tested.Ready {
		return exitStatus(1)
	}
	return nil
}

// findGrant picks the grant to seal, or says why it can't be.
func findGrant(st status, name string) (grantStatus, error) {
	var takers []string
	for _, g := range st.Grants {
		if g.Name == name {
			if len(g.Slots) == 0 {
				if g.Provider == "anthropic" {
					return g, fmt.Errorf(":%s is an :anthropic grant, which has no key to seal", name)
				}
				return g, fmt.Errorf(":%s has no value to seal", name)
			}
			return g, nil
		}
		if len(g.Slots) > 0 {
			takers = append(takers, ":"+g.Name)
		}
	}
	if len(takers) == 0 {
		return grantStatus{}, fmt.Errorf("grants.edn for %s has no grant :%s, and none that takes a sealed value", st.App, name)
	}
	return grantStatus{}, fmt.Errorf("grants.edn for %s has no grant :%s. The grants that take a sealed value are %s", st.App, name, strings.Join(takers, ", "))
}

// describeSeal says what is about to be sealed, before anything is asked.
func describeSeal(app string, g grantStatus) {
	fmt.Printf("Sealing :%s for %s\n", g.Name, app)
	if g.Host != "" {
		fmt.Printf("  host   %s\n", g.Host)
	}
	if g.Bound != "" {
		fmt.Printf("  bound  :%s\n", g.Bound)
	}
	fmt.Println("The values are encrypted on this machine and stored by the issuer. They go nowhere else.")
}

// sealValues sends the values to the issuer. A refusal's message is written
// for a person.
func sealValues(conn *client, dir string, g grantStatus, values map[string]string) error {
	return conn.call(15*time.Second, nil, "seal", "dir", dir, "grant", g.Name, "values", values)
}

// testGrant asks the issuer to try a grant for real.
func testGrant(conn *client, dir, name string) (grantStatus, error) {
	var g grantStatus
	// A provider can be slow to answer.
	err := conn.call(45*time.Second, &g, "test", "dir", dir, "grant", name)
	return g, err
}

// slotPrompt labels a slot with the headers it will go in, since those are
// what the provider's console calls the value. A slot with no header is
// labelled with the grant's name.
func slotPrompt(g grantStatus, s slot) string {
	if len(s.Headers) == 0 {
		return ":" + g.Name + ": "
	}
	return fmt.Sprintf("%s (:%s): ", strings.Join(s.Headers, ", "), s.Name)
}

// readValues gets one value for each of the grant's slots, in order. At a
// terminal it asks, without echo. Otherwise there are no prompts and the
// values come from standard input: all of it for one slot, a line for each
// of several.
func readValues(in *bufio.Reader, terminal bool, g grantStatus) (map[string]string, error) {
	values := map[string]string{}
	if terminal {
		for _, s := range g.Slots {
			raw, err := readHidden(in, slotPrompt(g, s))
			if err != nil {
				return nil, err
			}
			if len(raw) >= maxTypedValue {
				return nil, fmt.Errorf("that is too long for a terminal to pass on whole, so nothing was sealed. Put the value in a file and run: grants seal :%s < the-file", g.Name)
			}
			if values[s.Name] = trimValue(g.Provider, raw); values[s.Name] == "" {
				return nil, &emptyValue{s.Name}
			}
		}
		return values, nil
	}

	// One byte past the limit is enough to tell a value that fits from one
	// that would be cut short.
	data, err := io.ReadAll(io.LimitReader(in, maxPipedInput+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxPipedInput {
		return nil, fmt.Errorf("standard input holds more than %d KiB, so nothing was sealed", maxPipedInput>>10)
	}
	if len(g.Slots) == 1 {
		s := g.Slots[0]
		if values[s.Name] = trimValue(g.Provider, string(data)); values[s.Name] == "" {
			return nil, &emptyValue{s.Name}
		}
		return values, nil
	}
	lines := strings.Split(string(data), "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) < len(g.Slots) {
		names := make([]string, len(g.Slots))
		for n, s := range g.Slots {
			names[n] = ":" + s.Name
		}
		return nil, fmt.Errorf("standard input had no line for :%s, so nothing was sealed. Give one line for each of %s, in that order",
			g.Slots[len(lines)].Name, strings.Join(names, ", "))
	}
	for _, extra := range lines[len(g.Slots):] {
		if strings.TrimSpace(extra) != "" {
			return nil, fmt.Errorf("standard input had more lines than :%s has values (%d), so nothing was sealed", g.Name, len(g.Slots))
		}
	}
	for n, s := range g.Slots {
		if values[s.Name] = trimValue(g.Provider, lines[n]+"\n"); values[s.Name] == "" {
			return nil, &emptyValue{s.Name}
		}
	}
	return values, nil
}

// trimValue cleans up what was typed or piped in. A :value grant holds
// anything, so only the line break that ended the input goes. For every
// other grant the value is an API key, which never has surrounding
// whitespace, so whatever a paste added is dropped.
func trimValue(provider, raw string) string {
	if provider == "value" {
		if s, ok := strings.CutSuffix(raw, "\n"); ok {
			raw = strings.TrimSuffix(s, "\r")
		}
		return raw
	}
	return strings.TrimSpace(raw)
}

// sealWhatIsLeft is the part of init that seals: each grant that has no
// sealed value, or whose sealed value no longer matches what grants.edn
// binds it to. The owner can skip any of them, and a refusal from the
// issuer is shown and the next grant tried; the doctor report that ends
// init shows where that left things.
func sealWhatIsLeft(in *bufio.Reader, conn *client, dir string) error {
	var st status
	if err := conn.call(5*time.Second, &st, "status", "dir", dir); err != nil {
		return err
	}
	for _, g := range st.Grants {
		if g.Problem == nil || (g.Problem.Code != "not_sealed" && g.Problem.Code != "binding_mismatch") {
			continue
		}
		fmt.Println()
		if g.Problem.Code == "binding_mismatch" {
			fmt.Println(g.Problem.Message)
			if !confirm(in, "Seal it again?") {
				continue
			}
		}
		describeSeal(st.App, g)
		values, err := readValues(in, true, g)
		var empty *emptyValue
		if errors.As(err, &empty) {
			fmt.Printf("Skipped :%s. Run grants seal :%s when you have the key.\n", g.Name, g.Name)
			continue
		}
		if err != nil {
			return err
		}
		err = sealValues(conn, dir, g, values)
		var refused *refusal
		if errors.As(err, &refused) {
			fmt.Printf("Couldn't seal :%s. %s\n", g.Name, refused.Message)
			continue
		}
		if err != nil {
			return err
		}
		fmt.Println("Sealed.")
	}
	return nil
}
