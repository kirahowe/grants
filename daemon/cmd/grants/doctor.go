package main

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

type grantStatus struct {
	Name    string `json:"name"`
	Ready   bool   `json:"ready"`
	Problem *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"problem"`
	Provider string `json:"provider"`
	Host     string `json:"host"`  // an :http grant's host
	Bound    string `json:"bound"` // an :http grant's bound
	Slots    []slot `json:"slots"` // the values to seal, in the order to ask for them
}

// slot is one value a grant takes, and the headers it goes in.
type slot struct {
	Name    string   `json:"name"`
	Headers []string `json:"headers"`
}

type status struct {
	Build  string `json:"build"`
	Daemon string `json:"daemon"`
	Issuer string `json:"issuer"` // empty until this machine's issuer has an address
	Tasks  []struct {
		App   string `json:"app"`
		Task  string `json:"task"`
		Dir   string `json:"dir"`
		Since string `json:"since"`
	} `json:"tasks"`
	App    string        `json:"app"`
	Grants []grantStatus `json:"grants"`
}

// doctor says what works and what doesn't. A grant the daemon calls ready
// is then tried for real: for a federated grant, that is an exchange.
func doctor(args []string) error {
	if len(args) != 0 {
		return fmt.Errorf("usage: grants doctor")
	}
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

	fmt.Printf("daemon %s, %s build\n", st.Daemon, st.Build)
	if st.Build == "development" {
		fmt.Println("  This build keeps its keys in files, not in the Secure Enclave. Use it only to work on grants.")
	}
	fmt.Printf("%s (%s)\n", st.App, dir)

	failed := 0
	for _, g := range st.Grants {
		if g.Ready {
			// An exchange can take a while when the provider is slow.
			if err := conn.call(45*time.Second, &g, "test", "dir", dir, "grant", g.Name); err != nil {
				return err
			}
		}
		if !g.Ready {
			failed++
		}
		printGrant(g)
	}
	if len(st.Tasks) > 0 {
		fmt.Println("running tasks")
		for _, t := range st.Tasks {
			fmt.Printf("  %s:%s  since %s  %s\n", t.App, t.Task, t.Since, t.Dir)
		}
	}
	if failed > 0 {
		return exitStatus(1)
	}
	return nil
}

// printGrant is one grant's line in a report: ok, or what is wrong and what
// to do.
func printGrant(g grantStatus) {
	if g.Ready {
		fmt.Printf("  ok    :%s\n", g.Name)
		return
	}
	if g.Problem == nil {
		fmt.Printf("  FAIL  :%s\n", g.Name)
		return
	}
	fmt.Printf("  FAIL  :%s  %s\n        %s\n", g.Name, g.Problem.Code, g.Problem.Message)
}

// showLog prints the issuer's recent log entries, oldest first.
func showLog(args []string) error {
	flags := flag.NewFlagSet("grants log", flag.ContinueOnError)
	limit := flags.Int("n", 50, "how many entries to show")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return exitStatus(2)
	}
	conn, err := connect()
	if err != nil {
		return err
	}
	defer conn.Close()
	var reply struct {
		Entries []jsontext.Value `json:"entries"`
	}
	if err := conn.call(5*time.Second, &reply, "log", "limit", *limit); err != nil {
		return err
	}
	for _, raw := range reply.Entries {
		var entry map[string]any
		if err := json.Unmarshal(raw, &entry); err != nil {
			continue
		}
		fmt.Fprintln(os.Stdout, formatEntry(entry))
	}
	return nil
}

// formatEntry writes one log entry as a line: time, level, message, and the
// rest as key=value in a fixed order.
func formatEntry(entry map[string]any) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%v %-5v %v", entry["time"], entry["level"], entry["msg"])
	keys := make([]string, 0, len(entry))
	for k := range entry {
		if k != "time" && k != "level" && k != "msg" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&b, " %s=%v", k, entry[k])
	}
	return b.String()
}
