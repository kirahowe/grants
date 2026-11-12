package main

import (
	"bufio"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"html"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// agentLabel is the name launchd knows the daemon by.
const agentLabel = "com.kirahowe.grants"

// initProject is grants init: it does whatever is still missing for the
// project in the working directory, in order, and says what each step is
// before it does it. In a directory with no grants.edn, the first step is
// writing one. The owner runs it at their own terminal, because it installs
// things and asks for secrets.
func initProject(args []string) error {
	flags := flag.NewFlagSet("grants init", flag.ContinueOnError)
	issuerURL := flags.String("issuer-url", "", "the address of this machine's issuer, in place of being asked for it. It can't be changed later")
	from := flags.String("from", "", "when starting a project: the .env file to take its secrets from. Without it, the directory's own .env is used if there is one")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return exitStatus(2)
	}
	if !onTerminal() {
		return errors.New("init asks questions, so it needs a terminal. Run it yourself, outside any agent session")
	}
	in := bufio.NewReader(os.Stdin)

	// The daemon comes first, so that nothing is asked about a project
	// whose secrets would then have nowhere to go.
	conn, err := connect()
	if errors.Is(err, errNoDaemon) {
		if err := installAgent(in); err != nil {
			return err
		}
		conn, err = connect()
	}
	if err != nil {
		return err
	}
	defer conn.Close()

	// A directory with no grants.edn at or above it gets one. What follows
	// is the same for a project that is new and one that isn't.
	var fresh *started
	dir, err := projectDir()
	var none *noProject
	switch {
	case errors.As(err, &none):
		if fresh, err = startProject(in, os.Stdout, none.start, *from); err != nil {
			return err
		}
		dir = none.start
	case err != nil:
		return err
	case *from != "":
		return fmt.Errorf("--from is for starting a project, and %s already has a grants.edn. Add the grants to it by hand", dir)
	}

	var st status
	if err := conn.call(5*time.Second, &st, "status", "dir", dir); err != nil {
		return err
	}
	// The issuer gets its address the first time a grant needs a provider
	// to trust this machine. That is the one moment it can be chosen.
	chosen := st.Issuer != "" || *issuerURL != ""
	for _, g := range st.Grants {
		if g.Problem != nil && g.Problem.Code == "not_registered" {
			if !chosen {
				if *issuerURL, err = askIssuerURL(in, os.Stdout); err != nil {
					return err
				}
				chosen = true
			}
			if err := registerAnthropic(in, conn, dir, st.App, g.Name, *issuerURL); err != nil {
				return err
			}
		}
	}
	if fresh != nil {
		sealStarted(os.Stdout, conn, dir, fresh)
	}
	if err := sealWhatIsLeft(in, conn, dir); err != nil {
		return err
	}
	fmt.Println()
	err = doctor(nil)
	if fresh != nil {
		nextSteps(os.Stdout, fresh)
	}
	return err
}

// installAgent registers the daemon with launchd, after showing what that
// means and asking.
func installAgent(in *bufio.Reader) error {
	if runtime.GOOS != "darwin" {
		return errors.New("the daemon runs under launchd, on macOS")
	}
	if build != "unsigned" {
		return errors.New("this is a development build, which keeps its keys in files. Build the real one with daemon/packaging/build.sh and run its init")
	}
	binary, err := os.Executable()
	if err != nil {
		return err
	}
	if binary, err = filepath.EvalSymlinks(binary); err != nil {
		return err
	}
	dir, err := stateDir()
	if err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	plist := filepath.Join(home, "Library", "LaunchAgents", agentLabel+".plist")
	domain := fmt.Sprintf("gui/%d", os.Getuid())

	fmt.Printf(`The grants daemon isn't installed on this machine. Installing it will:

  1. Make the directory %s, for the daemon's own files.
  2. Write %s,
     which tells launchd to hold the control socket at
     %s
     and port %d on 127.0.0.1 and ::1, and to start
     %s daemon
     when something first connects to either. If the daemon can't start,
     it says why in %s.
  3. Run: launchctl bootstrap %s %s

To undo it: launchctl bootout %s/%s, then delete the file from step 2.
If the binary moves, run init again from where it is.

`, dir, plist, filepath.Join(dir, "control.sock"), gatewayPort, binary, filepath.Join(dir, "stderr.log"), domain, plist, domain, agentLabel)
	if !confirm(in, "Install it?") {
		return errors.New("nothing was installed")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(plist), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(plist, []byte(agentPlist(binary, dir)), 0o644); err != nil {
		return err
	}
	out, err := exec.Command("launchctl", "bootstrap", domain, plist).CombinedOutput()
	if err != nil {
		return fmt.Errorf("launchctl bootstrap failed: %s", strings.TrimSpace(string(out)))
	}
	fmt.Println("Installed.")
	return nil
}

// agentPlist is the daemon's launchd description. launchd creates the
// sockets and keeps them while the agent is registered, so no other process
// can take the control socket's path or the gateway's port. A daemon that
// can't start has nowhere to say why except standard error, so that goes to
// a file beside the log.
func agentPlist(binary, dir string) string {
	e := html.EscapeString
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
	<key>ProgramArguments</key>
	<array>
		<string>%s</string>
		<string>daemon</string>
	</array>
	<key>ProcessType</key>
	<string>Background</string>
	<key>StandardErrorPath</key>
	<string>%s</string>
	<key>Sockets</key>
	<dict>
		<key>control</key>
		<dict>
			<key>SockPathName</key>
			<string>%s</string>
			<key>SockPathMode</key>
			<integer>384</integer>
		</dict>
		<key>gateway</key>
		<array>
			<dict>
				<key>SockNodeName</key>
				<string>127.0.0.1</string>
				<key>SockServiceName</key>
				<string>%d</string>
			</dict>
			<dict>
				<key>SockNodeName</key>
				<string>::1</string>
				<key>SockServiceName</key>
				<string>%d</string>
			</dict>
		</array>
	</dict>
</dict>
</plist>
`, agentLabel, e(binary), e(filepath.Join(dir, "stderr.log")), e(filepath.Join(dir, "control.sock")), gatewayPort, gatewayPort)
}

// registerAnthropic walks the owner through telling Anthropic to trust this
// machine for one grant, and stores the ids that come back. The setup at
// Anthropic is done by hand for now: spike/anthropic-federation has the
// commands, and init will run them itself once that check has been made.
func registerAnthropic(in *bufio.Reader, conn *client, dir, app, grant, issuerURL string) error {
	var iss struct {
		Issuer string         `json:"issuer"`
		Kid    string         `json:"kid"`
		JWK    jsontext.Value `json:"jwk"`
	}
	fields := []any{}
	if issuerURL != "" {
		fields = append(fields, "url", issuerURL)
	}
	if err := conn.call(5*time.Second, &iss, "issuer", fields...); err != nil {
		return err
	}
	jwk, _ := json.Marshal([]jsontext.Value{iss.JWK})

	fmt.Printf(`
:%s needs Anthropic to trust this machine. That takes an organization
admin's login, in the Console or with the ant command.

If this machine isn't registered with Anthropic yet, register it once:

  An issuer, with
    URL                 %s
    keys, given inline  %s
    longest token life  600 seconds
  A service account, and a workspace with a spend limit that the service
  account can use.

Then, for this application, add one rule on that issuer:

    subject starts with  %s:
    audience             https://api.anthropic.com
    target               the service account
    scope                workspace:inference
    token life           600 seconds

Enter the ids that setup gave you. None of them is secret.

`, grant, iss.Issuer, jwk, app)

	ids := map[string]string{}
	for _, q := range []struct{ key, prompt string }{
		{"federation_rule_id", "Rule id (fdrl_...)"},
		{"organization_id", "Organization id"},
		{"service_account_id", "Service account id (svac_...)"},
		{"workspace_id", "Workspace id (wrkspc_...)"},
	} {
		answer, err := ask(in, q.prompt)
		if err != nil {
			return err
		}
		if answer == "" {
			return fmt.Errorf("no %s was given, so :%s isn't set up", q.key, grant)
		}
		ids[q.key] = answer
	}
	if err := conn.call(5*time.Second, nil, "register", "dir", dir, "grant", grant, "anthropic", ids); err != nil {
		return err
	}
	fmt.Printf("Stored. Trying an exchange for :%s...\n", grant)
	return nil
}

// onTerminal reports whether standard input is a terminal. A character
// device that isn't /dev/null is taken to be one, which is as much as the
// standard library can say.
func onTerminal() bool {
	in, err := os.Stdin.Stat()
	if err != nil || in.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	null, err := os.Stat(os.DevNull)
	return err != nil || !os.SameFile(in, null)
}

func ask(in *bufio.Reader, prompt string) (string, error) {
	fmt.Printf("%s: ", prompt)
	line, err := in.ReadString('\n')
	if err != nil && line == "" {
		return "", errors.New("the input ended")
	}
	return strings.TrimSpace(line), nil
}

func confirm(in *bufio.Reader, question string) bool {
	answer, err := ask(in, question+" [y/N]")
	return err == nil && (strings.EqualFold(answer, "y") || strings.EqualFold(answer, "yes"))
}
