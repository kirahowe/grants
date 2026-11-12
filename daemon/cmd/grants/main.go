// Command grants is both the issuer's daemon and the tool that talks to it.
// doc/design.md lists the commands.
package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const version = "0.1.0"

const usage = `grants gives each task the secrets its grants.edn lists, and keeps none of
them in the clear on disk.

  grants init [--from file]        Make this project work on this machine. With no grants.edn,
                                   start one, from the project's .env if it has one
  grants doctor                    Say what works and what doesn't, with the fix for each
  grants seal <grant>              Put the secret for one grant on this machine
  grants issuer [--write dir]      Show this machine's issuer and check what is published at its
                                   address. With --write, make the two public files to publish there
  grants log [-n lines]            Show what the issuer did recently
  grants run [task] -- command     Run a command as a task
  grants version

The daemon is started by launchd. To run one by hand while working on grants
itself: grants daemon --standalone
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch cmd, args := os.Args[1], os.Args[2:]; cmd {
	case "daemon":
		err = runDaemon(args)
	case "run":
		err = runCommand(args)
	case "doctor":
		err = doctor(args)
	case "seal":
		err = sealCommand(args)
	case "issuer":
		err = issuerCommand(args)
	case "log":
		err = showLog(args)
	case "init":
		err = initProject(args)
	case "version", "--version":
		fmt.Println("grants", version, "("+build+" build)")
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "grants: there's no command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	var status exitStatus
	if errors.As(err, &status) {
		os.Exit(int(status))
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "grants:", err)
		os.Exit(1)
	}
}

// exitStatus is an error that only carries an exit status, for a command
// that has already said what it had to say.
type exitStatus int

func (e exitStatus) Error() string { return fmt.Sprintf("exit status %d", int(e)) }

// stateDir is the issuer's directory. GRANTS_DIR moves it, which is for
// working on grants itself and for tests.
func stateDir() (string, error) {
	if dir := os.Getenv("GRANTS_DIR"); dir != "" {
		return filepath.Abs(dir)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Library", "Application Support", "grants"), nil
}

func socketPath() (string, error) {
	dir, err := stateDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "control.sock"), nil
}

// noProject means no grants.edn was found at or above a directory.
type noProject struct{ start string }

func (e *noProject) Error() string {
	return fmt.Sprintf("there's no grants.edn in %s or any directory above it. Run grants init there to start one", e.start)
}

// projectDir finds the nearest directory at or above the working directory
// that holds a grants.edn.
func projectDir() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for start := dir; ; {
		if _, err := os.Lstat(filepath.Join(dir, "grants.edn")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", &noProject{start}
		}
		dir = parent
	}
}
