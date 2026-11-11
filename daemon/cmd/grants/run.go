package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"sort"
	"syscall"
	"time"
)

// declared is the reply to declare.
type declared struct {
	App  string            `json:"app"`
	Task string            `json:"task"`
	URL  string            `json:"url"`
	Env  map[string]string `json:"env"`

	// Unset lists the variables the task's :env asks for that Env leaves
	// out, because the :value grant behind each one isn't ready.
	Unset []struct {
		Name    string `json:"name"`
		Grant   string `json:"grant"`
		Problem struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"problem"`
	} `json:"unset"`
}

// runCommand is grants run: it declares a task, starts the command with the
// task's URL in its environment, and holds the task until the command
// exits. The command never gets the connection to the daemon, only URLs
// that work at the gateway while the task runs.
func runCommand(args []string) error {
	task, command, err := splitRun(args)
	if err != nil {
		return err
	}
	dir, err := projectDir()
	if err != nil {
		return err
	}
	token := newToken()
	conn, reply, err := declare(dir, task, token)
	if err != nil {
		return err
	}
	defer func() { conn.Close() }()
	// A grant that isn't ready doesn't stop its task, so the command still
	// starts. It starts without these variables, and should be told why
	// before its own complaint about a missing setting scrolls past.
	for _, u := range reply.Unset {
		fmt.Fprintf(os.Stderr, "grants: %s isn't set: %s\n", u.Name, u.Problem.Message)
	}

	cmd := exec.Command(command[0], command[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = append(os.Environ(), "GRANTS_TASK_URL="+reply.URL)
	names := make([]string, 0, len(reply.Env))
	for name := range reply.Env {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		cmd.Env = append(cmd.Env, name+"="+reply.Env[name])
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("couldn't start %s: %w", command[0], err)
	}

	// A terminal sends an interrupt to the command as well as to us, so
	// those are left to the command. A signal sent to this process alone
	// is passed on. The command has already started, so it doesn't inherit
	// the ignored signals.
	signal.Ignore(syscall.SIGINT, syscall.SIGQUIT)
	passed := make(chan os.Signal, 2)
	signal.Notify(passed, syscall.SIGTERM, syscall.SIGHUP)

	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	lost := make(chan struct{}, 1)
	watch := func(c *client) {
		// The daemon sends nothing unasked, so a read returns only when
		// the connection ends.
		c.in.ReadByte()
		lost <- struct{}{}
	}
	go watch(conn)

	for {
		select {
		case err := <-exited:
			return exitOf(err)
		case sig := <-passed:
			cmd.Process.Signal(sig)
		case <-lost:
			// The daemon restarted or was upgraded. Declaring again with
			// the same token gives the task back with the same URL, so
			// the command needn't be told.
			conn.Close()
			again, err := redeclare(dir, reply.Task, token)
			if err != nil {
				fmt.Fprintf(os.Stderr, "grants: lost the task :%s and couldn't get it back: %v\n", reply.Task, err)
				cmd.Process.Signal(syscall.SIGTERM)
				<-exited
				return exitStatus(1)
			}
			conn = again
			go watch(conn)
		}
	}
}

// splitRun reads "[task] -- command args".
func splitRun(args []string) (task string, command []string, err error) {
	for n, arg := range args {
		if arg == "--" {
			if n > 1 {
				break
			}
			if n == 1 {
				task = args[0]
			}
			if command = args[n+1:]; len(command) > 0 {
				return task, command, nil
			}
			break
		}
	}
	return "", nil, errors.New("usage: grants run [task] -- command [arguments]")
}

func declare(dir, task, token string) (*client, declared, error) {
	conn, err := connect()
	if err != nil {
		return nil, declared{}, err
	}
	var reply declared
	fields := []any{"dir", dir, "token", token}
	if task != "" {
		fields = append(fields, "task", task)
	}
	if err := conn.call(5*time.Second, &reply, "declare", fields...); err != nil {
		conn.Close()
		return nil, declared{}, err
	}
	return conn, reply, nil
}

// redeclare gets a task back after its connection closed. It keeps trying
// to reach the daemon for a while, because a daemon that is restarting
// takes a moment. A daemon that answers and refuses is final.
func redeclare(dir, task, token string) (*client, error) {
	deadline := time.Now().Add(15 * time.Second)
	for {
		conn, _, err := declare(dir, task, token)
		var refused *refusal
		switch {
		case err == nil:
			return conn, nil
		case errors.As(err, &refused) && refused.Code != "token_in_use":
			return nil, err
		case time.Now().After(deadline):
			return nil, err
		}
		// token_in_use here means the old daemon hasn't finished ending
		// the task yet.
		time.Sleep(200 * time.Millisecond)
	}
}

// exitOf turns the command's end into our own exit status.
func exitOf(err error) error {
	var exit *exec.ExitError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &exit):
		if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() {
			return exitStatus(128 + int(status.Signal()))
		}
		return exitStatus(exit.ExitCode())
	}
	return err
}
