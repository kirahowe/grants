package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/kirahowe/grants/daemon/internal/daemon"
	"github.com/kirahowe/grants/daemon/internal/store"
)

// gatewayPort is the gateway's port when launchd holds it.
const gatewayPort = 7465

func runDaemon(args []string) error {
	flags := flag.NewFlagSet("grants daemon", flag.ContinueOnError)
	standalone := flags.Bool("standalone", false, "bind the sockets itself, with no launchd. For working on grants")
	port := flags.Int("port", gatewayPort, "with --standalone: the gateway's port. 0 lets the system choose")
	if err := flags.Parse(args); err != nil {
		return exitStatus(2)
	}
	dir, err := stateDir()
	if err != nil {
		return err
	}
	// Make the directory with the right mode before any socket goes in it.
	if _, err := store.Open(dir); err != nil {
		return err
	}

	var control net.Listener
	var gateway []net.Listener
	if *standalone {
		control, gateway, err = bindSockets(dir, *port)
	} else {
		control, gateway, err = launchdSockets()
	}
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if *standalone {
		// One line a person or a test can read to find the gateway.
		fmt.Printf("gateway http://127.0.0.1:%d\n", gateway[0].Addr().(*net.TCPAddr).Port)
	}
	return daemon.Run(ctx, daemon.Options{
		Dir: dir, Keys: keys(), Build: build, Version: version,
		Control: control, Gateway: gateway, SameUser: sameUser,
	})
}

// bindSockets makes the control socket and the gateway's listeners without
// launchd. If the port is taken it fails, and whatever holds the port is
// left alone.
func bindSockets(dir string, port int) (net.Listener, []net.Listener, error) {
	path := filepath.Join(dir, "control.sock")
	// A socket file left by a daemon that died is in the way. One that a
	// running daemon still answers on is not ours to remove.
	if conn, err := net.Dial("unix", path); err == nil {
		conn.Close()
		return nil, nil, fmt.Errorf("a daemon is already answering on %s", path)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	// The mask makes the socket 0600 from the moment it exists.
	old := syscall.Umask(0o177)
	control, err := net.Listen("unix", path)
	syscall.Umask(old)
	if err != nil {
		return nil, nil, err
	}

	v4, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		control.Close()
		return nil, nil, fmt.Errorf("the gateway's port: %w", err)
	}
	gateway := []net.Listener{v4}
	// ::1 is a separate address, and another process could hold the same
	// port there. With a port the system chose, that port may not be free
	// on ::1, so only 127.0.0.1 is served.
	if port != 0 {
		v6, err := net.Listen("tcp6", net.JoinHostPort("::1", strconv.Itoa(port)))
		if err != nil {
			control.Close()
			v4.Close()
			return nil, nil, fmt.Errorf("the gateway's port on ::1: %w", err)
		}
		gateway = append(gateway, v6)
	}
	return control, gateway, nil
}
