//go:build !darwin

package main

import (
	"errors"
	"net"
)

// Only macOS has the check on a control connection's peer so far, so the
// daemon refuses every connection anywhere else rather than skip the check.
func sameUser(net.Conn) bool { return false }

func launchdSockets() (net.Listener, []net.Listener, error) {
	return nil, nil, errors.New("the daemon runs under launchd, on macOS")
}
