//go:build darwin

package main

import (
	"errors"
	"fmt"
	"net"

	"github.com/kirahowe/grants/daemon/internal/darwin"
)

func sameUser(conn net.Conn) bool { return darwin.SameUser(conn) }

// launchdSockets takes over the sockets named in the agent's description.
func launchdSockets() (net.Listener, []net.Listener, error) {
	control, err := darwin.Listeners("control")
	if err != nil {
		return nil, nil, fmt.Errorf("%w. launchd starts the daemon. To run one by hand, use --standalone", err)
	}
	gateway, err := darwin.Listeners("gateway")
	if err != nil {
		return nil, nil, err
	}
	if len(control) != 1 || len(gateway) == 0 {
		return nil, nil, errors.New("the agent's description should name one control socket and at least one gateway socket")
	}
	return control[0], gateway, nil
}
