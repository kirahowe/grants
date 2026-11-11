//go:build darwin

package darwin

/*
#include <launch.h>
#include <stdlib.h>
*/
import "C"

import (
	"fmt"
	"net"
	"os"
	"unsafe"
)

// Listeners takes over the sockets launchd holds under one name in the
// agent's description. launchd created them and keeps them while the agent
// is registered, so no other process can bind the control socket's path or
// the gateway's port in the daemon's place.
//
// It fails when the process wasn't started by launchd, and when the
// description has no sockets by that name.
func Listeners(name string) ([]net.Listener, error) {
	cname := C.CString(name)
	defer C.free(unsafe.Pointer(cname))
	var fds *C.int
	var count C.size_t
	if rc := C.launch_activate_socket(cname, &fds, &count); rc != 0 {
		return nil, fmt.Errorf("launchd has no sockets named %q for this process (error %d)", name, int(rc))
	}
	defer C.free(unsafe.Pointer(fds))

	var listeners []net.Listener
	for _, fd := range unsafe.Slice(fds, int(count)) {
		file := os.NewFile(uintptr(fd), name)
		// FileListener works on a copy of the descriptor, so the
		// original is closed either way.
		l, err := net.FileListener(file)
		file.Close()
		if err != nil {
			for _, open := range listeners {
				open.Close()
			}
			return nil, fmt.Errorf("the launchd socket %q: %w", name, err)
		}
		listeners = append(listeners, l)
	}
	return listeners, nil
}
