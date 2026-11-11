//go:build darwin

// Package darwin holds what the daemon can only do through macOS's own
// interfaces: asking who is on the other end of a Unix socket, taking over
// the sockets launchd holds, and using keys in the Secure Enclave. Go's
// syscall package has none of the three, so each goes through cgo.
package darwin

/*
#include <sys/types.h>
#include <unistd.h>
*/
import "C"

import (
	"net"
	"os"
)

// SameUser reports whether the peer of a Unix socket connection runs as the
// same user as this process. The control socket's file mode already keeps
// other users out. This is the second check, on the connection itself.
func SameUser(conn net.Conn) bool {
	unix, ok := conn.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, err := unix.SyscallConn()
	if err != nil {
		return false
	}
	var uid C.uid_t
	var gid C.gid_t
	rc := C.int(-1)
	if err := raw.Control(func(fd uintptr) {
		rc = C.getpeereid(C.int(fd), &uid, &gid)
	}); err != nil || rc != 0 {
		return false
	}
	return uint32(uid) == uint32(os.Getuid())
}
