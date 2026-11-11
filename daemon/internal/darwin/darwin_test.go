//go:build darwin

package darwin

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestSameUser(t *testing.T) {
	dir, err := os.MkdirTemp("", "gd")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	l, err := net.Listen("unix", filepath.Join(dir, "s.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		if c, err := net.Dial("unix", l.Addr().String()); err == nil {
			defer c.Close()
			c.Read(make([]byte, 1))
		}
	}()
	conn, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if !SameUser(conn) {
		t.Error("a connection from this process isn't from the same user")
	}

	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	go func() {
		if c, err := net.Dial("tcp", tcp.Addr().String()); err == nil {
			defer c.Close()
			c.Read(make([]byte, 1))
		}
	}()
	conn2, err := tcp.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	if SameUser(conn2) {
		t.Error("a TCP connection passed a check that is only for Unix sockets")
	}
}

func TestListenersOutsideLaunchd(t *testing.T) {
	if _, err := Listeners("control"); err == nil {
		t.Error("a process that launchd didn't start was given launchd's sockets")
	}
}
