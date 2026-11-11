package main

import (
	"bufio"
	"crypto/rand"
	"encoding/base32"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// client is one connection to the daemon's control socket.
type client struct {
	conn  net.Conn
	in    *bufio.Reader
	next  int64
	Build string // the daemon's build, from hello
}

// refusal is an error the daemon replied with.
type refusal struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Reason  string `json:"reason"`
	Line    int    `json:"line"`
}

func (r *refusal) Error() string { return r.Message }

// errNoDaemon means nothing answered on the control socket.
var errNoDaemon = errors.New("the grants daemon isn't running on this machine. Run: grants init")

// connect opens a connection and says hello. A client gives up on
// connecting after two seconds, and on hello after five.
func connect() (*client, error) {
	path, err := socketPath()
	if err != nil {
		return nil, err
	}
	conn, err := net.DialTimeout("unix", path, 2*time.Second)
	if err != nil {
		return nil, errNoDaemon
	}
	c := &client{conn: conn, in: bufio.NewReaderSize(conn, 64<<10)}
	var hello struct {
		Build string `json:"build"`
	}
	if err := c.call(5*time.Second, &hello, "hello", "protocol", 1, "client", "grants "+version); err != nil {
		conn.Close()
		return nil, err
	}
	c.Build = hello.Build
	return c, nil
}

func (c *client) Close() { c.conn.Close() }

// call sends one request and reads its reply into ok. fields are key and
// value pairs. A line that is an event is skipped. The unsigned build sends
// none, and the signed build sends one while it waits for a fingerprint.
func (c *client) call(timeout time.Duration, ok any, op string, fields ...any) error {
	req := map[string]any{"id": c.next, "op": op}
	for n := 0; n+1 < len(fields); n += 2 {
		req[fields[n].(string)] = fields[n+1]
	}
	id := c.next
	c.next++
	line, err := json.Marshal(req)
	if err != nil {
		return err
	}
	c.conn.SetDeadline(time.Now().Add(timeout))
	defer c.conn.SetDeadline(time.Time{})
	if _, err := c.conn.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("the daemon closed the connection: %w", err)
	}
	for {
		raw, err := c.in.ReadBytes('\n')
		if err != nil {
			return fmt.Errorf("the daemon didn't answer: %w", err)
		}
		var reply struct {
			ID    int64          `json:"id"`
			Event string         `json:"event"`
			OK    jsontext.Value `json:"ok"`
			Error *refusal       `json:"error"`
		}
		if err := json.Unmarshal(raw, &reply); err != nil {
			return fmt.Errorf("the daemon sent something that isn't a reply: %w", err)
		}
		if reply.Event != "" || reply.ID != id {
			continue
		}
		if reply.Error != nil {
			return reply.Error
		}
		if ok == nil {
			return nil
		}
		return json.Unmarshal(reply.OK, ok)
	}
}

// newToken makes a task token: gt1 and 32 random bytes in lower-case
// base32. The client makes it, so it can declare the same task again after
// the daemon restarts.
func newToken() string {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		panic(err)
	}
	return "gt1" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw))
}
