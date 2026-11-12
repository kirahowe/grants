// Package control is the issuer's control socket: how a process becomes a
// task, and how the owner's own commands reach the daemon. doc/protocol.md
// section 2 is the specification.
//
// Everything a task does with a grant goes through the gateway. This socket
// is kept out of every sandbox.
package control

import (
	"bufio"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"log/slog"
	"net"
	"slices"
	"sync"

	"github.com/kirahowe/grants/daemon/internal/gateway"
	"github.com/kirahowe/grants/daemon/internal/issuer"
	"github.com/kirahowe/grants/daemon/internal/policy"
	"github.com/kirahowe/grants/daemon/internal/providers/anthropic"
	"github.com/kirahowe/grants/daemon/internal/store"
)

// Protocol is the protocol number this daemon speaks. It changes only when
// the meaning of an existing message changes.
const Protocol = 1

// maxLine is the longest message, in bytes, without its line feed.
const maxLine = 1 << 20

// Server answers the control socket.
type Server struct {
	Issuer  *issuer.Issuer
	Store   *store.Store
	Log     *store.Log // what the log op reads
	Version string     // the daemon's version, for hello

	// SameUser reports whether a connection's peer runs as the daemon's
	// user. A connection from anyone else is closed unanswered. Nil means
	// every connection is accepted, which is for tests.
	SameUser func(net.Conn) bool

	Logger *slog.Logger // nil means discard

	mu    sync.Mutex
	conns map[net.Conn]struct{}
}

// Close closes every connection, which ends every task. Closing the
// listener, which is the caller's, is what stops new ones.
func (s *Server) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for conn := range s.conns {
		conn.Close()
	}
}

func (s *Server) track(conn net.Conn, open bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conns == nil {
		s.conns = map[net.Conn]struct{}{}
	}
	if open {
		s.conns[conn] = struct{}{}
	} else {
		delete(s.conns, conn)
	}
}

// Serve accepts connections until the listener closes.
func (s *Server) Serve(l net.Listener) error {
	for {
		conn, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go s.serve(conn)
	}
}

// Codes this package adds to the issuer's.
const unsupportedVersion = "unsupported_version"

// reply is one line the daemon writes. Exactly one of OK and Error is set.
type reply struct {
	ID    int64  `json:"id"`
	OK    any    `json:"ok,omitzero"`
	Error *fault `json:"error,omitzero"`
}

type fault struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Reason  string `json:"reason,omitzero"`
	Line    int    `json:"line,omitzero"`
}

func faultOf(e *issuer.Error) *fault {
	return &fault{e.Code, e.Message, e.Reason, e.Line}
}

func bad(message string) *fault { return &fault{Code: issuer.BadRequest, Message: message} }

// Requests. Each op has its own shape, and a key that isn't in it is an
// error, so a client can't believe the daemon acted on something it
// ignored.
type (
	envelope struct {
		ID *int64 `json:"id"`
		Op string `json:"op"`
	}
	helloRequest struct {
		ID       int64  `json:"id"`
		Op       string `json:"op"`
		Protocol int    `json:"protocol"`
		Client   string `json:"client"`
	}
	declareRequest struct {
		ID      int64  `json:"id"`
		Op      string `json:"op"`
		Dir     string `json:"dir"`
		Task    string `json:"task"`
		Token   string `json:"token"`
		Session bool   `json:"session"`
		Port    int    `json:"port"`
	}
	issuerRequest struct {
		ID  int64  `json:"id"`
		Op  string `json:"op"`
		URL string `json:"url"`
	}
	registerRequest struct {
		ID        int64          `json:"id"`
		Op        string         `json:"op"`
		Dir       string         `json:"dir"`
		Grant     string         `json:"grant"`
		Anthropic *anthropic.IDs `json:"anthropic"`
	}
	sealRequest struct {
		ID     int64             `json:"id"`
		Op     string            `json:"op"`
		Dir    string            `json:"dir"`
		Grant  string            `json:"grant"`
		Values map[string]string `json:"values"`
	}
	grantRequest struct {
		ID    int64  `json:"id"`
		Op    string `json:"op"`
		Dir   string `json:"dir"`
		Grant string `json:"grant"`
	}
	statusRequest struct {
		ID  int64  `json:"id"`
		Op  string `json:"op"`
		Dir string `json:"dir"`
	}
	logRequest struct {
		ID    int64  `json:"id"`
		Op    string `json:"op"`
		Limit int    `json:"limit"`
	}
)

// Replies.
type (
	helloReply struct {
		Protocol int    `json:"protocol"`
		Daemon   string `json:"daemon"`
		Build    string `json:"build"`
	}
	declareReply struct {
		App   string            `json:"app"`
		Task  string            `json:"task"`
		URL   string            `json:"url"`
		Env   map[string]string `json:"env"`
		Unset []unsetReply      `json:"unset,omitzero"`
	}
	unsetReply struct {
		Name    string  `json:"name"`
		Grant   string  `json:"grant"`
		Problem problem `json:"problem"`
	}
	issuerReply struct {
		Issuer string     `json:"issuer"`
		Kid    string     `json:"kid"`
		JWK    issuer.JWK `json:"jwk"`
	}
	problem struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	grantReply struct {
		Name    string   `json:"name"`
		Ready   bool     `json:"ready"`
		Problem *problem `json:"problem,omitzero"`

		// What the grant is, for status. It tells the owner's commands what
		// a grant needs without their reading the file themselves.
		Provider string      `json:"provider,omitzero"`
		Host     string      `json:"host,omitzero"`
		Bound    string      `json:"bound,omitzero"`
		Slots    []slotReply `json:"slots,omitzero"`
	}
	slotReply struct {
		Name    string   `json:"name"`
		Headers []string `json:"headers"` // the headers the slot's value goes in
	}
	taskReply struct {
		App   string `json:"app"`
		Task  string `json:"task"`
		Dir   string `json:"dir"`
		Since string `json:"since"`
	}
	statusReply struct {
		Build  string       `json:"build"`
		Daemon string       `json:"daemon"`
		Issuer string       `json:"issuer,omitzero"` // absent until the machine's issuer has a URL
		Tasks  []taskReply  `json:"tasks"`
		App    string       `json:"app,omitzero"`
		Grants []grantReply `json:"grants,omitzero"`
	}
	logReply struct {
		Entries []jsontext.Value `json:"entries"`
	}
	empty struct{}
)

func grantReplyOf(name string, p *gateway.Problem) grantReply {
	if p == nil {
		return grantReply{Name: name, Ready: true}
	}
	return grantReply{Name: name, Problem: &problem{p.Code, p.Message}}
}

// describe adds what a grant is to its readiness.
func describe(g *policy.Grant, p *gateway.Problem) grantReply {
	out := grantReplyOf(g.Name, p)
	out.Provider, out.Host, out.Bound = g.Provider, g.Host, g.Bound
	for _, slot := range g.Slots() {
		s := slotReply{Name: slot, Headers: []string{}}
		for _, h := range g.Attach {
			for _, part := range h.Template {
				if part.Slot == slot && !slices.Contains(s.Headers, h.Name) {
					s.Headers = append(s.Headers, h.Name)
				}
			}
		}
		out.Slots = append(out.Slots, s)
	}
	return out
}

// serve runs one connection. A connection holds at most one task, and the
// task ends when the connection does, whatever the reason.
func (s *Server) serve(conn net.Conn) {
	defer conn.Close()
	s.track(conn, true)
	defer s.track(conn, false)
	if s.SameUser != nil && !s.SameUser(conn) {
		s.logger().Warn("control connection from another user closed")
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var task *issuer.Running
	defer func() {
		if task != nil {
			task.End()
		}
	}()

	in := bufio.NewReaderSize(conn, 64<<10)
	greeted := false
	for {
		line, err := readLine(in)
		if err != nil {
			if errors.Is(err, errTooLong) {
				write(conn, reply{Error: bad("a message is longer than 1 MiB")})
			}
			return
		}
		var env envelope
		if err := json.Unmarshal(line, &env); err != nil || env.ID == nil || env.Op == "" {
			write(conn, reply{Error: bad("a message has to be one JSON object with an integer id and an op, and no key twice")})
			return
		}
		id := *env.ID

		if !greeted {
			var req helloRequest
			if env.Op != "hello" || !decode(line, &req) {
				write(conn, reply{ID: id, Error: bad("the first message on a connection has to be hello, with a protocol and a client")})
				return
			}
			if req.Protocol != Protocol {
				write(conn, reply{ID: id, Error: &fault{Code: unsupportedVersion, Message: "this daemon speaks protocol 1"}})
				return
			}
			greeted = true
			write(conn, reply{ID: id, OK: helloReply{Protocol, s.Version, s.Issuer.Build()}})
			continue
		}

		var ok any
		var fail *fault
		switch env.Op {
		case "declare":
			var req declareRequest
			switch {
			case !decode(line, &req):
				fail = bad("declare takes dir, task, and token")
			case task != nil:
				fail = bad("this connection already holds a task. A connection holds one")
			case req.Session || req.Port != 0:
				fail = &fault{Code: issuer.Unsupported, Message: "this build has no session ports yet"}
			default:
				running, err := s.Issuer.Declare(req.Dir, req.Task, req.Token)
				if err != nil {
					fail = faultOf(err)
					break
				}
				task = running
				reply := declareReply{App: running.App, Task: running.Task, URL: running.URL, Env: running.Env}
				for _, u := range running.Unset {
					reply.Unset = append(reply.Unset, unsetReply{u.Name, u.Grant, problem{u.Problem.Code, u.Problem.Message}})
				}
				ok = reply
			}
		case "issuer":
			var req issuerRequest
			if !decode(line, &req) {
				fail = bad("issuer takes an optional url")
				break
			}
			ok, fail = s.issuer(req)
		case "register":
			var req registerRequest
			if !decode(line, &req) || req.Anthropic == nil {
				fail = bad("register takes dir, grant, and anthropic")
				break
			}
			ok, fail = s.register(req)
		case "seal":
			var req sealRequest
			if !decode(line, &req) || req.Values == nil {
				fail = bad("seal takes dir, grant, and values")
				break
			}
			if err := s.Issuer.Seal(req.Dir, req.Grant, req.Values); err != nil {
				fail = faultOf(err)
				break
			}
			ok = empty{}
		case "test":
			var req grantRequest
			if !decode(line, &req) {
				fail = bad("test takes dir and grant")
				break
			}
			p, err := s.Issuer.Test(ctx, req.Dir, req.Grant)
			if err != nil {
				fail = faultOf(err)
				break
			}
			ok = grantReplyOf(req.Grant, p)
		case "status":
			var req statusRequest
			if !decode(line, &req) {
				fail = bad("status takes an optional dir")
				break
			}
			ok, fail = s.status(req)
		case "log":
			var req logRequest
			if !decode(line, &req) {
				fail = bad("log takes an optional limit")
				break
			}
			ok, fail = s.log(req)
		default:
			fail = bad("the op " + env.Op + " isn't one this daemon knows")
		}
		if fail != nil {
			ok = nil
		}
		if !write(conn, reply{ID: id, OK: ok, Error: fail}) {
			return
		}
	}
}

func (s *Server) issuer(req issuerRequest) (any, *fault) {
	if req.URL != "" || s.Store.Issuer() == "" {
		url := req.URL
		if url == "" {
			url = issuer.NewIssuerURL()
		}
		if err := issuer.CheckIssuerURL(url); err != nil {
			return nil, bad(err.Error())
		}
		if err := s.Store.SetIssuer(url); err != nil {
			return nil, bad(err.Error())
		}
	}
	jwk := s.Issuer.PublicKey()
	return issuerReply{s.Store.Issuer(), jwk.Kid, jwk}, nil
}

func (s *Server) register(req registerRequest) (any, *fault) {
	file, err := issuer.ReadFile(req.Dir)
	if err != nil {
		return nil, faultOf(err)
	}
	g := file.Grant(req.Grant)
	switch {
	case g == nil:
		return nil, bad("the file has no grant :" + req.Grant)
	case g.Provider != policy.Anthropic:
		return nil, bad(":" + req.Grant + " isn't an :anthropic grant, so it has no Anthropic ids to store")
	case !req.Anthropic.Complete():
		return nil, bad("register needs all four ids: federation_rule_id, organization_id, service_account_id, and workspace_id")
	}
	if err := s.Store.Register(file.App, req.Grant, store.Registration{Anthropic: *req.Anthropic}); err != nil {
		return nil, &fault{Code: issuer.Internal, Message: err.Error()}
	}
	s.logger().Info("registered", "app", file.App, "grant", req.Grant)
	return empty{}, nil
}

func (s *Server) status(req statusRequest) (any, *fault) {
	out := statusReply{Build: s.Issuer.Build(), Daemon: s.Version, Issuer: s.Store.Issuer(), Tasks: []taskReply{}}
	for _, t := range s.Issuer.Tasks() {
		out.Tasks = append(out.Tasks, taskReply{t.App, t.Task, t.Dir, t.Since.UTC().Format("2006-01-02T15:04:05Z")})
	}
	if req.Dir != "" {
		app, grants, err := s.Issuer.Readiness(req.Dir)
		if err != nil {
			return nil, faultOf(err)
		}
		out.App = app
		for _, g := range grants {
			out.Grants = append(out.Grants, describe(g.Grant, g.Problem))
		}
	}
	return out, nil
}

func (s *Server) log(req logRequest) (any, *fault) {
	limit := req.Limit
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	out := logReply{Entries: []jsontext.Value{}}
	if s.Log == nil {
		return out, nil
	}
	lines, err := s.Log.Recent(limit)
	if err != nil {
		return nil, &fault{Code: issuer.Internal, Message: err.Error()}
	}
	// A reply is one line of at most 1 MiB, so keep the newest entries
	// that fit in half of that.
	size := 0
	first := len(lines)
	for first > 0 && size+len(lines[first-1]) < maxLine/2 {
		first--
		size += len(lines[first])
	}
	for _, line := range lines[first:] {
		if v := jsontext.Value(line); v.IsValid() {
			out.Entries = append(out.Entries, v)
		}
	}
	return out, nil
}

func (s *Server) logger() *slog.Logger {
	if s.Logger == nil {
		return slog.New(slog.DiscardHandler)
	}
	return s.Logger
}

// decode reads a message into an op's own shape. A key the shape doesn't
// have, a key given twice, or a value of the wrong type makes it fail.
func decode(line []byte, into any) bool {
	return json.Unmarshal(line, into, json.RejectUnknownMembers(true)) == nil
}

var errTooLong = errors.New("line too long")

// readLine reads one message, without its line feed.
func readLine(in *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		part, err := in.ReadSlice('\n')
		line = append(line, part...)
		if len(line) > maxLine+1 {
			return nil, errTooLong
		}
		switch {
		case err == nil:
			return line[:len(line)-1], nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		default:
			return nil, err
		}
	}
}

func write(w io.Writer, r reply) bool {
	line, err := json.Marshal(r)
	if err != nil {
		line, _ = json.Marshal(reply{ID: r.ID, Error: &fault{Code: issuer.Internal, Message: "the daemon couldn't write its reply"}})
	}
	_, err = w.Write(append(line, '\n'))
	return err == nil
}
