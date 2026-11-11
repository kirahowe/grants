package gateway

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kirahowe/grants/daemon/internal/policy"
	"github.com/kirahowe/grants/daemon/internal/providers/anthropic"
)

// maxBody is the largest request body the gateway forwards, from
// doc/protocol.md section 3.8.
const maxBody = 32 << 20

// The waits in doc/protocol.md section 3.8.
const (
	defaultHeaderTimeout = 10 * time.Minute
	defaultBodyTimeout   = 5 * time.Minute
)

// Gateway checks requests and forwards them. It holds no state of its own
// beyond the transport's connections, so one Gateway can serve several
// listeners.
type Gateway struct {
	Source    Source
	Transport http.RoundTripper // nil means NewTransport(nil)
	Log       *slog.Logger      // nil means discard

	// HeaderTimeout is how long to wait for a response to start, and
	// BodyTimeout how long to wait between bytes of its body. Zero means
	// ten and five minutes.
	HeaderTimeout time.Duration
	BodyTimeout   time.Duration

	once      sync.Once
	transport http.RoundTripper
}

// NewServer returns a server for the gateway with the limits a listener
// needs. Bodies have no read or write timeout, because a response can
// stream for as long as the provider keeps sending.
func NewServer(g *Gateway) *http.Server {
	var protocols http.Protocols
	protocols.SetHTTP1(true)
	return &http.Server{
		Handler:           g,
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		// Without this, Go's server answers OPTIONS * itself with a 200.
		DisableGeneralOptionsHandler: true,
		Protocols:                    &protocols,
		ErrorLog:                     slog.NewLogLogger(g.logger().Handler(), slog.LevelWarn),
	}
}

func (g *Gateway) logger() *slog.Logger {
	if g.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return g.Log
}

func (g *Gateway) roundTripper() http.RoundTripper {
	g.once.Do(func() {
		g.transport = g.Transport
		if g.transport == nil {
			g.transport = NewTransport(nil)
		}
	})
	return g.transport
}

func (g *Gateway) headerTimeout() time.Duration {
	if g.HeaderTimeout > 0 {
		return g.HeaderTimeout
	}
	return defaultHeaderTimeout
}

func (g *Gateway) bodyTimeout() time.Duration {
	if g.BodyTimeout > 0 {
		return g.BodyTimeout
	}
	return defaultBodyTimeout
}

// The methods a rule can name, in upper case as on the wire.
var methods = map[string]bool{
	"GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "HEAD": true,
}

// Headers whose presence refuses a request, from doc/protocol.md section
// 3.6. Each one asks some server along the way to treat the request as
// something other than what the gateway checked.
var refusedHeaders = []string{"Upgrade", "Trailer", "X-Http-Method-Override", "X-Http-Method", "X-Method-Override"}

// onlyOffersHTTP2 reports whether an Upgrade header asks for nothing but
// cleartext HTTP/2. The JDK's HTTP client sends that on every request to a
// plain http URL, as an offer the server may ignore. The gateway ignores
// it: the header is never forwarded, and the answer is HTTP/1.1.
func onlyOffersHTTP2(values []string) bool {
	offered := false
	for _, v := range values {
		for _, protocol := range strings.Split(v, ",") {
			if !strings.EqualFold(strings.TrimSpace(protocol), "h2c") {
				return false
			}
			offered = true
		}
	}
	return offered
}

// call is one request as it passes through the checks. Fields fill in as
// the checks learn them, and refusals and the log report what is known.
type call struct {
	w     http.ResponseWriter
	r     *http.Request
	log   *slog.Logger
	start time.Time
	port  int
	path  string // for the log, with the token replaced
	task  *Task
	grant *policy.Grant
}

// ServeHTTP runs the checks of doc/protocol.md section 3.8 in order and
// stops at the first that fails. Go's parser has already refused what it
// refuses by the time this runs.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c := &call{w: w, r: r, log: g.logger(), start: time.Now(), port: localPort(r), path: logPath(r.RequestURI)}

	// Proxy requests come first. On a session port they will go to the
	// :egress rule instead.
	if r.Method == http.MethodConnect {
		c.refuse(codeMethodNotSupported, "grants gateway: the gateway doesn't open tunnels on this port, so it refuses CONNECT")
		return
	}
	if !strings.HasPrefix(r.RequestURI, "/") && r.RequestURI != "*" {
		c.refuse(codeBadRequestTarget, "grants gateway: the request target is a full URL. Send only the path, such as /t/<token>/<grant>/v1/messages")
		return
	}

	if !allowedHost(r.Host, c.port) {
		p := strconv.Itoa(c.port)
		c.refuse(codeBadHost, "grants gateway: the request's Host is "+strconv.Quote(r.Host)+", and the gateway accepts only 127.0.0.1:"+p+", localhost:"+p+", and [::1]:"+p)
		return
	}
	_, origin := r.Header["Origin"]
	_, fetchSite := r.Header["Sec-Fetch-Site"]
	if origin || fetchSite {
		c.refuse(codeBrowserRequest, "grants gateway: the request carries Origin or Sec-Fetch-Site, so it came from a web browser, and the gateway refuses those")
		return
	}

	if !methods[r.Method] {
		c.refuse(codeMethodNotSupported, "grants gateway: the gateway never forwards the method "+strconv.Quote(r.Method)+". It forwards GET, POST, PUT, PATCH, DELETE, and HEAD")
		return
	}

	t, why := parseTarget(r.RequestURI)
	if why != "" {
		c.refuse(codeBadRequestTarget, why)
		return
	}
	for _, h := range refusedHeaders {
		values, present := r.Header[h]
		if h == "Upgrade" && onlyOffersHTTP2(values) {
			continue
		}
		// Go's parser moves a Trailer header on a chunked request out of
		// the header and into r.Trailer.
		if present || h == "Trailer" && len(r.Trailer) > 0 {
			c.refuse(codeBadHeader, "grants gateway: the request carries the header "+h+", which the gateway refuses")
			return
		}
	}

	task := g.Source.Task(t.token)
	if task == nil {
		c.refuse(codeTaskTokenInvalid, "grants gateway: no running task holds the token in this URL. Declare the task again to get a new URL")
		return
	}
	c.task = task
	if t.segment == "" {
		g.describe(c)
		return
	}

	grant := grantFor(task, t.segment)
	if grant == nil {
		c.refuse(codeGrantNotInTask, "grants gateway: task "+task.Name+" has no grant with the segment "+t.segment)
		return
	}
	c.grant = grant

	if p := g.Source.Problem(task, grant); p != nil {
		c.refuseProblem(p)
		return
	}

	if grant.Provider == policy.Value {
		g.value(c, t)
		return
	}

	if !allowed(grant, r.Method, t.segments) {
		path := t.upstream
		if path == "" {
			path = "nothing after the grant's segment"
		}
		c.refuse(codeOperationNotAllowed, "grants gateway: task "+task.Name+" may not "+r.Method+" "+path+" on "+grant.Name)
		return
	}

	if r.ContentLength > maxBody {
		c.refuse(codeBodyTooLarge, "grants gateway: the request body is "+strconv.FormatInt(r.ContentLength, 10)+" bytes, and the gateway forwards at most 32 MiB")
		return
	}

	g.forward(c, t)
}

// localPort is the port the request arrived on, or 0 if the server didn't
// say. Port 0 matches no Host.
func localPort(r *http.Request) int {
	addr, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if addr == nil {
		return 0
	}
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return 0
	}
	return int(ap.Port())
}

func allowedHost(host string, port int) bool {
	if port == 0 {
		return false
	}
	p := ":" + strconv.Itoa(port)
	return host == "127.0.0.1"+p || host == "localhost"+p || host == "[::1]"+p
}

// target is a request target that passed doc/protocol.md section 3.4.
type target struct {
	token    string
	segment  string   // the grant's segment, or "" for the task URL
	upstream string   // the raw path after the segment, possibly ""
	segments []string // upstream's segments, as written
	query    string   // the raw query, without the ?
	hasQuery bool     // the target had a ?, even if nothing followed it
}

// parseTarget reads the raw request target. It returns the reason for a
// refusal, or "".
func parseTarget(raw string) (target, string) {
	path, query, hasQuery := strings.Cut(raw, "?")
	segments, ok := policy.SplitPath(path)
	if !ok {
		return target{}, "grants gateway: the request path has a form the gateway refuses: an empty or dot segment, an encoded slash, backslash, or percent sign, a character outside the allowed set, or text that isn't UTF-8"
	}
	if len(segments) < 2 || segments[0] != "t" {
		return target{}, "grants gateway: the request path doesn't start with /t/<token>, so it isn't a gateway URL"
	}
	if !validQuery(query) {
		return target{}, "grants gateway: the query holds a character the gateway refuses, or an encoded control character"
	}
	for _, param := range strings.Split(query, "&") {
		name, _, _ := strings.Cut(param, "=")
		// validQuery has checked every escape, so this can't fail.
		if decoded, _ := url.PathUnescape(name); decoded == "_method" {
			return target{}, "grants gateway: the query has a parameter named _method, which some frameworks read as the request's method"
		}
	}
	t := target{token: segments[1], query: query, hasQuery: hasQuery}
	if len(segments) > 2 {
		t.segment = segments[2]
		t.upstream = path[len("/t/"+t.token+"/"+t.segment):]
		t.segments = segments[3:]
	}
	return t, ""
}

// validQuery applies the query rule in doc/protocol.md section 3.4: the
// characters of a path segment plus / and ?, and no encoded control
// character.
func validQuery(q string) bool {
	for i := 0; i < len(q); i++ {
		c := q[i]
		switch {
		case c == '%':
			if i+2 >= len(q) || !isHex(q[i+1]) || !isHex(q[i+2]) {
				return false
			}
			if b := unhex(q[i+1])<<4 | unhex(q[i+2]); b < 0x20 || b == 0x7f {
				return false
			}
			i += 2
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("-._~!$&'()*+,=:@/?", c) >= 0:
		default:
			return false
		}
	}
	return true
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c >= 'a':
		return c - 'a' + 10
	case c >= 'A':
		return c - 'A' + 10
	}
	return c - '0'
}

// grantFor returns the grant the task lists under this segment, or nil.
func grantFor(t *Task, segment string) *policy.Grant {
	ft := t.File.Task(t.Name)
	if ft == nil {
		return nil
	}
	for _, name := range ft.Grants {
		if g := t.File.Grant(name); g != nil && g.Segment() == segment {
			return g
		}
	}
	return nil
}

// allowed applies :allow. An :anthropic grant has to match the built-in
// list and, when it has its own, that list too. A :wrap grant and a :value
// grant forward nothing.
func allowed(g *policy.Grant, method string, segments []string) bool {
	if len(segments) == 0 {
		return false
	}
	switch g.Provider {
	case policy.HTTP:
		return anyMatch(g.Allow, method, segments)
	case policy.Anthropic:
		return anyMatch(anthropic.Allow, method, segments) && (!g.HasAllow || anyMatch(g.Allow, method, segments))
	}
	return false
}

func anyMatch(rules []policy.Rule, method string, segments []string) bool {
	for _, r := range rules {
		if r.Matches(method, segments) {
			return true
		}
	}
	return false
}

func hostOf(g *policy.Grant) string {
	if g.Provider == policy.Anthropic {
		return anthropic.Host
	}
	return g.Host
}

// The reasons forward cancels its request to the provider.
var (
	errTaskEnded     = errors.New("the task ended")
	errHeaderTimeout = errors.New("no response in time")
	errBodyTimeout   = errors.New("no bytes of the body in time")
)

// forward sends a checked request to the grant's host and streams the
// answer back.
func (g *Gateway) forward(c *call, t target) {
	ctx, cancel := context.WithCancelCause(c.r.Context())
	defer cancel(nil)
	if done := c.task.Done; done != nil {
		go func() {
			select {
			case <-done:
				cancel(errTaskEnded)
			case <-ctx.Done():
			}
		}()
	}

	cred, p := g.Source.Credential(ctx, c.task, c.grant)
	if p != nil {
		if g.cancelled(c, ctx) {
			return
		}
		c.refuseProblem(p)
		return
	}

	host := hostOf(c.grant)
	out := &http.Request{
		Method: c.r.Method,
		// Opaque carries the path exactly as the client wrote it. The
		// transport writes it on the request line unchanged.
		URL:        &url.URL{Scheme: "https", Host: host, Opaque: t.upstream, RawQuery: t.query, ForceQuery: t.hasQuery && t.query == ""},
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     requestHeader(c.r.Header, c.task.File, cred),
		Host:       host,
	}
	body := &limitedBody{r: c.r.Body, limit: c.r.ContentLength < 0}
	if c.r.ContentLength != 0 {
		out.Body = body
		out.ContentLength = c.r.ContentLength
	}
	out = out.WithContext(ctx)

	timer := time.AfterFunc(g.headerTimeout(), func() { cancel(errHeaderTimeout) })
	resp, err := g.roundTripper().RoundTrip(out)
	timer.Stop()
	if err != nil {
		if g.cancelled(c, ctx) {
			return
		}
		switch {
		case body.over.Load():
			c.refuse(codeBodyTooLarge, "grants gateway: the request body passed 32 MiB, the most the gateway forwards, and was cut off")
		case isTLSError(err):
			c.refuse(codeUpstreamTLS, "grants gateway: the certificate of "+host+" didn't verify: "+err.Error())
		default:
			c.refuse(codeUpstreamUnreachable, "grants gateway: couldn't reach "+host+": "+err.Error())
		}
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized && c.grant.Provider == policy.Anthropic {
		g.Source.Rejected(c.task, c.grant)
	}
	if resp.StatusCode == http.StatusSwitchingProtocols {
		// The gateway refused Upgrade, so a provider that switches
		// protocols anyway is not speaking HTTP to it.
		c.refuse(codeUpstreamUnreachable, "grants gateway: "+host+" answered 101 Switching Protocols, which the gateway doesn't pass on")
		return
	}

	h := c.w.Header()
	for k, vs := range responseHeader(resp.Header) {
		h[k] = vs
	}
	c.w.WriteHeader(resp.StatusCode)
	rc := http.NewResponseController(c.w)
	// Flushing before any body is written also stops Go's server from
	// guessing a Content-Type from the body when the provider sent none.
	rc.Flush()

	wait := g.bodyTimeout()
	idle := time.AfterFunc(wait, func() { cancel(errBodyTimeout) })
	defer idle.Stop()
	buf := make([]byte, 32<<10)
	var sent int64
	for {
		n, err := resp.Body.Read(buf)
		idle.Reset(wait)
		if n > 0 {
			if _, werr := c.w.Write(buf[:n]); werr != nil {
				c.abort(resp.StatusCode, sent, "the client stopped reading", werr)
			}
			if ferr := rc.Flush(); ferr != nil {
				c.abort(resp.StatusCode, sent, "the client stopped reading", ferr)
			}
			sent += int64(n)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			why := "the response body failed"
			if cause := context.Cause(ctx); cause != nil && cause != context.Canceled {
				why = cause.Error()
			}
			c.abort(resp.StatusCode, sent, why, err)
		}
	}
	c.log.LogAttrs(context.Background(), slog.LevelInfo, "forwarded", append(c.attrs(),
		slog.Int("status", resp.StatusCode), slog.Int64("bytes", sent))...)
}

// cancelled answers a request whose context ended before the provider's
// answer started, and reports whether it did.
func (g *Gateway) cancelled(c *call, ctx context.Context) bool {
	switch {
	case c.r.Context().Err() != nil:
		c.log.LogAttrs(context.Background(), slog.LevelInfo, "client went away", c.attrs()...)
		return true
	case context.Cause(ctx) == errTaskEnded:
		c.refuse(codeTaskTokenInvalid, "grants gateway: task "+c.task.Name+" ended while this request was in flight")
		return true
	case context.Cause(ctx) == errHeaderTimeout:
		c.refuse(codeUpstreamTimeout, "grants gateway: "+hostOf(c.grant)+" sent no response within "+g.headerTimeout().String())
		return true
	}
	return false
}

// abort ends a response that has already started. Returning normally
// would end a chunked body cleanly, and the client would take a cut-off
// stream for a whole one, so it panics with http.ErrAbortHandler and the
// server drops the connection instead.
func (c *call) abort(status int, sent int64, why string, err error) {
	c.log.LogAttrs(context.Background(), slog.LevelWarn, "forward cut off", append(c.attrs(),
		slog.Int("status", status), slog.Int64("bytes", sent), slog.String("reason", why), slog.String("error", err.Error()))...)
	panic(http.ErrAbortHandler)
}

// limitedBody passes the client's body to the transport. Without a
// declared length it fails once the body passes maxBody.
type limitedBody struct {
	r     io.Reader
	limit bool
	n     int64
	over  atomic.Bool // read by the handler after the transport fails
}

var errBodyTooLarge = errors.New("grants gateway: request body over 32 MiB")

func (b *limitedBody) Read(p []byte) (int, error) {
	if b.limit && int64(len(p)) > maxBody+1-b.n {
		p = p[:maxBody+1-b.n]
	}
	n, err := b.r.Read(p)
	b.n += int64(n)
	if b.limit && b.n > maxBody {
		b.over.Store(true)
		return 0, errBodyTooLarge
	}
	return n, err
}

// Close does nothing. The server owns the client's body and closes it
// when the handler returns.
func (b *limitedBody) Close() error { return nil }

// valuePath is what follows a :value grant's segment in the one request it
// answers.
const valuePath = "/value"

// value answers a request for a :value grant, doc/protocol.md section
// 3.13. Nothing is forwarded: the gateway hands the task the secret itself,
// which is what this kind of grant is for.
func (g *Gateway) value(c *call, t target) {
	if c.r.Method != http.MethodGet || t.upstream != valuePath {
		path := t.upstream
		if path == "" {
			path = "nothing after the grant's segment"
		}
		c.refuse(codeOperationNotAllowed, "grants gateway: task "+c.task.Name+" may not "+c.r.Method+" "+path+" on "+c.grant.Name+". A :value grant answers only GET "+valuePath)
		return
	}
	value, p := g.Source.Value(c.task, c.grant)
	if p != nil {
		c.refuseProblem(p)
		return
	}
	body, err := json.Marshal(struct {
		Value string `json:"value"`
	}{value})
	if err != nil {
		c.refuse(codeInternal, "grants gateway: couldn't encode the value of "+c.grant.Name)
		return
	}
	h := c.w.Header()
	h.Set("Content-Type", "application/json")
	// The answer is a secret. Nothing between the gateway and the task
	// should keep a copy.
	h.Set("Cache-Control", "no-store")
	c.w.WriteHeader(http.StatusOK)
	c.w.Write(body)
	c.log.LogAttrs(context.Background(), slog.LevelInfo, "gave value", c.attrs()...)
}

// grantInfo is one grant in the answer to GET /t/<token>, doc/protocol.md
// section 3.3.
type grantInfo struct {
	Name    string            `json:"name"`
	Segment string            `json:"segment"`
	Kind    string            `json:"kind"`
	Host    string            `json:"host,omitempty"`
	Bound   string            `json:"bound,omitempty"`
	Headers map[string]string `json:"headers"`
	Ready   bool              `json:"ready"`
	Problem *problemInfo      `json:"problem,omitzero"`
}

type problemInfo struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// describe answers a request for the task URL itself.
func (g *Gateway) describe(c *call) {
	if c.r.Method != http.MethodGet {
		c.refuse(codeOperationNotAllowed, "grants gateway: task "+c.task.Name+" may not "+c.r.Method+" its task URL. Only GET is answered there")
		return
	}
	t := c.task
	grants := []grantInfo{}
	if ft := t.File.Task(t.Name); ft != nil {
		for _, name := range ft.Grants {
			gr := t.File.Grant(name)
			if gr == nil {
				continue
			}
			info := grantInfo{Name: gr.Name, Segment: gr.Segment(), Kind: "http", Host: hostOf(gr), Bound: gr.Bound, Headers: map[string]string{}}
			switch gr.Provider {
			case policy.Wrap:
				info.Kind = "wrap"
				info.Host = ""
			case policy.Value:
				info.Kind = "value"
				info.Host = ""
			case policy.Anthropic:
				info.Headers[anthropic.PlaceholderHeader] = Placeholder
			case policy.HTTP:
				for _, h := range gr.Attach {
					info.Headers[h.Name] = Placeholder
				}
			}
			if p := g.Source.Problem(t, gr); p != nil {
				info.Problem = &problemInfo{Code: p.Code, Message: p.Message}
			} else {
				info.Ready = true
			}
			grants = append(grants, info)
		}
	}
	body, err := json.Marshal(struct {
		App    string      `json:"app"`
		Task   string      `json:"task"`
		Grants []grantInfo `json:"grants"`
	}{t.App, t.Name, grants}, json.Deterministic(true), jsontext.AllowInvalidUTF8(true))
	if err != nil {
		c.refuse(codeInternal, "grants gateway: couldn't encode the task's description: "+err.Error())
		return
	}
	c.w.Header().Set("Content-Type", "application/json")
	c.w.WriteHeader(http.StatusOK)
	c.w.Write(body)
	c.log.LogAttrs(context.Background(), slog.LevelInfo, "described task", c.attrs()...)
}

// logPath is the request's path for the log. The segment after /t/ is
// replaced, and so is anything else shaped like a token, for a client that
// put its token in the wrong place. The query is left out. A target that
// isn't a path isn't logged at all.
func logPath(raw string) string {
	path, _, _ := strings.Cut(raw, "?")
	if !strings.HasPrefix(path, "/") {
		if path == "*" {
			return "*"
		}
		return "(not a path)"
	}
	if rest, ok := strings.CutPrefix(path, "/t/"); ok {
		_, after, more := strings.Cut(rest, "/")
		path = "/t/" + tokenMarker
		if more {
			path += "/" + after
		}
	}
	return tokenShape.ReplaceAllString(path, tokenMarker)
}

const tokenMarker = "{token}"

// tokenShape is the token format of doc/protocol.md section 3.2, in either
// case.
var tokenShape = regexp.MustCompile(`(?i)gt1[a-z2-7]{52}`)

func (c *call) attrs() []slog.Attr {
	a := []slog.Attr{
		slog.Int("port", c.port),
		slog.String("method", c.r.Method),
		slog.String("path", c.path),
		slog.Duration("elapsed", time.Since(c.start)),
	}
	if c.task != nil {
		a = append(a, slog.String("app", c.task.App), slog.String("task", c.task.Name))
	}
	if c.grant != nil {
		a = append(a, slog.String("grant", c.grant.Name))
	}
	return a
}
