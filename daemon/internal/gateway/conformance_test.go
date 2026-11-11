package gateway

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json/v2"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kirahowe/grants/daemon/internal/policy"
)

// The fixtures are the gateway cases from doc/vectors.md.
// conformance/README.md describes their format.
const fixtures = "../../../conformance/gateway"

type manifest struct {
	Setup setup         `json:"setup"`
	Cases []gatewayCase `json:"cases"`
}

type setup struct {
	File        string                       `json:"file"`
	App         string                       `json:"app"`
	Task        string                       `json:"task"`
	Token       string                       `json:"token"`
	BadToken    string                       `json:"bad_token"`
	Grant       string                       `json:"grant"`
	Segment     string                       `json:"segment"`
	Host        string                       `json:"host"`
	Rules       [][2]string                  `json:"rules"`
	Credentials map[string]map[string]string `json:"credentials"`
}

type gatewayCase struct {
	ID           string   `json:"id"`
	Note         string   `json:"note"`
	Line         string   `json:"line"`
	Headers      []string `json:"headers"`
	Body         string   `json:"body"`
	NoHost       bool     `json:"no_host"`
	WaitContinue bool     `json:"wait_continue"`
	Problem      string   `json:"problem"`
	Respond      *respond `json:"respond"`
	Expect       expect   `json:"expect"`
}

// respond is what the upstream answers. Without one it answers 200 with
// the body "ok".
type respond struct {
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
	Events  []string          `json:"events"`
}

type expect struct {
	Status   int               `json:"status"`
	Code     string            `json:"code"`
	Parser   bool              `json:"parser"`
	Task     string            `json:"task"`
	Grant    string            `json:"grant"`
	Continue bool              `json:"continue"`
	Upstream *upstreamExpect   `json:"upstream"`
	Headers  map[string]string `json:"headers"`
	Absent   []string          `json:"absent"`
	Body     *string           `json:"body"`
}

type upstreamExpect struct {
	Method        string            `json:"method"`
	Target        string            `json:"target"`
	Headers       map[string]string `json:"headers"`
	Absent        []string          `json:"absent"`
	Body          *string           `json:"body"`
	ContentLength *int64            `json:"content_length"`
}

func loadManifest(t *testing.T) manifest {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(fixtures, "cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m manifest
	if err := json.Unmarshal(data, &m, json.RejectUnknownMembers(true)); err != nil {
		t.Fatal(err)
	}
	return m
}

func loadFile(t *testing.T, s setup) *policy.File {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(fixtures, s.File))
	if err != nil {
		t.Fatal(err)
	}
	f, err := policy.Read(data)
	if err != nil {
		t.Fatalf("%s: %v", s.File, err)
	}
	return f
}

// TestConformanceSetup checks that grants.edn says what the setup states,
// so the fixture file and the data beside it can't drift apart.
func TestConformanceSetup(t *testing.T) {
	m := loadManifest(t)
	s := m.Setup
	f := loadFile(t, s)
	if f.App != s.App {
		t.Errorf("app %q, setup says %q", f.App, s.App)
	}
	task := f.Task(s.Task)
	if task == nil {
		t.Fatalf("no task %s", s.Task)
	}
	if !regexp.MustCompile(`^gt1[a-z2-7]{52}$`).MatchString(s.Token) || !regexp.MustCompile(`^gt1[a-z2-7]{52}$`).MatchString(s.BadToken) || s.Token == s.BadToken {
		t.Errorf("tokens %q and %q aren't two different tokens in the real format", s.Token, s.BadToken)
	}
	for name := range s.Credentials {
		g := f.Grant(name)
		if g == nil || !task.Lists(name) {
			t.Fatalf("setup has a credential for %s, which task %s doesn't list", name, s.Task)
		}
		if g.Host != s.Host {
			t.Errorf("%s has host %s, setup says %s", name, g.Host, s.Host)
		}
		var rules [][2]string
		for _, r := range g.Allow {
			rules = append(rules, [2]string{r.Method, r.Pattern})
		}
		if !slices.Equal(rules, s.Rules) {
			t.Errorf("%s has rules %v, setup says %v", name, rules, s.Rules)
		}
		if len(s.Credentials[name]) != 1 || len(g.Attach) != 1 || s.Credentials[name][g.Attach[0].Name] == "" {
			t.Errorf("the credential for %s should be its one :attach header", name)
		}
	}
	if g := f.Grant(s.Grant); g == nil || g.Segment() != s.Segment {
		t.Errorf("grant %s should have segment %s", s.Grant, s.Segment)
	}
}

// TestConformanceComplete fails when a row of vectors.md has no case.
func TestConformanceComplete(t *testing.T) {
	have := map[string]bool{}
	for _, c := range loadManifest(t).Cases {
		have[c.ID] = true
	}
	var want []string
	for i := 1; i <= 41; i++ {
		want = append(want, "G"+strconv.Itoa(i))
	}
	for i := 1; i <= 4; i++ {
		want = append(want, "O"+strconv.Itoa(i))
	}
	for i := 1; i <= 27; i++ {
		want = append(want, "H"+strconv.Itoa(i))
	}
	for _, id := range want {
		if !have[id] {
			t.Errorf("cases.json has no case %s", id)
		}
		delete(have, id)
	}
	for id := range have {
		t.Errorf("cases.json has case %s, which isn't a row of vectors.md", id)
	}
}

func TestConformance(t *testing.T) {
	m := loadManifest(t)
	for i, c := range m.Cases {
		t.Run(fmt.Sprintf("%s#%d", c.ID, i), func(t *testing.T) {
			runCase(t, m.Setup, c)
		})
	}
}

// fakeSource is a Source with a fixed set of tasks. Tests fill it in
// before any request arrives and read its counters afterwards.
type fakeSource struct {
	tasks        map[string]*Task       // by token
	problems     map[string]*Problem    // by grant name
	credentials  map[string]http.Header // by grant name
	credProblem  *Problem
	credWait     func(ctx context.Context) // runs inside Credential, when set
	values       map[string]string         // by grant name
	valueProblem *Problem

	mu       sync.Mutex
	rejected []string
}

func (s *fakeSource) Task(token string) *Task { return s.tasks[token] }

func (s *fakeSource) Problem(t *Task, g *policy.Grant) *Problem { return s.problems[g.Name] }

func (s *fakeSource) Credential(ctx context.Context, t *Task, g *policy.Grant) (http.Header, *Problem) {
	if s.credWait != nil {
		s.credWait(ctx)
	}
	if s.credProblem != nil {
		return nil, s.credProblem
	}
	return s.credentials[g.Name].Clone(), nil
}

func (s *fakeSource) Value(t *Task, g *policy.Grant) (string, *Problem) {
	if s.valueProblem != nil {
		return "", s.valueProblem
	}
	return s.values[g.Name], nil
}

func (s *fakeSource) Rejected(t *Task, g *policy.Grant) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rejected = append(s.rejected, g.Name)
}

func (s *fakeSource) rejectedGrants() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.rejected)
}

// standardSource is the fake for the setup in cases.json.
func standardSource(t *testing.T, s setup) *fakeSource {
	src := &fakeSource{
		tasks:       map[string]*Task{s.Token: {App: s.App, Name: s.Task, File: loadFile(t, s)}},
		problems:    map[string]*Problem{},
		credentials: map[string]http.Header{},
	}
	for grant, headers := range s.Credentials {
		h := http.Header{}
		for k, v := range headers {
			h.Set(k, v)
		}
		src.credentials[grant] = h
	}
	return src
}

// received is one request as the upstream saw it.
type received struct {
	method, target, host string
	header               http.Header
	body                 []byte
	contentLength        int64
	err                  error // from reading the body
}

// upstream is a TLS server standing in for a provider.
type upstream struct {
	srv *httptest.Server

	mu   sync.Mutex
	got  []received
	errs []string
}

// newUpstream starts a provider. answer writes its response, and nil
// means 200 with the body "ok".
func newUpstream(t *testing.T, answer http.HandlerFunc) *upstream {
	u := &upstream{}
	u.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		u.mu.Lock()
		u.got = append(u.got, received{
			method: r.Method, target: r.RequestURI, host: r.Host, header: r.Header.Clone(),
			body: body, contentLength: r.ContentLength, err: err,
		})
		u.mu.Unlock()
		if answer == nil {
			w.Header().Set("Content-Type", "text/plain")
			io.WriteString(w, "ok")
			return
		}
		answer(w, r)
	}))
	// S10 makes the server log failed handshakes, which are expected.
	u.srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	u.srv.StartTLS()
	t.Cleanup(u.srv.Close)
	return u
}

func (u *upstream) requests() []received {
	u.mu.Lock()
	defer u.mu.Unlock()
	return slices.Clone(u.got)
}

func (u *upstream) fail(format string, args ...any) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.errs = append(u.errs, fmt.Sprintf(format, args...))
}

func (u *upstream) failures() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return slices.Clone(u.errs)
}

// testTransport is the real transport, dialing the test's upstream and
// trusting its certificate. The certificate covers *.example.com, so the
// grant's host still verifies.
func testTransport(u *upstream) *http.Transport {
	addr := u.srv.Listener.Addr().String()
	tr := newTransport(func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	})
	pool := x509.NewCertPool()
	pool.AddCert(u.srv.Certificate())
	tr.TLSClientConfig.RootCAs = pool
	return tr
}

// logBuffer collects the gateway's log for a test.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// serve starts the gateway on a real listener and returns its port, and a
// function that waits for every handler to finish and stops the server.
// The test's cleanup stops it too.
func serve(t *testing.T, g *Gateway) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(g)
	go srv.Serve(ln)
	var once sync.Once
	stop := func() {
		once.Do(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := srv.Shutdown(ctx); err != nil {
				t.Errorf("stopping the gateway: %v", err)
				srv.Close()
			}
			if tr, ok := g.Transport.(*http.Transport); ok {
				tr.CloseIdleConnections()
			}
		})
	}
	t.Cleanup(stop)
	return ln.Addr().(*net.TCPAddr).Port, stop
}

// exchange is what the client saw.
type exchange struct {
	method      string
	sawContinue bool
	resp        *http.Response
	body        []byte
	bodyErr     error
}

// send writes raw bytes to the gateway and reads the answer. When
// waitContinue is set the body goes only after a 100 Continue. afterHead,
// when set, runs once the response's header has arrived, and returns the
// part of the body it read.
func send(t *testing.T, port int, method, head, body string, waitContinue bool, afterHead func(*http.Response) []byte) exchange {
	t.Helper()
	conn, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := io.WriteString(conn, head); err != nil {
		t.Fatal(err)
	}
	if !waitContinue && body != "" {
		if _, err := io.WriteString(conn, body); err != nil {
			t.Fatal(err)
		}
	}
	ex := exchange{method: strings.ToUpper(method)}
	br := bufio.NewReader(conn)
	for {
		resp, err := http.ReadResponse(br, &http.Request{Method: strings.ToUpper(method)})
		if err != nil {
			t.Fatalf("reading the response: %v", err)
		}
		if resp.StatusCode == http.StatusContinue {
			ex.sawContinue = true
			if waitContinue {
				if _, err := io.WriteString(conn, body); err != nil {
					t.Fatal(err)
				}
			}
			continue
		}
		ex.resp = resp
		break
	}
	var early []byte
	if afterHead != nil {
		early = afterHead(ex.resp)
	}
	rest, err := io.ReadAll(ex.resp.Body)
	ex.body, ex.bodyErr = append(early, rest...), err
	return ex
}

// The codes doc/protocol.md section 3.9 marks as not to be retried. It is
// written out here, apart from the package's table, so the two are checked
// against each other.
var noRetry = map[string]bool{
	"bad_request_target": true, "bad_header": true, "task_token_invalid": true, "grant_not_in_task": true,
	"operation_not_allowed": true, "bad_host": true, "browser_request": true, "egress_not_allowed": true,
	"method_not_supported": true, "not_sealed": true, "binding_mismatch": true, "not_registered": true,
	"unsupported": true, "body_too_large": true, "exchange_refused": true, "upstream_tls": true,
}

func expand(s string, st setup, port int) string {
	other := 9999
	if port == other {
		other = 9998
	}
	return strings.NewReplacer(
		"{P}", "/t/"+st.Token+"/"+st.Segment,
		"{TOK}", st.Token,
		"{BAD}", st.BadToken,
		"{PORT}", strconv.Itoa(port),
		"{OTHER}", strconv.Itoa(other),
	).Replace(s)
}

func runCase(t *testing.T, st setup, c gatewayCase) {
	src := standardSource(t, st)
	if c.Problem != "" {
		for _, g := range src.tasks[st.Token].File.Grants {
			src.problems[g.Name] = &Problem{Code: c.Problem, Message: "no value sealed for :" + g.Name + " on this machine. Run: grants seal :" + g.Name}
		}
	}

	var seen []chan struct{}
	var u *upstream
	var answer http.HandlerFunc
	if r := c.Respond; r != nil {
		for range r.Events {
			seen = append(seen, make(chan struct{}))
		}
		answer = func(w http.ResponseWriter, _ *http.Request) {
			if _, ok := r.Headers["Content-Type"]; !ok {
				// Stops this server guessing a type, so the response
				// really has none.
				w.Header()["Content-Type"] = nil
			}
			for k, v := range r.Headers {
				w.Header().Set(k, v)
			}
			w.WriteHeader(r.Status)
			io.WriteString(w, r.Body)
			for i, ev := range r.Events {
				io.WriteString(w, ev)
				http.NewResponseController(w).Flush()
				if i == len(r.Events)-1 {
					break
				}
				select {
				case <-seen[i]:
				case <-time.After(5 * time.Second):
					u.fail("the client hadn't seen event %d after 5s, so the gateway didn't flush it", i)
					return
				}
			}
		}
	}
	u = newUpstream(t, answer)

	logs := &logBuffer{}
	port, stop := serve(t, &Gateway{Source: src, Transport: testTransport(u), Log: slog.New(slog.NewJSONHandler(logs, nil))})

	line := expand(c.Line, st, port)
	lines := []string{line}
	hasHost := false
	for _, h := range c.Headers {
		lines = append(lines, expand(h, st, port))
		hasHost = hasHost || strings.HasPrefix(strings.ToLower(h), "host:")
	}
	if !hasHost && !c.NoHost {
		lines = append(lines, "Host: 127.0.0.1:"+strconv.Itoa(port))
	}
	head := strings.Join(lines, "\r\n") + "\r\n\r\n"
	method, _, _ := strings.Cut(line, " ")

	var afterHead func(*http.Response) []byte
	if c.Respond != nil && len(c.Respond.Events) > 1 {
		afterHead = func(resp *http.Response) []byte {
			var read []byte
			for i, ev := range c.Respond.Events[:len(c.Respond.Events)-1] {
				buf := make([]byte, len(ev))
				if _, err := io.ReadFull(resp.Body, buf); err != nil {
					t.Fatalf("reading event %d: %v", i, err)
				}
				if string(buf) != ev {
					t.Errorf("event %d: got %q, want %q", i, buf, ev)
				}
				read = append(read, buf...)
				close(seen[i])
			}
			return read
		}
	}
	ex := send(t, port, method, head, c.Body, c.WaitContinue, afterHead)
	e := c.Expect
	resp := ex.resp

	if resp.StatusCode != e.Status {
		t.Errorf("status %d, want %d. Body: %s", resp.StatusCode, e.Status, ex.body)
	}
	if ex.sawContinue != e.Continue {
		t.Errorf("100 Continue on the wire: %v, want %v", ex.sawContinue, e.Continue)
	}
	for name, want := range e.Headers {
		if got := resp.Header.Values(name); len(got) != 1 || got[0] != want {
			t.Errorf("client header %s: %q, want %q", name, got, want)
		}
	}
	for _, name := range e.Absent {
		if got := resp.Header.Values(name); len(got) > 0 {
			t.Errorf("client header %s: %q, want none", name, got)
		}
	}
	if e.Body != nil && string(ex.body) != *e.Body {
		t.Errorf("client body %q, want %q", ex.body, *e.Body)
	}
	for _, f := range u.failures() {
		t.Error(f)
	}

	got := u.requests()
	switch {
	case e.Parser:
		if code := resp.Header.Get("Grants-Error"); code != "" {
			t.Errorf("Grants-Error %s, want the parser's bare answer", code)
		}
		if len(got) != 0 {
			t.Errorf("the upstream got %d requests, want none", len(got))
		}
	case e.Upstream == nil:
		checkRefusal(t, ex, e)
		if len(got) != 0 {
			t.Errorf("the upstream got %d requests, want none", len(got))
		}
	default:
		if ex.bodyErr != nil {
			t.Errorf("reading the client's body: %v", ex.bodyErr)
		}
		if code := resp.Header.Get("Grants-Error"); code != "" {
			t.Errorf("Grants-Error %s on a forwarded request", code)
		}
		if len(got) != 1 {
			t.Fatalf("the upstream got %d requests, want 1", len(got))
		}
		sentUA := slices.ContainsFunc(c.Headers, func(h string) bool { return strings.HasPrefix(strings.ToLower(h), "user-agent:") })
		checkUpstream(t, st, src, line, sentUA, got[0], *e.Upstream)
	}

	stop()
	log := logs.String()
	secrets := []string{st.Token, st.BadToken}
	for _, h := range st.Credentials {
		for _, v := range h {
			secrets = append(secrets, v)
		}
	}
	for _, s := range secrets {
		if strings.Contains(log, s) {
			t.Errorf("the log holds %q:\n%s", s, log)
		}
	}
	if !e.Parser && !strings.Contains(log, `"msg":"refused"`) && !strings.Contains(log, `"msg":"forwarded"`) {
		t.Errorf("the log has no entry for the request:\n%s", log)
	}
}

func checkRefusal(t *testing.T, ex exchange, e expect) {
	t.Helper()
	h := ex.resp.Header
	if got := h.Get("Grants-Error"); got != e.Code {
		t.Errorf("Grants-Error %q, want %q", got, e.Code)
	}
	if got := h.Values("Content-Type"); len(got) != 1 || got[0] != "application/json" {
		t.Errorf("Content-Type %q, want application/json", got)
	}
	wantRetry := []string(nil)
	if noRetry[e.Code] {
		wantRetry = []string{"false"}
	}
	if got := h.Values("X-Should-Retry"); !slices.Equal(got, wantRetry) {
		t.Errorf("x-should-retry %q, want %q", got, wantRetry)
	}
	if ex.method == http.MethodHead {
		if len(ex.body) != 0 {
			t.Errorf("a refusal of HEAD has the body %q", ex.body)
		}
		return
	}
	var body struct {
		Type  string `json:"type"`
		Error struct {
			Type    string `json:"type"`
			Code    string `json:"code"`
			Message string `json:"message"`
			Task    string `json:"task"`
			Grant   string `json:"grant"`
		} `json:"error"`
	}
	if err := json.Unmarshal(ex.body, &body, json.RejectUnknownMembers(true)); err != nil {
		t.Fatalf("body %s: %v", ex.body, err)
	}
	d := body.Error
	if body.Type != "error" || d.Type != "grants_gateway" || d.Code != e.Code {
		t.Errorf("body %s, want type error, grants_gateway, code %s", ex.body, e.Code)
	}
	if !strings.HasPrefix(d.Message, "grants gateway: ") {
		t.Errorf("message %q doesn't start with grants gateway:", d.Message)
	}
	if d.Task != e.Task || d.Grant != e.Grant {
		t.Errorf("task %q and grant %q, want %q and %q", d.Task, d.Grant, e.Task, e.Grant)
	}
	// An empty task or grant has to be left out, not sent as "".
	if e.Task == "" && bytes.Contains(ex.body, []byte(`"task"`)) || e.Grant == "" && bytes.Contains(ex.body, []byte(`"grant"`)) {
		t.Errorf("body %s names a task or grant that isn't known yet", ex.body)
	}
}

func checkUpstream(t *testing.T, st setup, src *fakeSource, line string, sentUA bool, got received, want upstreamExpect) {
	t.Helper()
	if got.err != nil {
		t.Errorf("the upstream couldn't read the body: %v", got.err)
	}
	if got.method != want.Method {
		t.Errorf("upstream method %q, want %q", got.method, want.Method)
	}
	if got.target != want.Target {
		t.Errorf("upstream target %q, want %q", got.target, want.Target)
	}
	if got.host != st.Host {
		t.Errorf("upstream Host %q, want %q", got.host, st.Host)
	}
	for name, v := range want.Headers {
		if strings.EqualFold(name, "host") {
			if got.host != v {
				t.Errorf("upstream Host %q, want %q", got.host, v)
			}
			continue
		}
		if vs := got.header.Values(name); len(vs) != 1 || vs[0] != v {
			t.Errorf("upstream header %s: %q, want %q", name, vs, v)
		}
	}
	for _, name := range want.Absent {
		if vs := got.header.Values(name); len(vs) > 0 {
			t.Errorf("upstream header %s: %q, want none", name, vs)
		}
	}
	if want.Body != nil && string(got.body) != *want.Body {
		t.Errorf("upstream body %q, want %q", got.body, *want.Body)
	}
	if want.ContentLength != nil && got.contentLength != *want.ContentLength {
		t.Errorf("upstream content length %d, want %d", got.contentLength, *want.ContentLength)
	}
	if vs := got.header.Values("User-Agent"); len(vs) > 0 && !sentUA {
		t.Errorf("upstream User-Agent %q, and the client sent none", vs)
	}

	// Every forwarded request carries its grant's credential, once.
	target := strings.Fields(line)[1]
	parts := strings.Split(target, "/")
	file := src.tasks[st.Token].File
	var grant *policy.Grant
	for _, g := range file.Grants {
		if len(parts) > 3 && g.Segment() == parts[3] {
			grant = g
		}
	}
	if grant == nil {
		t.Fatalf("no grant for the target %s", target)
	}
	for name, v := range st.Credentials[grant.Name] {
		if vs := got.header.Values(name); len(vs) != 1 || vs[0] != v {
			t.Errorf("upstream credential %s: %q, want %q", name, vs, v)
		}
	}
}
