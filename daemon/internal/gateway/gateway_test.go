package gateway

import (
	"bufio"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kirahowe/grants/daemon/internal/policy"
	"github.com/kirahowe/grants/daemon/internal/providers/anthropic"
)

const testToken = "gt1abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrst"

// otherFile has a grant of each provider, and a grant the task doesn't list.
const otherFile = `{:app "finance-aggregator"
 :grants
 {:plaid/sandbox    {:provider :http
                     :host     "sandbox.plaid.com"
                     :bound    :test
                     :attach   {"PLAID-CLIENT-ID" :client-id
                                "PLAID-SECRET"    :secret}
                     :allow    [[:post "/link/token/create"]]}
  :llm/claude       {:provider :anthropic}
  :llm/narrow       {:provider :anthropic
                     :allow    [[:post "/v1/messages"]
                                [:post "/v1/other"]]}
  :connections/live {:provider :wrap
                     :bound    :live}
  :unlisted/grant   {:provider :anthropic}}
 :tasks
 {:dev   {:grants [:plaid/sandbox :llm/claude :connections/live :llm/narrow]}
  :other {:grants [:unlisted/grant]}}}`

func readFile(t *testing.T, text string) *policy.File {
	t.Helper()
	f, err := policy.Read([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// otherSource is a fake for otherFile's task :dev.
func otherSource(t *testing.T) *fakeSource {
	return &fakeSource{
		tasks: map[string]*Task{testToken: {App: "finance-aggregator", Name: "dev", File: readFile(t, otherFile)}},
		problems: map[string]*Problem{"plaid/sandbox": {Code: NotSealed,
			Message: "no value sealed for :plaid/sandbox on this machine. Run: grants seal :plaid/sandbox"}},
		credentials: map[string]http.Header{
			"llm/claude": {"X-Api-Key": {"claude-credential"}},
			"llm/narrow": {"X-Api-Key": {"narrow-credential"}},
		},
	}
}

// request sends a request with a correct Host and returns what came back.
func request(t *testing.T, port int, method, target string, headers ...string) exchange {
	t.Helper()
	lines := append([]string{method + " " + target + " HTTP/1.1", "Host: 127.0.0.1:" + strconv.Itoa(port)}, headers...)
	return send(t, port, method, strings.Join(lines, "\r\n")+"\r\n\r\n", "", false, nil)
}

func wantRefusal(t *testing.T, ex exchange, status int, code string) {
	t.Helper()
	if ex.resp.StatusCode != status || ex.resp.Header.Get("Grants-Error") != code {
		t.Errorf("got %d %q (%s), want %d %s", ex.resp.StatusCode, ex.resp.Header.Get("Grants-Error"), ex.body, status, code)
	}
}

// The extra cases run through the fixture runner. They aren't rows of
// vectors.md, so they live here and not in cases.json.
const extraCases = `[
 {"id": "empty query", "line": "POST {P}/v1/messages? HTTP/1.1",
  "expect": {"status": 200, "upstream": {"method": "POST", "target": "/v1/messages?"}}},
 {"id": "query with every allowed character", "line": "GET {P}/v1/models/x?a=-._~!$&'()*+,=:@/?%41 HTTP/1.1",
  "expect": {"status": 200, "upstream": {"method": "GET", "target": "/v1/models/x?a=-._~!$&'()*+,=:@/?%41"}}},
 {"id": "encoded _method", "line": "POST {P}/v1/messages?%5Fmethod=DELETE HTTP/1.1",
  "expect": {"status": 400, "code": "bad_request_target"}},
 {"id": "_method later, with no value", "line": "POST {P}/v1/messages?a=1&_method HTTP/1.1",
  "expect": {"status": 400, "code": "bad_request_target"}},
 {"id": "_method as a value", "line": "POST {P}/v1/messages?x=_method HTTP/1.1",
  "expect": {"status": 200, "upstream": {"method": "POST", "target": "/v1/messages?x=_method"}}},
 {"id": "_method with a suffix", "line": "POST {P}/v1/messages?_methods=1 HTTP/1.1",
  "expect": {"status": 200, "upstream": {"method": "POST", "target": "/v1/messages?_methods=1"}}},
 {"id": "bad escape in the query", "line": "GET {P}/v1/models/x?a=%zz HTTP/1.1",
  "expect": {"status": 400, "code": "bad_request_target"}},
 {"id": "short escape at the end of the query", "line": "GET {P}/v1/models/x?a=%4 HTTP/1.1",
  "expect": {"status": 400, "code": "bad_request_target"}},
 {"id": "encoded DEL in the query", "line": "GET {P}/v1/models/x?a=%7f HTTP/1.1",
  "expect": {"status": 400, "code": "bad_request_target"}},
 {"id": "semicolon in the query", "line": "GET {P}/v1/models/x?a=1;b=2 HTTP/1.1",
  "expect": {"status": 400, "code": "bad_request_target"}},
 {"id": "fragment after the query", "line": "GET {P}/v1/models/x?a=1#f HTTP/1.1",
  "expect": {"status": 400, "code": "bad_request_target"}},
 {"id": "path outside /t", "line": "GET /v1/models/x HTTP/1.1",
  "expect": {"status": 400, "code": "bad_request_target"}},
 {"id": "only /t", "line": "GET /t HTTP/1.1",
  "expect": {"status": 400, "code": "bad_request_target"}},
 {"id": "asterisk target", "line": "GET * HTTP/1.1",
  "expect": {"status": 400, "code": "bad_request_target"}},
 {"id": "OPTIONS asterisk", "line": "OPTIONS * HTTP/1.1",
  "expect": {"status": 405, "code": "method_not_supported"}},
 {"id": "CONNECT before the Host check", "line": "CONNECT api.example.com:443 HTTP/1.1", "headers": ["Host: evil.example"],
  "expect": {"status": 405, "code": "method_not_supported"}},
 {"id": "Host [::1]", "line": "GET {P}/v1/models/x HTTP/1.1", "headers": ["Host: [::1]:{PORT}"],
  "expect": {"status": 200, "upstream": {"method": "GET", "target": "/v1/models/x"}}},
 {"id": "Host in upper case", "line": "GET {P}/v1/models/x HTTP/1.1", "headers": ["Host: LOCALHOST:{PORT}"],
  "expect": {"status": 403, "code": "bad_host"}},
 {"id": "Host without a port", "line": "GET {P}/v1/models/x HTTP/1.1", "headers": ["Host: 127.0.0.1"],
  "expect": {"status": 403, "code": "bad_host"}},
 {"id": "empty Host", "line": "GET {P}/v1/models/x HTTP/1.1", "headers": ["Host:"],
  "expect": {"status": 403, "code": "bad_host"}},
 {"id": "empty Origin", "line": "GET {P}/v1/models/x HTTP/1.1", "headers": ["Origin:"],
  "expect": {"status": 403, "code": "browser_request"}},
 {"id": "empty Sec-Fetch-Site", "line": "GET {P}/v1/models/x HTTP/1.1", "headers": ["Sec-Fetch-Site:"],
  "expect": {"status": 403, "code": "browser_request"}},
 {"id": "a User-Agent the client sent passes", "line": "GET {P}/v1/models/x HTTP/1.1", "headers": ["User-Agent: test-client/2"],
  "expect": {"status": 200, "upstream": {"method": "GET", "target": "/v1/models/x", "headers": {"user-agent": "test-client/2"}}}},
 {"id": "Sec-Fetch-Site none", "line": "GET {P}/v1/models/x HTTP/1.1", "headers": ["Sec-Fetch-Site: none"],
  "expect": {"status": 403, "code": "browser_request"}},
 {"id": "Trailer without a chunked body", "line": "GET {P}/v1/models/x HTTP/1.1", "headers": ["Trailer: Authorization"],
  "expect": {"status": 400, "code": "bad_header"}},
 {"id": "X-HTTP-Method", "line": "GET {P}/v1/models/x HTTP/1.1", "headers": ["X-HTTP-Method: DELETE"],
  "expect": {"status": 400, "code": "bad_header"}},
 {"id": "X-Method-Override", "line": "GET {P}/v1/models/x HTTP/1.1", "headers": ["x-method-override: DELETE"],
  "expect": {"status": 400, "code": "bad_header"}},
 {"id": "bad header before bad token", "line": "GET /t/{BAD}/g/v1/models/x HTTP/1.1", "headers": ["Upgrade: websocket"],
  "expect": {"status": 400, "code": "bad_header"}},
 {"id": "an offer of HTTP/2 beside another protocol", "line": "GET {P}/v1/models/x HTTP/1.1", "headers": ["Upgrade: h2c, websocket"],
  "expect": {"status": 400, "code": "bad_header"}},
 {"id": "an offer of HTTP/2 in a second Upgrade header", "line": "GET {P}/v1/models/x HTTP/1.1", "headers": ["Upgrade: h2c", "Upgrade: websocket"],
  "expect": {"status": 400, "code": "bad_header"}},
 {"id": "an empty Upgrade", "line": "GET {P}/v1/models/x HTTP/1.1", "headers": ["Upgrade:"],
  "expect": {"status": 400, "code": "bad_header"}},
 {"id": "an offer of HTTP/2 with no Connection header", "line": "GET {P}/v1/models/x HTTP/1.1", "headers": ["Upgrade: H2C", "HTTP2-Settings: AAMAAABkAAQBAAAAAAIAAAAA"],
  "expect": {"status": 200, "upstream": {"method": "GET", "target": "/v1/models/x", "absent": ["upgrade", "http2-settings"]}}},
 {"id": "Connection names the credential", "line": "GET {P}/v1/models/x HTTP/1.1", "headers": ["Connection: x-api-key"],
  "expect": {"status": 200, "upstream": {"method": "GET", "target": "/v1/models/x", "headers": {"x-api-key": "test-credential-g"}}}},
 {"id": "Connection names another header", "line": "GET {P}/v1/models/x HTTP/1.1", "headers": ["Connection: x-drop", "X-Drop: 1", "X-Keep: 2"],
  "expect": {"status": 200, "upstream": {"method": "GET", "target": "/v1/models/x", "headers": {"x-keep": "2"}, "absent": ["x-drop"]}}},
 {"id": "every removed header", "line": "GET {P}/v1/models/x HTTP/1.1",
  "headers": ["Proxy-Authorization: Basic eA==", "Api-Key: x", "X-Real-IP: 192.0.2.1", "Via: 1.1 proxy", "X-Forwarded-Host: evil.example",
              "Grants-Error: forged", "PLAID-CLIENT-ID: x", "Keep-Alive: timeout=5", "Proxy-Connection: keep-alive", "TE: trailers",
              "Anthropic-Version: 2023-06-01"],
  "expect": {"status": 200, "upstream": {"method": "GET", "target": "/v1/models/x",
             "headers": {"anthropic-version": "2023-06-01"},
             "absent": ["proxy-authorization", "api-key", "x-real-ip", "via", "x-forwarded-host", "grants-error", "plaid-client-id",
                        "keep-alive", "proxy-connection", "te"]}}},
 {"id": "a response with no Content-Type gets none", "line": "GET {P}/v1/models/x HTTP/1.1",
  "respond": {"status": 200, "body": "<html><body>x</body></html>"},
  "expect": {"status": 200, "upstream": {"method": "GET", "target": "/v1/models/x"},
             "absent": ["content-type"], "body": "<html><body>x</body></html>"}},
 {"id": "a provider's own error passes through", "line": "GET {P}/v1/models/x HTTP/1.1",
  "respond": {"status": 429, "headers": {"Retry-After": "1", "Content-Type": "application/json"}, "body": "{\"type\":\"error\"}"},
  "expect": {"status": 429, "upstream": {"method": "GET", "target": "/v1/models/x"},
             "headers": {"retry-after": "1"}, "absent": ["grants-error", "x-should-retry"], "body": "{\"type\":\"error\"}"}},
 {"id": "a segment that isn't a grant's", "line": "GET /t/{TOK}/G/v1/models/x HTTP/1.1",
  "expect": {"status": 403, "code": "grant_not_in_task", "task": "agent"}},
 {"id": "PUT matches no rule", "line": "PUT {P}/v1/messages HTTP/1.1",
  "expect": {"status": 403, "code": "operation_not_allowed", "task": "agent", "grant": "g"}},
 {"id": "declared length of exactly 32 MiB is checked no further", "line": "POST {P}/v1/other HTTP/1.1", "headers": ["Content-Length: 33554432"],
  "expect": {"status": 403, "code": "operation_not_allowed", "task": "agent", "grant": "g"}}
]`

func TestExtraCases(t *testing.T) {
	m := loadManifest(t)
	var cases []gatewayCase
	if err := json.Unmarshal([]byte(extraCases), &cases, json.RejectUnknownMembers(true)); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		t.Run(c.ID, func(t *testing.T) { runCase(t, m.Setup, c) })
	}
}

func TestRequestHeader(t *testing.T) {
	file := readFile(t, otherFile)
	in := http.Header{
		"Connection":        {"close, X-Named", "keep-alive"},
		"X-Named":           {"1"},
		"Keep-Alive":        {"timeout=5"},
		"Te":                {"trailers"},
		"Expect":            {"100-continue"},
		"Authorization":     {"Bearer client"},
		"authorization":     {"Bearer other-case"},
		"Cookie":            {"a=b"},
		"X-Api-Key":         {"client-key"},
		"Plaid-Secret":      {"client-secret"},
		"PLAID-CLIENT-ID":   {"client-id"},
		"Forwarded":         {"for=1"},
		"X-Forwarded-For":   {"1"},
		"x-forwarded-proto": {"https"},
		"Grants-Anything":   {"x"},
		"Content-Length":    {"2"},
		"Content-Type":      {"application/json"},
		"Accept":            {"a", "b"},
	}
	before := in.Clone()
	cred := http.Header{"authorization": {"Bearer real"}}
	got := requestHeader(in, file, cred)
	want := http.Header{
		"Content-Type":  {"application/json"},
		"Accept":        {"a", "b"},
		"Authorization": {"Bearer real"},
		"User-Agent":    nil,
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
	if fmt.Sprint(in) != fmt.Sprint(before) {
		t.Errorf("the client's header changed: %v", in)
	}
	got["Accept"][0] = "changed"
	if in["Accept"][0] != "a" {
		t.Error("the result shares values with the client's header")
	}

	// The credential replaces a client header of the same name in any case.
	got = requestHeader(http.Header{"X-Custom-Key": {"client"}, "x-custom-key": {"client2"}}, file, http.Header{"X-CUSTOM-KEY": {"real"}})
	if fmt.Sprint(got) != fmt.Sprint(http.Header{"X-Custom-Key": {"real"}, "User-Agent": nil}) {
		t.Errorf("got %v", got)
	}

	// A User-Agent the client sent stays, in whatever case it came.
	got = requestHeader(http.Header{"user-agent": {"x/1"}}, file, nil)
	if fmt.Sprint(got) != fmt.Sprint(http.Header{"user-agent": {"x/1"}}) {
		t.Errorf("got %v", got)
	}
}

func TestResponseHeader(t *testing.T) {
	in := http.Header{
		"Connection":                       {"X-Hop"},
		"X-Hop":                            {"1"},
		"Keep-Alive":                       {"timeout=5"},
		"Transfer-Encoding":                {"chunked"},
		"Trailer":                          {"X-Checksum"},
		"Upgrade":                          {"h2c"},
		"Proxy-Authenticate":               {"Basic"},
		"Set-Cookie":                       {"a=b"},
		"set-cookie":                       {"c=d"},
		"Access-Control-Allow-Origin":      {"*"},
		"Access-Control-Allow-Credentials": {"true"},
		"Alt-Svc":                          {"h3=\":443\""},
		"Strict-Transport-Security":        {"max-age=1"},
		"Grants-Error":                     {"forged"},
		"grants-other":                     {"forged"},
		"Content-Type":                     {"text/event-stream"},
		"Content-Length":                   {"10"},
		"Location":                         {"https://elsewhere.example/"},
		"Request-Id":                       {"r1"},
	}
	got := responseHeader(in)
	want := http.Header{
		"Content-Type":   {"text/event-stream"},
		"Content-Length": {"10"},
		"Location":       {"https://elsewhere.example/"},
		"Request-Id":     {"r1"},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}

func TestLogPath(t *testing.T) {
	for raw, want := range map[string]string{
		"/t/" + testToken + "/g/v1/messages?key=1": "/t/{token}/g/v1/messages",
		"/t/not-a-token":                     "/t/{token}",
		"/t/" + testToken:                    "/t/{token}",
		"/x/" + testToken + "/y":             "/x/{token}/y",
		"/x/" + strings.ToUpper(testToken):   "/x/{token}",
		"http://evil.example/t/" + testToken: "(not a path)",
		"api.example.com:443":                "(not a path)",
		"*":                                  "*",
	} {
		if got := logPath(raw); got != want {
			t.Errorf("logPath(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestLogHoldsNoHeaderValue(t *testing.T) {
	m := loadManifest(t)
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Upstream-Secret", "upstream-value-9")
		io.WriteString(w, "ok")
	})
	logs := &logBuffer{}
	port, stop := serve(t, &Gateway{Source: standardSource(t, m.Setup), Transport: testTransport(u), Log: slog.New(slog.NewTextHandler(logs, nil))})
	request(t, port, "GET", "/t/"+testToken+"/g/v1/models/x", "Authorization: Bearer client-value-7", "X-Other: other-value-8")
	request(t, port, "GET", "/t/"+testToken+"/g/v1/models", "Authorization: Bearer client-value-7")
	stop()
	log := logs.String()
	for _, s := range []string{testToken, "client-value-7", "other-value-8", "upstream-value-9", "test-credential-g"} {
		if strings.Contains(log, s) {
			t.Errorf("the log holds %q:\n%s", s, log)
		}
	}
	if !strings.Contains(log, "msg=forwarded") || !strings.Contains(log, "msg=refused") || !strings.Contains(log, "code=operation_not_allowed") {
		t.Errorf("the log is missing an entry:\n%s", log)
	}
}

// TestCodeTable checks the package's table against doc/protocol.md
// section 3.9, written out again here.
func TestCodeTable(t *testing.T) {
	type entry struct {
		status int
		retry  bool
	}
	want := map[string]entry{
		"bad_request_target": {400, false}, "bad_header": {400, false}, "task_token_invalid": {401, false},
		"grant_not_in_task": {403, false}, "operation_not_allowed": {403, false}, "bad_host": {403, false},
		"browser_request": {403, false}, "egress_not_allowed": {403, false}, "method_not_supported": {405, false},
		"not_sealed": {409, false}, "binding_mismatch": {409, false}, "not_registered": {409, false},
		"unsupported": {409, false}, "body_too_large": {413, false}, "exchange_refused": {502, false},
		"upstream_tls": {502, false}, "upstream_unreachable": {502, true}, "credential_unavailable": {503, true},
		"upstream_timeout": {504, true}, "internal": {500, false},
	}
	if len(codes) != len(want) {
		t.Errorf("the table has %d codes, want %d", len(codes), len(want))
	}
	for code, w := range want {
		if got, ok := codes[code]; !ok || got.status != w.status || got.retry != w.retry {
			t.Errorf("%s: got %+v, want %+v", code, got, w)
		}
		if noRetry[code] == w.retry && code != "internal" {
			t.Errorf("%s: the conformance runner's table disagrees", code)
		}
	}
}

func TestDescribe(t *testing.T) {
	src := otherSource(t)
	port, _ := serve(t, &Gateway{Source: src, Transport: testTransport(newUpstream(t, nil))})

	ex := request(t, port, "GET", "/t/"+testToken)
	want := `{"app":"finance-aggregator","task":"dev","grants":[` +
		`{"name":"plaid/sandbox","segment":"plaid.sandbox","kind":"http","host":"sandbox.plaid.com","bound":"test",` +
		`"headers":{"PLAID-CLIENT-ID":"grants-placeholder","PLAID-SECRET":"grants-placeholder"},"ready":false,` +
		`"problem":{"code":"not_sealed","message":"no value sealed for :plaid/sandbox on this machine. Run: grants seal :plaid/sandbox"}},` +
		`{"name":"llm/claude","segment":"llm.claude","kind":"http","host":"api.anthropic.com","headers":{"x-api-key":"grants-placeholder"},"ready":true},` +
		`{"name":"connections/live","segment":"connections.live","kind":"wrap","bound":"live","headers":{},"ready":true},` +
		`{"name":"llm/narrow","segment":"llm.narrow","kind":"http","host":"api.anthropic.com","headers":{"x-api-key":"grants-placeholder"},"ready":true}]}`
	if ex.resp.StatusCode != 200 || string(ex.body) != want {
		t.Errorf("got %d %s\nwant %s", ex.resp.StatusCode, ex.body, want)
	}
	if ct := ex.resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type %q", ct)
	}
	if ex.resp.Header.Get("Grants-Error") != "" {
		t.Error("a description carries Grants-Error")
	}

	// A query is allowed and ignored, and the checks before the token
	// still apply.
	if ex := request(t, port, "GET", "/t/"+testToken+"?x=1"); string(ex.body) != want {
		t.Errorf("with a query: %s", ex.body)
	}
	wantRefusal(t, request(t, port, "GET", "/t/"+testToken+"?_method=POST"), 400, codeBadRequestTarget)
	wantRefusal(t, request(t, port, "GET", "/t/"+testToken+"/"), 400, codeBadRequestTarget)
	wantRefusal(t, request(t, port, "GET", "/t/"+testToken, "Origin: https://evil.example"), 403, codeBrowserRequest)
	wantRefusal(t, request(t, port, "GET", "/t/gt1nottherealone"), 401, codeTaskTokenInvalid)
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE", "HEAD"} {
		wantRefusal(t, request(t, port, method, "/t/"+testToken), 403, codeOperationNotAllowed)
	}
	wantRefusal(t, request(t, port, "OPTIONS", "/t/"+testToken), 405, codeMethodNotSupported)
}

// anthropicTransport reaches the test's upstream for api.anthropic.com by
// verifying the certificate as example.com, which it covers.
func anthropicTransport(u *upstream) *http.Transport {
	tr := testTransport(u)
	tr.TLSClientConfig.ServerName = "example.com"
	return tr
}

func TestAnthropicGrants(t *testing.T) {
	src := otherSource(t)
	var status atomic.Int64
	status.Store(200)
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(int(status.Load()))
	})
	port, _ := serve(t, &Gateway{Source: src, Transport: anthropicTransport(u)})
	base := "/t/" + testToken

	for _, c := range []struct {
		method, target string
		forward        bool
	}{
		{"POST", "/llm.claude/v1/messages", true},
		{"GET", "/llm.claude/v1/models/claude-x", true},
		{"POST", "/llm.claude/v1/messages/batches/b1/cancel", true},
		{"POST", "/llm.claude/v1/other", false},   // not in the built-in list
		{"GET", "/llm.claude/v1/messages", false}, // wrong method
		{"POST", "/llm.narrow/v1/messages", true}, // in both lists
		{"POST", "/llm.narrow/v1/other", false},   // only in the grant's own
		{"GET", "/llm.narrow/v1/models", false},   // only in the built-in
		{"POST", "/connections.live/v1/messages", false},
		{"GET", "/connections.live/anything", false},
	} {
		before := len(u.requests())
		ex := request(t, port, c.method, base+c.target, "x-api-key: grants-placeholder")
		if !c.forward {
			wantRefusal(t, ex, 403, codeOperationNotAllowed)
			continue
		}
		got := u.requests()
		if ex.resp.StatusCode != 200 || len(got) != before+1 {
			t.Errorf("%s %s: %d, %d requests upstream", c.method, c.target, ex.resp.StatusCode, len(got)-before)
			continue
		}
		r := got[len(got)-1]
		if r.host != anthropic.Host {
			t.Errorf("%s %s: Host %s", c.method, c.target, r.host)
		}
		if vs := r.header.Values("X-Api-Key"); len(vs) != 1 || !strings.HasSuffix(vs[0], "-credential") {
			t.Errorf("%s %s: x-api-key %q", c.method, c.target, vs)
		}
	}
	wantRefusal(t, request(t, port, "POST", base+"/unlisted.grant/v1/messages"), 403, codeGrantNotInTask)
	wantRefusal(t, request(t, port, "POST", base+"/plaid.sandbox/link/token/create"), 409, NotSealed)

	if got := src.rejectedGrants(); len(got) != 0 {
		t.Fatalf("Rejected called for %v before any 401", got)
	}
	status.Store(401)
	ex := request(t, port, "POST", base+"/llm.claude/v1/messages")
	if ex.resp.StatusCode != 401 || ex.resp.Header.Get("Grants-Error") != "" {
		t.Errorf("got %d %q, want the provider's 401 passed through", ex.resp.StatusCode, ex.resp.Header.Get("Grants-Error"))
	}
	if got := src.rejectedGrants(); !slices.Equal(got, []string{"llm/claude"}) {
		t.Errorf("Rejected called for %v, want llm/claude once", got)
	}
}

func TestRejectedOnlyForAnthropic(t *testing.T) {
	m := loadManifest(t)
	src := standardSource(t, m.Setup)
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) })
	port, _ := serve(t, &Gateway{Source: src, Transport: testTransport(u)})
	ex := request(t, port, "GET", "/t/"+testToken+"/g/v1/models/x")
	if ex.resp.StatusCode != 401 || ex.resp.Header.Get("Grants-Error") != "" {
		t.Errorf("got %d %q", ex.resp.StatusCode, ex.resp.Header.Get("Grants-Error"))
	}
	if got := src.rejectedGrants(); len(got) != 0 {
		t.Errorf("Rejected called for %v on an :http grant", got)
	}
}

// S6 and S7, and a Source that reports a code nobody knows.
func TestCredentialProblems(t *testing.T) {
	m := loadManifest(t)
	for _, c := range []struct {
		code   string
		status int
		retry  []string
		answer string
	}{
		{ExchangeRefused, 502, []string{"false"}, ExchangeRefused},
		{CredentialUnavailable, 503, nil, CredentialUnavailable},
		{"made_up", 500, []string{"false"}, codeInternal},
	} {
		t.Run(c.code, func(t *testing.T) {
			src := standardSource(t, m.Setup)
			src.credProblem = &Problem{Code: c.code, Message: "the exchange went wrong"}
			u := newUpstream(t, nil)
			port, _ := serve(t, &Gateway{Source: src, Transport: testTransport(u)})
			ex := request(t, port, "GET", "/t/"+testToken+"/g/v1/models/x")
			wantRefusal(t, ex, c.status, c.answer)
			if got := ex.resp.Header.Values("X-Should-Retry"); !slices.Equal(got, c.retry) {
				t.Errorf("x-should-retry %q, want %q", got, c.retry)
			}
			if !strings.Contains(string(ex.body), "the exchange went wrong") {
				t.Errorf("body %s doesn't carry the Source's message", ex.body)
			}
			if len(u.requests()) != 0 {
				t.Error("the upstream was contacted")
			}
		})
	}
}

func TestRefusedAddr(t *testing.T) {
	refused := []string{
		"127.0.0.1", "127.255.0.1", "::1", "10.0.0.5", "172.16.0.1", "172.31.255.255", "192.168.1.1",
		"fc00::1", "fd12:3456::1", "169.254.169.254", "fe80::1", "fe80::1%en0", "0.0.0.0", "::", "0.1.2.3",
		"224.0.0.1", "239.255.255.250", "ff02::1", "ff0e::1", "100.64.0.1", "100.127.255.254", "240.0.0.1",
		"255.255.255.255", "::ffff:10.0.0.5", "::ffff:8.8.8.8", "::10.0.0.5", "64:ff9b::a00:5", "64:ff9b::808:808",
		"64:ff9b:1::1", "2002:a00:5::1", "2001:0:4136:e378::1", "fec0::1",
	}
	allowed := []string{"8.8.8.8", "1.1.1.1", "160.79.104.10", "100.63.255.255", "100.128.0.1", "172.32.0.1",
		"2606:4700::6810:84e5", "2607:6bc0::10", "2001:db8::1"}
	for _, s := range refused {
		if refusedAddr(netip.MustParseAddr(s)) == "" {
			t.Errorf("%s is allowed, want refused", s)
		}
	}
	for _, s := range allowed {
		if why := refusedAddr(netip.MustParseAddr(s)); why != "" {
			t.Errorf("%s is refused as %s, want allowed", s, why)
		}
	}
	if refusedAddr(netip.Addr{}) == "" {
		t.Error("the zero address is allowed")
	}
}

func TestCheckConnect(t *testing.T) {
	for addr, ok := range map[string]bool{
		"10.0.0.5:443":           false,
		"127.0.0.1:443":          false,
		"[::ffff:127.0.0.1]:443": false,
		"[fe80::1%en0]:443":      false,
		"8.8.8.8:80":             false,
		"8.8.8.8:443":            true,
		"[2606:4700::1]:443":     true,
		"not an address":         false,
	} {
		if err := checkConnect("tcp", addr, nil); (err == nil) != ok {
			t.Errorf("checkConnect(%s) = %v, want ok=%v", addr, err, ok)
		}
	}
}

func TestDialGuard(t *testing.T) {
	var asked []string
	dial := guardedDial(func(ctx context.Context, host string) ([]netip.Addr, error) {
		asked = append(asked, host)
		return []netip.Addr{netip.MustParseAddr("10.0.0.5")}, nil
	})
	if _, err := dial(context.Background(), "tcp", "api.example.com:80"); err == nil || len(asked) != 0 {
		t.Errorf("port 80: %v, lookups %v. Want a refusal before any lookup", err, asked)
	}
	_, err := dial(context.Background(), "tcp", "api.example.com:443")
	var refused *refusedError
	if !errors.As(err, &refused) || refused.addr != netip.MustParseAddr("10.0.0.5") {
		t.Errorf("got %v, want the address refused", err)
	}
	if !slices.Equal(asked, []string{"api.example.com"}) {
		t.Errorf("looked up %v", asked)
	}
}

func TestNewTransport(t *testing.T) {
	tr := NewTransport(nil)
	switch {
	case tr.Proxy != nil:
		t.Error("the transport uses a proxy")
	case !tr.DisableCompression:
		t.Error("the transport asks for compression")
	case tr.TLSClientConfig.InsecureSkipVerify || tr.TLSClientConfig.RootCAs != nil || tr.TLSClientConfig.VerifyPeerCertificate != nil:
		t.Error("the transport doesn't use the system's certificate checks")
	case tr.DialTLSContext != nil || tr.DialContext == nil:
		t.Error("the transport's dialing isn't the guarded dial")
	case tr.Protocols == nil || tr.Protocols.HTTP2() || !tr.Protocols.HTTP1():
		t.Error("the transport isn't HTTP/1.1 only")
	}
}

// S9.
func TestPrivateAddress(t *testing.T) {
	m := loadManifest(t)
	for _, addr := range []string{"10.0.0.5", "127.0.0.1", "::ffff:127.0.0.1", "64:ff9b::7f00:1"} {
		t.Run(addr, func(t *testing.T) {
			var asked atomic.Value
			lookup := func(ctx context.Context, host string) ([]netip.Addr, error) {
				asked.Store(host)
				return []netip.Addr{netip.MustParseAddr(addr)}, nil
			}
			port, _ := serve(t, &Gateway{Source: standardSource(t, m.Setup), Transport: NewTransport(lookup)})
			ex := request(t, port, "GET", "/t/"+testToken+"/g/v1/models/x")
			wantRefusal(t, ex, 502, codeUpstreamUnreachable)
			if got := ex.resp.Header.Values("X-Should-Retry"); len(got) != 0 {
				t.Errorf("x-should-retry %q on a code SDKs may retry", got)
			}
			if asked.Load() != "api.example.com" {
				t.Errorf("looked up %v", asked.Load())
			}
		})
	}
	t.Run("lookup fails", func(t *testing.T) {
		lookup := func(ctx context.Context, host string) ([]netip.Addr, error) {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		port, _ := serve(t, &Gateway{Source: standardSource(t, m.Setup), Transport: NewTransport(lookup)})
		wantRefusal(t, request(t, port, "GET", "/t/"+testToken+"/g/v1/models/x"), 502, codeUpstreamUnreachable)
	})
	t.Run("connect fails", func(t *testing.T) {
		u := newUpstream(t, nil)
		tr := testTransport(u)
		u.srv.Close()
		port, _ := serve(t, &Gateway{Source: standardSource(t, m.Setup), Transport: tr})
		wantRefusal(t, request(t, port, "GET", "/t/"+testToken+"/g/v1/models/x"), 502, codeUpstreamUnreachable)
	})
}

// S10. The transport is the real one, dialing the test's server, whose
// certificate the system doesn't trust.
func TestCertificateFails(t *testing.T) {
	m := loadManifest(t)
	u := newUpstream(t, nil)
	addr := u.srv.Listener.Addr().String()
	tr := newTransport(func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	})
	port, _ := serve(t, &Gateway{Source: standardSource(t, m.Setup), Transport: tr})
	ex := request(t, port, "GET", "/t/"+testToken+"/g/v1/models/x")
	wantRefusal(t, ex, 502, codeUpstreamTLS)
	if got := ex.resp.Header.Values("X-Should-Retry"); !slices.Equal(got, []string{"false"}) {
		t.Errorf("x-should-retry %q", got)
	}
	if len(u.requests()) != 0 {
		t.Error("the upstream got a request")
	}

	// A certificate the transport trusts, for another name, fails too.
	tr = testTransport(u)
	tr.TLSClientConfig.ServerName = "api.other.test"
	port, _ = serve(t, &Gateway{Source: standardSource(t, m.Setup), Transport: tr})
	wantRefusal(t, request(t, port, "GET", "/t/"+testToken+"/g/v1/models/x"), 502, codeUpstreamTLS)
}

// blockingUpstream answers after signalling arrived, writing first and then
// waiting for the request to be cancelled. cancelled is closed when it is.
func blockingUpstream(t *testing.T, first string) (u *upstream, arrived, cancelled chan struct{}) {
	arrived, cancelled = make(chan struct{}), make(chan struct{})
	u = newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		if first != "" {
			io.WriteString(w, first)
			http.NewResponseController(w).Flush()
		}
		close(arrived)
		select {
		case <-r.Context().Done():
			close(cancelled)
		case <-time.After(10 * time.Second):
		}
	})
	return u, arrived, cancelled
}

func waitClosed(t *testing.T, c chan struct{}, what string) {
	t.Helper()
	select {
	case <-c:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s didn't happen within 5s", what)
	}
}

// T6.
func TestTaskEnds(t *testing.T) {
	m := loadManifest(t)
	t.Run("before the response", func(t *testing.T) {
		src := standardSource(t, m.Setup)
		done := make(chan struct{})
		src.tasks[testToken].Done = done
		u, arrived, cancelled := blockingUpstream(t, "")
		port, _ := serve(t, &Gateway{Source: src, Transport: testTransport(u)})
		go func() { <-arrived; close(done) }()
		ex := request(t, port, "GET", "/t/"+testToken+"/g/v1/models/x")
		wantRefusal(t, ex, 401, codeTaskTokenInvalid)
		waitClosed(t, cancelled, "the upstream request's cancellation")
	})
	t.Run("during the body", func(t *testing.T) {
		src := standardSource(t, m.Setup)
		done := make(chan struct{})
		src.tasks[testToken].Done = done
		u, arrived, cancelled := blockingUpstream(t, "first")
		port, _ := serve(t, &Gateway{Source: src, Transport: testTransport(u)})
		head := "GET /t/" + testToken + "/g/v1/models/x HTTP/1.1\r\nHost: 127.0.0.1:" + strconv.Itoa(port) + "\r\n\r\n"
		ex := send(t, port, "GET", head, "", false, func(resp *http.Response) []byte {
			buf := make([]byte, len("first"))
			io.ReadFull(resp.Body, buf)
			<-arrived
			close(done)
			return buf
		})
		if ex.resp.StatusCode != 200 || string(ex.body) != "first" || ex.bodyErr == nil {
			t.Errorf("got %d %q %v, want the stream cut off after first", ex.resp.StatusCode, ex.body, ex.bodyErr)
		}
		waitClosed(t, cancelled, "the upstream request's cancellation")
	})
	t.Run("while getting the credential", func(t *testing.T) {
		src := standardSource(t, m.Setup)
		done := make(chan struct{})
		src.tasks[testToken].Done = done
		src.credWait = func(ctx context.Context) {
			close(done)
			<-ctx.Done()
		}
		src.credProblem = &Problem{Code: CredentialUnavailable, Message: "cancelled"}
		u := newUpstream(t, nil)
		port, _ := serve(t, &Gateway{Source: src, Transport: testTransport(u)})
		wantRefusal(t, request(t, port, "GET", "/t/"+testToken+"/g/v1/models/x"), 401, codeTaskTokenInvalid)
	})
}

func TestClientGoesAway(t *testing.T) {
	m := loadManifest(t)
	u, arrived, cancelled := blockingUpstream(t, "")
	port, _ := serve(t, &Gateway{Source: standardSource(t, m.Setup), Transport: testTransport(u)})
	conn, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(conn, "GET /t/"+testToken+"/g/v1/models/x HTTP/1.1\r\nHost: 127.0.0.1:"+strconv.Itoa(port)+"\r\n\r\n")
	waitClosed(t, arrived, "the upstream request")
	conn.Close()
	waitClosed(t, cancelled, "the upstream request's cancellation")
}

func TestHeaderTimeout(t *testing.T) {
	m := loadManifest(t)
	u, _, cancelled := blockingUpstream(t, "")
	port, _ := serve(t, &Gateway{Source: standardSource(t, m.Setup), Transport: testTransport(u), HeaderTimeout: 200 * time.Millisecond})
	start := time.Now()
	ex := request(t, port, "GET", "/t/"+testToken+"/g/v1/models/x")
	wantRefusal(t, ex, 504, codeUpstreamTimeout)
	if got := ex.resp.Header.Values("X-Should-Retry"); len(got) != 0 {
		t.Errorf("x-should-retry %q", got)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("took %v", d)
	}
	waitClosed(t, cancelled, "the upstream request's cancellation")
}

func TestBodyTimeout(t *testing.T) {
	m := loadManifest(t)
	u, _, cancelled := blockingUpstream(t, "partial")
	port, _ := serve(t, &Gateway{Source: standardSource(t, m.Setup), Transport: testTransport(u), BodyTimeout: 200 * time.Millisecond})
	ex := request(t, port, "GET", "/t/"+testToken+"/g/v1/models/x")
	if ex.resp.StatusCode != 200 || string(ex.body) != "partial" || ex.bodyErr == nil {
		t.Errorf("got %d %q %v, want the stream cut off after partial", ex.resp.StatusCode, ex.body, ex.bodyErr)
	}
	waitClosed(t, cancelled, "the upstream request's cancellation")
}

// A body that arrives slowly but steadily is never cut off: the wait is
// between bytes, not for the whole body.
func TestSlowBodyIsNotCut(t *testing.T) {
	m := loadManifest(t)
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		for i := range 6 {
			fmt.Fprintf(w, "%d", i)
			http.NewResponseController(w).Flush()
			time.Sleep(100 * time.Millisecond)
		}
	})
	port, _ := serve(t, &Gateway{Source: standardSource(t, m.Setup), Transport: testTransport(u), BodyTimeout: 300 * time.Millisecond, HeaderTimeout: 300 * time.Millisecond})
	ex := request(t, port, "GET", "/t/"+testToken+"/g/v1/models/x")
	if string(ex.body) != "012345" || ex.bodyErr != nil {
		t.Errorf("got %q %v", ex.body, ex.bodyErr)
	}
}

// sendChunked posts a chunked body of size bytes and returns the answer.
func sendChunked(t *testing.T, port int, size int) exchange {
	t.Helper()
	conn, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(60 * time.Second))
	head := "POST /t/" + testToken + "/g/v1/messages HTTP/1.1\r\nHost: 127.0.0.1:" + strconv.Itoa(port) + "\r\nTransfer-Encoding: chunked\r\n\r\n"
	go func() {
		// The gateway may stop reading partway, so write errors are
		// expected and ignored.
		chunk := strings.Repeat("a", 1<<20)
		w := io.Writer(conn)
		io.WriteString(w, head)
		for left := size; left > 0; left -= len(chunk) {
			n := min(left, len(chunk))
			if _, err := fmt.Fprintf(w, "%x\r\n%s\r\n", n, chunk[:n]); err != nil {
				return
			}
		}
		io.WriteString(w, "0\r\n\r\n")
	}()
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: "POST"})
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	return exchange{method: "POST", resp: resp, body: body, bodyErr: err}
}

func TestBodyWithoutLength(t *testing.T) {
	m := loadManifest(t)
	t.Run("over 32 MiB", func(t *testing.T) {
		u := newUpstream(t, nil)
		port, _ := serve(t, &Gateway{Source: standardSource(t, m.Setup), Transport: testTransport(u)})
		ex := sendChunked(t, port, maxBody+1)
		wantRefusal(t, ex, 413, codeBodyTooLarge)
		u.srv.Close()
		got := u.requests()
		for _, r := range got {
			if r.err == nil || len(r.body) > maxBody {
				t.Errorf("the upstream read %d bytes with error %v. Want the body cut off", len(r.body), r.err)
			}
		}
		if len(got) > 1 {
			t.Errorf("the upstream got %d requests", len(got))
		}
	})
	t.Run("exactly 32 MiB", func(t *testing.T) {
		u := newUpstream(t, nil)
		port, _ := serve(t, &Gateway{Source: standardSource(t, m.Setup), Transport: testTransport(u)})
		ex := sendChunked(t, port, maxBody)
		if ex.resp.StatusCode != 200 {
			t.Errorf("got %d %s", ex.resp.StatusCode, ex.body)
		}
		u.srv.Close()
		got := u.requests()
		if len(got) != 1 || got[0].err != nil || len(got[0].body) != maxBody || got[0].contentLength != -1 {
			t.Errorf("the upstream didn't get the whole body chunked")
		}
	})
}

// A declared length is passed on as the length, and a body shorter than
// declared never reaches the provider as a whole request.
func TestDeclaredLength(t *testing.T) {
	m := loadManifest(t)
	u := newUpstream(t, nil)
	port, _ := serve(t, &Gateway{Source: standardSource(t, m.Setup), Transport: testTransport(u)})
	head := "POST /t/" + testToken + "/g/v1/messages HTTP/1.1\r\nHost: 127.0.0.1:" + strconv.Itoa(port) + "\r\nContent-Length: 5\r\n\r\n"
	ex := send(t, port, "POST", head, "hello", false, nil)
	if ex.resp.StatusCode != 200 {
		t.Fatalf("got %d", ex.resp.StatusCode)
	}
	if got := u.requests(); len(got) != 1 || got[0].contentLength != 5 || string(got[0].body) != "hello" || got[0].header.Get("Content-Length") != "5" {
		t.Errorf("upstream got %+v", got)
	}

	// The client declares 10 bytes, sends 3, and hangs up.
	u2, _, _ := blockingUpstream(t, "")
	port, stop := serve(t, &Gateway{Source: standardSource(t, m.Setup), Transport: testTransport(u2)})
	conn, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(conn, "POST /t/"+testToken+"/g/v1/messages HTTP/1.1\r\nHost: 127.0.0.1:"+strconv.Itoa(port)+"\r\nContent-Length: 10\r\n\r\nabc")
	time.Sleep(100 * time.Millisecond)
	conn.Close()
	stop()
	u2.srv.Close()
	for _, r := range u2.requests() {
		if r.err == nil {
			t.Errorf("the upstream read a whole body %q from a client that sent 3 of 10 bytes", r.body)
		}
	}
}

func TestInvalidUTF8InAProblem(t *testing.T) {
	m := loadManifest(t)
	src := standardSource(t, m.Setup)
	src.problems["g"] = &Problem{Code: NotSealed, Message: "bad \xff byte"}
	port, _ := serve(t, &Gateway{Source: src, Transport: testTransport(newUpstream(t, nil))})
	ex := request(t, port, "GET", "/t/"+testToken+"/g/v1/models/x")
	wantRefusal(t, ex, 409, NotSealed)
	if !strings.Contains(string(ex.body), "bad � byte") {
		t.Errorf("body %s", ex.body)
	}
	if ex := request(t, port, "GET", "/t/"+testToken); ex.resp.StatusCode != 200 || !strings.Contains(string(ex.body), "bad � byte") {
		t.Errorf("description %d %s", ex.resp.StatusCode, ex.body)
	}
}

// Some servers read an underscore in a header name as a hyphen, so the
// filters do too. A client can't then send a second credential under a
// name the provider would take for the real one.
func TestUnderscoreNamesAreFiltered(t *testing.T) {
	file := readFile(t, otherFile)
	in := http.Header{
		"X_Api_Key":           {"client-key"},
		"Proxy_Authorization": {"Basic x"},
		"Api_key":             {"client-key"},
		"PLAID_SECRET":        {"client-secret"},
		"X_Forwarded_For":     {"1"},
		"Grants_Error":        {"forged"},
		"X_Custom-Key":        {"client"},
		"Connection":          {"X_Named"},
		"X-Named":             {"1"},
		"X_Unrelated":         {"kept"},
	}
	got := requestHeader(in, file, http.Header{"X-Custom-Key": {"real"}})
	want := http.Header{"X_Unrelated": {"kept"}, "X-Custom-Key": {"real"}, "User-Agent": nil}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}

	back := responseHeader(http.Header{
		"Set_Cookie":                  {"a=b"},
		"Access_Control_Allow_Origin": {"*"},
		"Grants_Error":                {"forged"},
		"Request_Id":                  {"kept"},
	})
	if fmt.Sprint(back) != fmt.Sprint(http.Header{"Request_Id": {"kept"}}) {
		t.Errorf("response header %v", back)
	}
}

// valueFile has a :value grant the task lists, one it doesn't, and an
// :http grant whose rules would allow GET /value.
const valueFile = `{:app "shop"
 :grants {:database-url {:provider :value :bound :test}
          :other-secret {:provider :value :bound :test}
          :mail         {:provider :http :host "api.example.com" :bound :test
                         :attach {"x-key" :key} :allow [[:get "/value"]]}}
 :tasks {:dev {:grants [:database-url :mail]}}}`

// The V cases are from doc/vectors.md, "Values a task reads".
func TestValueGrant(t *testing.T) {
	const secret = "postgres://app:p%40ss@db.example/app\n\"second line\" é"
	src := &fakeSource{
		tasks:       map[string]*Task{testToken: {App: "shop", Name: "dev", File: readFile(t, valueFile)}},
		problems:    map[string]*Problem{},
		values:      map[string]string{"database-url": secret, "other-secret": "never"},
		credentials: map[string]http.Header{"mail": {"X-Key": {"k"}}},
	}
	u := newUpstream(t, nil)
	logs := &logBuffer{}
	port, _ := serve(t, &Gateway{Source: src, Transport: testTransport(u), Log: slog.New(slog.NewTextHandler(logs, nil))})
	base := "/t/" + testToken + "/database-url"

	// V1: the task is handed the value, and nothing is forwarded.
	ex := request(t, port, "GET", base+"/value")
	var got struct {
		Value string `json:"value"`
	}
	if err := json.Unmarshal(ex.body, &got, json.RejectUnknownMembers(true)); err != nil {
		t.Fatalf("V1: %d %s: %v", ex.resp.StatusCode, ex.body, err)
	}
	if ex.resp.StatusCode != 200 || got.Value != secret {
		t.Errorf("V1: %d %q", ex.resp.StatusCode, got.Value)
	}
	if h := ex.resp.Header; h.Get("Content-Type") != "application/json" || h.Get("Cache-Control") != "no-store" || h.Get("Grants-Error") != "" {
		t.Errorf("V1: headers %v", h)
	}
	if ex := request(t, port, "GET", base+"/value?x=1"); ex.resp.StatusCode != 200 {
		t.Errorf("V1 with a query: %d", ex.resp.StatusCode)
	}

	// V2: nothing else is answered there.
	for _, r := range [][2]string{{"POST", "/value"}, {"HEAD", "/value"}, {"GET", ""}, {"GET", "/other"}, {"GET", "/value/more"}, {"DELETE", "/value"}} {
		ex := request(t, port, r[0], base+r[1])
		wantRefusal(t, ex, 403, codeOperationNotAllowed)
		if strings.Contains(string(ex.body), "postgres") {
			t.Errorf("V2: %s %s was shown the value", r[0], r[1])
		}
	}

	// V3: a grant that isn't ready says so, with what to run.
	src.problems["database-url"] = &Problem{Code: NotSealed, Message: "no value sealed for :database-url on this machine. Run: grants seal :database-url"}
	ex = request(t, port, "GET", base+"/value")
	wantRefusal(t, ex, 409, NotSealed)
	if !strings.Contains(string(ex.body), "grants seal :database-url") {
		t.Errorf("V3: %s", ex.body)
	}
	delete(src.problems, "database-url")
	// A value that stops opening between the check and the read.
	src.valueProblem = &Problem{Code: NotSealed, Message: "the value sealed for :database-url doesn't open"}
	wantRefusal(t, request(t, port, "GET", base+"/value"), 409, NotSealed)
	src.valueProblem = nil

	// V4: a task gets only the values it lists.
	wantRefusal(t, request(t, port, "GET", "/t/"+testToken+"/other-secret/value"), 403, codeGrantNotInTask)

	// V5: a web page can't read one.
	wantRefusal(t, request(t, port, "GET", base+"/value", "Origin: https://evil.example"), 403, codeBrowserRequest)
	wantRefusal(t, request(t, port, "GET", base+"/value", "Sec-Fetch-Site: cross-site"), 403, codeBrowserRequest)
	wantRefusal(t, request(t, port, "GET", "/t/gt1nottherealone/database-url/value"), 401, codeTaskTokenInvalid)

	// V6: the task's description names the grant and never holds the value.
	ex = request(t, port, "GET", "/t/"+testToken)
	if want := `{"name":"database-url","segment":"database-url","kind":"value","bound":"test","headers":{},"ready":true}`; !strings.Contains(string(ex.body), want) {
		t.Errorf("V6: %s", ex.body)
	}
	if strings.Contains(string(ex.body), "postgres") {
		t.Error("V6: the description holds the value")
	}

	// An :http grant whose rules name /value is forwarded like any other.
	if ex := request(t, port, "GET", "/t/"+testToken+"/mail/value"); ex.resp.StatusCode != 200 || len(u.requests()) != 1 {
		t.Errorf("an :http grant's /value: %d, and the provider saw %d requests", ex.resp.StatusCode, len(u.requests()))
	}

	if strings.Contains(logs.String(), "postgres") || strings.Contains(logs.String(), testToken) {
		t.Errorf("the log holds the value or the token: %s", logs.String())
	}
	if !strings.Contains(logs.String(), `msg="gave value"`) || !strings.Contains(logs.String(), "grant=database-url") {
		t.Errorf("giving a value wasn't logged: %s", logs.String())
	}
}
