package daemon

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/v2"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kirahowe/grants/daemon/internal/issuer"
	"github.com/kirahowe/grants/daemon/internal/keystore/softkey"
)

const (
	file = `{:app "finance-aggregator"
 :grants {:llm/claude {:provider :anthropic}}
 :tasks {:dev {:grants [:llm/claude]
               :env {"ANTHROPIC_BASE_URL" :llm/claude}}}
 :default-task :dev}`
)

var (
	b64   = base64.RawURLEncoding
	token = "gt1" + strings.Repeat("c", 52)
)

// provider stands in for Anthropic: the token endpoint and the API, behind
// one TLS server.
type provider struct {
	*httptest.Server

	mu         sync.Mutex
	assertions []string
	requests   []*http.Request
	bodies     []string
}

func newProvider(t *testing.T) *provider {
	p := &provider{}
	p.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		p.mu.Lock()
		defer p.mu.Unlock()
		if r.URL.Path == "/v1/oauth/token" {
			var req map[string]string
			json.Unmarshal(body, &req)
			p.assertions = append(p.assertions, req["assertion"])
			if req["federation_rule_id"] != "fdrl_1" || req["workspace_id"] != "wrkspc_1" {
				w.WriteHeader(401)
				return
			}
			w.Write([]byte(`{"access_token":"access-1","expires_in":600}`))
			return
		}
		p.requests = append(p.requests, r)
		p.bodies = append(p.bodies, string(body))
		if r.Header.Get("Authorization") != "Bearer access-1" {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", "tracking=1")
		w.Write([]byte(`{"type":"message","content":[{"type":"text","text":"ok"}]}`))
	}))
	t.Cleanup(p.Close)
	return p
}

// transport reaches the stand-in whatever host is asked for, and still
// verifies its certificate.
func (p *provider) transport() http.RoundTripper {
	pool := x509.NewCertPool()
	pool.AddCert(p.Certificate())
	return &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, p.Listener.Addr().String())
		},
		TLSClientConfig:    &tls.Config{RootCAs: pool, ServerName: "example.com"},
		DisableCompression: true,
	}
}

type ctlClient struct {
	t    *testing.T
	conn net.Conn
	in   *bufio.Reader
}

func (c *ctlClient) call(line string) map[string]any {
	c.t.Helper()
	c.conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.conn.Write([]byte(line + "\n")); err != nil {
		c.t.Fatal(err)
	}
	raw, err := c.in.ReadBytes('\n')
	if err != nil {
		c.t.Fatal(err)
	}
	var reply struct {
		OK    map[string]any `json:"ok"`
		Error map[string]any `json:"error"`
	}
	if err := json.Unmarshal(raw, &reply); err != nil {
		c.t.Fatal(err)
	}
	if reply.Error != nil {
		c.t.Fatalf("%s: %v", line, reply.Error)
	}
	return reply.OK
}

// TestEndToEnd is the first milestone in miniature: set up, declare a task,
// and send a request through the gateway to a stand-in for Anthropic.
func TestEndToEnd(t *testing.T) {
	p := newProvider(t)

	short, err := os.MkdirTemp("", "gd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(short) })
	project := t.TempDir()
	if err := os.WriteFile(filepath.Join(project, "grants.edn"), []byte(file), 0o644); err != nil {
		t.Fatal(err)
	}
	ctl, err := net.Listen("unix", filepath.Join(short, "control.sock"))
	if err != nil {
		t.Fatal(err)
	}
	gw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Options{
			Dir: filepath.Join(short, "issuer"), Keys: softkey.Store{}, Build: issuer.Development, Version: "test",
			Control: ctl, Gateway: []net.Listener{gw},
			Transport: p.transport(), TokenURL: "https://api.anthropic.com/v1/oauth/token",
		})
	}()
	t.Cleanup(func() {
		stop()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("the daemon didn't stop")
		}
	})

	conn, err := net.Dial("unix", ctl.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c := &ctlClient{t, conn, bufio.NewReader(conn)}
	if hello := c.call(`{"id":0,"op":"hello","protocol":1,"client":"test"}`); hello["build"] != "development" {
		t.Errorf("hello: %v", hello)
	}

	// Setup: the owner reads the issuer's URL and key, registers them at
	// the provider, and gives the daemon the ids that come back.
	iss := c.call(`{"id":1,"op":"issuer"}`)
	dir := `"dir":"` + project + `"`
	c.call(`{"id":2,"op":"register",` + dir + `,"grant":"llm/claude","anthropic":{"federation_rule_id":"fdrl_1","organization_id":"org","service_account_id":"svac_1","workspace_id":"wrkspc_1"}}`)
	if test := c.call(`{"id":3,"op":"test",` + dir + `,"grant":"llm/claude"}`); test["ready"] != true {
		t.Fatalf("the grant doesn't work after setup: %v", test)
	}

	declared := c.call(`{"id":4,"op":"declare",` + dir + `,"token":"` + token + `"}`)
	url, _ := declared["url"].(string)
	if !strings.HasPrefix(url, "http://127.0.0.1:") || !strings.HasSuffix(url, "/t/"+token) || declared["task"] != "dev" {
		t.Fatalf("declare: %v", declared)
	}
	env, _ := declared["env"].(map[string]any)
	if env["ANTHROPIC_BASE_URL"] != url+"/llm.claude" || env["ANTHROPIC_API_KEY"] != "grants-placeholder" {
		t.Errorf("env: %v", env)
	}

	// What the library asks.
	client := &http.Client{Timeout: 10 * time.Second}
	info := get(t, client, url)
	if info.status != 200 || !strings.Contains(info.body, `"name":"llm/claude"`) || !strings.Contains(info.body, `"ready":true`) {
		t.Errorf("task information: %d %s", info.status, info.body)
	}

	// A request as an SDK sends it: the placeholder key, and a query.
	req, _ := http.NewRequest("POST", url+"/llm.claude/v1/messages?beta=true", strings.NewReader(`{"model":"claude-haiku-5-5"}`))
	req.Header.Set("x-api-key", "grants-placeholder")
	req.Header.Set("anthropic-version", "2026-10-21")
	req.Header.Set("Cookie", "session=1")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), `"text":"ok"`) {
		t.Fatalf("the request through the gateway: %d %s", resp.StatusCode, body)
	}
	if resp.Header.Get("Set-Cookie") != "" || resp.Header.Get("Grants-Error") != "" {
		t.Errorf("response headers: %v", resp.Header)
	}

	p.mu.Lock()
	if len(p.requests) != 1 {
		t.Fatalf("the provider saw %d requests", len(p.requests))
	}
	seen := p.requests[0]
	if seen.Host != "api.anthropic.com" || seen.RequestURI != "/v1/messages?beta=true" || p.bodies[0] != `{"model":"claude-haiku-5-5"}` {
		t.Errorf("the provider saw %s %s %q", seen.Host, seen.RequestURI, p.bodies[0])
	}
	if seen.Header.Get("X-Api-Key") != "" || seen.Header.Get("Cookie") != "" || seen.Header.Get("Anthropic-Version") != "2026-10-21" {
		t.Errorf("the provider saw headers %v", seen.Header)
	}
	// A second test exchange plus the one for this request.
	if len(p.assertions) != 2 {
		t.Errorf("%d exchanges, want one for the test and one for the task", len(p.assertions))
	}
	checkIdentity(t, p.assertions[1], iss)
	p.mu.Unlock()

	// A second request reuses the credential.
	req, _ = http.NewRequest("POST", url+"/llm.claude/v1/messages", strings.NewReader(`{}`))
	if resp, err = client.Do(req); err != nil || resp.StatusCode != 200 {
		t.Fatalf("second request: %v %v", resp, err)
	}
	resp.Body.Close()
	p.mu.Lock()
	if len(p.assertions) != 2 {
		t.Errorf("%d exchanges after a second request, want still 2", len(p.assertions))
	}
	p.mu.Unlock()

	// An operation outside the built-in list never reaches the provider.
	req, _ = http.NewRequest("DELETE", url+"/llm.claude/v1/files/x", nil)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	refusal, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 403 || resp.Header.Get("Grants-Error") != "operation_not_allowed" || !strings.Contains(string(refusal), "llm/claude") {
		t.Errorf("a refused operation: %d %v %s", resp.StatusCode, resp.Header, refusal)
	}

	// The task ends with its connection, and the URL stops working.
	conn.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if got := get(t, client, url); got.status == 401 {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("the task's URL still answers %d after its connection closed", got.status)
		}
		time.Sleep(10 * time.Millisecond)
	}
	p.mu.Lock()
	if len(p.requests) != 2 {
		t.Errorf("the provider saw %d requests in all, want 2", len(p.requests))
	}
	p.mu.Unlock()

	raw, err := os.ReadFile(filepath.Join(short, "issuer", "log.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), token) || strings.Contains(string(raw), "access-1") {
		t.Error("the log holds a task token or a credential")
	}
	for _, want := range []string{"daemon started", "task started", "exchange", "task ended"} {
		if !strings.Contains(string(raw), `"msg":"`+want+`"`) {
			t.Errorf("the log has no %q entry", want)
		}
	}
}

type result struct {
	status int
	body   string
}

func get(t *testing.T, client *http.Client, url string) result {
	t.Helper()
	resp, err := client.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return result{resp.StatusCode, string(body)}
}

// checkIdentity verifies an identity token the way a provider would: against
// the key and the issuer URL the owner registered.
func checkIdentity(t *testing.T, assertion string, registered map[string]any) {
	t.Helper()
	parts := strings.Split(assertion, ".")
	if len(parts) != 3 {
		t.Fatalf("an assertion of %d parts", len(parts))
	}
	var header, claims map[string]any
	for n, into := range []*map[string]any{&header, &claims} {
		raw, err := b64.DecodeString(parts[n])
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, into); err != nil {
			t.Fatal(err)
		}
	}
	if header["alg"] != "ES256" || header["kid"] != registered["kid"] {
		t.Errorf("header %v, registered kid %v", header, registered["kid"])
	}
	if claims["iss"] != registered["issuer"] || claims["sub"] != "finance-aggregator:dev" || claims["aud"] != "https://api.anthropic.com" {
		t.Errorf("claims %v", claims)
	}
	if life := claims["exp"].(float64) - claims["iat"].(float64); life != 300 {
		t.Errorf("the identity lasts %v seconds", life)
	}

	jwk := registered["jwk"].(map[string]any)
	x, _ := b64.DecodeString(jwk["x"].(string))
	y, _ := b64.DecodeString(jwk["y"].(string))
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := b64.DecodeString(parts[2])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if len(sig) != 64 || !ecdsa.Verify(pub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Error("the identity's signature doesn't verify under the registered key")
	}
}
