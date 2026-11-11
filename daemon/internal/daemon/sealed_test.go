package daemon

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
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

const sealedFile = `{:app "shop"
 :grants {:mail {:provider :http :host "api.mail.example" :bound :capped
                 :attach {"authorization" ["Bearer " :key]}
                 :allow [[:post "/emails"]]}
          :database-url {:provider :value :bound :test}}
 :tasks {:dev   {:grants [:mail :database-url]}
         :agent {:grants [:mail]}}
 :default-task :dev}`

// api stands in for a provider that only has API keys. It answers every
// request and remembers what it saw.
type api struct {
	*httptest.Server
	mu   sync.Mutex
	seen []*http.Request
}

func newAPI(t *testing.T) *api {
	a := &api{}
	a.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		a.mu.Lock()
		a.seen = append(a.seen, r)
		a.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"id":"email_1"}`))
	}))
	t.Cleanup(a.Close)
	return a
}

func (a *api) requests() []*http.Request {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]*http.Request(nil), a.seen...)
}

func (a *api) transport() http.RoundTripper {
	pool := x509.NewCertPool()
	pool.AddCert(a.Certificate())
	return &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, a.Listener.Addr().String())
		},
		TLSClientConfig:    &tls.Config{RootCAs: pool, ServerName: "example.com"},
		DisableCompression: true,
	}
}

// running is a daemon over a directory, with a connection to its control
// socket.
type running struct {
	*ctlClient
	stop func()
}

// run starts a daemon over dir. Calling stop ends it and waits, so a second
// one can be started over the same directory.
func run(t *testing.T, dir string, transport http.RoundTripper) *running {
	t.Helper()
	ctl, err := net.Listen("unix", filepath.Join(dir, "control.sock"))
	if err != nil {
		t.Fatal(err)
	}
	gw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Options{
			Dir: filepath.Join(dir, "issuer"), Keys: softkey.Store{}, Build: issuer.Development, Version: "test",
			Control: ctl, Gateway: []net.Listener{gw}, Transport: transport,
		})
	}()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Error("the daemon didn't stop")
			}
		})
	}
	t.Cleanup(stop)

	conn, err := net.Dial("unix", ctl.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	c := &ctlClient{t, conn, bufio.NewReader(conn)}
	c.call(`{"id":0,"op":"hello","protocol":1,"client":"test"}`)
	return &running{c, stop}
}

// second opens another connection to the control socket of the daemon over dir.
func second(t *testing.T, dir string) *ctlClient {
	t.Helper()
	conn, err := net.Dial("unix", filepath.Join(dir, "control.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	c := &ctlClient{t, conn, bufio.NewReader(conn)}
	c.call(`{"id":0,"op":"hello","protocol":1,"client":"test"}`)
	return c
}

func post(t *testing.T, url string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest("POST", url, strings.NewReader(`{"to":"a@example.com"}`))
	// What an SDK sends when it's given a placeholder for its key.
	req.Header.Set("Authorization", "Bearer grants-placeholder")
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp, string(body)
}

// TestSealedGrantEndToEnd is the second milestone in miniature: a key for
// a provider that has nothing better is sealed over the control socket,
// and a task uses it through the gateway without ever holding it.
func TestSealedGrantEndToEnd(t *testing.T) {
	a := newAPI(t)
	short, err := os.MkdirTemp("", "gd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(short) })
	project := t.TempDir()
	if err := os.WriteFile(filepath.Join(project, "grants.edn"), []byte(sealedFile), 0o644); err != nil {
		t.Fatal(err)
	}
	dir := `"dir":"` + project + `"`
	declare := `{"id":1,"op":"declare",` + dir + `,"token":"` + token + `"}`

	d := run(t, short, a.transport())
	url, _ := d.call(declare)["url"].(string)

	// Before anything is sealed the task runs, and the grant says what to
	// do.
	client := &http.Client{Timeout: 10 * time.Second}
	if info := get(t, client, url); !strings.Contains(info.body, `"ready":false`) || !strings.Contains(info.body, "grants seal :mail") {
		t.Errorf("the task's description before sealing: %s", info.body)
	}
	resp, body := post(t, url+"/mail/emails")
	if resp.StatusCode != 409 || resp.Header.Get("Grants-Error") != "not_sealed" {
		t.Errorf("a request before sealing: %d %s", resp.StatusCode, body)
	}

	status := d.call(`{"id":2,"op":"status",` + dir + `}`)
	mail := status["grants"].([]any)[0].(map[string]any)
	slot := mail["slots"].([]any)[0].(map[string]any)
	if mail["provider"] != "http" || mail["host"] != "api.mail.example" || mail["bound"] != "capped" ||
		slot["name"] != "key" || slot["headers"].([]any)[0] != "authorization" {
		t.Errorf("status describes the grant as %v", mail)
	}

	d.call(`{"id":3,"op":"seal",` + dir + `,"grant":"mail","values":{"key":"re_live_1234"}}`)
	if test := d.call(`{"id":4,"op":"test",` + dir + `,"grant":"mail"}`); test["ready"] != true {
		t.Fatalf("the grant doesn't work after sealing: %v", test)
	}

	// The same running task can use it at once.
	resp, body = post(t, url+"/mail/emails")
	if resp.StatusCode != 200 || body != `{"id":"email_1"}` {
		t.Fatalf("a request after sealing: %d %s", resp.StatusCode, body)
	}
	seen := a.requests()
	if len(seen) != 1 {
		t.Fatalf("the provider saw %d requests, want 1", len(seen))
	}
	if seen[0].Host != "api.mail.example" || seen[0].RequestURI != "/emails" || seen[0].Header.Get("Authorization") != "Bearer re_live_1234" {
		t.Errorf("the provider saw %s %s with Authorization %q", seen[0].Host, seen[0].RequestURI, seen[0].Header.Get("Authorization"))
	}
	if strings.Contains(body, "re_live_1234") || strings.Contains(get(t, client, url).body, "re_live_1234") {
		t.Error("the task was shown the key")
	}

	// An operation the grant doesn't list never reaches the provider.
	resp, _ = post(t, url+"/mail/domains")
	if resp.StatusCode != 403 || resp.Header.Get("Grants-Error") != "operation_not_allowed" || len(a.requests()) != 1 {
		t.Errorf("a refused operation: %d, and the provider saw %d requests", resp.StatusCode, len(a.requests()))
	}

	// A :value grant is the other kind of sealed secret: the task is
	// handed it, and nothing is forwarded.
	if got := get(t, client, url+"/database-url/value"); got.status != 409 || !strings.Contains(got.body, "grants seal :database-url") {
		t.Errorf("a value before sealing: %d %s", got.status, got.body)
	}
	d.call(`{"id":5,"op":"seal",` + dir + `,"grant":"database-url","values":{"value":"postgres://app:pw@db.example/app"}}`)
	if got := get(t, client, url+"/database-url/value"); got.status != 200 || got.body != `{"value":"postgres://app:pw@db.example/app"}` {
		t.Errorf("a value after sealing: %d %s", got.status, got.body)
	}
	if len(a.requests()) != 1 {
		t.Errorf("reading a value reached the provider: it saw %d requests", len(a.requests()))
	}
	// A task that doesn't list the grant can't read it.
	agent := second(t, short)
	other, _ := agent.call(`{"id":1,"op":"declare",` + dir + `,"task":"agent","token":"gt1` + strings.Repeat("d", 52) + `"}`)["url"].(string)
	if got := get(t, client, other+"/database-url/value"); got.status != 403 || !strings.Contains(got.body, "grant_not_in_task") {
		t.Errorf("a value read by a task that doesn't list it: %d %s", got.status, got.body)
	}

	// The key outlives the daemon: a new one over the same directory
	// opens it.
	d.stop()
	if err := os.Remove(filepath.Join(short, "control.sock")); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	d = run(t, short, a.transport())
	url, _ = d.call(declare)["url"].(string)
	resp, body = post(t, url+"/mail/emails")
	seen = a.requests()
	if resp.StatusCode != 200 || len(seen) != 2 || seen[1].Header.Get("Authorization") != "Bearer re_live_1234" {
		t.Errorf("a request after a restart: %d %s", resp.StatusCode, body)
	}
	if got := get(t, client, url+"/database-url/value"); got.status != 200 || !strings.Contains(got.body, "postgres://app:pw@db.example/app") {
		t.Errorf("a value after a restart: %d %s", got.status, got.body)
	}

	// Nothing the daemon keeps holds the key in the clear.
	filepath.WalkDir(filepath.Join(short, "issuer"), func(path string, entry os.DirEntry, err error) error {
		if err != nil || !entry.Type().IsRegular() {
			return err
		}
		if raw, _ := os.ReadFile(path); strings.Contains(string(raw), "re_live_1234") || strings.Contains(string(raw), "postgres") {
			t.Errorf("%s holds a sealed value in the clear", path)
		}
		if info, _ := entry.Info(); info.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %o", path, info.Mode().Perm())
		}
		return nil
	})
	for _, name := range []string{"keys/sealing", "sealed/shop/mail.key.json", "sealed/shop/database-url.value.json"} {
		if _, err := os.Stat(filepath.Join(short, "issuer", name)); err != nil {
			t.Errorf("the daemon keeps no %s: %v", name, err)
		}
	}
	raw, _ := os.ReadFile(filepath.Join(short, "issuer", "log.jsonl"))
	if !strings.Contains(string(raw), `"msg":"sealed"`) {
		t.Error("the log has no entry for the sealing")
	}
}
