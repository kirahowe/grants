package control

import (
	"bufio"
	"context"
	"encoding/json/v2"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kirahowe/grants/daemon/internal/issuer"
	"github.com/kirahowe/grants/daemon/internal/keystore/softkey"
	"github.com/kirahowe/grants/daemon/internal/providers/anthropic"
	"github.com/kirahowe/grants/daemon/internal/store"
)

const (
	tokenA = "gt1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	tokenB = "gt1bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

	file = `{:app "finance-aggregator"
 :grants {:llm/claude {:provider :anthropic}
          :plaid/live {:provider :http :host "production.plaid.com" :bound :live
                       :attach {"PLAID-SECRET" :secret} :allow [[:post "/x"]]}}
 :tasks {:dev {:grants [:llm/claude]} :live {:grants [:plaid/live]}}
 :default-task :dev}`
)

// daemon is a control server on a real Unix socket, over a temporary store
// and a project directory.
type daemon struct {
	socket  string
	project string
	issuer  *issuer.Issuer
	store   *store.Store
	refuse  bool // make the stand-in for Anthropic refuse the exchange
}

func start(t *testing.T) *daemon {
	t.Helper()
	// A Unix socket's path is limited to about 100 bytes, and the test
	// directory Go offers can be longer than that.
	short, err := os.MkdirTemp("", "gc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(short) })

	d := &daemon{socket: filepath.Join(short, "c.sock"), project: t.TempDir()}
	if err := os.WriteFile(filepath.Join(d.project, "grants.edn"), []byte(file), 0o644); err != nil {
		t.Fatal(err)
	}
	if d.store, err = store.Open(filepath.Join(short, "issuer")); err != nil {
		t.Fatal(err)
	}
	log, err := d.store.OpenLog()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { log.Close() })
	logger := slog.New(slog.NewJSONHandler(log, nil))

	stored, _ := softkey.Store{}.Create()
	key, _ := softkey.Store{}.Open(stored)
	sealing, _ := softkey.Store{}.OpenSealing(stored)
	d.issuer = issuer.New(issuer.Config{
		Store: d.store, Key: key, Sealing: sealing, BaseURL: "http://127.0.0.1:7465", Log: logger,
		Exchange: func(context.Context, string, anthropic.IDs) (anthropic.Token, error) {
			if d.refuse {
				return anthropic.Token{}, &anthropic.Refused{Status: 401}
			}
			return anthropic.Token{Value: "t", Lifetime: 10 * time.Minute}, nil
		},
	})
	l, err := net.Listen("unix", d.socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	srv := &Server{Issuer: d.issuer, Store: d.store, Log: log, Version: "0.1.0-test", Logger: logger}
	go srv.Serve(l)
	return d
}

// client is one connection.
type client struct {
	t    *testing.T
	conn net.Conn
	in   *bufio.Reader
}

func (d *daemon) dial(t *testing.T) *client {
	t.Helper()
	conn, err := net.Dial("unix", d.socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	return &client{t, conn, bufio.NewReader(conn)}
}

// hello dials and greets.
func (d *daemon) hello(t *testing.T) *client {
	t.Helper()
	c := d.dial(t)
	got := c.send(`{"id":0,"op":"hello","protocol":1,"client":"test 0"}`)
	if got.Error != nil {
		t.Fatalf("hello: %+v", got.Error)
	}
	return c
}

type answer struct {
	ID    int64          `json:"id"`
	OK    map[string]any `json:"ok"`
	Error *struct {
		Code, Message, Reason string
		Line                  int
	} `json:"error"`
}

func (c *client) send(line string) answer {
	c.t.Helper()
	if _, err := c.conn.Write([]byte(line + "\n")); err != nil {
		c.t.Fatal(err)
	}
	return c.read()
}

func (c *client) read() answer {
	c.t.Helper()
	raw, err := c.in.ReadBytes('\n')
	if err != nil {
		c.t.Fatalf("reading a reply: %v", err)
	}
	var a answer
	if err := json.Unmarshal(raw, &a, json.MatchCaseInsensitiveNames(true)); err != nil {
		c.t.Fatalf("reply %s: %v", raw, err)
	}
	if (a.OK == nil) == (a.Error == nil) {
		c.t.Fatalf("a reply has to carry exactly one of ok and error: %s", raw)
	}
	return a
}

// closed reports whether the daemon has closed the connection.
func (c *client) closed() bool {
	c.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err := c.in.ReadByte()
	return err != nil && !os.IsTimeout(err)
}

func (c *client) wantError(line, code string) answer {
	c.t.Helper()
	a := c.send(line)
	if a.Error == nil || a.Error.Code != code {
		c.t.Fatalf("%s: got %+v %+v, want %s", line, a.OK, a.Error, code)
	}
	if a.Error.Message == "" {
		c.t.Errorf("%s: the error has no message", line)
	}
	return a
}

func (d *daemon) declare(token, task string) string {
	return `{"id":1,"op":"declare","dir":"` + d.project + `","task":"` + task + `","token":"` + token + `"}`
}

func TestHello(t *testing.T) {
	d := start(t)
	c := d.dial(t)
	a := c.send(`{"id":7,"op":"hello","protocol":1,"client":"grants-clj 0.1.0"}`)
	if a.ID != 7 || a.OK["protocol"] != float64(1) || a.OK["daemon"] != "0.1.0-test" || a.OK["build"] != "unsigned" {
		t.Errorf("hello: %+v", a)
	}
}

func TestHelloIsRequiredFirst(t *testing.T) {
	d := start(t)
	c := d.dial(t)
	c.wantError(`{"id":1,"op":"status"}`, "bad_request")
	if !c.closed() {
		t.Error("the connection stayed open after a first message that wasn't hello")
	}
}

func TestUnsupportedVersion(t *testing.T) {
	d := start(t)
	c := d.dial(t)
	c.wantError(`{"id":0,"op":"hello","protocol":2,"client":"x"}`, "unsupported_version")
	if !c.closed() {
		t.Error("the connection stayed open after unsupported_version")
	}
}

func TestMalformedMessages(t *testing.T) {
	d := start(t)
	for name, line := range map[string]string{
		"not JSON":       `hello`,
		"no id":          `{"op":"hello","protocol":1,"client":"x"}`,
		"a string id":    `{"id":"1","op":"hello","protocol":1,"client":"x"}`,
		"no op":          `{"id":1}`,
		"a key twice":    `{"id":1,"id":2,"op":"hello","protocol":1,"client":"x"}`,
		"an array":       `[1]`,
		"an unknown key": `{"id":1,"op":"hello","protocol":1,"client":"x","extra":true}`,
		"a wrong type":   `{"id":1,"op":"hello","protocol":"1","client":"x"}`,
		"two objects":    `{"id":1,"op":"hello","protocol":1,"client":"x"}{"id":2}`,
	} {
		c := d.dial(t)
		a := c.send(line)
		if a.Error == nil || a.Error.Code != "bad_request" {
			t.Errorf("%s: %+v %+v", name, a.OK, a.Error)
		}
	}

	c := d.hello(t)
	c.wantError(`{"id":2,"op":"status","dir":"/x","extra":1}`, "bad_request")
	c.wantError(`{"id":3,"op":"frobnicate"}`, "bad_request")
	c.wantError(`{"id":4,"op":"hello","protocol":1,"client":"x"}`, "bad_request")
	// An unknown key or op doesn't end the connection.
	if a := c.send(`{"id":5,"op":"status"}`); a.Error != nil || a.ID != 5 {
		t.Errorf("status after bad requests: %+v", a)
	}
}

func TestALineOverTheLimit(t *testing.T) {
	d := start(t)
	c := d.hello(t)
	c.conn.SetDeadline(time.Now().Add(20 * time.Second))
	go c.conn.Write([]byte(`{"id":1,"op":"status","dir":"` + strings.Repeat("a", maxLine) + `"}` + "\n"))
	if a := c.read(); a.Error == nil || a.Error.Code != "bad_request" {
		t.Errorf("%+v", a)
	}
}

func TestDeclare(t *testing.T) {
	d := start(t)
	c := d.hello(t)
	a := c.send(d.declare(tokenA, "dev"))
	if a.Error != nil {
		t.Fatalf("%+v", a.Error)
	}
	if a.OK["app"] != "finance-aggregator" || a.OK["task"] != "dev" || a.OK["url"] != "http://127.0.0.1:7465/t/"+tokenA {
		t.Errorf("declare: %+v", a.OK)
	}
	if d.issuer.Task(tokenA) == nil {
		t.Fatal("no task after declare")
	}

	// T4: a second declare on one connection.
	c.wantError(d.declare(tokenB, "dev"), "bad_request")
	if d.issuer.Task(tokenA) == nil || d.issuer.Task(tokenB) != nil {
		t.Error("a refused second declare changed the tasks")
	}

	// T5: the token is held.
	other := d.hello(t)
	other.wantError(d.declare(tokenA, "dev"), "token_in_use")

	// T6: the holder's connection closes, for whatever reason.
	c.conn.Close()
	waitFor(t, "the task to end", func() bool { return d.issuer.Task(tokenA) == nil })

	// T7: the same token declares again, on the connection that was just
	// refused, and gets the same URL.
	a = other.send(d.declare(tokenA, ""))
	if a.Error != nil || a.OK["url"] != "http://127.0.0.1:7465/t/"+tokenA || a.OK["task"] != "dev" {
		t.Errorf("declaring again: %+v %+v", a.OK, a.Error)
	}
}

func TestDeclareErrors(t *testing.T) {
	d := start(t)
	c := d.hello(t)
	c.wantError(d.declare(tokenA, "live"), "unsupported") // T2
	c.wantError(d.declare(tokenA, "nope"), "no_task")
	c.wantError(d.declare("short", "dev"), "bad_request")
	c.wantError(`{"id":1,"op":"declare","dir":"`+t.TempDir()+`","token":"`+tokenA+`"}`, "no_file")
	c.wantError(`{"id":1,"op":"declare","dir":"`+d.project+`","token":"`+tokenA+`","session":true}`, "unsupported")
	c.wantError(`{"id":1,"op":"declare","dir":"`+d.project+`","token":"`+tokenA+`","file":"{}"}`, "bad_request")

	os.WriteFile(filepath.Join(d.project, "grants.edn"), []byte("{:app \"a\"\n :app \"b\"}"), 0o644)
	a := c.wantError(d.declare(tokenA, "dev"), "invalid_file")
	if a.Error.Reason != "duplicate_key" || a.Error.Line != 2 {
		t.Errorf("invalid_file: %+v", a.Error)
	}
	// None of those left a task, so the connection can still declare.
	os.WriteFile(filepath.Join(d.project, "grants.edn"), []byte(file), 0o644)
	if a := c.send(d.declare(tokenA, "dev")); a.Error != nil {
		t.Errorf("declare after refusals: %+v", a.Error)
	}
}

func TestIssuerRegisterTestStatus(t *testing.T) {
	d := start(t)
	c := d.hello(t)

	// Asking what the issuer is called is what gives it a name, so status
	// is how a command finds out that it has none yet.
	if before := c.send(`{"id":0,"op":"status"}`); before.Error != nil || before.OK["issuer"] != nil {
		t.Errorf("status before the issuer has a URL: %+v %+v", before.OK, before.Error)
	}
	a := c.send(`{"id":1,"op":"issuer"}`)
	if a.Error != nil {
		t.Fatalf("%+v", a.Error)
	}
	url, _ := a.OK["issuer"].(string)
	jwk, _ := a.OK["jwk"].(map[string]any)
	if !strings.HasPrefix(url, "https://issuer.grants.invalid/") || a.OK["kid"] == "" || jwk["kid"] != a.OK["kid"] || jwk["crv"] != "P-256" {
		t.Errorf("issuer: %+v", a.OK)
	}
	if again := c.send(`{"id":2,"op":"issuer"}`); again.OK["issuer"] != url {
		t.Errorf("the issuer's URL changed from %s to %v", url, again.OK["issuer"])
	}
	c.wantError(`{"id":3,"op":"issuer","url":"https://elsewhere.example/x"}`, "bad_request")
	c.wantError(`{"id":3,"op":"issuer","url":"http://plain.example/x"}`, "bad_request")
	if after := c.send(`{"id":3,"op":"status"}`); after.OK["issuer"] != url {
		t.Errorf("status says the issuer is %v, want %s", after.OK["issuer"], url)
	}

	dir := `"dir":"` + d.project + `"`
	status := c.send(`{"id":4,"op":"status",` + dir + `}`)
	grants, _ := status.OK["grants"].([]any)
	if status.OK["app"] != "finance-aggregator" || status.OK["build"] != "unsigned" || len(grants) != 2 {
		t.Fatalf("status: %+v", status.OK)
	}
	claude := grants[0].(map[string]any)
	if claude["name"] != "llm/claude" || claude["ready"] != false || claude["problem"].(map[string]any)["code"] != "not_registered" {
		t.Errorf("llm/claude before setup: %+v", claude)
	}
	if got := c.send(`{"id":5,"op":"test",` + dir + `,"grant":"llm/claude"}`); got.OK["ready"] != false {
		t.Errorf("test before setup: %+v", got.OK)
	}

	ids := `"anthropic":{"federation_rule_id":"fdrl_1","organization_id":"org","service_account_id":"svac_1","workspace_id":"wrkspc_1"}`
	c.wantError(`{"id":6,"op":"register",`+dir+`,"grant":"llm/claude"}`, "bad_request")
	c.wantError(`{"id":6,"op":"register",`+dir+`,"grant":"llm/claude","anthropic":{"federation_rule_id":"fdrl_1"}}`, "bad_request")
	c.wantError(`{"id":6,"op":"register",`+dir+`,"grant":"plaid/live",`+ids+`}`, "bad_request")
	c.wantError(`{"id":6,"op":"register",`+dir+`,"grant":"nope",`+ids+`}`, "bad_request")
	if got := c.send(`{"id":7,"op":"register",` + dir + `,"grant":"llm/claude",` + ids + `}`); got.Error != nil {
		t.Fatalf("register: %+v", got.Error)
	}
	if r, ok := d.store.Registration("finance-aggregator", "llm/claude"); !ok || r.Anthropic.Workspace != "wrkspc_1" {
		t.Errorf("stored registration %+v", r)
	}

	if got := c.send(`{"id":8,"op":"test",` + dir + `,"grant":"llm/claude"}`); got.OK["ready"] != true || got.OK["problem"] != nil {
		t.Errorf("test after setup: %+v", got.OK)
	}
	d.refuse = true
	got := c.send(`{"id":9,"op":"test",` + dir + `,"grant":"llm/claude"}`)
	if got.OK["ready"] != false || got.OK["problem"].(map[string]any)["code"] != "exchange_refused" {
		t.Errorf("test when the provider refuses: %+v", got.OK)
	}

	c.send(d.declare(tokenA, "dev"))
	status = c.send(`{"id":10,"op":"status"}`)
	tasks, _ := status.OK["tasks"].([]any)
	if len(tasks) != 1 || tasks[0].(map[string]any)["task"] != "dev" || status.OK["grants"] != nil {
		t.Errorf("status with a task and no dir: %+v", status.OK)
	}

	log := c.send(`{"id":11,"op":"log","limit":50}`)
	entries, _ := log.OK["entries"].([]any)
	var messages []string
	for _, e := range entries {
		messages = append(messages, e.(map[string]any)["msg"].(string))
	}
	joined := strings.Join(messages, ", ")
	for _, want := range []string{"registered", "exchange", "exchange refused", "task started"} {
		if !strings.Contains(joined, want) {
			t.Errorf("the log has no %q entry: %s", want, joined)
		}
	}
	if strings.Contains(string(mustRead(t, filepath.Join(d.store.Dir(), "log.jsonl"))), tokenA) {
		t.Error("the log holds a task token")
	}
}

func TestSeal(t *testing.T) {
	d := start(t)
	sealable := `{:app "shop"
 :grants {:llm/claude {:provider :anthropic}
          :sms  {:provider :http :host "api.sms.example" :bound :test
                 :attach {"X-Account"     :account
                          "authorization" ["Basic " :account ":" :token]}
                 :allow [[:post "/messages"]]}
          :live {:provider :http :host "api.sms.example" :bound :live
                 :attach {"authorization" :key} :allow [[:post "/messages"]]}}
 :tasks {:dev {:grants [:llm/claude :sms]}}}`
	if err := os.WriteFile(filepath.Join(d.project, "grants.edn"), []byte(sealable), 0o644); err != nil {
		t.Fatal(err)
	}
	c := d.hello(t)
	dir := `"dir":"` + d.project + `"`

	// status says what each grant is, so a command can ask for the right
	// values without reading the file itself.
	grants, _ := c.send(`{"id":1,"op":"status",` + dir + `}`).OK["grants"].([]any)
	if len(grants) != 3 {
		t.Fatalf("status: %+v", grants)
	}
	claude, sms := grants[0].(map[string]any), grants[1].(map[string]any)
	if claude["provider"] != "anthropic" || claude["slots"] != nil || claude["host"] != nil {
		t.Errorf("llm/claude: %+v", claude)
	}
	slots, _ := sms["slots"].([]any)
	if sms["provider"] != "http" || sms["host"] != "api.sms.example" || sms["bound"] != "test" || len(slots) != 2 ||
		sms["problem"].(map[string]any)["code"] != "not_sealed" {
		t.Fatalf("sms: %+v", sms)
	}
	account, token := slots[0].(map[string]any), slots[1].(map[string]any)
	if account["name"] != "account" || len(account["headers"].([]any)) != 2 || token["name"] != "token" || token["headers"].([]any)[0] != "authorization" {
		t.Errorf("sms's slots: %+v", slots)
	}

	values := `"values":{"account":"AC42","token":"s3cret-value"}`
	c.wantError(`{"id":2,"op":"seal",`+dir+`,"grant":"sms"}`, "bad_request")
	c.wantError(`{"id":2,"op":"seal",`+dir+`,"grant":"sms",`+values+`,"host":"x.example"}`, "bad_request")
	c.wantError(`{"id":2,"op":"seal",`+dir+`,"grant":"sms","values":{"account":"AC42"}}`, "bad_request")
	c.wantError(`{"id":2,"op":"seal",`+dir+`,"grant":"sms","values":{"account":"AC42","token":""}}`, "bad_request")
	c.wantError(`{"id":2,"op":"seal",`+dir+`,"grant":"nope",`+values+`}`, "bad_request")
	c.wantError(`{"id":2,"op":"seal",`+dir+`,"grant":"llm/claude",`+values+`}`, "bad_request")
	c.wantError(`{"id":2,"op":"seal",`+dir+`,"grant":"live","values":{"key":"k"}}`, "unsupported")
	c.wantError(`{"id":2,"op":"seal","dir":"`+t.TempDir()+`","grant":"sms",`+values+`}`, "no_file")
	if got := c.send(`{"id":3,"op":"test",` + dir + `,"grant":"sms"}`); got.OK["ready"] != false {
		t.Errorf("test after refused seals: %+v", got.OK)
	}

	if got := c.send(`{"id":4,"op":"seal",` + dir + `,"grant":"sms",` + values + `}`); got.Error != nil || len(got.OK) != 0 {
		t.Fatalf("seal: %+v %+v", got.OK, got.Error)
	}
	if got := c.send(`{"id":5,"op":"test",` + dir + `,"grant":"sms"}`); got.OK["ready"] != true {
		t.Errorf("test after sealing: %+v", got.OK)
	}
	grants, _ = c.send(`{"id":6,"op":"status",` + dir + `}`).OK["grants"].([]any)
	if sms = grants[1].(map[string]any); sms["ready"] != true || sms["problem"] != nil {
		t.Errorf("sms after sealing: %+v", sms)
	}

	log := string(mustRead(t, filepath.Join(d.store.Dir(), "log.jsonl")))
	if !strings.Contains(log, `"msg":"sealed"`) || !strings.Contains(log, `"grant":"sms"`) {
		t.Errorf("the log has no entry for the sealing: %s", log)
	}
	if strings.Contains(log, "s3cret-value") || strings.Contains(log, "AC42") {
		t.Error("the log holds a sealed value")
	}
}

// A launcher is given what the task's :env names: a base URL for a grant
// the gateway serves, the value itself for a :value grant, and a list of
// the variables it couldn't be given.
func TestDeclareGivesALauncherItsValues(t *testing.T) {
	d := start(t)
	withValues := `{:app "shop"
 :grants {:database-url {:provider :value :bound :test}
          :signing-key  {:provider :value :bound :test}
          :mail {:provider :http :host "api.mail.example" :bound :test
                 :attach {"authorization" :key} :allow [[:post "/emails"]]}}
 :tasks {:dev {:grants [:database-url :signing-key :mail]
               :env {"DATABASE_URL" :database-url
                     "SIGNING_KEY"  :signing-key
                     "MAIL_URL"     :mail}}}
 :default-task :dev}`
	if err := os.WriteFile(filepath.Join(d.project, "grants.edn"), []byte(withValues), 0o644); err != nil {
		t.Fatal(err)
	}
	c := d.hello(t)
	dir := `"dir":"` + d.project + `"`

	grants, _ := c.send(`{"id":1,"op":"status",` + dir + `}`).OK["grants"].([]any)
	url := grants[0].(map[string]any)
	slots, _ := url["slots"].([]any)
	if url["provider"] != "value" || url["bound"] != "test" || url["host"] != nil || len(slots) != 1 ||
		slots[0].(map[string]any)["name"] != "value" || len(slots[0].(map[string]any)["headers"].([]any)) != 0 {
		t.Errorf("status describes a value grant as %+v", url)
	}

	value := `postgres://app:pw@db.example/app\nsecond line` // as JSON writes a line break
	if got := c.send(`{"id":2,"op":"seal",` + dir + `,"grant":"database-url","values":{"value":"` + value + `"}}`); got.Error != nil {
		t.Fatalf("seal: %+v", got.Error)
	}
	got := c.send(d.declare(tokenA, ""))
	if got.Error != nil {
		t.Fatalf("declare: %+v", got.Error)
	}
	env, _ := got.OK["env"].(map[string]any)
	if env["DATABASE_URL"] != "postgres://app:pw@db.example/app\nsecond line" || env["MAIL_URL"] != "http://127.0.0.1:7465/t/"+tokenA+"/mail" || len(env) != 2 {
		t.Errorf("env: %+v", env)
	}
	unset, _ := got.OK["unset"].([]any)
	if len(unset) != 1 {
		t.Fatalf("unset: %+v", got.OK["unset"])
	}
	u := unset[0].(map[string]any)
	if u["name"] != "SIGNING_KEY" || u["grant"] != "signing-key" || u["problem"].(map[string]any)["code"] != "not_sealed" {
		t.Errorf("unset: %+v", u)
	}

	// A task with nothing unset says nothing about it.
	c2 := d.hello(t)
	c2.send(`{"id":1,"op":"seal",` + dir + `,"grant":"signing-key","values":{"value":"k"}}`)
	if got := c2.send(d.declare(tokenB, "dev")); got.OK["unset"] != nil {
		t.Errorf("unset with everything sealed: %+v", got.OK["unset"])
	}
	if log := string(mustRead(t, filepath.Join(d.store.Dir(), "log.jsonl"))); strings.Contains(log, "postgres") {
		t.Error("the log holds a value")
	}
}

func TestAnotherUsersConnectionIsClosed(t *testing.T) {
	d := start(t)
	short, _ := os.MkdirTemp("", "gc")
	t.Cleanup(func() { os.RemoveAll(short) })
	l, err := net.Listen("unix", filepath.Join(short, "c.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	srv := &Server{Issuer: d.issuer, Store: d.store, SameUser: func(net.Conn) bool { return false }}
	go srv.Serve(l)

	conn, err := net.Dial("unix", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.Write([]byte(`{"id":0,"op":"hello","protocol":1,"client":"x"}` + "\n"))
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := conn.Read(make([]byte, 1)); n != 0 || err == nil || os.IsTimeout(err) {
		t.Errorf("read %d bytes, %v. Want the connection closed with nothing said", n, err)
	}
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !done() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
