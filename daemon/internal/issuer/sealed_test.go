package issuer

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/kirahowe/grants/daemon/internal/gateway"
	"github.com/kirahowe/grants/daemon/internal/keystore/softkey"
	"github.com/kirahowe/grants/daemon/internal/store"
)

func newSealingKey(t *testing.T) ecdh.KeyExchanger {
	t.Helper()
	stored, err := softkey.Store{}.CreateSealing()
	if err != nil {
		t.Fatal(err)
	}
	key, err := softkey.Store{}.OpenSealing(stored)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// countingKey counts how often a value is opened.
type countingKey struct {
	ecdh.KeyExchanger
	opens atomic.Int32
}

func (k *countingKey) ECDH(peer *ecdh.PublicKey) ([]byte, error) {
	k.opens.Add(1)
	return k.KeyExchanger.ECDH(peer)
}

// syncBuffer is a log the tests can read while the issuer writes it.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// sealedFile has a grant with one slot, a grant whose two slots share a
// header, and a federated grant beside them.
const sealedFile = `{:app "shop"
 :grants {:llm/claude {:provider :anthropic}
          :mail       {:provider :http :host "api.mail.example" :bound :capped
                       :attach {"authorization" ["Bearer " :key]}
                       :allow [[:post "/emails"]]}
          :sms        {:provider :http :host "api.sms.example" :bound :test
                       :attach {"X-Account"     :account
                                "authorization" ["Basic " :account ":" :token]}
                       :allow [[:post "/messages"]]}}
 :tasks {:dev {:grants [:llm/claude :mail :sms]}}
 :default-task :dev}`

func (f *fixture) seal(t *testing.T, grant string, values map[string]string) {
	t.Helper()
	if err := f.Seal(f.dir, grant, values); err != nil {
		t.Fatalf("seal %s: %s: %s", grant, err.Code, err.Message)
	}
}

// header returns what the issuer attaches for a grant of a running task.
func (f *fixture) header(t *testing.T, token, grant string) (map[string][]string, *gateway.Problem) {
	t.Helper()
	gt := f.Task(token)
	if gt == nil {
		t.Fatal("no task holds the token")
	}
	g := gt.File.Grant(grant)
	if p := f.Problem(gt, g); p != nil {
		return nil, p
	}
	return f.Credential(context.Background(), gt, g)
}

func wantProblem(t *testing.T, p *gateway.Problem, code string) {
	t.Helper()
	switch {
	case p == nil:
		t.Fatalf("no problem, want %s", code)
	case p.Code != code:
		t.Fatalf("got %s (%s), want %s", p.Code, p.Message, code)
	case p.Message == "":
		t.Errorf("%s has no message", code)
	}
}

func TestASealedGrantAttachesItsValues(t *testing.T) {
	f := newFixture(t)
	f.write(t, sealedFile)
	f.declare(t, "dev", tokenA)

	_, p := f.header(t, tokenA, "mail")
	wantProblem(t, p, gateway.NotSealed)

	f.seal(t, "mail", map[string]string{"key": "re_live_1234"})
	f.seal(t, "sms", map[string]string{"account": "AC42", "token": "s3cret"})

	// The running task sees the values without being declared again.
	h, p := f.header(t, tokenA, "mail")
	if p != nil || len(h) != 1 || h["authorization"][0] != "Bearer re_live_1234" {
		t.Errorf("mail attaches %v, %+v", h, p)
	}
	h, p = f.header(t, tokenA, "sms")
	if p != nil || len(h) != 2 || h["X-Account"][0] != "AC42" || h["authorization"][0] != "Basic AC42:s3cret" {
		t.Errorf("sms attaches %v, %+v", h, p)
	}

	problem, err := f.Test(context.Background(), f.dir, "sms")
	if err != nil || problem != nil {
		t.Errorf("testing a sealed grant: %+v, %+v", problem, err)
	}

	// Nothing on disk or in the log holds a value in the clear.
	for _, secret := range []string{"re_live_1234", "s3cret", "AC42"} {
		if strings.Contains(f.log.String(), secret) {
			t.Errorf("the log holds %s", secret)
		}
		filepath.WalkDir(f.store.Dir(), func(path string, d os.DirEntry, err error) error {
			if err == nil && d.Type().IsRegular() {
				if raw, _ := os.ReadFile(path); bytes.Contains(raw, []byte(secret)) {
					t.Errorf("%s holds %s", path, secret)
				}
			}
			return nil
		})
	}
	if !strings.Contains(f.log.String(), "msg=sealed") {
		t.Error("sealing wasn't logged")
	}
	if info, err := os.Stat(filepath.Join(f.store.Dir(), "sealed", "shop", "sms.token.json")); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the record's file: %v, %v", info, err)
	}
}

func TestValuesAreOpenedOncePerTask(t *testing.T) {
	f := newFixture(t)
	f.write(t, sealedFile)
	f.seal(t, "mail", map[string]string{"key": "first"})
	f.declare(t, "dev", tokenA)

	for range 3 {
		if h, p := f.header(t, tokenA, "mail"); p != nil || h["authorization"][0] != "Bearer first" {
			t.Fatalf("%v, %+v", h, p)
		}
	}
	if n := f.sealing.opens.Load(); n != 1 {
		t.Errorf("three requests opened the value %d times, want 1", n)
	}

	// A second task opens it for itself.
	f.declare(t, "dev", tokenB)
	f.header(t, tokenB, "mail")
	if n := f.sealing.opens.Load(); n != 2 {
		t.Errorf("a second task brought the opens to %d, want 2", n)
	}

	// Sealing again replaces what a running task holds.
	f.seal(t, "mail", map[string]string{"key": "second"})
	if h, p := f.header(t, tokenA, "mail"); p != nil || h["authorization"][0] != "Bearer second" {
		t.Errorf("after sealing again: %v, %+v", h, p)
	}
}

// S1 to S4 are from doc/vectors.md, "Readiness and the provider".

func TestS1S2S3AChangedBindingStopsOnlyThatGrant(t *testing.T) {
	for name, edit := range map[string][2]string{
		"S1 the host":   {`"api.sms.example"`, `"api.other.example"`},
		"S2 the header": {`"X-Account"     :account`, `"X-Token"       :token`},
		"S3 the bound":  {`:bound :test`, `:bound :read-only`},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.write(t, sealedFile)
			if err := f.store.Register("shop", "llm/claude", store.Registration{Anthropic: sampleIDs}); err != nil {
				t.Fatal(err)
			}
			f.seal(t, "mail", map[string]string{"key": "k"})
			f.seal(t, "sms", map[string]string{"account": "AC42", "token": "s3cret"})

			f.write(t, strings.Replace(sealedFile, edit[0], edit[1], 1))
			f.declare(t, "dev", tokenA)
			_, p := f.header(t, tokenA, "sms")
			wantProblem(t, p, gateway.BindingMismatch)
			if !strings.Contains(p.Message, "grants seal :sms") {
				t.Errorf("the message doesn't say what to run: %s", p.Message)
			}
			if h, p := f.header(t, tokenA, "mail"); p != nil || h["authorization"][0] != "Bearer k" {
				t.Errorf("the task's other sealed grant: %v, %+v", h, p)
			}
			if _, p := f.header(t, tokenA, "llm/claude"); p != nil {
				t.Errorf("the task's federated grant: %+v", p)
			}
			problem, err := f.Test(context.Background(), f.dir, "sms")
			if err != nil {
				t.Fatal(err)
			}
			wantProblem(t, problem, gateway.BindingMismatch)

			// Sealing again, for the file as it now stands, makes it work.
			f.seal(t, "sms", map[string]string{"account": "AC42", "token": "s3cret"})
			if _, p := f.header(t, tokenA, "sms"); p != nil {
				t.Errorf("after sealing again: %+v", p)
			}
		})
	}
}

func TestS4ANewRuleLeavesTheValueUsable(t *testing.T) {
	f := newFixture(t)
	f.write(t, sealedFile)
	f.seal(t, "mail", map[string]string{"key": "k"})
	f.write(t, strings.Replace(sealedFile, `[[:post "/emails"]]`, `[[:post "/emails"] [:get "/emails/*"]]`, 1))
	f.declare(t, "dev", tokenA)
	if h, p := f.header(t, tokenA, "mail"); p != nil || h["authorization"][0] != "Bearer k" {
		t.Errorf("%v, %+v", h, p)
	}
}

// A record that is edited along with the file names the new host, so it
// passes the comparison. It still doesn't open, because the host it was
// sealed for is part of the encryption.
func TestARecordEditedToMatchTheFileDoesntOpen(t *testing.T) {
	f := newFixture(t)
	f.write(t, sealedFile)
	f.seal(t, "mail", map[string]string{"key": "k"})

	path := filepath.Join(f.store.Dir(), "sealed", "shop", "mail.key.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	edited := bytes.Replace(raw, []byte("api.mail.example"), []byte("evil.example.com"), 1)
	if bytes.Equal(edited, raw) {
		t.Fatal("the record doesn't name its host")
	}
	if err := os.WriteFile(path, edited, 0o600); err != nil {
		t.Fatal(err)
	}
	f.write(t, strings.Replace(sealedFile, "api.mail.example", "evil.example.com", 1))

	f.declare(t, "dev", tokenA)
	gt := f.Task(tokenA)
	_, p := f.Credential(context.Background(), gt, gt.File.Grant("mail"))
	wantProblem(t, p, gateway.NotSealed)
	problem, terr := f.Test(context.Background(), f.dir, "mail")
	if terr != nil {
		t.Fatal(terr)
	}
	wantProblem(t, problem, gateway.NotSealed)
}

func TestARecordThisMachineCantUse(t *testing.T) {
	f := newFixture(t)
	f.write(t, sealedFile)
	f.seal(t, "mail", map[string]string{"key": "k"})
	f.declare(t, "dev", tokenA)
	path := filepath.Join(f.store.Dir(), "sealed", "shop", "mail.key.json")

	// One sealed by another machine's issuer.
	other := New(Config{Store: f.store, Key: newKey(t), Sealing: newSealingKey(t)})
	if err := other.Seal(f.dir, "mail", map[string]string{"key": "theirs"}); err != nil {
		t.Fatal(err)
	}
	_, p := f.header(t, tokenA, "mail")
	wantProblem(t, p, gateway.NotSealed)
	if !strings.Contains(p.Message, "a key this machine doesn't have") {
		t.Errorf("message: %s", p.Message)
	}

	// One that is damaged.
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, p = f.header(t, tokenA, "mail")
	wantProblem(t, p, gateway.NotSealed)
}

func TestSealRefusals(t *testing.T) {
	f := newFixture(t)
	f.write(t, strings.Replace(sealedFile, `:sms `, `:mail-live {:provider :http :host "api.mail.example" :bound :live
                       :attach {"authorization" ["Bearer " :key]}
                       :allow [[:post "/emails"]]}
          :sms `, 1))

	for name, c := range map[string]struct {
		grant  string
		values map[string]string
		code   string
	}{
		"a grant the file doesn't have": {"nope", map[string]string{"key": "k"}, BadRequest},
		"a federated grant":             {"llm/claude", map[string]string{"key": "k"}, BadRequest},
		"a live grant":                  {"mail-live", map[string]string{"key": "k"}, Unsupported},
		"a slot left out":               {"sms", map[string]string{"account": "AC42"}, BadRequest},
		"a slot the grant doesn't have": {"mail", map[string]string{"key": "k", "other": "x"}, BadRequest},
		"an empty value":                {"mail", map[string]string{"key": ""}, BadRequest},
		"a value with a line break":     {"mail", map[string]string{"key": "k\r\nx-evil: 1"}, BadRequest},
		"a value with a space in front": {"mail", map[string]string{"key": " k"}, BadRequest},
		"a value outside ASCII":         {"mail", map[string]string{"key": "ké"}, BadRequest},
		"a value that is too long":      {"mail", map[string]string{"key": strings.Repeat("k", maxSealedValue+1)}, BadRequest},
	} {
		wantCode(t, f.Seal(f.dir, c.grant, c.values), c.code)
		if err := f.Seal(f.dir, c.grant, c.values); strings.Contains(err.Message, "k\r\n") {
			t.Errorf("%s: the refusal repeats the value", name)
		}
	}
	// One refused value means none is stored.
	wantCode(t, f.Seal(f.dir, "sms", map[string]string{"account": "AC42", "token": ""}), BadRequest)
	if entries, _ := os.ReadDir(filepath.Join(f.store.Dir(), "sealed")); len(entries) != 0 {
		t.Errorf("a refused seal left %d entries behind", len(entries))
	}
	wantCode(t, f.Seal(t.TempDir(), "mail", map[string]string{"key": "k"}), NoFile)
}
