package seal

import (
	"crypto/ecdh"
	"errors"
	"strings"
	"testing"

	"github.com/kirahowe/grants/daemon/internal/keystore/softkey"
	"github.com/kirahowe/grants/daemon/internal/policy"
)

const sample = `{:app "finance-aggregator"
 :grants {:plaid/sandbox {:provider :http :host "sandbox.plaid.com" :bound :test
                          :attach {"PLAID-SECRET"    :secret
                                   "PLAID-CLIENT-ID" :client-id
                                   "authorization"   ["Basic " :client-id ":" :secret]}
                          :allow [[:post "/transactions/sync"]]}}
 :tasks {:dev {:grants [:plaid/sandbox]}}}`

func newKey(t *testing.T) ecdh.KeyExchanger {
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

func grant(t *testing.T, file string) *policy.Grant {
	t.Helper()
	f, err := policy.Read([]byte(file))
	if err != nil {
		t.Fatal(err)
	}
	return f.Grant("plaid/sandbox")
}

func TestBindingOf(t *testing.T) {
	g := grant(t, sample)
	if got := g.Slots(); strings.Join(got, ",") != "secret,client-id" {
		t.Errorf("slots %v", got)
	}
	b := BindingOf("finance-aggregator", g, "secret")
	want := Binding{
		App: "finance-aggregator", Grant: "plaid/sandbox", Slot: "secret",
		Kind: "http", Host: "sandbox.plaid.com", Bound: "test",
		Attach: `[["PLAID-SECRET",{"slot":"secret"}],["authorization",["Basic ",{"slot":"client-id"},":",{"slot":"secret"}]]]`,
	}
	if b != want {
		t.Errorf("binding\n got %+v\nwant %+v", b, want)
	}
	if d := b.Differences(want); len(d) != 0 {
		t.Errorf("a binding differs from itself: %v", d)
	}
}

func TestSealAndOpen(t *testing.T) {
	key := newKey(t)
	b := BindingOf("finance-aggregator", grant(t, sample), "secret")
	r, err := Seal(key.PublicKey(), b, []byte("sandbox-secret-1"))
	if err != nil {
		t.Fatal(err)
	}
	if r.Binding() != b {
		t.Errorf("the record's binding is %+v", r.Binding())
	}
	if strings.Contains(r.Sealed, "sandbox") {
		t.Error("the sealed form holds the value in the clear")
	}

	raw, err := r.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	back, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	value, err := back.Open(key)
	if err != nil || string(value) != "sandbox-secret-1" {
		t.Fatalf("opened %q, %v", value, err)
	}

	again, err := Seal(key.PublicKey(), b, []byte("sandbox-secret-1"))
	if err != nil {
		t.Fatal(err)
	}
	if again.Sealed == r.Sealed {
		t.Error("sealing the same value twice gave the same bytes")
	}
}

// Every field of a record is bound into the encryption, so a record that
// was edited to claim another binding doesn't open.
func TestAnEditedRecordDoesntOpen(t *testing.T) {
	key := newKey(t)
	b := BindingOf("finance-aggregator", grant(t, sample), "secret")
	for name, edit := range map[string]func(*Record){
		"app":    func(r *Record) { r.App = "other" },
		"grant":  func(r *Record) { r.Grant = "plaid/live" },
		"slot":   func(r *Record) { r.Slot = "client-id" },
		"kind":   func(r *Record) { r.Kind = "value" },
		"host":   func(r *Record) { r.Host = "evil.example.com" },
		"bound":  func(r *Record) { r.Bound = "live" },
		"attach": func(r *Record) { r.Attach = []byte(`[["x-other",{"slot":"secret"}]]`) },
		"sealed": func(r *Record) { r.Sealed = r.Sealed[:len(r.Sealed)-2] + "AA" },
	} {
		r, err := Seal(key.PublicKey(), b, []byte("sandbox-secret-1"))
		if err != nil {
			t.Fatal(err)
		}
		edit(r)
		if value, err := r.Open(key); err == nil {
			t.Errorf("a record with its %s changed opened as %q", name, value)
		}
	}
}

func TestAnotherKey(t *testing.T) {
	b := BindingOf("finance-aggregator", grant(t, sample), "secret")
	r, err := Seal(newKey(t).PublicKey(), b, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	other := newKey(t)
	if _, err := r.Open(other); !errors.Is(err, ErrOtherKey) {
		t.Errorf("opening with another key: %v", err)
	}
	// A record that names the other key still doesn't open with it.
	r.Key = KeyID(other.PublicKey())
	if _, err := r.Open(other); err == nil || errors.Is(err, ErrOtherKey) {
		t.Errorf("opening a record that was pointed at another key: %v", err)
	}
}

func TestDifferences(t *testing.T) {
	sealed := BindingOf("finance-aggregator", grant(t, sample), "secret")
	for edit, want := range map[string]string{
		`"sandbox.plaid.com"`:       "the host (sealed for sandbox.plaid.com, and the file says production.plaid.com)",
		`:bound :test`:              "the bound (sealed as :test, and the file says :capped)",
		`"PLAID-SECRET"    :secret`: "the header it's attached in",
	} {
		replacement := map[string]string{
			`"sandbox.plaid.com"`:       `"production.plaid.com"`,
			`:bound :test`:              `:bound :capped`,
			`"PLAID-SECRET"    :secret`: `"X-PLAID-SECRET"  :secret`,
		}[edit]
		now := BindingOf("finance-aggregator", grant(t, strings.Replace(sample, edit, replacement, 1)), "secret")
		got := sealed.Differences(now)
		if len(got) != 1 || got[0] != want {
			t.Errorf("after changing %s: %v", edit, got)
		}
	}
	// A rule added to :allow changes nothing a value is bound to.
	now := BindingOf("finance-aggregator", grant(t, strings.Replace(sample, `[[:post "/transactions/sync"]]`, `[[:post "/transactions/sync"] [:post "/item/get"]]`, 1)), "secret")
	if d := sealed.Differences(now); len(d) != 0 {
		t.Errorf("a new rule changed the binding: %v", d)
	}
}

func TestParseRefusesWhatItDoesntKnow(t *testing.T) {
	for _, raw := range []string{
		`{"v":2,"app":"a","grant":"g","slot":"s","kind":"http","host":"h.example","bound":"test","attach":[],"key":"k","sealed":"x"}`,
		`{"v":1,"app":"a","grant":"g","slot":"s","kind":"http","host":"h.example","bound":"test","attach":[],"key":"k","sealed":"x","extra":1}`,
		`not json`,
	} {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("parsed %s", raw)
		}
	}
}

// A :value grant's one value is bound to the grant and its bound, and to
// being a value a task reads. A key sealed for the gateway to attach
// doesn't become readable because the file was edited to call it a value.
func TestAValueGrantsBinding(t *testing.T) {
	read := func(grant string) *policy.Grant {
		t.Helper()
		f, err := policy.Read([]byte(`{:app "shop" :grants {:db ` + grant + `} :tasks {}}`))
		if err != nil {
			t.Fatal(err)
		}
		return f.Grant("db")
	}
	value := read(`{:provider :value :bound :test}`)
	if got := value.Slots(); len(got) != 1 || got[0] != "value" {
		t.Errorf("slots %v", got)
	}
	b := BindingOf("shop", value, "value")
	if want := (Binding{App: "shop", Grant: "db", Slot: "value", Kind: "value", Bound: "test", Attach: "[]"}); b != want {
		t.Errorf("binding %+v", b)
	}

	key := newKey(t)
	r, err := Seal(key.PublicKey(), b, []byte("postgres://app:pw@db.example/app\nwith a second line"))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := r.Marshal()
	if strings.Contains(string(raw), `"host"`) {
		t.Errorf("a value's record names a host: %s", raw)
	}
	back, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := back.Open(key); err != nil || string(got) != "postgres://app:pw@db.example/app\nwith a second line" {
		t.Errorf("opened %q, %v", got, err)
	}

	attached := BindingOf("shop", read(`{:provider :http :host "api.example.com" :bound :test :attach {"x-key" :value} :allow []}`), "value")
	got := attached.Differences(b)
	if len(got) != 3 || got[0] != "how it's used (sealed for the gateway to attach to requests, and the file now has it for a task to read)" {
		t.Errorf("an attached key that the file now calls a value: %v", got)
	}
}
