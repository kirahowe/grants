package store

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kirahowe/grants/daemon/internal/providers/anthropic"
)

func TestStoreKeepsState(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "grants")
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s.Issuer() != "" {
		t.Errorf("a new store has the issuer %q", s.Issuer())
	}
	if _, ok := s.Registration("app", "llm/claude"); ok {
		t.Error("a new store has a registration")
	}
	if err := s.SetIssuer("https://issuer.example/a"); err != nil {
		t.Fatal(err)
	}
	ids := anthropic.IDs{Rule: "fdrl_1", Organization: "org", ServiceAccount: "svac_1", Workspace: "wrkspc_1"}
	if err := s.Register("app", "llm/claude", Registration{Anthropic: ids}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutKey("signing", []byte("stored form")); err != nil {
		t.Fatal(err)
	}

	again, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if again.Issuer() != "https://issuer.example/a" {
		t.Errorf("issuer %q", again.Issuer())
	}
	if r, ok := again.Registration("app", "llm/claude"); !ok || r.Anthropic != ids {
		t.Errorf("registration %+v, %v", r, ok)
	}
	if _, ok := again.Registration("app", "llm/other"); ok {
		t.Error("a grant that was never registered has a registration")
	}
	if key, err := again.Key("signing"); err != nil || string(key) != "stored form" {
		t.Errorf("key %q, %v", key, err)
	}
	if _, err := again.Key("sealing"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a key that was never made: %v", err)
	}
}

func TestIssuerIsSetOnce(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetIssuer("https://issuer.example/a"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetIssuer("https://issuer.example/a"); err != nil {
		t.Errorf("setting the same issuer again: %v", err)
	}
	if err := s.SetIssuer("https://issuer.example/b"); err == nil {
		t.Error("the issuer was changed")
	}
}

func TestModes(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "grants")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetIssuer("https://issuer.example/a"); err != nil {
		t.Fatal(err)
	}
	if err := s.PutKey("signing", []byte("x")); err != nil {
		t.Fatal(err)
	}
	log, err := s.OpenLog()
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	for path, want := range map[string]fs.FileMode{
		dir: 0o700, filepath.Join(dir, "keys"): 0o700,
		filepath.Join(dir, "state.json"): 0o600, filepath.Join(dir, "keys", "signing"): 0o600,
		filepath.Join(dir, "log.jsonl"): 0o600,
	} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s has mode %o, want %o", path, got, want)
		}
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Errorf("a temporary file was left behind: %s", e.Name())
		}
	}
}

func TestSealedRecords(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "grants"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sealed("shop", "plaid.sandbox", "secret"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a record that was never stored: %v", err)
	}
	if err := s.PutSealed("shop", "plaid.sandbox", "secret", []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := s.PutSealed("shop", "plaid.sandbox", "secret", []byte("two")); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Sealed("shop", "plaid.sandbox", "secret"); err != nil || string(got) != "two" {
		t.Errorf("read back %q, %v", got, err)
	}
	for path, want := range map[string]fs.FileMode{
		filepath.Join(s.Dir(), "sealed"):                                      0o700,
		filepath.Join(s.Dir(), "sealed", "shop"):                              0o700,
		filepath.Join(s.Dir(), "sealed", "shop", "plaid.sandbox.secret.json"): 0o600,
	} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s has mode %o, want %o", path, got, want)
		}
	}
	// A name that would leave the directory is refused, whatever it's for.
	for _, name := range []string{"", "..", "a/b", ".hidden", `a\b`} {
		if err := s.PutSealed(name, "g", "slot", []byte("x")); err == nil {
			t.Errorf("stored a record for the application %q", name)
		}
		if _, err := s.Sealed("shop", "g", name); err == nil || errors.Is(err, fs.ErrNotExist) {
			t.Errorf("read a record for the slot %q: %v", name, err)
		}
	}
}

func TestOpenRefusesStateItCantRead(t *testing.T) {
	for name, content := range map[string]string{
		"not JSON":          `{`,
		"an unknown member": `{"v":1,"issuer":"x","apps":{},"extra":true}`,
		"a later version":   `{"v":2,"issuer":"x","apps":{}}`,
		"a key twice":       `{"v":1,"issuer":"x","issuer":"y","apps":{}}`,
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(dir); err == nil {
			t.Errorf("%s: opened", name)
		}
	}
}

func TestLogRotatesAndReadsBack(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	log, err := s.OpenLog()
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	log.max = 64
	for _, line := range []string{"one", "two", "three", "four", "five"} {
		// Each line is 20 bytes, so the fourth doesn't fit in 64.
		if _, err := log.Write([]byte(`{"msg":"` + line + strings.Repeat(" ", 10-len(line)) + `"}` + "\n")); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(filepath.Join(s.Dir(), "log.jsonl.1")); err != nil {
		t.Fatalf("the log wasn't rotated: %v", err)
	}
	recent, err := log.Recent(4)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, line := range recent {
		got = append(got, strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(string(line), `{"msg":"`), `"}`)))
	}
	if strings.Join(got, " ") != "two three four five" {
		t.Errorf("recent lines %q", got)
	}
}
