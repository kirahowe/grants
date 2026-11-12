package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kirahowe/grants/daemon/internal/issuer"
)

func newJWK(t *testing.T) issuer.JWK {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return issuer.PublicJWK(&key.PublicKey)
}

// site is a static host: it serves a directory at /laptop, the way the
// owner's own host would serve the files grants issuer --write made.
type site struct {
	dir    string
	server *httptest.Server
	iss    issuerInfo
	client *http.Client
	asJSON bool // serve everything as application/json, as a host should
}

func newSite(t *testing.T) *site {
	t.Helper()
	s := &site{dir: t.TempDir()}
	files := http.StripPrefix("/laptop", http.FileServer(http.Dir(s.dir)))
	s.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.asJSON {
			w.Header().Set("Content-Type", "application/json")
		}
		files.ServeHTTP(w, r)
	}))
	t.Cleanup(s.server.Close)
	jwk := newJWK(t)
	s.iss = issuerInfo{Issuer: s.server.URL + "/laptop", Kid: jwk.Kid, JWK: jwk}
	s.client = s.server.Client()
	s.client.CheckRedirect = fetcher().CheckRedirect
	return s
}

func (s *site) publish(t *testing.T, iss issuerInfo) {
	t.Helper()
	var out bytes.Buffer
	if err := writeIssuerFiles(&out, s.dir, iss); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"openid-configuration", "jwks.json", s.dir, iss.Issuer, "can sign as this machine"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("writing the files didn't mention %q:\n%s", want, out.String())
		}
	}
}

func TestCheckPublished(t *testing.T) {
	s := newSite(t)

	// Nothing is there yet, so the check stops at the first document.
	found := checkPublished(s.client, s.iss)
	if len(found) != 1 || !strings.Contains(found[0].Problem, "404") || found[0].URL != s.iss.Issuer+"/.well-known/openid-configuration" {
		t.Errorf("with nothing published: %+v", found)
	}

	// The files as written, on a host that goes by file extension. The
	// discovery document has none, so it isn't served as JSON.
	s.publish(t, s.iss)
	found = checkPublished(s.client, s.iss)
	if len(found) != 2 || found[0].Problem != "" || found[1].Problem != "" {
		t.Fatalf("with the files published: %+v", found)
	}
	if found[1].URL != s.iss.Issuer+"/.well-known/jwks.json" || len(found[1].Notes) != 0 {
		t.Errorf("the key set: %+v", found[1])
	}
	if len(found[0].Notes) != 1 || !strings.Contains(found[0].Notes[0], "application/json") {
		t.Errorf("a discovery document that isn't served as JSON should be noted: %+v", found[0])
	}
	s.asJSON = true
	if found = checkPublished(s.client, s.iss); len(found) != 2 || found[0].Problem != "" || len(found[0].Notes) != 0 {
		t.Errorf("served as JSON: %+v", found)
	}

	// A key set that holds a second key works, and the owner is told.
	other := newJWK(t)
	both, _ := json.Marshal(issuer.KeySet{Keys: []issuer.JWK{other, s.iss.JWK}})
	keys := filepath.Join(s.dir, ".well-known", "jwks.json")
	if err := os.WriteFile(keys, both, 0o644); err != nil {
		t.Fatal(err)
	}
	if found = checkPublished(s.client, s.iss); found[1].Problem != "" || len(found[1].Notes) != 1 || !strings.Contains(found[1].Notes[0], "one other key") {
		t.Errorf("a key set with a second key: %+v", found[1])
	}

	// Another machine's key under this machine's kid isn't this machine's.
	other.Kid = s.iss.Kid
	wrong, _ := json.Marshal(issuer.KeySet{Keys: []issuer.JWK{other}})
	os.WriteFile(keys, wrong, 0o644)
	if found = checkPublished(s.client, s.iss); !strings.Contains(found[1].Problem, "isn't in it") {
		t.Errorf("a key set without this machine's key: %+v", found[1])
	}
	os.WriteFile(keys, []byte("<html>not found</html>"), 0o644)
	if found = checkPublished(s.client, s.iss); !strings.Contains(found[1].Problem, "isn't the JSON") {
		t.Errorf("a key set that isn't JSON: %+v", found[1])
	}

	// Files written for one address and served at another.
	elsewhere := s.iss
	elsewhere.Issuer = "https://id.example.com/desktop"
	s.publish(t, elsewhere)
	if found = checkPublished(s.client, s.iss); len(found) != 1 || !strings.Contains(found[0].Problem, `"https://id.example.com/desktop"`) {
		t.Errorf("a document for another issuer: %+v", found)
	}
}

func TestCheckPublishedRedirect(t *testing.T) {
	server := httptest.NewTLSServer(http.RedirectHandler("https://elsewhere.example/", http.StatusMovedPermanently))
	defer server.Close()
	client := server.Client()
	client.CheckRedirect = fetcher().CheckRedirect
	found := checkPublished(client, issuerInfo{Issuer: server.URL})
	if len(found) != 1 || !strings.Contains(found[0].Problem, "301") || !strings.Contains(found[0].Problem, "https://elsewhere.example/") {
		t.Errorf("a redirect: %+v", found)
	}
}

func TestReportIssuer(t *testing.T) {
	s := newSite(t)
	s.asJSON = true

	var out bytes.Buffer
	err := reportIssuer(&out, s.iss, s.client)
	if status, ok := err.(exitStatus); !ok || status != 1 {
		t.Errorf("with nothing published the status was %v", err)
	}
	for _, want := range []string{"issuer  " + s.iss.Issuer, "key     " + s.iss.Kid, `{"keys":[{"kty":"EC"`, "FAIL  " + s.iss.Issuer, "grants issuer --write"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the report has no %q:\n%s", want, out.String())
		}
	}

	s.publish(t, s.iss)
	out.Reset()
	if err := reportIssuer(&out, s.iss, s.client); err != nil {
		t.Errorf("with the files published: %v\n%s", err, out.String())
	}
	if strings.Count(out.String(), "  ok    "+s.iss.Issuer+"/.well-known/") != 2 || strings.Contains(out.String(), "FAIL") {
		t.Errorf("the report:\n%s", out.String())
	}

	// A made-up name is never fetched: the client here would fail the test
	// by panicking if it were used.
	out.Reset()
	made := issuerInfo{Issuer: issuer.NewIssuerURL(), Kid: s.iss.Kid, JWK: s.iss.JWK}
	if err := reportIssuer(&out, made, nil); err != nil || !strings.Contains(out.String(), "Nothing can fetch this name") {
		t.Errorf("a made-up name: %v\n%s", err, out.String())
	}
	if err := writeIssuerFiles(&out, t.TempDir(), made); err == nil || !strings.Contains(err.Error(), "nowhere to publish") {
		t.Errorf("writing files for a made-up name: %v", err)
	}
}

func TestAskIssuerURL(t *testing.T) {
	var out bytes.Buffer
	got, err := askIssuerURL(answers(
		"id.example.com/laptop",           // not a URL
		"https://id.example.com/laptop/",  // a slash at the end
		"https://issuer.grants.invalid/x", // a name nothing can fetch
		"  https://id.example.com/laptop  ",
	), &out)
	if err != nil || got != "https://id.example.com/laptop" {
		t.Errorf("got %q, %v", got, err)
	}
	for _, said := range []string{"can't be changed later", "can sign as this machine", "no slash at the end", "Nothing can fetch https://issuer.grants.invalid/x"} {
		if !strings.Contains(out.String(), said) {
			t.Errorf("the owner wasn't told %q:\n%s", said, out.String())
		}
	}
	if strings.Count(out.String(), "Issuer address: ") != 4 {
		t.Errorf("the question was asked %d times, want 4", strings.Count(out.String(), "Issuer address: "))
	}

	// Declining is an empty line, and the daemon then makes up the name.
	if got, err := askIssuerURL(answers(""), &out); err != nil || got != "" {
		t.Errorf("an empty answer: %q, %v", got, err)
	}
	if _, err := askIssuerURL(bufio.NewReader(strings.NewReader("")), &out); err == nil {
		t.Error("input that ends was taken as an answer")
	}
}

// TestIssuerCommand drives grants issuer against a daemon.
func TestIssuerCommand(t *testing.T) {
	m := newMachine(t)

	// Looking doesn't choose. A second look says the same.
	for range 2 {
		out, code := m.grants("", "issuer")
		if code != 0 || !strings.Contains(out, "no address yet") || !strings.Contains(out, "grants issuer --url") {
			t.Fatalf("with no issuer: status %d\n%s", code, out)
		}
	}
	site := filepath.Join(t.TempDir(), "site")
	if out, code := m.grants("", "issuer", "--write", site); code != 1 || !strings.Contains(out, "no address yet") {
		t.Errorf("--write with no issuer: status %d\n%s", code, out)
	}
	if out, code := m.grants("", "issuer", "--url", "https://id.example.com/laptop/"); code != 1 || !strings.Contains(out, "no slash at the end") {
		t.Errorf("an address that ends in a slash: status %d\n%s", code, out)
	}

	// Choosing and writing in one go.
	out, code := m.grants("", "issuer", "--url", "https://id.example.com/laptop", "--write", site)
	if code != 0 {
		t.Fatalf("--url with --write: status %d\n%s", code, out)
	}
	var doc issuer.Discovery
	var set issuer.KeySet
	for name, into := range map[string]any{"openid-configuration": &doc, "jwks.json": &set} {
		raw, err := os.ReadFile(filepath.Join(site, ".well-known", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, into); err != nil {
			t.Fatalf("%s: %v\n%s", name, err, raw)
		}
		if strings.Contains(string(raw), `"d"`) {
			t.Errorf("%s holds a private member:\n%s", name, raw)
		}
	}
	if doc.Issuer != "https://id.example.com/laptop" || doc.JWKSURI != "https://id.example.com/laptop/.well-known/jwks.json" {
		t.Errorf("the discovery document: %+v", doc)
	}
	if len(set.Keys) != 1 || set.Keys[0].Crv != "P-256" || set.Keys[0].Kid == "" || set.Keys[0].Alg != "ES256" {
		t.Errorf("the key set: %+v", set)
	}

	// The address is chosen once.
	if out, code := m.grants("", "issuer", "--url", "https://elsewhere.example/x"); code != 1 || !strings.Contains(out, "already https://id.example.com/laptop") {
		t.Errorf("a second address: status %d\n%s", code, out)
	}
	if _, code := m.grants("", "issuer", "--url", "https://id.example.com/laptop", "--write", site); code != 0 {
		t.Errorf("the same address again: status %d", code)
	}

	// A machine whose issuer has a made-up name has nothing to publish.
	made := newMachine(t)
	if out, code := made.grants("", "issuer", "--url", "https://issuer.grants.invalid/abc"); code != 0 || !strings.Contains(out, "Nothing can fetch this name") || !strings.Contains(out, `{"keys":[`) {
		t.Errorf("a made-up name: status %d\n%s", code, out)
	}
	if out, code := made.grants("", "issuer", "--write", site); code != 1 || !strings.Contains(out, "nowhere to publish") {
		t.Errorf("--write for a made-up name: status %d\n%s", code, out)
	}
}
