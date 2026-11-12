package issuer

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/json/v2"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/kirahowe/grants/daemon/internal/keystore"
	"github.com/kirahowe/grants/daemon/internal/keystore/softkey"
)

func newKey(t *testing.T) keystore.Key {
	t.Helper()
	stored, err := softkey.Store{}.Create()
	if err != nil {
		t.Fatal(err)
	}
	key, err := softkey.Store{}.Open(stored)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestSignIdentity(t *testing.T) {
	key := newKey(t)
	now := time.Unix(1794400000, 0)
	token, err := signIdentity(key, "https://issuer.example/laptop", "finance-aggregator:dev", "https://api.anthropic.com", now)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("a token of %d parts", len(parts))
	}

	var header map[string]string
	decode(t, parts[0], &header)
	want := map[string]string{"alg": "ES256", "typ": "JWT", "kid": Thumbprint(key.Public())}
	if len(header) != len(want) {
		t.Errorf("header %v", header)
	}
	for k, v := range want {
		if header[k] != v {
			t.Errorf("header %s = %q, want %q", k, header[k], v)
		}
	}

	var claims struct {
		Iss, Sub, Aud, Jti string
		Iat, Exp           int64
	}
	decode(t, parts[1], &claims)
	if claims.Iss != "https://issuer.example/laptop" || claims.Sub != "finance-aggregator:dev" || claims.Aud != "https://api.anthropic.com" {
		t.Errorf("claims %+v", claims)
	}
	if claims.Iat != now.Unix() || claims.Exp-claims.Iat != 300 {
		t.Errorf("iat %d, exp %d, want five minutes from %d", claims.Iat, claims.Exp, now.Unix())
	}
	if len(claims.Jti) < 20 {
		t.Errorf("jti %q is too short to be unique", claims.Jti)
	}

	sig, err := b64.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		t.Fatalf("signature of %d bytes, %v", len(sig), err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(key.Public(), digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Error("the signature doesn't verify")
	}

	again, err := signIdentity(key, "https://issuer.example/laptop", "finance-aggregator:dev", "https://api.anthropic.com", now)
	if err != nil {
		t.Fatal(err)
	}
	var first, second struct{ Jti string }
	decode(t, parts[1], &first)
	decode(t, strings.Split(again, ".")[1], &second)
	if first.Jti == second.Jti {
		t.Error("two tokens share a jti")
	}
}

func decode(t *testing.T, part string, into any) {
	t.Helper()
	raw, err := b64.DecodeString(part)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, into, json.MatchCaseInsensitiveNames(true)); err != nil {
		t.Fatal(err)
	}
}

// The key is the ES256 example from RFC 7515, appendix A.3. The expected
// thumbprint was computed with OpenSSL from the form RFC 7638 fixes.
func TestThumbprint(t *testing.T) {
	x, _ := b64.DecodeString("f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU")
	y, _ := b64.DecodeString("x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0")
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
	if err != nil {
		t.Fatal(err)
	}
	const want = "oKIywvGUpTVTyxMQ3bwIIeQUudfr_CkLMjCE19ECD-U"
	if got := Thumbprint(pub); got != want {
		t.Errorf("thumbprint %s, want %s", got, want)
	}
	jwk := PublicJWK(pub)
	if jwk.X != "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU" || jwk.Y != "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0" || jwk.Kid != want {
		t.Errorf("jwk %+v", jwk)
	}
	if jwk.Kty != "EC" || jwk.Crv != "P-256" || jwk.Alg != "ES256" || jwk.Use != "sig" {
		t.Errorf("jwk %+v", jwk)
	}
}

func TestIssuerURL(t *testing.T) {
	for _, ok := range []string{
		"https://id.example.com",
		"https://id.example.com/laptop",
		"https://kira.github.io/id/laptop",
		NewIssuerURL(),
	} {
		if err := CheckIssuerURL(ok); err != nil {
			t.Errorf("%s was refused: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"http://id.example.com/laptop",
		"https://id.example.com/",        // a provider compares it byte for byte
		"https://id.example.com/laptop/", // and the documents' addresses add to it
		"https://id.example.com/laptop?x=1",
		"https://id.example.com/laptop#x",
		"https://kira@id.example.com/laptop",
		"https://id.example.com/a b",
		"id.example.com/laptop",
		"",
	} {
		if err := CheckIssuerURL(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}

	if made := NewIssuerURL(); Fetchable(made) || made == NewIssuerURL() {
		t.Errorf("a made-up name, %s, has to be one nothing can fetch, and a new one each time", made)
	}
	if Fetchable("https://invalid/x") || !Fetchable("https://id.example.com/laptop") || !Fetchable("https://notinvalid/x") {
		t.Error("Fetchable goes by the .invalid domain and nothing else")
	}
}

// The discovery document has the members AWS's page on OIDC providers says
// it reads, and names the key set beside it.
func TestDiscovery(t *testing.T) {
	doc, err := json.Marshal(NewDiscovery("https://id.example.com/laptop"))
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"issuer":"https://id.example.com/laptop",` +
		`"jwks_uri":"https://id.example.com/laptop/.well-known/jwks.json",` +
		`"claims_supported":["aud","exp","iat","iss","jti","sub"],` +
		`"response_types_supported":["id_token"],` +
		`"subject_types_supported":["public"],` +
		`"id_token_signing_alg_values_supported":["ES256"]}`
	if string(doc) != want {
		t.Errorf("the discovery document is\n%s\nwant\n%s", doc, want)
	}
}
