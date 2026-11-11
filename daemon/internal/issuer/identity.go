package issuer

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/v2"
	"fmt"
	"net/url"
	"time"

	"github.com/kirahowe/grants/daemon/internal/keystore"
)

// identityLifetime is how long a signed identity claims to last. A provider
// is told at setup to refuse anything longer than ten minutes, so a token
// signed now can't be kept for later.
const identityLifetime = 5 * time.Minute

var b64 = base64.RawURLEncoding

// signIdentity returns the JWT of doc/protocol.md section 4.1: a statement,
// signed with ES256, that the task named by sub is asking aud for a
// credential. A token is made for one exchange and never reused.
func signIdentity(key keystore.Key, iss, sub, aud string, now time.Time) (string, error) {
	header := struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
		Kid string `json:"kid"`
	}{"ES256", "JWT", Thumbprint(key.Public())}

	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	claims := struct {
		Iss string `json:"iss"`
		Sub string `json:"sub"`
		Aud string `json:"aud"`
		Iat int64  `json:"iat"`
		Exp int64  `json:"exp"`
		Jti string `json:"jti"`
	}{iss, sub, aud, now.Unix(), now.Add(identityLifetime).Unix(), b64.EncodeToString(nonce)}

	h, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	c, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signed := b64.EncodeToString(h) + "." + b64.EncodeToString(c)
	sig, err := key.Sign([]byte(signed))
	if err != nil {
		return "", fmt.Errorf("signing an identity: %w", err)
	}
	if len(sig) != 64 {
		return "", fmt.Errorf("signing an identity: the key returned %d bytes, and a signature is 64", len(sig))
	}
	return signed + "." + b64.EncodeToString(sig), nil
}

// coordinates returns a P-256 public key's x and y, each as 32 bytes in
// unpadded base64url, which is how a JWK writes them.
func coordinates(pub *ecdsa.PublicKey) (x, y string) {
	point, err := pub.Bytes() // 0x04 || X || Y
	if err != nil || len(point) != 65 {
		panic("issuer: the signing key isn't a P-256 key")
	}
	return b64.EncodeToString(point[1:33]), b64.EncodeToString(point[33:])
}

// Thumbprint returns the RFC 7638 thumbprint of a P-256 public key. It is
// the kid of every identity the key signs, so a provider that is given a
// second key can tell the two apart.
func Thumbprint(pub *ecdsa.PublicKey) string {
	x, y := coordinates(pub)
	// RFC 7638 fixes this form: the required members only, in this order,
	// with no whitespace.
	sum := sha256.Sum256([]byte(`{"crv":"P-256","kty":"EC","x":"` + x + `","y":"` + y + `"}`))
	return b64.EncodeToString(sum[:])
}

// JWK is a public signing key in the form a provider registers.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
}

// PublicJWK returns the key as a JWK.
func PublicJWK(pub *ecdsa.PublicKey) JWK {
	x, y := coordinates(pub)
	return JWK{Kty: "EC", Crv: "P-256", X: x, Y: y, Use: "sig", Alg: "ES256", Kid: Thumbprint(pub)}
}

// PublicKey returns the issuer's signing key as a provider registers it.
func (i *Issuer) PublicKey() JWK { return PublicJWK(i.cfg.Key.Public()) }

// NewIssuerURL makes the URL a new machine's issuer is known by. Nothing
// fetches it. A provider only compares it with the iss claim, so it is a
// name under a domain that can never resolve, with a random part that keeps
// two machines apart.
func NewIssuerURL() string {
	id := make([]byte, 10)
	if _, err := rand.Read(id); err != nil {
		panic(err)
	}
	return "https://issuer.grants.invalid/" + b64.EncodeToString(id)
}

// CheckIssuerURL reports whether a URL can be an issuer's name: https, a
// host, a path, and nothing that would need escaping inside a JWT.
func CheckIssuerURL(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil || u.String() != s {
		return fmt.Errorf("the issuer's URL has to be a plain https URL with no query, such as https://issuer.example.com/laptop, and %q isn't", s)
	}
	return nil
}
