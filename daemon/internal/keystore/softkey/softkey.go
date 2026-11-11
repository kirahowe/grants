// Package softkey is a keystore that holds its keys in software. It exists
// so the daemon's other packages can be tested without a Secure Enclave,
// and so the daemon can be built on a machine that has none.
//
// A stored form from this package is the private key itself. Anyone who
// reads it can copy the key to another machine, which is exactly what the
// enclave prevents, so nothing but tests and a build made for development
// should use it.
package softkey

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"

	"github.com/kirahowe/grants/daemon/internal/keystore"
)

// Store is a keystore.Store backed by software keys.
type Store struct{}

var _ keystore.Store = Store{}

// Create returns a new key's PKCS #8 encoding.
func (Store) Create() ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return x509.MarshalPKCS8PrivateKey(key)
}

// Open restores a key from its PKCS #8 encoding.
func (Store) Open(stored []byte) (keystore.Key, error) {
	key, err := parse(stored)
	if err != nil {
		return nil, err
	}
	return softKey{key}, nil
}

// CreateSealing returns a new sealing key's PKCS #8 encoding.
func (s Store) CreateSealing() ([]byte, error) { return s.Create() }

// OpenSealing restores a sealing key from its PKCS #8 encoding.
func (Store) OpenSealing(stored []byte) (ecdh.KeyExchanger, error) {
	key, err := parse(stored)
	if err != nil {
		return nil, err
	}
	return key.ECDH()
}

func parse(stored []byte) (*ecdsa.PrivateKey, error) {
	parsed, err := x509.ParsePKCS8PrivateKey(stored)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("softkey: the stored key isn't a P-256 key")
	}
	return key, nil
}

type softKey struct{ key *ecdsa.PrivateKey }

func (k softKey) Public() *ecdsa.PublicKey { return &k.key.PublicKey }

func (k softKey) Sign(message []byte) ([]byte, error) {
	digest := sha256.Sum256(message)
	r, s, err := ecdsa.Sign(rand.Reader, k.key, digest[:])
	if err != nil {
		return nil, err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return sig, nil
}
