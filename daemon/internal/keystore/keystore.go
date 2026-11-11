// Package keystore is the issuer's view of its keys. On a Mac the keys live
// in the Secure Enclave, behind package darwin. Package softkey holds them
// in software, so every other package can be tested on any machine.
package keystore

import "crypto/ecdsa"

// Store makes keys and brings them back.
type Store interface {
	// Create makes a new P-256 signing key and returns its stored form.
	// The stored form is what the issuer keeps on disk. For an enclave key
	// it only works on the machine that made it.
	Create() (stored []byte, err error)

	// Open restores a key from its stored form.
	Open(stored []byte) (Key, error)
}

// Key is a P-256 key that signs and can't be read.
type Key interface {
	Public() *ecdsa.PublicKey

	// Sign hashes message with SHA-256 and returns the signature as the 64
	// bytes r || s, which is the form a JWT carries.
	Sign(message []byte) ([]byte, error)
}
