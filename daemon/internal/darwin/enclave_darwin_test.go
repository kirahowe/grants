//go:build darwin && enclave

package darwin

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"math/big"
	"os"
	"testing"
)

// This test makes real keys in the Secure Enclave, so it only runs when
// asked to, at the keyboard: packaging/build.sh check-enclave. It keeps
// nothing. The stored forms are in memory and are gone when it exits.
func TestEnclaveKey(t *testing.T) {
	if os.Getenv("GRANTS_ENCLAVE_TEST") != "1" {
		t.Skip("set GRANTS_ENCLAVE_TEST=1 to make keys in the Secure Enclave")
	}
	stored, err := Enclave{}.Create()
	if err != nil {
		t.Fatal(err)
	}
	// Open twice, as two runs of the daemon would.
	first, err := Enclave{}.Open(stored)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Enclave{}.Open(stored)
	if err != nil {
		t.Fatal(err)
	}
	if !first.Public().Equal(second.Public()) {
		t.Error("the same stored form gave two public keys")
	}

	message := []byte("header.payload")
	sig, err := second.Sign(message)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(message)
	if len(sig) != 64 || !ecdsa.Verify(first.Public(), digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Error("the signature doesn't verify under the key's own public key")
	}

	other, err := Enclave{}.Create()
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := Enclave{}.Open(other)
	if err != nil {
		t.Fatal(err)
	}
	if otherKey.Public().Equal(first.Public()) {
		t.Error("two keys share a public key")
	}

	damaged := append([]byte(nil), stored...)
	damaged[len(damaged)/2] ^= 0xFF
	if _, err := (Enclave{}).Open(damaged); err == nil {
		t.Error("a damaged stored form opened")
	}
	if _, err := (Enclave{}).Open(nil); err == nil {
		t.Error("an empty stored form opened")
	}
}
