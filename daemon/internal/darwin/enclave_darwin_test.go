//go:build darwin && enclave

package darwin

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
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

	// Opening reads the public key out of the stored form and may not reach
	// the enclave, so a damaged form is allowed to open. It must not sign.
	damaged := append([]byte(nil), stored...)
	damaged[len(damaged)/2] ^= 0xFF
	if key, err := (Enclave{}).Open(damaged); err != nil {
		t.Logf("a damaged stored form was refused at open: %v", err)
	} else {
		t.Logf("a damaged stored form opened; same public key: %v", key.Public().Equal(first.Public()))
		if sig, err := key.Sign(message); err != nil {
			t.Logf("and was refused at sign: %v", err)
		} else if len(sig) == 64 && ecdsa.Verify(first.Public(), digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
			t.Error("a damaged stored form signed as the original key")
		} else {
			t.Error("a damaged stored form signed")
		}
	}
	if _, err := (Enclave{}).Open(nil); err == nil {
		t.Error("an empty stored form opened")
	}
}

// The sealing key is the one sealed values are encrypted to. Whoever seals
// makes a key of their own and agrees with the enclave key's public half.
// The enclave has to reach the same secret from the other side.
func TestEnclaveSealingKey(t *testing.T) {
	if os.Getenv("GRANTS_ENCLAVE_TEST") != "1" {
		t.Skip("set GRANTS_ENCLAVE_TEST=1 to make keys in the Secure Enclave")
	}
	stored, err := Enclave{}.CreateSealing()
	if err != nil {
		t.Fatal(err)
	}
	first, err := Enclave{}.OpenSealing(stored)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Enclave{}.OpenSealing(stored)
	if err != nil {
		t.Fatal(err)
	}
	if !first.PublicKey().Equal(second.PublicKey()) {
		t.Error("the same stored form gave two public keys")
	}

	sealer, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	want, err := sealer.ECDH(first.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	got, err := second.ECDH(sealer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 32 || !bytes.Equal(got, want) {
		t.Error("the enclave and the sealer reached different secrets")
	}

	// A signing key's stored form isn't a sealing key.
	signing, err := Enclave{}.Create()
	if err != nil {
		t.Fatal(err)
	}
	if key, err := (Enclave{}).OpenSealing(signing); err == nil {
		if secret, err := key.ECDH(sealer.PublicKey()); err == nil && bytes.Equal(secret, want) {
			t.Error("a signing key's stored form agreed as the sealing key")
		}
	}
	if _, err := (Enclave{}).OpenSealing(nil); err == nil {
		t.Error("an empty stored form opened")
	}
}
