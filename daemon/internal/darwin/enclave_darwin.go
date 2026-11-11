//go:build darwin && enclave

package darwin

/*
#cgo LDFLAGS: -L/usr/lib/swift -Wl,-rpath,/usr/lib/swift -framework CryptoKit -framework Security -framework Foundation
#include <stdint.h>

int32_t grants_enclave_create(uint8_t *blob, long capacity, long *length);
int32_t grants_enclave_public(const uint8_t *blob, long length, uint8_t *point);
int32_t grants_enclave_sign(const uint8_t *blob, long length, const uint8_t *message, long message_length, uint8_t *signature);
int32_t grants_enclave_sealing_create(uint8_t *blob, long capacity, long *length);
int32_t grants_enclave_sealing_public(const uint8_t *blob, long length, uint8_t *point);
int32_t grants_enclave_sealing_agree(const uint8_t *blob, long length, const uint8_t *peer, uint8_t *secret);
*/
import "C"

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"errors"
	"fmt"
	"unsafe"

	"github.com/kirahowe/grants/daemon/internal/keystore"
)

// Enclave is a keystore.Store whose keys live in the Secure Enclave. It
// links against the Swift library in native/, which Go only accepts through
// CGO_LDFLAGS, so this file is built by packaging/build.sh with the enclave
// tag and not by a bare go build.
type Enclave struct{}

var _ keystore.Store = Enclave{}

var enclaveErrors = map[C.int32_t]string{
	1: "this machine has no Secure Enclave",
	2: "couldn't describe the key's access rule",
	3: "the Secure Enclave refused to make a key",
	4: "the key's stored form is larger than expected",
	5: "the stored key can't be restored. It was made on another machine, or the file is damaged",
	6: "the Secure Enclave refused to sign",
	7: "the other side's public key isn't a P-256 point",
	8: "the Secure Enclave refused to agree on a secret",
}

func enclaveError(rc C.int32_t) error {
	if msg, ok := enclaveErrors[rc]; ok {
		return errors.New(msg)
	}
	return fmt.Errorf("the enclave library returned %d", int(rc))
}

// Create makes a signing key in the enclave and returns its stored form.
func (Enclave) Create() ([]byte, error) {
	blob := make([]byte, 1024)
	var length C.long
	if rc := C.grants_enclave_create((*C.uint8_t)(unsafe.Pointer(&blob[0])), C.long(len(blob)), &length); rc != 0 {
		return nil, enclaveError(rc)
	}
	return blob[:length], nil
}

// Open restores a key from its stored form. It fails for a form made on
// another machine.
func (Enclave) Open(stored []byte) (keystore.Key, error) {
	if len(stored) == 0 {
		return nil, enclaveError(5)
	}
	point := make([]byte, 65)
	if rc := C.grants_enclave_public((*C.uint8_t)(unsafe.Pointer(&stored[0])), C.long(len(stored)), (*C.uint8_t)(unsafe.Pointer(&point[0]))); rc != 0 {
		return nil, enclaveError(rc)
	}
	public, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		return nil, err
	}
	return enclaveKey{stored: append([]byte(nil), stored...), public: public}, nil
}

type enclaveKey struct {
	stored []byte
	public *ecdsa.PublicKey
}

func (k enclaveKey) Public() *ecdsa.PublicKey { return k.public }

func (k enclaveKey) Sign(message []byte) ([]byte, error) {
	if len(message) == 0 {
		return nil, errors.New("nothing to sign")
	}
	signature := make([]byte, 64)
	rc := C.grants_enclave_sign(
		(*C.uint8_t)(unsafe.Pointer(&k.stored[0])), C.long(len(k.stored)),
		(*C.uint8_t)(unsafe.Pointer(&message[0])), C.long(len(message)),
		(*C.uint8_t)(unsafe.Pointer(&signature[0])))
	if rc != 0 {
		return nil, enclaveError(rc)
	}
	return signature, nil
}

// CreateSealing makes a key-agreement key in the enclave and returns its
// stored form.
func (Enclave) CreateSealing() ([]byte, error) {
	blob := make([]byte, 1024)
	var length C.long
	if rc := C.grants_enclave_sealing_create((*C.uint8_t)(unsafe.Pointer(&blob[0])), C.long(len(blob)), &length); rc != 0 {
		return nil, enclaveError(rc)
	}
	return blob[:length], nil
}

// OpenSealing restores a sealing key from its stored form. It fails for a
// form made on another machine.
func (Enclave) OpenSealing(stored []byte) (ecdh.KeyExchanger, error) {
	if len(stored) == 0 {
		return nil, enclaveError(5)
	}
	point := make([]byte, 65)
	if rc := C.grants_enclave_sealing_public((*C.uint8_t)(unsafe.Pointer(&stored[0])), C.long(len(stored)), (*C.uint8_t)(unsafe.Pointer(&point[0]))); rc != 0 {
		return nil, enclaveError(rc)
	}
	public, err := ecdh.P256().NewPublicKey(point)
	if err != nil {
		return nil, err
	}
	return enclaveSealingKey{stored: append([]byte(nil), stored...), public: public}, nil
}

type enclaveSealingKey struct {
	stored []byte
	public *ecdh.PublicKey
}

func (k enclaveSealingKey) PublicKey() *ecdh.PublicKey { return k.public }

func (k enclaveSealingKey) Curve() ecdh.Curve { return ecdh.P256() }

// ECDH returns the secret this key shares with a peer's public key. The
// enclave does the arithmetic.
func (k enclaveSealingKey) ECDH(peer *ecdh.PublicKey) ([]byte, error) {
	point := peer.Bytes()
	if peer.Curve() != ecdh.P256() || len(point) != 65 {
		return nil, enclaveError(7)
	}
	secret := make([]byte, 32)
	rc := C.grants_enclave_sealing_agree(
		(*C.uint8_t)(unsafe.Pointer(&k.stored[0])), C.long(len(k.stored)),
		(*C.uint8_t)(unsafe.Pointer(&point[0])),
		(*C.uint8_t)(unsafe.Pointer(&secret[0])))
	if rc != 0 {
		return nil, enclaveError(rc)
	}
	return secret, nil
}
