// Package seal puts a provider's key on this machine: encrypted to the
// issuer's sealing key, and stored with a record of what it was sealed for.
// doc/protocol.md section 3.10 is the specification.
//
// The encryption is HPKE (RFC 9180) with P-256, HKDF-SHA-256, and
// AES-256-GCM. Sealing needs only the key's public half. Opening needs the
// key itself, which on a Mac is in the Secure Enclave and can't leave it.
package seal

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"

	"github.com/kirahowe/grants/daemon/internal/policy"
)

// Binding is what a value was sealed for. The issuer uses a sealed value
// only while the file still describes the same binding, so an edit to
// :host or :attach can't send a key somewhere new, and a key the gateway
// attaches can't be turned into one a task may read. :allow isn't part of
// it, because widening what a key may do is a change the approval covers.
type Binding struct {
	App   string
	Grant string // without the colon, such as "plaid/sandbox"
	Slot  string
	// Kind is how the value is used: policy.HTTP for one the gateway
	// attaches to requests, policy.Value for one a task reads.
	Kind  string
	Host  string // empty for a value a task reads
	Bound string
	// Attach is every header the slot appears in, with its template, as
	// policy.Grant.Uses writes them.
	Attach string
}

// BindingOf returns what a value for this slot of this grant would be
// sealed for, as the file stands.
func BindingOf(app string, g *policy.Grant, slot string) Binding {
	return Binding{
		App:    app,
		Grant:  g.Name,
		Slot:   slot,
		Kind:   g.Provider,
		Host:   g.Host,
		Bound:  g.Bound,
		Attach: string(g.Uses(slot)),
	}
}

// Differences says, in words a message can use, which parts of this
// binding the file's binding no longer agrees with. It is empty when the
// two are the same.
func (b Binding) Differences(file Binding) []string {
	var out []string
	if b.App != file.App || b.Grant != file.Grant || b.Slot != file.Slot {
		out = append(out, "the grant it belongs to")
	}
	if b.Kind != file.Kind {
		out = append(out, fmt.Sprintf("how it's used (sealed %s, and the file now has it %s)", uses[b.Kind], uses[file.Kind]))
	}
	if b.Host != file.Host {
		out = append(out, fmt.Sprintf("the host (sealed for %s, and the file says %s)", b.Host, file.Host))
	}
	if b.Bound != file.Bound {
		out = append(out, fmt.Sprintf("the bound (sealed as :%s, and the file says :%s)", b.Bound, file.Bound))
	}
	if b.Attach != file.Attach {
		out = append(out, "the header it's attached in")
	}
	return out
}

// uses says what each kind means for a value, for Differences.
var uses = map[string]string{
	policy.HTTP:  "for the gateway to attach to requests",
	policy.Value: "for a task to read",
}

// Record is one sealed value as it is stored.
type Record struct {
	V      int            `json:"v"`
	App    string         `json:"app"`
	Grant  string         `json:"grant"`
	Slot   string         `json:"slot"`
	Kind   string         `json:"kind"`
	Host   string         `json:"host,omitzero"`
	Bound  string         `json:"bound"`
	Attach jsontext.Value `json:"attach"`
	Key    string         `json:"key"`    // KeyID of the key it was sealed to
	Sealed string         `json:"sealed"` // unpadded base64url
}

// Binding returns what the record says its value was sealed for.
func (r *Record) Binding() Binding {
	return Binding{App: r.App, Grant: r.Grant, Slot: r.Slot, Kind: r.Kind, Host: r.Host, Bound: r.Bound, Attach: string(r.Attach)}
}

var b64 = base64.RawURLEncoding

// KeyID names a sealing key: the unpadded base64url SHA-256 of its public
// point. A record carries it, so a value sealed on another machine, or to a
// key that has since been replaced, is told apart from one that is damaged.
func KeyID(public *ecdh.PublicKey) string {
	sum := sha256.Sum256(public.Bytes())
	return b64.EncodeToString(sum[:])
}

// info is what HPKE binds the encryption to: every field of the record but
// the ciphertext. A record whose fields were edited doesn't open. Each
// field is written with its length first, so no two bindings give the same
// bytes.
func info(b Binding, keyID string) []byte {
	out := []byte("grants seal v1")
	for _, field := range []string{b.App, b.Grant, b.Slot, b.Kind, b.Host, b.Bound, b.Attach, keyID} {
		out = binary.BigEndian.AppendUint32(out, uint32(len(field)))
		out = append(out, field...)
	}
	return out
}

// Seal encrypts a value to the sealing key's public half and returns its
// record.
func Seal(public *ecdh.PublicKey, b Binding, value []byte) (*Record, error) {
	to, err := hpke.NewDHKEMPublicKey(public)
	if err != nil {
		return nil, err
	}
	id := KeyID(public)
	sealed, err := hpke.Seal(to, hpke.HKDFSHA256(), hpke.AES256GCM(), info(b, id), value)
	if err != nil {
		return nil, err
	}
	return &Record{
		V: 1, App: b.App, Grant: b.Grant, Slot: b.Slot, Kind: b.Kind, Host: b.Host, Bound: b.Bound,
		Attach: jsontext.Value(b.Attach), Key: id, Sealed: b64.EncodeToString(sealed),
	}, nil
}

// ErrOtherKey means a record was sealed to a key this machine doesn't
// have: it came from another machine, or the issuer's keys were replaced.
var ErrOtherKey = errors.New("the value was sealed to a different key")

// Open decrypts a record's value. It fails if the record was sealed to
// another key, or if any of its fields has been changed since.
func (r *Record) Open(key ecdh.KeyExchanger) ([]byte, error) {
	id := KeyID(key.PublicKey())
	if r.Key != id {
		return nil, ErrOtherKey
	}
	sealed, err := b64.DecodeString(r.Sealed)
	if err != nil {
		return nil, errors.New("the sealed value isn't base64url")
	}
	with, err := hpke.NewDHKEMPrivateKey(key)
	if err != nil {
		return nil, err
	}
	value, err := hpke.Open(with, hpke.HKDFSHA256(), hpke.AES256GCM(), info(r.Binding(), id), sealed)
	if err != nil {
		return nil, errors.New("the sealed value doesn't open. The record was changed after it was sealed, or it's damaged")
	}
	return value, nil
}

// Marshal returns the record as it is stored.
func (r *Record) Marshal() ([]byte, error) {
	raw, err := json.Marshal(r, json.Deterministic(true))
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// Parse reads a stored record.
func Parse(raw []byte) (*Record, error) {
	var r Record
	if err := json.Unmarshal(raw, &r, json.RejectUnknownMembers(true)); err != nil {
		return nil, err
	}
	if r.V != 1 {
		return nil, fmt.Errorf("the record is version %d, and this build reads version 1", r.V)
	}
	return &r, nil
}
