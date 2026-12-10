// Package cloud provides KMS-style envelope encryption: each object has a
// random DEK wrapped to the current key version; rotation re-wraps the DEK
// (O(header)) and destroying a version crypto-shreds data wrapped only to it.
package cloud

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/dheiver2/mangaba-pqc/pkg/envelope"
	"github.com/dheiver2/mangaba-pqc/pkg/suite"
)

// ErrShredded is returned for data whose key version was destroyed.
var ErrShredded = errors.New("cloud: key version destroyed")

// KeyRing holds versioned KEM keys of one tenant.
type KeyRing struct {
	Name    string
	Suite   suite.ID
	mu      sync.RWMutex
	current int
	keys    map[int]envelope.KeyPair
}

// NewKeyRing creates version 1.
func NewKeyRing(name string, id suite.ID) (*KeyRing, error) {
	r := &KeyRing{Name: name, Suite: id, keys: map[int]envelope.KeyPair{}}
	_, err := r.Rotate()
	return r, err
}

// Rotate creates a new current version.
func (r *KeyRing) Rotate() (int, error) {
	kp, err := envelope.GenerateKey(r.Suite)
	if err != nil {
		return 0, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.current++
	r.keys[r.current] = kp
	return r.current, nil
}

// Current returns the current version.
func (r *KeyRing) Current() int { r.mu.RLock(); defer r.mu.RUnlock(); return r.current }

// Destroy deletes an old version (crypto-shredding).
func (r *KeyRing) Destroy(v int) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if v == r.current {
		return errors.New("cloud: cannot destroy the current version")
	}
	delete(r.keys, v)
	return nil
}

func (r *KeyRing) kid(v int) string { return fmt.Sprintf("%s:v%d", r.Name, v) }

func (r *KeyRing) recipient() envelope.Recipient {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return envelope.Recipient{KID: r.kid(r.current), Public: r.keys[r.current].Public}
}

func (r *KeyRing) secretFor(kid string) ([]byte, error) {
	name, ver, ok := strings.Cut(kid, ":v")
	v, err := strconv.Atoi(ver)
	if !ok || err != nil || name != r.Name {
		return nil, fmt.Errorf("cloud: object belongs to key ring %q, not %q", name, r.Name)
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	kp, ok := r.keys[v]
	if !ok {
		return nil, ErrShredded
	}
	return kp.Secret, nil
}

// KMS encrypts objects for one key ring.
type KMS struct {
	Ring   *KeyRing
	Policy *suite.Policy
}

// Encrypt seals data bound to context (e.g. bucket/object path).
func (k *KMS) Encrypt(data, context []byte) ([]byte, error) {
	return envelope.Seal(data, []envelope.Recipient{k.Ring.recipient()}, k.Ring.Suite, context, k.Policy)
}

func (k *KMS) owner(blob []byte) (string, []byte, error) {
	rs, err := envelope.Recipients(blob)
	if err != nil {
		return "", nil, err
	}
	sec, err := k.Ring.secretFor(rs[0])
	return rs[0], sec, err
}

// Decrypt opens an object.
func (k *KMS) Decrypt(blob, context []byte) ([]byte, error) {
	kid, sec, err := k.owner(blob)
	if err != nil {
		return nil, err
	}
	return envelope.Open(blob, kid, sec, context, k.Policy)
}

// RotateObject re-wraps the DEK to the current version.
func (k *KMS) RotateObject(blob []byte) ([]byte, error) {
	kid, sec, err := k.owner(blob)
	if err != nil {
		return nil, err
	}
	return envelope.Rewrap(blob, kid, sec, []envelope.Recipient{k.Ring.recipient()}, k.Policy)
}
