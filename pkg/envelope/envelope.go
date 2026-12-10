// Package envelope implements multi-recipient hybrid post-quantum encryption.
//
// Layout (wire-packed):
//
//	blob   = Pack(header, body)
//	header = Pack(magic, suiteID, Pack(entry...))
//	entry  = Pack(kid, HPKE.Seal(pk, info=label||suite||kid, DEK))
//	body   = nonce || AES-256-GCM(DEK, plaintext, aad=Pack(magic, suiteID, userAAD))
//
// The DEK is wrapped per recipient with standard HPKE (RFC 9180) using
// hybrid KEMs from draft-ietf-hpke-pq (X-Wing, MLKEM768-P256, MLKEM1024-P384).
// The body is bound to the suite and user AAD but not to the recipient list,
// so a key holder can re-wrap (share, revoke, rotate) in O(header).
package envelope

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hpke"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/dheiver2/mangaba-pqc/pkg/suite"
	"github.com/dheiver2/mangaba-pqc/pkg/wire"
)

var (
	magic    = []byte("MPQE2")
	wrapInfo = []byte("mangaba-pqc/dek-wrap/v2")
	// ErrDecrypt is returned for any failure to open an envelope.
	ErrDecrypt = errors.New("envelope: cannot open")
)

// Recipient is a key id plus its serialized HPKE public key.
type Recipient struct {
	KID    string
	Public []byte
}

// KeyPair is a serialized HPKE key pair for a suite.
type KeyPair struct {
	Suite  suite.ID
	Secret []byte
	Public []byte
}

// GenerateKey creates a key pair for the given suite.
func GenerateKey(id suite.ID) (KeyPair, error) {
	s, err := suite.Get(id)
	if err != nil {
		return KeyPair{}, err
	}
	sk, err := s.KEM.GenerateKey()
	if err != nil {
		return KeyPair{}, err
	}
	b, err := sk.Bytes()
	if err != nil {
		return KeyPair{}, err
	}
	return KeyPair{id, b, sk.PublicKey().Bytes()}, nil
}

func info(id suite.ID, kid []byte) []byte {
	return wire.Pack(wrapInfo, []byte{byte(id)}, kid)
}

func wrapAll(s suite.Suite, dek []byte, rs []Recipient) ([][]byte, error) {
	if len(rs) == 0 {
		return nil, errors.New("envelope: at least one recipient is required")
	}
	seen := map[string]bool{}
	entries := make([][]byte, 0, len(rs))
	for _, r := range rs {
		if seen[r.KID] {
			return nil, fmt.Errorf("envelope: duplicate recipient %q", r.KID)
		}
		seen[r.KID] = true
		pk, err := s.KEM.NewPublicKey(r.Public)
		if err != nil {
			return nil, fmt.Errorf("envelope: bad public key for %q: %w", r.KID, err)
		}
		ct, err := hpke.Seal(pk, s.KDF, s.AEAD, info(s.ID, []byte(r.KID)), dek)
		if err != nil {
			return nil, err
		}
		entries = append(entries, wire.Pack([]byte(r.KID), ct))
	}
	return entries, nil
}

func gcm(key []byte) cipher.AEAD {
	b, _ := aes.NewCipher(key)
	g, _ := cipher.NewGCM(b)
	return g
}

func bodyAAD(id suite.ID, aad []byte) []byte { return wire.Pack(magic, []byte{byte(id)}, aad) }

// Seal encrypts plaintext for every recipient.
func Seal(plaintext []byte, rs []Recipient, id suite.ID, aad []byte, p *suite.Policy) ([]byte, error) {
	s, err := p.Require(id, true)
	if err != nil {
		return nil, err
	}
	dek := make([]byte, 32)
	rand.Read(dek)
	entries, err := wrapAll(s, dek, rs)
	if err != nil {
		return nil, err
	}
	header := wire.Pack(magic, []byte{byte(id)}, wire.Pack(entries...))
	nonce := make([]byte, 12)
	rand.Read(nonce)
	body := gcm(dek).Seal(nonce, nonce, plaintext, bodyAAD(id, aad))
	return wire.Pack(header, body), nil
}

type parsed struct {
	id      suite.ID
	entries [][2][]byte
	body    []byte
}

func parse(blob []byte) (parsed, error) {
	var p parsed
	top, err := wire.Unpack(blob, 2)
	if err != nil {
		return p, ErrDecrypt
	}
	h, err := wire.Unpack(top[0], 3)
	if err != nil || !bytes.Equal(h[0], magic) || len(h[1]) != 1 {
		return p, ErrDecrypt
	}
	list, err := wire.Unpack(h[2], -1)
	if err != nil {
		return p, ErrDecrypt
	}
	for _, e := range list {
		kv, err := wire.Unpack(e, 2)
		if err != nil {
			return p, ErrDecrypt
		}
		p.entries = append(p.entries, [2][]byte{kv[0], kv[1]})
	}
	p.id, p.body = suite.ID(h[1][0]), top[1]
	return p, nil
}

// Recipients lists the key ids that can open blob.
func Recipients(blob []byte) ([]string, error) {
	p, err := parse(blob)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(p.entries))
	for i, e := range p.entries {
		out[i] = string(e[0])
	}
	return out, nil
}

// SuiteOf returns the suite id of blob.
func SuiteOf(blob []byte) (suite.ID, error) {
	p, err := parse(blob)
	return p.id, err
}

func unwrap(blob []byte, kid string, secret []byte, pol *suite.Policy) (parsed, []byte, error) {
	p, err := parse(blob)
	if err != nil {
		return p, nil, err
	}
	s, err := pol.Require(p.id, false)
	if err != nil {
		return p, nil, err
	}
	sk, err := s.KEM.NewPrivateKey(secret)
	if err != nil {
		return p, nil, ErrDecrypt
	}
	for _, e := range p.entries {
		if string(e[0]) != kid {
			continue
		}
		dek, err := hpke.Open(sk, s.KDF, s.AEAD, info(p.id, e[0]), e[1])
		if err != nil || len(dek) != 32 {
			return p, nil, ErrDecrypt
		}
		return p, dek, nil
	}
	return p, nil, ErrDecrypt
}

// Open decrypts blob as recipient kid.
func Open(blob []byte, kid string, secret, aad []byte, pol *suite.Policy) ([]byte, error) {
	p, dek, err := unwrap(blob, kid, secret, pol)
	if err != nil {
		return nil, err
	}
	if len(p.body) < 12+16 {
		return nil, ErrDecrypt
	}
	pt, err := gcm(dek).Open(nil, p.body[:12], p.body[12:], bodyAAD(p.id, aad))
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

// Rewrap replaces the recipient list without re-encrypting the payload.
// The suite stays the same; to change suite, Open and Seal again.
func Rewrap(blob []byte, kid string, secret []byte, rs []Recipient, pol *suite.Policy) ([]byte, error) {
	p, dek, err := unwrap(blob, kid, secret, pol)
	if err != nil {
		return nil, err
	}
	s, err := pol.Require(p.id, true)
	if err != nil {
		return nil, err
	}
	entries, err := wrapAll(s, dek, rs)
	if err != nil {
		return nil, err
	}
	header := wire.Pack(magic, []byte{byte(p.id)}, wire.Pack(entries...))
	return wire.Pack(header, p.body), nil
}
