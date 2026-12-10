// Package sign implements composite (hybrid) signatures: every component
// must verify. Components sign Pack(domain, compositeName, message), which
// defeats stripping a component and cross-profile substitution.
package sign

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"

	"github.com/cloudflare/circl/sign/slhdsa"

	"github.com/dheiver2/mangaba-pqc/pkg/suite"
	"github.com/dheiver2/mangaba-pqc/pkg/wire"
)

var domain = []byte("mangaba-pqc/composite-sig/v2")

// Context is the FIPS 204/205 context string used by every PQ component.
const Context = "mangaba-pqc"

// Algorithm is one signature component.
type Algorithm interface {
	Name() string
	Generate() (secret, public []byte, err error)
	Sign(secret, msg []byte) ([]byte, error)
	Verify(public, msg, sig []byte) bool
}

type edAlg struct{}

func (edAlg) Name() string { return "Ed25519" }
func (edAlg) Generate() ([]byte, []byte, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return priv.Seed(), pub, nil
}
func (edAlg) Sign(sk, msg []byte) ([]byte, error) {
	if len(sk) != ed25519.SeedSize {
		return nil, errors.New("ed25519: bad seed")
	}
	return ed25519.Sign(ed25519.NewKeyFromSeed(sk), msg), nil
}
func (edAlg) Verify(pk, msg, sig []byte) bool {
	return len(pk) == ed25519.PublicKeySize && ed25519.Verify(pk, msg, sig)
}

type mldsaAlg struct {
	name   string
	params mldsa.Parameters
}

func (a mldsaAlg) Name() string { return a.name }
func (a mldsaAlg) Generate() ([]byte, []byte, error) {
	k, err := mldsa.GenerateKey(a.params)
	if err != nil {
		return nil, nil, err
	}
	return k.Bytes(), k.PublicKey().Bytes(), nil
}
func (a mldsaAlg) Sign(sk, msg []byte) ([]byte, error) {
	k, err := mldsa.NewPrivateKey(a.params, sk)
	if err != nil {
		return nil, err
	}
	return k.Sign(rand.Reader, msg, &mldsa.Options{Context: Context})
}
func (a mldsaAlg) Verify(pk, msg, sig []byte) bool {
	k, err := mldsa.NewPublicKey(a.params, pk)
	if err != nil {
		return false
	}
	return mldsa.Verify(k, msg, sig, &mldsa.Options{Context: Context}) == nil
}

type slhAlg struct {
	name string
	id   slhdsa.ID
}

func (a slhAlg) Name() string { return a.name }
func (a slhAlg) Generate() ([]byte, []byte, error) {
	pub, priv, err := slhdsa.GenerateKey(rand.Reader, a.id)
	if err != nil {
		return nil, nil, err
	}
	sk, err := priv.MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	pk, err := pub.MarshalBinary()
	return sk, pk, err
}
func (a slhAlg) Sign(sk, msg []byte) ([]byte, error) {
	priv := slhdsa.PrivateKey{ID: a.id}
	if err := priv.UnmarshalBinary(sk); err != nil {
		return nil, err
	}
	return slhdsa.SignRandomized(&priv, rand.Reader, slhdsa.NewMessage(msg), []byte(Context))
}
func (a slhAlg) Verify(pk, msg, sig []byte) bool {
	pub := slhdsa.PublicKey{ID: a.id}
	if err := pub.UnmarshalBinary(pk); err != nil {
		return false
	}
	return slhdsa.Verify(&pub, slhdsa.NewMessage(msg), sig, []byte(Context))
}

// Get returns an algorithm by name: Ed25519, ML-DSA-44/65/87, SLH-DSA-<SHA2|SHAKE>-<128|192|256><s|f>.
func Get(name string) (Algorithm, error) {
	switch name {
	case "Ed25519":
		return edAlg{}, nil
	case "ML-DSA-44":
		return mldsaAlg{name, mldsa.MLDSA44()}, nil
	case "ML-DSA-65":
		return mldsaAlg{name, mldsa.MLDSA65()}, nil
	case "ML-DSA-87":
		return mldsaAlg{name, mldsa.MLDSA87()}, nil
	}
	if strings.HasPrefix(name, "SLH-DSA-") {
		if id, err := slhdsa.IDByName(name); err == nil {
			return slhAlg{name, id}, nil
		}
	}
	return nil, fmt.Errorf("sign: unknown algorithm %q", name)
}

// Composite is an all-must-verify combination of algorithms.
type Composite struct {
	Name string
	algs []Algorithm
}

// KeyPair holds packed composite keys.
type KeyPair struct{ Secret, Public []byte }

// New builds a composite from algorithm names.
func New(names ...string) (*Composite, error) {
	if len(names) == 0 {
		return nil, errors.New("sign: no algorithms")
	}
	c := &Composite{}
	for _, n := range names {
		a, err := Get(n)
		if err != nil {
			return nil, err
		}
		c.algs = append(c.algs, a)
	}
	parts := make([]string, len(c.algs))
	for i, a := range c.algs {
		parts[i] = a.Name()
	}
	c.Name = strings.Join(parts, "+")
	return c, nil
}

// ForProfile builds the composite for a named profile.
func ForProfile(profile string) (*Composite, error) {
	names, ok := suite.Profiles[profile]
	if !ok {
		return nil, fmt.Errorf("sign: unknown profile %q", profile)
	}
	return New(names...)
}

// Generate creates a composite key pair.
func (c *Composite) Generate() (KeyPair, error) {
	sks, pks := make([][]byte, len(c.algs)), make([][]byte, len(c.algs))
	for i, a := range c.algs {
		var err error
		if sks[i], pks[i], err = a.Generate(); err != nil {
			return KeyPair{}, err
		}
	}
	return KeyPair{wire.Pack(sks...), wire.Pack(pks...)}, nil
}

func (c *Composite) bound(msg []byte) []byte { return wire.Pack(domain, []byte(c.Name), msg) }

// Sign signs msg with every component.
func (c *Composite) Sign(secret, msg []byte) ([]byte, error) {
	sks, err := wire.Unpack(secret, len(c.algs))
	if err != nil {
		return nil, errors.New("sign: secret key does not match composite")
	}
	m := c.bound(msg)
	sigs := make([][]byte, len(c.algs))
	for i, a := range c.algs {
		if sigs[i], err = a.Sign(sks[i], m); err != nil {
			return nil, err
		}
	}
	return wire.Pack(sigs...), nil
}

// Verify reports whether every component signature is valid. All components
// are evaluated so timing does not reveal which one failed.
func (c *Composite) Verify(public, msg, sig []byte) bool {
	pks, err1 := wire.Unpack(public, len(c.algs))
	sigs, err2 := wire.Unpack(sig, len(c.algs))
	if err1 != nil || err2 != nil {
		return false
	}
	m := c.bound(msg)
	ok := true
	for i, a := range c.algs {
		ok = a.Verify(pks[i], m, sigs[i]) && ok
	}
	return ok
}
