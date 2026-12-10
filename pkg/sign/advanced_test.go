package sign

// Advanced adversarial tests for composite signatures: cross-profile and
// reordering substitution, component extraction (domain separation),
// FIPS 204/205 context separation, key mixing, encoding malleability,
// hedged signing and concurrent use.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"sync"
	"testing"

	"github.com/dheiver2/mangaba-pqc/pkg/wire"
)

func mustNew(t *testing.T, names ...string) (*Composite, KeyPair) {
	t.Helper()
	c, err := New(names...)
	if err != nil {
		t.Fatal(err)
	}
	kp, err := c.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return c, kp
}

// Key and signature sizes are fixed by FIPS 204 / RFC 8032.
func TestComponentSizes(t *testing.T) {
	want := map[string][3]int{ // secret, public, signature
		"Ed25519":   {32, 32, 64},
		"ML-DSA-44": {32, 1312, 2420},
		"ML-DSA-65": {32, 1952, 3309},
		"ML-DSA-87": {32, 2592, 4627},
	}
	for name, w := range want {
		a, _ := Get(name)
		sk, pk, err := a.Generate()
		if err != nil {
			t.Fatal(err)
		}
		sig, err := a.Sign(sk, msg)
		if err != nil {
			t.Fatal(err)
		}
		if got := [3]int{len(sk), len(pk), len(sig)}; got != w {
			t.Errorf("%s: sizes %v, want %v", name, got, w)
		}
	}
}

// A signature for one composite never verifies under another composite that
// shares components, nor under the same components in a different order.
func TestCrossCompositeSubstitution(t *testing.T) {
	c, kp := mustNew(t, "Ed25519", "ML-DSA-65")
	sig, _ := c.Sign(kp.Secret, msg)
	rev, _ := New("ML-DSA-65", "Ed25519")
	pks, _ := wire.Unpack(kp.Public, 2)
	sigs, _ := wire.Unpack(sig, 2)
	if rev.Verify(wire.Pack(pks[1], pks[0]), msg, wire.Pack(sigs[1], sigs[0])) {
		t.Fatal("reordered composite accepted the signature")
	}
	pqOnly, _ := New("ML-DSA-65")
	if pqOnly.Verify(wire.Pack(pks[1]), msg, wire.Pack(sigs[1])) {
		t.Fatal("ML-DSA component reused as a pq-only signature")
	}
	edOnly, _ := New("Ed25519")
	if edOnly.Verify(wire.Pack(pks[0]), msg, wire.Pack(sigs[0])) {
		t.Fatal("Ed25519 component reused as an Ed25519-only signature")
	}
}

// Components sign a domain-separated message: an extracted component is not
// a valid plain signature over msg.
func TestComponentsAreDomainSeparated(t *testing.T) {
	c, kp := mustNew(t, "Ed25519", "ML-DSA-44")
	sig, _ := c.Sign(kp.Secret, msg)
	pks, _ := wire.Unpack(kp.Public, 2)
	sigs, _ := wire.Unpack(sig, 2)
	if ed25519.Verify(pks[0], msg, sigs[0]) {
		t.Fatal("Ed25519 component verifies over the raw message")
	}
	pk, _ := mldsa.NewPublicKey(mldsa.MLDSA44(), pks[1])
	if mldsa.Verify(pk, msg, sigs[1], &mldsa.Options{Context: Context}) == nil {
		t.Fatal("ML-DSA component verifies over the raw message")
	}
	if mldsa.Verify(pk, c.bound(msg), sigs[1], &mldsa.Options{Context: Context}) != nil {
		t.Fatal("ML-DSA component does not verify over the bound message")
	}
}

// FIPS 204 context separation: a signature made with another context (or
// none) over the exact bound message must be rejected.
func TestMLDSAContextSeparation(t *testing.T) {
	c, kp := mustNew(t, "ML-DSA-65")
	sks, _ := wire.Unpack(kp.Secret, 1)
	sk, _ := mldsa.NewPrivateKey(mldsa.MLDSA65(), sks[0])
	for _, ctx := range []string{"", "mangaba-pqc ", "other-app"} {
		s, err := sk.Sign(rand.Reader, c.bound(msg), &mldsa.Options{Context: ctx})
		if err != nil {
			t.Fatal(err)
		}
		if c.Verify(kp.Public, msg, wire.Pack(s)) {
			t.Fatalf("signature with context %q accepted", ctx)
		}
	}
}

// Mixing keys: components from two different key pairs never verify.
func TestKeyMixing(t *testing.T) {
	c, a := mustNew(t, "Ed25519", "ML-DSA-65")
	b, _ := c.Generate()
	sigA, _ := c.Sign(a.Secret, msg)
	pa, _ := wire.Unpack(a.Public, 2)
	pb, _ := wire.Unpack(b.Public, 2)
	for name, pub := range map[string][]byte{
		"B public":             b.Public,
		"Ed25519 of B":         wire.Pack(pb[0], pa[1]),
		"ML-DSA of B":          wire.Pack(pa[0], pb[1]),
		"A public, B sig half": nil,
	} {
		if pub == nil {
			sigB, _ := c.Sign(b.Secret, msg)
			sa, _ := wire.Unpack(sigA, 2)
			sb, _ := wire.Unpack(sigB, 2)
			if c.Verify(a.Public, msg, wire.Pack(sa[0], sb[1])) {
				t.Fatal(name + " accepted")
			}
			continue
		}
		if c.Verify(pub, msg, sigA) {
			t.Fatal(name + " accepted")
		}
	}
}

// The encoding is canonical: trailing bytes, extra parts or padding inside a
// component are rejected (no signature malleability through the container).
func TestEncodingMalleability(t *testing.T) {
	c, kp := mustNew(t, "Ed25519", "ML-DSA-44")
	sig, _ := c.Sign(kp.Secret, msg)
	parts, _ := wire.Unpack(sig, 2)
	cases := map[string][]byte{
		"trailing byte":      append(append([]byte(nil), sig...), 0),
		"extra part":         wire.Pack(parts[0], parts[1], nil),
		"padded ed25519":     wire.Pack(append(append([]byte(nil), parts[0]...), 0), parts[1]),
		"padded ml-dsa":      wire.Pack(parts[0], append(append([]byte(nil), parts[1]...), 0)),
		"truncated ml-dsa":   wire.Pack(parts[0], parts[1][:len(parts[1])-1]),
		"empty":              nil,
		"swapped components": wire.Pack(parts[1], parts[0]),
	}
	for name, s := range cases {
		if c.Verify(kp.Public, msg, s) {
			t.Errorf("%s accepted", name)
		}
	}
	// Ed25519 S >= L (non-canonical scalar) must be rejected (RFC 8032 §5.1.7).
	ed := append([]byte(nil), parts[0]...)
	for i := 32; i < 64; i++ {
		ed[i] = 0xff
	}
	if c.Verify(kp.Public, msg, wire.Pack(ed, parts[1])) {
		t.Error("non-canonical Ed25519 scalar accepted")
	}
}

// ML-DSA signing is hedged: two signatures over the same message differ but
// both verify; Ed25519 is deterministic.
func TestHedgedSigning(t *testing.T) {
	c, kp := mustNew(t, "Ed25519", "ML-DSA-65")
	s1, _ := c.Sign(kp.Secret, msg)
	s2, _ := c.Sign(kp.Secret, msg)
	p1, _ := wire.Unpack(s1, 2)
	p2, _ := wire.Unpack(s2, 2)
	if !bytes.Equal(p1[0], p2[0]) {
		t.Error("Ed25519 component is not deterministic")
	}
	if bytes.Equal(p1[1], p2[1]) {
		t.Error("ML-DSA component is not randomized (hedged)")
	}
	if !c.Verify(kp.Public, msg, s1) || !c.Verify(kp.Public, msg, s2) {
		t.Fatal("valid signature rejected")
	}
}

// Every single-bit change of the message is detected, including the empty
// and very large message edge cases.
func TestMessageIntegrityEdgeCases(t *testing.T) {
	c, kp := mustNew(t, "Ed25519", "ML-DSA-44")
	big := make([]byte, 1<<20)
	rand.Read(big)
	for _, m := range [][]byte{nil, {0}, big} {
		sig, err := c.Sign(kp.Secret, m)
		if err != nil || !c.Verify(kp.Public, m, sig) {
			t.Fatalf("len %d: %v", len(m), err)
		}
	}
	sig, _ := c.Sign(kp.Secret, msg)
	for i := 0; i < len(msg)*8; i++ {
		m := append([]byte(nil), msg...)
		m[i/8] ^= 1 << (i % 8)
		if c.Verify(kp.Public, m, sig) {
			t.Fatalf("bit %d flip accepted", i)
		}
	}
	// nil and empty messages are the same message (documented equivalence).
	s0, _ := c.Sign(kp.Secret, nil)
	if !c.Verify(kp.Public, []byte{}, s0) {
		t.Fatal("nil vs empty message differ")
	}
}

// Breaking only the hash-based component of high-assurance must fail too.
func TestHighAssuranceSLHComponentBinding(t *testing.T) {
	if testing.Short() {
		t.Skip("SLH-DSA is slow")
	}
	c, err := ForProfile("high-assurance")
	if err != nil {
		t.Fatal(err)
	}
	kp, _ := c.Generate()
	sig, _ := c.Sign(kp.Secret, msg)
	parts, _ := wire.Unpack(sig, 3)
	for i := range parts {
		bad := make([][]byte, 3)
		copy(bad, parts)
		bad[i] = append([]byte(nil), parts[i]...)
		bad[i][len(bad[i])/2] ^= 0x80
		if c.Verify(kp.Public, msg, wire.Pack(bad...)) {
			t.Fatalf("component %d tampered but accepted", i)
		}
	}
}

// A single Composite is shared by many goroutines (run with -race).
func TestConcurrentSignVerify(t *testing.T) {
	c, kp := mustNew(t, "Ed25519", "ML-DSA-65")
	var wg sync.WaitGroup
	errs := make(chan string, 16)
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			m := []byte{byte(g)}
			for i := 0; i < 10; i++ {
				s, err := c.Sign(kp.Secret, m)
				if err != nil || !c.Verify(kp.Public, m, s) || c.Verify(kp.Public, []byte{byte(g + 1)}, s) {
					errs <- "goroutine failed"
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}
}

// Wrong-shape secrets are rejected, never panic.
func TestMalformedSecrets(t *testing.T) {
	c, kp := mustNew(t, "Ed25519", "ML-DSA-44")
	sks, _ := wire.Unpack(kp.Secret, 2)
	for name, sk := range map[string][]byte{
		"nil":           nil,
		"one part":      wire.Pack(sks[0]),
		"short ed seed": wire.Pack(sks[0][:31], sks[1]),
		"short ml seed": wire.Pack(sks[0], sks[1][:31]),
		"public as sk":  kp.Public,
		"three parts":   wire.Pack(sks[0], sks[1], sks[1]),
	} {
		if _, err := c.Sign(sk, msg); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
}
