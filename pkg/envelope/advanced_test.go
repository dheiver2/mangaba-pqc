package envelope

// Advanced adversarial tests: each one models a concrete attack on the
// envelope format (header splicing, suite downgrade, recipient relabeling,
// half-broken hybrid KEM, padding/length oracles, concurrency).

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/dheiver2/mangaba-pqc/pkg/suite"
	"github.com/dheiver2/mangaba-pqc/pkg/wire"
)

// rebuild re-serializes an envelope from parts, so tests can splice headers.
func rebuild(id byte, entries [][2][]byte, body []byte) []byte {
	es := make([][]byte, len(entries))
	for i, e := range entries {
		es[i] = wire.Pack(e[0], e[1])
	}
	return wire.Pack(wire.Pack(magic, []byte{id}, wire.Pack(es...)), body)
}

func mustParse(t *testing.T, blob []byte) parsed {
	t.Helper()
	p, err := parse(blob)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func expectDecrypt(t *testing.T, what string, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: accepted", what)
	}
	if err != ErrDecrypt {
		t.Fatalf("%s: got %v, want exactly ErrDecrypt (uniform error, no oracle)", what, err)
	}
}

// The HPKE suites must carry the code points of RFC 9180 and
// draft-ietf-hpke-pq; a silent change would break interoperability.
func TestSuiteCodePoints(t *testing.T) {
	want := map[suite.ID][3]uint16{
		suite.XWing768:  {0x647a, 0x0001, 0x0002},
		suite.P384x1024: {0x0051, 0x0002, 0x0002},
		suite.P256x768:  {0x0050, 0x0001, 0x0002},
	}
	for _, s := range suite.All() {
		got := [3]uint16{s.KEM.ID(), s.KDF.ID(), s.AEAD.ID()}
		if got != want[s.ID] {
			t.Errorf("%s: (KEM,KDF,AEAD) = %#04x, want %#04x", s.Name, got, want[s.ID])
		}
	}
}

// DeriveKeyPair must be deterministic (RFC 9180 §7.1.3) and injective in practice.
func TestDeriveKeyPairDeterministic(t *testing.T) {
	for _, s := range suite.All() {
		ikm := bytes.Repeat([]byte{0x42}, 64)
		a, err := s.KEM.DeriveKeyPair(ikm)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := s.KEM.DeriveKeyPair(ikm)
		ikm[0] ^= 1
		c, _ := s.KEM.DeriveKeyPair(ikm)
		pa, pb, pc := a.PublicKey().Bytes(), b.PublicKey().Bytes(), c.PublicKey().Bytes()
		if !bytes.Equal(pa, pb) {
			t.Errorf("%s: same IKM gave different keys", s.Name)
		}
		if bytes.Equal(pa, pc) {
			t.Errorf("%s: different IKM gave the same key", s.Name)
		}
	}
}

// Hybrid security: breaking only the ML-KEM half or only the classical half
// of the encapsulation must make decryption fail. The HPKE ciphertext is
// enc || AEAD(dek) and enc = ML-KEM ciphertext || classical share.
func TestHybridEachHalfIsBinding(t *testing.T) {
	mlkemCT := map[suite.ID]int{suite.XWing768: 1088, suite.P256x768: 1088, suite.P384x1024: 1568}
	classical := map[suite.ID]int{suite.XWing768: 32, suite.P256x768: 65, suite.P384x1024: 97}
	for _, s := range suite.All() {
		t.Run(s.Name, func(t *testing.T) {
			k := keys(t, s.ID, "alice")
			blob, err := Seal([]byte("segredo"), recips(k, "alice"), s.ID, nil, suite.NewPolicy())
			if err != nil {
				t.Fatal(err)
			}
			p := mustParse(t, blob)
			ct := p.entries[0][1]
			encLen := mlkemCT[s.ID] + classical[s.ID]
			if len(ct) != encLen+32+16 {
				t.Fatalf("wrapped DEK is %d bytes, want enc(%d)+32+16", len(ct), encLen)
			}
			for _, tc := range []struct {
				name string
				off  int
			}{
				{"ml-kem half (first byte)", 0},
				{"ml-kem half (last byte)", mlkemCT[s.ID] - 1},
				{"classical half (last byte)", encLen - 1},
			} {
				bad := append([]byte(nil), ct...)
				bad[tc.off] ^= 0x01
				forged := rebuild(byte(s.ID), [][2][]byte{{[]byte("alice"), bad}}, p.body)
				_, err := Open(forged, "alice", k["alice"].Secret, nil, suite.NewPolicy())
				expectDecrypt(t, tc.name, err)
			}
		})
	}
}

// An attacker rewrites the suite byte to a weaker / different suite. The
// suite id is bound into both the HPKE info and the body AAD.
func TestSuiteDowngradeRejected(t *testing.T) {
	k := keys(t, suite.P384x1024, "alice")
	blob, _ := Seal([]byte("x"), recips(k, "alice"), suite.P384x1024, nil, suite.NewPolicy())
	p := mustParse(t, blob)
	for _, other := range []byte{byte(suite.XWing768), byte(suite.P256x768)} {
		_, err := Open(rebuild(other, p.entries, p.body), "alice", k["alice"].Secret, nil, suite.NewPolicy())
		if err == nil {
			t.Fatalf("suite %d -> %d accepted", suite.P384x1024, other)
		}
	}
	// Unknown suite id: refused by policy, never opened.
	_, err := Open(rebuild(200, p.entries, p.body), "alice", k["alice"].Secret, nil, suite.NewPolicy())
	if !errors.Is(err, suite.ErrPolicy) {
		t.Fatalf("unknown suite: %v", err)
	}
}

// Insider suite confusion: a legitimate recipient knows the DEK and re-wraps
// it for a victim under a different suite while keeping the original body.
// The body is bound to the suite id, so the victim must refuse it.
func TestInsiderSuiteConfusion(t *testing.T) {
	pol := suite.NewPolicy()
	ka := keys(t, suite.XWing768, "alice")
	kv := keys(t, suite.P256x768, "victim")
	blob, _ := Seal([]byte("ordem original"), recips(ka, "alice"), suite.XWing768, nil, pol)
	p, dek, err := unwrap(blob, "alice", ka["alice"].Secret, pol)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := suite.Get(suite.P256x768)
	entries, err := wrapAll(s, dek, recips(kv, "victim"))
	if err != nil {
		t.Fatal(err)
	}
	forged := wire.Pack(wire.Pack(magic, []byte{byte(suite.P256x768)}, wire.Pack(entries...)), p.body)
	_, err = Open(forged, "victim", kv["victim"].Secret, nil, pol)
	expectDecrypt(t, "body accepted under another suite", err)
}

// Relabeling attacks: the kid is bound into the HPKE info, so an entry cannot
// be moved to another name, and a recipient cannot be impersonated.
func TestRecipientRelabeling(t *testing.T) {
	k := keys(t, suite.XWing768, "alice", "bob")
	pol := suite.NewPolicy()
	blob, _ := Seal([]byte("x"), recips(k, "alice", "bob"), suite.XWing768, nil, pol)
	p := mustParse(t, blob)
	// Bob renames his own entry to "carol" and tries to open as carol.
	renamed := [][2][]byte{p.entries[0], {[]byte("carol"), p.entries[1][1]}}
	_, err := Open(rebuild(byte(suite.XWing768), renamed, p.body), "carol", k["bob"].Secret, nil, pol)
	expectDecrypt(t, "entry moved to another kid", err)
	// Swap the labels of alice and bob.
	swapped := [][2][]byte{{p.entries[0][0], p.entries[1][1]}, {p.entries[1][0], p.entries[0][1]}}
	sb := rebuild(byte(suite.XWing768), swapped, p.body)
	for _, n := range []string{"alice", "bob"} {
		_, err := Open(sb, n, k[n].Secret, nil, pol)
		expectDecrypt(t, "swapped labels for "+n, err)
	}
	// Duplicated kid in a forged header: first match is used, the forged one fails.
	dup := [][2][]byte{{[]byte("alice"), p.entries[1][1]}, p.entries[0]}
	_, err = Open(rebuild(byte(suite.XWing768), dup, p.body), "alice", k["alice"].Secret, nil, pol)
	expectDecrypt(t, "duplicate kid shadowing", err)
}

// Header from one envelope with the body of another (same recipients).
func TestBodyTransplantRejected(t *testing.T) {
	k := keys(t, suite.XWing768, "alice")
	pol := suite.NewPolicy()
	a, _ := Seal([]byte("pagar 10"), recips(k, "alice"), suite.XWing768, nil, pol)
	b, _ := Seal([]byte("pagar 9999"), recips(k, "alice"), suite.XWing768, nil, pol)
	pa, pb := mustParse(t, a), mustParse(t, b)
	_, err := Open(rebuild(byte(suite.XWing768), pa.entries, pb.body), "alice", k["alice"].Secret, nil, pol)
	expectDecrypt(t, "body transplant", err)
}

// Every failure that depends on secret material must return the same error
// value, so the API is not an oracle (wrong key, kid, aad, tag, truncation).
func TestUniformErrors(t *testing.T) {
	k := keys(t, suite.XWing768, "alice", "eve")
	pol := suite.NewPolicy()
	blob, _ := Seal([]byte("x"), recips(k, "alice"), suite.XWing768, []byte("ctx"), pol)
	tag := append([]byte(nil), blob...)
	tag[len(tag)-1] ^= 1
	cases := map[string]func() error{
		"wrong key":  func() error { _, e := Open(blob, "alice", k["eve"].Secret, []byte("ctx"), pol); return e },
		"wrong kid":  func() error { _, e := Open(blob, "eve", k["eve"].Secret, []byte("ctx"), pol); return e },
		"wrong aad":  func() error { _, e := Open(blob, "alice", k["alice"].Secret, []byte("ctX"), pol); return e },
		"bad tag":    func() error { _, e := Open(tag, "alice", k["alice"].Secret, []byte("ctx"), pol); return e },
		"garbage sk": func() error { _, e := Open(blob, "alice", []byte("nope"), []byte("ctx"), pol); return e },
		"truncated": func() error {
			_, e := Open(blob[:len(blob)/2], "alice", k["alice"].Secret, []byte("ctx"), pol)
			return e
		},
	}
	for name, f := range cases {
		expectDecrypt(t, name, f())
	}
}

// Truncating at every length, or appending a byte, never panics nor opens.
func TestEveryTruncationRejected(t *testing.T) {
	k := keys(t, suite.XWing768, "alice")
	blob, _ := Seal([]byte("hello"), recips(k, "alice"), suite.XWing768, nil, suite.NewPolicy())
	for n := 0; n < len(blob); n++ {
		if _, err := Open(blob[:n], "alice", k["alice"].Secret, nil, suite.NewPolicy()); err == nil {
			t.Fatalf("prefix of length %d opened", n)
		}
	}
	if _, err := Open(append(blob, 0), "alice", k["alice"].Secret, nil, suite.NewPolicy()); err == nil {
		t.Fatal("trailing byte accepted")
	}
}

// Same plaintext sealed many times: fresh DEK and nonce every time.
func TestFreshRandomnessPerSeal(t *testing.T) {
	k := keys(t, suite.XWing768, "alice")
	pol := suite.NewPolicy()
	nonces, wraps := map[string]bool{}, map[string]bool{}
	for i := 0; i < 200; i++ {
		blob, _ := Seal([]byte("same"), recips(k, "alice"), suite.XWing768, nil, pol)
		p := mustParse(t, blob)
		n, w := string(p.body[:12]), string(p.entries[0][1])
		if nonces[n] || wraps[w] {
			t.Fatalf("repeated nonce or encapsulation at iteration %d", i)
		}
		nonces[n], wraps[w] = true, true
	}
}

// Ciphertext length leaks only len(plaintext) plus a fixed overhead.
func TestLengthOverheadIsConstant(t *testing.T) {
	k := keys(t, suite.XWing768, "alice")
	pol := suite.NewPolicy()
	var base int
	for _, n := range []int{0, 1, 15, 16, 17, 1000, 65536} {
		blob, _ := Seal(make([]byte, n), recips(k, "alice"), suite.XWing768, nil, pol)
		if n == 0 {
			base = len(blob)
			continue
		}
		if len(blob)-n != base {
			t.Fatalf("overhead for %d bytes is %d, want %d", n, len(blob)-n, base)
		}
	}
}

// A key of one suite never opens an envelope of another suite.
func TestCrossSuiteKeyMisuse(t *testing.T) {
	pol := suite.NewPolicy()
	for _, a := range suite.All() {
		ka := keys(t, a.ID, "alice")
		for _, b := range suite.All() {
			if a.ID == b.ID {
				continue
			}
			kb := keys(t, b.ID, "alice")
			blob, _ := Seal([]byte("x"), recips(kb, "alice"), b.ID, nil, pol)
			if _, err := Open(blob, "alice", ka["alice"].Secret, nil, pol); err == nil {
				t.Fatalf("%s key opened %s envelope", a.Name, b.Name)
			}
			// Sealing to a public key of the wrong suite must fail cleanly.
			if _, err := Seal([]byte("x"), recips(ka, "alice"), b.ID, nil, pol); err == nil && len(ka["alice"].Public) != len(kb["alice"].Public) {
				t.Fatalf("sealed %s to a %s public key", b.Name, a.Name)
			}
		}
	}
}

// Revocation by re-wrap: the removed recipient cannot open the new blob,
// the payload is unchanged, and re-wrap needs write permission.
func TestRewrapRevocationAndPolicy(t *testing.T) {
	k := keys(t, suite.XWing768, "alice", "bob", "carol")
	pol := suite.NewPolicy()
	blob, _ := Seal([]byte("contrato"), recips(k, "alice", "bob"), suite.XWing768, nil, pol)
	nb, err := Rewrap(blob, "alice", k["alice"].Secret, recips(k, "alice", "carol"), pol)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Open(nb, "bob", k["bob"].Secret, nil, pol)
	expectDecrypt(t, "revoked bob", err)
	if pt, err := Open(nb, "carol", k["carol"].Secret, nil, pol); err != nil || string(pt) != "contrato" {
		t.Fatalf("carol: %q %v", pt, err)
	}
	// An outsider cannot re-wrap.
	if _, err := Rewrap(blob, "carol", k["carol"].Secret, recips(k, "carol"), pol); err == nil {
		t.Fatal("outsider re-wrapped")
	}
	// Legacy suites can be read but not re-wrapped (that is a write).
	pol.Set(suite.XWing768, suite.Legacy)
	if _, err := Open(blob, "alice", k["alice"].Secret, nil, pol); err != nil {
		t.Fatalf("legacy read refused: %v", err)
	}
	if _, err := Rewrap(blob, "alice", k["alice"].Secret, recips(k, "alice"), pol); !errors.Is(err, suite.ErrPolicy) {
		t.Fatalf("legacy re-wrap: %v", err)
	}
	pol.Set(suite.XWing768, suite.Disabled)
	if _, err := Open(blob, "alice", k["alice"].Secret, nil, pol); !errors.Is(err, suite.ErrPolicy) {
		t.Fatalf("disabled read: %v", err)
	}
}

func TestManyRecipients(t *testing.T) {
	names := make([]string, 64)
	for i := range names {
		names[i] = fmt.Sprintf("r%02d", i)
	}
	k := keys(t, suite.XWing768, names...)
	pol := suite.NewPolicy()
	blob, err := Seal([]byte("broadcast"), recips(k, names...), suite.XWing768, nil, pol)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := Recipients(blob)
	if len(got) != 64 {
		t.Fatalf("%d recipients", len(got))
	}
	for _, n := range names {
		if pt, err := Open(blob, n, k[n].Secret, nil, pol); err != nil || string(pt) != "broadcast" {
			t.Fatalf("%s: %v", n, err)
		}
	}
}

// Concurrent Seal/Open while the policy changes: run with -race.
func TestConcurrentUseWithPolicyChanges(t *testing.T) {
	k := keys(t, suite.XWing768, "alice")
	pol := suite.NewPolicy()
	stop := make(chan struct{})
	var flipper sync.WaitGroup
	flipper.Add(1)
	go func() {
		defer flipper.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			pol.Set(suite.P256x768, []suite.State{suite.Active, suite.Legacy}[i%2]) // suite not used by workers
		}
	}()
	var workers sync.WaitGroup
	errs := make(chan error, 8)
	for w := 0; w < 8; w++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for i := 0; i < 20; i++ {
				pt := make([]byte, 64)
				rand.Read(pt)
				blob, err := Seal(pt, recips(k, "alice"), suite.XWing768, nil, pol)
				if err != nil {
					errs <- err
					return
				}
				got, err := Open(blob, "alice", k["alice"].Secret, nil, pol)
				if err != nil || !bytes.Equal(got, pt) {
					errs <- fmt.Errorf("open: %v", err)
					return
				}
			}
		}()
	}
	workers.Wait()
	close(stop)
	flipper.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}
