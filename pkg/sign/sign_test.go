package sign

import (
	"bytes"
	mrand "math/rand/v2"
	"testing"

	"github.com/dheiver2/mangaba-pqc/pkg/suite"
	"github.com/dheiver2/mangaba-pqc/pkg/wire"
)

var msg = []byte("transfer 1000.00 BRL to account 123")

func TestAllProfiles(t *testing.T) {
	for profile := range suite.Profiles {
		t.Run(profile, func(t *testing.T) {
			c, err := ForProfile(profile)
			if err != nil {
				t.Fatal(err)
			}
			kp, _ := c.Generate()
			sig, err := c.Sign(kp.Secret, msg)
			if err != nil || !c.Verify(kp.Public, msg, sig) {
				t.Fatalf("round trip failed: %v", err)
			}
			if c.Verify(kp.Public, append(bytes.Clone(msg), '0'), sig) {
				t.Fatal("modified message accepted")
			}
			parts, _ := wire.Unpack(sig, -1)
			for i := range parts { // breaking any single component invalidates
				broken := make([][]byte, len(parts))
				copy(broken, parts)
				broken[i] = bytes.Clone(parts[i])
				broken[i][3] ^= 1
				if c.Verify(kp.Public, msg, wire.Pack(broken...)) {
					t.Fatalf("component %d broken but accepted", i)
				}
			}
		})
	}
}

func TestStrippingAttack(t *testing.T) {
	general, _ := ForProfile("general")
	kp, _ := general.Generate()
	sigs, _ := wire.Unpack(mustSign(t, general, kp), 2)
	pubs, _ := wire.Unpack(kp.Public, 2)
	pqOnly, _ := ForProfile("pq-only")
	if pqOnly.Verify(wire.Pack(pubs[1]), msg, wire.Pack(sigs[1])) {
		t.Fatal("ML-DSA component accepted outside its composite")
	}
}

func mustSign(t *testing.T, c *Composite, kp KeyPair) []byte {
	s, err := c.Sign(kp.Secret, msg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestFuzzedSignaturesNeverPanic(t *testing.T) {
	c, _ := ForProfile("constrained")
	kp, _ := c.Generate()
	sig := mustSign(t, c, kp)
	r := mrand.New(mrand.NewPCG(7, 7))
	for i := 0; i < 1000; i++ {
		b := bytes.Clone(sig)
		b[r.IntN(len(b))] ^= 1 << r.IntN(8)
		if c.Verify(kp.Public, msg, b) {
			t.Fatal("mutated signature accepted")
		}
	}
	for _, junk := range [][]byte{nil, {0, 0, 0, 2}, make([]byte, 5000)} {
		if c.Verify(kp.Public, msg, junk) || c.Verify(junk, msg, sig) {
			t.Fatal("junk accepted")
		}
	}
}

func TestUnknownAlgorithm(t *testing.T) {
	if _, err := New("RSA-2048"); err == nil {
		t.Fatal("unknown algorithm accepted")
	}
	if _, err := ForProfile("nope"); err == nil {
		t.Fatal("unknown profile accepted")
	}
	if _, err := Get("SLH-DSA-SHA2-128s"); err != nil {
		t.Fatal(err)
	}
}

func FuzzVerify(f *testing.F) {
	c, _ := ForProfile("general")
	kp, _ := c.Generate()
	sig, _ := c.Sign(kp.Secret, msg)
	f.Add(sig)
	f.Fuzz(func(t *testing.T, s []byte) {
		if c.Verify(kp.Public, msg, s) && !bytes.Equal(s, sig) {
			// ML-DSA is randomized: another valid signature is only possible with the key.
			t.Fatal("forged signature accepted")
		}
	})
}

func benchProfile(b *testing.B, profile, op string) {
	c, _ := ForProfile(profile)
	kp, _ := c.Generate()
	sig, _ := c.Sign(kp.Secret, msg)
	for b.Loop() {
		switch op {
		case "sign":
			c.Sign(kp.Secret, msg)
		case "verify":
			c.Verify(kp.Public, msg, sig)
		default:
			c.Generate()
		}
	}
}

func BenchmarkGeneralKeyGen(b *testing.B)       { benchProfile(b, "general", "gen") }
func BenchmarkGeneralSign(b *testing.B)         { benchProfile(b, "general", "sign") }
func BenchmarkGeneralVerify(b *testing.B)       { benchProfile(b, "general", "verify") }
func BenchmarkConstrainedSign(b *testing.B)     { benchProfile(b, "constrained", "sign") }
func BenchmarkConstrainedVerify(b *testing.B)   { benchProfile(b, "constrained", "verify") }
func BenchmarkHighAssuranceSign(b *testing.B)   { benchProfile(b, "high-assurance", "sign") }
func BenchmarkHighAssuranceVerify(b *testing.B) { benchProfile(b, "high-assurance", "verify") }
func BenchmarkPQOnlySign(b *testing.B)          { benchProfile(b, "pq-only", "sign") }

// BenchmarkGeneralSignParallel measures throughput across all cores.
func BenchmarkGeneralSignParallel(b *testing.B) {
	c, _ := ForProfile("general")
	kp, _ := c.Generate()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			c.Sign(kp.Secret, msg)
		}
	})
}

func BenchmarkGeneralVerifyParallel(b *testing.B) {
	c, _ := ForProfile("general")
	kp, _ := c.Generate()
	sig, _ := c.Sign(kp.Secret, msg)
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			c.Verify(kp.Public, msg, sig)
		}
	})
}
