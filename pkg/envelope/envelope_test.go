package envelope

import (
	"bytes"
	"crypto/rand"
	"errors"
	mrand "math/rand/v2"
	"testing"

	"github.com/dheiver2/mangaba-pqc/pkg/suite"
	"github.com/dheiver2/mangaba-pqc/pkg/wire"
)

func keys(t testing.TB, id suite.ID, names ...string) map[string]KeyPair {
	m := map[string]KeyPair{}
	for _, n := range names {
		kp, err := GenerateKey(id)
		if err != nil {
			t.Fatal(err)
		}
		m[n] = kp
	}
	return m
}

func recips(k map[string]KeyPair, names ...string) []Recipient {
	var rs []Recipient
	for _, n := range names {
		rs = append(rs, Recipient{n, k[n].Public})
	}
	return rs
}

func TestAllSuitesMultiRecipient(t *testing.T) {
	for _, st := range suite.All() {
		t.Run(st.Name, func(t *testing.T) {
			k := keys(t, st.ID, "alice", "bob", "carol")
			p := suite.NewPolicy()
			blob, err := Seal([]byte("secret"), recips(k, "alice", "bob", "carol"), st.ID, []byte("ctx"), p)
			if err != nil {
				t.Fatal(err)
			}
			for _, n := range []string{"alice", "bob", "carol"} {
				pt, err := Open(blob, n, k[n].Secret, []byte("ctx"), p)
				if err != nil || string(pt) != "secret" {
					t.Fatalf("%s: %v", n, err)
				}
			}
		})
	}
}

func TestOutsiderWrongKeyAAD(t *testing.T) {
	k := keys(t, suite.XWing768, "alice", "mallory")
	p := suite.NewPolicy()
	blob, _ := Seal([]byte("s"), recips(k, "alice"), suite.XWing768, []byte("patient-1"), p)
	for name, f := range map[string]func() error{
		"outsider":   func() error { _, e := Open(blob, "mallory", k["mallory"].Secret, []byte("patient-1"), p); return e },
		"stolen kid": func() error { _, e := Open(blob, "alice", k["mallory"].Secret, []byte("patient-1"), p); return e },
		"aad":        func() error { _, e := Open(blob, "alice", k["alice"].Secret, []byte("patient-2"), p); return e },
	} {
		if !errors.Is(f(), ErrDecrypt) {
			t.Errorf("%s: expected ErrDecrypt", name)
		}
	}
}

func TestEveryBitFlipRejected(t *testing.T) {
	k := keys(t, suite.XWing768, "alice")
	p := suite.NewPolicy()
	pt := make([]byte, 512)
	rand.Read(pt)
	blob, _ := Seal(pt, recips(k, "alice"), suite.XWing768, nil, p)
	r := mrand.New(mrand.NewPCG(1, 2))
	for i := 0; i < 2000; i++ {
		b := bytes.Clone(blob)
		b[r.IntN(len(b))] ^= 1 << r.IntN(8)
		if _, err := Open(b, "alice", k["alice"].Secret, nil, p); err == nil {
			t.Fatal("tampered envelope accepted")
		}
	}
}

func TestRewrapKeepsBody(t *testing.T) {
	k := keys(t, suite.P256x768, "alice", "bob", "carol")
	p := suite.NewPolicy()
	blob, _ := Seal([]byte("contract"), recips(k, "alice", "bob"), suite.P256x768, nil, p)
	nb, err := Rewrap(blob, "alice", k["alice"].Secret, recips(k, "alice", "carol"), p)
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := Open(nb, "carol", k["carol"].Secret, nil, p); err != nil || string(pt) != "contract" {
		t.Fatal("carol cannot read")
	}
	if _, err := Open(nb, "bob", k["bob"].Secret, nil, p); err == nil {
		t.Fatal("revoked bob can read")
	}
	a, _ := wire.Unpack(blob, 2)
	b, _ := wire.Unpack(nb, 2)
	if !bytes.Equal(a[1], b[1]) {
		t.Fatal("payload re-encrypted")
	}
}

func TestAgilityMigration(t *testing.T) {
	p := suite.NewPolicy()
	k1 := keys(t, suite.XWing768, "a")
	k2 := keys(t, suite.P384x1024, "a")
	old, _ := Seal([]byte("archive"), recips(k1, "a"), suite.XWing768, nil, p)
	p.Set(suite.XWing768, suite.Legacy)
	if _, err := Seal([]byte("new"), recips(k1, "a"), suite.XWing768, nil, p); !errors.Is(err, suite.ErrPolicy) {
		t.Fatal("legacy suite allowed to write")
	}
	pt, err := Open(old, "a", k1["a"].Secret, nil, p)
	if err != nil {
		t.Fatal("legacy data unreadable")
	}
	mig, _ := Seal(pt, recips(k2, "a"), suite.P384x1024, nil, p)
	if got, _ := Open(mig, "a", k2["a"].Secret, nil, p); string(got) != "archive" {
		t.Fatal("migration failed")
	}
	p.Set(suite.XWing768, suite.Disabled)
	if _, err := Open(old, "a", k1["a"].Secret, nil, p); !errors.Is(err, suite.ErrPolicy) {
		t.Fatal("disabled suite still readable")
	}
}

func TestFIPSPolicyRefusesXWing(t *testing.T) {
	k := keys(t, suite.XWing768, "a")
	if _, err := Seal([]byte("x"), recips(k, "a"), suite.XWing768, nil, suite.FIPSPolicy()); err == nil {
		t.Fatal("FIPS policy allowed X25519 suite")
	}
	k2 := keys(t, suite.P384x1024, "a")
	if _, err := Seal([]byte("x"), recips(k2, "a"), suite.P384x1024, nil, suite.FIPSPolicy()); err != nil {
		t.Fatal(err)
	}
}

func TestInputValidation(t *testing.T) {
	k := keys(t, suite.XWing768, "a")
	p := suite.NewPolicy()
	if _, err := Seal([]byte("x"), nil, suite.XWing768, nil, p); err == nil {
		t.Fatal("no recipients accepted")
	}
	if _, err := Seal([]byte("x"), recips(k, "a", "a"), suite.XWing768, nil, p); err == nil {
		t.Fatal("duplicate recipient accepted")
	}
	if _, err := Seal([]byte("x"), []Recipient{{"a", []byte("short")}}, suite.XWing768, nil, p); err == nil {
		t.Fatal("bad public key accepted")
	}
	if _, err := Seal([]byte("x"), recips(k, "a"), 99, nil, p); err == nil {
		t.Fatal("unknown suite accepted")
	}
}

func TestLargePayload(t *testing.T) {
	k := keys(t, suite.XWing768, "a")
	p := suite.NewPolicy()
	data := make([]byte, 64<<20)
	rand.Read(data)
	blob, _ := Seal(data, recips(k, "a"), suite.XWing768, nil, p)
	if pt, err := Open(blob, "a", k["a"].Secret, nil, p); err != nil || !bytes.Equal(pt, data) {
		t.Fatal("64 MiB round trip failed")
	}
}

func FuzzOpen(f *testing.F) {
	k := keys(f, suite.XWing768, "a")
	p := suite.NewPolicy()
	blob, _ := Seal([]byte("seed"), recips(k, "a"), suite.XWing768, nil, p)
	f.Add(blob)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		pt, err := Open(data, "a", k["a"].Secret, nil, p)
		if err == nil && !bytes.Equal(data, blob) && string(pt) != "seed" {
			t.Fatal("forged plaintext")
		}
	})
}

func benchSuite(b *testing.B, id suite.ID, op string) {
	k := keys(b, id, "a")
	p := suite.NewPolicy()
	data := make([]byte, 4096)
	rs := recips(k, "a")
	blob, _ := Seal(data, rs, id, nil, p)
	b.ReportAllocs()
	for b.Loop() {
		if op == "seal" {
			Seal(data, rs, id, nil, p)
		} else {
			Open(blob, "a", k["a"].Secret, nil, p)
		}
	}
}

func BenchmarkSealXWing(b *testing.B)     { benchSuite(b, suite.XWing768, "seal") }
func BenchmarkOpenXWing(b *testing.B)     { benchSuite(b, suite.XWing768, "open") }
func BenchmarkSealP384x1024(b *testing.B) { benchSuite(b, suite.P384x1024, "seal") }
func BenchmarkOpenP384x1024(b *testing.B) { benchSuite(b, suite.P384x1024, "open") }
func BenchmarkSealP256x768(b *testing.B)  { benchSuite(b, suite.P256x768, "seal") }
func BenchmarkOpenP256x768(b *testing.B)  { benchSuite(b, suite.P256x768, "open") }
func BenchmarkKeyGenXWing(b *testing.B) {
	for b.Loop() {
		GenerateKey(suite.XWing768)
	}
}
func BenchmarkKeyGenP384x1024(b *testing.B) {
	for b.Loop() {
		GenerateKey(suite.P384x1024)
	}
}

func BenchmarkSealXWingParallel(b *testing.B) {
	k := keys(b, suite.XWing768, "a")
	p := suite.NewPolicy()
	data := make([]byte, 4096)
	rs := recips(k, "a")
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			Seal(data, rs, suite.XWing768, nil, p)
		}
	})
}
