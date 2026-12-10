package government

import (
	"bytes"
	"testing"
	"time"

	"github.com/dheiver2/mangaba-pqc/pkg/sign"
)

var doc = append([]byte("%PDF-1.7 Decree 123/2026 "), bytes.Repeat([]byte{1, 2, 3}, 100_000)...)

func keys(t *testing.T, profile string) sign.KeyPair {
	c, _ := sign.ForProfile(profile)
	kp, err := c.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return kp
}

func TestHighAssuranceDocument(t *testing.T) {
	kp := keys(t, "high-assurance")
	s, err := Sign(doc, "registry-al", "publication", "high-assurance", kp.Secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !Verify(doc, s, kp.Public, "high-assurance") {
		t.Fatal("valid document rejected")
	}
	if s.Manifest.Algorithm != "Ed25519+ML-DSA-87+SLH-DSA-SHAKE-128f" {
		t.Fatal(s.Manifest.Algorithm)
	}
	altered := bytes.Clone(doc)
	altered[len(altered)-1] ^= 1
	if Verify(altered, s, kp.Public, "") || Verify(append(bytes.Clone(doc), ' '), s, kp.Public, "") {
		t.Fatal("altered document accepted")
	}
}

func TestManifestTamperAndPolicy(t *testing.T) {
	kp := keys(t, "general")
	base, _ := Sign(doc, "notary", "deed", "general", kp.Secret, time.Now())
	for name, f := range map[string]func(*Signed){
		"purpose": func(s *Signed) { s.Manifest.Purpose = "revocation" },
		"signer":  func(s *Signed) { s.Manifest.Signer = "other" },
		"ts":      func(s *Signed) { s.Manifest.TS = 1 },
		"algo":    func(s *Signed) { s.Manifest.Algorithm = "Ed25519" },
	} {
		s := base
		f(&s)
		if Verify(doc, s, kp.Public, "") {
			t.Errorf("%s tamper accepted", name)
		}
	}
	if Verify(doc, base, kp.Public, "high-assurance") {
		t.Fatal("policy requiring high-assurance accepted general")
	}
	if Verify(doc, Signed{}, kp.Public, "") {
		t.Fatal("empty signature accepted")
	}
}
