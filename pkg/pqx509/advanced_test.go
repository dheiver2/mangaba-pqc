package pqx509

import (
	"crypto/mldsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"
	"time"
)

// A certificate is valid only inside [NotBefore, NotAfter].
func TestValidityWindow(t *testing.T) {
	p := buildPKI(t)
	chain := []*x509.Certificate{p.inter, p.root}
	if VerifyChain(p.leaf, chain, time.Now().Add(-2*time.Hour)) == nil {
		t.Fatal("not-yet-valid chain accepted")
	}
	if VerifyChain(p.leaf, chain, p.leaf.NotAfter.Add(time.Second)) == nil {
		t.Fatal("expired leaf accepted")
	}
}

// Issuer impersonation: an attacker CA with the same subject name but its own
// ML-DSA key cannot stand in for the real intermediate.
func TestIssuerImpersonation(t *testing.T) {
	p := buildPKI(t)
	fakeKey, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	spki, _ := MarshalPKIXPublicKey(fakeKey.PublicKey())
	now := time.Now()
	der, err := CreateCertificate(Template{Subject: p.inter.Subject, NotBefore: now.Add(-time.Hour),
		NotAfter: now.AddDate(1, 0, 0), IsCA: true, KeyUsage: x509.KeyUsageCertSign}, spki, p.root, fakeKey)
	if err != nil {
		t.Fatal(err)
	}
	fake := mustParse(t, der) // self-claims to be issued by root, signed by fakeKey
	if CheckSignatureFrom(fake, p.root) == nil {
		t.Fatal("certificate signed by the wrong key accepted")
	}
	if VerifyChain(p.leaf, []*x509.Certificate{fake, p.root}, now) == nil {
		t.Fatal("leaf verified through an impersonated intermediate")
	}
}

// The signature algorithm OID must match the issuer's ML-DSA parameter set:
// a leaf signed by ML-DSA-65 cannot be checked as if issued by an ML-DSA-87 key.
func TestParameterSetMismatch(t *testing.T) {
	p := buildPKI(t)
	if CheckSignatureFrom(p.leaf, p.root) == nil {
		t.Fatal("leaf accepted against the wrong issuer")
	}
	if CheckSignatureFrom(p.inter, p.inter) == nil {
		t.Fatal("intermediate accepted as self-signed")
	}
}

// pathLen constraint: a CA with MaxPathLen 0 may not issue another CA that
// then issues a leaf.
func TestPathLenConstraint(t *testing.T) {
	p := buildPKI(t) // inter has MaxPathLen 0
	k, _ := mldsa.GenerateKey(mldsa.MLDSA44())
	spki, _ := MarshalPKIXPublicKey(k.PublicKey())
	now := time.Now()
	subDER, err := CreateCertificate(Template{Subject: pkix.Name{CommonName: "sub-CA"}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.AddDate(1, 0, 0), IsCA: true, KeyUsage: x509.KeyUsageCertSign}, spki, p.inter, p.intKey)
	if err != nil {
		t.Fatal(err)
	}
	sub := mustParse(t, subDER)
	lk, _ := mldsa.GenerateKey(mldsa.MLDSA44())
	lspki, _ := MarshalPKIXPublicKey(lk.PublicKey())
	leafDER, _ := CreateCertificate(Template{Subject: pkix.Name{CommonName: "deep-leaf"}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature}, lspki, sub, k)
	if VerifyChain(mustParse(t, leafDER), []*x509.Certificate{sub, p.inter, p.root}, now) == nil {
		t.Fatal("path length constraint of the intermediate ignored")
	}
}

// Malformed DER never panics and never parses into a key.
func TestMalformedKeysRejected(t *testing.T) {
	k, _ := mldsa.GenerateKey(mldsa.MLDSA44())
	spki, _ := MarshalPKIXPublicKey(k.PublicKey())
	p8, _ := MarshalPKCS8PrivateKey(k)
	for n := 0; n < len(spki); n += 7 {
		if _, err := ParsePKIXPublicKey(spki[:n]); err == nil {
			t.Fatalf("truncated SPKI (%d) parsed", n)
		}
	}
	for n := 0; n < len(p8); n += 3 {
		if _, err := ParsePKCS8PrivateKey(p8[:n]); err == nil {
			t.Fatalf("truncated PKCS#8 (%d) parsed", n)
		}
	}
	if _, err := ParsePKIXPublicKey(append(append([]byte(nil), spki...), 0)); err == nil {
		t.Fatal("SPKI with trailing data parsed")
	}
}
