package pqx509

import (
	"crypto/mldsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type pki struct {
	rootKey, intKey, leafKey *mldsa.PrivateKey
	root, inter, leaf        *x509.Certificate
	rootDER, intDER, leafDER []byte
}

func mustParse(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("crypto/x509 cannot parse ML-DSA certificate: %v", err)
	}
	return c
}

func buildPKI(t *testing.T) pki {
	t.Helper()
	var p pki
	var err error
	now := time.Now()
	p.rootKey, _ = mldsa.GenerateKey(mldsa.MLDSA87())
	p.intKey, _ = mldsa.GenerateKey(mldsa.MLDSA65())
	p.leafKey, _ = mldsa.GenerateKey(mldsa.MLDSA44())
	rootSPKI, _ := MarshalPKIXPublicKey(p.rootKey.PublicKey())
	p.rootDER, err = CreateCertificate(Template{Subject: pkix.Name{CommonName: "Mangaba PQ Root", Organization: []string{"Mangaba AI"}},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(20, 0, 0), IsCA: true, MaxPathLen: 1,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}, rootSPKI, nil, p.rootKey)
	if err != nil {
		t.Fatal(err)
	}
	p.root = mustParse(t, p.rootDER)
	intSPKI, _ := MarshalPKIXPublicKey(p.intKey.PublicKey())
	p.intDER, _ = CreateCertificate(Template{Subject: pkix.Name{CommonName: "Mangaba PQ Issuing CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0), IsCA: true, MaxPathLen: 0,
		KeyUsage: x509.KeyUsageCertSign}, intSPKI, p.root, p.rootKey)
	p.inter = mustParse(t, p.intDER)
	leafSPKI, _ := MarshalPKIXPublicKey(p.leafKey.PublicKey())
	p.leafDER, _ = CreateCertificate(Template{Subject: pkix.Name{CommonName: "device-0001"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature,
		DNSNames: []string{"device-0001.example.com"}}, leafSPKI, p.inter, p.intKey)
	p.leaf = mustParse(t, p.leafDER)
	return p
}

func TestChain(t *testing.T) {
	p := buildPKI(t)
	if err := VerifyChain(p.leaf, []*x509.Certificate{p.inter, p.root}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if p.leaf.DNSNames[0] != "device-0001.example.com" || !p.inter.IsCA || p.leaf.IsCA {
		t.Fatal("extensions not parsed by crypto/x509")
	}
	if err := VerifyChain(p.leaf, []*x509.Certificate{p.inter, p.root}, time.Now().AddDate(2, 0, 0)); err == nil {
		t.Fatal("expired leaf accepted")
	}
	if err := VerifyChain(p.leaf, []*x509.Certificate{p.root}, time.Now()); err == nil {
		t.Fatal("skipping the intermediate must fail")
	}
}

func TestTamperedCertificate(t *testing.T) {
	p := buildPKI(t)
	der := append([]byte(nil), p.leafDER...)
	i := strings.Index(string(der), "device-0001")
	der[i] = 'X'
	c := mustParse(t, der)
	if CheckSignatureFrom(c, p.inter) == nil {
		t.Fatal("tampered certificate verified")
	}
}

func TestLeafCannotIssue(t *testing.T) {
	p := buildPKI(t)
	k, _ := mldsa.GenerateKey(mldsa.MLDSA44())
	spki, _ := MarshalPKIXPublicKey(k.PublicKey())
	der, _ := CreateCertificate(Template{Subject: pkix.Name{CommonName: "rogue"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().AddDate(1, 0, 0)}, spki, p.leaf, p.leafKey)
	if VerifyChain(mustParse(t, der), []*x509.Certificate{p.leaf, p.inter, p.root}, time.Now()) == nil {
		t.Fatal("certificate issued by a non-CA leaf accepted")
	}
}

func TestPKCS8RoundTrip(t *testing.T) {
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		k, _ := mldsa.GenerateKey(params)
		der, err := MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		back, err := ParsePKCS8PrivateKey(der)
		if err != nil || !back.Equal(k) {
			t.Fatalf("%s: round trip failed: %v", params, err)
		}
	}
}

func TestMLKEMSPKI(t *testing.T) {
	if _, err := MarshalMLKEMPublicKey(make([]byte, 1184)); err != nil {
		t.Fatal(err)
	}
	if _, err := MarshalMLKEMPublicKey(make([]byte, 10)); err == nil {
		t.Fatal("accepted bad ML-KEM key")
	}
}

func openssl(t *testing.T) string {
	for _, c := range []string{"/opt/homebrew/opt/openssl@3/bin/openssl", "/usr/local/opt/openssl@3/bin/openssl", "openssl"} {
		if path, err := exec.LookPath(c); err == nil {
			out, _ := exec.Command(path, "list", "-signature-algorithms").CombinedOutput()
			if strings.Contains(string(out), "ML-DSA-65") {
				return path
			}
		}
	}
	t.Skip("OpenSSL with ML-DSA (>= 3.5) not available")
	return ""
}

// TestOpenSSLInterop proves the formats are standard: OpenSSL verifies our
// chain and reads our keys; we read OpenSSL keys and certificates.
func TestOpenSSLInterop(t *testing.T) {
	bin := openssl(t)
	dir := t.TempDir()
	p := buildPKI(t)
	w := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		os.WriteFile(path, data, 0o600)
		return path
	}
	run := func(args ...string) string {
		out, err := exec.Command(bin, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("openssl %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	root := w("root.pem", EncodePEM("CERTIFICATE", p.rootDER))
	inter := w("int.pem", EncodePEM("CERTIFICATE", p.intDER))
	leaf := w("leaf.pem", EncodePEM("CERTIFICATE", p.leafDER))
	if out := run("verify", "-CAfile", root, "-untrusted", inter, leaf); !strings.Contains(out, "OK") {
		t.Fatalf("openssl rejected our chain: %s", out)
	}
	keyDER, _ := MarshalPKCS8PrivateKey(p.leafKey)
	key := w("leaf.key", EncodePEM("PRIVATE KEY", keyDER))
	msg := w("msg", []byte("interop"))
	sig := filepath.Join(dir, "msg.sig")
	run("pkeyutl", "-sign", "-inkey", key, "-in", msg, "-out", sig)
	sigBytes, _ := os.ReadFile(sig)
	if mldsa.Verify(p.leafKey.PublicKey(), []byte("interop"), sigBytes, &mldsa.Options{}) != nil {
		t.Fatal("signature made by OpenSSL with our key does not verify in Go")
	}

	osKey := filepath.Join(dir, "os.key")
	run("genpkey", "-algorithm", "ML-DSA-65", "-out", osKey)
	pemData, _ := os.ReadFile(osKey)
	der, _ := DecodePEM(pemData, "PRIVATE KEY")
	k, err := ParsePKCS8PrivateKey(der)
	if err != nil {
		t.Fatalf("cannot read OpenSSL ML-DSA key: %v", err)
	}
	osCert := filepath.Join(dir, "os.pem")
	run("req", "-x509", "-new", "-key", osKey, "-subj", "/CN=openssl-root", "-days", "30", "-out", osCert)
	certPEM, _ := os.ReadFile(osCert)
	cder, _ := DecodePEM(certPEM, "CERTIFICATE")
	c := mustParse(t, cder)
	if err := CheckSignatureFrom(c, c); err != nil {
		t.Fatalf("OpenSSL self-signed ML-DSA certificate does not verify: %v", err)
	}
	pk, _ := ParsePKIXPublicKey(c.RawSubjectPublicKeyInfo)
	if !pk.Equal(k.PublicKey()) {
		t.Fatal("public key mismatch")
	}
}
