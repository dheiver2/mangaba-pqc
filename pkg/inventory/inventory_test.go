package inventory

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dheiver2/mangaba-pqc/pkg/pqx509"
)

func classicalCert(t *testing.T, pub, priv any, notAfter time.Time) []byte {
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "legacy"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func repo(t *testing.T) string {
	dir := t.TempDir()
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pqKey, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	spki, _ := pqx509.MarshalPKIXPublicKey(pqKey.PublicKey())
	pqDER, _ := pqx509.CreateCertificate(pqx509.Template{Subject: pkix.Name{CommonName: "pq"}, NotBefore: time.Now(),
		NotAfter: time.Now().AddDate(1, 0, 0)}, spki, nil, pqKey)
	keyDER := x509.MarshalPKCS1PrivateKey(rsaKey)
	files := map[string]string{
		"api/auth.py":         "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(65537, 2048)\n",
		"api/token.js":        "jwt.sign(payload, key, { algorithm: 'ES256' })\nconst h = crypto.createHash('md5')\n",
		"core/Crypto.java":    "KeyPairGenerator kpg = KeyPairGenerator.getInstance(\"RSA\");\nSignature s = Signature.getInstance(\"SHA256withECDSA\");\n",
		"svc/main.go":         "priv, _ := rsa.GenerateKey(rand.Reader, 2048)\ncfg := &tls.Config{MinVersion: tls.VersionTLS10}\n",
		"deploy/nginx.conf":   "ssl_protocols TLSv1.1 TLSv1.2 TLSv1.3;\nssl_ecdh_curve prime256v1;\n",
		"deploy/modern.conf":  "ssl_protocols TLSv1.2 TLSv1.3;\n",
		"pq/hybrid.go":        "groups := []tls.CurveID{tls.X25519MLKEM768, tls.X25519}\n",
		"legacy/cipher.c":     "EVP_des_ede3_cbc(); /* 3DES */\n",
		"certs/web.pem":       string(classicalCert(t, &rsaKey.PublicKey, rsaKey, time.Now().AddDate(6, 0, 0))),
		"certs/iot.crt":       string(classicalCert(t, &ecKey.PublicKey, ecKey, time.Now().AddDate(1, 0, 0))),
		"certs/pq.pem":        string(pqx509.EncodePEM("CERTIFICATE", pqDER)),
		"secrets/leaked.key":  string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: keyDER})),
		"web/package.json":    `{"dependencies": {"node-rsa": "^1.1.1", "express": "4"}}`,
		"py/requirements.txt": "pycryptodome==3.20\nflask\n",
		"node_modules/x/a.js": "rsa.generate_private_key()\n",
		"README.md":           "RSA everywhere\n",
	}
	for rel, content := range files {
		p := filepath.Join(dir, rel)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(content), 0o644)
	}
	return dir
}

func index(fs []Finding) map[[2]string]Finding {
	m := map[[2]string]Finding{}
	for _, f := range fs {
		m[[2]string{f.File, f.Rule}] = f
	}
	return m
}

func TestPolyglotRepository(t *testing.T) {
	fs, err := Scan(repo(t), Options{})
	if err != nil {
		t.Fatal(err)
	}
	m := index(fs)
	want := [][2]string{
		{"api/auth.py", "RSA"}, {"api/token.js", "ECDSA"}, {"api/token.js", "WEAKHASH"}, {"core/Crypto.java", "RSA"},
		{"core/Crypto.java", "ECDSA"}, {"svc/main.go", "RSA"}, {"svc/main.go", "OLDTLS"}, {"deploy/nginx.conf", "OLDTLS"},
		{"deploy/nginx.conf", "ECDH"}, {"legacy/cipher.c", "SYM128"}, {"pq/hybrid.go", "PQREADY"},
		{"certs/web.pem", "CERT"}, {"certs/iot.crt", "CERT"}, {"certs/pq.pem", "PQREADY"},
		{"secrets/leaked.key", "PRIVKEY"}, {"web/package.json", "DEP"}, {"py/requirements.txt", "DEP"},
	}
	for _, k := range want {
		if _, ok := m[k]; !ok {
			t.Errorf("missing finding %v", k)
		}
	}
	if m[[2]string{"certs/web.pem", "CERT"}].Risk != Critical {
		t.Error("RSA certificate valid beyond 2030 must be critical")
	}
	if m[[2]string{"certs/iot.crt", "CERT"}].Risk != High {
		t.Error("short-lived ECDSA certificate must be high")
	}
	for _, f := range fs {
		if f.File == "deploy/modern.conf" || f.File == "README.md" || filepath.Dir(f.File) == "node_modules/x" {
			t.Errorf("false positive: %+v", f)
		}
		if f.File == "pq/hybrid.go" && f.Rule == "X25519" {
			t.Error("hybrid line flagged as classical")
		}
	}
	for i := 1; i < len(fs); i++ {
		if riskOrder[fs[i-1].Risk] > riskOrder[fs[i].Risk] {
			t.Fatal("findings not sorted by risk")
		}
	}
}

func TestReports(t *testing.T) {
	fs, _ := Scan(repo(t), Options{})
	var cbom struct {
		BomFormat, SpecVersion string
		Components             []struct {
			Type             string
			CryptoProperties struct{ AssetType string }
			Evidence         struct{ Occurrences []struct{ Location string } }
		}
	}
	raw, _ := CBOM(fs, "test")
	if err := json.Unmarshal(raw, &cbom); err != nil || cbom.BomFormat != "CycloneDX" || cbom.SpecVersion != "1.6" || len(cbom.Components) < 8 {
		t.Fatalf("bad CBOM: %v", err)
	}
	for _, c := range cbom.Components {
		if c.Type != "cryptographic-asset" || c.CryptoProperties.AssetType != "algorithm" || len(c.Evidence.Occurrences) == 0 {
			t.Fatalf("bad component %+v", c)
		}
	}
	var sarif struct {
		Version string
		Runs    []struct{ Results []any }
	}
	raw, _ = SARIF(fs, "test")
	if json.Unmarshal(raw, &sarif) != nil || sarif.Version != "2.1.0" || len(sarif.Runs[0].Results) != len(fs) {
		t.Fatal("bad SARIF")
	}
	if s := Summarize(fs); s.ByRisk[Critical] < 4 || s.PQReadiness <= 0 || s.PQReadiness >= 1 {
		t.Fatalf("bad summary %+v", s)
	}
	if md := Markdown(fs); len(md) < 200 {
		t.Fatal("markdown too short")
	}
}

func TestLargeRepositoryPerformance(t *testing.T) {
	dir := t.TempDir()
	line := "func f() { x := compute(); y := x * 2; return y } // business logic\n"
	content := []byte{}
	for i := 0; i < 2000; i++ {
		content = append(content, line...)
	}
	for i := 0; i < 300; i++ {
		os.WriteFile(filepath.Join(dir, "f"+string(rune('a'+i%26))+big.NewInt(int64(i)).String()+".go"), content, 0o644)
	}
	start := time.Now()
	fs, _ := Scan(dir, Options{})
	if len(fs) != 0 {
		t.Fatalf("false positives on clean code: %d", len(fs))
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("600k lines took %v", d)
	}
	t.Logf("scanned 600k lines in %v", time.Since(start))
}
