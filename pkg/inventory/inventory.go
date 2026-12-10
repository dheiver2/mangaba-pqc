// Package inventory discovers quantum-vulnerable cryptography in a code base:
// source code, certificates, committed private keys and dependency manifests.
// It is the first step of a migration (discover -> prioritise -> migrate ->
// verify) and emits JSON, Markdown, CycloneDX 1.6 CBOM and SARIF 2.1.0.
package inventory

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Risk levels, most urgent first.
const (
	Critical = "critical" // key exchange / encryption: harvest-now-decrypt-later
	High     = "high"     // signatures, broken primitives, secrets exposed
	Medium   = "medium"   // reduced margins (Grover), legacy libraries
	Info     = "info"     // post-quantum already in use
)

var riskOrder = map[string]int{Critical: 0, High: 1, Medium: 2, Info: 3}

// Finding is one occurrence.
type Finding struct {
	File           string `json:"file"`
	Line           int    `json:"line"`
	Rule           string `json:"rule"`
	Source         string `json:"source"` // code | certificate | private-key | dependency
	Algorithm      string `json:"algorithm"`
	Primitive      string `json:"primitive"` // CycloneDX primitive
	Risk           string `json:"risk"`
	Recommendation string `json:"recommendation"`
	Detail         string `json:"detail"`
}

type rule struct {
	id, algorithm, primitive, risk, rec string
	re                                  *regexp.Regexp
	check                               func(line string, loc []int) bool
}

// keywords are lowercase literals; a rule's regexp only runs on files that
// contain one of them (Go's regexp is linear but slow; this keeps scans fast).
var keywords = map[string][]string{
	"RSA":      {"rsa", "rs256", "ps256"},
	"ECDH":     {"ecdh", "secp", "prime256v1", "p-256", "p-384", "p256", "p384", "p521", "'ec'", "\"ec\""},
	"X25519":   {"25519"},
	"DH":       {"dh.", "diffiehellman", "dhe-", "ffdhe"},
	"ECDSA":    {"ecdsa", "es256", "es384"},
	"EDDSA":    {"ed25519", "ed448", "eddsa"},
	"DSA":      {"dsa", "ssh-dss"},
	"WEAKHASH": {"md5", "sha1", "sha-1"},
	"OLDTLS":   {"sslv3", "tlsv1", "versiontls1"},
	"SYM128":   {"aes128", "aes-128", "3des", "tripledes", "des-ede", "des_ede3"},
	"PQREADY":  {"kem", "kyber", "dsa", "dilithium", "sphincs", "falcon", "wing", "hpke"},
}

func hasAny(lower string, kws []string) bool {
	for _, k := range kws {
		if strings.Contains(lower, k) {
			return true
		}
	}
	return false
}

var codeRules = []rule{
	{"RSA", "RSA", "pke", Critical, "Key transport -> HPKE X-Wing envelope; signatures -> Ed25519+ML-DSA-65.",
		regexp.MustCompile(`rsa\.generate_private_key|\brsa\.GenerateKey|\bRSA\.generate\(|getInstance\(\s*"RSA|generateKeyPair(?:Sync)?\(\s*['"]rsa['"]|RSA_generate_key|PKCS1_OAEP|RSA/ECB|\bRS256\b|\bPS256\b|\bssh-rsa\b|RSA_2048|RSA_4096`), nil},
	{"ECDH", "ECDH / ECC key agreement", "key-agree", Critical, "Use hybrid X25519MLKEM768 / MLKEM768-P256.",
		regexp.MustCompile(`\bECDHE?\b|ec\.ECDH|ecdh\.P(?:256|384|521)|secp256r1|prime256v1|secp384r1|secp521r1|\bP-256\b|\bP-384\b|secp256k1|generateKeyPair(?:Sync)?\(\s*['"]ec['"]`), nil},
	{"X25519", "X25519 / Curve25519", "key-agree", Critical, "Keep X25519 only inside a hybrid with ML-KEM.",
		regexp.MustCompile(`\bX25519\b|\bx25519\b|[Cc]urve25519|ecdh\.X25519`), nil},
	{"DH", "Finite-field Diffie-Hellman", "key-agree", Critical, "Replace with hybrid ML-KEM key exchange.",
		regexp.MustCompile(`\bdh\.generate_parameters|DiffieHellman|\bDHE-|getDiffieHellman|\bffdhe\d+`), nil},
	{"ECDSA", "ECDSA", "signature", High, "Composite Ed25519+ML-DSA-65 (or ML-DSA-44 on constrained devices).",
		regexp.MustCompile(`\bECDSA\b|ec\.ECDSA|ecdsa\.(?:Sign|GenerateKey)|withECDSA|\bES256\b|\bES384\b`), nil},
	{"EDDSA", "Ed25519 / Ed448", "signature", High, "Keep only inside a composite with ML-DSA.",
		regexp.MustCompile(`\bEd25519\b|\bed25519\.|\bEd448\b|\bEdDSA\b`), nil},
	{"DSA", "DSA", "signature", High, "Deprecated; move to ML-DSA-65.",
		regexp.MustCompile(`\bdsa\.generate_private_key|withDSA\b|\bssh-dss\b|dsa\.GenerateKey`), nil},
	{"WEAKHASH", "MD5 / SHA-1", "hash", High, "Broken classically; use SHA-256/SHA3-256 or larger.",
		regexp.MustCompile(`\bmd5\b|\bMD5\b|\bsha1\b|\bSHA-?1\b|hashlib\.(?:md5|sha1)|crypto/(?:md5|sha1)`), nil},
	{"OLDTLS", "SSLv3 / TLS 1.0 / TLS 1.1", "protocol", High, "Require TLS 1.3 with X25519MLKEM768.",
		regexp.MustCompile(`\b(?:SSLv3|TLSv1(?:\.0|\.1|_0|_1)?|VersionTLS1[01])\b`),
		func(line string, loc []int) bool { // reject TLSv1.2 / TLSv1.3 / TLSv1_2
			rest := line[loc[1]:]
			rest = strings.TrimLeft(rest, "._")
			return !(strings.HasSuffix(line[loc[0]:loc[1]], "TLSv1") && (strings.HasPrefix(rest, "2") || strings.HasPrefix(rest, "3")))
		}},
	{"SYM128", "AES-128 / 3DES", "block-cipher", Medium, "Prefer AES-256 (Grover halves effective strength); drop 3DES.",
		regexp.MustCompile(`AES-?128|aes128|\b3DES\b|TripleDES|DES-EDE|des_ede3`), nil},
}

var pqMarkers = regexp.MustCompile(`(?i)ML-?KEM|MLKEM|Kyber|ML-?DSA|MLDSA|Dilithium|SLH-?DSA|SPHINCS|FN-?DSA|Falcon|X-?Wing|X25519MLKEM768|crypto/hpke`)
var suppressedByPQ = map[string]bool{"X25519": true, "EDDSA": true, "ECDH": true}

var codeExt = map[string]bool{
	".go": true, ".py": true, ".js": true, ".mjs": true, ".cjs": true, ".ts": true, ".tsx": true, ".jsx": true,
	".java": true, ".kt": true, ".scala": true, ".cs": true, ".rs": true, ".c": true, ".h": true, ".cc": true,
	".cpp": true, ".hpp": true, ".php": true, ".rb": true, ".swift": true, ".m": true, ".yaml": true, ".yml": true,
	".json": true, ".toml": true, ".ini": true, ".cfg": true, ".conf": true, ".tf": true, ".xml": true,
	".properties": true, ".sh": true,
}
var certExt = map[string]bool{".pem": true, ".crt": true, ".cer": true, ".der": true, ".key": true}
var skipDirs = map[string]bool{".git": true, "node_modules": true, ".venv": true, "venv": true, "vendor": true,
	"__pycache__": true, "dist": true, "build": true, "target": true, ".terraform": true}

// Options controls a scan.
type Options struct {
	MaxFileBytes int64
	Now          time.Time
}

// Scan walks root and returns findings sorted by risk.
func Scan(root string, opt Options) ([]Finding, error) {
	if opt.MaxFileBytes == 0 {
		opt.MaxFileBytes = 4 << 20
	}
	if opt.Now.IsZero() {
		opt.Now = time.Now()
	}
	var out []Finding
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != root && (skipDirs[d.Name()] || strings.HasPrefix(d.Name(), ".") && d.Name() != ".github") {
				return filepath.SkipDir
			}
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > opt.MaxFileBytes || !info.Mode().IsRegular() {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		if rel == "." {
			rel = filepath.Base(path)
		}
		rel = filepath.ToSlash(rel)
		name, ext := d.Name(), strings.ToLower(filepath.Ext(d.Name()))
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		if certExt[ext] || bytes.Contains(data, []byte("-----BEGIN ")) {
			out = append(out, scanPEM(rel, data, opt.Now)...)
		}
		if f, ok := manifests[name]; ok {
			out = append(out, f(rel, data)...)
		}
		if codeExt[ext] {
			out = append(out, scanCode(rel, data)...)
		}
		return nil
	})
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if riskOrder[a.Risk] != riskOrder[b.Risk] {
			return riskOrder[a.Risk] < riskOrder[b.Risk]
		}
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Line < b.Line
	})
	return out, err
}

func scanCode(file string, data []byte) []Finding {
	text := string(data)
	lower := strings.ToLower(text)
	active := []rule{}
	for _, r := range codeRules {
		if hasAny(lower, keywords[r.id]) {
			active = append(active, r)
		}
	}
	checkPQ := hasAny(lower, keywords["PQREADY"])
	if len(active) == 0 && !checkPQ {
		return nil
	}
	// Line start offsets, to map regexp matches (run once per file) to lines.
	starts := []int{0}
	for i := 0; i < len(text); i++ {
		if text[i] == '\n' {
			starts = append(starts, i+1)
		}
	}
	lineOf := func(off int) int { return sort.SearchInts(starts, off+1) }
	lineText := func(n int) string {
		end := len(text)
		if n < len(starts) {
			end = starts[n] - 1
		}
		return text[starts[n-1]:end]
	}
	var out []Finding
	pqLines := map[int]bool{}
	var pqLocs [][]int
	if checkPQ {
		pqLocs = pqMarkers.FindAllStringIndex(text, -1)
	}
	for _, loc := range pqLocs {
		n := lineOf(loc[0])
		if !pqLines[n] {
			pqLines[n] = true
			out = append(out, Finding{file, n, "PQREADY", "code", "post-quantum primitive", "kem", Info,
				"Post-quantum algorithm already in use.", snippet(lineText(n))})
		}
	}
	for _, r := range active {
		seen := map[int]bool{}
		for _, loc := range r.re.FindAllStringIndex(text, -1) {
			n := lineOf(loc[0])
			if seen[n] || (pqLines[n] && suppressedByPQ[r.id]) {
				continue
			}
			line := lineText(n)
			if r.check != nil {
				ls := starts[n-1]
				if !r.check(line, []int{loc[0] - ls, loc[1] - ls}) {
					continue
				}
			}
			seen[n] = true
			out = append(out, Finding{file, n, r.id, "code", r.algorithm, r.primitive, r.risk, r.rec, snippet(line)})
		}
	}
	return out
}

func snippet(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}

var oidMLDSA = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3}

func scanPEM(file string, data []byte, now time.Time) []Finding {
	var out []Finding
	rest := data
	if !bytes.Contains(data, []byte("-----BEGIN ")) { // raw DER certificate
		if c, err := x509.ParseCertificate(data); err == nil {
			return []Finding{certFinding(file, 1, c, now)}
		}
		return nil
	}
	for {
		start := bytes.Index(rest, []byte("-----BEGIN "))
		if start < 0 {
			break
		}
		line := 1 + bytes.Count(data[:len(data)-len(rest)+start], []byte("\n"))
		var b *pem.Block
		b, rest = pem.Decode(rest[start:])
		if b == nil {
			break
		}
		switch {
		case b.Type == "CERTIFICATE":
			if c, err := x509.ParseCertificate(b.Bytes); err == nil {
				out = append(out, certFinding(file, line, c, now))
			}
		case strings.Contains(b.Type, "PRIVATE KEY"):
			alg := strings.TrimSpace(strings.TrimSuffix(b.Type, "PRIVATE KEY"))
			if alg == "" {
				alg = "PKCS#8"
			}
			out = append(out, Finding{file, line, "PRIVKEY", "private-key", alg + " private key", "pke", High,
				"Private key committed to the repository: revoke it, move it to a KMS/HSM or the mpqc keystore.", b.Type})
		}
	}
	return out
}

func certFinding(file string, line int, c *x509.Certificate, now time.Time) Finding {
	f := Finding{File: file, Line: line, Rule: "CERT", Source: "certificate", Primitive: "signature",
		Detail: fmt.Sprintf("subject=%q expires=%s", c.Subject.CommonName, c.NotAfter.UTC().Format("2006-01-02"))}
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		f.Algorithm, f.Risk = fmt.Sprintf("RSA-%d certificate", k.N.BitLen()), High
		if k.N.BitLen() < 2048 {
			f.Risk = Critical
		}
	case *ecdsa.PublicKey:
		f.Algorithm, f.Risk = "ECDSA-"+k.Curve.Params().Name+" certificate", High
	case ed25519.PublicKey:
		f.Algorithm, f.Risk = "Ed25519 certificate", High
	default:
		var s struct {
			Alg struct{ OID asn1.ObjectIdentifier }
			Key asn1.BitString
		}
		asn1.Unmarshal(c.RawSubjectPublicKeyInfo, &s)
		if len(s.Alg.OID) == 9 && asn1.ObjectIdentifier(s.Alg.OID[:8]).Equal(oidMLDSA) && s.Alg.OID[8] >= 17 && s.Alg.OID[8] <= 19 {
			f.Rule, f.Algorithm, f.Risk = "PQREADY", "ML-DSA certificate", Info
			f.Recommendation = "Post-quantum certificate."
			return f
		}
		f.Algorithm, f.Risk = "unknown key certificate", Medium
	}
	f.Recommendation = "Plan re-issuance with ML-DSA (RFC 9881) or a composite certificate before the quantum deadline (NIST: deprecate 2030, disallow 2035)."
	if c.NotAfter.After(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)) {
		f.Risk, f.Recommendation = Critical, "Valid beyond 2030 with a quantum-vulnerable key: re-issue with ML-DSA now."
	}
	if now.After(c.NotAfter) {
		f.Detail += " (EXPIRED)"
	}
	return f
}

// Dependency manifests: classical-only crypto libraries and PQ-ready ones.
type dep struct{ pattern, name, risk, rec string }

var classicalDeps = []dep{
	{`node-rsa`, "node-rsa", Medium, "Replace with a PQ-capable library or the mpqc REST API."},
	{`jsrsasign`, "jsrsasign", Medium, "Classical only (RSA/ECDSA)."},
	{`"elliptic"`, "elliptic", Medium, "Classical ECC only."},
	{`tweetnacl`, "tweetnacl", Medium, "Classical Curve25519 only."},
	{`bcprov-jdk|bouncycastle`, "Bouncy Castle", Info, "Recent Bouncy Castle (1.79+) ships ML-KEM/ML-DSA: upgrade and enable them."},
	{`pycryptodome|pycrypto\b`, "PyCryptodome", Medium, "Classical only."},
	{`(?m)^rsa[=<> ]|"rsa"`, "python-rsa", Medium, "Classical RSA only."},
	{`(?m)^ecdsa[=<> ]`, "python-ecdsa", Medium, "Classical ECDSA only."},
	{`golang\.org/x/crypto/(?:ssh|nacl|curve25519)`, "x/crypto ssh/nacl", Medium, "Classical primitives; hybrid SSH kex mlkem768x25519 needs a recent x/crypto."},
	{`liboqs|oqs-provider|open-quantum-safe|cloudflare/circl|crypto/mlkem|pqcrypto|mangaba-pqc`, "post-quantum library", Info, "PQ-capable dependency present."},
}

var manifests = map[string]func(string, []byte) []Finding{}

func init() {
	for _, name := range []string{"go.mod", "package.json", "requirements.txt", "pyproject.toml", "Pipfile", "pom.xml",
		"build.gradle", "build.gradle.kts", "Cargo.toml", "composer.json", "Gemfile", "packages.config"} {
		manifests[name] = scanManifest
	}
}

func scanManifest(file string, data []byte) []Finding {
	var out []Finding
	for _, d := range classicalDeps {
		re := regexp.MustCompile(d.pattern)
		if loc := re.FindIndex(data); loc != nil {
			line := 1 + bytes.Count(data[:loc[0]], []byte("\n"))
			rule := "DEP"
			if d.risk == Info {
				rule = "PQREADY"
			}
			out = append(out, Finding{file, line, rule, "dependency", d.name, "other", d.risk, d.rec, snippet(string(data[loc[0]:loc[1]]))})
		}
	}
	return out
}

// Summary aggregates findings.
type Summary struct {
	Total         int            `json:"total_findings"`
	ByRisk        map[string]int `json:"by_risk"`
	BySource      map[string]int `json:"by_source"`
	FilesAffected int            `json:"files_affected"`
	PQReadiness   float64        `json:"pq_readiness"`
}

// Summarize computes counts and a readiness ratio (PQ findings / all relevant).
func Summarize(fs []Finding) Summary {
	s := Summary{Total: len(fs), ByRisk: map[string]int{}, BySource: map[string]int{}}
	files := map[string]bool{}
	for _, f := range fs {
		s.ByRisk[f.Risk]++
		s.BySource[f.Source]++
		if f.Risk != Info {
			files[f.File] = true
		}
	}
	s.FilesAffected = len(files)
	if s.Total > 0 {
		s.PQReadiness = float64(s.ByRisk[Info]) / float64(s.Total)
	} else {
		s.PQReadiness = 1
	}
	return s
}
