package keystore

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/dheiver2/mangaba-pqc/pkg/envelope"
	"github.com/dheiver2/mangaba-pqc/pkg/sign"
	"github.com/dheiver2/mangaba-pqc/pkg/suite"
)

var ctx = context.Background()

func pw(t *testing.T) *PassphraseWrapper {
	w, err := NewPassphraseWrapper("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	w.Iterations = 100_000 // keep tests fast
	return w
}

func TestSecretsNeverOnDiskInClear(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir, pw(t))
	r, err := s.GenerateKEM(ctx, "hospital-a", suite.P384x1024)
	if err != nil {
		t.Fatal(err)
	}
	_, secret, err := s.Secret(ctx, "hospital-a")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "hospital-a.json"))
	if strings.Contains(string(raw), base64.StdEncoding.EncodeToString(secret)) {
		t.Fatal("secret stored in clear")
	}
	info, _ := os.Stat(filepath.Join(dir, "hospital-a.json"))
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("permissions %v", info.Mode().Perm())
	}
	blob, _ := envelope.Seal([]byte("x"), []envelope.Recipient{{KID: r.KID, Public: r.Public}}, r.Suite, nil, suite.NewPolicy())
	if pt, err := envelope.Open(blob, r.KID, secret, nil, suite.NewPolicy()); err != nil || string(pt) != "x" {
		t.Fatal("stored key does not work")
	}
}

func TestWrongPassphraseAndTamper(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir, pw(t))
	s.GenerateSig(ctx, "signer", "general")
	bad, _ := NewPassphraseWrapper("another long passphrase")
	bad.Iterations = 100_000
	if _, _, err := (&Store{dir, bad}).Secret(ctx, "signer"); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	// Swapping record metadata (profile) breaks the AAD binding.
	p := filepath.Join(dir, "signer.json")
	var r Record
	data, _ := os.ReadFile(p)
	json.Unmarshal(data, &r)
	r.Profile = "pq-only"
	data, _ = json.Marshal(r)
	os.WriteFile(p, data, 0o600)
	if _, _, err := s.Secret(ctx, "signer"); err == nil {
		t.Fatal("metadata tampering not detected")
	}
}

func TestKeyIDValidation(t *testing.T) {
	s, _ := Open(t.TempDir(), pw(t))
	for _, kid := range []string{"../etc/passwd", "", "a/b", ".hidden", strings.Repeat("a", 200)} {
		if _, err := s.GenerateKEM(ctx, kid, suite.XWing768); err == nil {
			t.Fatalf("accepted kid %q", kid)
		}
	}
	s.GenerateKEM(ctx, "dup", suite.XWing768)
	if _, err := s.GenerateKEM(ctx, "dup", suite.XWing768); err == nil {
		t.Fatal("overwrote an existing key")
	}
}

func TestShortPassphrase(t *testing.T) {
	if _, err := NewPassphraseWrapper("short"); err == nil {
		t.Fatal("short passphrase accepted")
	}
}

// fakeVault implements the Vault Transit encrypt/decrypt API with AES-GCM.
func fakeVault(t *testing.T, token string) *httptest.Server {
	key := make([]byte, 32)
	rand.Read(key)
	b, _ := aes.NewCipher(key)
	g, _ := cipher.NewGCM(b)
	var mu sync.Mutex
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != token {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var in map[string]string
		json.NewDecoder(r.Body).Decode(&in)
		aad, _ := base64.StdEncoding.DecodeString(in["associated_data"])
		mu.Lock()
		defer mu.Unlock()
		switch {
		case strings.HasSuffix(r.URL.Path, "/transit/encrypt/pqc-kek"):
			pt, _ := base64.StdEncoding.DecodeString(in["plaintext"])
			nonce := make([]byte, 12)
			rand.Read(nonce)
			ct := g.Seal(nonce, nonce, pt, aad)
			json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"ciphertext": "vault:v1:" + base64.StdEncoding.EncodeToString(ct)}})
		case strings.HasSuffix(r.URL.Path, "/transit/decrypt/pqc-kek"):
			raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(in["ciphertext"], "vault:v1:"))
			if len(raw) < 12 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			pt, err := g.Open(nil, raw[:12], raw[12:], aad)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"plaintext": base64.StdEncoding.EncodeToString(pt)}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func TestVaultTransitAndMigration(t *testing.T) {
	srv := fakeVault(t, "s3cr3t")
	defer srv.Close()
	dir := t.TempDir()
	s, _ := Open(dir, pw(t))
	s.GenerateSig(ctx, "bank-signer", "general")
	s.GenerateKEM(ctx, "bank-kem", suite.XWing768)
	_, before, _ := s.Secret(ctx, "bank-signer")

	vault := NewVaultTransit(srv.URL, "s3cr3t", "pqc-kek")
	n, err := s.Rewrap(ctx, vault)
	if err != nil || n != 2 {
		t.Fatalf("migration to Vault: n=%d err=%v", n, err)
	}
	r, after, err := s.Secret(ctx, "bank-signer")
	if err != nil || string(after) != string(before) || r.Wrapper != "vault-transit:pqc-kek" {
		t.Fatalf("secret changed or not unwrapped: %v", err)
	}
	c, _ := sign.ForProfile("general")
	sig, _ := c.Sign(after, []byte("m"))
	if !c.Verify(r.Public, []byte("m"), sig) {
		t.Fatal("migrated key does not sign")
	}
	if _, _, err := (&Store{dir, NewVaultTransit(srv.URL, "wrong", "pqc-kek")}).Secret(ctx, "bank-signer"); err == nil {
		t.Fatal("wrong Vault token accepted")
	}
	if _, _, err := (&Store{dir, pw(t)}).Secret(ctx, "bank-kem"); err == nil {
		t.Fatal("old wrapper still works after migration")
	}
}
