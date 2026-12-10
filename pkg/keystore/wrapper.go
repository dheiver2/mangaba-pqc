// Package keystore keeps private keys encrypted at rest. Secrets are always
// wrapped by a KeyWrapper (local passphrase, HashiCorp Vault Transit, or any
// KMS/HSM adapter implementing the interface) and never written in clear.
package keystore

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/dheiver2/mangaba-pqc/pkg/wire"
)

// KeyWrapper encrypts and decrypts small secrets (private keys).
// Implement it to plug AWS KMS, Azure Key Vault, GCP KMS or a PKCS#11 HSM.
type KeyWrapper interface {
	ID() string
	Wrap(ctx context.Context, secret, aad []byte) ([]byte, error)
	Unwrap(ctx context.Context, wrapped, aad []byte) ([]byte, error)
}

// ErrUnwrap is returned when a wrapped secret cannot be recovered.
var ErrUnwrap = errors.New("keystore: cannot unwrap secret")

// PassphraseWrapper uses PBKDF2-HMAC-SHA256 (FIPS-approved) + AES-256-GCM.
type PassphraseWrapper struct {
	passphrase string
	Iterations int
}

// NewPassphraseWrapper requires a passphrase of at least 12 characters.
func NewPassphraseWrapper(passphrase string) (*PassphraseWrapper, error) {
	if len(passphrase) < 12 {
		return nil, errors.New("keystore: passphrase must have at least 12 characters")
	}
	return &PassphraseWrapper{passphrase, 600_000}, nil
}

func (p *PassphraseWrapper) ID() string { return "passphrase:pbkdf2-sha256" }

func (p *PassphraseWrapper) gcm(salt []byte, iter int) (cipher.AEAD, error) {
	key, err := pbkdf2.Key(sha256.New, p.passphrase, salt, iter, 32)
	if err != nil {
		return nil, err
	}
	b, _ := aes.NewCipher(key)
	return cipher.NewGCM(b)
}

func (p *PassphraseWrapper) Wrap(_ context.Context, secret, aad []byte) ([]byte, error) {
	salt, nonce := make([]byte, 16), make([]byte, 12)
	rand.Read(salt)
	rand.Read(nonce)
	g, err := p.gcm(salt, p.Iterations)
	if err != nil {
		return nil, err
	}
	iter := []byte(fmt.Sprint(p.Iterations))
	return wire.Pack(iter, salt, nonce, g.Seal(nil, nonce, secret, aad)), nil
}

func (p *PassphraseWrapper) Unwrap(_ context.Context, wrapped, aad []byte) ([]byte, error) {
	parts, err := wire.Unpack(wrapped, 4)
	if err != nil {
		return nil, ErrUnwrap
	}
	var iter int
	if _, err := fmt.Sscan(string(parts[0]), &iter); err != nil || iter < 100_000 || iter > 10_000_000 {
		return nil, ErrUnwrap
	}
	g, err := p.gcm(parts[1], iter)
	if err != nil || len(parts[2]) != 12 {
		return nil, ErrUnwrap
	}
	out, err := g.Open(nil, parts[2], parts[3], aad)
	if err != nil {
		return nil, ErrUnwrap
	}
	return out, nil
}

// VaultTransit wraps secrets with HashiCorp Vault's Transit engine, so the
// key-encryption key never leaves Vault (which can itself be HSM-backed).
type VaultTransit struct {
	Addr, Token, Mount, Key string
	Client                  *http.Client
}

func NewVaultTransit(addr, token, key string) *VaultTransit {
	return &VaultTransit{strings.TrimRight(addr, "/"), token, "transit", key, &http.Client{Timeout: 10 * time.Second}}
}

func (v *VaultTransit) ID() string { return "vault-transit:" + v.Key }

func (v *VaultTransit) call(ctx context.Context, op string, body map[string]string) (map[string]any, error) {
	payload, _ := json.Marshal(body)
	url := fmt.Sprintf("%s/v1/%s/%s/%s", v.Addr, v.Mount, op, v.Key)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Vault-Token", v.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := v.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("keystore: vault %s: %w", op, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("keystore: vault %s returned HTTP %d", op, resp.StatusCode)
	}
	var out struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("keystore: vault %s: bad response", op)
	}
	return out.Data, nil
}

func (v *VaultTransit) Wrap(ctx context.Context, secret, aad []byte) ([]byte, error) {
	d, err := v.call(ctx, "encrypt", map[string]string{
		"plaintext":       base64.StdEncoding.EncodeToString(secret),
		"associated_data": base64.StdEncoding.EncodeToString(aad),
	})
	if err != nil {
		return nil, err
	}
	ct, _ := d["ciphertext"].(string)
	if !strings.HasPrefix(ct, "vault:") {
		return nil, errors.New("keystore: vault returned no ciphertext")
	}
	return []byte(ct), nil
}

func (v *VaultTransit) Unwrap(ctx context.Context, wrapped, aad []byte) ([]byte, error) {
	d, err := v.call(ctx, "decrypt", map[string]string{
		"ciphertext":      string(wrapped),
		"associated_data": base64.StdEncoding.EncodeToString(aad),
	})
	if err != nil {
		return nil, ErrUnwrap
	}
	pt, _ := d["plaintext"].(string)
	out, err := base64.StdEncoding.DecodeString(pt)
	if err != nil {
		return nil, ErrUnwrap
	}
	return out, nil
}
