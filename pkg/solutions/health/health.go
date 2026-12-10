// Package health applies field-level encryption to patient records (LGPD /
// HIPAA). Routing fields stay in clear; clinical fields are sealed to every
// authorised party with NIST level 5 hybrids. The clear part is bound as AAD,
// so a sealed blob cannot be transplanted into another patient's record.
package health

import (
	"encoding/json"
	"sort"

	"github.com/dheiver2/mangaba-pqc/pkg/envelope"
	"github.com/dheiver2/mangaba-pqc/pkg/suite"
)

// DefaultSensitive lists fields treated as sensitive personal data.
var DefaultSensitive = []string{"cpf", "ssn", "diagnosis", "medications", "allergies", "exams", "notes"}

// Vault protects records.
type Vault struct {
	Suite     suite.ID
	Sensitive map[string]bool
	Policy    *suite.Policy
}

// NewVault uses ML-KEM-1024+P-384 by default.
func NewVault(p *suite.Policy) *Vault {
	v := &Vault{Suite: suite.P384x1024, Sensitive: map[string]bool{}, Policy: p}
	for _, f := range DefaultSensitive {
		v.Sensitive[f] = true
	}
	return v
}

// Protected is a record whose sensitive fields are sealed in Blob.
type Protected struct {
	Clear map[string]any `json:"clear"`
	Blob  []byte         `json:"protected"`
}

func canonical(m map[string]any) []byte { b, _ := json.Marshal(m); return b } // map keys are sorted

// Protect seals the sensitive fields to the recipients.
func (v *Vault) Protect(record map[string]any, rs []envelope.Recipient) (Protected, error) {
	clear, secret := map[string]any{}, map[string]any{}
	for k, val := range record {
		if v.Sensitive[k] {
			secret[k] = val
		} else {
			clear[k] = val
		}
	}
	blob, err := envelope.Seal(canonical(secret), rs, v.Suite, canonical(clear), v.Policy)
	return Protected{clear, blob}, err
}

// Reveal returns the full record for an authorised reader.
func (v *Vault) Reveal(p Protected, kid string, secret []byte) (map[string]any, error) {
	data, err := envelope.Open(p.Blob, kid, secret, canonical(p.Clear), v.Policy)
	if err != nil {
		return nil, err
	}
	out := map[string]any{}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	for k, val := range p.Clear {
		out[k] = val
	}
	return out, nil
}

// Readers lists who can open the record.
func (v *Vault) Readers(p Protected) ([]string, error) {
	r, err := envelope.Recipients(p.Blob)
	sort.Strings(r)
	return r, err
}

// Share changes the reader list (consent granted or revoked) without re-encrypting data.
func (v *Vault) Share(p Protected, kid string, secret []byte, rs []envelope.Recipient) (Protected, error) {
	blob, err := envelope.Rewrap(p.Blob, kid, secret, rs, v.Policy)
	return Protected{p.Clear, blob}, err
}
