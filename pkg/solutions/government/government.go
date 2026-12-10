// Package government signs long-lived documents (acts, contracts, diplomas)
// with the high-assurance profile: Ed25519 + ML-DSA-87 + SLH-DSA, valid while
// any one of three independent assumptions holds.
package government

import (
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/dheiver2/mangaba-pqc/pkg/sign"
)

// Manifest is the signed statement about a document.
type Manifest struct {
	DocSHA3   string `json:"doc_sha3_512"`
	Size      int    `json:"size"`
	Signer    string `json:"signer"`
	Purpose   string `json:"purpose"`
	Profile   string `json:"profile"`
	Algorithm string `json:"algorithms"`
	TS        int64  `json:"ts"`
}

// Signed is a detached signature over a manifest.
type Signed struct {
	Manifest Manifest `json:"manifest"`
	Sig      []byte   `json:"sig"`
}

func digest(doc []byte) string { h := sha3.Sum512(doc); return hex.EncodeToString(h[:]) }

// Sign produces a detached signature.
func Sign(doc []byte, signer, purpose, profile string, secret []byte, now time.Time) (Signed, error) {
	c, err := sign.ForProfile(profile)
	if err != nil {
		return Signed{}, err
	}
	m := Manifest{digest(doc), len(doc), signer, purpose, profile, c.Name, now.Unix()}
	body, _ := json.Marshal(m)
	sig, err := c.Sign(secret, body)
	return Signed{m, sig}, err
}

// Verify checks the document, the manifest and (optionally) the required profile.
func Verify(doc []byte, s Signed, public []byte, requiredProfile string) bool {
	if requiredProfile != "" && s.Manifest.Profile != requiredProfile {
		return false
	}
	c, err := sign.ForProfile(s.Manifest.Profile)
	if err != nil || c.Name != s.Manifest.Algorithm {
		return false
	}
	if s.Manifest.DocSHA3 != digest(doc) || s.Manifest.Size != len(doc) {
		return false
	}
	body, _ := json.Marshal(s.Manifest)
	return c.Verify(public, body, s.Sig)
}
