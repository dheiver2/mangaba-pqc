// Package iot verifies signed over-the-air firmware with anti-rollback, the
// way a bootloader would, using the constrained profile (Ed25519+ML-DSA-44).
package iot

import (
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/dheiver2/mangaba-pqc/pkg/sign"
	"github.com/dheiver2/mangaba-pqc/pkg/wire"
)

// Manifest describes a firmware image.
type Manifest struct {
	Model   string `json:"device_model"`
	Version uint64 `json:"version"`
	SHA3    string `json:"sha3_256"`
	Size    int    `json:"size"`
}

// Build computes the manifest of an image.
func Build(image []byte, model string, version uint64) Manifest {
	h := sha3.Sum256(image)
	return Manifest{model, version, hex.EncodeToString(h[:]), len(image)}
}

// Sign returns the signed manifest (wire-packed body + signature).
func Sign(m Manifest, secret []byte, profile string) ([]byte, error) {
	c, err := sign.ForProfile(profile)
	if err != nil {
		return nil, err
	}
	body, _ := json.Marshal(m)
	sig, err := c.Sign(secret, body)
	return wire.Pack(body, sig), err
}

// ErrRejected wraps every refusal.
var ErrRejected = errors.New("iot: update rejected")

// Device is the verifier inside the bootloader.
type Device struct {
	Model   string
	Version uint64
	vendor  []byte
	c       *sign.Composite
}

// NewDevice pins the vendor public key.
func NewDevice(model string, vendorPublic []byte, version uint64, profile string) (*Device, error) {
	c, err := sign.ForProfile(profile)
	if err != nil {
		return nil, err
	}
	return &Device{model, version, vendorPublic, c}, nil
}

// Install verifies then applies an update.
func (d *Device) Install(image, signed []byte) (Manifest, error) {
	parts, err := wire.Unpack(signed, 2)
	if err != nil {
		return Manifest{}, fmt.Errorf("%w: malformed manifest", ErrRejected)
	}
	if !d.c.Verify(d.vendor, parts[0], parts[1]) {
		return Manifest{}, fmt.Errorf("%w: bad vendor signature", ErrRejected)
	}
	var m Manifest
	if err := json.Unmarshal(parts[0], &m); err != nil {
		return m, fmt.Errorf("%w: malformed manifest", ErrRejected)
	}
	switch {
	case m.Model != d.Model:
		return m, fmt.Errorf("%w: firmware built for another device", ErrRejected)
	case m.Version <= d.Version:
		return m, fmt.Errorf("%w: rollback attempt", ErrRejected)
	case Build(image, m.Model, m.Version) != m:
		return m, fmt.Errorf("%w: image does not match manifest", ErrRejected)
	}
	d.Version = m.Version
	return m, nil
}
