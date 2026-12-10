// Package suite holds the crypto-agility layer: versioned KEM suites, a
// lifecycle policy (active / legacy / disabled), signature profiles and the
// per-sector recommendations derived from the survey methodology.
package suite

import (
	"crypto/hpke"
	"fmt"
	"sort"
	"sync"
)

// ID identifies a KEM+KDF+AEAD suite inside every ciphertext.
type ID uint8

// Suite is an HPKE ciphersuite (RFC 9180 + draft-ietf-hpke-pq hybrids).
type Suite struct {
	ID        ID
	Name      string
	NISTLevel int
	// FIPS reports whether every primitive is FIPS-approved (X25519 is not).
	FIPS bool
	KEM  hpke.KEM
	KDF  hpke.KDF
	AEAD hpke.AEAD
}

const (
	XWing768  ID = 1 // ML-KEM-768 + X25519 (X-Wing), fastest, default
	P384x1024 ID = 2 // ML-KEM-1024 + P-384, NIST level 5, FIPS-friendly
	P256x768  ID = 3 // ML-KEM-768 + P-256, NIST level 3, FIPS-friendly
)

var catalog = map[ID]func() Suite{
	XWing768: func() Suite {
		return Suite{XWing768, "HPKE MLKEM768-X25519/HKDF-SHA256/AES-256-GCM", 3, false,
			hpke.MLKEM768X25519(), hpke.HKDFSHA256(), hpke.AES256GCM()}
	},
	P384x1024: func() Suite {
		return Suite{P384x1024, "HPKE MLKEM1024-P384/HKDF-SHA384/AES-256-GCM", 5, true,
			hpke.MLKEM1024P384(), hpke.HKDFSHA384(), hpke.AES256GCM()}
	},
	P256x768: func() Suite {
		return Suite{P256x768, "HPKE MLKEM768-P256/HKDF-SHA256/AES-256-GCM", 3, true,
			hpke.MLKEM768P256(), hpke.HKDFSHA256(), hpke.AES256GCM()}
	},
}

// Get returns the suite for id.
func Get(id ID) (Suite, error) {
	f, ok := catalog[id]
	if !ok {
		return Suite{}, fmt.Errorf("%w: unknown suite %d", ErrPolicy, id)
	}
	return f(), nil
}

// All returns every known suite ordered by id.
func All() []Suite {
	ids := make([]int, 0, len(catalog))
	for id := range catalog {
		ids = append(ids, int(id))
	}
	sort.Ints(ids)
	out := make([]Suite, 0, len(ids))
	for _, id := range ids {
		out = append(out, catalog[ID(id)]())
	}
	return out
}

// State is the lifecycle state of a suite under a policy.
type State string

const (
	Active   State = "active"   // may encrypt and decrypt
	Legacy   State = "legacy"   // decrypt only (migration window)
	Disabled State = "disabled" // refused
)

// ErrPolicy is wrapped by every policy refusal.
var ErrPolicy = fmt.Errorf("policy refused")

// Policy decides which suites may be used. Safe for concurrent use.
type Policy struct {
	mu     sync.RWMutex
	states map[ID]State
}

// NewPolicy returns a policy with every suite active.
func NewPolicy() *Policy {
	p := &Policy{states: map[ID]State{}}
	for id := range catalog {
		p.states[id] = Active
	}
	return p
}

// FIPSPolicy activates only suites made entirely of FIPS-approved primitives.
func FIPSPolicy() *Policy {
	p := &Policy{states: map[ID]State{}}
	for id, f := range catalog {
		if f().FIPS {
			p.states[id] = Active
		} else {
			p.states[id] = Disabled
		}
	}
	return p
}

// Set changes the state of a suite.
func (p *Policy) Set(id ID, s State) error {
	if s != Active && s != Legacy && s != Disabled {
		return fmt.Errorf("invalid state %q", s)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.states[id] = s
	return nil
}

// Require returns the suite if the policy allows the operation.
func (p *Policy) Require(id ID, write bool) (Suite, error) {
	s, err := Get(id)
	if err != nil {
		return s, err
	}
	p.mu.RLock()
	st, ok := p.states[id]
	p.mu.RUnlock()
	if !ok {
		st = Disabled
	}
	if st == Disabled || (write && st != Active) {
		op := "read"
		if write {
			op = "write"
		}
		return s, fmt.Errorf("%w: suite %d is %s for %s", ErrPolicy, id, st, op)
	}
	return s, nil
}

// Signature profiles: composite algorithms (all must verify).
var Profiles = map[string][]string{
	"general":        {"Ed25519", "ML-DSA-65"},
	"constrained":    {"Ed25519", "ML-DSA-44"},
	"high-assurance": {"Ed25519", "ML-DSA-87", "SLH-DSA-SHAKE-128f"},
	"pq-only":        {"ML-DSA-65"},
}

// Sector is a recommendation for one market.
type Sector struct {
	Name      string `json:"sector"`
	Suite     ID     `json:"kem_suite"`
	Profile   string `json:"signature_profile"`
	Threat    string `json:"threat"`
	Rationale string `json:"rationale"`
}

// Sectors maps market sectors to recommended suites and profiles.
var Sectors = map[string]Sector{
	"finance": {"finance", XWing768, "general",
		"Harvest-now-decrypt-later of transaction data; forged or replayed payment orders.",
		"High volume favours X-Wing; ML-DSA-65 composite signs payment instructions with anti-replay."},
	"health": {"health", P384x1024, "general",
		"Medical records stay sensitive for decades (LGPD/HIPAA).",
		"Confidentiality lifetime exceeds the expected quantum horizon: NIST level 5."},
	"government": {"government", P384x1024, "high-assurance",
		"Long-term validity of signed acts, identities and archives.",
		"Two independent PQ assumptions (lattice ML-DSA-87 + hash-based SLH-DSA)."},
	"iot": {"iot", XWing768, "constrained",
		"Malicious firmware on devices that live 10-20 years in the field.",
		"Smallest standardised PQ signature (ML-DSA-44); FN-DSA slot once FIPS 206 is final."},
	"cloud": {"cloud", XWing768, "general",
		"Bulk exfiltration of stored data; key compromise.",
		"Envelope encryption with rotation by re-wrapping; FIPS policy switches to P-256/P-384 hybrids."},
	"telecom": {"telecom", XWing768, "general",
		"Recorded TLS/VPN traffic decrypted later.",
		"Hybrid TLS 1.3 key exchange X25519MLKEM768."},
}

// Recommend returns the profile for a sector.
func Recommend(sector string) (Sector, error) {
	s, ok := Sectors[sector]
	if !ok {
		return s, fmt.Errorf("unknown sector %q", sector)
	}
	return s, nil
}
