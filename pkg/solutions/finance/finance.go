// Package finance signs payment instructions (PIX/TED/SWIFT-style) with
// composite post-quantum signatures and verifies them with freshness,
// anti-replay and anti-downgrade checks.
package finance

import (
	"container/list"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/dheiver2/mangaba-pqc/pkg/sign"
)

// Instruction is a payment order. Amounts are integer cents.
type Instruction struct {
	Payer       string `json:"payer"`
	Payee       string `json:"payee"`
	AmountCents int64  `json:"amount_cents"`
	Currency    string `json:"currency"`
	Reference   string `json:"reference"`
}

// Validate checks business invariants.
func (i Instruction) Validate() error {
	if i.AmountCents <= 0 {
		return errors.New("finance: amount must be positive")
	}
	if len(i.Currency) != 3 || i.Currency != toUpper(i.Currency) {
		return errors.New("finance: currency must be an ISO 4217 code")
	}
	if i.Payer == "" || i.Payee == "" || i.Payer == i.Payee {
		return errors.New("finance: payer and payee must be set and different")
	}
	return nil
}

func toUpper(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'a' && c <= 'z' {
			b[i] = c - 32
		}
	}
	return string(b)
}

// Body is what gets signed.
type Body struct {
	Instruction
	Signer  string `json:"signer"`
	Profile string `json:"profile"`
	TS      int64  `json:"ts"`
	Nonce   string `json:"nonce"`
}

// Message is a signed payment order.
type Message struct {
	Body Body   `json:"body"`
	Sig  []byte `json:"sig"`
}

// canonical uses Go's JSON encoding of a fixed struct: deterministic field order.
func canonical(b Body) []byte { out, _ := json.Marshal(b); return out }

// Signer signs payment orders.
type Signer struct {
	ID, Profile string
	secret      []byte
	c           *sign.Composite
}

// NewSigner creates a signer for a composite profile.
func NewSigner(id string, secret []byte, profile string) (*Signer, error) {
	c, err := sign.ForProfile(profile)
	if err != nil {
		return nil, err
	}
	return &Signer{id, profile, secret, c}, nil
}

// Sign validates and signs an instruction.
func (s *Signer) Sign(i Instruction, now time.Time) (Message, error) {
	if err := i.Validate(); err != nil {
		return Message{}, err
	}
	n := make([]byte, 16)
	rand.Read(n)
	b := Body{i, s.ID, s.Profile, now.Unix(), hex.EncodeToString(n)}
	sig, err := s.c.Sign(s.secret, canonical(b))
	return Message{b, sig}, err
}

// Trusted is a registered signer.
type Trusted struct {
	Public  []byte
	Profile string
}

// Verifier checks signature, profile, freshness and single use. Concurrency-safe.
type Verifier struct {
	trusted map[string]Trusted
	MaxAge  time.Duration
	mu      sync.Mutex
	seen    map[string]*list.Element
	order   *list.List
	cap     int
}

// ErrRejected wraps every rejection reason.
var ErrRejected = errors.New("finance: payment rejected")

// NewVerifier creates a verifier with a bounded nonce cache.
func NewVerifier(trusted map[string]Trusted, maxAge time.Duration, nonceCache int) *Verifier {
	return &Verifier{trusted: trusted, MaxAge: maxAge, seen: map[string]*list.Element{}, order: list.New(), cap: nonceCache}
}

func reject(reason string) error { return fmt.Errorf("%w: %s", ErrRejected, reason) }

// Verify returns the instruction if every check passes.
func (v *Verifier) Verify(m Message, now time.Time) (Instruction, error) {
	t, ok := v.trusted[m.Body.Signer]
	if !ok {
		return Instruction{}, reject("unknown signer")
	}
	if m.Body.Profile != t.Profile {
		return Instruction{}, reject("signature profile downgrade")
	}
	c, err := sign.ForProfile(t.Profile)
	if err != nil || !c.Verify(t.Public, canonical(m.Body), m.Sig) {
		return Instruction{}, reject("invalid signature")
	}
	if d := now.Sub(time.Unix(m.Body.TS, 0)); d > v.MaxAge || d < -v.MaxAge {
		return Instruction{}, reject("stale or future-dated instruction")
	}
	if err := m.Body.Instruction.Validate(); err != nil {
		return Instruction{}, reject(err.Error())
	}
	key := m.Body.Signer + ":" + m.Body.Nonce
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, dup := v.seen[key]; dup {
		return Instruction{}, reject("replayed instruction")
	}
	v.seen[key] = v.order.PushBack(key)
	if v.order.Len() > v.cap {
		old := v.order.Front()
		v.order.Remove(old)
		delete(v.seen, old.Value.(string))
	}
	return m.Body.Instruction, nil
}

// CacheSize reports the number of remembered nonces.
func (v *Verifier) CacheSize() int { v.mu.Lock(); defer v.mu.Unlock(); return v.order.Len() }
