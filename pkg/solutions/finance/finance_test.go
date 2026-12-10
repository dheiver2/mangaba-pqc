package finance

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dheiver2/mangaba-pqc/pkg/sign"
)

var now = time.Unix(1_800_000_000, 0)

func setup(t testing.TB) (*Signer, *Verifier) {
	c, _ := sign.ForProfile("general")
	kp, _ := c.Generate()
	s, _ := NewSigner("bank-001", kp.Secret, "general")
	return s, NewVerifier(map[string]Trusted{"bank-001": {kp.Public, "general"}}, 5*time.Minute, 1_000_000)
}

func pix(cents int64) Instruction {
	return Instruction{"BR11 0001 0000 1", "BR22 0002 0000 2", cents, "BRL", "NF-2026-0001"}
}

func expectReject(t *testing.T, err error, reason string) {
	t.Helper()
	if !errors.Is(err, ErrRejected) || !strings.Contains(err.Error(), reason) {
		t.Fatalf("want rejection %q, got %v", reason, err)
	}
}

func TestValidPayment(t *testing.T) {
	s, v := setup(t)
	m, err := s.Sign(pix(15_990), now)
	if err != nil {
		t.Fatal(err)
	}
	got, err := v.Verify(m, now.Add(5*time.Second))
	if err != nil || got != pix(15_990) {
		t.Fatal(err)
	}
}

func TestReplay(t *testing.T) {
	s, v := setup(t)
	m, _ := s.Sign(pix(100), now)
	v.Verify(m, now)
	_, err := v.Verify(m, now.Add(time.Second))
	expectReject(t, err, "replayed")
}

func TestFreshness(t *testing.T) {
	s, v := setup(t)
	for _, d := range []time.Duration{301 * time.Second, -301 * time.Second} {
		m, _ := s.Sign(pix(100), now)
		_, err := v.Verify(m, now.Add(d))
		expectReject(t, err, "stale")
	}
}

func TestTampering(t *testing.T) {
	s, v := setup(t)
	mutations := map[string]func(*Message){
		"amount":   func(m *Message) { m.Body.AmountCents *= 100 },
		"payee":    func(m *Message) { m.Body.Payee = "BR99 attacker" },
		"currency": func(m *Message) { m.Body.Currency = "USD" },
		"ts":       func(m *Message) { m.Body.TS += 100 },
		"nonce":    func(m *Message) { m.Body.Nonce = strings.Repeat("0", 32) },
	}
	for name, mutate := range mutations {
		m, _ := s.Sign(pix(15_990), now)
		mutate(&m)
		_, err := v.Verify(m, now)
		if !errors.Is(err, ErrRejected) || !strings.Contains(err.Error(), "invalid signature") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestDowngradeAndUnknownSigner(t *testing.T) {
	s, v := setup(t)
	m, _ := s.Sign(pix(100), now)
	m.Body.Profile = "pq-only"
	_, err := v.Verify(m, now)
	expectReject(t, err, "downgrade")
	m, _ = s.Sign(pix(100), now)
	m.Body.Signer = "bank-666"
	_, err = v.Verify(m, now)
	expectReject(t, err, "unknown signer")
	_, err = v.Verify(Message{}, now)
	expectReject(t, err, "unknown signer")
}

func TestBusinessRules(t *testing.T) {
	s, _ := setup(t)
	bad := []Instruction{pix(0), pix(-1), {"a", "a", 100, "BRL", ""}, {"a", "b", 100, "brl", ""}, {"a", "b", 100, "REAL", ""}}
	for _, i := range bad {
		if _, err := s.Sign(i, now); err == nil {
			t.Errorf("accepted %+v", i)
		}
	}
}

// TestConcurrentBatch: 2 000 orders verified by 16 goroutines, then all replayed concurrently.
func TestConcurrentBatch(t *testing.T) {
	s, v := setup(t)
	msgs := make([]Message, 2000)
	for i := range msgs {
		msgs[i], _ = s.Sign(pix(int64(100+i)), now)
	}
	run := func() (ok, rejected int) {
		var mu sync.Mutex
		var wg sync.WaitGroup
		ch := make(chan Message)
		for w := 0; w < 16; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for m := range ch {
					_, err := v.Verify(m, now)
					mu.Lock()
					if err == nil {
						ok++
					} else {
						rejected++
					}
					mu.Unlock()
				}
			}()
		}
		for _, m := range msgs {
			ch <- m
		}
		close(ch)
		wg.Wait()
		return
	}
	start := time.Now()
	if ok, rej := run(); ok != 2000 || rej != 0 {
		t.Fatalf("first pass ok=%d rejected=%d", ok, rej)
	}
	t.Logf("2000 payment orders verified in %v", time.Since(start))
	if ok, rej := run(); ok != 0 || rej != 2000 {
		t.Fatalf("replay pass ok=%d rejected=%d", ok, rej)
	}
}

func TestNonceCacheBounded(t *testing.T) {
	s, _ := setup(t)
	c, _ := sign.ForProfile("general")
	kp, _ := c.Generate()
	s, _ = NewSigner("b", kp.Secret, "general")
	v := NewVerifier(map[string]Trusted{"b": {kp.Public, "general"}}, time.Minute, 10)
	for i := 0; i < 50; i++ {
		m, _ := s.Sign(pix(int64(100+i)), now)
		if _, err := v.Verify(m, now); err != nil {
			t.Fatal(err)
		}
	}
	if v.CacheSize() != 10 {
		t.Fatalf("cache size %d", v.CacheSize())
	}
}

func BenchmarkSignAndVerifyPayment(b *testing.B) {
	s, v := setup(b)
	v.cap = 1 << 30
	for b.Loop() {
		m, _ := s.Sign(pix(100), now)
		v.Verify(m, now)
	}
}
