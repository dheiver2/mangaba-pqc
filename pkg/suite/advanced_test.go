package suite

import (
	"errors"
	"sync"
	"testing"
)

// Full lifecycle matrix: state x operation -> allowed?
func TestPolicyLifecycleMatrix(t *testing.T) {
	for _, s := range All() {
		for _, tc := range []struct {
			st          State
			read, write bool
		}{{Active, true, true}, {Legacy, true, false}, {Disabled, false, false}} {
			p := NewPolicy()
			if err := p.Set(s.ID, tc.st); err != nil {
				t.Fatal(err)
			}
			_, er := p.Require(s.ID, false)
			_, ew := p.Require(s.ID, true)
			if (er == nil) != tc.read || (ew == nil) != tc.write {
				t.Errorf("%s %s: read=%v write=%v", s.Name, tc.st, er, ew)
			}
			for _, err := range []error{er, ew} {
				if err != nil && !errors.Is(err, ErrPolicy) {
					t.Errorf("refusal does not wrap ErrPolicy: %v", err)
				}
			}
		}
	}
}

func TestPolicyRejectsUnknownAndInvalid(t *testing.T) {
	p := NewPolicy()
	for _, id := range []ID{0, 4, 255} {
		if _, err := p.Require(id, false); !errors.Is(err, ErrPolicy) {
			t.Errorf("unknown suite %d: %v", id, err)
		}
	}
	if err := p.Set(XWing768, "enabled"); err == nil {
		t.Error("invalid state accepted")
	}
	// A suite missing from the map is treated as disabled (fail closed).
	empty := &Policy{states: map[ID]State{}}
	if _, err := empty.Require(XWing768, false); !errors.Is(err, ErrPolicy) {
		t.Error("policy without entry did not fail closed")
	}
}

// FIPS policy: X25519 is not FIPS-approved, so X-Wing must be disabled even
// for reading; every FIPS suite must be at least NIST level 3.
func TestFIPSPolicyInvariants(t *testing.T) {
	p := FIPSPolicy()
	for _, s := range All() {
		_, err := p.Require(s.ID, true)
		if s.FIPS != (err == nil) {
			t.Errorf("%s: FIPS=%v but require err=%v", s.Name, s.FIPS, err)
		}
		if s.NISTLevel < 3 {
			t.Errorf("%s: NIST level %d < 3", s.Name, s.NISTLevel)
		}
	}
	if _, err := p.Require(XWing768, false); err == nil {
		t.Error("FIPS policy reads X-Wing")
	}
}

// Every sector names a real suite and a real signature profile, and long-lived
// sectors (health, government) get NIST level 5.
func TestSectorRecommendationsSound(t *testing.T) {
	for name, sec := range Sectors {
		s, err := Get(sec.Suite)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, ok := Profiles[sec.Profile]; !ok {
			t.Errorf("%s: unknown profile %q", name, sec.Profile)
		}
		if (name == "health" || name == "government") && s.NISTLevel != 5 {
			t.Errorf("%s: long-lived data needs level 5, got %d", name, s.NISTLevel)
		}
	}
	for name, algs := range Profiles {
		hasPQ := false
		for _, a := range algs {
			if a != "Ed25519" {
				hasPQ = true
			}
		}
		if !hasPQ {
			t.Errorf("profile %s has no post-quantum component", name)
		}
	}
	if _, err := Recommend("unknown"); err == nil {
		t.Error("unknown sector accepted")
	}
}

// Concurrent Set/Require must be race-free (run with -race).
func TestPolicyConcurrent(t *testing.T) {
	p := NewPolicy()
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(2)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				p.Set(ID(1+i%3), []State{Active, Legacy, Disabled}[(g+i)%3])
			}
		}(g)
		go func() {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				p.Require(ID(1+i%3), i%2 == 0)
			}
		}()
	}
	wg.Wait()
}
