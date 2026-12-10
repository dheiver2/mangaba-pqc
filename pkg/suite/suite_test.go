package suite

import "testing"

func TestPolicy(t *testing.T) {
	p := NewPolicy()
	if _, err := p.Require(XWing768, true); err != nil {
		t.Fatal(err)
	}
	p.Set(XWing768, Legacy)
	if _, err := p.Require(XWing768, true); err == nil {
		t.Fatal("legacy write allowed")
	}
	if _, err := p.Require(XWing768, false); err != nil {
		t.Fatal("legacy read refused")
	}
	if p.Set(XWing768, "bogus") == nil {
		t.Fatal("bogus state")
	}
	f := FIPSPolicy()
	if _, err := f.Require(XWing768, false); err == nil {
		t.Fatal("FIPS policy allows X25519")
	}
	for _, id := range []ID{P384x1024, P256x768} {
		if _, err := f.Require(id, true); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSectorsConsistent(t *testing.T) {
	for name, s := range Sectors {
		if _, err := Get(s.Suite); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if _, ok := Profiles[s.Profile]; !ok {
			t.Errorf("%s: unknown profile %s", name, s.Profile)
		}
	}
	if _, err := Recommend("mining"); err == nil {
		t.Fatal("unknown sector")
	}
}
