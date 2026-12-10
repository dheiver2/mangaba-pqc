package wire

import (
	"bytes"
	"encoding/binary"
	"testing"
	"testing/quick"
)

// Canonical encoding: Pack(Unpack(d)) == d for every accepted input, so there
// is exactly one encoding per value (no container malleability).
func FuzzCanonical(f *testing.F) {
	f.Add(Pack())
	f.Add(Pack(nil, []byte("a"), bytes.Repeat([]byte{1}, 300)))
	f.Add([]byte{0, 0, 0, 1, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, d []byte) {
		parts, err := Unpack(d, -1)
		if err != nil {
			return
		}
		if !bytes.Equal(Pack(parts...), d) {
			t.Fatalf("non-canonical encoding accepted: %x", d)
		}
	})
}

func TestRoundTripProperty(t *testing.T) {
	f := func(parts [][]byte) bool {
		if len(parts) > maxParts {
			return true
		}
		got, err := Unpack(Pack(parts...), len(parts))
		if err != nil || len(got) != len(parts) {
			return false
		}
		for i := range parts {
			if !bytes.Equal(got[i], parts[i]) {
				return false
			}
		}
		return true
	}
	if err := quick.Check(f, &quick.Config{MaxCount: 2000}); err != nil {
		t.Fatal(err)
	}
}

// Injectivity: different part lists never share an encoding (the classic
// concatenation ambiguity "ab"+"c" vs "a"+"bc").
func TestNoConcatenationAmbiguity(t *testing.T) {
	pairs := [][2][][]byte{
		{{[]byte("ab"), []byte("c")}, {[]byte("a"), []byte("bc")}},
		{{nil, []byte("x")}, {[]byte("x"), nil}},
		{{nil}, {}},
		{{[]byte{}}, {nil, nil}},
	}
	for _, p := range pairs {
		if bytes.Equal(Pack(p[0]...), Pack(p[1]...)) {
			t.Fatalf("%q and %q share an encoding", p[0], p[1])
		}
	}
}

// Hostile headers: huge counts and lengths must be rejected without
// allocating or panicking (memory exhaustion / integer overflow).
func TestHostileLengths(t *testing.T) {
	u32 := func(v ...uint32) []byte {
		var b []byte
		for _, x := range v {
			b = binary.BigEndian.AppendUint32(b, x)
		}
		return b
	}
	cases := map[string][]byte{
		"count over max":    u32(maxParts + 1),
		"count max uint32":  u32(0xffffffff),
		"length max uint32": u32(1, 0xffffffff),
		"length past end":   append(u32(1, 5), 'a', 'b'),
		"length 2^31":       u32(1, 0x80000000),
		"missing length":    u32(2, 0),
		"short count":       {0, 0, 1},
		"arity mismatch":    Pack([]byte("a"), []byte("b")),
		"trailing byte":     append(Pack([]byte("a")), 0),
	}
	for name, d := range cases {
		exp := -1
		if name == "arity mismatch" {
			exp = 3
		}
		allocs := testing.AllocsPerRun(10, func() { Unpack(d, exp) })
		if _, err := Unpack(d, exp); err != ErrMalformed {
			t.Errorf("%s: err = %v", name, err)
		}
		if allocs > 2 {
			t.Errorf("%s: %v allocations for a rejected header", name, allocs)
		}
	}
	// Exactly maxParts empty parts is accepted.
	if _, err := Unpack(Pack(make([][]byte, maxParts)...), maxParts); err != nil {
		t.Fatal(err)
	}
}

// Returned parts are capacity-limited: appending to one never overwrites the
// next part (aliasing bug).
func TestPartsDoNotAlias(t *testing.T) {
	d := Pack([]byte("aa"), []byte("bb"))
	parts, _ := Unpack(d, 2)
	_ = append(parts[0], 'X')
	if string(parts[1]) != "bb" {
		t.Fatal("append to part 0 overwrote part 1")
	}
}
