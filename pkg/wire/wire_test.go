package wire

import (
	"bytes"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	in := [][]byte{{}, []byte("a"), bytes.Repeat([]byte{7}, 1000)}
	out, err := Unpack(Pack(in...), 3)
	if err != nil || len(out) != 3 || !bytes.Equal(out[2], in[2]) {
		t.Fatal("round trip failed")
	}
	for _, bad := range [][]byte{nil, {0, 0, 0, 1}, append(Pack([]byte("x")), 0), {0xff, 0xff, 0xff, 0xff}} {
		if _, err := Unpack(bad, -1); err == nil {
			t.Fatalf("accepted %x", bad)
		}
	}
	if _, err := Unpack(Pack([]byte("x")), 2); err == nil {
		t.Fatal("wrong arity accepted")
	}
}

func FuzzUnpack(f *testing.F) {
	f.Add(Pack([]byte("a"), []byte("bc")))
	f.Fuzz(func(t *testing.T, data []byte) {
		parts, err := Unpack(data, -1)
		if err == nil && !bytes.Equal(Pack(parts...), data) {
			t.Fatal("non-canonical encoding accepted")
		}
	})
}
