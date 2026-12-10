// Package wire implements the unambiguous length-prefixed encoding used by
// every mangaba-pqc wire format: u32 count || (u32 len || bytes)*.
package wire

import (
	"encoding/binary"
	"errors"
)

const maxParts = 4096

// ErrMalformed is returned for truncated, oversized or trailing input.
var ErrMalformed = errors.New("wire: malformed container")

// Pack concatenates parts with big-endian u32 length prefixes.
func Pack(parts ...[]byte) []byte {
	n := 4
	for _, p := range parts {
		n += 4 + len(p)
	}
	out := make([]byte, 4, n)
	binary.BigEndian.PutUint32(out, uint32(len(parts)))
	for _, p := range parts {
		out = binary.BigEndian.AppendUint32(out, uint32(len(p)))
		out = append(out, p...)
	}
	return out
}

// Unpack is the inverse of Pack. expected < 0 accepts any arity.
func Unpack(data []byte, expected int) ([][]byte, error) {
	if len(data) < 4 {
		return nil, ErrMalformed
	}
	count := binary.BigEndian.Uint32(data)
	if count > maxParts || (expected >= 0 && int(count) != expected) {
		return nil, ErrMalformed
	}
	off := 4
	parts := make([][]byte, 0, count)
	for i := uint32(0); i < count; i++ {
		if len(data)-off < 4 {
			return nil, ErrMalformed
		}
		l := int(binary.BigEndian.Uint32(data[off:]))
		off += 4
		if l < 0 || len(data)-off < l {
			return nil, ErrMalformed
		}
		parts = append(parts, data[off:off+l:off+l])
		off += l
	}
	if off != len(data) {
		return nil, ErrMalformed
	}
	return parts, nil
}
