package cloud

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/dheiver2/mangaba-pqc/pkg/envelope"
	"github.com/dheiver2/mangaba-pqc/pkg/suite"
	"github.com/dheiver2/mangaba-pqc/pkg/wire"
)

func kms(t *testing.T, name string) *KMS {
	r, err := NewKeyRing(name, suite.XWing768)
	if err != nil {
		t.Fatal(err)
	}
	return &KMS{r, suite.NewPolicy()}
}

func TestContextBinding(t *testing.T) {
	k := kms(t, "tenant-42")
	blob, _ := k.Encrypt([]byte("customer table"), []byte("bucket=a/obj=1"))
	if pt, err := k.Decrypt(blob, []byte("bucket=a/obj=1")); err != nil || string(pt) != "customer table" {
		t.Fatal(err)
	}
	if _, err := k.Decrypt(blob, []byte("bucket=b/obj=1")); err == nil {
		t.Fatal("object moved to another path decrypted")
	}
}

func TestRotationWithoutReencryption(t *testing.T) {
	k := kms(t, "tenant-42")
	data := make([]byte, 8<<20)
	rand.Read(data)
	blob, _ := k.Encrypt(data, nil)
	k.Ring.Rotate()
	rot, err := k.RotateObject(blob)
	if err != nil {
		t.Fatal(err)
	}
	if rs, _ := envelope.Recipients(rot); rs[0] != "tenant-42:v2" {
		t.Fatal(rs)
	}
	a, _ := wire.Unpack(blob, 2)
	b, _ := wire.Unpack(rot, 2)
	if !bytes.Equal(a[1], b[1]) {
		t.Fatal("payload was re-encrypted")
	}
	if pt, _ := k.Decrypt(rot, nil); !bytes.Equal(pt, data) {
		t.Fatal("rotated object unreadable")
	}
}

func TestCryptoShredding(t *testing.T) {
	k := kms(t, "tenant-42")
	old, _ := k.Encrypt([]byte("to be shredded"), nil)
	kept, _ := k.Encrypt([]byte("kept"), nil)
	k.Ring.Rotate()
	kept, _ = k.RotateObject(kept)
	if err := k.Ring.Destroy(1); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Decrypt(old, nil); !errors.Is(err, ErrShredded) {
		t.Fatalf("shredded data: %v", err)
	}
	if pt, _ := k.Decrypt(kept, nil); string(pt) != "kept" {
		t.Fatal("kept data lost")
	}
	if k.Ring.Destroy(k.Ring.Current()) == nil {
		t.Fatal("destroyed the current version")
	}
}

func TestTenantIsolation(t *testing.T) {
	a, b := kms(t, "tenant-a"), kms(t, "tenant-b")
	blob, _ := a.Encrypt([]byte("a-only"), nil)
	if _, err := b.Decrypt(blob, nil); err == nil {
		t.Fatal("tenant b read tenant a data")
	}
}
