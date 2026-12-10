package iot

import (
	"bytes"
	"crypto/rand"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/dheiver2/mangaba-pqc/pkg/sign"
	"github.com/dheiver2/mangaba-pqc/pkg/wire"
)

var image = func() []byte { b := make([]byte, 512<<10); rand.Read(b); return b }()

func vendor(t testing.TB) sign.KeyPair {
	c, _ := sign.ForProfile("constrained")
	kp, _ := c.Generate()
	return kp
}

func release(t testing.TB, kp sign.KeyPair, img []byte, model string, v uint64) []byte {
	s, err := Sign(Build(img, model, v), kp.Secret, "constrained")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func device(t testing.TB, kp sign.KeyPair, v uint64) *Device {
	d, _ := NewDevice("sensor-x1", kp.Public, v, "constrained")
	return d
}

func reject(t *testing.T, err error, reason string) {
	t.Helper()
	if !errors.Is(err, ErrRejected) || !strings.Contains(err.Error(), reason) {
		t.Fatalf("want %q, got %v", reason, err)
	}
}

func TestOTA(t *testing.T) {
	kp := vendor(t)
	d := device(t, kp, 3)
	if m, err := d.Install(image, release(t, kp, image, "sensor-x1", 4)); err != nil || m.Version != 4 || d.Version != 4 {
		t.Fatal(err)
	}
}

func TestAttacks(t *testing.T) {
	kp := vendor(t)
	attacker := vendor(t)
	evil := bytes.Clone(image)
	evil[1000] ^= 0xff
	body, sig, _ := func() ([]byte, []byte, error) {
		p, err := wire.Unpack(release(t, kp, image, "sensor-x1", 2), 2)
		return p[0], p[1], err
	}()
	forged := wire.Pack(bytes.Replace(body, []byte(`"version":2`), []byte(`"version":99`), 1), sig)
	cases := []struct {
		name, reason string
		img, signed  []byte
		current      uint64
	}{
		{"rollback", "rollback", image, release(t, kp, image, "sensor-x1", 5), 5},
		{"older", "rollback", image, release(t, kp, image, "sensor-x1", 4), 5},
		{"wrong model", "another device", image, release(t, kp, image, "camera-z9", 9), 1},
		{"trojaned image", "does not match", evil, release(t, kp, image, "sensor-x1", 2), 1},
		{"foreign vendor", "signature", image, release(t, attacker, image, "sensor-x1", 2), 1},
		{"edited manifest", "signature", image, forged, 1},
		{"garbage", "malformed", image, []byte("garbage"), 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := device(t, kp, c.current)
			_, err := d.Install(c.img, c.signed)
			reject(t, err, c.reason)
			if d.Version != c.current {
				t.Fatal("version changed after rejection")
			}
		})
	}
}

func TestSizeBudget(t *testing.T) {
	if n := len(release(t, vendor(t), image, "sensor-x1", 2)); n > 3*1024 {
		t.Fatalf("signed manifest %d bytes > 3 KiB", n)
	}
}

func TestFleetRollout(t *testing.T) {
	kp := vendor(t)
	upd := release(t, kp, image, "sensor-x1", 2)
	var wg sync.WaitGroup
	errs := make(chan error, 1000)
	for i := 0; i < 1000; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := device(t, kp, 1).Install(image, upd); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}
