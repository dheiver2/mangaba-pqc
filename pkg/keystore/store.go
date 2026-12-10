package keystore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/dheiver2/mangaba-pqc/pkg/envelope"
	"github.com/dheiver2/mangaba-pqc/pkg/sign"
	"github.com/dheiver2/mangaba-pqc/pkg/suite"
)

// Kind of key held in the store.
const (
	KindKEM = "kem"
	KindSig = "sig"
)

var kidRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// ErrNotFound is returned for unknown key ids.
var ErrNotFound = errors.New("keystore: key not found")

// Record is the on-disk representation; Wrapped never contains a clear secret.
type Record struct {
	KID       string    `json:"kid"`
	Kind      string    `json:"kind"`
	Suite     suite.ID  `json:"suite,omitempty"`
	Profile   string    `json:"profile,omitempty"`
	Algorithm string    `json:"algorithm"`
	Public    []byte    `json:"public"`
	Wrapped   []byte    `json:"wrapped_secret"`
	Wrapper   string    `json:"wrapper"`
	Created   time.Time `json:"created"`
}

func (r Record) aad() []byte {
	return []byte(strings.Join([]string{"mangaba-pqc/keystore/v1", r.KID, r.Kind, fmt.Sprint(r.Suite), r.Profile}, "|"))
}

// Store is a directory of wrapped key records.
type Store struct {
	Dir     string
	Wrapper KeyWrapper
}

// Open creates the directory (0700) if needed.
func Open(dir string, w KeyWrapper) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Store{dir, w}, nil
}

func (s *Store) path(kid string) (string, error) {
	if !kidRe.MatchString(kid) {
		return "", fmt.Errorf("keystore: invalid key id %q", kid)
	}
	return filepath.Join(s.Dir, kid+".json"), nil
}

func (s *Store) save(ctx context.Context, r Record, secret []byte) (Record, error) {
	p, err := s.path(r.KID)
	if err != nil {
		return r, err
	}
	if _, err := os.Stat(p); err == nil {
		return r, fmt.Errorf("keystore: key %q already exists", r.KID)
	}
	r.Wrapper, r.Created = s.Wrapper.ID(), time.Now().UTC()
	if r.Wrapped, err = s.Wrapper.Wrap(ctx, secret, r.aad()); err != nil {
		return r, err
	}
	data, _ := json.MarshalIndent(r, "", "  ")
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return r, err
	}
	defer f.Close()
	_, err = f.Write(data)
	return r, err
}

// GenerateKEM creates and stores a hybrid KEM key pair.
func (s *Store) GenerateKEM(ctx context.Context, kid string, id suite.ID) (Record, error) {
	kp, err := envelope.GenerateKey(id)
	if err != nil {
		return Record{}, err
	}
	st, _ := suite.Get(id)
	return s.save(ctx, Record{KID: kid, Kind: KindKEM, Suite: id, Algorithm: st.Name, Public: kp.Public}, kp.Secret)
}

// GenerateSig creates and stores a composite signature key pair.
func (s *Store) GenerateSig(ctx context.Context, kid, profile string) (Record, error) {
	c, err := sign.ForProfile(profile)
	if err != nil {
		return Record{}, err
	}
	kp, err := c.Generate()
	if err != nil {
		return Record{}, err
	}
	return s.save(ctx, Record{KID: kid, Kind: KindSig, Profile: profile, Algorithm: c.Name, Public: kp.Public}, kp.Secret)
}

// Get returns the public record (no secret).
func (s *Store) Get(kid string) (Record, error) {
	p, err := s.path(kid)
	if err != nil {
		return Record{}, err
	}
	data, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return Record{}, ErrNotFound
	} else if err != nil {
		return Record{}, err
	}
	var r Record
	if err := json.Unmarshal(data, &r); err != nil || r.KID != kid {
		return Record{}, fmt.Errorf("keystore: corrupt record %q", kid)
	}
	return r, nil
}

// Secret unwraps the private key of kid.
func (s *Store) Secret(ctx context.Context, kid string) (Record, []byte, error) {
	r, err := s.Get(kid)
	if err != nil {
		return r, nil, err
	}
	if r.Wrapper != s.Wrapper.ID() {
		return r, nil, fmt.Errorf("keystore: key %q is wrapped by %s, not %s", kid, r.Wrapper, s.Wrapper.ID())
	}
	sec, err := s.Wrapper.Unwrap(ctx, r.Wrapped, r.aad())
	return r, sec, err
}

// List returns all key ids.
func (s *Store) List() ([]string, error) {
	m, err := filepath.Glob(filepath.Join(s.Dir, "*.json"))
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(m))
	for _, p := range m {
		out = append(out, strings.TrimSuffix(filepath.Base(p), ".json"))
	}
	sort.Strings(out)
	return out, nil
}

// Rewrap migrates every key to a new wrapper (e.g. passphrase -> Vault).
func (s *Store) Rewrap(ctx context.Context, to KeyWrapper) (int, error) {
	kids, err := s.List()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, kid := range kids {
		r, sec, err := s.Secret(ctx, kid)
		if err != nil {
			return n, fmt.Errorf("%s: %w", kid, err)
		}
		if r.Wrapped, err = to.Wrap(ctx, sec, r.aad()); err != nil {
			return n, err
		}
		r.Wrapper = to.ID()
		data, _ := json.MarshalIndent(r, "", "  ")
		p, _ := s.path(kid)
		tmp := p + ".tmp"
		if err := os.WriteFile(tmp, data, 0o600); err != nil {
			return n, err
		}
		if err := os.Rename(tmp, p); err != nil {
			return n, err
		}
		n++
	}
	s.Wrapper = to
	return n, nil
}
