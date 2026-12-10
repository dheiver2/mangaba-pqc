// Package api exposes mangaba-pqc as a REST service so Java, .NET, Node and
// any other stack can use post-quantum cryptography without native bindings.
// Private keys stay in the server's keystore (wrapped by passphrase or Vault).
package api

import (
	"context"
	"crypto/fips140"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"runtime"
	"strings"
	"time"

	"github.com/dheiver2/mangaba-pqc/pkg/envelope"
	"github.com/dheiver2/mangaba-pqc/pkg/keystore"
	"github.com/dheiver2/mangaba-pqc/pkg/sign"
	"github.com/dheiver2/mangaba-pqc/pkg/suite"
	"github.com/dheiver2/mangaba-pqc/pkg/tlscheck"
)

// Version of the service.
var Version = "1.0.0"

// MaxBody limits request bodies (16 MiB).
const MaxBody = 16 << 20

// Server holds dependencies.
type Server struct {
	Store  *keystore.Store
	Policy *suite.Policy
	Log    *slog.Logger
	keys   [][32]byte
}

// New creates a server. apiKeys may be empty only when allowAnonymous is true.
func New(store *keystore.Store, policy *suite.Policy, log *slog.Logger, apiKeys []string, allowAnonymous bool) (*Server, error) {
	if len(apiKeys) == 0 && !allowAnonymous {
		return nil, errors.New("api: at least one API key is required (MPQC_API_KEYS)")
	}
	s := &Server{Store: store, Policy: policy, Log: log}
	for _, k := range apiKeys {
		if len(k) < 24 {
			return nil, errors.New("api: API keys must have at least 24 characters")
		}
		s.keys = append(s.keys, sha256.Sum256([]byte(k)))
	}
	return s, nil
}

type apiError struct {
	Error string `json:"error"`
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) { writeJSON(w, code, apiError{msg}) }

func (s *Server) authorized(r *http.Request) bool {
	if len(s.keys) == 0 {
		return true
	}
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return false
	}
	h := sha256.Sum256([]byte(tok))
	match := 0
	for _, k := range s.keys {
		match |= subtle.ConstantTimeCompare(h[:], k[:])
	}
	return match == 1
}

type statusRecorder struct {
	http.ResponseWriter
	code int
}

func (r *statusRecorder) WriteHeader(c int) { r.code = c; r.ResponseWriter.WriteHeader(c) }

// Handler returns the HTTP handler with auth, limits, recovery and audit log.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", s.health)
	mux.HandleFunc("GET /v1/suites", s.suites)
	mux.HandleFunc("GET /v1/recommend/{sector}", s.recommend)
	mux.HandleFunc("POST /v1/keys", s.createKey)
	mux.HandleFunc("GET /v1/keys", s.listKeys)
	mux.HandleFunc("GET /v1/keys/{kid}", s.getKey)
	mux.HandleFunc("POST /v1/encrypt", s.encrypt)
	mux.HandleFunc("POST /v1/decrypt", s.decrypt)
	mux.HandleFunc("POST /v1/sign", s.sign)
	mux.HandleFunc("POST /v1/verify", s.verify)
	mux.HandleFunc("POST /v1/tls/check", s.tlsCheck)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{w, 200}
		defer func() {
			if p := recover(); p != nil {
				s.Log.Error("panic", "path", r.URL.Path, "panic", p)
				fail(rec, http.StatusInternalServerError, "internal error")
			}
			s.Log.Info("audit", "method", r.Method, "path", r.URL.Path, "status", rec.code,
				"ms", time.Since(start).Milliseconds(), "remote", r.RemoteAddr)
		}()
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.URL.Path != "/v1/health" && !s.authorized(r) {
			fail(rec, http.StatusUnauthorized, "missing or invalid API key")
			return
		}
		r.Body = http.MaxBytesReader(rec, r.Body, MaxBody)
		mux.ServeHTTP(rec, r)
	})
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		fail(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return false
	}
	return true
}

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]any{"status": "ok", "version": Version, "go": runtime.Version(),
		"fips140": fips140.Enabled(), "fips140_module": fips140.Version()})
}

func (s *Server) suites(w http.ResponseWriter, _ *http.Request) {
	type row struct {
		ID        suite.ID `json:"id"`
		Name      string   `json:"name"`
		NISTLevel int      `json:"nist_level"`
		FIPS      bool     `json:"fips_approved_primitives"`
		Writable  bool     `json:"writable"`
		Readable  bool     `json:"readable"`
	}
	var out []row
	for _, st := range suite.All() {
		_, werr := s.Policy.Require(st.ID, true)
		_, rerr := s.Policy.Require(st.ID, false)
		out = append(out, row{st.ID, st.Name, st.NISTLevel, st.FIPS, werr == nil, rerr == nil})
	}
	writeJSON(w, 200, map[string]any{"suites": out, "signature_profiles": suite.Profiles})
}

func (s *Server) recommend(w http.ResponseWriter, r *http.Request) {
	rec, err := suite.Recommend(r.PathValue("sector"))
	if err != nil {
		fail(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, rec)
}

type keyView struct {
	KID       string    `json:"kid"`
	Kind      string    `json:"kind"`
	Suite     suite.ID  `json:"suite,omitempty"`
	Profile   string    `json:"profile,omitempty"`
	Algorithm string    `json:"algorithm"`
	Public    []byte    `json:"public"`
	Created   time.Time `json:"created"`
}

func view(r keystore.Record) keyView {
	return keyView{r.KID, r.Kind, r.Suite, r.Profile, r.Algorithm, r.Public, r.Created}
}

func (s *Server) createKey(w http.ResponseWriter, r *http.Request) {
	var in struct {
		KID     string   `json:"kid"`
		Kind    string   `json:"kind"`
		Suite   suite.ID `json:"suite"`
		Profile string   `json:"profile"`
	}
	if !decode(w, r, &in) {
		return
	}
	var rec keystore.Record
	var err error
	switch in.Kind {
	case keystore.KindKEM:
		if in.Suite == 0 {
			in.Suite = suite.XWing768
		}
		if _, err = s.Policy.Require(in.Suite, true); err == nil {
			rec, err = s.Store.GenerateKEM(r.Context(), in.KID, in.Suite)
		}
	case keystore.KindSig:
		if in.Profile == "" {
			in.Profile = "general"
		}
		rec, err = s.Store.GenerateSig(r.Context(), in.KID, in.Profile)
	default:
		err = errors.New(`kind must be "kem" or "sig"`)
	}
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	writeJSON(w, 201, view(rec))
}

func (s *Server) listKeys(w http.ResponseWriter, _ *http.Request) {
	kids, err := s.Store.List()
	if err != nil {
		fail(w, 500, "cannot list keys")
		return
	}
	writeJSON(w, 200, map[string]any{"keys": kids})
}

func (s *Server) getKey(w http.ResponseWriter, r *http.Request) {
	rec, err := s.Store.Get(r.PathValue("kid"))
	if err != nil {
		fail(w, 404, "key not found")
		return
	}
	writeJSON(w, 200, view(rec))
}

func (s *Server) encrypt(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Recipients []string `json:"recipients"`
		Plaintext  []byte   `json:"plaintext"`
		AAD        []byte   `json:"aad"`
	}
	if !decode(w, r, &in) {
		return
	}
	if len(in.Recipients) == 0 {
		fail(w, 400, "recipients required")
		return
	}
	var rs []envelope.Recipient
	var id suite.ID
	for _, kid := range in.Recipients {
		rec, err := s.Store.Get(kid)
		if err != nil || rec.Kind != keystore.KindKEM {
			fail(w, 400, "unknown KEM key "+kid)
			return
		}
		if id != 0 && rec.Suite != id {
			fail(w, 400, "all recipients must use the same suite")
			return
		}
		id = rec.Suite
		rs = append(rs, envelope.Recipient{KID: kid, Public: rec.Public})
	}
	blob, err := envelope.Seal(in.Plaintext, rs, id, in.AAD, s.Policy)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ciphertext": blob, "suite": id})
}

func (s *Server) decrypt(w http.ResponseWriter, r *http.Request) {
	var in struct {
		KID        string `json:"kid"`
		Ciphertext []byte `json:"ciphertext"`
		AAD        []byte `json:"aad"`
	}
	if !decode(w, r, &in) {
		return
	}
	_, sec, err := s.Store.Secret(r.Context(), in.KID)
	if err != nil {
		fail(w, 404, "key not available")
		return
	}
	pt, err := envelope.Open(in.Ciphertext, in.KID, sec, in.AAD, s.Policy)
	clear(sec)
	if err != nil {
		fail(w, 422, "cannot decrypt")
		return
	}
	writeJSON(w, 200, map[string]any{"plaintext": pt})
}

func (s *Server) sign(w http.ResponseWriter, r *http.Request) {
	var in struct {
		KID     string `json:"kid"`
		Message []byte `json:"message"`
	}
	if !decode(w, r, &in) {
		return
	}
	rec, sec, err := s.Store.Secret(r.Context(), in.KID)
	if err != nil || rec.Kind != keystore.KindSig {
		fail(w, 404, "signature key not available")
		return
	}
	c, _ := sign.ForProfile(rec.Profile)
	sig, err := c.Sign(sec, in.Message)
	clear(sec)
	if err != nil {
		fail(w, 500, "signing failed")
		return
	}
	writeJSON(w, 200, map[string]any{"signature": sig, "algorithm": c.Name, "profile": rec.Profile})
}

func (s *Server) verify(w http.ResponseWriter, r *http.Request) {
	var in struct {
		KID       string `json:"kid"`
		Public    []byte `json:"public"`
		Profile   string `json:"profile"`
		Message   []byte `json:"message"`
		Signature []byte `json:"signature"`
	}
	if !decode(w, r, &in) {
		return
	}
	if in.KID != "" {
		rec, err := s.Store.Get(in.KID)
		if err != nil || rec.Kind != keystore.KindSig {
			fail(w, 404, "signature key not found")
			return
		}
		in.Public, in.Profile = rec.Public, rec.Profile
	}
	c, err := sign.ForProfile(in.Profile)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"valid": c.Verify(in.Public, in.Message, in.Signature), "algorithm": c.Name})
}

func (s *Server) tlsCheck(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Host string `json:"host"`
		Port int    `json:"port"`
	}
	if !decode(w, r, &in) {
		return
	}
	if in.Port == 0 {
		in.Port = 443
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	res, err := tlscheck.CheckPublic(ctx, in.Host, in.Port)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, res)
}
