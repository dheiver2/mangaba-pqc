package api

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dheiver2/mangaba-pqc/pkg/keystore"
	"github.com/dheiver2/mangaba-pqc/pkg/suite"
)

const key = "test-api-key-0123456789abcdef"

func server(t *testing.T) *httptest.Server {
	w, _ := keystore.NewPassphraseWrapper("correct horse battery staple")
	w.Iterations = 100_000
	st, _ := keystore.Open(t.TempDir(), w)
	var logs bytes.Buffer
	s, err := New(st, suite.NewPolicy(), slog.New(slog.NewJSONHandler(&logs, nil)), []string{key}, false)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(func() {
		ts.Close()
		if strings.Contains(logs.String(), "plaintext") || strings.Contains(logs.String(), "c2VjcmV0") {
			t.Error("audit log contains payload data")
		}
	})
	return ts
}

func call(t *testing.T, ts *httptest.Server, method, path, token string, body any) (int, map[string]any) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, ts.URL+path, rd)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestAuth(t *testing.T) {
	ts := server(t)
	if c, _ := call(t, ts, "GET", "/v1/health", "", nil); c != 200 {
		t.Fatal("health must be public")
	}
	for _, tok := range []string{"", "wrong-key-wrong-key-wrong-key"} {
		if c, _ := call(t, ts, "GET", "/v1/suites", tok, nil); c != 401 {
			t.Fatalf("token %q: %d", tok, c)
		}
	}
	if _, err := New(nil, nil, nil, nil, false); err == nil {
		t.Fatal("server without API keys accepted")
	}
	if _, err := New(nil, nil, nil, []string{"short"}, false); err == nil {
		t.Fatal("short API key accepted")
	}
}

func TestEncryptDecryptFlow(t *testing.T) {
	ts := server(t)
	for _, kid := range []string{"hospital", "clinic"} {
		if c, out := call(t, ts, "POST", "/v1/keys", key, map[string]any{"kid": kid, "kind": "kem", "suite": 2}); c != 201 {
			t.Fatalf("create %s: %d %v", kid, c, out)
		}
	}
	c, out := call(t, ts, "POST", "/v1/encrypt", key, map[string]any{
		"recipients": []string{"hospital", "clinic"}, "plaintext": []byte("secret record"), "aad": []byte("PRN-1")})
	if c != 200 {
		t.Fatalf("encrypt %d %v", c, out)
	}
	ct := out["ciphertext"]
	c, out = call(t, ts, "POST", "/v1/decrypt", key, map[string]any{"kid": "clinic", "ciphertext": ct, "aad": []byte("PRN-1")})
	if c != 200 || out["plaintext"] != "c2VjcmV0IHJlY29yZA==" {
		t.Fatalf("decrypt %d %v", c, out)
	}
	if c, _ := call(t, ts, "POST", "/v1/decrypt", key, map[string]any{"kid": "clinic", "ciphertext": ct, "aad": []byte("PRN-2")}); c != 422 {
		t.Fatalf("wrong AAD: %d", c)
	}
	if c, _ := call(t, ts, "GET", "/v1/keys/hospital", key, nil); c != 200 {
		t.Fatal("get key")
	}
	_, got := call(t, ts, "GET", "/v1/keys/hospital", key, nil)
	if _, leaked := got["wrapped_secret"]; leaked {
		t.Fatal("API exposes wrapped secret")
	}
}

func TestSignVerifyFlow(t *testing.T) {
	ts := server(t)
	call(t, ts, "POST", "/v1/keys", key, map[string]any{"kid": "bank", "kind": "sig", "profile": "general"})
	c, out := call(t, ts, "POST", "/v1/sign", key, map[string]any{"kid": "bank", "message": []byte("pay 100")})
	if c != 200 || out["algorithm"] != "Ed25519+ML-DSA-65" {
		t.Fatalf("sign %d %v", c, out)
	}
	sig := out["signature"]
	_, out = call(t, ts, "POST", "/v1/verify", key, map[string]any{"kid": "bank", "message": []byte("pay 100"), "signature": sig})
	if out["valid"] != true {
		t.Fatal("valid signature rejected")
	}
	_, out = call(t, ts, "POST", "/v1/verify", key, map[string]any{"kid": "bank", "message": []byte("pay 999"), "signature": sig})
	if out["valid"] != false {
		t.Fatal("tampered message accepted")
	}
}

func TestInputHardening(t *testing.T) {
	ts := server(t)
	cases := []struct {
		path string
		body any
		want int
	}{
		{"/v1/keys", map[string]any{"kid": "../x", "kind": "kem"}, 400},
		{"/v1/keys", map[string]any{"kid": "a", "kind": "rsa"}, 400},
		{"/v1/keys", map[string]any{"kid": "a", "kind": "kem", "evil": 1}, 400},
		{"/v1/encrypt", map[string]any{"recipients": []string{"nobody"}, "plaintext": []byte("x")}, 400},
		{"/v1/decrypt", map[string]any{"kid": "nobody", "ciphertext": []byte("x")}, 404},
		{"/v1/tls/check", map[string]any{"host": "localhost", "port": 443}, 200},
		{"/v1/tls/check", map[string]any{"host": "-bad", "port": 443}, 400},
	}
	for _, c := range cases {
		code, out := call(t, ts, "POST", c.path, key, c.body)
		if code != c.want {
			t.Errorf("%s %v: got %d %v", c.path, c.body, code, out)
		}
		if c.path == "/v1/tls/check" && code == 200 && (out["error"] == nil || !strings.Contains(out["error"].(string), "not public")) {
			t.Errorf("SSRF to localhost not blocked: %v", out)
		}
	}
	big := bytes.Repeat([]byte("A"), MaxBody+10)
	req, _ := http.NewRequest("POST", ts.URL+"/v1/sign", bytes.NewReader(append(append([]byte(`{"kid":"x","message":"`), big...), '"', '}')))
	req.Header.Set("Authorization", "Bearer "+key)
	resp, _ := http.DefaultClient.Do(req)
	if resp.StatusCode != 400 {
		t.Fatalf("oversized body: %d", resp.StatusCode)
	}
}

func TestSuitesAndRecommend(t *testing.T) {
	ts := server(t)
	if c, out := call(t, ts, "GET", "/v1/suites", key, nil); c != 200 || len(out["suites"].([]any)) != 3 {
		t.Fatal("suites")
	}
	if c, out := call(t, ts, "GET", "/v1/recommend/health", key, nil); c != 200 || out["kem_suite"].(float64) != 2 {
		t.Fatal("recommend")
	}
	if c, _ := call(t, ts, "GET", "/v1/recommend/unknown", key, nil); c != 404 {
		t.Fatal("unknown sector")
	}
}
