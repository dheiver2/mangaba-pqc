package tlscheck

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
)

func TestLocalHybridServer(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	srv.StartTLS()
	defer srv.Close()
	_, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	port, _ := strconv.Atoi(portStr)
	// The test certificate is for 127.0.0.1/example.com; verification fails but
	// the handshake facts are still reported, so use a raw dial to confirm.
	conn, err := tls.Dial("tcp", "127.0.0.1:"+portStr, &tls.Config{InsecureSkipVerify: true,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}})
	if err != nil {
		t.Fatal(err)
	}
	if !Hybrid[conn.ConnectionState().CurveID] {
		t.Fatalf("negotiated %v", conn.ConnectionState().CurveID)
	}
	conn.Close()
	if r, _ := CheckPublic(context.Background(), "localhost", port); !strings.Contains(r.Error, "not public") {
		t.Fatalf("SSRF guard: %+v", r)
	}
}

func TestValidation(t *testing.T) {
	for _, h := range []string{"-connect", "a b", "x;rm", "", strings.Repeat("a", 300)} {
		if _, err := Check(context.Background(), h, 443); err == nil {
			t.Errorf("accepted %q", h)
		}
	}
	if _, err := Check(context.Background(), "example.com", 70000); err == nil {
		t.Error("accepted port 70000")
	}
}

func TestPublicEndpoints(t *testing.T) {
	if os.Getenv("MPQC_OFFLINE") == "1" {
		t.Skip("offline")
	}
	for _, h := range []string{"cloudflare.com", "www.google.com"} {
		r, _ := Check(context.Background(), h, 443)
		if r.Error != "" {
			t.Skipf("no network: %s", r.Error)
		}
		if !r.HybridPQ || r.TLSVersion != "TLS 1.3" {
			t.Errorf("%s: %+v", h, r)
		}
	}
}
