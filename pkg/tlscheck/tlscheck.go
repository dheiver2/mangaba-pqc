// Package tlscheck reports whether a TLS endpoint negotiates a hybrid
// post-quantum key exchange (X25519MLKEM768, SecP256r1MLKEM768,
// SecP384r1MLKEM1024) using Go's native TLS stack, plus certificate facts.
package tlscheck

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"syscall"
	"time"
)

var hostRe = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,62})(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}))*$`)

// Hybrid lists the post-quantum hybrid groups.
var Hybrid = map[tls.CurveID]bool{tls.X25519MLKEM768: true, tls.SecP256r1MLKEM768: true, tls.SecP384r1MLKEM1024: true}

// Result of a probe.
type Result struct {
	Host        string `json:"host"`
	Port        int    `json:"port"`
	TLSVersion  string `json:"tls_version,omitempty"`
	Group       string `json:"key_exchange_group,omitempty"`
	HybridPQ    bool   `json:"hybrid_pq"`
	CertKey     string `json:"certificate_key,omitempty"`
	CertExpires string `json:"certificate_expires,omitempty"`
	Error       string `json:"error,omitempty"`
}

// ValidHost reports whether host is a syntactically valid DNS name.
func ValidHost(host string) bool { return len(host) <= 253 && hostRe.MatchString(host) }

func certKey(pub any) string {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return "RSA-" + strconv.Itoa(k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA-" + k.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return "unknown"
}

// Check performs one TLS handshake offering hybrid groups first.
func Check(ctx context.Context, host string, port int) (Result, error) {
	return check(ctx, host, port, false)
}

// CheckPublic is Check restricted to public IP addresses (SSRF protection for
// network-facing services): loopback, private, link-local and similar ranges
// are refused after DNS resolution.
func CheckPublic(ctx context.Context, host string, port int) (Result, error) {
	return check(ctx, host, port, true)
}

func publicOnly(_, address string, _ syscall.RawConn) error {
	h, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip, err := netip.ParseAddr(h)
	if err != nil {
		return err
	}
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() ||
		netip.MustParsePrefix("100.64.0.0/10").Contains(ip) {
		return errors.New("tlscheck: destination address is not public")
	}
	return nil
}

func check(ctx context.Context, host string, port int, restrict bool) (Result, error) {
	r := Result{Host: host, Port: port}
	if !ValidHost(host) || port <= 0 || port > 65535 {
		return r, errors.New("tlscheck: invalid host or port")
	}
	cfg := &tls.Config{
		ServerName:       host,
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.X25519, tls.CurveP256, tls.CurveP384},
	}
	nd := &net.Dialer{Timeout: 10 * time.Second}
	if restrict {
		nd.Control = publicOnly
	}
	d := &tls.Dialer{NetDialer: nd, Config: cfg}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		r.Error = err.Error()
		return r, nil
	}
	defer conn.Close()
	st := conn.(*tls.Conn).ConnectionState()
	r.TLSVersion = tls.VersionName(st.Version)
	r.Group = st.CurveID.String()
	if st.CurveID == 0 {
		r.Group = "RSA key exchange (no forward secrecy)"
	}
	r.HybridPQ = Hybrid[st.CurveID]
	if len(st.PeerCertificates) > 0 {
		c := st.PeerCertificates[0]
		r.CertKey = certKey(c.PublicKey)
		r.CertExpires = c.NotAfter.UTC().Format("2006-01-02")
	}
	return r, nil
}

// CheckMany probes hosts concurrently (bounded).
func CheckMany(ctx context.Context, hosts []string, port, workers int) []Result {
	out := make([]Result, len(hosts))
	sem := make(chan struct{}, max(1, workers))
	done := make(chan struct{})
	for i, h := range hosts {
		go func() {
			sem <- struct{}{}
			defer func() { <-sem; done <- struct{}{} }()
			r, err := Check(ctx, h, port)
			if err != nil {
				r.Error = fmt.Sprint(err)
			}
			out[i] = r
		}()
	}
	for range hosts {
		<-done
	}
	return out
}
