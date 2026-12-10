// Command mpqc is the mangaba-pqc command-line tool and REST server.
package main

import (
	"context"
	"crypto/fips140"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/dheiver2/mangaba-pqc/internal/api"
	"github.com/dheiver2/mangaba-pqc/pkg/envelope"
	"github.com/dheiver2/mangaba-pqc/pkg/inventory"
	"github.com/dheiver2/mangaba-pqc/pkg/keystore"
	"github.com/dheiver2/mangaba-pqc/pkg/pqx509"
	"github.com/dheiver2/mangaba-pqc/pkg/sign"
	"github.com/dheiver2/mangaba-pqc/pkg/suite"
	"github.com/dheiver2/mangaba-pqc/pkg/tlscheck"
)

const usage = `mpqc - hybrid post-quantum cryptography toolkit (Mangaba AI)

Usage: mpqc <command> [flags]

Keys (stored wrapped; set MPQC_PASSPHRASE, or MPQC_VAULT_ADDR + MPQC_VAULT_TOKEN + MPQC_VAULT_KEY):
  keygen      generate a KEM or signature key in the keystore
  keys        list keys, or show one public key
  migrate-keys  re-wrap every key with the configured wrapper (e.g. passphrase -> Vault)

Data:
  encrypt     encrypt a file to one or more KEM keys
  decrypt     decrypt a file with a KEM key
  sign        composite-sign a file
  verify      verify a composite signature

PKI (ML-DSA, RFC 9881, OpenSSL-compatible):
  cert ca | cert issue | cert verify

Assessment:
  scan        inventory quantum-vulnerable crypto (md, json, cbom, sarif)
  tls-check   check hybrid post-quantum TLS on endpoints
  recommend   suite and signature profile per market sector

Service:
  serve       run the REST API
  version     version and FIPS 140-3 status
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmds := map[string]func([]string) error{
		"keygen": cmdKeygen, "keys": cmdKeys, "migrate-keys": cmdMigrate, "encrypt": cmdEncrypt,
		"decrypt": cmdDecrypt, "sign": cmdSign, "verify": cmdVerify, "cert": cmdCert, "scan": cmdScan,
		"tls-check": cmdTLS, "recommend": cmdRecommend, "serve": cmdServe, "version": cmdVersion,
	}
	f, ok := cmds[os.Args[1]]
	if !ok {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err := f(os.Args[2:]); err != nil {
		var ec exitCode
		if errors.As(err, &ec) {
			os.Exit(int(ec))
		}
		fmt.Fprintln(os.Stderr, "mpqc:", err)
		os.Exit(1)
	}
}

type exitCode int

func (e exitCode) Error() string { return fmt.Sprintf("exit %d", int(e)) }

func wrapper() (keystore.KeyWrapper, error) {
	if addr := os.Getenv("MPQC_VAULT_ADDR"); addr != "" {
		key := os.Getenv("MPQC_VAULT_KEY")
		if key == "" {
			key = "mangaba-pqc"
		}
		return keystore.NewVaultTransit(addr, os.Getenv("MPQC_VAULT_TOKEN"), key), nil
	}
	pass := os.Getenv("MPQC_PASSPHRASE")
	if pass == "" {
		return nil, errors.New("set MPQC_PASSPHRASE or MPQC_VAULT_ADDR/MPQC_VAULT_TOKEN to unlock the keystore")
	}
	return keystore.NewPassphraseWrapper(pass)
}

func openStore(dir string) (*keystore.Store, error) {
	w, err := wrapper()
	if err != nil {
		return nil, err
	}
	return keystore.Open(dir, w)
}

func policy(fips bool) *suite.Policy {
	if fips || fips140.Enabled() {
		return suite.FIPSPolicy()
	}
	return suite.NewPolicy()
}

func storeFlag(fs *flag.FlagSet) *string {
	def := os.Getenv("MPQC_STORE")
	if def == "" {
		def = ".mpqc/keys"
	}
	return fs.String("store", def, "keystore directory (env MPQC_STORE)")
}

func printJSON(v any) { b, _ := json.MarshalIndent(v, "", "  "); fmt.Println(string(b)) }

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	store := storeFlag(fs)
	kid := fs.String("kid", "", "key id")
	kind := fs.String("type", "kem", "kem | sig")
	sid := fs.Uint("suite", uint(suite.XWing768), "KEM suite id (1 X-Wing, 2 ML-KEM-1024+P-384, 3 ML-KEM-768+P-256)")
	profile := fs.String("profile", "general", "signature profile: general | constrained | high-assurance | pq-only")
	fs.Parse(args)
	s, err := openStore(*store)
	if err != nil {
		return err
	}
	var r keystore.Record
	if *kind == "sig" {
		r, err = s.GenerateSig(context.Background(), *kid, *profile)
	} else {
		r, err = s.GenerateKEM(context.Background(), *kid, suite.ID(*sid))
	}
	if err != nil {
		return err
	}
	fmt.Printf("created %s key %q (%s) wrapped by %s\n", r.Kind, r.KID, r.Algorithm, r.Wrapper)
	return nil
}

func cmdKeys(args []string) error {
	fs := flag.NewFlagSet("keys", flag.ExitOnError)
	store := storeFlag(fs)
	fs.Parse(args)
	s, err := keystore.Open(*store, nil)
	if err != nil {
		return err
	}
	if fs.NArg() == 1 {
		r, err := s.Get(fs.Arg(0))
		if err != nil {
			return err
		}
		r.Wrapped = nil
		printJSON(r)
		return nil
	}
	kids, err := s.List()
	for _, k := range kids {
		fmt.Println(k)
	}
	return err
}

func cmdMigrate(args []string) error {
	fs := flag.NewFlagSet("migrate-keys", flag.ExitOnError)
	store := storeFlag(fs)
	from := fs.String("from-passphrase-env", "MPQC_OLD_PASSPHRASE", "env var holding the current passphrase")
	fs.Parse(args)
	old, err := keystore.NewPassphraseWrapper(os.Getenv(*from))
	if err != nil {
		return fmt.Errorf("current passphrase (%s): %w", *from, err)
	}
	to, err := wrapper()
	if err != nil {
		return err
	}
	s, err := keystore.Open(*store, old)
	if err != nil {
		return err
	}
	n, err := s.Rewrap(context.Background(), to)
	fmt.Printf("re-wrapped %d key(s) with %s\n", n, to.ID())
	return err
}

func cmdEncrypt(args []string) error {
	fs := flag.NewFlagSet("encrypt", flag.ExitOnError)
	store := storeFlag(fs)
	to := fs.String("to", "", "comma-separated recipient key ids")
	aad := fs.String("aad", "", "associated data (bound, not encrypted)")
	fips := fs.Bool("fips", false, "FIPS policy")
	fs.Parse(args)
	if fs.NArg() != 2 {
		return errors.New("usage: mpqc encrypt --to kid[,kid] <in> <out>")
	}
	s, err := keystore.Open(*store, nil)
	if err != nil {
		return err
	}
	var rs []envelope.Recipient
	var id suite.ID
	for _, kid := range strings.Split(*to, ",") {
		r, err := s.Get(strings.TrimSpace(kid))
		if err != nil {
			return fmt.Errorf("%s: %w", kid, err)
		}
		if id != 0 && r.Suite != id {
			return errors.New("all recipients must use the same suite")
		}
		id = r.Suite
		rs = append(rs, envelope.Recipient{KID: r.KID, Public: r.Public})
	}
	in, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	blob, err := envelope.Seal(in, rs, id, []byte(*aad), policy(*fips))
	if err != nil {
		return err
	}
	return os.WriteFile(fs.Arg(1), blob, 0o600)
}

func cmdDecrypt(args []string) error {
	fs := flag.NewFlagSet("decrypt", flag.ExitOnError)
	store := storeFlag(fs)
	kid := fs.String("kid", "", "recipient key id")
	aad := fs.String("aad", "", "associated data")
	fips := fs.Bool("fips", false, "FIPS policy")
	fs.Parse(args)
	if fs.NArg() != 2 {
		return errors.New("usage: mpqc decrypt --kid id <in> <out>")
	}
	s, err := openStore(*store)
	if err != nil {
		return err
	}
	_, sec, err := s.Secret(context.Background(), *kid)
	if err != nil {
		return err
	}
	in, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	pt, err := envelope.Open(in, *kid, sec, []byte(*aad), policy(*fips))
	if err != nil {
		return err
	}
	return os.WriteFile(fs.Arg(1), pt, 0o600)
}

func cmdSign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	store := storeFlag(fs)
	kid := fs.String("kid", "", "signature key id")
	fs.Parse(args)
	if fs.NArg() != 2 {
		return errors.New("usage: mpqc sign --kid id <in> <sig>")
	}
	s, err := openStore(*store)
	if err != nil {
		return err
	}
	r, sec, err := s.Secret(context.Background(), *kid)
	if err != nil {
		return err
	}
	c, err := sign.ForProfile(r.Profile)
	if err != nil {
		return err
	}
	msg, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	sig, err := c.Sign(sec, msg)
	if err != nil {
		return err
	}
	return os.WriteFile(fs.Arg(1), sig, 0o644)
}

func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	store := storeFlag(fs)
	kid := fs.String("kid", "", "signature key id")
	fs.Parse(args)
	if fs.NArg() != 2 {
		return errors.New("usage: mpqc verify --kid id <in> <sig>")
	}
	s, err := keystore.Open(*store, nil)
	if err != nil {
		return err
	}
	r, err := s.Get(*kid)
	if err != nil {
		return err
	}
	c, err := sign.ForProfile(r.Profile)
	if err != nil {
		return err
	}
	msg, _ := os.ReadFile(fs.Arg(0))
	sig, _ := os.ReadFile(fs.Arg(1))
	if c.Verify(r.Public, msg, sig) {
		fmt.Println("VALID")
		return nil
	}
	fmt.Println("INVALID")
	return exitCode(1)
}

func mldsaParams(level int) (mldsa.Parameters, error) {
	switch level {
	case 44:
		return mldsa.MLDSA44(), nil
	case 65:
		return mldsa.MLDSA65(), nil
	case 87:
		return mldsa.MLDSA87(), nil
	}
	return mldsa.Parameters{}, errors.New("level must be 44, 65 or 87")
}

func readCert(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	der, err := pqx509.DecodePEM(data, "CERTIFICATE")
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func readKey(path string) (*mldsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	der, err := pqx509.DecodePEM(data, "PRIVATE KEY")
	if err != nil {
		return nil, err
	}
	return pqx509.ParsePKCS8PrivateKey(der)
}

func cmdCert(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: mpqc cert ca|issue|verify ...")
	}
	fs := flag.NewFlagSet("cert", flag.ExitOnError)
	cn := fs.String("cn", "", "subject common name")
	org := fs.String("org", "", "subject organization")
	level := fs.Int("level", 65, "ML-DSA level for the new key: 44, 65 or 87")
	days := fs.Int("days", 365, "validity in days")
	out := fs.String("out", "", "output prefix: writes <out>.pem and <out>.key")
	caPrefix := fs.String("ca", "", "issuer prefix (<ca>.pem, <ca>.key)")
	dns := fs.String("dns", "", "comma-separated DNS names")
	pathLen := fs.Int("pathlen", -1, "CA path length constraint (-1 = none)")
	intermediate := fs.Bool("intermediate", false, "issue a CA certificate (cert issue)")
	chain := fs.String("chain", "", "comma-separated chain files, root last (cert verify)")
	fs.Parse(args[1:])
	switch args[0] {
	case "ca", "issue":
		params, err := mldsaParams(*level)
		if err != nil {
			return err
		}
		key, err := mldsa.GenerateKey(params)
		if err != nil {
			return err
		}
		spki, _ := pqx509.MarshalPKIXPublicKey(key.PublicKey())
		t := pqx509.Template{Subject: pkix.Name{CommonName: *cn}, NotBefore: time.Now().Add(-5 * time.Minute),
			NotAfter: time.Now().AddDate(0, 0, *days), MaxPathLen: *pathLen}
		if *org != "" {
			t.Subject.Organization = []string{*org}
		}
		var issuer *x509.Certificate
		issuerKey := key
		if args[0] == "ca" || *intermediate {
			t.IsCA, t.KeyUsage = true, x509.KeyUsageCertSign|x509.KeyUsageCRLSign
		} else {
			t.KeyUsage = x509.KeyUsageDigitalSignature
		}
		if *dns != "" {
			t.DNSNames = strings.Split(*dns, ",")
		}
		if args[0] == "issue" {
			if issuer, err = readCert(*caPrefix + ".pem"); err != nil {
				return err
			}
			if issuerKey, err = readKey(*caPrefix + ".key"); err != nil {
				return err
			}
		}
		der, err := pqx509.CreateCertificate(t, spki, issuer, issuerKey)
		if err != nil {
			return err
		}
		kder, _ := pqx509.MarshalPKCS8PrivateKey(key)
		if err := os.WriteFile(*out+".pem", pqx509.EncodePEM("CERTIFICATE", der), 0o644); err != nil {
			return err
		}
		if err := os.WriteFile(*out+".key", pqx509.EncodePEM("PRIVATE KEY", kder), 0o600); err != nil {
			return err
		}
		fmt.Printf("wrote %s.pem and %s.key (ML-DSA-%d)\n", *out, *out, *level)
		return nil
	case "verify":
		if fs.NArg() != 1 || *chain == "" {
			return errors.New("usage: mpqc cert verify --chain int.pem,root.pem leaf.pem")
		}
		leaf, err := readCert(fs.Arg(0))
		if err != nil {
			return err
		}
		var cs []*x509.Certificate
		for _, p := range strings.Split(*chain, ",") {
			c, err := readCert(p)
			if err != nil {
				return err
			}
			cs = append(cs, c)
		}
		if err := pqx509.VerifyChain(leaf, cs, time.Now()); err != nil {
			fmt.Println("INVALID:", err)
			return exitCode(1)
		}
		fmt.Println("VALID")
		return nil
	}
	return errors.New("unknown cert subcommand")
}

func cmdScan(args []string) error {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	format := fs.String("format", "md", "md | json | cbom | sarif")
	failOn := fs.String("fail-on", "", "exit 3 if a finding at this risk exists: critical | high | medium")
	out := fs.String("out", "", "write report to file instead of stdout")
	fs.Parse(args)
	root := "."
	if fs.NArg() > 0 {
		root = fs.Arg(0)
	}
	found, err := inventory.Scan(root, inventory.Options{})
	if err != nil {
		return err
	}
	var data []byte
	switch *format {
	case "json":
		data, err = inventory.JSON(found)
	case "cbom":
		data, err = inventory.CBOM(found, api.Version)
	case "sarif":
		data, err = inventory.SARIF(found, api.Version)
	default:
		data = []byte(inventory.Markdown(found))
	}
	if err != nil {
		return err
	}
	if *out != "" {
		err = os.WriteFile(*out, data, 0o644)
	} else {
		_, err = os.Stdout.Write(append(data, '\n'))
	}
	if err != nil {
		return err
	}
	rank := map[string]int{"critical": 0, "high": 1, "medium": 2}
	if lim, ok := rank[*failOn]; ok {
		for _, f := range found {
			if r, ok := rank[f.Risk]; ok && r <= lim {
				return exitCode(3)
			}
		}
	}
	return nil
}

func cmdTLS(args []string) error {
	fs := flag.NewFlagSet("tls-check", flag.ExitOnError)
	port := fs.Int("port", 443, "port")
	asJSON := fs.Bool("json", false, "JSON output")
	file := fs.String("hosts", "", "file with one host per line")
	fs.Parse(args)
	hosts := fs.Args()
	if *file != "" {
		data, err := os.ReadFile(*file)
		if err != nil {
			return err
		}
		for _, l := range strings.Split(string(data), "\n") {
			if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
				hosts = append(hosts, l)
			}
		}
	}
	if len(hosts) == 0 {
		return errors.New("usage: mpqc tls-check host [host...] | --hosts file")
	}
	res := tlscheck.CheckMany(context.Background(), hosts, *port, 8)
	if *asJSON {
		printJSON(res)
	} else {
		for _, r := range res {
			status := "CLASSICAL"
			if r.HybridPQ {
				status = "HYBRID-PQ"
			}
			if r.Error != "" {
				status = "ERROR " + r.Error
			}
			fmt.Printf("%-32s %-9s %-22s %-14s %s\n", r.Host, r.TLSVersion, r.Group, r.CertKey, status)
		}
	}
	for _, r := range res {
		if !r.HybridPQ {
			return exitCode(2)
		}
	}
	return nil
}

func cmdRecommend(args []string) error {
	sectors := args
	if len(sectors) == 0 {
		for k := range suite.Sectors {
			sectors = append(sectors, k)
		}
	}
	for _, s := range sectors {
		r, err := suite.Recommend(s)
		if err != nil {
			return err
		}
		st, _ := suite.Get(r.Suite)
		fmt.Printf("[%s]\n  encryption: %s\n  signatures: %s (%s)\n  threat: %s\n  why: %s\n",
			r.Name, st.Name, r.Profile, strings.Join(suite.Profiles[r.Profile], "+"), r.Threat, r.Rationale)
	}
	return nil
}

func cmdVersion(_ []string) error {
	fmt.Printf("mpqc %s (%s, %s/%s)\nFIPS 140-3 mode: %v (module %s)\n", api.Version, runtime.Version(),
		runtime.GOOS, runtime.GOARCH, fips140.Enabled(), fips140.Version())
	return nil
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	store := storeFlag(fs)
	addr := fs.String("addr", ":8443", "listen address")
	cert := fs.String("tls-cert", "", "TLS certificate (PEM)")
	key := fs.String("tls-key", "", "TLS private key (PEM)")
	fips := fs.Bool("fips", false, "FIPS policy (only FIPS-approved suites)")
	anon := fs.Bool("insecure-no-auth", false, "allow requests without API key (development only)")
	fs.Parse(args)
	s, err := openStore(*store)
	if err != nil {
		return err
	}
	var keys []string
	for _, k := range strings.Split(os.Getenv("MPQC_API_KEYS"), ",") {
		if k = strings.TrimSpace(k); k != "" {
			keys = append(keys, k)
		}
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	srv, err := api.New(s, policy(*fips), log, keys, *anon)
	if err != nil {
		return err
	}
	hs := &http.Server{Addr: *addr, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 60 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 120 * time.Second,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.X25519}}}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		hs.Shutdown(c)
	}()
	log.Info("starting", "addr", *addr, "tls", *cert != "", "fips140", fips140.Enabled(), "version", api.Version)
	if *cert != "" {
		err = hs.ListenAndServeTLS(*cert, *key)
	} else {
		log.Warn("serving plain HTTP: put a TLS terminator with hybrid PQ key exchange in front")
		err = hs.ListenAndServe()
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
