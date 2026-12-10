package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestCLIEndToEnd builds the binary and drives a full customer workflow.
func TestCLIEndToEnd(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "mpqc")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	env := append(os.Environ(), "MPQC_PASSPHRASE=correct horse battery staple", "MPQC_STORE="+filepath.Join(dir, "keys"))
	run := func(wantCode int, args ...string) string {
		t.Helper()
		cmd := exec.Command(bin, args...)
		cmd.Env, cmd.Dir = env, dir
		out, err := cmd.CombinedOutput()
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		if code != wantCode {
			t.Fatalf("mpqc %v: exit %d (want %d)\n%s", args, code, wantCode, out)
		}
		return string(out)
	}
	os.WriteFile(filepath.Join(dir, "report.txt"), []byte("quarterly results"), 0o600)

	run(0, "keygen", "--kid", "board", "--type", "kem", "--suite", "2")
	run(0, "keygen", "--kid", "cfo", "--type", "kem", "--suite", "2")
	run(0, "encrypt", "--to", "board,cfo", "--aad", "Q4", "report.txt", "report.mpq")
	run(0, "decrypt", "--kid", "cfo", "--aad", "Q4", "report.mpq", "report.out")
	if b, _ := os.ReadFile(filepath.Join(dir, "report.out")); string(b) != "quarterly results" {
		t.Fatal("decrypted content differs")
	}
	run(1, "decrypt", "--kid", "cfo", "--aad", "Q3", "report.mpq", "x.out")

	run(0, "keygen", "--kid", "vendor", "--type", "sig", "--profile", "constrained")
	run(0, "sign", "--kid", "vendor", "report.txt", "report.sig")
	if !strings.Contains(run(0, "verify", "--kid", "vendor", "report.txt", "report.sig"), "VALID") {
		t.Fatal("verify")
	}
	os.WriteFile(filepath.Join(dir, "report.txt"), []byte("quarterly results!"), 0o600)
	run(1, "verify", "--kid", "vendor", "report.txt", "report.sig")
	if out := run(0, "keys", "vendor"); strings.Contains(out, "wrapped_secret\": \"") {
		t.Fatal("keys command printed the wrapped secret")
	}

	run(0, "cert", "ca", "--cn", "Root", "--org", "Mangaba AI", "--level", "87", "--days", "3650", "--out", "root")
	run(0, "cert", "issue", "--ca", "root", "--cn", "Issuing", "--intermediate", "--level", "65", "--out", "int")
	run(0, "cert", "issue", "--ca", "int", "--cn", "api.example.com", "--dns", "api.example.com", "--level", "44", "--out", "leaf")
	run(0, "cert", "verify", "--chain", "int.pem,root.pem", "leaf.pem")
	run(1, "cert", "verify", "--chain", "root.pem", "leaf.pem")
	if fi, _ := os.Stat(filepath.Join(dir, "leaf.key")); fi.Mode().Perm() != 0o600 {
		t.Fatal("private key file is not 0600")
	}

	os.MkdirAll(filepath.Join(dir, "app"), 0o755)
	os.WriteFile(filepath.Join(dir, "app", "main.py"), []byte("key = rsa.generate_private_key(65537, 2048)\n"), 0o644)
	run(3, "scan", "--fail-on", "critical", "app")
	run(0, "scan", "--format", "cbom", "--out", "cbom.json", "app")
	run(0, "scan", "--format", "sarif", "--out", "scan.sarif", "app")
	if !strings.Contains(run(0, "recommend", "health"), "MLKEM1024-P384") {
		t.Fatal("recommend")
	}
	if !strings.Contains(run(0, "version"), "FIPS 140-3 mode") {
		t.Fatal("version")
	}
}
