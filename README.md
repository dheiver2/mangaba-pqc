# mangaba-pqc

Hybrid **post-quantum cryptography** for the markets that most depend on cryptography:
finance, healthcare, government, IoT, cloud and telecom. Written in **Go**. It ships as
one static binary with no runtime dependencies. It runs on Linux, macOS and Windows, on
amd64 and arm64, and works as a CLI, a REST API or a library.

Built on the NIST standards **FIPS 203 (ML-KEM)**, **FIPS 204 (ML-DSA)** and
**FIPS 205 (SLH-DSA)**. Encryption uses standard **HPKE (RFC 9180)** with the IETF hybrid
KEMs (X-Wing, MLKEM768-P256, MLKEM1024-P384). Certificates follow **RFC 9881** and
interoperate with OpenSSL 3.5+. The Go **FIPS 140-3** cryptographic module (v1.26.0) is
enabled by default in the container image. The migration methodology follows Chhetri
et al., arXiv:2510.10436 ([docs/METHODOLOGY.md](docs/METHODOLOGY.md)).

> Adversaries record encrypted traffic today and will decrypt it once a quantum computer
> exists (*harvest now, decrypt later*). NIST IR 8547 (draft) plans to deprecate RSA-2048
> and P-256 after 2030 and to disallow them after 2035.

## What you get

| Capability | Package / command |
|---|---|
| Hybrid encryption, multiple recipients, re-wrap for sharing, revocation and rotation | `pkg/envelope`, `mpqc encrypt/decrypt` |
| Composite signatures: Ed25519 + ML-DSA-44/65/87 [+ SLH-DSA]; all components must verify; resistant to stripping | `pkg/sign`, `mpqc sign/verify` |
| Crypto-agility: suite id in every ciphertext; suite states active, legacy or disabled; FIPS policy | `pkg/suite` |
| ML-DSA X.509 PKI (root, intermediate, leaf) and PKCS#8/SPKI keys, OpenSSL-compatible | `pkg/pqx509`, `mpqc cert` |
| Keystore that never holds a secret in clear: passphrase (PBKDF2 + AES-GCM) or HashiCorp Vault Transit (HSM-backed if Vault is); pluggable for AWS/Azure/GCP KMS or PKCS#11 | `pkg/keystore`, `mpqc keygen/migrate-keys` |
| Crypto inventory: scans source code (15 languages plus config files), certificates, committed private keys and dependency manifests; outputs Markdown, JSON, **CycloneDX 1.6 CBOM** and **SARIF** for CI gates | `pkg/inventory`, `mpqc scan` |
| Hybrid TLS audit of endpoints (Go native TLS), with SSRF guard on the API | `pkg/tlscheck`, `mpqc tls-check` |
| REST API with an OpenAPI 3.1 spec: Java, .NET, Node and Python clients by code generation | `internal/api`, `mpqc serve`, [api/openapi.yaml](api/openapi.yaml) |
| Market solutions | `pkg/solutions/{finance,health,government,iot,cloud}` |

The market solutions cover:
- **finance:** signed payment orders with anti-replay and anti-downgrade checks;
- **health:** field-level encryption of patient records, with consent share and revoke (LGPD);
- **government:** long-term document signatures backed by three independent mathematical assumptions;
- **IoT:** signed OTA firmware with anti-rollback;
- **cloud:** KMS envelope encryption with rotation in O(header) and crypto-shredding.

## Quick start

```bash
go build -o mpqc ./cmd/mpqc                       # or: make build (FIPS module v1.26.0)
export MPQC_PASSPHRASE='a long passphrase here'    # or MPQC_VAULT_ADDR/TOKEN/KEY
./mpqc keygen --kid hospital --type kem --suite 2
./mpqc encrypt --to hospital --aad PRN-1 record.json record.mpq
./mpqc decrypt --kid hospital --aad PRN-1 record.mpq record.json
./mpqc keygen --kid vendor --type sig --profile constrained
./mpqc sign --kid vendor firmware.bin firmware.sig && ./mpqc verify --kid vendor firmware.bin firmware.sig
./mpqc cert ca --cn "Acme PQ Root" --level 87 --days 3650 --out root
./mpqc scan --format sarif --fail-on critical ./my-service > scan.sarif
./mpqc tls-check www.example.com
MPQC_API_KEYS=$(openssl rand -hex 24) ./mpqc serve --addr :8443 --tls-cert cert.pem --tls-key key.pem
```

Docker: `docker build -t mangaba-pqc .`, and `deploy/docker-compose.yml` brings up the API
with Vault.

## Evidence

**Tests.** There are 64 test functions with 82 cases including subtests. Many cases run
hundreds of attack scenarios. Everything passes in normal mode, under the race detector
and in FIPS 140-3 mode. The tests cover:
- an **OpenSSL 3.6 interoperability** test: OpenSSL verifies our ML-DSA chain, and Go
  reads OpenSSL keys and certificates;
- fuzzing of the envelope, signatures and wire format;
- a CLI end-to-end test;
- a REST API security test: authentication, unknown fields, body limit, path traversal and SSRF.

`govulncheck` reports no vulnerabilities.

**Performance.** Apple M5, Go 1.27, raw results in `benchmarks/results/bench-go.txt`:

| Operation | Latency (1 core) | Throughput (10 cores) |
|---|---|---|
| Encrypt 4 KiB, X-Wing (ML-KEM-768 + X25519) | 0.15 ms | ~27,900 /s |
| Decrypt 4 KiB, X-Wing | 0.19 ms | |
| Encrypt / decrypt, ML-KEM-768 + P-256 (FIPS) | 0.13 / 0.17 ms | |
| Encrypt / decrypt, ML-KEM-1024 + P-384 (FIPS, level 5) | 0.64 / 0.71 ms | |
| Sign / verify, Ed25519 + ML-DSA-65 | 0.79 / 0.20 ms | ~4,900 / ~29,600 /s |
| Sign / verify, Ed25519 + ML-DSA-44 (IoT) | 0.51 / 0.14 ms | |
| Sign / verify, high-assurance (+ SLH-DSA, native) | 52 / 3.3 ms | |
| Payment order signed and verified with all checks | 1.0 ms | |
| Inventory scan, 600,000 lines of code | 0.6 s | |

Compared with the earlier Python prototype on the same machine, the high-assurance
profile is 3.2x faster at signing and verifying. Work spreads across every core, and
the binary starts instantly with nothing to install. For a single KEM or ML-DSA
operation the latency is similar to the Python prototype, because that prototype
already called OpenSSL's C code.

**Field data** (2026-12-10, 44 endpoints, `benchmarks/results/tls_survey.json`):
- **Key exchange:** 35 of the 44 endpoints already negotiate hybrid X25519MLKEM768
  (finance 13/14, cloud 7/8, telecom 4/5, retail 4/5, health 3/5, government 4/7).
- **Certificates:** all 44 still use quantum-vulnerable keys (RSA-2048 31, ECDSA P-256 12,
  RSA-4096 1). Key exchange is migrating; authentication has not started.

Open data: [huggingface.co/datasets/mangaba-ai/pqc-market-readiness](https://huggingface.co/datasets/mangaba-ai/pqc-market-readiness)

## Documentation

- [docs/METHODOLOGY.md](docs/METHODOLOGY.md): how the source paper maps to the code
- [docs/SECURITY-ASSESSMENT.md](docs/SECURITY-ASSESSMENT.md): threat model, controls, test evidence, known limits
- [docs/COMPLIANCE.md](docs/COMPLIANCE.md): FIPS 140-3, NIST timelines, LGPD, ICP-Brasil, CNSA 2.0
- [docs/INTEGRATION.md](docs/INTEGRATION.md): REST from Java, .NET, Node and Python; Vault; Kubernetes; TLS termination
- [SECURITY.md](SECURITY.md): vulnerability disclosure

## License

Licensed under the [Apache License, Version 2.0](LICENSE). Copyright 2026 Mangaba AI
(Dheiver Santos); see [NOTICE](NOTICE).
Third-party components: Go standard library (BSD-3-Clause) and cloudflare/circl (BSD-3-Clause).
