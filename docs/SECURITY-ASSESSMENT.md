# Security self-assessment

This is an internal assessment. It **does not replace an independent audit**, which we
recommend before regulated production use (see "Open items").

## Assets and threats

| Asset | Threat | Control |
|---|---|---|
| Data in transit and at rest | Harvest-now-decrypt-later by a future quantum adversary | Hybrid ML-KEM (HPKE); secure if either ML-KEM or the classical part holds |
| Signed orders, firmware, documents | Forgery after a quantum computer exists; downgrade; stripping | Composite signatures (all must verify), suite name bound into every component, profile pinned on verification |
| Private keys | Disclosure from disk, backups, logs | Keystore wraps secrets with PBKDF2-SHA256 (600k) + AES-256-GCM or Vault Transit; AAD binds kid, kind, suite and profile; files 0600; created with O_EXCL; secrets cleared after API use; never logged |
| Payment orders | Replay, stale orders, tampering | Nonce cache (bounded LRU), freshness window, canonical JSON signed |
| Firmware | Rollback, foreign vendor, trojaned image | Pinned vendor key, monotonic version, SHA3-256 image binding |
| Health records | Cross-record transplant, over-sharing | Clear fields bound as AAD; per-recipient wrapping; consent re-wrap |
| REST API | Unauthenticated use, DoS, SSRF, injection | Bearer keys (SHA-256, constant-time compare, minimum 24 chars), 16 MiB body limit, timeouts, unknown JSON fields refused, kid regex, private IP ranges refused by `/v1/tls/check`, JSON audit log without payloads |
| Supply chain | Vulnerable dependencies | Two dependencies: Go standard library and cloudflare/circl; govulncheck in CI; CBOM of this repository |

## Evidence (reproducible)

| Check | Command | Result (2026-12-10) |
|---|---|---|
| Unit, attack-scenario and end-to-end tests | `go test ./...` | 64 tests / 82 cases, all pass |
| Data races | `go test -race ./...` | pass |
| FIPS 140-3 mode | `make fips` | pass, module v1.26.0 |
| Interoperability | `TestOpenSSLInterop` | OpenSSL 3.6 verifies our ML-DSA chain and signs with our PKCS#8 key; we read OpenSSL keys and certificates |
| Fuzzing | `make fuzz` | envelope, signatures, wire format: no crash, no forgery |
| Known vulnerabilities | `make vuln` | none |
| Tamper resistance | `TestEveryBitFlipRejected` | 2,000 random bit flips over an envelope: all rejected |

## Known limits

- Validation status of FIPS 140-3: Go Cryptographic Module **v1.0.0 is certified**. The
  v1.26.0 module (which adds ML-DSA) is **in process** at CMVP. Check the current status
  before you claim FIPS validation in a contract.
- In FIPS mode, X25519 is not an approved primitive. Use `suite.FIPSPolicy()` (suites 2
  and 3). SLH-DSA comes from cloudflare/circl, which is outside the FIPS module boundary.
- In the composite signatures, the PQ components use the context string `mangaba-pqc`.
  The format is our own (the IETF composite-signature drafts are not final yet). The
  X.509 certificates use pure ML-DSA, which is standard.
- Composite certificates (X.509 with composite keys) and CMS/S-MIME are not implemented.
- The inventory uses regular expressions with literal prefilters. Expect some false
  positives, and review findings before you act on them.

## Open items before a regulated deployment

1. Independent penetration test and cryptographic review (external firm).
2. Validation certificate for the FIPS 140-3 module v1.26.0 (CMVP), or deployment with v1.0.0 and without ML-DSA.
3. KMS adapters for AWS KMS, Azure Key Vault, GCP KMS and PKCS#11, built per customer demand on the `KeyWrapper` interface.
4. Formal SLA, incident response and support processes.
