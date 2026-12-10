# Compliance map

| Requirement | Status in mangaba-pqc |
|---|---|
| NIST FIPS 203 (ML-KEM) | ML-KEM-768/1024 from the Go standard library (`crypto/mlkem`, `crypto/hpke`) |
| NIST FIPS 204 (ML-DSA) | ML-DSA-44/65/87 from the Go standard library (`crypto/mldsa`) |
| NIST FIPS 205 (SLH-DSA) | cloudflare/circl (outside the FIPS module boundary) |
| FIPS 140-3 | Built with the Go Cryptographic Module (`GOFIPS140=v1.26.0`, `GODEBUG=fips140=on` in the container). `suite.FIPSPolicy()` allows only suites made of approved primitives (ML-KEM + P-256/P-384, AES-256-GCM, HKDF-SHA2). Validation status: v1.0.0 certified, v1.26.0 in process. |
| NIST IR 8547 (draft): transition timeline | Inventory flags certificates valid beyond 2030 as critical; suites and profiles are ready for 2030/2035 |
| NSA CNSA 2.0 | ML-KEM-1024 (suite 2) and ML-DSA-87 (high-assurance profile) match the CNSA 2.0 parameter choices |
| IETF | HPKE RFC 9180; hybrid KEMs per draft-ietf-hpke-pq; ML-DSA in X.509 per RFC 9881; ML-KEM SPKI per RFC 9935; TLS hybrid groups X25519MLKEM768 / SecP256r1MLKEM768 / SecP384r1MLKEM1024 |
| CycloneDX 1.6 CBOM | `mpqc scan --format cbom` |
| LGPD (Brazil) and HIPAA | Field-level encryption, need-to-know recipients, consent share/revoke, crypto-shredding for erasure requests (art. 18), audit log without personal data |
| ICP-Brasil | **Not yet possible:** ICP-Brasil has no post-quantum algorithms in its normative documents. Recommended path: keep the legally valid ICP-Brasil signature and add an ML-DSA/composite signature as a parallel, technically verifiable layer until the ITI publishes PQC rules |
| PCI DSS 4.0 (req. 12.3.3, crypto inventory) | `mpqc scan` produces the cryptographic inventory and CBOM |
| BACEN / CMN Res. 4.893 (cyber policy) | Supports the cryptography, inventory and third-party sections of the policy |
