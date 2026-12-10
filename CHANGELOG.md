# Changelog

## 1.0.0 (2026-12-10)
- Rewrite in Go (single static binary, multi-core, FIPS 140-3 module support).
- Standard HPKE hybrid encryption (X-Wing, MLKEM768-P256, MLKEM1024-P384); FIPS policy.
- ML-DSA X.509 PKI and PKCS#8/SPKI (RFC 9881), interoperable with OpenSSL 3.5+.
- Keystore that never stores a secret in clear: passphrase or HashiCorp Vault Transit, with migration between the two.
- Inventory that covers certificates, committed private keys and dependency manifests; outputs CycloneDX 1.6 CBOM and SARIF.
- REST API with OpenAPI 3.1, API keys, audit log and SSRF guard; Docker image and CI pipeline.
- Native SLH-DSA, 3.2x faster than the earlier Python prototype.

## 0.1.0
- Python prototype (superseded).
