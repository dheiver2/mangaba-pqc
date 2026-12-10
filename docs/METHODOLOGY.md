# Methodology

## Source paper

**Chhetri, Somvanshi, Hebli, Brotee & Das, "Post-Quantum Cryptography and Quantum-Safe
Security: A Comprehensive Survey"**, arXiv:2510.10436 (v2, Jun 2026), under review at
*ACM Computing Surveys*.

Why this paper: it goes from the algorithm families down to deployment. It compares the
NIST parameter sets with implementation-grounded measurements and gives practitioner
guidance: crypto-agility, hybrid migration, phased rollout, side-channel care and sector
challenges. The alternative SoK, arXiv:2606.04669 (PQC-HOT), is a PRISMA review. Its
authors state that it provides no migration roadmap and no algorithm recommendation.
Foundations: Bernstein & Lange, *Nature* 549 (2017); NIST FIPS 203/204/205 (2024);
selection of HQC by NIST (2025).

## From the survey to the code

| Survey guidance | Implementation |
|---|---|
| ML-KEM is the default KEM | HPKE with ML-KEM-768/1024 hybrids (`pkg/suite`, `pkg/envelope`) |
| Hybrid migration | X-Wing (ML-KEM-768 + X25519), MLKEM768-P256 and MLKEM1024-P384 (IETF draft-ietf-hpke-pq); composite signatures with Ed25519 |
| ML-DSA for general signatures | `general` profile: Ed25519 + ML-DSA-65 |
| FN-DSA for constrained bandwidth | `constrained` profile (ML-DSA-44) until FIPS 206 is final; a single slot to replace |
| SLH-DSA for high assurance | `high-assurance` profile: Ed25519 + ML-DSA-87 + SLH-DSA-SHAKE-128f |
| HQC as a code-based fallback | suite ids are reserved; HQC is added when its FIPS is published |
| Crypto-agility | suite id inside every ciphertext; policy with active / legacy / disabled states; FIPS policy |
| Phased rollout | the legacy state keeps old data readable while new data uses the new suite (`TestAgilityMigration`) |
| Inventory of cryptographic uses | `mpqc scan`: code, certificates, private keys and dependencies; CycloneDX 1.6 CBOM and SARIF |
| Side-channel care | constant-time Go standard library implementations; composite verification evaluates every component |
| Sectors: finance, IoT, healthcare, critical infrastructure, cloud, web/TLS | `pkg/solutions/*`, `suite.Sectors`, `mpqc tls-check` |

## Migration process

1. **Discover:** `mpqc scan` + `mpqc tls-check --hosts` produce the CBOM and the endpoint baseline.
2. **Prioritise:**
   - *critical:* key exchange, encryption, and certificates valid beyond 2030;
   - *high:* signatures, broken primitives, committed keys;
   - *medium:* symmetric margins and classical-only libraries.
3. **Migrate in hybrid mode:**
   - enable hybrid TLS groups;
   - encrypt data at rest with `envelope`;
   - sign with composite profiles;
   - issue ML-DSA certificates.
4. **Verify:**
   - run the market attack suites;
   - make `mpqc scan --fail-on critical` a CI gate;
   - run TLS re-scans.
5. **Retire:** set old suites to `legacy`, re-encrypt or re-wrap, then set them to `disabled`.

## Constructions

- **Encryption:** the DEK is wrapped per recipient with single-shot HPKE (RFC 9180). The
  info string is `Pack(label, suite, kid)`. The payload uses AES-256-GCM with
  AAD = `Pack(magic, suite, userAAD)`. The recipient list sits outside the payload AAD,
  which enables re-wrapping in O(header). The X-Wing combiner and the HPKE key schedule
  come from the Go standard library.
- **Composite signatures:** every component signs `Pack(domain, compositeName, message)`
  with FIPS 204/205 context `mangaba-pqc`, and all components must verify.
- **Certificates:** pure ML-DSA (RFC 9881), empty context, seed-form PKCS#8 private keys.
