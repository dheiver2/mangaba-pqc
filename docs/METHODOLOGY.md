# Methodology

## Source paper

**Chhetri, Somvanshi, Hebli, Brotee & Das — "Post-Quantum Cryptography and Quantum-Safe
Security: A Comprehensive Survey"**, arXiv:2510.10436 (v2, Jun 2026), under review at
*ACM Computing Surveys*. https://arxiv.org/abs/2510.10436

Why this paper: among the 2025–2026 surveys it is the one that goes from the algorithm
families down to deployment. It compares the NIST parameter sets with implementation-grounded
measurements and gives practitioner guidance (crypto-agility, hybrid migration, phased
rollout, side-channel care, sector challenges). The alternative SoK, arXiv:2606.04669
(PQC-HOT), is a PRISMA review of 30 papers. Its own authors state that it gives no
migration roadmap and recommends no algorithms, so it serves as background only.
Foundations: Bernstein & Lange, *Nature* 549 (2017); NIST FIPS 203/204/205 (Aug 2024);
NIST selection of HQC (Mar 2025).

## From the survey to the code

| Survey guidance | Where it lives |
|---|---|
| ML-KEM is the default KEM | `kem.HybridKEM` (ML-KEM-768 / 1024) |
| Hybrid migration: keep a classical component during the transition | X25519 inside every KEM, Ed25519 inside the composite signatures |
| ML-DSA for general signatures | `general` profile (Ed25519 + ML-DSA-65) |
| FN-DSA for bandwidth-constrained settings | `constrained` profile uses ML-DSA-44 until FIPS 206 is final (single slot to change) |
| SLH-DSA for high assurance | `high-assurance` profile (Ed25519 + ML-DSA-87 + SLH-DSA) |
| HQC / code-based as a fallback | suite registry reserves ids; HQC is added when FIPS is published |
| Crypto-agility | `agility.Policy`: suite id inside every ciphertext; states active / legacy / disabled |
| Phased rollout instead of a single replacement | legacy state: old data stays readable while new data is sealed with the new suite (`test_crypto_agility_migration`) |
| Inventory of cryptographic uses | `inventory.scan` + `mpqc scan --fail-on critical` (CI gate) |
| Side-channel care | constant-time primitives from OpenSSL via pyca/cryptography; composite verification evaluates every component |
| Sectors with the steepest hurdles: finance, IoT, healthcare, critical infrastructure, cloud, web/TLS | `solutions/` and `agility.SECTORS` |

## Migration process applied

1. **Discover**: run `mpqc scan` across the code base to get a ranked inventory.
2. **Prioritise**: key exchange and encryption come first (*critical*, because of
   harvest-now-decrypt-later). Signatures follow (*high*), then symmetric margins (*medium*).
3. **Migrate in hybrid mode**: use X25519+ML-KEM and composite signatures. Any single
   broken assumption still leaves the system safe.
4. **Verify**: run the market test suites (attack scenarios) and the TLS survey of endpoints.
5. **Retire**: switch the old suites to `legacy`, re-encrypt, then set them to `disabled`.

## Hybrid constructions

* **KEM combiner** (X-Wing shape):
  `K = SHA3-256(label ‖ suite ‖ ss_ML-KEM ‖ ss_X25519 ‖ ct_X25519 ‖ pk_X25519)`.
  ML-KEM is IND-CCA2, so its ciphertext is not re-hashed. The X25519 ciphertext and
  public key are hashed to bind the classical half.
* **Composite signatures**: each component signs
  `pack(domain, composite-name, message)`. Verification requires all components to pass.
  Binding the composite name defeats stripping and cross-profile substitution
  (`test_stripping_attack_rejected`).
* **Envelope**: the DEK is wrapped per recipient with
  `HKDF-SHA256(K, info=label‖suite‖kid)` and AES-256-GCM. The payload uses AES-256-GCM
  with AAD = magic ‖ suite ‖ user AAD. The recipient list sits outside the payload AAD,
  which enables re-wrapping (sharing, revocation, key rotation) in O(header).

## Evaluation

* **Market attack suites** in `tests/test_market_*.py`: replay, stale orders, field
  tampering, profile downgrade, unknown signer, batch throughput (finance); field-level
  confidentiality, cross-record transplant, consent share/revoke (health); manifest
  tampering, high-assurance policy (government); rollback, wrong model, trojaned image,
  foreign vendor, fleet rollout, size budget (IoT); context binding, rotation without
  re-encryption, crypto-shredding, tenant isolation (cloud).
* **Robustness**: random bit flips over whole envelopes and signatures must raise only
  the package's own errors and never accept the input.
* **Field data**: `benchmarks/tls_survey.py` measures which market leaders already
  negotiate `X25519MLKEM768`.

## Limitations

* No FIPS 140-3 validation: these are reference building blocks, not a certified module.
* SLH-DSA runs on a pure-Python backend (slow). For production, use a native library.
* FN-DSA (FIPS 206) and HQC have no final standard yet. Their slots are reserved in the
  agility layer.
* The TLS survey reports what one client saw at one date. Servers may vary by region
  or by edge node.
