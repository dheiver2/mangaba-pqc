# mangaba-pqc

Hybrid **post-quantum cryptography** for the markets that depend most on cryptography:
finance, healthcare, government, IoT, cloud and telecom. Built on the NIST standards
**FIPS 203 (ML-KEM)**, **FIPS 204 (ML-DSA)** and **FIPS 205 (SLH-DSA)**, following the
migration guidance of Chhetri et al., *Post-Quantum Cryptography and Quantum-Safe Security:
A Comprehensive Survey* (arXiv:2510.10436, under review at ACM Computing Surveys).
See [docs/METHODOLOGY.md](docs/METHODOLOGY.md).

> Why now: adversaries record encrypted traffic today and decrypt it once a quantum
> computer exists (*harvest now, decrypt later*). Medical records, contracts and
> financial data must stay confidential for longer than that horizon.

## What is inside

| Module | Purpose |
|---|---|
| `kem` | X25519 + ML-KEM-768/1024 hybrid KEM (X-Wing-style combiner) |
| `sign` | Composite signatures: Ed25519 + ML-DSA-44/65/87 [+ SLH-DSA], all must verify, stripping-resistant |
| `envelope` | Multi-recipient hybrid encryption (AES-256-GCM), re-wrap for sharing, revocation and rotation |
| `agility` | Versioned suites, active/legacy/disabled policy, per-sector profiles |
| `inventory` | Scanner that ranks quantum-vulnerable crypto in a code base (RSA, ECDH, ECDSA, DH, weak hashes, old TLS) |
| `tls` | Checks whether an endpoint negotiates hybrid PQ TLS (`X25519MLKEM768`) |
| `solutions.finance` | Signed payment orders with anti-replay and downgrade protection |
| `solutions.health` | Field-level encryption of patient records (LGPD/HIPAA), consent share/revoke |
| `solutions.government` | Long-term document signatures (three independent assumptions) |
| `solutions.iot` | Signed OTA firmware with anti-rollback for constrained devices |
| `solutions.cloud` | KMS-style envelope encryption, rotation by re-wrapping, crypto-shredding |

## Sector profiles

```
$ mpqc recommend
[cloud]      X25519+ML-KEM-768  | Ed25519+ML-DSA-65
[finance]    X25519+ML-KEM-768  | Ed25519+ML-DSA-65
[government] X25519+ML-KEM-1024 | Ed25519+ML-DSA-87+SLH-DSA-SHAKE-128f
[health]     X25519+ML-KEM-1024 | Ed25519+ML-DSA-65
[iot]        X25519+ML-KEM-768  | Ed25519+ML-DSA-44
[telecom]    X25519+ML-KEM-768  | Ed25519+ML-DSA-65  (TLS group X25519MLKEM768)
```

## Quick start

```bash
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
.venv/bin/pytest -q                      # 79 tests, including market attack suites
.venv/bin/python examples/demo.py        # one call per market solution
```

CLI:

```bash
mpqc keygen kem --suite 2 --out alice          # ML-KEM-1024 hybrid key pair
mpqc seal --suite 2 --to alice=alice.pub.json report.pdf report.mpq
mpqc open --kid alice --key alice.key.json report.mpq report.pdf
mpqc keygen sig --profile constrained --out vendor
mpqc sign --key vendor.key.json firmware.bin firmware.sig
mpqc verify --pub vendor.pub.json firmware.bin firmware.sig
mpqc scan ./my-service --fail-on critical       # CI gate for quantum-vulnerable crypto
mpqc tls-check www.example.com
mpqc bench
```

## Results

**Tests**: 79/79 pass (Apple M5, Python 3.9, cryptography 49). Breakdown: finance 16, IoT 8,
government 8, health 6, cloud 4, envelope 10, signatures 10, KEM 8, inventory 5, TLS 3,
CLI 1. Details in `benchmarks/results/tests_summary.json`.

**Benchmark** (median of 200 runs, Apple M5; `benchmarks/results/bench.md`):

| Scheme | Keygen ms | Encap/Seal/Sign ms | Decap/Open/Verify ms | Public key B | Ciphertext/signature B |
|---|---|---|---|---|---|
| X25519+ML-KEM-768 | 0.124 | 0.095 | 0.157 | 1216 | 1120 |
| X25519+ML-KEM-1024 | 0.167 | 0.110 | 0.194 | 1600 | 1600 |
| Envelope ML-KEM-768 (4 KiB payload) | – | 0.122 | 0.176 | 1216 | +1267 |
| Ed25519+ML-DSA-65 (general) | 0.158 | 0.504 | 0.169 | 1996 | 3385 |
| Ed25519+ML-DSA-44 (constrained) | 0.099 | 0.335 | 0.136 | 1356 | 2496 |
| Ed25519+ML-DSA-87+SLH-DSA (high-assurance, pure-Python SLH) | 13.8 | 168 | 10.1 | 2672 | 21795 |

**Hybrid PQ TLS in the field** (2026-12-10, 44 endpoints, `benchmarks/results/tls_survey.json`):

| Sector | Hybrid X25519MLKEM768 |
|---|---|
| Finance (BR banks, B3, BCB, card networks, PSPs) | 13/14 |
| Cloud / big tech | 7/8 |
| Telecom (BR carriers) | 4/5 |
| Retail / e-commerce | 4/5 |
| Health (BR hospitals, labs, health plans) | 3/5 |
| Government (BR and abroad) | 4/7 |

Health and government lag behind finance, yet they hold the data with the longest
confidentiality lifetime.

Open data (TLS survey, benchmark, market tests): [huggingface.co/datasets/mangaba-ai/pqc-market-readiness](https://huggingface.co/datasets/mangaba-ai/pqc-market-readiness).

## Security notes

* Reference implementation on top of pyca/cryptography (OpenSSL). It is not a FIPS 140-3
  validated module.
* SLH-DSA uses the optional pure-Python `slh-dsa` backend: correct, but slow.
* FN-DSA (FIPS 206) and HQC have reserved slots in `agility` and will be added once their
  standards are final.

## License and intellectual property

Copyright (c) 2026 Mangaba AI (Dheiver Santos). All rights reserved. See [LICENSE](LICENSE).
