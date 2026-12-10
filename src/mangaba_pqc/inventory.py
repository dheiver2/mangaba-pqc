"""Cryptographic inventory: find quantum-vulnerable crypto in a code base.

First step of any migration (discover -> prioritise -> migrate -> verify).
Findings are ranked by quantum risk:

* critical - key exchange / public-key encryption (harvest-now-decrypt-later:
  traffic recorded today is readable once a quantum computer exists);
* high     - classical signatures (forgeable after a quantum computer exists)
             and algorithms already broken classically;
* medium   - symmetric primitives with reduced margin under Grover.
"""
from __future__ import annotations

import json
import os
import re
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterator

_RISK_ORDER = {"critical": 0, "high": 1, "medium": 2, "info": 3}
_EXTENSIONS = {
    ".py", ".js", ".mjs", ".ts", ".tsx", ".jsx", ".java", ".kt", ".go", ".rs", ".c", ".h",
    ".cc", ".cpp", ".hpp", ".cs", ".php", ".rb", ".swift", ".scala", ".yaml", ".yml", ".json",
    ".toml", ".ini", ".cfg", ".conf", ".tf", ".xml", ".properties", ".sh", ".pem", ".crt",
}
_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox", ".mypy_cache"}
_MAX_BYTES = 2_000_000


@dataclass(frozen=True)
class Rule:
    id: str
    algorithm: str
    usage: str
    risk: str
    pattern: re.Pattern
    recommendation: str


def _r(pattern: str, flags: int = 0) -> re.Pattern:
    return re.compile(pattern, flags)


RULES = [
    Rule("RSA", "RSA", "encryption/key-transport/signature", "critical",
         _r(r"rsa\.generate_private_key|\bRSA\.generate\(|getInstance\(\s*\"RSA|generateKeyPair(?:Sync)?\(\s*['\"]rsa['\"]"
            r"|BEGIN RSA (?:PRIVATE|PUBLIC) KEY|\bssh-rsa\b|RSA_generate_key|PKCS1_OAEP|RSA/ECB|\bRS256\b|\bPS256\b"),
         "Key transport -> X25519+ML-KEM-768 envelope; signatures -> Ed25519+ML-DSA-65 composite."),
    Rule("ECDH", "ECDH/ECC key agreement", "key-exchange", "critical",
         _r(r"\bECDH\b|ec\.ECDH|\bECDHE\b|secp256r1|prime256v1|secp384r1|secp521r1|\bP-256\b|\bP-384\b|secp256k1"
            r"|generateKeyPair(?:Sync)?\(\s*['\"]ec['\"]"),
         "Use hybrid X25519+ML-KEM (TLS group X25519MLKEM768)."),
    Rule("X25519", "X25519/Curve25519", "key-exchange", "critical",
         _r(r"\bX25519\b|\bx25519\b|[Cc]urve25519"),
         "Keep X25519 only inside a hybrid with ML-KEM."),
    Rule("DH", "Finite-field Diffie-Hellman", "key-exchange", "critical",
         _r(r"\bdh\.generate_parameters|DiffieHellman|\bDHE-|getDiffieHellman|\bffdhe\d+"),
         "Replace with X25519+ML-KEM-768."),
    Rule("ECDSA", "ECDSA", "signature", "high",
         _r(r"\bECDSA\b|ec\.ECDSA|withECDSA|\bES256\b|\bES384\b|\becdsa\."),
         "Composite Ed25519+ML-DSA-65 (general) or ML-DSA-44 (constrained)."),
    Rule("EDDSA", "Ed25519/Ed448", "signature", "high",
         _r(r"\bEd25519\b|\bed25519\b|\bEd448\b|\bEdDSA\b"),
         "Keep only inside a composite with ML-DSA."),
    Rule("DSA", "DSA", "signature", "high",
         _r(r"\bdsa\.generate_private_key|withDSA\b|\bssh-dss\b"),
         "Deprecated classically; move to ML-DSA-65."),
    Rule("WEAKHASH", "MD5/SHA-1", "hash", "high",
         _r(r"\bmd5\b|\bMD5\b|\bsha1\b|\bSHA-?1\b|hashlib\.md5|hashlib\.sha1"),
         "Broken classically; use SHA-256/SHA3-256 or larger."),
    Rule("OLDTLS", "SSLv3/TLS 1.0/1.1", "protocol", "high",
         _r(r"\b(?:SSLv3|TLSv1(?:\.0|\.1|_0|_1)?)\b(?![._]?[23])"),
         "Require TLS 1.3 with X25519MLKEM768."),
    Rule("SYM128", "AES-128 / 3DES", "symmetric", "medium",
         _r(r"AES-?128|aes128|\b3DES\b|TripleDES|DES-EDE"),
         "Prefer AES-256 (Grover halves effective strength); drop 3DES."),
]

_PQ_MARKERS = re.compile(r"ML-?KEM|MLKEM|Kyber|ML-?DSA|MLDSA|Dilithium|SLH-?DSA|SPHINCS|FN-?DSA|Falcon|X25519MLKEM768", re.I)
_SUPPRESSED_BY_HYBRID = {"X25519", "EDDSA", "ECDH"}


@dataclass(frozen=True)
class Finding:
    file: str
    line: int
    rule: str
    algorithm: str
    usage: str
    risk: str
    recommendation: str
    snippet: str


def _iter_files(root: Path) -> Iterator[Path]:
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for name in filenames:
            p = Path(dirpath, name)
            if p.suffix.lower() in _EXTENSIONS:
                yield p


def scan(path: str | os.PathLike) -> list[Finding]:
    root = Path(path)
    findings: list[Finding] = []
    for file in _iter_files(root):
        try:
            if file.stat().st_size > _MAX_BYTES:
                continue
            text = file.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rel = str(file.relative_to(root)) if root.is_dir() else file.name
        for lineno, line in enumerate(text.splitlines(), 1):
            hybrid = bool(_PQ_MARKERS.search(line))
            if hybrid:
                findings.append(Finding(rel, lineno, "PQREADY", "post-quantum primitive", "migration", "info",
                                        "Post-quantum algorithm already in use here.", line.strip()[:120]))
            for rule in RULES:
                if hybrid and rule.id in _SUPPRESSED_BY_HYBRID:
                    continue
                if rule.pattern.search(line):
                    findings.append(Finding(rel, lineno, rule.id, rule.algorithm, rule.usage, rule.risk,
                                            rule.recommendation, line.strip()[:120]))
    findings.sort(key=lambda f: (_RISK_ORDER[f.risk], f.file, f.line))
    return findings


def summarize(findings: list[Finding]) -> dict:
    by_risk = Counter(f.risk for f in findings)
    by_rule = Counter(f.rule for f in findings)
    files = {f.file for f in findings if f.risk != "info"}
    pq = by_risk.get("info", 0)
    vulnerable = sum(v for k, v in by_risk.items() if k != "info")
    return {
        "total_findings": len(findings),
        "by_risk": dict(by_risk),
        "by_rule": dict(by_rule),
        "files_affected": len(files),
        "pq_readiness": round(pq / (pq + vulnerable), 3) if (pq + vulnerable) else 1.0,
    }


def to_json(findings: list[Finding]) -> str:
    return json.dumps({"summary": summarize(findings), "findings": [asdict(f) for f in findings]}, indent=2)


def to_markdown(findings: list[Finding]) -> str:
    s = summarize(findings)
    lines = [
        "# Quantum-risk crypto inventory", "",
        f"- Findings: **{s['total_findings']}** in {s['files_affected']} file(s)",
        f"- By risk: {s['by_risk']}",
        f"- PQ readiness: {s['pq_readiness']:.0%}", "",
        "| Risk | File:line | Algorithm | Usage | Recommendation |", "|---|---|---|---|---|",
    ]
    for f in findings:
        lines.append(f"| {f.risk} | `{f.file}:{f.line}` | {f.algorithm} | {f.usage} | {f.recommendation} |")
    return "\n".join(lines) + "\n"
