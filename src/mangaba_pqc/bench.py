"""Micro-benchmarks: latency and wire sizes of every suite and signature profile."""
from __future__ import annotations

import statistics
import time
from typing import Callable

from .agility import KEM_SUITES, SIGNATURE_PROFILES
from .envelope import Recipient, open_, seal
from .kem import HybridKEM
from .sign import CompositeSignature, slh_available


def _time(fn: Callable[[], object], n: int) -> float:
    samples = []
    for _ in range(n):
        t = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - t) * 1000)
    return round(statistics.median(samples), 3)


def run(iterations: int = 50, payload: int = 4096) -> dict:
    rows = []
    for level in (768, 1024):
        kem = HybridKEM(level)
        kp = kem.generate()
        ss, ct = kem.encapsulate(kp.public)
        rows.append({
            "kind": "kem", "name": kem.name,
            "keygen_ms": _time(kem.generate, iterations),
            "op1_ms": _time(lambda: kem.encapsulate(kp.public), iterations),
            "op2_ms": _time(lambda: kem.decapsulate(kp.secret, ct), iterations),
            "public_key_bytes": len(kp.public), "output_bytes": len(ct),
        })
    data = b"\0" * payload
    for sid, suite in KEM_SUITES.items():
        kp = HybridKEM(suite.kem_level).generate()
        r = [Recipient("r", kp.public)]
        blob = seal(data, r, sid)
        rows.append({
            "kind": "envelope", "name": suite.name, "keygen_ms": None,
            "op1_ms": _time(lambda: seal(data, r, sid), iterations),
            "op2_ms": _time(lambda: open_(blob, "r", kp.secret), iterations),
            "public_key_bytes": len(kp.public), "output_bytes": len(blob) - payload,
        })
    msg = b"m" * 256
    for profile, algs in SIGNATURE_PROFILES.items():
        if any(a.startswith("SLH") for a in algs) and not slh_available():
            continue
        n = max(3, iterations // 10) if any(a.startswith("SLH") for a in algs) else iterations
        cs = CompositeSignature(algs)
        kp = cs.generate()
        sig = cs.sign(kp.secret, msg)
        rows.append({
            "kind": "signature", "name": f"{profile}: {cs.name}",
            "keygen_ms": _time(cs.generate, n),
            "op1_ms": _time(lambda: cs.sign(kp.secret, msg), n),
            "op2_ms": _time(lambda: cs.verify(kp.public, msg, sig), n),
            "public_key_bytes": len(kp.public), "output_bytes": len(sig),
        })
    return {"iterations": iterations, "payload_bytes": payload, "rows": rows}


def to_markdown(result: dict) -> str:
    head = ("| Kind | Scheme | Keygen ms | Encap/Seal/Sign ms | Decap/Open/Verify ms | Public key B | Ciphertext/overhead/signature B |\n"
            "|---|---|---|---|---|---|---|\n")
    body = "".join(
        f"| {r['kind']} | {r['name']} | {r['keygen_ms'] if r['keygen_ms'] is not None else '-'} | {r['op1_ms']} | "
        f"{r['op2_ms']} | {r['public_key_bytes']} | {r['output_bytes']} |\n" for r in result["rows"])
    return head + body
