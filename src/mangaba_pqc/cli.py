"""Command-line interface: ``mpqc``."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import bench, inventory, tls
from .agility import KEM_SUITES, SECTORS, SIGNATURE_PROFILES, recommend
from .encoding import b64d, b64e
from .envelope import Recipient, open_, seal
from .kem import HybridKEM
from .sign import CompositeSignature


def _write_key(path: Path, obj: dict, private: bool) -> None:
    path.write_text(json.dumps(obj, indent=2))
    if private:
        os.chmod(path, 0o600)


def _load(path: str) -> dict:
    return json.loads(Path(path).read_text())


def cmd_keygen(a: argparse.Namespace) -> None:
    out = Path(a.out)
    if a.kind == "kem":
        suite = KEM_SUITES[a.suite]
        kp = HybridKEM(suite.kem_level).generate()
        meta = {"type": "kem", "suite": a.suite, "alg": suite.name}
    else:
        cs = CompositeSignature(SIGNATURE_PROFILES[a.profile])
        kp = cs.generate()
        meta = {"type": "sig", "profile": a.profile, "alg": cs.name}
    _write_key(out.with_suffix(".pub.json"), {**meta, "public": b64e(kp.public)}, False)
    _write_key(out.with_suffix(".key.json"), {**meta, "secret": b64e(kp.secret)}, True)
    print(f"wrote {out.with_suffix('.pub.json')} and {out.with_suffix('.key.json')} ({meta['alg']})")


def cmd_seal(a: argparse.Namespace) -> None:
    recipients = []
    for spec in a.to:
        kid, path = spec.split("=", 1)
        recipients.append(Recipient(kid, b64d(_load(path)["public"])))
    blob = seal(Path(a.input).read_bytes(), recipients, a.suite, a.aad.encode())
    Path(a.output).write_bytes(blob)
    print(f"sealed {a.input} -> {a.output} for {[r.kid for r in recipients]}")


def cmd_open(a: argparse.Namespace) -> None:
    secret = b64d(_load(a.key)["secret"])
    Path(a.output).write_bytes(open_(Path(a.input).read_bytes(), a.kid, secret, a.aad.encode()))
    print(f"opened {a.input} -> {a.output}")


def cmd_sign(a: argparse.Namespace) -> None:
    key = _load(a.key)
    cs = CompositeSignature(SIGNATURE_PROFILES[key["profile"]])
    Path(a.output).write_bytes(cs.sign(b64d(key["secret"]), Path(a.input).read_bytes()))
    print(f"signed {a.input} with {cs.name} -> {a.output}")


def cmd_verify(a: argparse.Namespace) -> int:
    pub = _load(a.pub)
    cs = CompositeSignature(SIGNATURE_PROFILES[pub["profile"]])
    ok = cs.verify(b64d(pub["public"]), Path(a.input).read_bytes(), Path(a.sig).read_bytes())
    print("VALID" if ok else "INVALID")
    return 0 if ok else 1


def cmd_scan(a: argparse.Namespace) -> int:
    findings = inventory.scan(a.path)
    print(inventory.to_json(findings) if a.json else inventory.to_markdown(findings))
    return 1 if a.fail_on and any(f.risk == a.fail_on for f in findings) else 0


def cmd_bench(a: argparse.Namespace) -> None:
    result = bench.run(a.iterations)
    print(json.dumps(result, indent=2) if a.json else bench.to_markdown(result))


def cmd_tls(a: argparse.Namespace) -> int:
    r = tls.check(a.host, a.port)
    print(json.dumps(r.__dict__))
    return 0 if r.post_quantum else 2


def cmd_recommend(a: argparse.Namespace) -> None:
    sectors = [a.sector] if a.sector else sorted(SECTORS)
    for s in sectors:
        p = recommend(s)
        print(f"[{p.sector}] KEM: {KEM_SUITES[p.kem_suite].name} | signatures: {p.signature_profile} "
              f"({'+'.join(SIGNATURE_PROFILES[p.signature_profile])})\n  threat: {p.threats}\n  why: {p.rationale}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="mpqc", description="Hybrid post-quantum cryptography toolkit")
    sub = p.add_subparsers(dest="cmd", required=True)

    k = sub.add_parser("keygen", help="generate a KEM or signature key pair")
    k.add_argument("kind", choices=["kem", "sig"])
    k.add_argument("--suite", type=int, default=1, choices=sorted(KEM_SUITES))
    k.add_argument("--profile", default="general", choices=sorted(SIGNATURE_PROFILES))
    k.add_argument("--out", required=True)
    k.set_defaults(fn=cmd_keygen)

    s = sub.add_parser("seal", help="encrypt a file to one or more recipients")
    s.add_argument("--to", action="append", required=True, metavar="KID=PUBFILE")
    s.add_argument("--suite", type=int, default=1, choices=sorted(KEM_SUITES))
    s.add_argument("--aad", default="")
    s.add_argument("input")
    s.add_argument("output")
    s.set_defaults(fn=cmd_seal)

    o = sub.add_parser("open", help="decrypt an envelope")
    o.add_argument("--kid", required=True)
    o.add_argument("--key", required=True)
    o.add_argument("--aad", default="")
    o.add_argument("input")
    o.add_argument("output")
    o.set_defaults(fn=cmd_open)

    g = sub.add_parser("sign", help="composite-sign a file")
    g.add_argument("--key", required=True)
    g.add_argument("input")
    g.add_argument("output")
    g.set_defaults(fn=cmd_sign)

    v = sub.add_parser("verify", help="verify a composite signature")
    v.add_argument("--pub", required=True)
    v.add_argument("input")
    v.add_argument("sig")
    v.set_defaults(fn=cmd_verify)

    c = sub.add_parser("scan", help="inventory quantum-vulnerable crypto in a code base")
    c.add_argument("path")
    c.add_argument("--json", action="store_true")
    c.add_argument("--fail-on", choices=["critical", "high", "medium"])
    c.set_defaults(fn=cmd_scan)

    b = sub.add_parser("bench", help="benchmark suites and profiles")
    b.add_argument("--iterations", type=int, default=50)
    b.add_argument("--json", action="store_true")
    b.set_defaults(fn=cmd_bench)

    t = sub.add_parser("tls-check", help="does a server negotiate hybrid PQ TLS (X25519MLKEM768)?")
    t.add_argument("host")
    t.add_argument("--port", type=int, default=443)
    t.set_defaults(fn=cmd_tls)

    r = sub.add_parser("recommend", help="algorithm profile per market sector")
    r.add_argument("sector", nargs="?", choices=sorted(SECTORS))
    r.set_defaults(fn=cmd_recommend)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.fn(args) or 0


if __name__ == "__main__":
    sys.exit(main())
