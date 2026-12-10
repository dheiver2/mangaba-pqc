"""Check whether a TLS endpoint negotiates the hybrid post-quantum group X25519MLKEM768."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass

HYBRID_GROUPS = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")
_CANDIDATES = ("/opt/homebrew/opt/openssl@3/bin/openssl", "/usr/local/opt/openssl@3/bin/openssl", "openssl")
_HOST = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,62})(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}))*$")


@dataclass(frozen=True)
class TLSResult:
    host: str
    port: int
    protocol: str | None
    group: str | None
    post_quantum: bool
    detail: str


def find_openssl() -> str | None:
    for c in _CANDIDATES:
        path = shutil.which(c) if "/" not in c else (c if os.path.exists(c) else None)
        if path:
            return path
    return None


def check(host: str, port: int = 443, openssl: str | None = None, timeout: float = 15.0) -> TLSResult:
    if not _HOST.match(host):
        raise ValueError("invalid host name")
    binary = openssl or find_openssl()
    if not binary:
        return TLSResult(host, port, None, None, False, "openssl >= 3.5 not found")
    cmd = [binary, "s_client", "-connect", f"{host}:{port}", "-servername", host,
           "-groups", ":".join(HYBRID_GROUPS + ("X25519",)), "-brief"]
    try:
        proc = subprocess.run(cmd, input=b"", capture_output=True, timeout=timeout)
        out = (proc.stdout + b"\n" + proc.stderr).decode(errors="ignore")
    except (subprocess.TimeoutExpired, OSError) as exc:
        return TLSResult(host, port, None, None, False, f"connection failed: {exc}")
    proto = re.search(r"Protocol version:\s*(\S+)", out)
    group = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", out) or re.search(r"(?:Server|Peer) Temp Key:\s*([^,\s]+)", out)
    g = group.group(1) if group else None
    return TLSResult(host, port, proto.group(1) if proto else None, g, g in HYBRID_GROUPS,
                     "ok" if proto else out.strip().splitlines()[-1] if out.strip() else "no output")
