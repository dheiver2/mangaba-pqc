"""Government / legal: long-term document signatures (acts, contracts, diplomas, IDs).

Profile ``high-assurance`` = Ed25519 + ML-DSA-87 + SLH-DSA: the signature
survives the break of any single assumption (elliptic curves, lattices or
hash-based), which matters for documents that must stay valid for decades.
Falls back to ``general`` only when explicitly requested.
"""
from __future__ import annotations

import hashlib
import time

from ..agility import SIGNATURE_PROFILES
from ..encoding import b64d, b64e, canonical_json
from ..sign import CompositeSignature


class DocumentSigner:
    def __init__(self, signer_id: str, secret: bytes, profile: str = "high-assurance") -> None:
        self.signer_id, self._secret, self.profile = signer_id, secret, profile
        self._cs = CompositeSignature(SIGNATURE_PROFILES[profile])

    def sign(self, document: bytes, purpose: str, now: float | None = None) -> dict:
        manifest = {
            "doc_sha3_512": hashlib.sha3_512(document).hexdigest(),
            "size": len(document),
            "signer": self.signer_id,
            "purpose": purpose,
            "profile": self.profile,
            "algorithms": self._cs.name,
            "ts": int(now if now is not None else time.time()),
        }
        return {"manifest": manifest, "sig": b64e(self._cs.sign(self._secret, canonical_json(manifest)))}


def verify_document(document: bytes, signed: dict, public: bytes, expected_profile: str | None = None) -> bool:
    try:
        m = signed["manifest"]
        if expected_profile and m["profile"] != expected_profile:
            return False
        cs = CompositeSignature(SIGNATURE_PROFILES[m["profile"]])
        if m["algorithms"] != cs.name:
            return False
        if m["doc_sha3_512"] != hashlib.sha3_512(document).hexdigest() or m["size"] != len(document):
            return False
        return cs.verify(public, canonical_json(m), b64d(signed["sig"]))
    except (KeyError, TypeError, ValueError):
        return False
