"""Multi-recipient hybrid envelope encryption.

Layout (all length-prefixed via :mod:`encoding`)::

    blob   = pack(header, body)
    header = pack(MAGIC, suite_id, pack(entry*))
    entry  = pack(kid, kem_ciphertext, nonce || AESGCM(KEK, DEK, aad=kid||suite))
    body   = nonce || AESGCM(DEK, plaintext, aad=pack(MAGIC, suite_id, user_aad))

KEK = HKDF-SHA256(hybrid shared secret, info=label||suite||kid). The body is
bound to the suite and user AAD but *not* to the recipient list, which lets a
key holder re-wrap the DEK for new keys (rotation, sharing) without
re-encrypting the payload.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Iterable, Sequence

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .agility import DEFAULT_POLICY, Policy
from .encoding import pack, unpack
from .errors import DecryptionError
from .kem import HybridKEM

MAGIC = b"MPQE1"
_KEK_INFO = b"mangaba-pqc/kek/v1"


@dataclass(frozen=True)
class Recipient:
    kid: str
    public: bytes


def _kek(shared: bytes, suite_id: int, kid: bytes) -> bytes:
    return HKDF(hashes.SHA256(), 32, None, _KEK_INFO + bytes([suite_id]) + kid).derive(shared)


def _wrap(kem: HybridKEM, suite_id: int, dek: bytes, recipients: Iterable[Recipient]) -> list[bytes]:
    entries, seen = [], set()
    for r in recipients:
        kid = r.kid.encode()
        if kid in seen:
            raise ValueError(f"duplicate recipient {r.kid!r}")
        seen.add(kid)
        shared, ct = kem.encapsulate(r.public)
        nonce = os.urandom(12)
        wrapped = AESGCM(_kek(shared, suite_id, kid)).encrypt(nonce, dek, kid + bytes([suite_id]))
        entries.append(pack(kid, ct, nonce + wrapped))
    if not entries:
        raise ValueError("at least one recipient is required")
    return entries


def seal(plaintext: bytes, recipients: Sequence[Recipient], suite_id: int = 1,
         aad: bytes = b"", policy: Policy = DEFAULT_POLICY) -> bytes:
    suite = policy.require(suite_id, for_write=True)
    kem = HybridKEM(suite.kem_level)
    dek = os.urandom(32)
    header = pack(MAGIC, bytes([suite_id]), pack(*_wrap(kem, suite_id, dek, recipients)))
    nonce = os.urandom(12)
    body = nonce + AESGCM(dek).encrypt(nonce, plaintext, pack(MAGIC, bytes([suite_id]), aad))
    return pack(header, body)


def _parse(blob: bytes) -> tuple[int, list[list[bytes]], bytes]:
    try:
        header, body = unpack(blob, 2)
        magic, sid, entries = unpack(header, 3)
        parsed = [unpack(e, 3) for e in unpack(entries)]
    except ValueError as exc:
        raise DecryptionError("malformed envelope") from exc
    if magic != MAGIC or len(sid) != 1:
        raise DecryptionError("not a mangaba-pqc envelope")
    return sid[0], parsed, body


def recipients_of(blob: bytes) -> list[str]:
    return [kid.decode() for kid, _, _ in _parse(blob)[1]]


def suite_of(blob: bytes) -> int:
    return _parse(blob)[0]


def _unwrap_dek(blob: bytes, kid: str, secret: bytes, policy: Policy) -> tuple[int, bytes, bytes]:
    suite_id, entries, body = _parse(blob)
    suite = policy.require(suite_id, for_write=False)
    kem = HybridKEM(suite.kem_level)
    kid_b = kid.encode()
    for e_kid, ct, wrapped in entries:
        if e_kid != kid_b:
            continue
        shared = kem.decapsulate(secret, ct)
        try:
            dek = AESGCM(_kek(shared, suite_id, kid_b)).decrypt(wrapped[:12], wrapped[12:], kid_b + bytes([suite_id]))
        except InvalidTag as exc:
            raise DecryptionError("wrong key for recipient " + kid) from exc
        return suite_id, dek, body
    raise DecryptionError(f"recipient {kid!r} not found")


def open_(blob: bytes, kid: str, secret: bytes, aad: bytes = b"",
          policy: Policy = DEFAULT_POLICY) -> bytes:
    suite_id, dek, body = _unwrap_dek(blob, kid, secret, policy)
    try:
        return AESGCM(dek).decrypt(body[:12], body[12:], pack(MAGIC, bytes([suite_id]), aad))
    except InvalidTag as exc:
        raise DecryptionError("payload authentication failed") from exc


def rewrap(blob: bytes, kid: str, secret: bytes, recipients: Sequence[Recipient],
           policy: Policy = DEFAULT_POLICY) -> bytes:
    """Replace the recipient list without touching the encrypted payload.

    The suite stays the same (the body is bound to it); to move to a new suite,
    decrypt and :func:`seal` again.
    """
    suite_id, dek, body = _unwrap_dek(blob, kid, secret, policy)
    suite = policy.require(suite_id, for_write=True)
    header = pack(MAGIC, bytes([suite_id]), pack(*_wrap(HybridKEM(suite.kem_level), suite_id, dek, recipients)))
    return pack(header, body)
