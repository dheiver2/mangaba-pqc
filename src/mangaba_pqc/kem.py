"""Hybrid key encapsulation: X25519 + ML-KEM (FIPS 203).

The shared secret stays secure as long as *either* X25519 (classical) or
ML-KEM (post-quantum) is unbroken. The combiner follows the X-Wing shape:
``SHA3-256(label || suite || ss_mlkem || ss_x25519 || ct_x25519 || pk_x25519)``.
ML-KEM is IND-CCA2 on its own, so its ciphertext is not hashed again.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric import mlkem, x25519

from .errors import DecryptionError

LABEL = b"mangaba-pqc/hybrid-kem/v1"
_X_LEN = 32
_SEED_LEN = 64

# level -> (private class, public class, public key bytes, ciphertext bytes)
_PARAMS = {
    768: (mlkem.MLKEM768PrivateKey, mlkem.MLKEM768PublicKey, 1184, 1088),
    1024: (mlkem.MLKEM1024PrivateKey, mlkem.MLKEM1024PublicKey, 1568, 1568),
}


@dataclass(frozen=True)
class KEMKeyPair:
    secret: bytes
    public: bytes


class HybridKEM:
    """X25519 + ML-KEM-768 (NIST level 3) or ML-KEM-1024 (level 5)."""

    def __init__(self, level: int = 768) -> None:
        if level not in _PARAMS:
            raise ValueError(f"unsupported ML-KEM level {level}; use 768 or 1024")
        self.level = level
        self._sk_cls, self._pk_cls, self._pk_pq_len, self._ct_pq_len = _PARAMS[level]
        self.name = f"X25519+ML-KEM-{level}"

    @property
    def public_key_size(self) -> int:
        return self._pk_pq_len + _X_LEN

    @property
    def secret_key_size(self) -> int:
        return _SEED_LEN + _X_LEN

    @property
    def ciphertext_size(self) -> int:
        return self._ct_pq_len + _X_LEN

    def generate(self) -> KEMKeyPair:
        pq = self._sk_cls.generate()
        ec = x25519.X25519PrivateKey.generate()
        return KEMKeyPair(
            secret=pq.private_bytes_raw() + ec.private_bytes_raw(),
            public=pq.public_key().public_bytes_raw() + ec.public_key().public_bytes_raw(),
        )

    def encapsulate(self, public: bytes) -> tuple[bytes, bytes]:
        """Return ``(shared_secret, ciphertext)`` for the holder of ``public``."""
        if len(public) != self.public_key_size:
            raise ValueError("wrong public key size for " + self.name)
        pk_pq = self._pk_cls.from_public_bytes(public[: self._pk_pq_len])
        pk_x = public[self._pk_pq_len:]
        ss_pq, ct_pq = pk_pq.encapsulate()
        eph = x25519.X25519PrivateKey.generate()
        ct_x = eph.public_key().public_bytes_raw()
        ss_x = eph.exchange(x25519.X25519PublicKey.from_public_bytes(pk_x))
        return self._combine(ss_pq, ss_x, ct_x, pk_x), ct_pq + ct_x

    def decapsulate(self, secret: bytes, ciphertext: bytes) -> bytes:
        if len(secret) != self.secret_key_size or len(ciphertext) != self.ciphertext_size:
            raise DecryptionError("wrong key or ciphertext size for " + self.name)
        try:
            sk_pq = self._sk_cls.from_seed_bytes(secret[:_SEED_LEN])
            sk_x = x25519.X25519PrivateKey.from_private_bytes(secret[_SEED_LEN:])
            ct_pq, ct_x = ciphertext[: self._ct_pq_len], ciphertext[self._ct_pq_len:]
            ss_pq = sk_pq.decapsulate(ct_pq)
            ss_x = sk_x.exchange(x25519.X25519PublicKey.from_public_bytes(ct_x))
        except ValueError as exc:  # malformed / low-order point
            raise DecryptionError("decapsulation failed") from exc
        return self._combine(ss_pq, ss_x, ct_x, sk_x.public_key().public_bytes_raw())

    def _combine(self, ss_pq: bytes, ss_x: bytes, ct_x: bytes, pk_x: bytes) -> bytes:
        return hashlib.sha3_256(LABEL + self.name.encode() + ss_pq + ss_x + ct_x + pk_x).digest()
