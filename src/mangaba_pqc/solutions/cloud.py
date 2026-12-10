"""Cloud / SaaS: KMS-style envelope encryption with key rotation by re-wrapping.

Each object is encrypted once with a random DEK; the DEK is wrapped to the
current key-encryption key (hybrid KEM). Rotation re-wraps the DEK to the new
key version without re-encrypting the payload - O(header), not O(data).
"""
from __future__ import annotations

from ..agility import DEFAULT_POLICY, KEM_SUITES, Policy
from ..envelope import Recipient, open_, recipients_of, rewrap, seal
from ..errors import DecryptionError
from ..kem import HybridKEM, KEMKeyPair


class KeyRing:
    def __init__(self, name: str, suite_id: int = 1) -> None:
        self.name, self.suite_id = name, suite_id
        self._kem = HybridKEM(KEM_SUITES[suite_id].kem_level)
        self._versions: dict[int, KEMKeyPair] = {}
        self.current = 0
        self.rotate()

    def rotate(self) -> int:
        self.current += 1
        self._versions[self.current] = self._kem.generate()
        return self.current

    def destroy(self, version: int) -> None:
        """Crypto-shredding: data still wrapped only to this version becomes unrecoverable."""
        if version == self.current:
            raise ValueError("cannot destroy the current version")
        self._versions.pop(version, None)

    def kid(self, version: int) -> str:
        return f"{self.name}:v{version}"

    def recipient(self, version: int | None = None) -> Recipient:
        v = version or self.current
        return Recipient(self.kid(v), self._versions[v].public)

    def secret_for(self, kid: str) -> bytes:
        name, _, version = kid.rpartition(":v")
        if name != self.name or not version.isdigit():
            raise DecryptionError(f"object belongs to key ring {name!r}, not {self.name!r}")
        v = int(version)
        if v not in self._versions:
            raise DecryptionError(f"key version {v} destroyed")
        return self._versions[v].secret


class EnvelopeKMS:
    def __init__(self, ring: KeyRing, policy: Policy = DEFAULT_POLICY) -> None:
        self.ring, self.policy = ring, policy

    def encrypt(self, data: bytes, context: bytes = b"") -> bytes:
        return seal(data, [self.ring.recipient()], self.ring.suite_id, context, self.policy)

    def decrypt(self, blob: bytes, context: bytes = b"") -> bytes:
        kid = recipients_of(blob)[0]
        return open_(blob, kid, self.ring.secret_for(kid), context, self.policy)

    def rotate_object(self, blob: bytes) -> bytes:
        kid = recipients_of(blob)[0]
        return rewrap(blob, kid, self.ring.secret_for(kid), [self.ring.recipient()], self.policy)
