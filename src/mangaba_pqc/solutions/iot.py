"""IoT / embedded / automotive: signed firmware updates with anti-rollback.

Devices live 10-20 years, so a firmware-signing key must resist a future
quantum attacker. Profile ``constrained`` (Ed25519 + ML-DSA-44) keeps the
signature the smallest among the standardised lattice schemes.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass

from ..agility import SIGNATURE_PROFILES
from ..encoding import canonical_json, pack, unpack
from ..errors import VerificationError
from ..sign import CompositeSignature


@dataclass(frozen=True)
class FirmwareManifest:
    device_model: str
    version: int
    sha3_256: str
    size: int

    @classmethod
    def build(cls, image: bytes, device_model: str, version: int) -> "FirmwareManifest":
        return cls(device_model, version, hashlib.sha3_256(image).hexdigest(), len(image))


class FirmwareSigner:
    def __init__(self, secret: bytes, profile: str = "constrained") -> None:
        self._secret = secret
        self._cs = CompositeSignature(SIGNATURE_PROFILES[profile])

    def sign(self, manifest: FirmwareManifest) -> bytes:
        body = canonical_json(asdict(manifest))
        return pack(body, self._cs.sign(self._secret, body))


class Device:
    """Model of the verifier that runs in the bootloader."""

    def __init__(self, model: str, vendor_public: bytes, current_version: int, profile: str = "constrained") -> None:
        self.model, self._pub, self.version = model, vendor_public, current_version
        self._cs = CompositeSignature(SIGNATURE_PROFILES[profile])

    def install(self, image: bytes, signed_manifest: bytes) -> FirmwareManifest:
        try:
            body, sig = unpack(signed_manifest, 2)
        except ValueError as exc:
            raise VerificationError("malformed manifest") from exc
        if not self._cs.verify(self._pub, body, sig):
            raise VerificationError("bad vendor signature")
        m = FirmwareManifest(**json.loads(body))
        if m.device_model != self.model:
            raise VerificationError("firmware built for another device")
        if m.version <= self.version:
            raise VerificationError("rollback attempt")
        if len(image) != m.size or hashlib.sha3_256(image).hexdigest() != m.sha3_256:
            raise VerificationError("image does not match manifest")
        self.version = m.version
        return m
