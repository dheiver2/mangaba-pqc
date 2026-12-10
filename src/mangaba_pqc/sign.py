"""Composite (hybrid) signatures: Ed25519 + ML-DSA (FIPS 204) [+ SLH-DSA (FIPS 205)].

A composite signature is valid only if *every* component verifies. Each
component signs the same domain-separated message, which embeds the composite
suite name, so a component signature cannot be stripped out and replayed as a
standalone (or differently composed) signature.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

from .encoding import pack, unpack
from .errors import BackendUnavailable

DOMAIN = b"mangaba-pqc/composite-sig/v1"
CONTEXT = b"mangaba-pqc"


class SigAlgorithm(ABC):
    name: str

    @abstractmethod
    def generate(self) -> tuple[bytes, bytes]:
        """Return ``(secret, public)``."""

    @abstractmethod
    def sign(self, secret: bytes, message: bytes) -> bytes: ...

    @abstractmethod
    def verify(self, public: bytes, message: bytes, signature: bytes) -> bool: ...


class Ed25519Alg(SigAlgorithm):
    name = "Ed25519"

    def generate(self) -> tuple[bytes, bytes]:
        k = ed25519.Ed25519PrivateKey.generate()
        return k.private_bytes_raw(), k.public_key().public_bytes_raw()

    def sign(self, secret: bytes, message: bytes) -> bytes:
        return ed25519.Ed25519PrivateKey.from_private_bytes(secret).sign(message)

    def verify(self, public: bytes, message: bytes, signature: bytes) -> bool:
        try:
            ed25519.Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
            return True
        except (InvalidSignature, ValueError):
            return False


class MLDSAAlg(SigAlgorithm):
    _CLASSES = {
        44: (mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PublicKey),
        65: (mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey),
        87: (mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey),
    }

    def __init__(self, level: int) -> None:
        self._sk_cls, self._pk_cls = self._CLASSES[level]
        self.name = f"ML-DSA-{level}"

    def generate(self) -> tuple[bytes, bytes]:
        k = self._sk_cls.generate()
        return k.private_bytes_raw(), k.public_key().public_bytes_raw()

    def sign(self, secret: bytes, message: bytes) -> bytes:
        return self._sk_cls.from_seed_bytes(secret).sign(message, CONTEXT)

    def verify(self, public: bytes, message: bytes, signature: bytes) -> bool:
        try:
            self._pk_cls.from_public_bytes(public).verify(signature, message, CONTEXT)
            return True
        except (InvalidSignature, ValueError):
            return False


class SLHDSAAlg(SigAlgorithm):
    """Stateless hash-based signatures (FIPS 205) via the optional ``slh-dsa`` package."""

    def __init__(self, variant: str = "shake_128f") -> None:
        try:
            import slhdsa  # noqa: PLC0415
        except ImportError as exc:  # pragma: no cover - depends on env
            raise BackendUnavailable("install the 'slh' extra: pip install mangaba-pqc[slh]") from exc
        self._lib = slhdsa
        self._par = getattr(slhdsa, variant)
        hash_name, size = variant.split("_")
        self.name = f"SLH-DSA-{hash_name.upper()}-{size}"

    def generate(self) -> tuple[bytes, bytes]:
        kp = self._lib.KeyPair.gen(self._par)
        return kp.digest(), kp.pub.digest()

    def sign(self, secret: bytes, message: bytes) -> bytes:
        kp = self._lib.KeyPair.from_digest(secret, self._par)
        return kp.sign_pure(message, randomize=True, ctx=CONTEXT)

    def verify(self, public: bytes, message: bytes, signature: bytes) -> bool:
        try:
            pk = self._lib.PublicKey.from_digest(public, self._par)
            return bool(pk.verify_pure(message, signature, ctx=CONTEXT))
        except Exception:  # library raises several custom types on malformed input
            return False


def slh_available() -> bool:
    try:
        import slhdsa  # noqa: F401,PLC0415
        return True
    except ImportError:
        return False


def get_algorithm(name: str) -> SigAlgorithm:
    if name == "Ed25519":
        return Ed25519Alg()
    if name.startswith("ML-DSA-"):
        return MLDSAAlg(int(name.rsplit("-", 1)[1]))
    if name.startswith("SLH-DSA-"):
        _, _, hash_name, size = name.split("-")
        return SLHDSAAlg(f"{hash_name.lower()}_{size}")
    raise ValueError(f"unknown signature algorithm {name!r}")


@dataclass(frozen=True)
class SigKeyPair:
    secret: bytes
    public: bytes


class CompositeSignature:
    """All-must-verify composition of several signature algorithms."""

    def __init__(self, algorithms: Sequence[str]) -> None:
        if not algorithms:
            raise ValueError("at least one algorithm is required")
        self.algorithms = [get_algorithm(n) for n in algorithms]
        self.name = "+".join(a.name for a in self.algorithms)

    def generate(self) -> SigKeyPair:
        pairs = [a.generate() for a in self.algorithms]
        return SigKeyPair(secret=pack(*(s for s, _ in pairs)), public=pack(*(p for _, p in pairs)))

    def _bound(self, message: bytes) -> bytes:
        return pack(DOMAIN, self.name.encode(), message)

    def sign(self, secret: bytes, message: bytes) -> bytes:
        secrets = unpack(secret, len(self.algorithms))
        m = self._bound(message)
        return pack(*(a.sign(s, m) for a, s in zip(self.algorithms, secrets)))

    def verify(self, public: bytes, message: bytes, signature: bytes) -> bool:
        try:
            publics = unpack(public, len(self.algorithms))
            sigs = unpack(signature, len(self.algorithms))
        except ValueError:
            return False
        m = self._bound(message)
        # Evaluate every component (no short-circuit) so timing does not reveal which failed.
        results = [a.verify(p, m, s) for a, p, s in zip(self.algorithms, publics, sigs)]
        return all(results)
