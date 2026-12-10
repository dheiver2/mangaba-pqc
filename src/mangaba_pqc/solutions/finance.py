"""Finance: signed payment instructions with anti-replay (PIX/TED/SWIFT-style messages).

Threats: forged or replayed payment orders; harvest-now-decrypt-later of
transaction data. Profile: Ed25519+ML-DSA-65 signatures, X25519+ML-KEM-768 for
confidentiality of the payload when it leaves the institution.
"""
from __future__ import annotations

import os
import time
from collections import OrderedDict
from dataclasses import asdict, dataclass
from decimal import Decimal

from ..agility import SIGNATURE_PROFILES
from ..encoding import b64d, b64e, canonical_json
from ..errors import VerificationError
from ..sign import CompositeSignature


@dataclass(frozen=True)
class PaymentInstruction:
    payer: str
    payee: str
    amount_cents: int
    currency: str = "BRL"
    reference: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.amount_cents, int) or self.amount_cents <= 0:
            raise ValueError("amount_cents must be a positive integer")
        if len(self.currency) != 3 or not self.currency.isupper():
            raise ValueError("currency must be an ISO 4217 code")

    @property
    def amount(self) -> Decimal:
        return Decimal(self.amount_cents) / 100


class PaymentSigner:
    def __init__(self, signer_id: str, secret: bytes, profile: str = "general") -> None:
        self.signer_id, self._secret, self.profile = signer_id, secret, profile
        self._cs = CompositeSignature(SIGNATURE_PROFILES[profile])

    def sign(self, instruction: PaymentInstruction, now: float | None = None) -> dict:
        body = {
            **asdict(instruction),
            "signer": self.signer_id,
            "profile": self.profile,
            "ts": int(now if now is not None else time.time()),
            "nonce": os.urandom(16).hex(),
        }
        return {"body": body, "sig": b64e(self._cs.sign(self._secret, canonical_json(body)))}


class PaymentVerifier:
    """Verifies signature, freshness window and single use of each nonce."""

    def __init__(self, trusted: dict[str, tuple[bytes, str]], max_age: int = 300,
                 nonce_cache: int = 1_000_000) -> None:
        self._trusted = trusted
        self.max_age = max_age
        self._seen: OrderedDict[str, None] = OrderedDict()
        self._cap = nonce_cache

    def verify(self, message: dict, now: float | None = None) -> PaymentInstruction:
        try:
            body, sig = message["body"], b64d(message["sig"])
            public, profile = self._trusted[body["signer"]]
        except (KeyError, TypeError, ValueError) as exc:
            raise VerificationError("unknown signer or malformed message") from exc
        if body.get("profile") != profile:
            raise VerificationError("signature profile downgrade")
        cs = CompositeSignature(SIGNATURE_PROFILES[profile])
        if not cs.verify(public, canonical_json(body), sig):
            raise VerificationError("invalid signature")
        now = now if now is not None else time.time()
        if abs(now - body["ts"]) > self.max_age:
            raise VerificationError("stale or future-dated instruction")
        key = f"{body['signer']}:{body['nonce']}"
        if key in self._seen:
            raise VerificationError("replayed instruction")
        self._seen[key] = None
        if len(self._seen) > self._cap:
            self._seen.popitem(last=False)
        fields = {k: body[k] for k in ("payer", "payee", "amount_cents", "currency", "reference")}
        return PaymentInstruction(**fields)
