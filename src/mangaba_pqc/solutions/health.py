"""Health: field-level encryption of patient records (LGPD/HIPAA).

Identifiers needed for routing stay in clear; clinical fields are sealed to
every authorised party (patient, physician, hospital) with ML-KEM-1024, since
medical data must stay confidential for decades. The clear part is bound as
AAD, so a sealed blob cannot be moved to another patient's record.
"""
from __future__ import annotations

import json
from typing import Sequence

from ..agility import DEFAULT_POLICY, Policy
from ..encoding import b64d, b64e, canonical_json
from ..envelope import Recipient, open_, recipients_of, rewrap, seal

SENSITIVE_DEFAULT = ("cpf", "diagnosis", "medications", "allergies", "exams", "notes")


class RecordVault:
    def __init__(self, suite_id: int = 2, sensitive: Sequence[str] = SENSITIVE_DEFAULT,
                 policy: Policy = DEFAULT_POLICY) -> None:
        self.suite_id, self.sensitive, self.policy = suite_id, tuple(sensitive), policy

    def protect(self, record: dict, recipients: Sequence[Recipient]) -> dict:
        clear = {k: v for k, v in record.items() if k not in self.sensitive}
        secret = {k: v for k, v in record.items() if k in self.sensitive}
        blob = seal(canonical_json(secret), recipients, self.suite_id, canonical_json(clear), self.policy)
        return {**clear, "_protected": b64e(blob)}

    @staticmethod
    def _split(protected: dict) -> tuple[dict, bytes]:
        clear = {k: v for k, v in protected.items() if k != "_protected"}
        return clear, b64d(protected["_protected"])

    def reveal(self, protected: dict, kid: str, secret: bytes) -> dict:
        clear, blob = self._split(protected)
        data = open_(blob, kid, secret, canonical_json(clear), self.policy)
        return {**clear, **json.loads(data)}

    def readers(self, protected: dict) -> list[str]:
        return recipients_of(self._split(protected)[1])

    def share(self, protected: dict, kid: str, secret: bytes, recipients: Sequence[Recipient]) -> dict:
        """Grant/revoke access (e.g. patient consents to a new clinic) without re-encrypting data."""
        clear, blob = self._split(protected)
        return {**clear, "_protected": b64e(rewrap(blob, kid, secret, recipients, self.policy))}
