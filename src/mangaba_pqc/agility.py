"""Crypto-agility: versioned suites, a lifecycle policy and sector profiles.

Every ciphertext carries a suite id. A policy decides which suites may be used
to *create* data (active) and which may still be *read* during a migration
(legacy). Retiring an algorithm is a policy change, not a code change.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .errors import PolicyError

ACTIVE, LEGACY, DISABLED = "active", "legacy", "disabled"


@dataclass(frozen=True)
class KEMSuite:
    id: int
    name: str
    kem_level: int
    nist_level: int


KEM_SUITES = {
    1: KEMSuite(1, "X25519+ML-KEM-768/HKDF-SHA256/AES-256-GCM", 768, 3),
    2: KEMSuite(2, "X25519+ML-KEM-1024/HKDF-SHA256/AES-256-GCM", 1024, 5),
}

SIGNATURE_PROFILES: dict[str, tuple[str, ...]] = {
    # ML-DSA for general-purpose signing (survey: default choice).
    "general": ("Ed25519", "ML-DSA-65"),
    # Smallest standardized lattice signature; FN-DSA (FIPS 206) slots in here once final.
    "constrained": ("Ed25519", "ML-DSA-44"),
    # Long-lived, high-assurance artefacts: two independent PQ assumptions (lattice + hash).
    "high-assurance": ("Ed25519", "ML-DSA-87", "SLH-DSA-SHAKE-128f"),
    # Pure post-quantum, for when classical components are no longer required.
    "pq-only": ("ML-DSA-65",),
}


@dataclass
class Policy:
    status: dict[int, str] = field(default_factory=lambda: {sid: ACTIVE for sid in KEM_SUITES})

    def require(self, suite_id: int, for_write: bool) -> KEMSuite:
        if suite_id not in KEM_SUITES:
            raise PolicyError(f"unknown suite {suite_id}")
        state = self.status.get(suite_id, DISABLED)
        if state == DISABLED or (for_write and state != ACTIVE):
            raise PolicyError(f"suite {suite_id} is {state} for {'write' if for_write else 'read'}")
        return KEM_SUITES[suite_id]

    def set(self, suite_id: int, state: str) -> None:
        if state not in (ACTIVE, LEGACY, DISABLED):
            raise ValueError(state)
        self.status[suite_id] = state


DEFAULT_POLICY = Policy()


@dataclass(frozen=True)
class SectorProfile:
    sector: str
    kem_suite: int
    signature_profile: str
    threats: str
    rationale: str


SECTORS = {
    "finance": SectorProfile(
        "finance", 1, "general",
        "Harvest-now-decrypt-later of transaction data; forged payment orders.",
        "High volume needs ML-KEM-768 speed; ML-DSA-65 signs payment instructions with anti-replay.",
    ),
    "health": SectorProfile(
        "health", 2, "general",
        "Medical records stay sensitive for decades (LGPD/HIPAA).",
        "Confidentiality lifetime > expected CRQC arrival, so use NIST level 5 (ML-KEM-1024).",
    ),
    "government": SectorProfile(
        "government", 2, "high-assurance",
        "Long-term validity of signed acts, identities and archives.",
        "Two independent PQ assumptions (lattice ML-DSA-87 + hash SLH-DSA) for decades-long validity.",
    ),
    "iot": SectorProfile(
        "iot", 1, "constrained",
        "Malicious firmware on devices that live 10-20 years in the field.",
        "Smallest standardized PQ signature (ML-DSA-44) with anti-rollback; FN-DSA when FIPS 206 is final.",
    ),
    "cloud": SectorProfile(
        "cloud", 1, "general",
        "Bulk exfiltration of stored data; key compromise.",
        "Envelope encryption: DEKs wrapped by hybrid KEM, cheap rotation by re-wrapping.",
    ),
    "telecom": SectorProfile(
        "telecom", 1, "general",
        "Recorded TLS/VPN traffic decrypted later.",
        "Hybrid TLS 1.3 key exchange X25519MLKEM768 (already deployed by major CDNs/browsers).",
    ),
}


def recommend(sector: str) -> SectorProfile:
    try:
        return SECTORS[sector]
    except KeyError:
        raise ValueError(f"unknown sector {sector!r}; choose from {sorted(SECTORS)}") from None
