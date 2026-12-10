"""mangaba-pqc: hybrid post-quantum cryptography for market applications.

Standards: FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA).
"""
from .agility import DEFAULT_POLICY, KEM_SUITES, SECTORS, SIGNATURE_PROFILES, Policy, recommend
from .envelope import Recipient, open_, recipients_of, rewrap, seal
from .errors import BackendUnavailable, DecryptionError, PolicyError, PQCError, VerificationError
from .kem import HybridKEM, KEMKeyPair
from .sign import CompositeSignature, SigKeyPair

__version__ = "0.1.0"

__all__ = [
    "BackendUnavailable", "CompositeSignature", "DEFAULT_POLICY", "DecryptionError", "HybridKEM",
    "KEMKeyPair", "KEM_SUITES", "PQCError", "Policy", "PolicyError", "Recipient", "SECTORS",
    "SIGNATURE_PROFILES", "SigKeyPair", "VerificationError", "open_", "recipients_of", "recommend",
    "rewrap", "seal",
]
