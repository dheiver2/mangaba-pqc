"""Exception hierarchy for mangaba-pqc."""


class PQCError(Exception):
    """Base class for every error raised by this package."""


class DecryptionError(PQCError):
    """Ciphertext could not be opened (wrong key, tampering, unknown recipient)."""


class VerificationError(PQCError):
    """A signature, manifest or message failed verification."""


class PolicyError(PQCError):
    """The requested algorithm suite is not allowed by the active policy."""


class BackendUnavailable(PQCError):
    """An optional backend (e.g. SLH-DSA) is not installed."""
