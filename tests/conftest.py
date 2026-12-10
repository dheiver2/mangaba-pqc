import pytest

from mangaba_pqc import CompositeSignature, HybridKEM, SIGNATURE_PROFILES
from mangaba_pqc.sign import slh_available

requires_slh = pytest.mark.skipif(not slh_available(), reason="slh-dsa not installed")


@pytest.fixture(scope="session")
def kem768():
    return HybridKEM(768)


@pytest.fixture(scope="session")
def kem1024():
    return HybridKEM(1024)


@pytest.fixture(scope="session")
def sig_keys():
    """One key pair per fast profile (SLH-DSA profiles are generated in their own tests)."""
    out = {}
    for profile in ("general", "constrained", "pq-only"):
        cs = CompositeSignature(SIGNATURE_PROFILES[profile])
        out[profile] = (cs, cs.generate())
    return out


def flip(data: bytes, index: int, mask: int = 0x01) -> bytes:
    b = bytearray(data)
    b[index] ^= mask
    return bytes(b)
