import os
import random

import pytest

from mangaba_pqc import CompositeSignature, SIGNATURE_PROFILES
from mangaba_pqc.encoding import pack, unpack
from conftest import flip, requires_slh

MSG = b"transfer 1000.00 BRL to account 123"


@pytest.mark.parametrize("profile", ["general", "constrained", "pq-only"])
def test_roundtrip_and_message_tamper(sig_keys, profile):
    cs, kp = sig_keys[profile]
    sig = cs.sign(kp.secret, MSG)
    assert cs.verify(kp.public, MSG, sig)
    assert not cs.verify(kp.public, MSG + b"0", sig)


@pytest.mark.parametrize("component", [0, 1])
def test_breaking_any_single_component_invalidates(sig_keys, component):
    cs, kp = sig_keys["general"]
    parts = unpack(cs.sign(kp.secret, MSG))
    parts[component] = flip(parts[component], 3)
    assert not cs.verify(kp.public, MSG, pack(*parts))


def test_stripping_attack_rejected(sig_keys):
    """An attacker removes the classical half and presents the ML-DSA part alone."""
    cs, kp = sig_keys["general"]
    _, mldsa_sig = unpack(cs.sign(kp.secret, MSG))
    _, mldsa_pub = unpack(kp.public)
    pq_only = CompositeSignature(SIGNATURE_PROFILES["pq-only"])
    assert not pq_only.verify(pack(mldsa_pub), MSG, pack(mldsa_sig))


def test_cross_key_rejected(sig_keys):
    cs, kp = sig_keys["general"]
    other = cs.generate()
    assert not cs.verify(other.public, MSG, cs.sign(kp.secret, MSG))


def test_fuzzed_signatures_never_raise(sig_keys):
    cs, kp = sig_keys["constrained"]
    sig = cs.sign(kp.secret, MSG)
    rnd = random.Random(7)
    for _ in range(300):
        mutated = flip(sig, rnd.randrange(len(sig)), 1 << rnd.randrange(8))
        assert cs.verify(kp.public, MSG, mutated) is False
    for junk in (b"", b"\0" * 4, os.urandom(64), os.urandom(5000)):
        assert cs.verify(kp.public, MSG, junk) is False


def test_signatures_are_randomized(sig_keys):
    cs, kp = sig_keys["general"]
    assert cs.sign(kp.secret, MSG) != cs.sign(kp.secret, MSG)


@requires_slh
@pytest.mark.slow
def test_high_assurance_three_assumptions():
    cs = CompositeSignature(SIGNATURE_PROFILES["high-assurance"])
    kp = cs.generate()
    sig = cs.sign(kp.secret, MSG)
    assert cs.verify(kp.public, MSG, sig)
    parts = unpack(sig)
    parts[2] = flip(parts[2], 100)  # break only the hash-based component
    assert not cs.verify(kp.public, MSG, pack(*parts))
