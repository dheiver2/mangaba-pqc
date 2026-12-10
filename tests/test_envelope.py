import os
import random

import pytest

from mangaba_pqc import (DecryptionError, HybridKEM, Policy, PolicyError, PQCError, Recipient, open_,
                         recipients_of, rewrap, seal)
from mangaba_pqc.agility import DISABLED, LEGACY
from mangaba_pqc.encoding import unpack
from conftest import flip


@pytest.fixture(scope="module")
def parties():
    kem = HybridKEM(768)
    return {name: kem.generate() for name in ("alice", "bob", "carol", "mallory")}


def _r(parties, *names):
    return [Recipient(n, parties[n].public) for n in names]


def test_multi_recipient(parties):
    blob = seal(b"secret", _r(parties, "alice", "bob", "carol"), aad=b"ctx")
    assert recipients_of(blob) == ["alice", "bob", "carol"]
    for n in ("alice", "bob", "carol"):
        assert open_(blob, n, parties[n].secret, b"ctx") == b"secret"


def test_outsider_and_wrong_key(parties):
    blob = seal(b"secret", _r(parties, "alice"))
    with pytest.raises(DecryptionError):
        open_(blob, "mallory", parties["mallory"].secret)
    with pytest.raises(DecryptionError):
        open_(blob, "alice", parties["mallory"].secret)  # impersonating alice's kid


def test_aad_mismatch(parties):
    blob = seal(b"secret", _r(parties, "alice"), aad=b"patient-1")
    with pytest.raises(DecryptionError):
        open_(blob, "alice", parties["alice"].secret, b"patient-2")


def test_every_tampering_is_detected(parties):
    """Flip bits across the whole envelope: only DecryptionError may surface."""
    blob = seal(os.urandom(512), _r(parties, "alice"))
    rnd = random.Random(42)
    positions = sorted(set(rnd.randrange(len(blob)) for _ in range(250)) | {0, 5, len(blob) - 1})
    for pos in positions:
        with pytest.raises(PQCError):  # DecryptionError, or PolicyError if the suite byte flips
            open_(flip(blob, pos), "alice", parties["alice"].secret)


def test_truncation_and_garbage(parties):
    blob = seal(b"x", _r(parties, "alice"))
    for bad in (blob[:-1], blob[:20], b"", os.urandom(300), blob + b"\0"):
        with pytest.raises(PQCError):
            open_(bad, "alice", parties["alice"].secret)


def test_large_payload(parties):
    data = os.urandom(5 * 1024 * 1024)
    assert open_(seal(data, _r(parties, "bob")), "bob", parties["bob"].secret) == data


def test_duplicate_recipient_rejected(parties):
    with pytest.raises(ValueError):
        seal(b"x", _r(parties, "alice", "alice"))


def test_rewrap_grants_and_revokes_without_touching_payload(parties):
    blob = seal(b"contract", _r(parties, "alice", "bob"))
    new = rewrap(blob, "alice", parties["alice"].secret, _r(parties, "alice", "carol"))
    assert recipients_of(new) == ["alice", "carol"]
    assert open_(new, "carol", parties["carol"].secret) == b"contract"
    with pytest.raises(DecryptionError):
        open_(new, "bob", parties["bob"].secret)
    assert unpack(blob, 2)[1] == unpack(new, 2)[1]  # encrypted body unchanged


def test_crypto_agility_migration():
    """Suite 1 is retired to legacy: existing data stays readable, new data must use suite 2."""
    policy = Policy()
    k1, k2 = HybridKEM(768).generate(), HybridKEM(1024).generate()
    old = seal(b"archive", [Recipient("a", k1.public)], suite_id=1, policy=policy)
    policy.set(1, LEGACY)
    with pytest.raises(PolicyError):
        seal(b"new", [Recipient("a", k1.public)], suite_id=1, policy=policy)
    plain = open_(old, "a", k1.secret, policy=policy)
    migrated = seal(plain, [Recipient("a", k2.public)], suite_id=2, policy=policy)
    assert open_(migrated, "a", k2.secret, policy=policy) == b"archive"
    policy.set(1, DISABLED)
    with pytest.raises(PolicyError):
        open_(old, "a", k1.secret, policy=policy)


def test_unknown_suite():
    with pytest.raises(PolicyError):
        seal(b"x", [], suite_id=99)
