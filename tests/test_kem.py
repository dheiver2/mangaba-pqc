import os

import pytest

from mangaba_pqc import DecryptionError, HybridKEM
from conftest import flip


@pytest.mark.parametrize("level,pk,ct", [(768, 1216, 1120), (1024, 1600, 1600)])
def test_sizes_and_roundtrip(level, pk, ct):
    kem = HybridKEM(level)
    kp = kem.generate()
    assert len(kp.public) == pk == kem.public_key_size
    ss, c = kem.encapsulate(kp.public)
    assert len(c) == ct == kem.ciphertext_size and len(ss) == 32
    assert kem.decapsulate(kp.secret, c) == ss


def test_many_roundtrips_are_unique(kem768):
    kp = kem768.generate()
    secrets = set()
    for _ in range(200):
        ss, c = kem768.encapsulate(kp.public)
        assert kem768.decapsulate(kp.secret, c) == ss
        secrets.add(ss)
    assert len(secrets) == 200


@pytest.mark.parametrize("where", ["mlkem", "x25519"])
def test_tampering_either_half_changes_secret(kem768, where):
    """Hybrid property: the derived key depends on both components."""
    kp = kem768.generate()
    ss, c = kem768.encapsulate(kp.public)
    idx = 10 if where == "mlkem" else kem768.ciphertext_size - 5
    try:
        assert kem768.decapsulate(kp.secret, flip(c, idx)) != ss
    except DecryptionError:
        pass  # X25519 may reject an invalid point outright


def test_wrong_secret_key_gives_different_secret(kem768):
    a, b = kem768.generate(), kem768.generate()
    ss, c = kem768.encapsulate(a.public)
    assert kem768.decapsulate(b.secret, c) != ss


def test_size_validation(kem768):
    kp = kem768.generate()
    with pytest.raises(ValueError):
        kem768.encapsulate(kp.public[:-1])
    with pytest.raises(DecryptionError):
        kem768.decapsulate(kp.secret, os.urandom(10))


def test_levels_are_domain_separated():
    assert HybridKEM(768).name != HybridKEM(1024).name
    with pytest.raises(ValueError):
        HybridKEM(512)
