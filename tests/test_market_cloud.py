"""Cloud / SaaS: KMS envelope encryption, rotation and crypto-shredding."""
import os

import pytest

from mangaba_pqc import DecryptionError
from mangaba_pqc.envelope import recipients_of
from mangaba_pqc.solutions.cloud import EnvelopeKMS, KeyRing


@pytest.fixture()
def kms():
    return EnvelopeKMS(KeyRing("tenant-42"))


def test_encrypt_decrypt_with_context(kms):
    blob = kms.encrypt(b"customer table", b"bucket=a/obj=1")
    assert kms.decrypt(blob, b"bucket=a/obj=1") == b"customer table"
    with pytest.raises(DecryptionError):
        kms.decrypt(blob, b"bucket=b/obj=1")


def test_rotation_rewraps_without_reencrypting(kms):
    data = os.urandom(1024 * 1024)
    blob = kms.encrypt(data)
    kms.ring.rotate()
    rotated = kms.rotate_object(blob)
    assert recipients_of(rotated) == ["tenant-42:v2"]
    assert rotated[-len(data):] == blob[-len(data):]  # ciphertext body untouched
    assert kms.decrypt(rotated) == data


def test_crypto_shredding(kms):
    old = kms.encrypt(b"to be shredded")
    kept = kms.encrypt(b"kept")
    kms.ring.rotate()
    kept = kms.rotate_object(kept)
    kms.ring.destroy(1)
    with pytest.raises(DecryptionError, match="destroyed"):
        kms.decrypt(old)
    assert kms.decrypt(kept) == b"kept"
    with pytest.raises(ValueError):
        kms.ring.destroy(kms.ring.current)


def test_tenant_isolation():
    a, b = EnvelopeKMS(KeyRing("tenant-a")), EnvelopeKMS(KeyRing("tenant-b"))
    with pytest.raises(DecryptionError):
        b.decrypt(a.encrypt(b"a-only"))
