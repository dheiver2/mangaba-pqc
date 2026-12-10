"""Government / legal: long-lived signed documents."""
import pytest

from mangaba_pqc import CompositeSignature, SIGNATURE_PROFILES
from mangaba_pqc.solutions.government import DocumentSigner, verify_document
from conftest import requires_slh

DOC = b"%PDF-1.7 Decree 123/2026 ... " + bytes(range(256)) * 40


@pytest.fixture(scope="module")
def general_signer():
    cs = CompositeSignature(SIGNATURE_PROFILES["general"])
    kp = cs.generate()
    return DocumentSigner("registry-al", kp.secret, "general"), kp.public


def test_sign_and_verify(general_signer):
    signer, pub = general_signer
    signed = signer.sign(DOC, "publication", now=1_800_000_000)
    assert verify_document(DOC, signed, pub)
    assert signed["manifest"]["algorithms"] == "Ed25519+ML-DSA-65"


def test_altered_document_fails(general_signer):
    signer, pub = general_signer
    signed = signer.sign(DOC, "publication")
    assert not verify_document(DOC[:-1] + b"X", signed, pub)
    assert not verify_document(DOC + b" ", signed, pub)


@pytest.mark.parametrize("field,value", [("purpose", "revocation"), ("signer", "other"), ("ts", 1)])
def test_manifest_tamper(general_signer, field, value):
    signer, pub = general_signer
    signed = signer.sign(DOC, "publication")
    signed["manifest"][field] = value
    assert not verify_document(DOC, signed, pub)


def test_policy_requires_high_assurance(general_signer):
    signer, pub = general_signer
    assert not verify_document(DOC, signer.sign(DOC, "x"), pub, expected_profile="high-assurance")


def test_malformed_input_is_false(general_signer):
    _, pub = general_signer
    for junk in ({}, {"manifest": {}}, {"manifest": {"profile": "nope"}, "sig": ""}):
        assert verify_document(DOC, junk, pub) is False


@requires_slh
@pytest.mark.slow
def test_high_assurance_document():
    cs = CompositeSignature(SIGNATURE_PROFILES["high-assurance"])
    kp = cs.generate()
    signed = DocumentSigner("notary", kp.secret).sign(DOC, "deed")
    assert verify_document(DOC, signed, kp.public, expected_profile="high-assurance")
    assert not verify_document(DOC + b"!", signed, kp.public)
