"""Finance: payment orders (PIX/TED/SWIFT-like) under realistic attacks."""
import copy
import time

import pytest

from mangaba_pqc import VerificationError
from mangaba_pqc.solutions.finance import PaymentInstruction, PaymentSigner, PaymentVerifier

NOW = 1_800_000_000


@pytest.fixture()
def bank(sig_keys):
    cs, kp = sig_keys["general"]
    signer = PaymentSigner("bank-001", kp.secret, "general")
    verifier = PaymentVerifier({"bank-001": (kp.public, "general")}, max_age=300)
    return signer, verifier


def pix(amount=15_990, ref="NF-2026-0001"):
    return PaymentInstruction("BR11 1111 0000 1", "BR22 2222 0000 2", amount, "BRL", ref)


def test_valid_payment(bank):
    signer, verifier = bank
    got = verifier.verify(signer.sign(pix(), now=NOW), now=NOW + 5)
    assert got == pix() and str(got.amount) == "159.9"


def test_replay_is_blocked(bank):
    signer, verifier = bank
    msg = signer.sign(pix(), now=NOW)
    verifier.verify(msg, now=NOW)
    with pytest.raises(VerificationError, match="replay"):
        verifier.verify(copy.deepcopy(msg), now=NOW + 1)


@pytest.mark.parametrize("delta", [301, -301])
def test_stale_or_future_orders(bank, delta):
    signer, verifier = bank
    with pytest.raises(VerificationError, match="stale"):
        verifier.verify(signer.sign(pix(), now=NOW), now=NOW + delta)


@pytest.mark.parametrize("field,value", [("amount_cents", 15_990_00), ("payee", "BR99 attacker"),
                                         ("currency", "USD"), ("ts", NOW + 100), ("nonce", "00" * 16)])
def test_tampered_fields(bank, field, value):
    signer, verifier = bank
    msg = signer.sign(pix(), now=NOW)
    msg["body"][field] = value
    with pytest.raises(VerificationError, match="invalid signature"):
        verifier.verify(msg, now=NOW)


def test_profile_downgrade_attack(bank):
    """Attacker relabels the order as pq-only hoping for a weaker check."""
    signer, verifier = bank
    msg = signer.sign(pix(), now=NOW)
    msg["body"]["profile"] = "pq-only"
    with pytest.raises(VerificationError, match="downgrade"):
        verifier.verify(msg, now=NOW)


def test_unknown_signer_and_malformed(bank):
    signer, verifier = bank
    msg = signer.sign(pix(), now=NOW)
    msg["body"]["signer"] = "bank-666"
    with pytest.raises(VerificationError):
        verifier.verify(msg, now=NOW)
    for junk in ({}, {"body": {}}, {"body": {"signer": "bank-001"}, "sig": "!!"}, None):
        with pytest.raises(VerificationError):
            verifier.verify(junk, now=NOW)


@pytest.mark.parametrize("amount", [0, -1, 10.5])
def test_invalid_amounts(amount):
    with pytest.raises(ValueError):
        pix(amount)


def test_batch_throughput_and_unique_nonces(bank):
    """1 000 payment orders signed and verified; every order is unique."""
    signer, verifier = bank
    t = time.perf_counter()
    msgs = [signer.sign(pix(100 + i, f"lote-{i}"), now=NOW) for i in range(1000)]
    for m in msgs:
        verifier.verify(m, now=NOW)
    elapsed = time.perf_counter() - t
    assert len({m["body"]["nonce"] for m in msgs}) == 1000
    assert elapsed < 30, f"1000 orders took {elapsed:.1f}s"


def test_nonce_cache_is_bounded(sig_keys):
    cs, kp = sig_keys["general"]
    signer = PaymentSigner("b", kp.secret)
    v = PaymentVerifier({"b": (kp.public, "general")}, nonce_cache=10)
    for i in range(50):
        v.verify(signer.sign(pix(100 + i), now=NOW), now=NOW)
    assert len(v._seen) == 10
