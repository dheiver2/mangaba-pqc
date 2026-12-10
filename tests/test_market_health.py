"""Health: patient records shared between patient, physician and hospital (LGPD)."""
import json

import pytest

from mangaba_pqc import DecryptionError, HybridKEM, Recipient
from mangaba_pqc.solutions.health import RecordVault

RECORD = {
    "record_id": "PRN-000123", "hospital": "Hospital Exemplo", "updated": "2026-12-10",
    "cpf": "000.000.000-00", "diagnosis": "J45.9 asthma", "medications": ["salbutamol"],
    "allergies": ["penicillin"], "notes": "follow-up in 30 days",
}


@pytest.fixture(scope="module")
def actors():
    kem = HybridKEM(1024)
    return {n: kem.generate() for n in ("patient", "dr-silva", "hospital", "clinic-b", "insurer")}


def recips(actors, *names):
    return [Recipient(n, actors[n].public) for n in names]


@pytest.fixture()
def protected(actors):
    return RecordVault().protect(RECORD, recips(actors, "patient", "dr-silva", "hospital"))


def test_each_authorised_party_reads(actors, protected):
    vault = RecordVault()
    for n in ("patient", "dr-silva", "hospital"):
        assert vault.reveal(protected, n, actors[n].secret) == RECORD


def test_sensitive_fields_never_in_clear(protected):
    dumped = json.dumps(protected)
    for value in ("000.000.000-00", "J45.9", "salbutamol", "penicillin", "follow-up"):
        assert value not in dumped
    assert protected["record_id"] == "PRN-000123"  # routing data stays usable


def test_unauthorised_insurer_cannot_read(actors, protected):
    with pytest.raises(DecryptionError):
        RecordVault().reveal(protected, "insurer", actors["insurer"].secret)


def test_blob_cannot_be_moved_to_another_patient(actors, protected):
    swapped = {**protected, "record_id": "PRN-999999"}
    with pytest.raises(DecryptionError):
        RecordVault().reveal(swapped, "patient", actors["patient"].secret)


def test_consent_share_and_revoke(actors, protected):
    vault = RecordVault()
    shared = vault.share(protected, "patient", actors["patient"].secret,
                         recips(actors, "patient", "clinic-b"))
    assert vault.readers(shared) == ["patient", "clinic-b"]
    assert vault.reveal(shared, "clinic-b", actors["clinic-b"].secret)["diagnosis"] == "J45.9 asthma"
    with pytest.raises(DecryptionError):
        vault.reveal(shared, "dr-silva", actors["dr-silva"].secret)


def test_uses_level5_suite(protected):
    from mangaba_pqc.envelope import suite_of
    from mangaba_pqc.encoding import b64d
    assert suite_of(b64d(protected["_protected"])) == 2
