"""IoT / automotive: secure boot and over-the-air updates."""
import os

import pytest

from mangaba_pqc import VerificationError
from mangaba_pqc.encoding import pack, unpack
from mangaba_pqc.solutions.iot import Device, FirmwareManifest, FirmwareSigner

IMAGE = os.urandom(256 * 1024)


@pytest.fixture()
def vendor(sig_keys):
    cs, kp = sig_keys["constrained"]
    return FirmwareSigner(kp.secret), kp.public


def release(vendor, version, image=IMAGE, model="sensor-x1"):
    signer, _ = vendor
    return signer.sign(FirmwareManifest.build(image, model, version))


def test_ota_update(vendor):
    dev = Device("sensor-x1", vendor[1], current_version=3)
    assert dev.install(IMAGE, release(vendor, 4)).version == 4 and dev.version == 4


def test_rollback_blocked(vendor):
    dev = Device("sensor-x1", vendor[1], current_version=5)
    for v in (5, 4):
        with pytest.raises(VerificationError, match="rollback"):
            dev.install(IMAGE, release(vendor, v))


def test_wrong_device_model(vendor):
    dev = Device("sensor-x1", vendor[1], current_version=1)
    with pytest.raises(VerificationError, match="another device"):
        dev.install(IMAGE, release(vendor, 2, model="camera-z9"))


def test_trojaned_image(vendor):
    dev = Device("sensor-x1", vendor[1], current_version=1)
    evil = IMAGE[:-4] + b"\xde\xad\xbe\xef"
    with pytest.raises(VerificationError, match="does not match"):
        dev.install(evil, release(vendor, 2))


def test_attacker_signed_firmware(vendor, sig_keys):
    cs, _ = sig_keys["constrained"]
    attacker = FirmwareSigner(cs.generate().secret)
    dev = Device("sensor-x1", vendor[1], current_version=1)
    with pytest.raises(VerificationError, match="signature"):
        dev.install(IMAGE, attacker.sign(FirmwareManifest.build(IMAGE, "sensor-x1", 9)))


def test_manifest_edited_after_signing(vendor):
    body, sig = unpack(release(vendor, 2))
    forged = pack(body.replace(b'"version":2', b'"version":99'), sig)
    dev = Device("sensor-x1", vendor[1], current_version=1)
    with pytest.raises(VerificationError):
        dev.install(IMAGE, forged)
    with pytest.raises(VerificationError, match="malformed"):
        dev.install(IMAGE, b"garbage")


def test_signature_budget_for_constrained_links(vendor):
    """Whole signed manifest must fit in 3 KiB (e.g. a few LoRa/CAN-FD frames batches)."""
    assert len(release(vendor, 2)) < 3 * 1024


def test_fleet_rollout(vendor):
    fleet = [Device("sensor-x1", vendor[1], current_version=1) for _ in range(100)]
    update = release(vendor, 2)
    assert all(d.install(IMAGE, update).version == 2 for d in fleet)
