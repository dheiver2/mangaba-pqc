"""Five-minute tour: one call per market solution."""
from mangaba_pqc import CompositeSignature, HybridKEM, Recipient, SIGNATURE_PROFILES
from mangaba_pqc.solutions.cloud import EnvelopeKMS, KeyRing
from mangaba_pqc.solutions.finance import PaymentInstruction, PaymentSigner, PaymentVerifier
from mangaba_pqc.solutions.health import RecordVault
from mangaba_pqc.solutions.iot import Device, FirmwareManifest, FirmwareSigner

# Finance - signed, replay-proof payment order
cs = CompositeSignature(SIGNATURE_PROFILES["general"])
bank = cs.generate()
order = PaymentSigner("bank-001", bank.secret).sign(PaymentInstruction("acct-1", "acct-2", 15_990))
print("finance:", PaymentVerifier({"bank-001": (bank.public, "general")}).verify(order))

# Health - record sealed to patient and physician (ML-KEM-1024)
kem = HybridKEM(1024)
patient, doctor = kem.generate(), kem.generate()
vault = RecordVault()
rec = vault.protect({"record_id": "PRN-1", "diagnosis": "J45.9"},
                    [Recipient("patient", patient.public), Recipient("doctor", doctor.public)])
print("health:", vault.reveal(rec, "doctor", doctor.secret))

# IoT - signed OTA update with anti-rollback
fw_cs = CompositeSignature(SIGNATURE_PROFILES["constrained"])
vendor = fw_cs.generate()
image = b"\x7fELF firmware v2"
signed = FirmwareSigner(vendor.secret).sign(FirmwareManifest.build(image, "sensor-x1", 2))
print("iot:", Device("sensor-x1", vendor.public, current_version=1).install(image, signed))

# Cloud - envelope encryption and key rotation
kms = EnvelopeKMS(KeyRing("tenant-42"))
blob = kms.encrypt(b"customer table")
kms.ring.rotate()
print("cloud:", kms.decrypt(kms.rotate_object(blob)))
