"""Discovery phase: crypto inventory over a polyglot code base."""
import json

import pytest

from mangaba_pqc import inventory
from mangaba_pqc.cli import main

FILES = {
    "api/auth.py": "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(65537, 2048)\n",
    "api/token.js": "jwt.sign(payload, key, { algorithm: 'ES256' })\nconst h = crypto.createHash('md5')\n",
    "core/Crypto.java": 'KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");\nSignature s = Signature.getInstance("SHA256withECDSA");\n',
    "deploy/nginx.conf": "ssl_protocols TLSv1.1 TLSv1.2 TLSv1.3;\nssl_ecdh_curve prime256v1;\n",
    "infra/main.tf": 'algorithm = "ECDSA"\nkms_key_spec = "RSA_2048"\n',
    "pq/hybrid.py": "group = 'X25519MLKEM768'  # hybrid TLS\nkem = ML-KEM-768 + X25519\n",
    "legacy/cipher.c": "EVP_des_ede3_cbc(); /* 3DES */\nAES-128 used for sessions\n",
    "node_modules/lib/x.js": "rsa.generate_private_key()\n",
    "README.md": "RSA everywhere (ignored extension)\n",
}


@pytest.fixture()
def repo(tmp_path):
    for rel, content in FILES.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
    return tmp_path


def test_finds_expected_rules(repo):
    found = {(f.file, f.rule) for f in inventory.scan(repo)}
    expected = {
        ("api/auth.py", "RSA"), ("api/token.js", "ECDSA"), ("api/token.js", "WEAKHASH"),
        ("core/Crypto.java", "RSA"), ("core/Crypto.java", "ECDSA"), ("deploy/nginx.conf", "OLDTLS"),
        ("deploy/nginx.conf", "ECDH"), ("infra/main.tf", "ECDSA"), ("legacy/cipher.c", "SYM128"),
        ("pq/hybrid.py", "PQREADY"),
    }
    assert expected <= found


def test_hybrid_lines_not_flagged_and_skips(repo):
    findings = inventory.scan(repo)
    assert not any(f.file == "pq/hybrid.py" and f.rule == "X25519" for f in findings)
    assert not any(f.file.startswith("node_modules") or f.file == "README.md" for f in findings)
    tls12 = [f for f in findings if f.file == "deploy/nginx.conf" and f.rule == "OLDTLS"]
    assert len(tls12) == 1  # only the TLSv1.1 line, TLSv1.2/1.3 alone would not match


def test_ranking_and_summary(repo):
    findings = inventory.scan(repo)
    order = {"critical": 0, "high": 1, "medium": 2, "info": 3}
    assert [order[f.risk] for f in findings] == sorted(order[f.risk] for f in findings)
    s = inventory.summarize(findings)
    assert s["by_risk"]["critical"] >= 3 and 0 < s["pq_readiness"] < 1


def test_reports(repo, capsys):
    data = json.loads(inventory.to_json(inventory.scan(repo)))
    assert data["summary"]["total_findings"] == len(data["findings"])
    assert "| critical |" in inventory.to_markdown(inventory.scan(repo))
    assert main(["scan", str(repo), "--fail-on", "critical"]) == 1
    capsys.readouterr()


def test_clean_repo_passes_gate(tmp_path):
    (tmp_path / "ok.py").write_text("kem = 'ML-KEM-768'\n")
    assert main(["scan", str(tmp_path), "--fail-on", "critical"]) == 0
