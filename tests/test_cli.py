"""End-to-end CLI workflow."""
import json
import stat

from mangaba_pqc.cli import main


def test_full_workflow(tmp_path, capsys):
    d = tmp_path
    assert main(["keygen", "kem", "--suite", "2", "--out", str(d / "alice")]) == 0
    assert main(["keygen", "kem", "--out", str(d / "bob")]) == 0
    assert stat.S_IMODE((d / "alice.key.json").stat().st_mode) == 0o600
    (d / "msg.txt").write_bytes(b"quarterly results")
    assert main(["seal", "--suite", "2", "--to", f"alice={d / 'alice.pub.json'}", str(d / "msg.txt"), str(d / "a.bin")]) == 0
    assert main(["open", "--kid", "alice", "--key", str(d / "alice.key.json"), str(d / "a.bin"), str(d / "a.out")]) == 0
    assert (d / "a.out").read_bytes() == b"quarterly results"

    assert main(["keygen", "sig", "--profile", "constrained", "--out", str(d / "vendor")]) == 0
    assert main(["sign", "--key", str(d / "vendor.key.json"), str(d / "msg.txt"), str(d / "msg.sig")]) == 0
    assert main(["verify", "--pub", str(d / "vendor.pub.json"), str(d / "msg.txt"), str(d / "msg.sig")]) == 0
    (d / "msg.txt").write_bytes(b"quarterly results!")
    assert main(["verify", "--pub", str(d / "vendor.pub.json"), str(d / "msg.txt"), str(d / "msg.sig")]) == 1
    assert "secret" not in json.loads((d / "vendor.pub.json").read_text())
    assert main(["recommend", "health"]) == 0
    assert "ML-KEM-1024" in capsys.readouterr().out
