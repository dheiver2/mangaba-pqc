"""Telecom / web: hybrid post-quantum TLS on public endpoints (needs network)."""
import os

import pytest

from mangaba_pqc import tls

pytestmark = pytest.mark.network
needs = pytest.mark.skipif(tls.find_openssl() is None or os.environ.get("MPQC_OFFLINE") == "1",
                           reason="no openssl >= 3.5 or offline")


@needs
@pytest.mark.parametrize("host", ["cloudflare.com", "www.google.com"])
def test_major_cdns_negotiate_hybrid(host):
    r = tls.check(host)
    if r.protocol is None:
        pytest.skip(f"no connection to {host}: {r.detail}")
    assert r.protocol == "TLSv1.3"
    assert r.post_quantum, f"{host} negotiated {r.group}"


def test_rejects_injection():
    for bad in ("example.com;rm -rf /", "-connect", "a b"):
        with pytest.raises(ValueError):
            tls.check(bad)
