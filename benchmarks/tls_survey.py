"""Survey: which market leaders already negotiate hybrid post-quantum TLS?

Usage: python benchmarks/tls_survey.py > benchmarks/results/tls_survey.json
"""
from __future__ import annotations

import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor

from mangaba_pqc import tls

HOSTS = {
    "finance": ["www.itau.com.br", "www.bb.com.br", "banco.bradesco", "www.santander.com.br", "www.caixa.gov.br",
                "nubank.com.br", "inter.co", "www.bcb.gov.br", "www.b3.com.br", "www.mercadopago.com.br",
                "www.paypal.com", "stripe.com", "www.visa.com", "www.mastercard.com"],
    "government": ["www.gov.br", "www.serpro.gov.br", "www.tse.jus.br", "www.stf.jus.br", "www.camara.leg.br",
                   "www.irs.gov", "www.gov.uk"],
    "health": ["www.unimed.coop.br", "www.einstein.br", "www.hapvida.com.br",
               "www.fleury.com.br", "www.dasa.com.br"],
    "telecom": ["www.vivo.com.br", "www.claro.com.br", "www.tim.com.br", "www.oi.com.br", "www.algar.com.br"],
    "retail": ["www.mercadolivre.com.br", "www.magazineluiza.com.br", "www.americanas.com.br", "www.amazon.com.br",
               "www.shopee.com.br"],
    "cloud": ["cloudflare.com", "www.google.com", "aws.amazon.com", "azure.microsoft.com", "github.com",
              "www.apple.com", "www.facebook.com", "huggingface.co"],
}


def probe(item: tuple[str, str]) -> dict:
    sector, host = item
    host = host.split("/")[0]
    r = tls.check(host, timeout=12)
    return {"sector": sector, "host": host, "tls": r.protocol, "group": r.group,
            "hybrid_pq": r.post_quantum, "reachable": r.protocol is not None}


def main() -> None:
    items = [(s, h) for s, hosts in HOSTS.items() for h in hosts]
    with ThreadPoolExecutor(8) as pool:
        rows = list(pool.map(probe, items))
    by_sector = {}
    for s in HOSTS:
        reach = [r for r in rows if r["sector"] == s and r["reachable"]]
        pq = sum(r["hybrid_pq"] for r in reach)
        by_sector[s] = {"reachable": len(reach), "hybrid_pq": pq,
                        "share": round(pq / len(reach), 3) if reach else None}
    json.dump({"date": time.strftime("%Y-%m-%d"), "client_groups": list(tls.HYBRID_GROUPS) + ["X25519"],
               "by_sector": by_sector, "rows": rows}, sys.stdout, indent=2)


if __name__ == "__main__":
    main()
