"""Run the micro-benchmarks and store JSON + Markdown with the environment."""
from __future__ import annotations

import json
import platform
import sys
from pathlib import Path

import cryptography

from mangaba_pqc import bench

OUT = Path(__file__).parent / "results"


def main(iterations: int = 200) -> None:
    result = bench.run(iterations)
    result["environment"] = {
        "machine": platform.machine(), "system": f"{platform.system()} {platform.release()}",
        "processor": platform.processor(), "python": sys.version.split()[0],
        "cryptography": cryptography.__version__,
    }
    OUT.mkdir(exist_ok=True)
    (OUT / "bench.json").write_text(json.dumps(result, indent=2))
    (OUT / "bench.md").write_text(bench.to_markdown(result))
    print(bench.to_markdown(result))


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 200)
