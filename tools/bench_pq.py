"""Benchmark PQ keygen / sign / verify. Writes benchmarks/results.json and .md.

Usage: python tools/bench_pq.py [--runs 30]
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import sys
import time
from pathlib import Path

from qrbtc import pq

BENCH = ["ML-DSA-44", "ML-DSA-65", "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f"]


def cpu_name() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def timeit(fn, runs: int) -> dict:
    ts = []
    for _ in range(runs):
        t0 = time.perf_counter()
        fn()
        ts.append((time.perf_counter() - t0) * 1000)
    return {"median_ms": round(statistics.median(ts), 3), "min_ms": round(min(ts), 3), "runs": runs}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=20)
    a = ap.parse_args()
    import pqcrypto

    msg = b"qrbtc benchmark message (32-byte-ish sighash)"
    results = []
    # Reference: BIP-340 Schnorr verify, via libsecp256k1 (coincurve)
    from coincurve import PrivateKey, PublicKeyXOnly

    k = PrivateKey()
    xo = PublicKeyXOnly.from_secret(k.secret)
    m32 = bytes(range(32))
    schnorr_sig = k.sign_schnorr(m32, bytes(32))
    schnorr = timeit(lambda: xo.verify(schnorr_sig, m32), max(a.runs, 200))

    for name in BENCH:
        s = pq.get(name)
        kg = timeit(lambda: pq.keygen(name), a.runs if "128s" not in name else max(3, a.runs // 5))
        pk, sk = pq.keygen(name)
        runs_sign = a.runs if "128s" not in name else max(3, a.runs // 5)
        sg = timeit(lambda: pq.sign(name, sk, msg), runs_sign)
        sig = pq.sign(name, sk, msg)
        vf = timeit(lambda: pq.verify(name, pk, msg, sig), runs_sign)
        assert pq.verify(name, pk, msg, sig)
        results.append({
            "scheme": name, "standard": s.standard, "pubkey_bytes": s.pubkey_size, "signature_bytes": s.sig_size,
            "keygen": kg, "sign": sg, "verify": vf,
            "verify_vs_schnorr": round(vf["median_ms"] / schnorr["median_ms"], 1),
        })
        print(f"{name:20} keygen {kg['median_ms']:9.3f} ms  sign {sg['median_ms']:9.3f} ms  verify {vf['median_ms']:9.3f} ms",
              file=sys.stderr)

    env = {
        "cpu": cpu_name(), "logical_cpus": os.cpu_count(), "os": platform.platform(),
        "python": platform.python_version(),
        "pqcrypto": getattr(pqcrypto, "__version__", "?"),
        "threads": "single-threaded Python process, no parallelism",
        "date": time.strftime("%Y-%m-%d"),
    }
    try:
        import importlib.metadata as md
        env["pqcrypto"] = md.version("pqcrypto")
        env["coincurve"] = md.version("coincurve")
    except Exception:
        pass
    out = {"environment": env, "schnorr_bip340_verify": schnorr, "results": results}
    d = Path(__file__).resolve().parents[1] / "benchmarks"
    d.mkdir(exist_ok=True)
    (d / "results.json").write_text(json.dumps(out, indent=2) + "\n")
    lines = [f"Hardware: {env['cpu']}, {env['logical_cpus']} logical CPUs; {env['os']}; Python {env['python']}; "
             f"pqcrypto {env['pqcrypto']} (Rust bindings); {env['threads']}; {env['date']}.", "",
             "| Scheme | Pubkey B | Sig B | Keygen ms | Sign ms | Verify ms | Verify vs BIP-340 Schnorr |",
             "|---|---:|---:|---:|---:|---:|---:|",
             f"| BIP-340 Schnorr (coincurve) | 32 | 64 | – | – | {schnorr['median_ms']:.3f} | 1.0 |"]
    for r in results:
        lines.append(f"| {r['scheme']} | {r['pubkey_bytes']} | {r['signature_bytes']} | {r['keygen']['median_ms']:.3f} | "
                     f"{r['sign']['median_ms']:.3f} | {r['verify']['median_ms']:.3f} | {r['verify_vs_schnorr']} |")
    (d / "results.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
