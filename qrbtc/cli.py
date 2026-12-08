"""Command line: python -m qrbtc {demo,sizes,scan}"""

from __future__ import annotations

import argparse
import json
import sys

from . import WARNING


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="qrbtc", description="Quantum-resistant Bitcoin research toolkit")
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("demo", help="build a P2MR+PQ output and verify signed spends (regtest)")
    d.add_argument("--scheme", default="ML-DSA-44")
    s = sub.add_parser("sizes", help="input size / fee comparison table")
    s.add_argument("--depth", type=int, default=1)
    s.add_argument("--feerate", type=float, default=10.0)
    sc = sub.add_parser("scan", help="quantum-exposure scan of an address, scriptPubKey or raw tx")
    sc.add_argument("input")
    sc.add_argument("--online", action="store_true", help="query mempool.space (no API key) for address reuse")
    a = ap.parse_args(argv)

    if a.cmd == "sizes":
        print(__import__("qrbtc.sizes", fromlist=["render"]).render(a.depth, a.feerate))
    elif a.cmd == "scan":
        from .exposure import scan

        print(json.dumps(scan(a.input, online=a.online), indent=2))
    else:
        from .demo import run

        print("WARNING:", WARNING, file=sys.stderr)
        run(a.scheme)
    return 0
