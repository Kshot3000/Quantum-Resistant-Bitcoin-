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
    sc.add_argument("input", nargs="+", help="address(es), scriptPubKey/raw-tx hex, xpub, output descriptor, "
                                             "or a file listing them (one per line; '-' = stdin)")
    sc.add_argument("--online", action="store_true", help="query mempool.space (no API key) for address reuse")
    sc.add_argument("--count", type=int, default=20, help="addresses to derive per chain from an xpub/descriptor")
    sc.add_argument("--script-type", choices=["p2pkh", "p2sh-p2wpkh", "p2wpkh", "p2wsh", "p2tr"],
                    help="address type for a bare xpub (SLIP-132 ypub/zpub imply it; default p2wpkh)")
    sc.add_argument("--format", choices=["text", "json", "csv"], default=None,
                    help="batch output format (default text; single input defaults to json)")
    sc.add_argument("--pause", type=float, default=0.2, help="seconds between online lookups (be polite)")
    a = ap.parse_args(argv)

    if a.cmd == "sizes":
        print(__import__("qrbtc.sizes", fromlist=["render"]).render(a.depth, a.feerate))
    elif a.cmd == "scan":
        from . import batch
        from .exposure import scan

        single = len(a.input) == 1 and not batch.Path(a.input[0]).is_file() and a.input[0] != "-" \
            and "(" not in a.input[0] and not a.input[0].startswith(batch.EXT_PUB_PREFIXES)
        if single and a.format in (None, "json") and a.count == 20:
            print(json.dumps(scan(a.input[0], online=a.online), indent=2))
            return 0
        rep = batch.scan_batch(a.input, count=a.count, script_type=a.script_type, online=a.online,
                               pause=a.pause if a.online else 0.0)
        fmt = a.format or "text"
        print({"text": batch.to_text, "json": batch.dump_json, "csv": batch.to_csv}[fmt](rep))
    else:
        from .demo import run

        print("WARNING:", WARNING, file=sys.stderr)
        run(a.scheme)
    return 0
