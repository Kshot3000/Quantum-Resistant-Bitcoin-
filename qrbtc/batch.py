"""Batch quantum-exposure scan: address lists, files, xpubs/tpubs, output descriptors.

Offline by default. ``online=True`` asks mempool.space (public, no API key) whether a
hash-based address has ever spent.

* Extended PUBLIC keys only (xpub/ypub/zpub/tpub/upub/vpub). Extended PRIVATE keys
  (xprv/...) are refused so secrets are never handled here.
* HD derivation and descriptors use ``embit`` (MIT). Nothing cryptographic is hand-rolled.
"""

from __future__ import annotations

import csv
import io
import json
import re
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from . import exposure as ex
from .encoding import b58decode_check, b58encode_check

XPUB_VERSIONS = {  # 4-byte version -> (network, implied script type or None)
    "0488b21e": ("mainnet", None),      # xpub
    "049d7cb2": ("mainnet", "p2sh-p2wpkh"),  # ypub (SLIP-132)
    "04b24746": ("mainnet", "p2wpkh"),  # zpub (SLIP-132)
    "0295b43f": ("mainnet", "p2sh-p2wpkh"),  # Ypub (multisig, SLIP-132)
    "02aa7ed3": ("mainnet", "p2wsh"),   # Zpub (multisig, SLIP-132)
    "043587cf": ("testnet", None),      # tpub
    "044a5262": ("testnet", "p2sh-p2wpkh"),  # upub
    "045f1cf6": ("testnet", "p2wpkh"),  # vpub
    "024289ef": ("testnet", "p2sh-p2wpkh"),  # Upub
    "02575483": ("testnet", "p2wsh"),   # Vpub
}
XPRV_PREFIXES = ("xprv", "yprv", "zprv", "Yprv", "Zprv", "tprv", "uprv", "vprv", "Uprv", "Vprv")
EXT_PUB_PREFIXES = ("xpub", "ypub", "zpub", "Ypub", "Zpub", "tpub", "upub", "vpub", "Upub", "Vpub")

SCRIPT_FUNCS = {"p2pkh": "pkh", "p2sh-p2wpkh": "sh(wpkh", "p2wpkh": "wpkh", "p2wsh": "wsh(pk", "p2tr": "tr"}
NETWORK_OF_HRP = {"bc": "mainnet", "tb": "testnet", "bcrt": "regtest"}


class BatchError(ValueError):
    pass


@dataclass
class Item:
    source: str              # the user-supplied input (address / xpub / descriptor)
    kind: str                # address | xpub | descriptor
    address: str | None
    script_pubkey: str | None
    script_type: str
    network: str | None
    path: str | None = None  # derivation path for derived addresses
    error: str | None = None
    finding: ex.Finding | None = None


def _xpub_to_xpub(key: str) -> tuple[str, str, str | None]:
    raw = b58decode_check(key)
    ver = raw[:4].hex()
    if ver not in XPUB_VERSIONS:
        raise BatchError(f"unknown extended public key version {ver}")
    net, implied = XPUB_VERSIONS[ver]
    std = bytes.fromhex("0488b21e" if net == "mainnet" else "043587cf")
    return b58encode_check(std + raw[4:]), net, implied


def _branches_in(desc: str) -> bool:
    return bool(re.search(r"<\d+;\d+>", desc))


def derive_descriptor(desc: str, count: int = 20, branches: int | None = None) -> list[tuple[str, str | None]]:
    """Return [(address, path)] for a ranged descriptor. ``count`` indices per branch."""
    from embit.descriptor import Descriptor

    try:
        d = Descriptor.from_string(desc)
    except Exception as e:  # noqa: BLE001
        raise BatchError(f"invalid descriptor: {e}") from e
    out: list[tuple[str, str | None]] = []
    if not d.is_wildcard:
        out.append((d.derive(0).script_pubkey().address(), None))
        return out
    if _branches_in(desc):
        nb = branches if branches is not None else 2
        for b in range(nb):
            for i in range(count):
                out.append((d.derive(i, branch_index=b).script_pubkey().address(), f"{b}/{i}"))
    else:
        for i in range(count):
            out.append((d.derive(i).script_pubkey().address(), f"{i}"))
    return out


def _address_item(addr: str, source: str, kind: str, path: str | None) -> Item:
    try:
        spk, net = ex.address_to_script(addr)
    except ValueError as e:
        return Item(source, kind, addr, None, "unknown", None, path, error=str(e))
    return Item(source, kind, addr, spk.hex(), ex.classify_script(spk), net, path)


def expand(text: str, count: int = 20, script_type: str | None = None) -> list[Item]:
    """Turn one input (address, xpub, descriptor) into Item(s)."""
    s = text.strip()
    if s.startswith(XPRV_PREFIXES):
        return [Item("(extended private key refused)", "xprv", None, None, "unknown", None,
                     error="extended private keys are refused; export the extended PUBLIC key (xpub) instead")]
    if "(" in s:  # output descriptor
        items = []
        try:
            for addr, path in derive_descriptor(s, count):
                items.append(_address_item(addr, s, "descriptor", path))
        except BatchError as e:
            items.append(Item(s, "descriptor", None, None, "unknown", None, error=str(e)))
        return items
    if s.startswith(EXT_PUB_PREFIXES):
        try:
            xpub, net, implied = _xpub_to_xpub(s)
        except (ValueError, BatchError) as e:
            return [Item(s, "xpub", None, None, "unknown", None, error=str(e))]
        st = script_type or implied or "p2wpkh"
        f = SCRIPT_FUNCS[st]
        items = []
        for b in (0, 1):  # BIP-44/84 receive chain (0) and change chain (1)
            inner = f"{xpub}/{b}/*"
            desc = f"{f}({inner})" if f in ("pkh", "wpkh", "tr") else f"{f}({inner}))"
            for addr, i in derive_descriptor(desc, count):
                items.append(_address_item(addr, s, "xpub", f"{b}/{i}"))
        return items
    # plain address (one per line); also accept scriptPubKey hex
    if re.fullmatch(r"[0-9a-fA-F]+", s) and len(s) <= 200:
        f = ex.scan_script(bytes.fromhex(s))
        return [Item(s, "script", None, s.lower(), f.script_type, None)]
    return [_address_item(s, s, "address", None)]


def read_inputs(values: list[str]) -> list[str]:
    """Each value is an address/xpub/descriptor, a path to a list file, or '-' for stdin."""
    import sys

    out: list[str] = []
    for v in values:
        lines: list[str] | None = None
        if v == "-":
            lines = sys.stdin.read().splitlines()
        elif Path(v).is_file():
            lines = Path(v).read_text().splitlines()
        if lines is None:
            out.append(v)
            continue
        for ln in lines:
            ln = ln.split("#", 1)[0].strip()
            if ln:
                out.append(ln)
    return out


ADVICE: "OrderedDict[str, str]" = OrderedDict([
    (ex.EXPOSED_ALWAYS,
     "The public key is already on-chain (P2PK / bare multisig / Taproot). Move long-term savings to a FRESH "
     "hash-based address (P2WPKH or P2WSH) that has never been used, in one transaction, when fees are reasonable. "
     "P2MR (BIP-360) does not exist yet."),
    (ex.EXPOSED_REUSED,
     "This address has spent before, so its public key is on-chain. Move the remaining balance to a FRESH "
     "address and do not receive to this one again."),
    (ex.HIDDEN_UNTIL_SPENT,
     "Key is hidden behind a hash for now. Keep it that way: never reuse this address. When you do spend, spend "
     "the whole balance; any remainder (or later deposit) becomes long-exposure. Offline scan cannot see past "
     "spends: re-run with --online to check."),
    (ex.P2MR, "BIP-360 P2MR (draft, not active): no key on-chain. No action."),
    (ex.NOT_APPLICABLE, "Unspendable output; no key to protect."),
    (ex.UNKNOWN, "Unrecognised script/input; inspect manually."),
])

GENERAL_ADVICE = [
    "Never reuse addresses; let your wallet generate a new receive address every time.",
    "Until a P2MR-style output activates, P2WPKH/P2WSH outputs hide the key behind a hash; every Taproot (P2TR) "
    "output exposes a public key from the moment it is funded (BIP-360 Motivation, https://bitcoin.org/bip/360/).",
    "Every spend reveals its key in the mempool until confirmed (short exposure); only PQ signatures fix that.",
    "Watch-only xpubs reveal all derived addresses to whoever holds them: share carefully, but an xpub alone "
    "cannot spend.",
]


def scan_batch(values: list[str], count: int = 20, script_type: str | None = None, online: bool = False,
               fetch: Callable = ex._fetch_json, pause: float = 0.0) -> dict:
    items: list[Item] = []
    for v in read_inputs(values):
        items.extend(expand(v, count=count, script_type=script_type))
    seen: set[str] = set()
    rows = []
    totals: dict[str, int] = {}
    online_calls = 0
    for it in items:
        if it.error:
            rows.append({"source": it.source, "kind": it.kind, "error": it.error})
            totals["ERROR"] = totals.get("ERROR", 0) + 1
            continue
        key = it.address or it.script_pubkey
        dup = key in seen
        seen.add(key)
        if it.address:
            use_online = online
            f = ex.scan_address(it.address, online=use_online, fetch=fetch)
            if use_online and f.script_type in ("p2pkh", "p2sh", "p2wpkh", "p2wsh"):
                online_calls += 1
                if pause:
                    time.sleep(pause)
        else:
            f = ex.scan_script(bytes.fromhex(it.script_pubkey))
        row = {"source": it.source if it.kind != "address" else None, "kind": it.kind, "path": it.path,
               "address": it.address, "script_type": f.script_type, "category": f.category,
               "duplicate": dup or None, "explanation": f.explanation}
        rows.append({k: v for k, v in row.items() if v not in (None, False)})
        if not dup:
            totals[f.category] = totals.get(f.category, 0) + 1
    advice = [f"{c}: {ADVICE[c]}" for c in ADVICE if totals.get(c)]
    return {"summary": {"items": len(rows), "unique": len(seen), "by_category": totals,
                        "online": online},
            "advice": advice, "general_advice": GENERAL_ADVICE, "results": rows}


def to_csv(report: dict) -> str:
    buf = io.StringIO()
    cols = ["kind", "source", "path", "address", "script_type", "category", "duplicate", "error", "explanation"]
    w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
    w.writeheader()
    for r in report["results"]:
        w.writerow(r)
    return buf.getvalue()


def to_text(report: dict) -> str:
    s = report["summary"]
    out = [f"Scanned {s['items']} item(s), {s['unique']} unique; online lookup: {'on' if s['online'] else 'off'}", ""]
    out.append(f"{'category':20} {'count':>5}")
    for c, n in sorted(s["by_category"].items(), key=lambda kv: -kv[1]):
        out.append(f"{c:20} {n:>5}")
    out.append("")
    for r in report["results"]:
        if "error" in r:
            out.append(f"  ERROR  {r['source']}: {r['error']}")
            continue
        label = r.get("address") or r.get("source")
        path = f" [{r['path']}]" if r.get("path") else ""
        dup = " (duplicate)" if r.get("duplicate") else ""
        out.append(f"  {r['category']:20} {r['script_type']:13} {label}{path}{dup}")
    if report["advice"]:
        out += ["", "Migration advice:"] + [f"  - {a}" for a in report["advice"]]
    out += ["", "General:"] + [f"  - {a}" for a in report["general_advice"]]
    return "\n".join(out)


def dump_json(report: dict) -> str:
    return json.dumps(report, indent=2)
