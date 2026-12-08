"""Quantum-exposure scanner: is a public key already visible on-chain?

Works offline on an address, a scriptPubKey (hex) or a raw transaction (hex).
Optional ``online=True`` asks a public, key-less block explorer API (mempool.space
by default) whether a hash-type address has ever spent, which reveals its key.

Categories
  EXPOSED_ALWAYS     key is in the output itself (P2PK, bare multisig, P2TR key path)
  HIDDEN_UNTIL_SPENT only a hash is on-chain (P2PKH, P2WPKH, P2SH, P2WSH) -- becomes
                     exposed once the address spends (or reuses a key elsewhere)
  EXPOSED_REUSED     online lookup shows this hash-type address has already spent
  P2MR               BIP-360 output: commits to a script tree, no key on-chain
  NOT_APPLICABLE     OP_RETURN / unspendable
  UNKNOWN            anything else
Every spend also exposes its key in the mempool until confirmed ("short exposure").
"""

from __future__ import annotations

import json
import urllib.request
from dataclasses import dataclass, field

from . import segwit_addr
from .encoding import b58decode_check, hash160
from .tx import Tx

EXPOSED_ALWAYS = "EXPOSED_ALWAYS"
HIDDEN_UNTIL_SPENT = "HIDDEN_UNTIL_SPENT"
EXPOSED_REUSED = "EXPOSED_REUSED"
P2MR = "P2MR"
NOT_APPLICABLE = "NOT_APPLICABLE"
UNKNOWN = "UNKNOWN"

SEGWIT_HRPS = {"bc": "mainnet", "tb": "testnet", "bcrt": "regtest"}
B58_VERSIONS = {0x00: ("mainnet", "p2pkh"), 0x05: ("mainnet", "p2sh"),
                0x6F: ("testnet", "p2pkh"), 0xC4: ("testnet", "p2sh")}
API = {"mainnet": "https://mempool.space/api", "testnet": "https://mempool.space/testnet4/api"}


@dataclass
class Finding:
    script_type: str
    category: str
    explanation: str
    address: str | None = None
    network: str | None = None
    revealed_pubkeys: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items() if v not in (None, [])}


EXPLAIN = {
    "p2pk": (EXPOSED_ALWAYS, "Pay-to-PubKey: the full public key is written in the output. A CRQC running "
             "Shor's algorithm could derive the private key at any time (long-exposure)."),
    "multisig": (EXPOSED_ALWAYS, "Bare multisig: every public key is written in the output."),
    "p2tr": (EXPOSED_ALWAYS, "Taproot: the 32-byte witness program IS a (tweaked) public key, and the key "
             "path lets anyone holding its discrete log spend. Exposed from the moment it is funded."),
    "p2pkh": (HIDDEN_UNTIL_SPENT, "Pay-to-PubKey-Hash: only HASH160(pubkey) is on-chain. Safe from "
              "long-exposure attacks until the address spends once; after that, any remaining or new "
              "funds on it are exposed. Do not reuse addresses."),
    "p2wpkh": (HIDDEN_UNTIL_SPENT, "SegWit v0 key-hash: only HASH160(pubkey) is on-chain until the first "
               "spend reveals the key in the witness. Do not reuse addresses."),
    "p2sh": (HIDDEN_UNTIL_SPENT, "Pay-to-Script-Hash: script (and its keys) hidden until first spend."),
    "p2wsh": (HIDDEN_UNTIL_SPENT, "SegWit v0 script-hash: script (and its keys) hidden until first spend."),
    "p2mr": (P2MR, "BIP-360 Pay-to-Merkle-Root (draft, NOT active): commits only to a script-tree root, "
             "no key on-chain. Resists long-exposure attacks; short-exposure protection needs PQ "
             "signatures (not yet proposed as a BIP)."),
    "op_return": (NOT_APPLICABLE, "Unspendable data output; holds no spendable key."),
}


def classify_script(spk: bytes) -> str:
    n = len(spk)
    if n in (35, 67) and spk[0] == n - 2 and spk[-1] == 0xAC:
        return "p2pk"
    if n == 25 and spk[:3] == b"\x76\xa9\x14" and spk[23:] == b"\x88\xac":
        return "p2pkh"
    if n == 23 and spk[:2] == b"\xa9\x14" and spk[-1] == 0x87:
        return "p2sh"
    if n == 22 and spk[:2] == b"\x00\x14":
        return "p2wpkh"
    if n == 34 and spk[:2] == b"\x00\x20":
        return "p2wsh"
    if n == 34 and spk[:2] == b"\x51\x20":
        return "p2tr"
    if n == 34 and spk[:2] == b"\x52\x20":
        return "p2mr"
    if n and spk[0] == 0x6A:
        return "op_return"
    if n >= 37 and 0x51 <= spk[0] <= 0x60 and spk[-1] == 0xAE and 0x51 <= spk[-2] <= 0x60:
        return "multisig"
    return "unknown"


def scan_script(spk: bytes) -> Finding:
    t = classify_script(spk)
    cat, why = EXPLAIN.get(t, (UNKNOWN, "Unrecognised script; inspect manually."))
    f = Finding(t, cat, why)
    if t == "p2pk":
        f.revealed_pubkeys = [spk[1:-1].hex()]
    elif t == "p2tr":
        f.revealed_pubkeys = [spk[2:].hex()]
    return f


def address_to_script(addr: str) -> tuple[bytes, str]:
    lower = addr.lower()
    for hrp, net in SEGWIT_HRPS.items():
        if lower.startswith(hrp + "1"):
            ver, prog = segwit_addr.decode(hrp, addr)
            if ver is None:
                raise ValueError("invalid bech32/bech32m address")
            op = 0 if ver == 0 else 0x50 + ver
            return bytes([op, len(prog)]) + bytes(prog), net
    payload = b58decode_check(addr)
    if len(payload) != 21 or payload[0] not in B58_VERSIONS:
        raise ValueError("unsupported base58 address")
    net, kind = B58_VERSIONS[payload[0]]
    h = payload[1:]
    if kind == "p2pkh":
        return b"\x76\xa9\x14" + h + b"\x88\xac", net
    return b"\xa9\x14" + h + b"\x87", net


def _fetch_json(url: str, timeout: float = 10.0):
    req = urllib.request.Request(url, headers={"User-Agent": "qrbtc-exposure-scanner"})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (fixed https host)
        return json.load(r)


def scan_address(addr: str, online: bool = False, api_base: str | None = None, fetch=_fetch_json) -> Finding:
    spk, net = address_to_script(addr)
    f = scan_script(spk)
    f.address, f.network = addr, net
    if online and f.category == HIDDEN_UNTIL_SPENT:
        base = api_base or API.get(net)
        if not base:
            f.explanation += " (No public API for this network; online check skipped.)"
            return f
        d = fetch(f"{base}/address/{addr}")
        spent = d.get("chain_stats", {}).get("spent_txo_count", 0) + d.get("mempool_stats", {}).get("spent_txo_count", 0)
        funded = d.get("chain_stats", {}).get("funded_txo_sum", 0) - d.get("chain_stats", {}).get("spent_txo_sum", 0)
        if spent > 0:
            f.category = EXPOSED_REUSED
            f.explanation = (f"This address has spent {spent} time(s), so its public key/script is on-chain. "
                             f"Its current confirmed balance ({funded} sat) is exposed to a long-exposure "
                             f"quantum attack. Move funds to a fresh, never-spent address.")
        else:
            f.explanation += (" Online check: this address has never spent. Caveat: the same key can still be "
                              "exposed elsewhere (e.g. a P2PK output or another address type using it).")
    return f


def _revealed_from_input(txin) -> tuple[str, list[str]]:
    w = txin.witness
    if w:
        items = list(w)
        if len(items) >= 2 and items[-1][:1] == b"\x50":
            items = items[:-1]  # strip annex
        if len(items) == 2 and len(items[1]) == 33 and items[1][0] in (2, 3):
            return "p2wpkh", [items[1].hex()]
        if len(items) == 1 and len(items[0]) in (64, 65):
            return "p2tr-keypath", []
        if len(items) >= 2 and len(items[-1]) >= 33 and (len(items[-1]) - 33) % 32 == 0 and items[-1][0] & 0xFE in (0xC0,):
            return "p2tr-scriptpath", [items[-1][1:33].hex()]
        return "witness-script", []
    ss = txin.script_sig
    # P2PKH scriptSig: <push sig> <push 33/65-byte pubkey>
    if ss and ss[0] <= 75 and len(ss) > ss[0] + 1:
        rest = ss[1 + ss[0]:]
        if rest and rest[0] in (33, 65) and len(rest) == rest[0] + 1:
            return "p2pkh", [rest[1:].hex()]
    return "script", []


def scan_tx(raw: bytes) -> dict:
    tx = Tx.parse(raw)
    inputs = []
    for i, txin in enumerate(tx.vin):
        kind, keys = _revealed_from_input(txin)
        note = ("Spending revealed the public key: any funds still on (or later sent to) the same "
                "address are now long-exposure targets. ") if keys else ""
        if kind == "p2tr-keypath":
            note = "Taproot key-path spend; the key was already exposed in the output. "
        if kind == "p2tr-scriptpath":
            note = "Taproot script-path spend revealed the internal key (control block). "
        inputs.append({"index": i, "spend_type": kind, "revealed_pubkeys": keys,
                       "hash160": [hash160(bytes.fromhex(k)).hex() for k in keys],
                       "note": note + "All spends expose keys in the mempool until confirmed (short exposure)."})
    outputs = []
    for i, o in enumerate(tx.vout):
        f = scan_script(o.script_pubkey)
        d = f.as_dict()
        d.update(index=i, value_sat=o.value)
        outputs.append(d)
    return {"txid": tx.txid(), "inputs": inputs, "outputs": outputs}


def scan(text: str, online: bool = False) -> dict:
    """Auto-detect: address, scriptPubKey hex, or raw tx hex."""
    s = text.strip()
    try:
        raw = bytes.fromhex(s)
    except ValueError:
        return scan_address(s, online=online).as_dict()
    if len(raw) > 100:
        try:
            return scan_tx(raw)
        except ValueError:
            pass
    return scan_script(raw).as_dict()
