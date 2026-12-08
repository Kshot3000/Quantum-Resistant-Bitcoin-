"""Input size / fee comparison: legacy & Taproot vs P2MR with PQ signatures.

Sizes follow bitcoin/bips#2395 leaf version 0xC2: the witness carries pk = alg_id || pk_bytes
(one extra byte) and the leaf script holds a 32-byte commitment C.
vbytes = non-witness bytes + witness bytes / 4 (BIP-141 weight / 4).
Every input has 41 non-witness bytes (outpoint 36 + empty scriptSig length 1 + sequence 4)
except P2PKH, whose ~107-byte scriptSig is non-witness.
Signature sizes use worst-case DER (72 bytes) for ECDSA and 64-byte BIP-340 Schnorr
(SIGHASH_DEFAULT). FN-DSA (Falcon) is shown for reference only: FIPS 206 is unpublished.
"""

from __future__ import annotations

from dataclasses import dataclass

from . import pq
from .encoding import compact_size

BASE_INPUT = 41


def _wit(*items: int) -> int:
    return len(compact_size(len(items))) + sum(len(compact_size(n)) + n for n in items)


@dataclass
class Row:
    name: str
    witness_bytes: int
    vbytes: float
    pq_safe_at_spend: str
    note: str = ""

    def fee(self, sat_per_vb: float) -> float:
        return self.vbytes * sat_per_vb


def p2mr_leaf_row(name: str, stack: list[int], script_len: int, depth: int, safety: str, note: str = "") -> Row:
    w = _wit(*stack, script_len, 1 + 32 * depth)
    return Row(name, w, BASE_INPUT + w / 4, safety, note)


def table(depth: int = 1) -> list[Row]:
    rows = [
        Row("P2PKH (legacy)", 0, 148.0, "no", "pubkey revealed in scriptSig"),
        Row("P2WPKH", _wit(72, 33), BASE_INPUT + _wit(72, 33) / 4, "no", "pubkey revealed in witness"),
        Row("P2TR key path", _wit(64), BASE_INPUT + _wit(64) / 4, "no", "pubkey in the output itself"),
        p2mr_leaf_row("P2MR Schnorr leaf", [64], 34, depth, "no (long-exposure safe only)", "BIP-360 today"),
    ]
    PQ_LEAF = 34      # <0x20> <C:32> OP_CHECKSIGPQ
    HYBRID_LEAF = 68  # <0x20> <xonly:32> OP_CHECKSIGVERIFY <0x20> <C:32> OP_CHECKSIGPQ
    for s in pq.SCHEMES.values():
        tag = f"alg_id 0x{s.alg_id:02x}" if s.alg_id is not None else "not in #2395 registry"
        rows.append(p2mr_leaf_row(f"P2MR 0xC2 + {s.name}", [s.sig_size, 1 + s.pubkey_size], PQ_LEAF, depth, "yes",
                                  f"{s.standard}, {tag}"))
    s = pq.get("ML-DSA-44")
    rows.append(p2mr_leaf_row("#2395 leaf A hybrid (ML-DSA-44)", [s.sig_size, 1 + s.pubkey_size, 64], HYBRID_LEAF,
                              depth, "yes", "both signatures required"))
    s = pq.get("ML-DSA-65")
    rows.append(p2mr_leaf_row("#2395 leaf A hybrid (ML-DSA-65)", [s.sig_size, 1 + s.pubkey_size, 64], HYBRID_LEAF,
                              depth, "yes", "both signatures required"))
    # FN-DSA-512 (Falcon-512 round-3 sizes: pk 897 B, sig ~666 B); reserved alg_id 0x20 in #2395.
    rows.append(p2mr_leaf_row("P2MR 0xC2 + FN-DSA-512 (reserved)", [666, 1 + 897], PQ_LEAF, depth, "yes",
                              "FIPS 206 unpublished; sizes from Falcon round-3 spec"))
    return rows


def render(depth: int = 1, sat_per_vb: float = 10.0) -> str:
    rows = table(depth)
    base = next(r for r in rows if r.name == "P2TR key path").vbytes
    out = [f"Input cost at {sat_per_vb:g} sat/vB, P2MR tree depth {depth}",
           f"{'input type':34} {'witness B':>9} {'vbytes':>8} {'x P2TR':>7} {'fee sat':>9}  PQ-safe at spend"]
    for r in rows:
        out.append(f"{r.name:34} {r.witness_bytes:>9} {r.vbytes:>8.1f} {r.vbytes / base:>7.1f} "
                   f"{r.fee(sat_per_vb):>9.0f}  {r.pq_safe_at_spend}")
    return "\n".join(out)
