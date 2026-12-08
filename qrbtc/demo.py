"""Walk-through: build the #2395 two-leaf P2MR template, spend via leaf A and B, tamper-test."""

from __future__ import annotations

import copy

from . import p2mr, template
from .encoding import sha256
from .pqsig import PR_PIN
from .sizes import render
from .tx import Tx, TxIn, TxOut

# Clearly-labelled TEST-ONLY seeds. Anyone can derive these keys. Never fund them.
TEST_SCHNORR_SECRET = sha256(b"qrbtc TEST ONLY schnorr key - do not use")
TEST_PQ_SEED = sha256(b"qrbtc TEST ONLY ML-DSA seed - do not use")


def example_spend_tx(prev_txid: bytes, value: int, dest_spk: bytes, fee: int) -> Tx:
    return Tx(2, [TxIn(prev_txid, 0, b"", 0xFFFFFFFD)], [TxOut(value - fee, dest_spk)], 0)


def run(scheme: str = "ML-DSA-44") -> None:
    det = scheme in ("ML-DSA-44", "ML-DSA-65")
    keys = template.make_keys(scheme, TEST_SCHNORR_SECRET, TEST_PQ_SEED if det else None)
    info = template.build_template(keys)
    spk = p2mr.script_pubkey(info.merkle_root)
    print(f"Rules            : {PR_PIN} (open draft, not consensus)")
    print(f"Leaf A ML-DSA    : {scheme} (pubkey {len(keys.ml_pk)} B)   Leaf B: SLH-DSA-SHA2-128s")
    print(f"Merkle root      : {info.merkle_root.hex()}")
    print(f"scriptPubKey     : {spk.hex()}")
    print(f"regtest address  : {p2mr.address(info.merkle_root, 'regtest')}")
    for i, lf in enumerate(info.leaves):
        print(f"  leaf {lf.name}: version 0x{lf.leaf_version:02x}, {len(lf.script):3} B script, "
              f"control block {info.control_block(i).hex()[:22]}...")

    prev = [TxOut(100_000, spk)]
    dest = bytes.fromhex("5220") + sha256(b"qrbtc demo destination")
    for leaf in ("A", "B"):
        tx = example_spend_tx(sha256(b"qrbtc demo funding tx"), 100_000, dest, 5_000)
        template.sign_spend(tx, 0, prev, info, keys, leaf, deterministic=det)
        r = template.verify_input(tx, 0, prev)
        print(f"spend via leaf {leaf}: {'VALID' if r.valid else 'INVALID ' + str(r.error)}; tx {tx.vsize()} vB, "
              f"weight {tx.weight()}, PQ validation cost {r.validation_cost} / budget {r.budget}")
        bad = copy.deepcopy(tx)
        bad.vout[0].value -= 1
        rb = template.verify_input(bad, 0, prev)
        print(f"  tamper test     : {'UNEXPECTEDLY VALID' if rb.valid else 'rejected (' + str(rb.error) + ')'}")
    print()
    print(render(depth=1))
