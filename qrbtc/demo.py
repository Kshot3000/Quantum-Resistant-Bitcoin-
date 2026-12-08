"""Walk-through: build a quantum-resistant P2MR output, spend it three ways, tamper-test."""

from __future__ import annotations

import copy

from . import p2mr, vault
from .encoding import sha256
from .sizes import render
from .tx import TxOut

# Clearly-labelled TEST-ONLY seeds. Anyone can derive these keys. Never fund them.
TEST_SCHNORR_SECRET = sha256(b"qrbtc TEST ONLY schnorr key - do not use")
TEST_PQ_SEED = sha256(b"qrbtc TEST ONLY ML-DSA seed - do not use")


def run(scheme: str = "ML-DSA-44") -> None:
    det = scheme.startswith("ML-DSA")
    keys = vault.make_keys(scheme, TEST_SCHNORR_SECRET, TEST_PQ_SEED if det else None)
    info = vault.build_output(keys)
    spk = p2mr.script_pubkey(info.merkle_root)
    print(f"PQ scheme        : {scheme} (pubkey {len(keys.pq_pk)} B)")
    print(f"Merkle root      : {info.merkle_root.hex()}")
    print(f"scriptPubKey     : {spk.hex()}")
    print(f"regtest address  : {p2mr.address(info.merkle_root, 'regtest')}")
    for i, lf in enumerate(info.leaves):
        print(f"  leaf {i} {lf.name:7}: {len(lf.script):3} B script, control block {info.control_block(i).hex()[:20]}...")

    prev = [TxOut(100_000, spk)]
    dest = bytes.fromhex("5220") + sha256(b"qrbtc demo destination")
    for path in ("schnorr", "pq", "hybrid"):
        tx = vault.example_spend_tx(sha256(b"qrbtc demo funding tx"), 100_000, dest, 5_000)
        vault.sign_spend(tx, 0, prev, info, keys, path, deterministic=det)
        kind = vault.verify_input(tx, 0, prev)
        print(f"spend via {path:7}: VALID ({kind}); tx {tx.vsize()} vB, weight {tx.weight()}")
        bad = copy.deepcopy(tx)
        bad.vout[0].value -= 1  # change what was signed
        try:
            vault.verify_input(bad, 0, prev)
            print("  tamper test     : UNEXPECTEDLY VALID")
        except ValueError as e:
            print(f"  tamper test     : rejected ({e})")
    print()
    print(render(depth=2))
