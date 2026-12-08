"""Regenerate tests/vectors/qrbtc_vault_vectors.json (deterministic TEST-ONLY keys)."""

import json
from pathlib import Path

from qrbtc import p2mr, vault
from qrbtc.demo import TEST_PQ_SEED, TEST_SCHNORR_SECRET
from qrbtc.encoding import sha256
from qrbtc.tx import TxOut

keys = vault.make_keys("ML-DSA-44", TEST_SCHNORR_SECRET, TEST_PQ_SEED)
info = vault.build_output(keys)
spk = p2mr.script_pubkey(info.merkle_root)
prev = [TxOut(100_000, spk)]
out = {
    "_comment": "TEST-ONLY deterministic keys derived from public labelled seeds in qrbtc/demo.py. "
                "Hypothetical OP_PQCHECKSIG leaf; not a consensus test vector. Never fund.",
    "pq_scheme": "ML-DSA-44",
    "schnorr_xonly": keys.xonly.hex(),
    "pq_pubkey_sha256": sha256(keys.pq_pk).hex(),
    "merkle_root": info.merkle_root.hex(),
    "script_pubkey": spk.hex(),
    "regtest_address": p2mr.address(info.merkle_root, "regtest"),
    "leaves": [{"name": lf.name, "script": lf.script.hex(), "control_block": info.control_block(i).hex()}
               for i, lf in enumerate(info.leaves)],
    "spends": {},
}
for path in ("schnorr", "pq", "hybrid"):
    tx = vault.example_spend_tx(sha256(b"qrbtc demo funding tx"), 100_000,
                                bytes.fromhex("5220") + sha256(b"qrbtc demo destination"), 5_000)
    w = vault.sign_spend(tx, 0, prev, info, keys, path, deterministic=True)
    out["spends"][path] = {"witness_sha256": sha256(p2mr.serialize_witness(w)).hex(),
                           "vsize": tx.vsize(), "txid": tx.txid()}
p = Path(__file__).resolve().parents[1] / "tests" / "vectors" / "qrbtc_vault_vectors.json"
p.write_text(json.dumps(out, indent=2) + "\n")
print("wrote", p)
