"""Regenerate tests/vectors/qrbtc_2395_template_vectors.json (deterministic TEST-ONLY keys)."""

import json
from pathlib import Path

from qrbtc import p2mr, pqsig, template
from qrbtc.demo import TEST_PQ_SEED, TEST_SCHNORR_SECRET, example_spend_tx
from qrbtc.encoding import sha256
from qrbtc.tx import TxOut

# TEST-ONLY pinned SLH-DSA keypair so the vectors are reproducible.
SLH_TEST_KEYS = pqsig.keygen("SLH-DSA-SHA2-128s")

out = {
    "_comment": "TEST-ONLY deterministic keys from public labelled seeds in qrbtc/demo.py. Implements "
                + pqsig.PR_PIN + " (open draft). Not a consensus test vector. Never fund. "
                "Leaf A spends are deterministic (ML-DSA); leaf B uses randomized SLH-DSA signing, so only "
                "the output and leaf data are pinned for B.",
    "pinned_pr_commit": "5edc019bb23f2e604657b071e51ebaf188ec2c57",
    "cases": [],
}
out["test_only_slh_keys"] = {"pk": SLH_TEST_KEYS[0].hex(), "sk": SLH_TEST_KEYS[1].hex()}
for ml in ("ML-DSA-44", "ML-DSA-65"):
    keys = template.make_keys(ml, TEST_SCHNORR_SECRET, TEST_PQ_SEED, SLH_TEST_KEYS)
    info = template.build_template(keys)
    spk = p2mr.script_pubkey(info.merkle_root)
    prev = [TxOut(100_000, spk)]
    case = {
        "leaf_a_ml_dsa": ml,
        "schnorr_xonly": keys.xonly.hex(),
        "leaf_a_pq_witness_pubkey": pqsig.witness_pubkey(ml, keys.ml_pk).hex(),
        "leaf_a_commitment": pqsig.key_commitment(pqsig.witness_pubkey(ml, keys.ml_pk)).hex(),
        "merkle_root": info.merkle_root.hex(),
        "script_pubkey": spk.hex(),
        "regtest_address": p2mr.address(info.merkle_root, "regtest"),
        "leaves": [{"name": lf.name, "leaf_version": lf.leaf_version, "script": lf.script.hex(),
                    "control_block": info.control_block(i).hex()} for i, lf in enumerate(info.leaves)],
    }
    tx = example_spend_tx(sha256(b"qrbtc demo funding tx"), 100_000,
                          bytes.fromhex("5220") + sha256(b"qrbtc demo destination"), 5_000)
    w = template.sign_spend(tx, 0, prev, info, keys, "A", deterministic=True)
    case["leaf_a_spend"] = {"witness": [x.hex() for x in w], "vsize": tx.vsize(), "txid": tx.txid()}
    out["cases"].append(case)
p = Path(__file__).resolve().parents[1] / "tests" / "vectors" / "qrbtc_2395_template_vectors.json"
p.write_text(json.dumps(out, indent=2) + "\n")
print("wrote", p)
