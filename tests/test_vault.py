import copy
import json
from pathlib import Path

import pytest

from qrbtc import p2mr, script, vault
from qrbtc.demo import TEST_PQ_SEED, TEST_SCHNORR_SECRET
from qrbtc.encoding import sha256
from qrbtc.tx import TxOut, sighash

VEC = json.loads((Path(__file__).parent / "vectors" / "qrbtc_vault_vectors.json").read_text())


@pytest.fixture(scope="module")
def setup():
    keys = vault.make_keys("ML-DSA-44", TEST_SCHNORR_SECRET, TEST_PQ_SEED)
    info = vault.build_output(keys)
    spk = p2mr.script_pubkey(info.merkle_root)
    return keys, info, spk, [TxOut(100_000, spk)]


def _tx():
    return vault.example_spend_tx(sha256(b"qrbtc demo funding tx"), 100_000,
                                  bytes.fromhex("5220") + sha256(b"qrbtc demo destination"), 5_000)


def test_deterministic_vector(setup):
    keys, info, spk, prev = setup
    assert info.merkle_root.hex() == VEC["merkle_root"]
    assert spk.hex() == VEC["script_pubkey"]
    assert p2mr.address(info.merkle_root, "regtest") == VEC["regtest_address"]
    for path, exp in VEC["spends"].items():
        tx = _tx()
        w = vault.sign_spend(tx, 0, prev, info, keys, path, deterministic=True)
        assert sha256(p2mr.serialize_witness(w)).hex() == exp["witness_sha256"]
        assert tx.vsize() == exp["vsize"]


@pytest.mark.parametrize("path", ["schnorr", "pq", "hybrid"])
def test_valid_spend_and_tamper(setup, path):
    keys, info, spk, prev = setup
    tx = _tx()
    vault.sign_spend(tx, 0, prev, info, keys, path)
    assert vault.verify_input(tx, 0, prev) == path
    bad = copy.deepcopy(tx)
    bad.vout[0].value -= 1
    with pytest.raises(ValueError):
        vault.verify_input(bad, 0, prev)
    wrong_amount = [TxOut(99_999, spk)]
    with pytest.raises(ValueError):
        vault.verify_input(tx, 0, wrong_amount)


def test_signature_from_other_leaf_rejected(setup):
    keys, info, spk, prev = setup
    tx = _tx()
    w = vault.sign_spend(tx, 0, prev, info, keys, "pq")
    # move the pq stack onto the hybrid leaf's script: commitment holds, but tapleaf hash differs
    hyb = vault.leaf_index(info, "hybrid")
    tx.vin[0].witness = p2mr.build_witness(w[:2] + [bytes(64)], info, hyb)
    with pytest.raises(ValueError):
        vault.verify_input(tx, 0, prev)


def test_wrong_pq_pubkey_rejected(setup):
    keys, info, spk, prev = setup
    other = vault.make_keys("ML-DSA-44", TEST_SCHNORR_SECRET, sha256(b"another TEST ONLY seed"))
    tx = _tx()
    idx = vault.leaf_index(info, "pq")
    msg = sighash(tx, 0, prev, tapleaf_hash=info.leaves[idx].leaf_hash)
    from qrbtc import pq

    tx.vin[0].witness = p2mr.build_witness([pq.sign("ML-DSA-44", other.pq_sk, msg), other.pq_pk], info, idx)
    with pytest.raises(script.ScriptError, match="commitment"):
        vault.verify_input(tx, 0, prev)


def test_slh_dsa_vault():
    keys = vault.make_keys("SLH-DSA-SHA2-128f", TEST_SCHNORR_SECRET)
    info = vault.build_output(keys)
    prev = [TxOut(100_000, p2mr.script_pubkey(info.merkle_root))]
    tx = _tx()
    vault.sign_spend(tx, 0, prev, info, keys, "pq")
    assert vault.verify_input(tx, 0, prev) == "pq"


def test_leaf_templates():
    xonly = bytes(range(32))
    pk = bytes(1312)
    assert script.parse_leaf(script.schnorr_leaf(xonly)).kind == "schnorr"
    p = script.parse_leaf(script.pq_leaf("ML-DSA-44", pk))
    assert (p.kind, p.alg_id, p.commitment) == ("pq", 1, sha256(pk))
    assert script.parse_leaf(script.hybrid_leaf(xonly, "ML-DSA-44", pk)).kind == "hybrid"
    with pytest.raises(script.ScriptError):
        script.pq_leaf("ML-DSA-44", bytes(10))
    with pytest.raises(script.ScriptError):
        script.parse_leaf(b"\x51")
