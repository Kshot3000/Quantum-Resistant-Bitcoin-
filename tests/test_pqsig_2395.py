"""Rules from bitcoin/bips#2395 @ 5edc019bb23f2e604657b071e51ebaf188ec2c57."""

import copy
import json
from pathlib import Path

import pytest

from qrbtc import p2mr, pqsig, template
from qrbtc.demo import TEST_PQ_SEED, TEST_SCHNORR_SECRET, example_spend_tx
from qrbtc.encoding import sha256, tagged_hash
from qrbtc.tx import TxOut, sig_msg

VEC = json.loads((Path(__file__).parent / "vectors" / "qrbtc_2395_template_vectors.json").read_text())


@pytest.fixture(scope="module")
def setup():
    slh = VEC["test_only_slh_keys"]
    keys = template.make_keys("ML-DSA-44", TEST_SCHNORR_SECRET, TEST_PQ_SEED,
                              (bytes.fromhex(slh["pk"]), bytes.fromhex(slh["sk"])))
    info = template.build_template(keys)
    spk = p2mr.script_pubkey(info.merkle_root)
    return keys, info, spk, [TxOut(100_000, spk)]


def _tx():
    return example_spend_tx(sha256(b"qrbtc demo funding tx"), 100_000,
                            bytes.fromhex("5220") + sha256(b"qrbtc demo destination"), 5_000)


def test_constants_match_pr():
    assert pqsig.PQ_LEAF_VERSION == 0xC2
    assert (pqsig.OP_CHECKSIGPQ, pqsig.OP_CHECKSIGPQVERIFY) == (0xBB, 0xBC)
    assert pqsig.PQ_CONTEXT == b"BIP360+"
    assert pqsig.PQ_KEY_VERSION == 0x01
    assert pqsig.MAX_INITIAL_ELEMENT_C2 == 8192


def test_commitment_is_tagged_hash_over_algid_and_key():
    pk = pqsig.witness_pubkey("ML-DSA-44", bytes(1312))
    assert pk[0] == 0x01 and len(pk) == 1313
    assert pqsig.key_commitment(pk) == tagged_hash("BIP360PQ/Key", pk)
    assert pqsig.key_commitment(pk) != sha256(pk[1:])


def test_leaf_scripts_match_pr_templates(setup):
    _, info, _, _ = setup
    a, b = info.leaves
    assert (a.name, b.name) == ("A", "B")
    assert a.leaf_version == b.leaf_version == 0xC2
    # A: <xonly> OP_CHECKSIGVERIFY <C> OP_CHECKSIGPQ = 34 + 1 + 33 + 1
    assert len(a.script) == 69 - 1 and a.script[33] == 0xAD and a.script[-1] == 0xBB
    # B: <C> OP_CHECKSIGPQ
    assert len(b.script) == 34 and b.script[-1] == 0xBB
    assert info.control_block(0)[0] == 0xC3  # leaf version | parity bit 1


def test_generated_vectors(setup):
    keys, info, spk, prev = setup
    case = next(c for c in VEC["cases"] if c["leaf_a_ml_dsa"] == "ML-DSA-44")
    assert info.merkle_root.hex() == case["merkle_root"]
    assert spk.hex() == case["script_pubkey"]
    assert p2mr.address(info.merkle_root, "regtest") == case["regtest_address"]
    assert [info.control_block(i).hex() for i in range(2)] == [lf["control_block"] for lf in case["leaves"]]
    tx = _tx()
    w = template.sign_spend(tx, 0, prev, info, keys, "A", deterministic=True)
    assert [x.hex() for x in w] == case["leaf_a_spend"]["witness"]
    assert tx.vsize() == case["leaf_a_spend"]["vsize"]


@pytest.mark.parametrize("leaf", ["A", "B"])
def test_valid_spend_and_tamper(setup, leaf):
    keys, info, spk, prev = setup
    tx = _tx()
    template.sign_spend(tx, 0, prev, info, keys, leaf)
    r = template.verify_input(tx, 0, prev)
    assert r.valid, r.error
    assert r.validation_cost == (200 if leaf == "A" else 2000)
    bad = copy.deepcopy(tx)
    bad.vout[0].value -= 1
    assert not template.verify_input(bad, 0, prev).valid
    assert not template.verify_input(tx, 0, [TxOut(99_999, spk)]).valid


def test_key_version_separates_pq_and_schnorr(setup):
    keys, info, spk, prev = setup
    tx = _tx()
    lh = info.leaves[0].leaf_hash
    pq_m = pqsig.pq_sighash(tx, 0, prev, tapleaf_hash=lh)
    sn_m = pqsig.schnorr_sighash(tx, 0, prev, tapleaf_hash=lh)
    assert pq_m != sn_m
    raw_pq = sig_msg(tx, 0, prev, tapleaf_hash=lh, key_version=0x01)
    raw_sn = sig_msg(tx, 0, prev, tapleaf_hash=lh, key_version=0x00)
    i = [j for j in range(len(raw_pq)) if raw_pq[j] != raw_sn[j]]
    assert len(i) == 1 and raw_pq[i[0]] == 0x01  # only the key_version byte differs


def test_context_string_required():
    pk, sk = pqsig.keygen("ML-DSA-44")
    sig = pqsig.pq_sign("ML-DSA-44", sk, b"m")
    assert pqsig.pq_verify(pqsig.REGISTRY[1], pk, b"m", sig)
    from pqcrypto.sign import ml_dsa_44
    with pytest.raises(Exception):
        ml_dsa_44.verify(pk, b"m", sig)  # empty context must fail


def test_hybrid_needs_both_signatures(setup):
    keys, info, spk, prev = setup
    tx = _tx()
    w = template.sign_spend(tx, 0, prev, info, keys, "A")
    # corrupt the Schnorr signature (top of initial stack = w[2])
    bad = copy.deepcopy(tx)
    bad.vin[0].witness[2] = bytes([w[2][0] ^ 1]) + w[2][1:]
    r = template.verify_input(bad, 0, prev)
    assert not r.valid and "Schnorr" in r.error
    # corrupt the PQ signature (w[0])
    bad = copy.deepcopy(tx)
    bad.vin[0].witness[0] = bytes([w[0][0] ^ 1]) + w[0][1:]
    r = template.verify_input(bad, 0, prev)
    assert not r.valid and "PQ signature invalid" in r.error
    # empty PQ signature on leaf A: OP_CHECKSIGPQ pushes 0 -> leaf not true
    bad = copy.deepcopy(tx)
    bad.vin[0].witness[0] = b""
    assert not template.verify_input(bad, 0, prev).valid


def test_wrong_pq_key_rejected(setup):
    keys, info, spk, prev = setup
    other = template.make_keys("ML-DSA-44", TEST_SCHNORR_SECRET, sha256(b"another TEST ONLY seed"))
    tx = _tx()
    idx = 1
    lh = info.leaves[idx].leaf_hash
    m = pqsig.pq_sighash(tx, 0, prev, tapleaf_hash=lh)
    wpk = pqsig.witness_pubkey("SLH-DSA-SHA2-128s", other.slh_pk)
    tx.vin[0].witness = p2mr.build_witness([pqsig.pq_sign("SLH-DSA-SHA2-128s", other.slh_sk, m), wpk], info, idx)
    r = template.verify_input(tx, 0, prev)
    assert not r.valid and "commitment" in r.error


def _leaf_ctx(msg=b"\x11" * 32):
    return pqsig.EvalContext(lambda ht: msg, lambda ht: msg)


def test_unknown_alg_id_succeeds():
    pk = b"\x7f" + b"\x01\x02"  # unregistered alg_id
    script = pqsig.pq_leaf(pqsig.key_commitment(pk))
    res = pqsig.execute_leaf(script, [b"", pk], 0xC2, _leaf_ctx())
    assert res.success and any("unknown alg_id" in n for n in res.notes)
    # ...even with an empty signature (the commitment alone makes it spendable)
    res = pqsig.execute_leaf(script, [b"garbage", pk], 0xC2, _leaf_ctx())
    assert res.success
    # VERIFY variant "continues" without pushing (L91): a lone <C> OP_CHECKSIGPQVERIFY leaf ends empty -> fails
    res = pqsig.execute_leaf(pqsig.pq_leaf(pqsig.key_commitment(pk), verify_variant=True), [b"", pk], 0xC2, _leaf_ctx())
    assert not res.success


def test_reserved_fndsa_treated_as_unknown():
    pk = b"\x20" + bytes(897)
    res = pqsig.execute_leaf(pqsig.pq_leaf(pqsig.key_commitment(pk)), [b"sig", pk], 0xC2, _leaf_ctx())
    assert res.success and res.validation_cost == 0


def test_empty_signature_rules():
    keys = template.make_keys("ML-DSA-44", TEST_SCHNORR_SECRET, TEST_PQ_SEED)
    pk = pqsig.witness_pubkey("SLH-DSA-SHA2-128s", keys.slh_pk)
    c = pqsig.key_commitment(pk)
    res = pqsig.execute_leaf(pqsig.pq_leaf(c), [b"", pk], 0xC2, _leaf_ctx())
    assert not res.success and res.stack == [b""]
    with pytest.raises(pqsig.PQScriptError, match="empty"):
        pqsig.execute_leaf(pqsig.pq_leaf(c, verify_variant=True), [b"", pk], 0xC2, _leaf_ctx())


def test_element_size_limits():
    big = bytes(9000)
    with pytest.raises(pqsig.PQScriptError, match="8,192"):
        pqsig.execute_leaf(b"\x51", [big], 0xC2, _leaf_ctx())
    with pytest.raises(pqsig.PQScriptError, match="520"):
        pqsig.execute_leaf(b"\x51", [bytes(600)], 0xC0, _leaf_ctx())
    pqsig.execute_leaf(b"\x51", [bytes(7000)], 0xC2, _leaf_ctx())  # ok in 0xC2


def test_sighash_suffix_and_invalid_hashtype(setup):
    keys, info, spk, prev = setup
    tx = _tx()
    template.sign_spend(tx, 0, prev, info, keys, "A", pq_hash_type=0x01, schnorr_hash_type=0x01)
    assert template.verify_input(tx, 0, prev).valid
    bad = copy.deepcopy(tx)
    s = bad.vin[0].witness[0]
    bad.vin[0].witness[0] = s[:-1] + b"\x04"
    assert not template.verify_input(bad, 0, prev).valid


def test_mldsa65_template():
    keys = template.make_keys("ML-DSA-65", TEST_SCHNORR_SECRET, TEST_PQ_SEED)
    info = template.build_template(keys)
    prev = [TxOut(100_000, p2mr.script_pubkey(info.merkle_root))]
    tx = _tx()
    template.sign_spend(tx, 0, prev, info, keys, "A", deterministic=True)
    r = template.verify_input(tx, 0, prev)
    assert r.valid and r.validation_cost == 300
