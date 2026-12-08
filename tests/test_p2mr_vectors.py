"""BIP-360 official construction vectors (bitcoin/bips, bip-0360/ref-impl, BSD-3-Clause)."""

import json
from pathlib import Path

import pytest

from qrbtc import p2mr

VEC = json.loads((Path(__file__).parent / "vectors" / "bip360_p2mr_construction.json").read_text())["test_vectors"]
OK = [v for v in VEC if "error" not in v["expected"]]
ERR = [v for v in VEC if "error" in v["expected"]]


@pytest.mark.parametrize("v", OK, ids=[v["id"] for v in OK])
def test_construction(v):
    info = p2mr.build_tree(p2mr.tree_from_bip_json(v["given"]["scriptTree"]))
    assert [lf.leaf_hash.hex() for lf in info.leaves] == v["intermediary"]["leafHashes"]
    assert info.merkle_root.hex() == v["intermediary"]["merkleRoot"]
    assert p2mr.script_pubkey(info.merkle_root).hex() == v["expected"]["scriptPubKey"]
    assert p2mr.address(info.merkle_root, "mainnet") == v["expected"]["bip350Address"]
    assert [info.control_block(i).hex() for i in range(len(info.leaves))] == v["expected"]["scriptPathControlBlocks"]
    net, prog = p2mr.decode_address(v["expected"]["bip350Address"])
    assert (net, prog) == ("mainnet", info.merkle_root)


@pytest.mark.parametrize("v", OK, ids=[v["id"] for v in OK])
def test_every_leaf_verifies_against_commitment(v):
    info = p2mr.build_tree(p2mr.tree_from_bip_json(v["given"]["scriptTree"]))
    spk = p2mr.script_pubkey(info.merkle_root)
    for i in range(len(info.leaves)):
        spend = p2mr.verify_commitment(spk, p2mr.build_witness([b"\x01"], info, i))
        assert spend.script == info.leaves[i].script


@pytest.mark.parametrize("v", ERR, ids=[v["id"] for v in ERR])
def test_error_vectors(v):
    with pytest.raises(p2mr.P2MRError):
        p2mr.build_tree(p2mr.tree_from_bip_json(v["given"].get("scriptTree")))


def test_address_prefixes():
    root = bytes(range(32))
    assert p2mr.address(root, "mainnet").startswith("bc1z")
    assert p2mr.address(root, "testnet").startswith("tb1z")
    assert p2mr.address(root, "regtest").startswith("bcrt1z")
