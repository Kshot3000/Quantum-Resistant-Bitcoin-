import pytest

from qrbtc import p2mr
from qrbtc.encoding import sha256


def _two_leaf():
    a = p2mr.Leaf(b"\x51", name="a")
    b = p2mr.Leaf(b"\x52", name="b")
    info = p2mr.build_tree([a, b])
    return info, p2mr.script_pubkey(info.merkle_root)


def test_wrong_root_rejected():
    info, spk = _two_leaf()
    w = p2mr.build_witness([], info, 0)
    bad_spk = p2mr.script_pubkey(sha256(b"other"))
    with pytest.raises(p2mr.P2MRError, match="Merkle root mismatch"):
        p2mr.verify_commitment(bad_spk, w)


def test_parity_bit_must_be_one():
    info, spk = _two_leaf()
    w = p2mr.build_witness([], info, 0)
    w[-1] = bytes([w[-1][0] & 0xFE]) + w[-1][1:]
    with pytest.raises(p2mr.P2MRError, match="parity"):
        p2mr.verify_commitment(spk, w)


def test_bad_control_block_length():
    info, spk = _two_leaf()
    w = p2mr.build_witness([], info, 0)
    w[-1] = w[-1] + b"\x00"
    with pytest.raises(p2mr.P2MRError, match="1 \\+ 32"):
        p2mr.verify_commitment(spk, w)


def test_taproot_style_control_block_with_internal_key_rejected():
    info, spk = _two_leaf()
    w = p2mr.build_witness([], info, 0)
    w[-1] = w[-1][:1] + bytes(32) + w[-1][1:]  # P2TR-style 33+32m layout
    with pytest.raises(p2mr.P2MRError):
        p2mr.verify_commitment(spk, w)


def test_annex_handling():
    info, spk = _two_leaf()
    w = p2mr.build_witness([b"x"], info, 1, annex=b"\x50hello")
    spend = p2mr.verify_commitment(spk, w)
    assert spend.annex == b"\x50hello" and spend.stack == [b"x"]
    with pytest.raises(p2mr.P2MRError):
        p2mr.verify_commitment(spk, [info.leaves[0].script, b"\x50"])


def test_too_few_elements_and_non_p2mr():
    info, spk = _two_leaf()
    with pytest.raises(p2mr.P2MRError):
        p2mr.verify_commitment(spk, [b"\xc1"])
    with pytest.raises(p2mr.P2MRError, match="not P2MR"):
        p2mr.verify_commitment(b"\x51\x20" + bytes(32), p2mr.build_witness([], info, 0))


def test_single_leaf_depth_zero():
    leaf = p2mr.Leaf(b"\x51")
    info = p2mr.build_tree(leaf)
    assert info.merkle_root == leaf.leaf_hash
    assert info.control_block(0) == b"\xc1"
    spend = p2mr.verify_commitment(p2mr.script_pubkey(info.merkle_root), p2mr.build_witness([], info, 0))
    assert spend.depth == 0


def test_leaf_version_validation():
    with pytest.raises(p2mr.P2MRError):
        p2mr.Leaf(b"", leaf_version=0xC1)
    with pytest.raises(p2mr.P2MRError):
        p2mr.Leaf(b"", leaf_version=0x50)
