"""SigMsg checked against the official BIP-341 wallet test vectors (BSD-3-Clause)."""

import json
from pathlib import Path

from qrbtc.encoding import tagged_hash
from qrbtc.tx import Tx, TxOut, sig_msg

D = json.loads((Path(__file__).parent / "vectors" / "bip341_wallet_test_vectors.json").read_text())


def test_bip341_keypath_sigmsg_vectors():
    kp = D["keyPathSpending"][0]
    raw = bytes.fromhex(kp["given"]["rawUnsignedTx"])
    tx = Tx.parse(raw)
    assert tx.serialize().hex() == kp["given"]["rawUnsignedTx"]
    prevouts = [TxOut(u["amountSats"], bytes.fromhex(u["scriptPubKey"])) for u in kp["given"]["utxosSpent"]]
    n = 0
    for case in kp["inputSpending"]:
        g, inter = case["given"], case["intermediary"]
        m = b"\x00" + sig_msg(tx, g["txinIndex"], prevouts, g["hashType"])
        assert m.hex() == inter["sigMsg"]
        assert tagged_hash("TapSighash", m).hex() == inter["sigHash"]
        n += 1
    assert n == 7


def test_bip341_script_pubkey_vectors_tweak_sanity():
    # Only checks we can read the file; P2TR tweaking is out of scope (no key path in P2MR).
    assert len(D["scriptPubKey"]) >= 7
