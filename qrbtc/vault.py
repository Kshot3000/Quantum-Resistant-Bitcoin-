"""End-to-end prototype: a quantum-resistant P2MR output and a signed spend.

Tree layout (default):           root
                                /    \
                         schnorr      [pq, hybrid]

* schnorr leaf: cheap everyday spend while ECC is still safe. Its key stays hidden
  inside the tree until used (long-exposure resistant, per BIP-360).
* pq leaf: ML-DSA/SLH-DSA spend for after a CRQC exists (needs a future soft fork).
* hybrid leaf: Schnorr AND PQ, in case the new PQ scheme itself is broken.

REGTEST / RESEARCH ONLY.
"""

from __future__ import annotations

from dataclasses import dataclass

from . import p2mr, pq, script
from .tx import Tx, TxIn, TxOut, sighash


@dataclass
class QRKeys:
    schnorr_secret: bytes
    xonly: bytes
    scheme: str
    pq_pk: bytes
    pq_sk: bytes


def make_keys(scheme: str = "ML-DSA-44", schnorr_secret: bytes | None = None,
              pq_seed: bytes | None = None) -> QRKeys:
    from coincurve import PrivateKey, PublicKeyXOnly

    k = PrivateKey(schnorr_secret) if schnorr_secret else PrivateKey()
    xonly = PublicKeyXOnly.from_secret(k.secret).format()
    pk, sk = pq.keygen(scheme, seed=pq_seed)
    return QRKeys(k.secret, xonly, scheme, pk, sk)


def build_output(keys: QRKeys) -> p2mr.TreeInfo:
    leaves = [
        p2mr.Leaf(script.schnorr_leaf(keys.xonly), name="schnorr"),
        [
            p2mr.Leaf(script.pq_leaf(keys.scheme, keys.pq_pk), name="pq"),
            p2mr.Leaf(script.hybrid_leaf(keys.xonly, keys.scheme, keys.pq_pk), name="hybrid"),
        ],
    ]
    return p2mr.build_tree(leaves)


def leaf_index(info: p2mr.TreeInfo, name: str) -> int:
    return [lf.name for lf in info.leaves].index(name)


def sign_spend(tx: Tx, input_index: int, prevouts: list[TxOut], info: p2mr.TreeInfo,
               keys: QRKeys, path: str = "pq", deterministic: bool = False) -> list[bytes]:
    """Fill tx.vin[input_index].witness for the chosen leaf and return it."""
    from coincurve import PrivateKey

    idx = leaf_index(info, path)
    leaf = info.leaves[idx]
    msg = sighash(tx, input_index, prevouts, tapleaf_hash=leaf.leaf_hash)
    aux = bytes(32) if deterministic else None
    if path == "schnorr":
        stack = [PrivateKey(keys.schnorr_secret).sign_schnorr(msg, aux)]
    elif path == "pq":
        stack = [pq.sign(keys.scheme, keys.pq_sk, msg, deterministic), keys.pq_pk]
    elif path == "hybrid":
        stack = [pq.sign(keys.scheme, keys.pq_sk, msg, deterministic), keys.pq_pk,
                 PrivateKey(keys.schnorr_secret).sign_schnorr(msg, aux)]
    else:
        raise ValueError(path)
    w = p2mr.build_witness(stack, info, idx)
    tx.vin[input_index].witness = w
    return w


def verify_input(tx: Tx, input_index: int, prevouts: list[TxOut],
                 execute_depth0: bool = True) -> str:
    """Full prototype validation of one P2MR input. Returns the leaf kind spent.

    ``execute_depth0``: the current BIP-360 text says a depth-0 (single-leaf) spend
    succeeds WITHOUT executing the script; open PR bitcoin/bips#2388 would restore
    execution. We execute by default (safer); pass False to mirror the draft text.
    """
    spk = prevouts[input_index].script_pubkey
    spend = p2mr.verify_commitment(spk, tx.vin[input_index].witness)
    if spend.depth == 0 and not execute_depth0:
        return "unexecuted-depth0"
    if spend.leaf_version != p2mr.TAPSCRIPT_LEAF_VERSION:
        return "unknown-leaf-version (succeeds under BIP-342 upgrade rules)"
    msg = sighash(tx, input_index, prevouts, annex=spend.annex, tapleaf_hash=spend.tapleaf_hash)
    script.evaluate(spend.script, spend.stack, msg)
    return script.parse_leaf(spend.script).kind


def example_spend_tx(prev_txid: bytes, value: int, dest_spk: bytes, fee: int) -> Tx:
    return Tx(2, [TxIn(prev_txid, 0, b"", 0xFFFFFFFD)], [TxOut(value - fee, dest_spk)], 0)
