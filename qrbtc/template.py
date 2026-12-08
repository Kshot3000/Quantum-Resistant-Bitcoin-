"""#2395 "Recommended wallet template": two-leaf P2MR output (L119-131).

            root
           /    \\
   A (hybrid)   B (backup)
   0xC2         0xC2
   <xonly> OP_CHECKSIGVERIFY <C_mldsa> OP_CHECKSIGPQ
                <C_slhdsa> OP_CHECKSIGPQ

Witness (excluding script and control block):
   A: [pq_sig, pk_mldsa, schnorr_sig]   (bottom -> top)
   B: [pq_sig, pk_slhdsa]

Both leaves use leaf version 0xC2. The PR pins P2MR + 0xC2 to one soft fork, so
nothing here works on mainnet. Research / regtest only.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from . import p2mr, pqsig
from .tx import Tx, TxOut


@dataclass
class TemplateKeys:
    schnorr_secret: bytes
    xonly: bytes
    ml_name: str
    ml_pk: bytes     # raw ML-DSA public key
    ml_sk: bytes
    slh_pk: bytes    # raw SLH-DSA public key
    slh_sk: bytes
    _cache: dict = field(default_factory=dict, repr=False)


def make_keys(ml_name: str = "ML-DSA-44", schnorr_secret: bytes | None = None,
              ml_seed: bytes | None = None, slh_keys: tuple[bytes, bytes] | None = None) -> TemplateKeys:
    """``slh_keys`` lets TEST VECTORS pin the (randomized) SLH-DSA keypair; never reuse a pinned key."""
    from coincurve import PrivateKey, PublicKeyXOnly

    k = PrivateKey(schnorr_secret) if schnorr_secret else PrivateKey()
    ml_pk, ml_sk = pqsig.keygen(ml_name, ml_seed)
    slh_pk, slh_sk = slh_keys if slh_keys is not None else pqsig.keygen("SLH-DSA-SHA2-128s")
    return TemplateKeys(k.secret, PublicKeyXOnly.from_secret(k.secret).format(), ml_name, ml_pk, ml_sk,
                        slh_pk, slh_sk)


def build_template(keys: TemplateKeys) -> p2mr.TreeInfo:
    c_ml = pqsig.key_commitment(pqsig.witness_pubkey(keys.ml_name, keys.ml_pk))
    c_slh = pqsig.key_commitment(pqsig.witness_pubkey("SLH-DSA-SHA2-128s", keys.slh_pk))
    return p2mr.build_tree([
        p2mr.Leaf(pqsig.hybrid_leaf(keys.xonly, c_ml), pqsig.PQ_LEAF_VERSION, "A"),
        p2mr.Leaf(pqsig.pq_leaf(c_slh), pqsig.PQ_LEAF_VERSION, "B"),
    ])


def _idx(info: p2mr.TreeInfo, name: str) -> int:
    return [lf.name for lf in info.leaves].index(name)


def sign_spend(tx: Tx, i: int, prevouts: list[TxOut], info: p2mr.TreeInfo, keys: TemplateKeys,
               leaf: str = "A", deterministic: bool = False, pq_hash_type: int = 0x00,
               schnorr_hash_type: int = 0x00) -> list[bytes]:
    from coincurve import PrivateKey

    idx = _idx(info, leaf)
    lh = info.leaves[idx].leaf_hash
    aux = bytes(32) if deterministic else None

    def pq_part(name: str, sk: bytes, raw_pk: bytes) -> list[bytes]:
        m = pqsig.pq_sighash(tx, i, prevouts, pq_hash_type, tapleaf_hash=lh)
        det = deterministic and pqsig.alg(name).name in ("ML-DSA-44", "ML-DSA-65")
        sig = pqsig.pq_sign(name, sk, m, det)
        if pq_hash_type != pqsig.SIGHASH_DEFAULT:
            sig += bytes([pq_hash_type])
        return [sig, pqsig.witness_pubkey(name, raw_pk)]

    if leaf == "A":
        stack = pq_part(keys.ml_name, keys.ml_sk, keys.ml_pk)
        m = pqsig.schnorr_sighash(tx, i, prevouts, schnorr_hash_type, tapleaf_hash=lh)
        s = PrivateKey(keys.schnorr_secret).sign_schnorr(m, aux)
        if schnorr_hash_type != pqsig.SIGHASH_DEFAULT:
            s += bytes([schnorr_hash_type])
        stack.append(s)
    elif leaf == "B":
        stack = pq_part("SLH-DSA-SHA2-128s", keys.slh_sk, keys.slh_pk)
    else:
        raise ValueError("leaf must be 'A' or 'B'")
    w = p2mr.build_witness(stack, info, idx)
    tx.vin[i].witness = w
    return w


@dataclass
class VerifyReport:
    valid: bool
    leaf: str
    leaf_version: int
    validation_cost: int
    budget: int
    notes: list[str]
    error: str | None = None


def verify_input(tx: Tx, i: int, prevouts: list[TxOut]) -> VerifyReport:
    """P2MR commitment check (BIP-360) + leaf execution under #2395 rules (depth-0 executed)."""
    spend = p2mr.verify_commitment(prevouts[i].script_pubkey, tx.vin[i].witness)
    witness_size = sum(len(x) for x in tx.vin[i].witness) + len(p2mr.compact_size(len(tx.vin[i].witness)))
    budget = pqsig.BUDGET_BASE + witness_size
    lh = spend.tapleaf_hash

    def schnorr_msg(ht: int) -> bytes:
        return pqsig.schnorr_sighash(tx, i, prevouts, ht, spend.annex, lh)

    def pq_msg(ht: int) -> bytes:
        return pqsig.pq_sighash(tx, i, prevouts, ht, spend.annex, lh)

    ctx = pqsig.EvalContext(schnorr_msg, pq_msg, spend.annex)
    name = "?"
    try:
        res = pqsig.execute_leaf(spend.script, spend.stack, spend.leaf_version, ctx)
    except pqsig.PQScriptError as e:
        return VerifyReport(False, name, spend.leaf_version, 0, budget, [], str(e))
    if not res.success:
        return VerifyReport(False, name, spend.leaf_version, res.validation_cost, budget, res.notes,
                            "leaf did not end with a single true value")
    if res.validation_cost > budget:
        return VerifyReport(False, name, spend.leaf_version, res.validation_cost, budget, res.notes,
                            "validation budget exceeded")
    return VerifyReport(True, name, spend.leaf_version, res.validation_cost, budget, res.notes)
