"""bitcoin/bips#2395 "P2MR with Post-Quantum Signatures": leaf version 0xC2 rules.

Implemented against PR head commit 5edc019bb23f2e604657b071e51ebaf188ec2c57
(file bip-p2mr-pq-signatures.mediawiki, 205 lines). The PR is an OPEN, unnumbered
draft; nothing here is consensus. Research / regtest only.

Rules implemented (line numbers refer to the pinned file):
  * PQ leaf version 0xC2; 0xC0 stays plain tapscript (L68-70)
  * OP_CHECKSIGPQ = 0xbb, OP_CHECKSIGPQVERIFY = 0xbc; stack <sig> <pk> <C> (L72-78)
  * C = tagged_hash("BIP360PQ/Key", pk), pk = alg_id || pk_bytes (L82-85)
  * unknown alg_id -> success (L91); empty sig -> 0 / fail (L92)
  * sig one byte longer than the algorithm size carries a sighash byte (L93)
  * BIP-342 signature message with ext_flag = 1 and key_version = 0x01 (L94)
  * pure mode with context string "BIP360+" (L95)
  * registry: 0x01 ML-DSA-44, 0x02 ML-DSA-65, 0x10 SLH-DSA-SHA2-128s, 0x20 FN-DSA-512
    reserved; provisional validation costs 200 / 300 / 2000 / TBD (L97-109)
  * initial witness elements in 0xC2 up to 8,192 bytes (L115)
  * depth-zero spends execute the script (L64-66)

Not modelled: tapscript resource limits beyond these checks (e.g. the 201-opcode
limit), and the exact accounting of the BIP-342 budget for non-PQ checks.
"""

from __future__ import annotations

import importlib
from dataclasses import dataclass, field
from typing import Callable

from .encoding import ser_bytes, tagged_hash
from .tx import Tx, TxOut, sighash

PQ_LEAF_VERSION = 0xC2
TAPSCRIPT_LEAF_VERSION = 0xC0
OP_CHECKSIG = 0xAC
OP_CHECKSIGVERIFY = 0xAD
OP_CHECKSIGPQ = 0xBB
OP_CHECKSIGPQVERIFY = 0xBC
PQ_KEY_TAG = "BIP360PQ/Key"
PQ_CONTEXT = b"BIP360+"
PQ_KEY_VERSION = 0x01
MAX_INITIAL_ELEMENT_C2 = 8192
MAX_ELEMENT_EXECUTION = 520
BUDGET_BASE = 50  # BIP-342: budget = 50 + witness size in bytes

SIGHASH_DEFAULT = 0x00
SIGHASH_ALL = 0x01
SIGHASH_NONE = 0x02
SIGHASH_SINGLE = 0x03
SIGHASH_ANYONECANPAY = 0x80

PR_PIN = "bitcoin/bips#2395 @ 5edc019bb23f2e604657b071e51ebaf188ec2c57"


@dataclass(frozen=True)
class PQAlg:
    alg_id: int
    name: str
    standard: str
    module: str | None
    pubkey_size: int
    sig_size: int
    validation_cost: int | None  # provisional, from the PR
    reserved: bool = False


REGISTRY: dict[int, PQAlg] = {
    0x01: PQAlg(0x01, "ML-DSA-44", "FIPS 204", "ml_dsa_44", 1312, 2420, 200),
    0x02: PQAlg(0x02, "ML-DSA-65", "FIPS 204", "ml_dsa_65", 1952, 3309, 300),
    0x10: PQAlg(0x10, "SLH-DSA-SHA2-128s", "FIPS 205", "slh_dsa_sha2_128s", 32, 7856, 2000),
    0x20: PQAlg(0x20, "FN-DSA-512", "reserved pending standardisation and review", None, 897, 666, None, True),
}
BY_NAME = {a.name: a for a in REGISTRY.values()}

_DET = {"ML-DSA-44": "ML_DSA_44", "ML-DSA-65": "ML_DSA_65"}


class PQScriptError(ValueError):
    """Script fails."""


def alg(name_or_id: str | int) -> PQAlg:
    a = REGISTRY[name_or_id] if isinstance(name_or_id, int) else BY_NAME[name_or_id]
    return a


def _usable(a: PQAlg) -> None:
    if a.reserved or a.module is None:
        raise PQScriptError(f"{a.name} (alg_id 0x{a.alg_id:02x}) is reserved in #2395; not implemented")


# ---------------------------------------------------------------- keys / sigs

def keygen(name_or_id: str | int, seed: bytes | None = None) -> tuple[bytes, bytes]:
    """(pk_bytes, sk). ``seed`` (32 B, ML-DSA only) is for TEST VECTORS ONLY."""
    a = alg(name_or_id)
    _usable(a)
    if seed is not None:
        if a.name not in _DET or len(seed) != 32:
            raise ValueError("deterministic keygen needs a 32-byte seed and ML-DSA")
        from dilithium_py import ml_dsa

        return getattr(ml_dsa, _DET[a.name]).key_derive(seed)
    return importlib.import_module(f"pqcrypto.sign.{a.module}").keygen()


def witness_pubkey(name_or_id: str | int, pk_bytes: bytes) -> bytes:
    """pk = alg_id || pk_bytes (L84)."""
    a = alg(name_or_id)
    _usable(a)
    if len(pk_bytes) != a.pubkey_size:
        raise PQScriptError(f"{a.name} public key must be {a.pubkey_size} bytes")
    return bytes([a.alg_id]) + pk_bytes


def key_commitment(pk: bytes) -> bytes:
    """C = tagged_hash("BIP360PQ/Key", pk) (L83)."""
    return tagged_hash(PQ_KEY_TAG, pk)


def pq_sign(name_or_id: str | int, sk: bytes, msg: bytes, deterministic: bool = False) -> bytes:
    a = alg(name_or_id)
    _usable(a)
    if deterministic:
        if a.name not in _DET:
            raise ValueError("deterministic signing only wired for ML-DSA")
        from dilithium_py import ml_dsa

        return getattr(ml_dsa, _DET[a.name]).sign(sk, msg, ctx=PQ_CONTEXT, deterministic=True)
    return importlib.import_module(f"pqcrypto.sign.{a.module}").sign(sk, msg, context=PQ_CONTEXT)


def pq_verify(a: PQAlg, pk_bytes: bytes, msg: bytes, sig: bytes) -> bool:
    try:
        importlib.import_module(f"pqcrypto.sign.{a.module}").verify(pk_bytes, msg, sig, context=PQ_CONTEXT)
        return True
    except Exception:
        return False


# ---------------------------------------------------------------- leaf scripts

def push(data: bytes) -> bytes:
    n = len(data)
    if n < 0x4C:
        return bytes([n]) + data
    if n <= 0xFF:
        return b"\x4c" + bytes([n]) + data
    if n <= 0xFFFF:
        return b"\x4d" + n.to_bytes(2, "little") + data
    raise ValueError("push too large")


def schnorr_leaf(xonly: bytes) -> bytes:
    return push(xonly) + bytes([OP_CHECKSIG])


def pq_leaf(commitment: bytes, verify_variant: bool = False) -> bytes:
    """Leaf B: <C> OP_CHECKSIGPQ (L128)."""
    return push(commitment) + bytes([OP_CHECKSIGPQVERIFY if verify_variant else OP_CHECKSIGPQ])


def hybrid_leaf(xonly: bytes, commitment: bytes) -> bytes:
    """Leaf A: <xonly_pk> OP_CHECKSIGVERIFY <C_mldsa> OP_CHECKSIGPQ (L126)."""
    return push(xonly) + bytes([OP_CHECKSIGVERIFY]) + push(commitment) + bytes([OP_CHECKSIGPQ])


# ---------------------------------------------------------------- sighash

def pq_sighash(tx: Tx, input_index: int, prevouts: list[TxOut], hash_type: int = SIGHASH_DEFAULT,
               annex: bytes | None = None, tapleaf_hash: bytes | None = None,
               codesep_pos: int = 0xFFFFFFFF) -> bytes:
    """L94: BIP-342 message, ext_flag = 1 (tapleaf hash present), key_version = 0x01."""
    if tapleaf_hash is None:
        raise ValueError("PQ sighash needs the tapleaf hash")
    return sighash(tx, input_index, prevouts, hash_type, annex, tapleaf_hash, PQ_KEY_VERSION, codesep_pos)


def schnorr_sighash(tx: Tx, input_index: int, prevouts: list[TxOut], hash_type: int = SIGHASH_DEFAULT,
                    annex: bytes | None = None, tapleaf_hash: bytes | None = None,
                    codesep_pos: int = 0xFFFFFFFF) -> bytes:
    """BIP-342 message with key_version = 0x00 for OP_CHECKSIG(VERIFY)."""
    return sighash(tx, input_index, prevouts, hash_type, annex, tapleaf_hash, 0x00, codesep_pos)


def default_schnorr_verify(xonly: bytes, msg32: bytes, sig64: bytes) -> bool:
    from coincurve import PublicKeyXOnly

    try:
        return PublicKeyXOnly(xonly).verify(sig64, msg32)
    except Exception:
        return False


# ---------------------------------------------------------------- evaluator

@dataclass
class EvalContext:
    schnorr_msg: Callable[[int], bytes]
    pq_msg: Callable[[int], bytes]
    annex: bytes | None = None
    schnorr_verify: Callable[[bytes, bytes, bytes], bool] = default_schnorr_verify
    pq_verify: Callable[[PQAlg, bytes, bytes, bytes], bool] = pq_verify


@dataclass
class EvalResult:
    stack: list[bytes]
    validation_cost: int = 0
    notes: list[str] = field(default_factory=list)

    @property
    def success(self) -> bool:
        return len(self.stack) == 1 and self.stack[0] not in (b"", b"\x00")


def _split_sighash(sig: bytes, size: int) -> tuple[bytes, int]:
    if len(sig) == size:
        return sig, SIGHASH_DEFAULT
    if len(sig) == size + 1:
        return sig[:-1], sig[-1]
    raise PQScriptError("invalid signature length")


def _check_hashtype(ht: int) -> int:
    if ht not in (0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83):
        raise PQScriptError("invalid sighash type")
    return ht


def _pq_op(stack: list[bytes], ctx: EvalContext, verify_variant: bool, res: EvalResult) -> None:
    if len(stack) < 3:
        raise PQScriptError("OP_CHECKSIGPQ: not enough stack elements")
    c = stack.pop()
    pk = stack.pop()
    sig = stack.pop()
    if len(c) != 32 or len(pk) == 0:  # L89
        raise PQScriptError("OP_CHECKSIGPQ: C must be 32 bytes and pk non-empty")
    if key_commitment(pk) != c:  # L90
        raise PQScriptError("OP_CHECKSIGPQ: key commitment mismatch")
    alg_id = pk[0]
    ok = True
    if alg_id not in REGISTRY or REGISTRY[alg_id].reserved:  # L91
        res.notes.append(f"unknown alg_id 0x{alg_id:02x}: succeeds")
    else:
        a = REGISTRY[alg_id]
        res.validation_cost += a.validation_cost or 0  # L116
        if len(sig) == 0:  # L92
            if verify_variant:
                raise PQScriptError("OP_CHECKSIGPQVERIFY: empty signature")
            ok = False
        else:
            body, ht = _split_sighash(sig, a.sig_size)  # L93
            _check_hashtype(ht)
            if len(pk) - 1 != a.pubkey_size:
                raise PQScriptError("OP_CHECKSIGPQ: wrong public key size for alg_id")
            if not ctx.pq_verify(a, pk[1:], ctx.pq_msg(ht), body):  # L95
                raise PQScriptError("OP_CHECKSIGPQ: PQ signature invalid")
    if not verify_variant:
        stack.append(b"\x01" if ok else b"")


def _schnorr_op(stack: list[bytes], ctx: EvalContext, verify_variant: bool) -> None:
    if len(stack) < 2:
        raise PQScriptError("OP_CHECKSIG: not enough stack elements")
    pubkey = stack.pop()
    sig = stack.pop()
    if len(pubkey) != 32:  # BIP-342: unknown public key types succeed
        ok = True
    elif len(sig) == 0:
        if verify_variant:
            raise PQScriptError("OP_CHECKSIGVERIFY: empty signature")
        ok = False
    else:
        body, ht = _split_sighash(sig, 64)
        _check_hashtype(ht)
        if not ctx.schnorr_verify(pubkey, ctx.schnorr_msg(ht), body):
            raise PQScriptError("Schnorr signature invalid")
        ok = True
    if not verify_variant:
        stack.append(b"\x01" if ok else b"")


def execute_leaf(script: bytes, initial_stack: list[bytes], leaf_version: int, ctx: EvalContext) -> EvalResult:
    """Execute the supported tapscript subset for leaf versions 0xC0 and 0xC2.

    Supports data pushes and OP_CHECKSIG / OP_CHECKSIGVERIFY / OP_CHECKSIGPQ /
    OP_CHECKSIGPQVERIFY (0xbb/0xbc only in 0xC2; in 0xC0 they are OP_SUCCESSx).
    Leaf versions other than 0xC0/0xC2 succeed without execution (upgrade hook).
    """
    res = EvalResult(list(initial_stack))
    if leaf_version not in (TAPSCRIPT_LEAF_VERSION, PQ_LEAF_VERSION):
        res.notes.append("unknown leaf version: succeeds (BIP-342)")
        res.stack = [b"\x01"]
        return res
    if leaf_version == PQ_LEAF_VERSION:
        for x in initial_stack:
            if len(x) > MAX_INITIAL_ELEMENT_C2:  # L115
                raise PQScriptError("initial witness element exceeds 8,192 bytes")
    else:
        for x in initial_stack:
            if len(x) > MAX_ELEMENT_EXECUTION:
                raise PQScriptError("initial witness element exceeds 520 bytes")
    i = 0
    while i < len(script):
        op = script[i]
        i += 1
        if op == 0x00:
            res.stack.append(b"")
        elif 0x01 <= op <= 0x4B:
            res.stack.append(script[i:i + op]); i += op
        elif op in (0x4C, 0x4D):
            ln = 1 if op == 0x4C else 2
            n = int.from_bytes(script[i:i + ln], "little"); i += ln
            data = script[i:i + n]; i += n
            if leaf_version == TAPSCRIPT_LEAF_VERSION and len(data) > MAX_ELEMENT_EXECUTION:
                raise PQScriptError("pushed element exceeds 520 bytes")
            res.stack.append(data)
        elif 0x51 <= op <= 0x60:
            res.stack.append(bytes([op - 0x50]))
        elif op in (OP_CHECKSIG, OP_CHECKSIGVERIFY):
            _schnorr_op(res.stack, ctx, op == OP_CHECKSIGVERIFY)
        elif op in (OP_CHECKSIGPQ, OP_CHECKSIGPQVERIFY):
            if leaf_version == TAPSCRIPT_LEAF_VERSION:
                res.notes.append(f"OP_SUCCESS 0x{op:02x} in leaf 0xC0: succeeds")
                return res
            _pq_op(res.stack, ctx, op == OP_CHECKSIGPQVERIFY, res)
        else:
            raise PQScriptError(f"opcode 0x{op:02x} not supported by this prototype evaluator")
    return res
