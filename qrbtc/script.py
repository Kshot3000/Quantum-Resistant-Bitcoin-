"""Leaf-script templates for quantum-resistant P2MR outputs, plus a tiny evaluator.

HYPOTHETICAL CONSENSUS RULE (not part of BIP-360, not proposed anywhere as-is):
``OP_PQCHECKSIG`` is modelled on tapscript opcode 0xbb, which today is OP_SUCCESS187.
Because BIP-342 makes any script containing OP_SUCCESSx succeed unconditionally, a
future soft fork can give it a meaning, and (per Bitcoin Core's interpreter) OP_SUCCESS
handling happens before the 520-byte witness-element limit is checked, so such a fork
can define its own limits for PQ public keys and signatures.

Semantics used here:  <alg_id> <SHA256(pq_pubkey)> OP_PQCHECKSIG
  stack before: ... sig pubkey alg_id commitment
  fail unless SHA256(pubkey) == commitment and Verify_alg(pubkey, sighash, sig).
  push 1 on success.
Committing to SHA256(pubkey) keeps the leaf script small; the full PQ pubkey only
appears in the witness when spending.

This evaluator only understands the templates below. It is NOT a Script interpreter.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from . import pq
from .encoding import sha256

OP_CHECKSIG = 0xAC
OP_CHECKSIGVERIFY = 0xAD
OP_PQCHECKSIG = 0xBB  # placeholder: currently OP_SUCCESS187 in tapscript


class ScriptError(ValueError):
    pass


def _small_int(n: int) -> bytes:
    if not 1 <= n <= 16:
        raise ScriptError("alg id must be 1..16")
    return bytes([0x50 + n])


def schnorr_leaf(xonly_pubkey: bytes) -> bytes:
    """Classic BIP-342 leaf: <xonly> OP_CHECKSIG (what BIP-360's examples use)."""
    if len(xonly_pubkey) != 32:
        raise ScriptError("x-only pubkey must be 32 bytes")
    return b"\x20" + xonly_pubkey + bytes([OP_CHECKSIG])


def pq_leaf(scheme: str | int, pq_pubkey: bytes) -> bytes:
    s = pq.get(scheme)
    if len(pq_pubkey) != s.pubkey_size:
        raise ScriptError(f"{s.name} pubkey must be {s.pubkey_size} bytes")
    return _small_int(s.alg_id) + b"\x20" + sha256(pq_pubkey) + bytes([OP_PQCHECKSIG])


def hybrid_leaf(xonly_pubkey: bytes, scheme: str | int, pq_pubkey: bytes) -> bytes:
    """Both a Schnorr AND a PQ signature are required (defence in depth)."""
    if len(xonly_pubkey) != 32:
        raise ScriptError("x-only pubkey must be 32 bytes")
    return b"\x20" + xonly_pubkey + bytes([OP_CHECKSIGVERIFY]) + pq_leaf(scheme, pq_pubkey)


@dataclass
class Parsed:
    kind: str
    xonly: bytes | None = None
    alg_id: int | None = None
    commitment: bytes | None = None


def parse_leaf(script: bytes) -> Parsed:
    if len(script) == 34 and script[0] == 0x20 and script[33] == OP_CHECKSIG:
        return Parsed("schnorr", xonly=script[1:33])
    if len(script) == 35 and 0x51 <= script[0] <= 0x60 and script[1] == 0x20 and script[34] == OP_PQCHECKSIG:
        return Parsed("pq", alg_id=script[0] - 0x50, commitment=script[2:34])
    if (
        len(script) == 69
        and script[0] == 0x20
        and script[33] == OP_CHECKSIGVERIFY
        and parse_leaf(script[34:]).kind == "pq"
    ):
        p = parse_leaf(script[34:])
        return Parsed("hybrid", xonly=script[1:33], alg_id=p.alg_id, commitment=p.commitment)
    raise ScriptError("unsupported leaf template")


def schnorr_verify(xonly: bytes, msg32: bytes, sig: bytes) -> bool:
    from coincurve import PublicKeyXOnly

    if len(sig) != 64:  # SIGHASH_DEFAULT only in this prototype
        return False
    try:
        return PublicKeyXOnly(xonly).verify(sig, msg32)
    except Exception:
        return False


def _pq_check(p: Parsed, pk: bytes, sig: bytes, msg: bytes) -> None:
    if sha256(pk) != p.commitment:
        raise ScriptError("PQ public key does not match the leaf commitment")
    if not pq.verify(p.alg_id, pk, msg, sig):
        raise ScriptError("PQ signature invalid")


def evaluate(script: bytes, stack: list[bytes], msg32: bytes,
             schnorr: Callable[[bytes, bytes, bytes], bool] = schnorr_verify) -> None:
    """Evaluate a supported leaf against its initial witness stack. Raises on failure.

    Stack layouts (bottom -> top):
      schnorr: [schnorr_sig]
      pq:      [pq_sig, pq_pubkey]
      hybrid:  [pq_sig, pq_pubkey, schnorr_sig]
    """
    p = parse_leaf(script)
    if p.kind == "schnorr":
        if len(stack) != 1 or not schnorr(p.xonly, msg32, stack[0]):
            raise ScriptError("Schnorr signature invalid")
    elif p.kind == "pq":
        if len(stack) != 2:
            raise ScriptError("PQ leaf expects [sig, pubkey]")
        _pq_check(p, stack[1], stack[0], msg32)
    else:
        if len(stack) != 3:
            raise ScriptError("hybrid leaf expects [pq_sig, pq_pubkey, schnorr_sig]")
        if not schnorr(p.xonly, msg32, stack[2]):
            raise ScriptError("Schnorr signature invalid")
        _pq_check(p, stack[1], stack[0], msg32)
