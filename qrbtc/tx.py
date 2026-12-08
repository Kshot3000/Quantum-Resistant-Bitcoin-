"""Minimal Bitcoin transaction model, parser, and BIP-341/342 signature message.

Enough to parse real transactions for the exposure scanner and to compute the
exact message a P2MR leaf signature commits to (BIP-360 reuses BIP-342's
common signature message). Validated against the BIP-341 test vectors.
"""

from __future__ import annotations

import io
from dataclasses import dataclass, field

from .encoding import compact_size, hash256, read_compact_size, ser_bytes, sha256, tagged_hash

SIGHASH_DEFAULT = 0x00
SIGHASH_ALL = 0x01
SIGHASH_NONE = 0x02
SIGHASH_SINGLE = 0x03
SIGHASH_ANYONECANPAY = 0x80


@dataclass
class TxIn:
    txid: bytes  # internal byte order (as serialized)
    vout: int
    script_sig: bytes = b""
    sequence: int = 0xFFFFFFFF
    witness: list[bytes] = field(default_factory=list)

    @property
    def outpoint(self) -> bytes:
        return self.txid + self.vout.to_bytes(4, "little")


@dataclass
class TxOut:
    value: int
    script_pubkey: bytes

    def serialize(self) -> bytes:
        return self.value.to_bytes(8, "little") + ser_bytes(self.script_pubkey)


@dataclass
class Tx:
    version: int
    vin: list[TxIn]
    vout: list[TxOut]
    locktime: int = 0

    @property
    def has_witness(self) -> bool:
        return any(i.witness for i in self.vin)

    def serialize(self, include_witness: bool = True) -> bytes:
        wit = include_witness and self.has_witness
        out = self.version.to_bytes(4, "little")
        if wit:
            out += b"\x00\x01"
        out += compact_size(len(self.vin))
        for i in self.vin:
            out += i.outpoint + ser_bytes(i.script_sig) + i.sequence.to_bytes(4, "little")
        out += compact_size(len(self.vout))
        for o in self.vout:
            out += o.serialize()
        if wit:
            for i in self.vin:
                out += compact_size(len(i.witness)) + b"".join(ser_bytes(x) for x in i.witness)
        return out + self.locktime.to_bytes(4, "little")

    def txid(self) -> str:
        return hash256(self.serialize(False))[::-1].hex()

    def weight(self) -> int:
        base = len(self.serialize(False))
        total = len(self.serialize(True))
        return base * 3 + total

    def vsize(self) -> int:
        return (self.weight() + 3) // 4

    @classmethod
    def parse(cls, raw: bytes) -> "Tx":
        s = io.BytesIO(raw)

        def take(n: int) -> bytes:
            b = s.read(n)
            if len(b) != n:
                raise ValueError("truncated transaction")
            return b

        version = int.from_bytes(take(4), "little")
        n_in = read_compact_size(s)
        segwit = False
        if n_in == 0:
            flag = take(1)[0]
            if flag != 1:
                raise ValueError("bad segwit flag")
            segwit = True
            n_in = read_compact_size(s)
        vin = []
        for _ in range(n_in):
            txid = take(32)
            vout = int.from_bytes(take(4), "little")
            ss = take(read_compact_size(s))
            seq = int.from_bytes(take(4), "little")
            vin.append(TxIn(txid, vout, ss, seq))
        vout_list = []
        for _ in range(read_compact_size(s)):
            val = int.from_bytes(take(8), "little")
            vout_list.append(TxOut(val, take(read_compact_size(s))))
        if segwit:
            for i in vin:
                i.witness = [take(read_compact_size(s)) for _ in range(read_compact_size(s))]
        locktime = int.from_bytes(take(4), "little")
        if s.read(1):
            raise ValueError("trailing bytes after transaction")
        return cls(version, vin, vout_list, locktime)


def sig_msg(
    tx: Tx,
    input_index: int,
    prevouts: list[TxOut],
    hash_type: int = SIGHASH_DEFAULT,
    annex: bytes | None = None,
    tapleaf_hash: bytes | None = None,
    key_version: int = 0x00,
    codesep_pos: int = 0xFFFFFFFF,
) -> bytes:
    """BIP-341 SigMsg (ext_flag=0) or BIP-342 extension (ext_flag=1 when tapleaf_hash given)."""
    if hash_type not in (0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83):
        raise ValueError("invalid hash_type")
    if len(prevouts) != len(tx.vin):
        raise ValueError("need one prevout per input")
    ext_flag = 1 if tapleaf_hash is not None else 0
    out_type = SIGHASH_ALL if hash_type == SIGHASH_DEFAULT else hash_type & 3
    acp = bool(hash_type & SIGHASH_ANYONECANPAY)
    m = bytes([hash_type]) + tx.version.to_bytes(4, "little") + tx.locktime.to_bytes(4, "little")
    if not acp:
        m += sha256(b"".join(i.outpoint for i in tx.vin))
        m += sha256(b"".join(p.value.to_bytes(8, "little") for p in prevouts))
        m += sha256(b"".join(ser_bytes(p.script_pubkey) for p in prevouts))
        m += sha256(b"".join(i.sequence.to_bytes(4, "little") for i in tx.vin))
    if out_type == SIGHASH_ALL:
        m += sha256(b"".join(o.serialize() for o in tx.vout))
    spend_type = ext_flag * 2 + (1 if annex is not None else 0)
    m += bytes([spend_type])
    if acp:
        i = tx.vin[input_index]
        p = prevouts[input_index]
        m += i.outpoint + p.value.to_bytes(8, "little") + ser_bytes(p.script_pubkey)
        m += i.sequence.to_bytes(4, "little")
    else:
        m += input_index.to_bytes(4, "little")
    if annex is not None:
        m += sha256(ser_bytes(annex))
    if out_type == SIGHASH_SINGLE:
        if input_index >= len(tx.vout):
            raise ValueError("SIGHASH_SINGLE without matching output")
        m += sha256(tx.vout[input_index].serialize())
    if ext_flag:
        m += tapleaf_hash + bytes([key_version]) + codesep_pos.to_bytes(4, "little")
    return m


def sighash(*args, **kwargs) -> bytes:
    """TapSighash = tagged_hash("TapSighash", 0x00 || SigMsg(...))."""
    return tagged_hash("TapSighash", b"\x00" + sig_msg(*args, **kwargs))
