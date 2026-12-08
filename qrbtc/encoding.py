"""Small serialization helpers (CompactSize, hashing, base58check).

These are encodings and wrappers around hashlib, not new cryptographic primitives.
"""

from __future__ import annotations

import hashlib
import io

B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def hash256(b: bytes) -> bytes:
    return sha256(sha256(b))


def hash160(b: bytes) -> bytes:
    return hashlib.new("ripemd160", sha256(b)).digest()


def tagged_hash(tag: str, msg: bytes) -> bytes:
    """BIP-340 tagged hash: SHA256(SHA256(tag) || SHA256(tag) || msg)."""
    t = sha256(tag.encode())
    return sha256(t + t + msg)


def compact_size(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def read_compact_size(s: io.BytesIO) -> int:
    b = s.read(1)
    if len(b) != 1:
        raise ValueError("truncated CompactSize")
    n = b[0]
    if n < 0xFD:
        return n
    size = {0xFD: 2, 0xFE: 4, 0xFF: 8}[n]
    raw = s.read(size)
    if len(raw) != size:
        raise ValueError("truncated CompactSize")
    return int.from_bytes(raw, "little")


def ser_bytes(b: bytes) -> bytes:
    """CompactSize length prefix + bytes."""
    return compact_size(len(b)) + b


def b58decode_check(s: str) -> bytes:
    n = 0
    for ch in s:
        idx = B58_ALPHABET.find(ch)
        if idx < 0:
            raise ValueError(f"invalid base58 character {ch!r}")
        n = n * 58 + idx
    full = n.to_bytes((n.bit_length() + 7) // 8, "big")
    pad = len(s) - len(s.lstrip("1"))
    full = b"\x00" * pad + full
    if len(full) < 5:
        raise ValueError("base58 string too short")
    payload, checksum = full[:-4], full[-4:]
    if hash256(payload)[:4] != checksum:
        raise ValueError("bad base58 checksum")
    return payload


def b58encode_check(payload: bytes) -> str:
    full = payload + hash256(payload)[:4]
    n = int.from_bytes(full, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58_ALPHABET[r] + out
    pad = len(full) - len(full.lstrip(b"\x00"))
    return "1" * pad + out
