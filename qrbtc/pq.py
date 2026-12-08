"""Post-quantum signature wrappers (NIST FIPS 204 ML-DSA, FIPS 205 SLH-DSA).

No primitives are implemented here. Backends:
  * ``pqcrypto`` (Apache-2.0): ML-DSA-44/65/87 and SLH-DSA (SHA2/SHAKE, s/f variants)
  * ``dilithium-py`` (MIT): used only for *deterministic* ML-DSA key derivation from a
    32-byte seed (FIPS 204 ML-DSA.KeyGen_internal) and deterministic signing, so test
    vectors are reproducible. Signatures from either backend verify under the other.

All signatures use the FIPS "pure" mode with an empty context string.
Algorithm ids are this repo's own placeholders, NOT assigned by any BIP.
"""

from __future__ import annotations

import importlib
from dataclasses import dataclass


@dataclass(frozen=True)
class Scheme:
    alg_id: int
    name: str
    standard: str
    module: str  # pqcrypto.sign.<module>
    pubkey_size: int
    sig_size: int
    nist_level: int


SCHEMES: dict[str, Scheme] = {
    s.name: s
    for s in [
        Scheme(1, "ML-DSA-44", "FIPS 204", "ml_dsa_44", 1312, 2420, 2),
        Scheme(2, "ML-DSA-65", "FIPS 204", "ml_dsa_65", 1952, 3309, 3),
        Scheme(3, "ML-DSA-87", "FIPS 204", "ml_dsa_87", 2592, 4627, 5),
        Scheme(4, "SLH-DSA-SHA2-128s", "FIPS 205", "slh_dsa_sha2_128s", 32, 7856, 1),
        Scheme(5, "SLH-DSA-SHA2-128f", "FIPS 205", "slh_dsa_sha2_128f", 32, 17088, 1),
        Scheme(6, "SLH-DSA-SHAKE-128s", "FIPS 205", "slh_dsa_shake_128s", 32, 7856, 1),
    ]
}
BY_ID = {s.alg_id: s for s in SCHEMES.values()}

_DET = {"ML-DSA-44": "ML_DSA_44", "ML-DSA-65": "ML_DSA_65", "ML-DSA-87": "ML_DSA_87"}


def get(name_or_id: str | int) -> Scheme:
    if isinstance(name_or_id, int):
        if name_or_id not in BY_ID:
            raise KeyError(f"unknown PQ algorithm id {name_or_id}")
        return BY_ID[name_or_id]
    return SCHEMES[name_or_id]


def _backend(s: Scheme):
    return importlib.import_module(f"pqcrypto.sign.{s.module}")


def keygen(scheme: str | int, seed: bytes | None = None) -> tuple[bytes, bytes]:
    """Return (public_key, secret_key).

    ``seed`` (32 bytes) gives deterministic ML-DSA keys for TEST VECTORS ONLY.
    Never use a fixed or guessable seed for real keys.
    """
    s = get(scheme)
    if seed is not None:
        if s.name not in _DET:
            raise ValueError("deterministic keygen is only wired up for ML-DSA")
        if len(seed) != 32:
            raise ValueError("seed must be 32 bytes")
        from dilithium_py import ml_dsa

        return getattr(ml_dsa, _DET[s.name]).key_derive(seed)
    return _backend(s).keygen()


def sign(scheme: str | int, sk: bytes, msg: bytes, deterministic: bool = False) -> bytes:
    s = get(scheme)
    if deterministic:
        if s.name not in _DET:
            raise ValueError("deterministic signing is only wired up for ML-DSA")
        from dilithium_py import ml_dsa

        return getattr(ml_dsa, _DET[s.name]).sign(sk, msg, deterministic=True)
    return _backend(s).sign(sk, msg)


def verify(scheme: str | int, pk: bytes, msg: bytes, sig: bytes) -> bool:
    s = get(scheme)
    if len(pk) != s.pubkey_size or len(sig) != s.sig_size:
        return False
    try:
        _backend(s).verify(pk, msg, sig)
        return True
    except Exception:
        return False
