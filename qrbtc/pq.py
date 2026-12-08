"""Post-quantum signature wrappers (NIST FIPS 204 ML-DSA, FIPS 205 SLH-DSA).

v0.3: consensus-facing rules (algorithm ids, key commitment, context string,
leaf version) live in ``qrbtc.pqsig`` and follow bitcoin/bips#2395. This module
is a thin convenience layer over the vetted libraries:

  * ``pqcrypto`` (Apache-2.0): ML-DSA-44/65/87 and SLH-DSA (SHA2/SHAKE, s/f variants)
  * ``dilithium-py`` (MIT): deterministic ML-DSA key derivation / signing for TEST VECTORS

Default context is #2395's ``"BIP360+"``; pass ``context=b""`` for plain FIPS mode.
The v0.1/v0.2 placeholder algorithm ids (1..6) were removed in v0.3.
"""

from __future__ import annotations

import importlib
from dataclasses import dataclass

from .pqsig import PQ_CONTEXT, REGISTRY


@dataclass(frozen=True)
class Scheme:
    alg_id: int | None  # #2395 registry id, None if not in the registry
    name: str
    standard: str
    module: str  # pqcrypto.sign.<module>
    pubkey_size: int
    sig_size: int
    validation_cost: int | None = None


def _id(name: str) -> int | None:
    for a in REGISTRY.values():
        if a.name == name:
            return a.alg_id
    return None


SCHEMES: dict[str, Scheme] = {
    s.name: s
    for s in [
        Scheme(_id("ML-DSA-44"), "ML-DSA-44", "FIPS 204", "ml_dsa_44", 1312, 2420, 200),
        Scheme(_id("ML-DSA-65"), "ML-DSA-65", "FIPS 204", "ml_dsa_65", 1952, 3309, 300),
        Scheme(None, "ML-DSA-87", "FIPS 204", "ml_dsa_87", 2592, 4627),
        Scheme(_id("SLH-DSA-SHA2-128s"), "SLH-DSA-SHA2-128s", "FIPS 205", "slh_dsa_sha2_128s", 32, 7856, 2000),
        Scheme(None, "SLH-DSA-SHA2-128f", "FIPS 205", "slh_dsa_sha2_128f", 32, 17088),
        Scheme(None, "SLH-DSA-SHAKE-128s", "FIPS 205", "slh_dsa_shake_128s", 32, 7856),
    ]
}

_DET = {"ML-DSA-44": "ML_DSA_44", "ML-DSA-65": "ML_DSA_65", "ML-DSA-87": "ML_DSA_87"}


def get(name: str) -> Scheme:
    return SCHEMES[name]


def _backend(s: Scheme):
    return importlib.import_module(f"pqcrypto.sign.{s.module}")


def keygen(scheme: str, seed: bytes | None = None) -> tuple[bytes, bytes]:
    """Return (public_key, secret_key). ``seed`` (32 bytes) gives deterministic
    ML-DSA keys for TEST VECTORS ONLY."""
    s = get(scheme)
    if seed is not None:
        if s.name not in _DET or len(seed) != 32:
            raise ValueError("deterministic keygen needs a 32-byte seed and ML-DSA")
        from dilithium_py import ml_dsa

        return getattr(ml_dsa, _DET[s.name]).key_derive(seed)
    return _backend(s).keygen()


def sign(scheme: str, sk: bytes, msg: bytes, deterministic: bool = False, context: bytes = PQ_CONTEXT) -> bytes:
    s = get(scheme)
    if deterministic:
        if s.name not in _DET:
            raise ValueError("deterministic signing is only wired up for ML-DSA")
        from dilithium_py import ml_dsa

        return getattr(ml_dsa, _DET[s.name]).sign(sk, msg, ctx=context, deterministic=True)
    return _backend(s).sign(sk, msg, context=context)


def verify(scheme: str, pk: bytes, msg: bytes, sig: bytes, context: bytes = PQ_CONTEXT) -> bool:
    s = get(scheme)
    if len(pk) != s.pubkey_size or len(sig) != s.sig_size:
        return False
    try:
        _backend(s).verify(pk, msg, sig, context=context)
        return True
    except Exception:
        return False
