import importlib

import pytest

from qrbtc import pq

FAST = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128f"]


@pytest.mark.parametrize("name", list(pq.SCHEMES))
def test_declared_sizes_match_backend(name):
    s = pq.get(name)
    mod = importlib.import_module(f"pqcrypto.sign.{s.module}")
    assert (mod.PUBLIC_KEY_SIZE, mod.SIGNATURE_SIZE) == (s.pubkey_size, s.sig_size)


@pytest.mark.parametrize("name", FAST + ["SLH-DSA-SHA2-128s"])
def test_sign_verify_roundtrip(name):
    pk, sk = pq.keygen(name)
    sig = pq.sign(name, sk, b"msg")
    assert pq.verify(name, pk, b"msg", sig)
    assert not pq.verify(name, pk, b"msh", sig)
    bad = bytes([sig[0] ^ 1]) + sig[1:]
    assert not pq.verify(name, pk, b"msg", bad)


@pytest.mark.parametrize("name", ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"])
def test_deterministic_keys_cross_backend(name):
    seed = bytes(range(32))  # TEST ONLY
    pk1, sk1 = pq.keygen(name, seed=seed)
    pk2, _ = pq.keygen(name, seed=seed)
    assert pk1 == pk2
    sig = pq.sign(name, sk1, b"m", deterministic=True)
    assert sig == pq.sign(name, sk1, b"m", deterministic=True)
    assert pq.verify(name, pk1, b"m", sig)  # dilithium-py signature, pqcrypto verifier


def test_ids_and_errors():
    from qrbtc.pqsig import REGISTRY

    assert {k: a.name for k, a in REGISTRY.items()} == {
        0x01: "ML-DSA-44", 0x02: "ML-DSA-65", 0x10: "SLH-DSA-SHA2-128s", 0x20: "FN-DSA-512"}
    assert [a.validation_cost for a in REGISTRY.values()] == [200, 300, 2000, None]
    assert pq.SCHEMES["ML-DSA-44"].alg_id == 0x01 and pq.SCHEMES["ML-DSA-87"].alg_id is None
    with pytest.raises(ValueError):
        pq.keygen("SLH-DSA-SHA2-128s", seed=bytes(32))
    assert not pq.verify("ML-DSA-44", b"short", b"m", b"sig")
