from qrbtc import sizes


def rows(depth=1):
    return {r.name: r for r in sizes.table(depth)}


def test_bip360_example_sizes():
    r = rows(1)
    assert r["P2TR key path"].witness_bytes == 66  # BIP-360 "Transaction Size and Fees"
    assert r["P2MR Schnorr leaf"].witness_bytes == 135  # BIP-360 depth-1 example
    assert r["P2MR Schnorr leaf"].witness_bytes - r["P2TR key path"].witness_bytes == 69
    for m in range(1, 8):
        assert rows(m)["P2MR Schnorr leaf"].witness_bytes == 103 + 32 * m


def test_known_vsizes():
    r = rows(1)
    assert r["P2WPKH"].vbytes == 68.0
    assert r["P2TR key path"].vbytes == 57.5


def test_pq_costs_more_and_ordering():
    r = rows(1)
    assert r["P2MR 0xC2 + ML-DSA-44"].vbytes < r["P2MR 0xC2 + ML-DSA-65"].vbytes < r["P2MR 0xC2 + ML-DSA-87"].vbytes
    assert r["P2MR 0xC2 + SLH-DSA-SHA2-128s"].vbytes < r["P2MR 0xC2 + SLH-DSA-SHA2-128f"].vbytes
    assert r["P2MR 0xC2 + ML-DSA-44"].vbytes > 10 * r["P2TR key path"].vbytes
    assert "sat/vB" in sizes.render()
