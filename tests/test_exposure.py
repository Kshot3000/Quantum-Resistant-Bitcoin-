import pytest

from qrbtc import exposure as ex
from qrbtc import p2mr
from qrbtc.tx import Tx, TxIn, TxOut

GENESIS_PK = ("04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e5"
              "1ec112de5c384df7ba0b8d578a4c702b6bf11d5f")


@pytest.mark.parametrize("spk,kind,cat", [
    ("41" + GENESIS_PK + "ac", "p2pk", ex.EXPOSED_ALWAYS),
    ("76a914" + "11" * 20 + "88ac", "p2pkh", ex.HIDDEN_UNTIL_SPENT),
    ("a914" + "11" * 20 + "87", "p2sh", ex.HIDDEN_UNTIL_SPENT),
    ("0014" + "11" * 20, "p2wpkh", ex.HIDDEN_UNTIL_SPENT),
    ("0020" + "11" * 32, "p2wsh", ex.HIDDEN_UNTIL_SPENT),
    ("5120" + "11" * 32, "p2tr", ex.EXPOSED_ALWAYS),
    ("5220" + "11" * 32, "p2mr", ex.P2MR),
    ("6a0568656c6c6f", "op_return", ex.NOT_APPLICABLE),
    ("5121" + "02" + "11" * 32 + "51ae", "multisig", ex.EXPOSED_ALWAYS),
    ("deadbeef", "unknown", ex.UNKNOWN),
])
def test_classify(spk, kind, cat):
    f = ex.scan_script(bytes.fromhex(spk))
    assert (f.script_type, f.category) == (kind, cat)


@pytest.mark.parametrize("addr,kind,net", [
    ("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "p2pkh", "mainnet"),
    ("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", "p2sh", "mainnet"),
    ("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "p2wpkh", "mainnet"),  # BIP-173 vector
    ("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", "p2tr", "mainnet"),  # BIP-350 vector
    ("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", "p2wpkh", "testnet"),
])
def test_addresses(addr, kind, net):
    f = ex.scan_address(addr)
    assert (f.script_type, f.network) == (kind, net)


def test_p2mr_address_roundtrip():
    addr = p2mr.address(bytes(32), "regtest")
    assert ex.scan_address(addr).category == ex.P2MR


def test_bad_address():
    with pytest.raises(ValueError):
        ex.scan_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb")


def test_online_lookup_uses_injected_fetch():
    calls = []

    def fake(url):
        calls.append(url)
        return {"chain_stats": {"spent_txo_count": 3, "funded_txo_sum": 500, "spent_txo_sum": 200}}

    f = ex.scan_address("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", online=True, fetch=fake)
    assert f.category == ex.EXPOSED_REUSED and "300 sat" in f.explanation
    assert calls == ["https://mempool.space/api/address/bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"]
    f2 = ex.scan_address("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", online=True,
                         fetch=lambda u: {"chain_stats": {"spent_txo_count": 0}})
    assert f2.category == ex.HIDDEN_UNTIL_SPENT


def test_scan_tx_reveals_keys():
    pub = bytes.fromhex("02" + "ab" * 32)
    sig = bytes(71)
    tx = Tx(2, [
        TxIn(bytes(32), 0, b"", 0xFFFFFFFF, [sig, pub]),                      # P2WPKH spend
        TxIn(bytes(32), 1, b"", 0xFFFFFFFF, [bytes(64)]),                      # P2TR key path
        TxIn(bytes(32), 2, b"", 0xFFFFFFFF, [b"\x51", b"\xc0" + bytes(32)]),   # P2TR script path
    ], [TxOut(1000, bytes.fromhex("5120" + "22" * 32)), TxOut(0, bytes.fromhex("6a00"))])
    r = ex.scan_tx(tx.serialize())
    assert r["txid"] == tx.txid()
    assert r["inputs"][0]["spend_type"] == "p2wpkh" and r["inputs"][0]["revealed_pubkeys"] == [pub.hex()]
    assert r["inputs"][1]["spend_type"] == "p2tr-keypath"
    assert r["inputs"][2]["spend_type"] == "p2tr-scriptpath"
    assert r["outputs"][0]["category"] == ex.EXPOSED_ALWAYS
    assert r["outputs"][1]["category"] == ex.NOT_APPLICABLE


def test_scan_legacy_p2pkh_input():
    pub = bytes.fromhex("03" + "cd" * 32)
    ss = bytes([71]) + bytes(71) + bytes([33]) + pub
    tx = Tx(1, [TxIn(bytes(32), 0, ss)], [TxOut(1, bytes.fromhex("0014" + "11" * 20))])
    r = ex.scan(tx.serialize().hex())
    assert r["inputs"][0]["spend_type"] == "p2pkh"
    assert r["inputs"][0]["revealed_pubkeys"] == [pub.hex()]


def test_scan_autodetect():
    assert ex.scan("5120" + "11" * 32)["category"] == ex.EXPOSED_ALWAYS
    assert ex.scan("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")["script_type"] == "p2pkh"


def test_cli_runs(capsys):
    from qrbtc.cli import main

    assert main(["scan", "5220" + "11" * 32]) == 0
    assert "P2MR" in capsys.readouterr().out
    assert main(["sizes", "--depth", "1"]) == 0
