"""Batch scanner tests. Derivation checked against the official BIP-32, BIP-84 and BIP-86 vectors."""

import re
from pathlib import Path

import pytest

from qrbtc import batch, exposure as ex

V = Path(__file__).parent / "vectors"
ZPUB84 = "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs"
XPUB86 = "xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ"


def _bip32_cases():
    text = (V / "bip32.mediawiki").read_text()
    text = text[: text.index("===Test vector 5===")]
    cases = []
    seed = None
    path = None
    for line in text.splitlines():
        m = re.match(r"Seed \(hex\): ([0-9a-f]+)", line)
        if m:
            seed = m.group(1)
        m = re.match(r"\* Chain (m(?:/\S+)?)", line)
        if m:
            path = m.group(1).replace("<sub>H</sub>", "'")
        m = re.match(r"\*\* ext pub: (\w+)", line)
        if m:
            cases.append((seed, path, m.group(1)))
    return cases


CASES = _bip32_cases()


@pytest.mark.parametrize("seed,path,xpub", CASES, ids=[f"{i}:{c[1]}" for i, c in enumerate(CASES)])
def test_bip32_official_vectors(seed, path, xpub):
    from embit import bip32

    root = bip32.HDKey.from_seed(bytes.fromhex(seed))
    node = root if path == "m" else root.derive(path)
    assert node.to_public().to_string() == xpub


def test_bip32_vector_count():
    assert len(CASES) == 17


def test_bip84_zpub_addresses():
    items = batch.expand(ZPUB84, count=2)  # SLIP-132 zpub implies P2WPKH
    got = {(it.path, it.address) for it in items}
    assert ("0/0", "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu") in got
    assert ("0/1", "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g") in got
    assert ("1/0", "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el") in got
    assert all(it.script_type == "p2wpkh" for it in items)


def test_bip86_taproot_descriptor():
    items = batch.expand(f"tr({XPUB86}/<0;1>/*)", count=2)
    got = {(it.path, it.address) for it in items}
    assert ("0/0", "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr") in got
    assert ("0/1", "bc1p4qhjn9zdvkux4e44uhx8tc55attvtyu358kutcqkudyccelu0was9fqzwh") in got
    assert ("1/0", "bc1p3qkhfews2uk44qtvauqyr2ttdsw7svhkl9nkm9s9c3x4ax5h60wqwruhk7") in got
    assert all(it.script_type == "p2tr" for it in items)


def test_bare_xpub_script_type_override():
    items = batch.expand(XPUB86, count=1, script_type="p2tr")
    assert {it.address for it in items} >= {"bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"}


def test_private_extended_keys_refused():
    items = batch.expand("xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi")
    assert items[0].error and "refused" in items[0].error
    assert "xprv" not in items[0].source


def test_file_list_totals_and_duplicates(tmp_path):
    f = tmp_path / "addrs.txt"
    f.write_text("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa\n# comment\n"
                 "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0\n"
                 "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa\nnotanaddress!\n")
    rep = batch.scan_batch([str(f)])
    assert rep["summary"]["items"] == 4
    cats = rep["summary"]["by_category"]
    assert cats[ex.HIDDEN_UNTIL_SPENT] == 1 and cats[ex.EXPOSED_ALWAYS] == 1
    assert rep["summary"]["unique"] == 2
    assert any(r.get("duplicate") for r in rep["results"])
    assert "kind,source" in batch.to_csv(rep)
    assert "Migration advice" in batch.to_text(rep)


def test_online_batch_with_fake_fetch():
    calls = []

    def fake(url):
        calls.append(url)
        return {"chain_stats": {"spent_txo_count": 1, "funded_txo_sum": 10, "spent_txo_sum": 5}}

    rep = batch.scan_batch([ZPUB84], count=1, online=True, fetch=fake)
    assert rep["summary"]["by_category"][ex.EXPOSED_REUSED] == 2  # receive + change
    assert len(calls) == 2


def test_invalid_descriptor_reported():
    items = batch.expand("wpkh(notakey/*)")
    assert items[0].error


def test_cli_batch(tmp_path, capsys):
    from qrbtc.cli import main

    f = tmp_path / "a.txt"
    f.write_text(ZPUB84 + "\n")
    assert main(["scan", str(f), "--count", "1", "--format", "json"]) == 0
    out = capsys.readouterr().out
    assert "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu" in out
