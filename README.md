# Quantum-Resistant Bitcoin

Research, specs and working prototype code for moving Bitcoin to quantum-resistant outputs.

> [!WARNING]
> **Research / regtest code. Not for mainnet funds.** BIP-360 (P2MR) is a *draft* soft fork with no
> activation. The post-quantum opcode used here (`OP_CHECKSIGPQ`, from the open draft bitcoin/bips#2395) is **not consensus**
> that no BIP defines. Any `bc1z...` / `bcrt1z...` output this code makes is anyone-can-spend on
> today's Bitcoin. The keys in the demo and tests come from **public, labelled test seeds**.
> Never send real coins to them.

## The threat in one minute

| Primitive | Used for | Quantum attack | Effect |
|---|---|---|---|
| secp256k1 ECDSA / BIP-340 Schnorr | every signature | **Shor's algorithm** solves the discrete log | private key recovered from a **public key**: coins can be stolen |
| SHA-256 / RIPEMD-160 | addresses, txids, mining | **Grover's algorithm**: at most a quadratic speed-up | 256-bit hashes keep a large margin; this is not the urgent problem |

So the risk is **public keys that are visible on-chain**:

* **Long exposure**: the key sits on-chain for a long time. That covers P2PK outputs, bare multisig, **every Taproot output** (the output *is* a key) and any address that has already spent once. Third-party trackers using full-UTXO scans put this at about **7.19M BTC (~35.7% of supply)** in early Dec 2026: ~1.90M BTC exposed by output type (≈1.70M P2PK + ≈0.20M P2TR) and ~5.28M BTC exposed because the address had already spent ([ChainQuery](https://chainquery.com/reports/quantum-exposure), [Bitcoin Years](https://bitcoinyears.com/quantum/), [Written in Bitcoin](https://writteninbitcoin.com/en/quantum)).
* **Short exposure**: any spend reveals its key in the mempool until confirmed. Google Quantum AI's 2026 paper estimates secp256k1 ECDLP at ≤1,200 logical qubits / ≤90M Toffoli gates (or ≤1,450 / ≤70M). On assumed superconducting hardware that means under 500k physical qubits, ~18–23 min per run, and ~9–12 min from a "primed" state, which is close to the 10-minute block interval ([paper](https://quantumai.google/static/site-assets/downloads/cryptocurrency-whitepaper.pdf), [PRX Quantum](https://journals.aps.org/prxquantum/abstract/10.1103/j3xf-bw18)).

Details: [docs/threat-model.md](docs/threat-model.md) · proposal survey: [docs/landscape.md](docs/landscape.md) · this repo's design: [docs/design.md](docs/design.md).

## What this repo does (v0.3)

`qrbtc` is a small Python package:

| Module | What it does | Status |
|---|---|---|
| `qrbtc/p2mr.py` | **BIP-360 Pay-to-Merkle-Root**: script tree → Merkle root, `OP_2 <32B>` scriptPubKey, bech32m `bc1z`/`tb1z`/`bcrt1z` addresses, control blocks, witness building, and the BIP-360 commitment checks (parity bit, `1+32m` control block, annex) | Matches **all official BIP-360 construction vectors** |
| `qrbtc/tx.py` | Tx parser/serializer, weight/vsize, **BIP-341/342 signature message** (the message a P2MR leaf signs) | Matches **all 7 BIP-341 sigMsg/sigHash vectors** |
| `qrbtc/pq.py` | ML-DSA-44/65/87 (FIPS 204) and SLH-DSA (FIPS 205) keygen, sign and verify through vetted libraries. No crypto is hand-rolled. | Round-trips. Signs with #2395 context `"BIP360+"` by default. |
| `qrbtc/pqsig.py` | **bitcoin/bips#2395 rules**: PQ leaf version 0xC2, `OP_CHECKSIGPQ`/`OP_CHECKSIGPQVERIFY` (0xbb/0xbc), registry (`0x01` ML-DSA-44, `0x02` ML-DSA-65, `0x10` SLH-DSA-SHA2-128s, `0x20` FN-DSA-512 reserved), commitment `tagged_hash("BIP360PQ/Key", alg_id \|\| pk)`, `key_version 0x01`, context `"BIP360+"`, unknown-id-succeeds, provisional costs 200/300/2000 | Pinned to #2395 @ `5edc019b` (open draft) |
| `qrbtc/template.py` | The #2395 **recommended two-leaf template**: leaf A = Schnorr + ML-DSA hybrid, leaf B = SLH-DSA-128s backup. Build, sign and verify spends; reject tampering | Prototype |
| `qrbtc/sizes.py` | Input vbytes and fee comparison: P2PKH/P2WPKH/P2TR vs P2MR with each PQ scheme | Reproduces BIP-360's 66 B / 135 B witness figures |
| `qrbtc/exposure.py` | **Quantum-exposure scanner** for an address, scriptPubKey or raw tx: is the key exposed and why. Offline by default; `--online` asks mempool.space, which needs no API key, whether an address has spent. | Usable today |
| `qrbtc/batch.py` | **Batch mode** (v0.2): files of addresses, xpubs/ypubs/zpubs/tpubs (receive + change chains), output descriptors; text/JSON/CSV reports with totals and migration advice. xprv refused. Derivation via `embit` (MIT), tested on official BIP-32/84/86 vectors. | Usable today |

## Quickstart

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest -q

python -m qrbtc demo           # build a P2MR+ML-DSA output, spend it 3 ways, tamper-test
python -m qrbtc sizes --depth 2 --feerate 10
python -m qrbtc scan 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa
python -m qrbtc scan bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0
python -m qrbtc scan <address> --online     # optional: has this address already spent?
python -m qrbtc scan <raw tx hex>           # which inputs revealed keys, which outputs are exposed
python -m qrbtc scan addresses.txt          # batch: file of addresses / xpubs / descriptors
python -m qrbtc scan <zpub> --count 20      # 20 receive + 20 change addresses
python -m qrbtc scan "tr(<xpub>/<0;1>/*)" --format csv
```

Input cost at depth 1 (from `qrbtc sizes`): P2TR key path is **57.5 vB**, a P2MR Schnorr leaf **74.8 vB**, P2MR + ML-DSA-44 **993 vB (~17x)**, and P2MR + SLH-DSA-SHA2-128s **2,032 vB (~35x)**. Post-quantum signatures are big. Picking the scheme is the central fee and blockspace trade-off ([design.md](docs/design.md#4-size-and-fee-trade-offs)).

## More docs
* [docs/scanner.md](docs/scanner.md): batch scanner usage, verdicts, migration advice with sources.
* [docs/pq-opcode-spec.md](docs/pq-opcode-spec.md): **discussion draft (not a BIP)** for a PQ signature check in P2MR
  leaves. Aligned with [bitcoin/bips#2395](https://github.com/bitcoin/bips/pull/2395); includes benchmarks.
* [docs/review-notes-bips-2395.md](docs/review-notes-bips-2395.md): constructive review comments on #2395 (draft, not posted).
* [benchmarks/results.md](benchmarks/results.md): ML-DSA-44/65 and SLH-DSA-128s/128f keygen, sign and verify timings
  (`python tools/bench_pq.py`).
* [docs/outreach/](docs/outreach/): draft discussion post, draft Coinbase note and a list of relevant communities.
  **Drafts only; nothing has been posted or sent.**

## What is real vs. what needs a soft fork

* **Real today:** the exposure scanner, the size and fee analysis, and the P2MR construction that matches the draft BIP vectors.
* **Needs BIP-360 activation:** spending a SegWit v2 P2MR output with any meaning. Today nodes treat it as anyone-can-spend.
* **Needs a further soft fork that does not exist yet:** `OP_CHECKSIGPQ` in leaf version 0xC2 (#2395, open draft), or any PQ signature opcode. BIP-360's authors say PQ signatures will be a separate proposal, and BIP-361 lists "TBD Post Quantum Signature BIP" as a requirement.

## Roadmap

1. **v0.1–v0.2:** P2MR construction, first PQ leaf prototype, sighash, sizes, exposure scanner (incl. batch mode).
1a. **v0.3:** aligned with bitcoin/bips#2395 (leaf 0xC2, registry, tagged-hash commitment); review notes in [docs/review-notes-bips-2395.md](docs/review-notes-bips-2395.md).
2. **Regtest node:** run the vault flow against a regtest Bitcoin Core branch with P2MR (e.g. the independent `bitcoin-p2mr` prototype), with an `OP_CHECKSIGPQ` (leaf 0xC2) patch behind a regtest-only flag.
3. **PQ opcode spec draft:** opcode semantics, size limits, validation-weight cost per scheme, algorithm agility.
4. ~~Batch exposure reports~~ Done in v0.2 ([docs/scanner.md](docs/scanner.md)).
5. **Rescue research:** commit-reveal and STARK proof-of-seed ideas for coins that are already exposed (see landscape).

## Contributing / License

See [CONTRIBUTING.md](CONTRIBUTING.md). MIT © 2026 Kshot. `qrbtc/segwit_addr.py` is the BIP-350 reference code (MIT, Pieter Wuille). The test vectors in `tests/vectors/bip*` come from the [bitcoin/bips](https://github.com/bitcoin/bips) repository (BSD-3-Clause).
