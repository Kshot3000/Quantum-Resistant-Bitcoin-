# Threat model

*Status: v0.1, Dec 2026. Numbers are cited. Where none is published, we say so.*

## 1. Adversary

A **cryptographically relevant quantum computer (CRQC)** that can run Shor's algorithm on 256-bit
elliptic-curve discrete logs (secp256k1). We do not assume any date. Planning inputs:

* Google Quantum AI (2026) estimates secp256k1 ECDLP at **≤1,200 logical qubits and ≤90M Toffoli gates**,
  or **≤1,450 logical qubits and ≤70M Toffoli gates**. On superconducting hardware with 10⁻³ physical
  error rates that means **< 500,000 physical qubits**, **~18–23 minutes** per run, and roughly
  **9–12 minutes** from a precomputed "primed" state once the public key is known
  ([whitepaper](https://quantumai.google/static/site-assets/downloads/cryptocurrency-whitepaper.pdf),
  [PRX Quantum, published 21 Aug 2026](https://journals.aps.org/prxquantum/abstract/10.1103/j3xf-bw18)).
  The paper separates "fast-clock" (superconducting, photonic) from "slow-clock" (neutral atom,
  trapped ion) architectures. Only fast-clock machines plausibly threaten keys during the mempool window.

## 2. What breaks and what doesn't

| Asset | Attack | Consequence |
|---|---|---|
| ECDSA / Schnorr signing keys | Shor: pubkey → privkey | **Theft** of any output whose key the attacker can see in time |
| Taproot output key | Shor on the tweaked output key | Key-path spend by the attacker, even if the script tree is safe |
| SHA-256 / HASH160 (addresses) | Grover: quadratic speed-up on preimages | Hash-locked keys stay hidden. 160-bit HASH160 has the smallest margin but is not the urgent problem. |
| SHA-256 proof-of-work | Grover-style mining | Not considered a near-term threat. Out of scope here. |

## 3. Exposure classes (what `qrbtc scan` reports)

| Class | Output types | When key is visible | Attack window |
|---|---|---|---|
| `EXPOSED_ALWAYS` | P2PK, bare multisig, **P2TR** | from funding | unlimited (long exposure) |
| `EXPOSED_REUSED` | P2PKH/P2WPKH/P2SH/P2WSH that have already spent | after first spend | unlimited (long exposure) |
| `HIDDEN_UNTIL_SPENT` | never-spent hash-based outputs | at spend, in mempool | minutes (short exposure) |
| `P2MR` | BIP-360 draft output | never in output; leaf key revealed at spend | short exposure only, unless the leaf uses a PQ signature |

Measured exposure (third-party full-UTXO trackers, snapshot about block 978,959–978,978, 5–6 Dec 2026):

* **~7.19M BTC (~35.7% of supply)** has a visible public key
  ([ChainQuery](https://chainquery.com/reports/quantum-exposure), [Bitcoin Years](https://bitcoinyears.com/quantum/)).
* Of that, **~1.90M BTC** is exposed by output type: **~1.70M BTC in P2PK** (mostly 2009–2010 coins,
  about 39k–44k outputs) and **~0.20M BTC in P2TR** (about 52M outputs)
  ([Written in Bitcoin](https://writteninbitcoin.com/en/quantum)).
* **~5.28M BTC** sits on hash-type addresses whose key is already on-chain because they spent before. The largest
  single bucket is **~2.15M BTC on reused P2WPKH addresses**, so the problem is current user behaviour,
  not only old coins ([ChainQuery](https://chainquery.com/reports/quantum-exposure)).
* These trackers count keys that appeared **in another form** differently, so treat the figures as approximate lower bounds.
  For example, the genesis-block key is in a P2PK output, but its P2PKH address has never spent.

## 4. Security goals for a quantum-resistant output

1. **G1, no long exposure:** the output and the unspent state reveal no ECC key. *(BIP-360 P2MR gives this.)*
2. **G2, no short exposure:** a spend is authorised by a signature a CRQC cannot forge in the mempool
   window. *(Needs a PQ signature opcode, which nobody has specified yet.)*
3. **G3, scheme agility:** an output can commit to more than one scheme, so a break of one PQ scheme is
   survivable (hybrid ECC+PQ and lattice+hash-based alternatives).
4. **G4, cheap until needed:** everyday spends should not pay PQ-sized fees before a CRQC exists.
5. **G5, migration path** for coins that are already exposed (BIP-361-style sunset and rescue protocols, Hourglass for P2PK).

## 5. Out of scope / known gaps

* Hash-only hidden keys still leak at spend time (short exposure) until G2 exists.
* One-time signatures (Lamport/WOTS via OP_CAT) break when a key signs twice. RBF and CPFP make that easy to trigger by accident.
* Side channels and implementation bugs in PQ libraries. This repo uses vetted libraries and is still prototype code.
* Social and consensus questions: whether to freeze or slow down exposed coins. We survey these in [landscape.md](landscape.md) and take no position.
