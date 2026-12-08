<!--
DRAFT. Not posted. For Kshot to review. Suggested venues (in order):
  1. Delving Bitcoin, Protocol Design: https://delvingbitcoin.org/c/protocol-design/7
  2. bitcoin-dev mailing list: https://groups.google.com/g/bitcoindev
Suggested title:
  Measurements for PQ signature checks in P2MR leaves (sizes, verification cost) + an exposure scanner
-->

Hi all,

I'm sharing a small open-source research repo,
[Kshot3000/Quantum-Resistant-Bitcoin-](https://github.com/Kshot3000/Quantum-Resistant-Bitcoin-), and would
appreciate feedback. It is **not a proposal**. It is a set of measurements and a prototype, meant to be useful
alongside the PQ-signature work already under review:

* [bitcoin/bips#2395: P2MR with Post-Quantum Signatures](https://github.com/bitcoin/bips/pull/2395)
  (PQ leaf version 0xC2, algorithm-agile `OP_CHECKSIGPQ`)
* [bitcoin/bips#2398: P2MR ML-DSA-65 Transaction Authorization](https://github.com/bitcoin/bips/pull/2398)
* [bitcoin/bips#2388: restore depth-zero script execution](https://github.com/bitcoin/bips/pull/2388)
* [bitcoin/bips#2294: BIP362 output public-key exposure classification](https://github.com/bitcoin/bips/pull/2294)

**What's in it**

1. **BIP-360 P2MR construction** (Python) that reproduces every official BIP-360 construction test vector, plus
   BIP-341 signature-message vectors. On top of it, a 3-leaf "vault" tree (Schnorr / PQ / hybrid Schnorr+PQ) with
   ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) through existing libraries (`pqcrypto`, `dilithium-py`). This is
   research/regtest only. The PQ opcode is hypothetical until a soft fork defines one.
2. **An implementation of the #2395 PQ signature-check rules** (`qrbtc/pqsig.py`, pinned to #2395 commit `5edc019b`),
   plus our [discussion draft](https://github.com/Kshot3000/Quantum-Resistant-Bitcoin-/blob/main/docs/pq-opcode-spec.md)
   and unpublished [review notes](https://github.com/Kshot3000/Quantum-Resistant-Bitcoin-/blob/main/docs/review-notes-bips-2395.md):
   [docs/pq-opcode-spec.md](https://github.com/Kshot3000/Quantum-Resistant-Bitcoin-/blob/main/docs/pq-opcode-spec.md).
   It is deliberately aligned with #2395: the `alg_id` goes in the first byte of the witness public key, the script holds
   `tagged_hash("BIP360PQ/Key", pk)`, unknown ids succeed, and it uses the same registry.
3. **An exposure scanner** that gives a verdict for addresses, files of addresses, xpubs/zpubs and output descriptors. It
   works offline; `--online` asks mempool.space, with no API key. It refuses xprv. It lines up with the
   BIP362 categories but is only a user tool.

**Size data** (input vB, depth-1 tree; witness bytes discounted 4×):

| Input | vB | × P2TR key path |
|---|---:|---:|
| P2TR key path | 57.5 | 1.0 |
| P2MR Schnorr leaf | 74.8 | 1.3 |
| P2MR + ML-DSA-44 | 993 | 17.3 |
| P2MR + ML-DSA-65 | 1,376 | 23.9 |
| P2MR + SLH-DSA-SHA2-128s | 2,032 | 35.3 |

**Verification timings** (single-thread cloud VM, Intel Xeon, 8 logical CPUs, `pqcrypto` 1.0.0 Rust bindings;
includes Python call overhead, so ratios are approximate):

| Scheme | Verify ms | ÷ BIP-340 Schnorr |
|---|---:|---:|
| BIP-340 Schnorr (libsecp256k1) | 0.027 | 1.0 |
| ML-DSA-44 | 0.110 | ~4 |
| ML-DSA-65 | 0.172 | ~6 |
| SLH-DSA-SHA2-128s | 0.275 | ~10 |
| SLH-DSA-SHA2-128f | 0.821 | ~30 |

**Questions I'd value input on**

1. #2395 gives each PQ check a provisional validation cost (ML-DSA-44: 200, SLH-DSA-128s: 2,000). Our timings suggest
   the ML-DSA-44 value is about right relative to Schnorr (50), while SLH-DSA-128s looks several times more conservative.
   Is anyone measuring on low-end node hardware?
2. The BIP-342 budget (50 + witness bytes) grows with the large PQ witness, so it doesn't constrain honest PQ spends.
   The concern is leaves that run many PQ checks on copied large elements (`OP_DUP` doesn't check element size). Should
   PQ leaves get a budget that doesn't scale with PQ bytes, or a cap on PQ checks per input?
3. Does aligning on #2395's commitment and registry make sense, or are there reasons to put `alg_id` in the script?

Thanks for reading. Corrections are welcome, especially where we have misread a draft.
