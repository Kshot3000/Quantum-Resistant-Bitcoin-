# Discussion draft: a PQ signature check for tapscript / P2MR leaves

> **This is a discussion draft, not a BIP.** It has no number and no activation plan. It pulls together
> measurements (sizes, verification timings) and design questions so they can be compared with the proposals
> already under review. Nothing here changes Bitcoin consensus. Research and regtest only.
>
> Drafted 7 Dec 2026, revised for v0.3 to follow #2395 (pinned commit `5edc019b`). Checked against: [BIP-360 P2MR](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki) (Draft) and
> the open PR [bitcoin/bips#2395 "P2MR with Post-Quantum Signatures"](https://github.com/bitcoin/bips/pull/2395), which
> proposes a PQ tapscript leaf version with an algorithm-agile `OP_CHECKSIGPQ`. We treat #2395 as the main reference design.

## 1. Scope
BIP-360 P2MR removes Taproot's key path, which protects against *long-exposure* attacks. Protecting against
*short-exposure* attacks (a key recovered while a spend sits in the mempool) needs a post-quantum signature that
consensus can verify. This draft covers one way to do that: a PQ signature-check opcode usable inside P2MR leaves.

## 2. Proposed rules (aligned with PR #2395 unless marked)

| Item | Draft choice | Notes |
|---|---|---|
| Opcode | `OP_CHECKSIGPQ` = `0xbb`, `OP_CHECKSIGPQVERIFY` = `0xbc` | Today both are `OP_SUCCESSx` in tapscript, so a soft fork can define them. |
| Leaf version | new `0xC2` "PQ tapscript" | Keeps `0xC0` plain tapscript unchanged. |
| Stack | `<sig> <pk> <C> OP_CHECKSIGPQ` | `C` is a 32-byte commitment in the script. `pk` is supplied in the witness. |
| Algorithm-id byte | first byte of `pk`: `pk = alg_id \|\| pk_bytes` | Keeps the leaf small and hides which scheme is used until the spend. |
| Commitment | `C = tagged_hash("BIP360PQ/Key", alg_id \|\| pk_bytes)` (#2395) | **v0.3 implements this.** The v0.1/v0.2 code put `alg_id` in the script and used plain SHA-256; that code is removed. |
| Unknown `alg_id` | behave like success (push 1) | Same idea as BIP-342's unknown public-key types. Future soft forks can assign ids. |
| Empty signature | push 0 (check) / fail (verify) | Allows `OP_IF` branches such as "PQ or backup". |
| Sighash | BIP-342 message, `ext_flag = 1`, distinct `key_version` (#2395 uses `0x01`) | Prevents a PQ signature being reinterpreted as Schnorr or the reverse. |
| Depth-zero trees | execute the script | Matches open PR [bitcoin/bips#2388](https://github.com/bitcoin/bips/pull/2388) and #2395. |

### Algorithm registry (ids as in #2395)

The v0.1/v0.2 placeholder ids (1–6) were removed in v0.3. `qrbtc.pqsig.REGISTRY` now uses these ids.

| alg_id | Scheme | Standard | Pubkey B | Sig B |
|---|---|---|---:|---:|
| `0x01` | ML-DSA-44 | FIPS 204 | 1,312 | 2,420 |
| `0x02` | ML-DSA-65 | FIPS 204 | 1,952 | 3,309 |
| `0x10` | SLH-DSA-SHA2-128s | FIPS 205 | 32 | 7,856 |
| `0x20` | FN-DSA-512 | reserved until FIPS 206 is published | 897 | ~666 |

Other candidates exist, such as the hash-based [SHRINCS](https://github.com/SHRINCS/shrincs-bip/blob/main/SHRINCS.md)
draft (not numbered) and Localhost Research's [NAEST](https://lclhost.org/blog/naest/). They could take unused ids later.

## 3. Size limits
* Tapscript today limits stack elements to 520 bytes. Every PQ signature above is larger than that.
* #2395 raises the limit for *initial* witness elements in leaf `0xC2` to **8,192 bytes**. That fits SLH-DSA-SHA2-128s
  (7,856 B) but not SLH-DSA-SHA2-128f (17,088 B). Elements created during execution stay at 520 B.
* Why a future PQ opcode may skip the 520-byte limit: Bitcoin Core handles `OP_SUCCESSx` **before** it checks stack-element
  sizes ("OP_SUCCESSx processing overrides everything, including stack element size limits",
  [interpreter.cpp](https://github.com/bitcoin/bitcoin/blob/master/src/script/interpreter.cpp)).
* Open review point on #2395: opcodes such as `OP_DUP` copy elements without a size check, so a leaf could copy a large
  PQ key or signature. The spec should say whether that is bounded by element limits or only by the validation budget.

## 4. Validation cost (benchmark-based)

Measured on this box with `python tools/bench_pq.py --runs 30`. Hardware: Intel Xeon (8 logical CPUs), single thread,
`pqcrypto` 1.0.0 (Rust). This is a cloud VM, not low-end node hardware. Raw data: [benchmarks/results.md](../benchmarks/results.md).

| Scheme | Keygen ms | Sign ms | Verify ms | Verify ÷ BIP-340 Schnorr |
|---|---:|---:|---:|---:|
| BIP-340 Schnorr (coincurve) | – | – | 0.027 | 1.0 |
| ML-DSA-44 | 0.125 | 6.17 | 0.110 | 4.1 |
| ML-DSA-65 | 0.215 | 8.27 | 0.172 | 6.4 |
| SLH-DSA-SHA2-128s | 32.1 | 252 | 0.275 | 10.2 |
| SLH-DSA-SHA2-128f | 0.525 | 12.7 | 0.821 | 30.4 |


Rust-level call overhead through the Python bindings is included, so treat the ratios as approximate. BIP-342 gives each
input a validation budget of **50 + witness size (bytes)**. Each BIP-340 check costs **50**.

| Scheme | Witness bytes (sig+pk) | Budget added by PQ data | Measured verify ÷ Schnorr | #2395 provisional cost |
|---|---:|---:|---:|---:|
| ML-DSA-44 | 3,732 | +3,732 | ~4 | 200 |
| ML-DSA-65 | 5,261 | +5,261 | ~6 | not listed |
| SLH-DSA-SHA2-128s | 7,888 | +7,888 | ~10 | 2,000 |

Observation: PQ data adds far more budget than its verification costs in CPU, relative to Schnorr. For example, an
ML-DSA-44 check costs about 4× a Schnorr check in time but brings about 3,732 extra budget units (its signature and key bytes), against a cost of 50 for one Schnorr check.
So the BIP-342 budget does not constrain honest PQ spends. The risk sits elsewhere: a leaf that runs **many** PQ checks
on duplicated large elements (see §3).

Suggested approach for discussion:
1. Charge each PQ check a cost proportional to its measured verification time, rounded up, using the same units where
   Schnorr = 50. From the table that is roughly ML-DSA-44 ≈ 200, ML-DSA-65 ≈ 320, SLH-DSA-128s ≈ 510, SLH-DSA-128f ≈ 1,500.
   #2395's provisional 200 for ML-DSA-44 matches our measurement. Its 2,000 for SLH-DSA-128s is about 4× more conservative than ours.
2. Count these costs against a **budget that does not grow with PQ witness bytes**, or cap the number of PQ checks per
   input, so that duplicating a large element cannot multiply checks for free.
3. Re-measure on low-end hardware and with native C implementations before fixing constants. #2395 itself calls for this.

## 5. Composition with BIP-360
* The output format is unchanged: `OP_2 <32-byte merkle root>`. PQ support lives entirely in leaf version `0xC2`.
* Recommended wallet tree (as in #2395): **leaf A** = hybrid `Schnorr + ML-DSA` for normal spending, and **leaf B** =
  SLH-DSA-128s backup in case lattice schemes are distrusted. `qrbtc.vault` builds the same shape, with a plain Schnorr leaf
  for cheap pre-CRQC spending.
* P2MR's depth-1 control block is 33 B, compared with 65 B for P2TR script path. That is a small saving next to kilobytes of PQ data.

## 6. Open questions
1. Should the validation budget grow with witness size for PQ leaves? If not, what is the per-input cap?
2. Element copies above 520 B (`OP_DUP` and friends) in leaf `0xC2`.
3. Should ML-DSA-44 or ML-DSA-65 be the default hybrid leaf?
4. Context string and `key_version` values for domain separation.
5. Whether a witness discount for PQ data is worth discussing separately (#2395 leaves weight rules unchanged).

## 7. Implementation status (v0.3)
`qrbtc/pqsig.py` implements the #2395 execution rules for a tapscript subset, and `qrbtc/template.py` builds and spends
the recommended two-leaf template. `tests/test_pqsig_2395.py` covers: tagged-hash commitment, `key_version` separation,
context string, the hybrid leaf needing both signatures, unknown and reserved ids, empty signatures, sighash suffixes,
and the 8,192-byte element limit. Findings are in [review-notes-bips-2395.md](review-notes-bips-2395.md).
