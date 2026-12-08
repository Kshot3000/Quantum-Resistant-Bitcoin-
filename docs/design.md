# Design: quantum-resistant P2MR outputs with PQ leaves (qrbtc v0.1)

> Prototype design for research and regtest. Parts marked **[hypothetical]** need a soft fork that nobody has proposed yet.

## 1. Goals (see [threat-model.md](threat-model.md) §4)
G1 no long exposure · G2 no short exposure · G3 scheme agility · G4 cheap until needed · G5 migration path.

## 2. Output: BIP-360 P2MR, unchanged
We do **not** invent a new output type. We use the BIP-360 draft exactly as written: `OP_2 OP_PUSHBYTES_32 <merkle_root>`. The root is built
with BIP-341 `TapLeaf`/`TapBranch` tagged hashes, the control block is `[leaf_version|1] || path`, and the annex rules match BIP-341.
`qrbtc.p2mr` reproduces every official BIP-360 construction vector. So **G1** is met without new ideas: the output contains
no ECC key, and leaf keys stay hidden until that leaf is used.

## 3. Leaves: what we add [hypothetical]

Default "vault" tree (`qrbtc.vault.build_output`):

```
            root
           /    \
     schnorr     .
                / \
              pq   hybrid
```

| Leaf | Script | Witness stack | Purpose |
|---|---|---|---|
| `schnorr` | `<xonly> OP_CHECKSIG` | `[schnorr_sig]` | Cheap everyday spend before a CRQC exists (**G4**). Long-exposure safe because the key is hidden in the tree. |
| `pq` | `<alg_id> <SHA256(pq_pk)> OP_PQCHECKSIG` | `[pq_sig, pq_pk]` | Post-quantum spend (**G2**). |
| `hybrid` | `<xonly> OP_CHECKSIGVERIFY <alg_id> <SHA256(pq_pk)> OP_PQCHECKSIG` | `[pq_sig, pq_pk, schnorr_sig]` | Needs both signatures, in case the PQ scheme is broken classically (**G3**). |

**`OP_PQCHECKSIG` [hypothetical].** We model it on tapscript opcode `0xbb`, which is `OP_SUCCESS187` today. BIP-342
makes any script containing an `OP_SUCCESSx` succeed, so a soft fork can later give it meaning. Bitcoin Core checks
`OP_SUCCESSx` **before** it applies the 520-byte witness-element limit ("OP_SUCCESSx processing overrides everything,
including stack element size limits", [`src/script/interpreter.cpp`](https://github.com/bitcoin/bitcoin/blob/master/src/script/interpreter.cpp)).
That limit is what matters here, because ML-DSA keys (1,312 B and up) and signatures (2,420 B and up) are far larger than 520 B. A real
soft fork would have to define:

1. the stack-element size limits for this opcode;
2. a **validation-weight cost** per scheme. BIP-342 charges 50 units per signature check against a budget of
   50 + witness size. PQ witnesses are large, so the budget grows with them, but the cost per verify needs benchmarking;
3. which algorithm ids exist (here `1–6` are **our placeholders**, see `qrbtc/pq.py`), and what unknown ids do. We
   suggest they succeed, like OP_SUCCESS, so more schemes can be added by soft fork;
4. the signature message: we reuse the BIP-342 message unchanged, which BIP-360 already specifies for P2MR. It commits to
   the tapleaf hash, so a signature for one leaf cannot be replayed on another leaf (tested).

**Why commit to `SHA256(pq_pk)` rather than the key?** The leaf script stays at 35 B, and the large key is paid for only
when that leaf is actually spent. Because the tree hides unused leaves completely, holding a PQ leaf costs nothing
until it is used.

**Depth-0 note.** The current BIP-360 text skips script execution for single-leaf (depth-0) trees. An
open PR, [bitcoin/bips#2388](https://github.com/bitcoin/bips/pull/2388), would change that. `qrbtc.vault.verify_input`
executes depth-0 scripts by default (`execute_depth0=True`), and the default vault tree has depth ≥ 1 anyway.

## 4. Size and fee trade-offs

Per-input virtual size with a depth-1 Merkle path (`python -m qrbtc sizes --depth 1`, 10 sat/vB):

| Input | Witness B | vB | × P2TR | Fee (sat) | PQ-safe at spend |
|---|---:|---:|---:|---:|---|
| P2PKH | – | 148.0 | 2.6 | 1,480 | no |
| P2WPKH | 108 | 68.0 | 1.2 | 680 | no |
| P2TR key path | 66 | 57.5 | 1.0 | 575 | no |
| P2MR Schnorr leaf (BIP-360 today) | 135 | 74.8 | 1.3 | 748 | long-exposure only |
| P2MR + ML-DSA-44 | 3,809 | 993.2 | 17.3 | 9,932 | yes |
| P2MR + ML-DSA-65 | 5,338 | 1,375.5 | 23.9 | 13,755 | yes |
| P2MR + ML-DSA-87 | 7,296 | 1,865.0 | 32.4 | 18,650 | yes |
| P2MR + SLH-DSA-SHA2-128s | 7,963 | 2,031.8 | 35.3 | 20,318 | yes |
| P2MR + SLH-DSA-SHA2-128f | 17,195 | 4,339.8 | 75.5 | 43,398 | yes |
| P2MR hybrid Schnorr + ML-DSA-44 | 3,908 | 1,018.0 | 17.7 | 10,180 | yes |
| P2MR + FN-DSA-512 (FIPS 206 unpublished) | 1,640 | 451.0 | 7.8 | 4,510 | yes |

Each extra tree level adds 32 witness bytes (8 vB). Observations:

* **ML-DSA-44** is the cheapest *standardised* option at about 17× a Taproot key-path input. Witness bytes are
  discounted 4×, which is the only reason it stays under 1,000 vB.
* **SLH-DSA** rests only on hash assumptions, the same kind Bitcoin already relies on, and has 32-byte keys. But signatures are 7.8–17 KB, so it fits as a
  **backup leaf** you rarely spend, not as the everyday path.
* **FN-DSA (Falcon)** would cut the cost roughly in half again, but there is no published standard to build on.
* Bitcoin's 4 MWU block weight caps throughput. An ML-DSA-44 input weighs about 3,973 WU, so a block would fit only
  about 1,000 such inputs, versus about 17,000 P2TR key-path inputs (230 WU), ignoring outputs and overhead. Signature aggregation or STARK-based compression
  is an open research direction this repo does not solve.

## 5. Lifecycle

1. **Now (pre-activation):** use `qrbtc scan` to find exposed coins, stop address reuse, and avoid parking long-term savings in P2TR key-path
   outputs.
2. **After P2MR activates:** move funds into a P2MR vault and spend through the `schnorr` leaf. That gives G1 and G4.
3. **After a PQ opcode activates:** spend through the `pq` or `hybrid` leaf. A later BIP-361-style rule could disable the
   `schnorr` leaf class, and vault holders would not need to move coins again. Their PQ leaf was committed from the start.

## 6. Implementation notes
* No primitives are hand-rolled. ML-DSA and SLH-DSA come from `pqcrypto` (Apache-2.0), with `dilithium-py` (MIT) used only for
  deterministic test vectors. The two implementations cross-verify each other's signatures. Schnorr comes from `coincurve` (libsecp256k1,
  MIT/Apache-2.0).
* The evaluator in `qrbtc.script` understands only the three templates above. It is not a Script interpreter.
* `tests/vectors/qrbtc_vault_vectors.json` pins the output and witness hashes for the labelled test-only seeds.
