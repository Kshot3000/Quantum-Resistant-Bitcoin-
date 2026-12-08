# Design: quantum-resistant P2MR outputs with PQ leaves (qrbtc v0.3)

> Prototype design for research and regtest. Parts marked **[hypothetical]** need a soft fork that nobody has proposed yet.

## 1. Goals (see [threat-model.md](threat-model.md) §4)
G1 no long exposure · G2 no short exposure · G3 scheme agility · G4 cheap until needed · G5 migration path.

## 2. Output: BIP-360 P2MR, unchanged
We do **not** invent a new output type. We use the BIP-360 draft exactly as written: `OP_2 OP_PUSHBYTES_32 <merkle_root>`. The root is built
with BIP-341 `TapLeaf`/`TapBranch` tagged hashes, the control block is `[leaf_version|1] || path`, and the annex rules match BIP-341.
`qrbtc.p2mr` reproduces every official BIP-360 construction vector. So **G1** is met without new ideas: the output contains
no ECC key, and leaf keys stay hidden until that leaf is used.

## 3. Leaves: bitcoin/bips#2395 rules [hypothetical soft fork]

> Implemented against **bitcoin/bips#2395 @ `5edc019bb23f2e604657b071e51ebaf188ec2c57`**
> (file `bip-p2mr-pq-signatures.mediawiki`, 205 lines). The PR is open and unnumbered, and one reviewer has
> questioned it ([PR comments](https://github.com/bitcoin/bips/pull/2395)). We implement it as a *reference design to test*,
> not as something we endorse. Our review comments are in [review-notes-bips-2395.md](review-notes-bips-2395.md).

v0.3 replaces our v0.1/v0.2 placeholder design. That design put `alg_id` in the script, committed with plain SHA-256,
and used its own ids 1–6. The #2395 wallet template (`qrbtc.template`) is now the default:

```
            root
           /    \
   A (hybrid)   B (backup)        both leaves: leaf version 0xC2
```

| Leaf | Script (L126-128) | Leaf version | Initial witness stack (bottom → top) |
|---|---|---|---|
| A | `<xonly_pk> OP_CHECKSIGVERIFY <C_mldsa> OP_CHECKSIGPQ` | 0xC2 | `[pq_sig, pk_mldsa, schnorr_sig]` |
| B | `<C_slhdsa> OP_CHECKSIGPQ` | 0xC2 | `[pq_sig, pk_slhdsa]` |

The full P2MR witness is `[initial stack..., leaf script, control block]` (BIP-360). Control block =
`[0xC2 | 1] || sibling leaf hash`, so the control byte is `0xC3`.

**OP_CHECKSIGPQ execution (L87-95), as implemented in `qrbtc/pqsig.py`:**
1. Pop `C`, `pk`, `sig`. Fail if `C` is not 32 bytes or `pk` is empty.
2. `pk = alg_id || pk_bytes`. Fail unless `tagged_hash("BIP360PQ/Key", pk) == C`.
3. If `alg_id` is not in the registry (or is reserved `0x20`), succeed: push 1, or continue for the VERIFY variant.
4. If `sig` is empty: push 0 (VERIFY variant: fail).
5. If `sig` is exactly one byte longer than the algorithm's signature size, the last byte is the sighash type;
   otherwise `SIGHASH_DEFAULT`.
6. Signature message = BIP-342 message with `ext_flag = 1` and **`key_version = 0x01`** for PQ checks.
   Schnorr `OP_CHECKSIG(VERIFY)` uses `key_version = 0x00`, so the two messages differ only in that byte (tested).
7. Verify in pure mode with context string **`"BIP360+"`**. Both `pqcrypto` and `dilithium-py` support context strings,
   and they cross-verify.

**Registry (L97-109):** `0x01` ML-DSA-44 (cost 200), `0x02` ML-DSA-65 (300), `0x10` SLH-DSA-SHA2-128s (2,000),
`0x20` FN-DSA-512 reserved (TBD).

**Resource limits (L113-117):** initial witness elements in 0xC2 may be up to 8,192 bytes. PQ checks subtract their
cost from the BIP-342 budget (50 + witness bytes).

**Depth-zero (L64-66):** the script is always executed, which matches open PR #2388.

**Evaluator scope:** `pqsig.execute_leaf` runs a tapscript *subset*: data pushes, `OP_CHECKSIG(VERIFY)`,
`OP_CHECKSIGPQ(VERIFY)`. In leaf 0xC0, 0xbb/0xbc are `OP_SUCCESSx`, so the script succeeds. Other leaf versions succeed
without execution. It is not a full Script interpreter.

**Hybrid leaf under the new rules:** leaf A checks Schnorr first, then PQ. A failure in either one fails the leaf
(tested). Because the two signatures commit to different messages (`key_version`), neither can be replayed as the other.

## 4. Size and fee trade-offs

Per-input virtual size with a depth-1 Merkle path (`python -m qrbtc sizes --depth 1`, 10 sat/vB), using the #2395
witness layout (`pk = alg_id || pk_bytes`):

| Input | Witness B | vB | × P2TR | Fee (sat) | PQ-safe at spend |
|---|---:|---:|---:|---:|---|
| P2PKH | – | 148.0 | 2.6 | 1,480 | no |
| P2WPKH | 108 | 68.0 | 1.2 | 680 | no |
| P2TR key path | 66 | 57.5 | 1.0 | 575 | no |
| P2MR Schnorr leaf (0xC0, BIP-360) | 135 | 74.8 | 1.3 | 748 | long-exposure only |
| P2MR 0xC2 + ML-DSA-44 | 3,809 | 993.2 | 17.3 | 9,932 | yes |
| P2MR 0xC2 + ML-DSA-65 | 5,338 | 1,375.5 | 23.9 | 13,755 | yes |
| P2MR 0xC2 + SLH-DSA-SHA2-128s (leaf B) | 7,963 | 2,031.8 | 35.3 | 20,318 | yes |
| #2395 leaf A hybrid (ML-DSA-44) | 3,908 | 1,018.0 | 17.7 | 10,180 | yes |
| #2395 leaf A hybrid (ML-DSA-65) | 5,437 | 1,400.2 | 24.4 | 14,002 | yes |
| P2MR 0xC2 + FN-DSA-512 (reserved) | 1,640 | 451.0 | 7.8 | 4,510 | yes |

Moving `alg_id` from the script into the witness key adds one witness byte and removes one script byte, so the totals
match v0.2. Leaf A with ML-DSA-44 comes to about 1,018 vB, which is consistent with #2395's "about 980 vB" only up
to transaction shape (ours is a 1-input, 1-output spend). #2395's "roughly 17 times" a P2TR key-path input matches.

## 5. Lifecycle

1. **Now (pre-activation):** use `qrbtc scan` to find exposed coins, stop address reuse, and avoid parking long-term savings in P2TR key-path
   outputs.
2. **If #2395 (or a similar PQ-P2MR proposal) activates:** receive into the two-leaf template. Before a CRQC exists,
   leaf A still needs a working Schnorr key plus ML-DSA.
3. **If ML-DSA is broken or distrusted:** spend through leaf B (SLH-DSA). Because leaf B was committed from the start,
   no coin movement is needed.

## 6. Implementation notes
* No primitives are hand-rolled. ML-DSA and SLH-DSA come from `pqcrypto` (Apache-2.0), with `dilithium-py` (MIT) used only for
  deterministic test vectors. The two implementations cross-verify each other's signatures. Schnorr comes from `coincurve` (libsecp256k1,
  MIT/Apache-2.0).
* `tests/vectors/qrbtc_2395_template_vectors.json` pins the #2395 template output and deterministic leaf-A witnesses
  (ML-DSA-44 and ML-DSA-65) for labelled TEST-ONLY keys. #2395 itself contains **no test vectors**.
