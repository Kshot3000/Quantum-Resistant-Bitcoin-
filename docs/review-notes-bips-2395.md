# Review notes on bitcoin/bips#2395 "P2MR with Post-Quantum Signatures"

> **Not posted anywhere.** Draft constructive review comments for Kshot to decide on.
> Pinned to PR head commit **`5edc019bb23f2e604657b071e51ebaf188ec2c57`** (single commit, 5 Dec 2026; PR updated
> 7 Dec 2026 18:31 CT). Line numbers (`Lnn`) refer to `bip-p2mr-pq-signatures.mediawiki` at that commit:
> https://github.com/bitcoin/bips/blob/5edc019bb23f2e604657b071e51ebaf188ec2c57/bip-p2mr-pq-signatures.mediawiki
> Our implementation of these rules is `qrbtc/pqsig.py` and `qrbtc/template.py`.

## Findings

1. **Leaf B using the VERIFY variant is unspendable (L77, L91, L128).** For an unknown `alg_id`,
   `OP_CHECKSIGPQVERIFY` "continue[s]" without pushing a value. A leaf that is only `<C> OP_CHECKSIGPQVERIFY` then ends
   with an empty stack, and tapscript requires exactly one true element. If a later soft fork defines the id, a valid
   signature would also leave the stack empty. We hit this in `tests/test_pqsig_2395.py::test_unknown_alg_id_succeeds`.
   *Suggestion:* require `OP_CHECKSIGPQ` (non-VERIFY) as the final opcode of a single-check leaf, or state that
   VERIFY-only leaves must push a constant afterwards.

2. **Unknown `alg_id` succeeds even with an empty signature (L91-92).** Step 3 runs before step 4, so anyone can spend
   a commitment `C` made over an unregistered id. The existing PR comment from ElChefZ raises this loss-of-funds trap.
   We confirm it in code. *Suggestion:* a wallet MUST NOT rule, or make an unknown id require a non-empty signature
   (still anyone-can-satisfy, but explicit).

3. **Reserved `0x20` FN-DSA-512 has no defined behaviour (L108).** Is "reserved" treated as unknown (succeeds) or as
   defined-but-disabled? We treat it as unknown. *Suggestion:* say which one, and whether FN-DSA uses the padded
   fixed-length encoding, since L93's sighash-suffix rule assumes fixed sizes (also raised by ElChefZ).

4. **Sighash-suffix ambiguity (L93).** A signature is read as "sig ‖ hashtype" only when it is exactly one byte longer
   than the algorithm size. If a valid signature has an invalid hashtype byte appended, the length rule makes it a
   hashtype error. In BIP-341 an undefined hashtype fails the script, which we implement. *Suggestion:* state this
   explicitly, and state whether appending a byte is allowed for SIGHASH_DEFAULT (it should not be).

5. **Context string and key_version are two overlapping domain separations (L94-95).** The PQ message differs from the
   Schnorr message only in the `key_version` byte (tested in `test_key_version_separates_pq_and_schnorr`). The FIPS
   context string `"BIP360+"` adds a second separation inside the PQ scheme. That is fine, but libraries must support
   context strings. Both libraries we use do. *Suggestion:* note that implementations must use pure mode *with* a context,
   not pre-hash mode.

6. **Validation budget grows with PQ witness bytes (L116).** The BIP-342 budget is 50 + witness size. A leaf-B witness
   is about 8,000 bytes, so it has about 8,000 budget against a 2,000 cost. Honest PQ spends are never limited. But if
   large elements can be copied (`OP_DUP`, `OP_PICK`), the per-algorithm costs are the only bound on repeated checks
   (ElChefZ's point). Our timings (cloud Xeon VM, single thread) put verification at about 4× (ML-DSA-44), 6×
   (ML-DSA-65) and 10× (SLH-DSA-128s) BIP-340 Schnorr. In "50 per Schnorr check" units that is about 200 / 320 / 510.
   So 200 and 300 look reasonable, and 2,000 is about 4× conservative. *Suggestion:* add a per-input cap on PQ checks,
   or define whether copying >520-byte elements fails.

7. **Depth-zero wording (L66) vs BIP-360.** #2395 says a depth-zero spend "never succeeds without executing its script".
   The current BIP-360 text says it succeeds immediately. Open PR #2388 proposes the same fix. *Suggestion:* reference
   #2388, or make #2395 explicitly override BIP-360's depth-zero rule.

8. **Relay limit of 400,000 WU (L161).** A single standard transaction could carry about 50 leaf-B inputs (about
   8,300 WU each in our measurement), which is a large validation burst. Combined with finding 6, per-block PQ
   verification cost deserves a number. *Suggestion:* give a worst-case PQ verifications-per-block estimate.

9. **Missing test vectors (L164).** The PR says signet deployment "together with test vectors covering every rule" is a
   precondition. It ships none. We generated vectors for the two-leaf template (deterministic ML-DSA, TEST-ONLY keys):
   `tests/vectors/qrbtc_2395_template_vectors.json`. They could be a starting point, but they are not vetted.

10. **Leaf version byte in the control block (L68-70).** #2395 inherits BIP-360's control byte = leaf version | parity.
    For 0xC2 the control byte is **0xC3**. Worth stating so wallet implementers do not hard-code 0xC2. (Our vectors show 0xC3.)

## Not a finding, but noted
* One PR comment questions whether the draft was carefully reviewed. It is a process point, not a technical one. We
  only checked the technical text.
