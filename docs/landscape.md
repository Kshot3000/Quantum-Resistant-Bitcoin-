# Landscape: proposals for a quantum-resistant Bitcoin (Dec 2026)

Status was checked on 7 Dec 2026 against the primary sources linked below. "Draft" means published in
the BIPs repo for discussion. It does **not** mean consensus or a planned activation.

## Output types

### BIP-360: Pay-to-Merkle-Root (P2MR), formerly P2QRH, then P2TSH
* **Spec:** [bip-0360.mediawiki](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki) · [bitcoin.org/bip/360](https://bitcoin.org/bip/360/)
* **Authors:** Hunter Beast, Ethan Heilman, Isabel Foxen Duke. **Status:** Draft, Consensus (soft fork), v0.12.1. The text was last edited 2 Dec 2026.
* **Idea:** Taproot with the **key path removed**. `OP_2 <32-byte Merkle root>` (SegWit v2, `bc1z…`). Every spend is a
  script-path spend with a `1 + 32m` control block (no internal key, parity bit always 1).
* **Gives:** resistance to *long-exposure* attacks. It does **not** add PQ signatures. The authors say PQ
  signatures (e.g. ML-DSA, SLH-DSA) will be a separate proposal.
* **Cost:** a depth-1 Schnorr-leaf spend has a 135-byte witness vs 66 bytes for a P2TR key path (+69 B), and is 32 B
  smaller than the equivalent P2TR script-path spend.
* **Name history:** P2QRH (2024) → P2TSH (Sept 2025) → P2MR (Feb 2026). Earlier versions also specified PQ
  signature schemes (the v0.3.0 changelog: "Replace XMSS with CRYSTALS-Dilithium"). Since v0.8.0 the design is "Taproot without the key path".
* **Open item:** the current text says a depth-0 (single-leaf) spend "succeed[s] immediately" without
  executing the script. [bitcoin/bips#2388](https://github.com/bitcoin/bips/pull/2388) (opened 4 Dec 2026, still open)
  would restore execution. `qrbtc` **executes depth-0 scripts by default** and documents the difference.
* **Implementations:** Python reference implementation and test vectors in the BIPs repo (`bip-0360/ref-impl`). There is also an independent
  regtest-only Bitcoin Core branch ([jeanpablojp/bitcoin-p2mr](https://github.com/jeanpablojp/bitcoin-p2mr)).
  No Bitcoin Core PR has been merged.

## Migration and sunset

### BIP-361: Post Quantum Migration and Legacy Signature Sunset
* **Spec:** [bip-0361.mediawiki](https://github.com/bitcoin/bips/blob/master/bip-0361.mediawiki) · [bitcoin.org/bip/361](https://bitcoin.org/bip/361/)
* **Authors:** Jameson Lopp et al. **Status:** Draft, Informational, Consensus (soft fork). Assigned 11 Feb 2026. **Requires: "TBD Post Quantum Signature BIP".**
* **Phase A** (160,000 blocks, about 3 years, after activation): no new sends to quantum-vulnerable outputs.
* **Phase B** (2 years later): ECDSA/Schnorr spends must also satisfy a *quantum-safe rescue protocol*.
  An earlier version froze these spends outright and had a ZK "Phase C". It was revised in April 2026 ([PR #1895](https://github.com/bitcoin/bips/pull/1895)).
* The authors say no rescue protocol is believed possible for **P2PK** coins. They point to **Hourglass** for those.

### Hourglass (P2PK spend-rate limiting)
* [cryptoquick/bips: bip-hourglass](https://github.com/cryptoquick/bips/blob/hourglass/bip-hourglass.mediawiki). It would
  slow down the spending of P2PK-locked coins to soften a supply shock, and is referenced by both BIP-360 and BIP-361.

### QBIP / burn or freeze debates
* [qbip.org](https://qbip.org/) (Lopp et al.) started the "sunset vulnerable coins" discussion. BIP-360 suggests that STARK
  proofs of BIP-32 seed knowledge could let owners prove ownership of exposed coins.

## Script-level PQ without a new signature opcode

### Lamport / Winternitz in Script via OP_CAT (BIP-347)
* [OP_CAT Makes Bitcoin Quantum Secure](https://gnusha.org/pi/bitcoindev/CAD5xwhgzR8e5r1e4H-5EH2mSsE1V39dd06+TgYniFnXFSBqLxw@mail.gmail.com/):
  with the key path disabled and OP_CAT enabled, hash-based one-time signatures become possible in tapscript.
* **Caveat (BIP-360's own analysis):** these are **one-time** signatures. Signing twice, which RBF or CPFP can easily cause, can
  leak the key. That is a large wallet-UX and safety downgrade.

### Commit / reveal rescue schemes
* [Transition to post-quantum (2018)](https://gnusha.org/pi/bitcoindev/1518710367.3550.111.camel@mmci.uni-saarland.de/),
  [Fawkescoin-style commit/reveal soft fork (2025)](https://groups.google.com/g/bitcoindev/c/LpWOcXMcvk8/m/YEiH-kTHAwAJ),
  and Tadge Dryja's "[Lifeboat](https://www.youtube.com/watch?v=4bzOwYPf1yo)". The owner first commits, on-chain, to a hash of
  the spend and later reveals it. This can protect *hash-hidden* keys after Q-day, but not keys that are already exposed.

## Post-quantum signature standards (NIST)

| Standard | Algorithm | Basis | Public key | Signature | Status |
|---|---|---|---|---|---|
| FIPS 204 | ML-DSA-44 / 65 / 87 | module lattices (Dilithium) | 1,312 / 1,952 / 2,592 B | 2,420 / 3,309 / 4,627 B | Final, 13 Aug 2024 |
| FIPS 205 | SLH-DSA (e.g. SHA2-128s / 128f) | stateless hash-based (SPHINCS+) | 32 B | 7,856 / 17,088 B | Final, 13 Aug 2024 |
| FIPS 206 | FN-DSA (Falcon) | NTRU lattices | ~897 B (Falcon-512) | ~666 B | **Not published.** No public draft as of Dec 2026. A fixed-point redesign was proposed in Sept 2026. |
| FIPS 203 | ML-KEM | lattices | n/a | n/a | Final. It is key encapsulation, not signatures, so it is not directly useful for Bitcoin spends. |

Sources: [NIST PQC project](https://csrc.nist.gov/projects/post-quantum-cryptography) ·
[NIST PQC standardization](https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization) ·
[FIPS 206 tracker (Hadamard)](https://hadamard.com/post-quantum-tracker/nist-fn-dsa/). ML-DSA and SLH-DSA sizes are
checked against the `pqcrypto` library in `tests/test_pq.py`. The Falcon sizes come from the round-3 spec and are for reference only.

## Other chains (for contrast)
* Ethereum: Vitalik Buterin's [quantum-emergency hard fork](https://ethresear.ch/t/how-to-hard-fork-to-save-most-users-funds-in-a-quantum-emergency/18901)
  would roll back blocks and use STARK proofs of seed ownership. BIP-360 calls rollbacks untenable for Bitcoin.

## Where this repo fits
P2MR (BIP-360) gives **G1**. Nothing standardised gives **G2** yet. `qrbtc` prototypes the obvious next layer: P2MR leaves
that commit to an **ML-DSA or SLH-DSA key** (plus a hybrid leaf). It measures what that costs and gives people a scanner to find
their exposed coins today. See [design.md](design.md).
