# Where this work is relevant (GitHub, forums, X)

Checked 7 Dec 2026. All links were opened and loaded, except where noted. **Nothing has been posted or sent.**
Kshot decides what goes out, where, and when.

## GitHub

| Repo / PR | Link | Why it fits |
|---|---|---|
| bitcoin/bips (PR list) | https://github.com/bitcoin/bips/pulls | Where BIPs are proposed and reviewed, including BIP-360/361. |
| bitcoin/bips#2395: P2MR with Post-Quantum Signatures (open) | https://github.com/bitcoin/bips/pull/2395 | Closest to our opcode draft: PQ leaf version 0xC2, `OP_CHECKSIGPQ`, alg-id registry, validation costs. Our draft aligns with it and adds benchmark data. |
| bitcoin/bips#2398: P2MR ML-DSA-65 Transaction Authorization (open) | https://github.com/bitcoin/bips/pull/2398 | Another PQ-leaf draft (ML-DSA-65, with a regtest prototype). Useful comparison for message format and resource bounds. |
| bitcoin/bips#2388: BIP 360 restore depth-zero script execution (open) | https://github.com/bitcoin/bips/pull/2388 | Affects single-leaf P2MR trees, which is how a simple PQ leaf would be deployed. |
| bitcoin/bips#2294: BIP362 Output Public Key Exposure Classification (open) | https://github.com/bitcoin/bips/pull/2294 | Defines exposure levels for outputs. Our scanner's categories could be mapped to these. |
| SHRINCS draft BIP | https://github.com/SHRINCS/shrincs-bip | Compact hash-based PQ signature candidate for Bitcoin (unnumbered draft). |
| jeanpablojp/bitcoin-p2mr | https://github.com/jeanpablojp/bitcoin-p2mr | Independent regtest-only Bitcoin Core P2MR implementation. A candidate for the regtest harness. |
| duncan0k/pubkey-exposure-classification | https://github.com/duncan0k/pubkey-exposure-classification | Reference implementation and test vectors for BIP362. |

## Forums / mailing list

| Community | Link | Why it fits |
|---|---|---|
| Delving Bitcoin: Protocol Design | https://delvingbitcoin.org/c/protocol-design/7 | Main technical forum for BIP-level design discussion. Best first venue for the post draft. |
| Delving: Separate leaf types for ECC and PQC scripts | https://delvingbitcoin.org/t/separate-leaf-types-for-ecc-and-pqc-scripts/3288 | Discusses ECC-only vs PQ leaves in one tree, which is the vault-tree idea. |
| Delving: PQC output type discussion | https://delvingbitcoin.org/t/pqc-output-type-discussion/2749 | Output-type design thread (P2MR / P2TRv2). |
| Delving: Practical Quantum Safe Bitcoin | https://delvingbitcoin.org/t/practical-quantum-safe-bitcoin/3228 | Practical migration and scheme trade-offs. |
| Delving: Standardizing an exposure classification | https://delvingbitcoin.org/t/standardizing-an-exposure-classification-for-existing-outputs-pre-bip/2866 | BIP362 discussion, relevant to the scanner. |
| bitcoin-dev mailing list | https://groups.google.com/g/bitcoindev | Where BIP authors post proposals. |
| bitcoin-dev: Joint statement on PQ signature prioritization (3 Dec 2026) | https://groups.google.com/g/bitcoindev/c/5f2hUqD60ic | Nine contributors say they will draft PQ-signature proposals by the end of January 2027. Timing matters: data shared now can feed that work. |
| Bitcoin Optech | https://bitcoinops.org/ | Weekly newsletter and workshops that summarise protocol discussion. |

## X accounts

| Account | Link | Why it fits |
|---|---|---|
| @cryptoquick (Hunter Beast) | https://x.com/cryptoquick | BIP-360 co-author; also behind the Hourglass idea. |
| @lopp (Jameson Lopp) | https://x.com/lopp | BIP-361 lead author (legacy signature sunset). |
| @Coinbase | https://x.com/Coinbase | Announced the quantum advisory board, the PQ-Bitcoin workshop, and the Localhost Research donation. |

## Coinbase

| Venue | Link | Notes |
|---|---|---|
| "Moving Bitcoin's Post-Quantum Readiness Forward" (9 Sep 2026) | https://www.coinbase.com/blog/moving-bitcoins-post-quantum-readiness-forward | Invites people "actively working Bitcoin" to future workshop sessions via **email to press@coinbase.com**. The draft note is [coinbase-note.md](coinbase-note.md). (The page blocked our scripted fetch but loaded in a normal fetch.) |
| Advisory board position paper (21 Apr 2026) | https://www.coinbase.com/blog/coinbase-quantum-advisory-council-publishes-position-paper-on-quantum-computing-and-blockchain | Background: the board's view on PQ migration. |
| Coinbase → Localhost Research $1M (7 Dec 2026) | https://www.coinbase.com/blog/coinbase-donates-1-million-to-localhost-research | Shows Coinbase is funding PQ-Bitcoin signature research. |
