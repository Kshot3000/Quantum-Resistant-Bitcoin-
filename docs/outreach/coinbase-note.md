<!--
DRAFT. Not sent. For Kshot to review and send himself.
Venue: Coinbase's Post-Quantum Bitcoin workshop series (Coinbase + Stanford + Localhost Research).
Coinbase's blog post "Moving Bitcoin's Post-Quantum Readiness Forward" (9 Sep 2026) says:
  "If you are actively working Bitcoin and would like to participate in a future session, email press@coinbase.com"
  https://www.coinbase.com/blog/moving-bitcoins-post-quantum-readiness-forward
Submit by email to: press@coinbase.com (Coinbase's named contact for future PQ-Bitcoin sessions).
Related background:
  - Coinbase Independent Advisory Board on Quantum Computing and Blockchain, position paper (21 Apr 2026):
    https://www.coinbase.com/blog/coinbase-quantum-advisory-council-publishes-position-paper-on-quantum-computing-and-blockchain
  - Coinbase donates $1M to Localhost Research (7 Dec 2026):
    https://www.coinbase.com/blog/coinbase-donates-1-million-to-localhost-research
No public submission form or GitHub repo for the advisory board was found; the press@ address above is the only
publicly stated channel for this work.
-->

**Subject:** Open-source measurements for post-quantum signature checks in Bitcoin P2MR (for a future workshop)

Hello Coinbase team,

Your 9 September post invited people actively working on Bitcoin to join a future post-quantum session. I'd like to
share an open-source research project that may be useful to that group:
https://github.com/Kshot3000/Quantum-Resistant-Bitcoin-

It contains:
* a Python implementation of **BIP-360 Pay-to-Merkle-Root** that matches the official test vectors;
* **size and verification-cost measurements** for ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) leaves inside P2MR. For example,
  an ML-DSA-44 input is about 993 vB, roughly 17× a Taproot key-path input. ML-DSA-44 verification takes about 4× as long
  as BIP-340 Schnorr on our test machine;
* a short **discussion draft** for a PQ signature-check opcode, aligned with the open proposal
  [bitcoin/bips#2395](https://github.com/bitcoin/bips/pull/2395);
* a **quantum-exposure scanner** for addresses, xpubs and descriptors that users can run offline today. It shows which
  coins already have a visible public key and gives plain migration advice.

This is research code, not a proposal, and it is not for mainnet funds. I'd welcome feedback from the advisory board
or the workshop participants, especially on how validation costs for PQ signatures should be set.

Thank you,
Kshot
