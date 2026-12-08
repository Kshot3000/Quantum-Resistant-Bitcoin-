# Contributing

Thanks for helping make Bitcoin quantum-resistant. This is a research project, so **correctness and honesty come before features**.

## Ground rules
* **Regtest/testnet only.** Never write code, docs or examples that put mainnet funds into draft output types.
* **Do not hand-roll cryptography.** Use vetted, permissively licensed libraries (MIT, BSD, Apache-2.0). No GPL or LGPL
  dependencies. (For example, the pure-Python `slh-dsa` package is LGPL, so we use `pqcrypto` instead.)
* **No secrets in the repo:** no real private keys, seeds or API keys. Test keys must come from public, clearly labelled
  test seeds, as in `qrbtc/demo.py`.
* **Cite sources** for every number or claim about a BIP's status. Mark anything that needs a soft fork as **[hypothetical]**.
* Follow the BIP-360 text exactly where we implement it. If the draft changes, update `tests/vectors/` from bitcoin/bips.

## Workflow
```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest -q
python tools/gen_vectors.py   # only if you intentionally change the vault output
```
1. Open an issue or draft PR describing the change.
2. Keep PRs small, with tests. `pytest` must pass.
3. No force-pushes to `main`.

## Good first issues
* A regtest harness against a P2MR-enabled Bitcoin Core branch.
* An xpub/descriptor batch mode for the exposure scanner.
* Benchmarks of ML-DSA and SLH-DSA verification time, as input to a validation-weight cost proposal.
