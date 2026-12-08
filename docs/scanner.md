# Quantum-exposure scanner: batch mode

`python -m qrbtc scan` takes one or more **addresses**, **scriptPubKey hex**, a **raw transaction hex**, an
**extended public key** or an **output descriptor**, or a **file** listing any of these (one per line; `#` comments
allowed; `-` reads stdin).

```bash
python -m qrbtc scan 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa          # single input: JSON (as in v0.1)
python -m qrbtc scan addresses.txt                              # file of addresses
python -m qrbtc scan <xpub|ypub|zpub|tpub> --count 20            # 20 receive + 20 change addresses
python -m qrbtc scan "tr(<xpub>/<0;1>/*)" --count 10             # output descriptor (BIP-380 style)
python -m qrbtc scan addresses.txt --online --format csv        # check past spends via mempool.space
```

Options: `--count N` (addresses per chain), `--script-type {p2pkh,p2sh-p2wpkh,p2wpkh,p2wsh,p2tr}` for a bare
xpub (SLIP-132 `ypub`/`zpub` imply the type; default `p2wpkh`), `--format text|json|csv`, `--online`.

## Verdicts

| Category | Meaning |
|---|---|
| `EXPOSED_ALWAYS` | The public key is in the output itself: P2PK, bare multisig, **Taproot (P2TR)**. |
| `EXPOSED_REUSED` | Hash-based address (P2PKH/P2SH/P2WPKH/P2WSH) that `--online` shows has already spent. |
| `HIDDEN_UNTIL_SPENT` | Hash-based address. Offline, we cannot know whether it has spent; use `--online`. |
| `P2MR` | BIP-360 output (draft, not active): no key on-chain. |
| `NOT_APPLICABLE` / `UNKNOWN` | OP_RETURN, or an unrecognised script. |

## Safety
* **Extended private keys (`xprv`, `zprv`, …) are refused.** Use the extended **public** key. An xpub cannot spend,
  but it reveals every address in the wallet to whoever holds it.
* Derivation and descriptors use [embit](https://github.com/diybitcoinhardware/embit) (MIT). Tests check it against the
  official **BIP-32** test vectors (all 17 valid xpub cases) and the **BIP-84** / **BIP-86** address vectors.
* `--online` sends each address to mempool.space. That tells a third party which addresses you are looking at. Leave it off if that matters.

## Migration advice (what the report prints)
1. **Exposed key (P2PK, bare multisig, P2TR):** for long-term savings, move to a **fresh, never-used hash-based
   address** (P2WPKH or P2WSH), in one transaction. P2MR does not exist on mainnet yet
   ([BIP-360](https://bitcoin.org/bip/360/), Draft).
2. **Address that has spent before:** move the remaining balance to a fresh address and stop receiving to it.
3. **Never reuse addresses.** BIP-360 notes that protection against long exposure "requires that users do not expose
   their public keys to attackers via public key reuse".
4. **Taproot vs hashed outputs today:** every P2TR output exposes a public key when it is funded. P2WPKH and P2WSH hide
   the key until spent. For long-term cold storage before P2MR exists, prefer hashed outputs and do not reuse them.
   (Trade-off: Taproot script-path features are lost.)
5. **Short exposure remains:** every spend shows its key in the mempool. Only post-quantum signatures fix that; none is
   active yet ([BIP-361](https://bitcoin.org/bip/361/) lists a "TBD Post Quantum Signature BIP").

Scale of the problem: third-party full-UTXO trackers estimated about **7.19M BTC (~35.7%)** with a visible public key in
early Dec 2026, and the biggest bucket was **~2.15M BTC on reused P2WPKH addresses**
([ChainQuery](https://chainquery.com/reports/quantum-exposure), [Bitcoin Years](https://bitcoinyears.com/quantum/)).
