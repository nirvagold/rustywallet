# rustywallet-cli

[![Crates.io](https://img.shields.io/crates/v/rustywallet-cli.svg)](https://crates.io/crates/rustywallet-cli)
[![CI](https://github.com/nirvagold/rustywallet/actions/workflows/ci.yml/badge.svg)](https://github.com/nirvagold/rustywallet/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

A fast, zero-panic Swiss-Army-Knife Bitcoin & cryptocurrency developer CLI built on the `rustywallet` ecosystem. Every subcommand supports clean human output and machine-readable `--json`, safe secret input via stdin (`-`) or environment variables, and script-friendly exit codes.

## Installation

### From Crates.io

```bash
# Full CLI (offline tools + Electrum & Mempool.space clients)
cargo install rustywallet-cli

# Strictly air-gapped / offline-only build (zero tokio/networking dependencies)
cargo install rustywallet-cli --no-default-features
```

### From Source

```bash
git clone https://github.com/nirvagold/rustywallet
cd rustywallet
cargo install --path crates/rustywallet-cli
```

## Global Flags & Safe Secret Input

- `--json` — Emit clean JSON to `stdout` (disables ANSI colors and warning banners)
- `--no-color` — Disable ANSI color codes (also honors `NO_COLOR`)
- Pass `-` to `--key`, `--mnemonic`, `--xprv`, `--xpub`, `--passphrase`, or positional inputs to read from `stdin`, or set `RUSTYWALLET_KEY`, `RUSTYWALLET_MNEMONIC`, `RUSTYWALLET_PASSPHRASE`, or `RUSTYWALLET_PASSWORD` to keep secrets out of shell history.

## Command Reference

### Key & Mnemonic Operations

```bash
# Generate random private key (aliases: generate, keygen)
rustywallet keygen --format all --network mainnet
rustywallet generate --format wif --count 3 --json

# Generate & validate BIP39 mnemonics (exits 1 on invalid)
rustywallet mnemonic --words 24 --show-seed
echo "abandon ... about" | rustywallet mnemonic --validate -
```

### Address Derivation & Inspection

```bash
# Derive legacy, segwit, taproot, ethereum, or all addresses at once
rustywallet address derive --key - --type all <<< "$RUSTYWALLET_KEY"

# Validate & inspect P2PKH, P2SH, P2WPKH, P2WSH, P2TR, Silent Payment, or Ethereum addresses
# Outputs network, type, witness version, payload, scriptPubKey & Electrum scripthash
rustywallet address inspect bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4 --json
```

### HD Wallets (`BIP32 / 44 / 84 / 86 / 85` + Watch-Only `xpub`)

```bash
# Automatic BIP84/BIP86 path matching --address-type, batch derivation & descriptor export
rustywallet hd --mnemonic - --address-type taproot --count 5 --show-xpub

# Watch-only derivation from an account xpub/tpub
rustywallet hd --xpub xpub6... --address-type segwit --count 10 --json

# BIP85 deterministic child mnemonic derivation
rustywallet hd --mnemonic - --bip85 0 --bip85-words 12
```

### Signing & Verification (BIP-137, EIP-191, Raw ECDSA, BIP340 Schnorr)

```bash
# Sign Bitcoin BIP-137, Ethereum EIP-191, raw ECDSA, or BIP340 Schnorr
rustywallet sign --key - --message "Hello Bitcoin" --format bitcoin
rustywallet sign --key - --message "Taproot msg" --format schnorr --hash --json

# Verify signatures (exits 0 if valid, 1 if invalid; supports P2PKH, P2WPKH, ETH, pubkey & x-only)
rustywallet verify --address bc1q... --message "Hello Bitcoin" --signature "<sig>" --format bitcoin
rustywallet verify --address <xonly-hex> --message "Taproot msg" --signature "<sig>" --format schnorr --hash
```

### Output Descriptors (`BIP380-386`)

```bash
rustywallet descriptor inspect "wpkh(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5)"
rustywallet descriptor derive "wpkh(xpub.../0/*)" --start 0 --count 10 --json
rustywallet descriptor checksum "tr(xpub.../0/*)"
```

### Raw Transactions & Fee Estimation

```bash
# Decode any legacy or SegWit raw transaction hex (txid, wtxid, vsize, RBF, inputs, outputs, addresses)
rustywallet tx inspect <raw_tx_hex> --json

# Estimate vsize, weight, fee & dust threshold
rustywallet tx fee --inputs 2 --outputs 2 --input-type p2tr --output-type p2tr --rate 15 --check-dust 330
```

### PSBT (`BIP174 / BIP370`)

```bash
rustywallet psbt inspect <psbt_base64_or_hex> --json
rustywallet psbt combine <psbt_signer1> <psbt_signer2>
rustywallet psbt finalize <signed_psbt>
rustywallet psbt extract <finalized_psbt>
```

### Vanity Address Search & Difficulty Estimator

```bash
# Estimate difficulty and expected search time without searching
rustywallet vanity --pattern 1BTC --type legacy --estimate-only

# Multi-threaded search across multiple prefixes
rustywallet vanity --pattern 1Love --pattern 1BTC --case-insensitive --threads 8
```

### Lightning Network (`BOLT11 / BOLT12 / Preimages`)

```bash
rustywallet lightning invoice lnbc1... --json
rustywallet lightning offer lno1... --json
rustywallet lightning preimage --json
```

### Universal Import & Export

```bash
# Auto-detect WIF, hex, mini-key, BIP38, mnemonic, descriptor, or Sparrow/Electrum/Bitcoin Core JSON
rustywallet import --file sparrow-wallet.json --json
rustywallet export --key - --format bip21 --address-type segwit --amount 0.01 --label "Coffee"
rustywallet export --key - --format paper --address-type taproot
```

### Live Blockchain Queries (`electrum` & `mempool`, enabled by default `network` feature)

```bash
rustywallet electrum balance bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4 --json
rustywallet electrum utxo bc1q...
rustywallet electrum fees --blocks 3
rustywallet electrum broadcast <raw_tx_hex>

rustywallet mempool fees --network mainnet --json
rustywallet mempool address bc1q... --network testnet4
rustywallet mempool height --network signet
```

### Shell Completions

```bash
rustywallet completions bash > ~/.local/share/bash-completion/completions/rustywallet
rustywallet completions zsh > ~/.zfunc/_rustywallet
rustywallet completions fish > ~/.config/fish/completions/rustywallet.fish
rustywallet completions powershell > rustywallet.ps1
```

## License

Licensed under the MIT License. See [LICENSE](../../LICENSE) for details.
