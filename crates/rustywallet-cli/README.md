# rustywallet-cli

[![Crates.io](https://img.shields.io/crates/v/rustywallet-cli.svg)](https://crates.io/crates/rustywallet-cli)
[![CI](https://github.com/nirvagold/rustywallet/actions/workflows/ci.yml/badge.svg)](https://github.com/nirvagold/rustywallet/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

A fast, zero-panic **22-command** Swiss-Army-Knife Bitcoin & cryptocurrency developer CLI + Interactive Terminal Workbench (`rustywallet tui`) built on the `rustywallet` ecosystem. Every subcommand supports clean human output and machine-readable `--json`, safe secret input via stdin (`-`) or environment variables, and script-friendly exit codes.

## Installation

### From Crates.io

```bash
# Full CLI (18 offline crypto/air-gap commands + interactive TUI + Electrum, Mempool.space & AI Agent MCP server)
cargo install rustywallet-cli

# Strictly air-gapped / offline-only build (18 offline commands incl. BBQr QR, BIP-329, Vault & Taproot Policy — zero tokio, zero TUI)
cargo install rustywallet-cli --no-default-features

# Air-gapped CLI + Interactive TUI only (zero tokio / zero network)
cargo install rustywallet-cli --no-default-features --features tui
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

### Air-Gapped Custody (`qr`, `labels`, `vault`, `policy`)

```bash
# Coldcard BBQr animated QR split/join + crisp terminal Unicode QR & SVG export
rustywallet qr encode "cHNidP8..." --file-type psbt --encoding base32 --svg-dir ./qr-frames
rustywallet qr encode "Air-gapped hello" --frames-only | rustywallet qr decode - --json

# BIP-329 wallet labels validation, merging & export
rustywallet labels validate wallet-labels.jsonl --json
rustywallet labels import sparrow.jsonl coldcard.jsonl --output merged.jsonl
rustywallet labels export merged.jsonl --type output

# Authenticated encrypted local vault (scrypt + ChaCha20 + constant-time HMAC-SHA256)
echo "strong-passphrase" | rustywallet vault init ./treasury.vault.json --name "Treasury" --password -
rustywallet vault show ./treasury.vault.json --json
RUSTYWALLET_PASSWORD="strong-passphrase" rustywallet vault add-label ./treasury.vault.json \
  --type output --ref "deadbeef:0" --label "Cold Storage" --spendable true
RUSTYWALLET_PASSWORD="strong-passphrase" rustywallet vault unlock ./treasury.vault.json --json

# Taproot Vault Policy Compiler (BIP-341 / BIP-342 MAST -> P2TR address, TapTree, ControlBlocks)
rustywallet policy inheritance --owner <XONLY_HEX> --heir <XONLY_HEX> --csv-blocks 52560 --qr
rustywallet policy social-recovery --owner <XONLY_HEX> --guardian <G1> --guardian <G2> --threshold 2 --csv-blocks 4320 --json
rustywallet policy htlc --receiver <RECV> --refund <REFUND> --payment-hash <SHA256_HEX> --csv-blocks 144 --json
```

### Non-Custodial AI Agent MCP Server (`mcp`, enabled by default `mcp` feature)

```bash
# Launch the watch-only, policy-guarded Bitcoin MCP stdio server (persistent rolling 24h ledger by default)
rustywallet mcp --max-tx-sats 100000 --daily-limit-sats 500000
rustywallet mcp --policy ./spending-policy.json
rustywallet mcp --state-file ./mcp-ledger.json --daily-limit-sats 500000
rustywallet mcp --reset-ledger
rustywallet mcp --ephemeral-ledger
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

### Interactive Terminal Workbench (`tui`, enabled by default `tui` feature)

Launch a cross-platform (Linux, macOS, Windows), offline-first 5-tab Bitcoin developer workbench right inside your terminal — complete with an animated Coldcard BBQr QR player, live Taproot MAST vault policy compiler, universal cryptographic inspector, ephemeral BIP39/84/86 HD wallet, and opt-in Mempool.space fee monitor:

```bash
# Launch workbench on the default Wallet & HD tab (mainnet)
rustywallet tui

# Jump directly to a specific tab or testnet
rustywallet tui --tab vault --network testnet
rustywallet tui --tab qr
rustywallet tui --tab inspect
rustywallet tui --tab network
```

**5 Interactive Tabs:**
1. **`[1] Wallet & HD`** — Ephemeral 12-word BIP39 wallet (mnemonic & xpub masked by default, zeroized on exit) with live BIP84 SegWit, BIP86 Taproot, and BIP44 Legacy receive address derivation.
2. **`[2] Universal Inspector`** — Auto-detecting inspector with 5 built-in samples (BIP86 P2TR address, BIP380 descriptor, raw SegWit TX, BIP174 PSBT, BOLT11 invoice) + interactive input bar (`e`).
3. **`[3] Taproot Vaults`** — Live BIP341/BIP342 MAST compiler cycling Inheritance, Social Recovery (`OP_CHECKSIGADD`), and 2-leaf HTLC with live CSV timelock adjustment (`+`/`-`), Tapscript disassembly, verified `ControlBlock` proofs, and 1-key handoff (`g`) to BBQr QR.
4. **`[4] Air-Gap BBQr QR`** — Live animated Coldcard BBQr QR player rendered with crisp Unicode half-blocks (`▀`/`▄`/`█`/` `), preloaded with a verified multi-frame PSBT sequence.
5. **`[5] Network & Fees`** — Opt-in Mempool.space fee bar chart (`Fastest`, `30m`, `60m`, `Economy`, `Min`) + tx cost matrix via non-blocking manual refresh (`f`) — never blocks offline startup.

**Keyboard Shortcuts:**

| Key | Action |
|---|---|
| `1`–`5` / `Tab` / `Shift+Tab` | Switch between tabs |
| `↑`/`↓` or `k`/`j` | Select row / scroll decoded breakdown or leaves |
| `r` | Regenerate ephemeral wallet / rotate vault keys / reset QR frame |
| `s` | Toggle mnemonic & xpub visibility (Tab 1) / cycle built-in samples (Tabs 2 & 4) |
| `e` | Enter input edit mode on Universal Inspector (`Enter` decode, `Ctrl+U` clear, `Esc` cancel) |
| `n` | Toggle `mainnet` / `testnet` (Tabs 1, 3, 5) |
| `m` / `+` / `-` | Cycle Taproot vault policy / adjust BIP68 CSV timelock blocks (±144) on Tab 3 |
| `g` | Send selected address / payload / compiled P2TR vault directly to BBQr QR tab |
| `Space` / `←` `→` / `+` `-` / `i` | Play/pause BBQr QR, step frames, adjust FPS (1–10), invert QR polarity |
| `f` | Manual non-blocking Mempool.space fee refresh (Tab 5) |
| `?` / `q` / `Ctrl+C` | Toggle help overlay / clean exit (safely restores terminal) |

### Shell Completions

```bash
rustywallet completions bash > ~/.local/share/bash-completion/completions/rustywallet
rustywallet completions zsh > ~/.zfunc/_rustywallet
rustywallet completions fish > ~/.config/fish/completions/rustywallet.fish
rustywallet completions powershell > rustywallet.ps1
```

## License

Licensed under the MIT License. See [LICENSE](../../LICENSE) for details.
