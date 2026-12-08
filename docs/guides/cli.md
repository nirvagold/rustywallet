# CLI Guide (`rustywallet-cli`)

`rustywallet-cli` installs the `rustywallet` binary — a fast, zero-panic **22-command** Swiss-Army-Knife Bitcoin and cryptocurrency developer CLI + 5-tab Interactive Terminal Workbench (`rustywallet tui`).

## Installation

```bash
# Full CLI (18 offline crypto/air-gap tools + 5-tab interactive TUI + Electrum, Mempool.space & AI Agent MCP server)
cargo install rustywallet-cli

# Air-gapped / offline-only build (18 offline commands incl. BBQr QR, BIP-329, Vault & Taproot Policy — zero tokio, zero TUI)
cargo install rustywallet-cli --no-default-features

# Air-gapped CLI + Interactive TUI only (zero tokio / zero network)
cargo install rustywallet-cli --no-default-features --features tui
```

## Global Flags & Safe Secret Handling

- `--json` — Emit clean, machine-readable JSON to `stdout` (disables ANSI colors and warning banners)
- `--no-color` — Disable colored output (also honors `NO_COLOR`)
- **Keep secrets out of shell history:** Pass `-` to `--key`, `--mnemonic`, `--xprv`, `--xpub`, `--passphrase`, or positional secret inputs to read from `stdin`, or set:
  - `RUSTYWALLET_KEY`
  - `RUSTYWALLET_MNEMONIC`
  - `RUSTYWALLET_PASSPHRASE`
  - `RUSTYWALLET_PASSWORD`
- **Script-friendly exit codes:** `0` on success / valid signature / valid mnemonic, non-zero (`1`) on invalid signatures, invalid checksums, or errors.

---

## Command Reference

### 1. `generate` (alias `keygen`) — Random Private Keys

```bash
rustywallet keygen --format all --network mainnet
rustywallet generate --format wif --network testnet --count 3 --json
```

Options: `--format <hex|wif|all>`, `--network <mainnet|testnet>`, `--count <N>`.

### 2. `mnemonic` — BIP39 Generation & Validation

```bash
rustywallet mnemonic --words 24 --show-seed
echo "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about" \
  | rustywallet mnemonic --validate - --json
```

Options: `--words <12|15|18|21|24>`, `--passphrase <STR|->`, `--validate <PHRASE|->`, `--show-seed`, `--network <mainnet|testnet>`.

### 3. `address` — Derive & Inspect Addresses

```bash
# Derive legacy, segwit, taproot, ethereum, or all addresses from a hex/WIF private key
rustywallet address derive --key - --type all --network mainnet <<< "$RUSTYWALLET_KEY"

# Inspect any P2PKH, P2SH, P2WPKH, P2WSH, P2TR, BIP352 Silent Payment, or Ethereum address
# Outputs network, type, witness version, payload, scriptPubKey hex, and Electrum scripthash
rustywallet address inspect bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4 --json
```

### 4. `hd` — BIP32 / 44 / 84 / 86 / 85 & Watch-Only `xpub`

Default derivation path automatically matches `--address-type` (`m/44'` legacy, `m/84'` segwit, `m/86'` taproot, `m/44'/60'` ethereum):

```bash
# Derive 5 BIP86 Taproot addresses and print account xpub
rustywallet hd --mnemonic - --address-type taproot --count 5 --show-xpub

# Watch-only derivation from an account xpub/tpub
rustywallet hd --xpub xpub6... --address-type segwit --index 0 --count 10 --json

# BIP85 deterministic child mnemonic derivation
rustywallet hd --mnemonic - --bip85 0 --bip85-words 12
```

Options: `--mnemonic`, `--xprv`, `--xpub`, `--passphrase`, `--path`, `--address-type`, `--account`, `--change`, `--index`, `--count`, `--network`, `--show-xpub`, `--bip85 <IDX>`, `--bip85-words <12|18|24>`.

### 5. `sign` & `verify` — BIP-137, EIP-191, Raw ECDSA & BIP340 Schnorr

```bash
# Bitcoin BIP-137 message signing & verification (supports P2PKH and P2WPKH)
rustywallet sign --key - --message "Hello Bitcoin" --format bitcoin
rustywallet verify --address bc1q... --message "Hello Bitcoin" --signature "<b64>" --format bitcoin

# BIP340 Schnorr signing & verification (--hash SHA256-hashes arbitrary messages first)
rustywallet sign --key - --message "Taproot proof" --format schnorr --hash --json
rustywallet verify --address <xonly-or-compressed-pubkey-hex> --message "Taproot proof" \
  --signature <sig-hex> --format schnorr --hash

# Ethereum EIP-191 personal_sign & raw 64-byte compact ECDSA
rustywallet sign --key - --message "Hello ETH" --format ethereum
rustywallet sign --key - --message "Raw payload" --format raw --hash
```

### 6. `descriptor` — Output Descriptors (`BIP380–386`)

```bash
rustywallet descriptor inspect "wpkh(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5)"
rustywallet descriptor derive "tr(xpub.../0/*)" --start 0 --count 10 --json
rustywallet descriptor checksum "wpkh(xpub.../0/*)"
```

### 7. `tx` — Raw Transaction Inspector & Fee Estimator

```bash
# Decode legacy or SegWit raw transaction hex (txid, wtxid, size, weight, vsize, RBF, I/O)
rustywallet tx inspect <raw_tx_hex> --json
echo "<raw_tx_hex>" | rustywallet tx inspect -

# Estimate vsize, weight, fee & dust thresholds
rustywallet tx fee --inputs 2 --outputs 2 --input-type p2tr --output-type p2tr --rate 15 --check-dust 330
```

### 8. `psbt` — BIP174 / BIP370 PSBT Toolkit

```bash
rustywallet psbt inspect <psbt_base64_or_hex> --json
rustywallet psbt combine <psbt_signer1> <psbt_signer2>
rustywallet psbt finalize <signed_psbt>
rustywallet psbt extract <finalized_psbt>
```

### 9. `vanity` — Multi-Threaded Vanity Search & Difficulty Estimator

```bash
# Estimate odds & runtime without searching
rustywallet vanity --pattern 1BTC --type legacy --estimate-only

# Search multiple prefixes concurrently
rustywallet vanity --pattern bc1qrust --pattern bc1qcafe --type segwit --case-insensitive --threads 8
```

### 10. `lightning` — BOLT11, BOLT12 & Payment Preimages

```bash
rustywallet lightning invoice lnbc1... --json
rustywallet lightning offer lno1... --json
rustywallet lightning preimage --json
```

### 11. `import` & `export` — Universal Key & Wallet Formats

```bash
# Auto-detect WIF, hex, mini-key, BIP38, mnemonic, descriptor, or Sparrow/Electrum/Bitcoin Core JSON
rustywallet import --file sparrow-wallet.json --json
rustywallet import - --password "bip38-pass" <<< "6PRVWU..."

# Export to WIF, hex, JSON, paper wallet, descriptor, BIP21 URI, or BIP38 encrypted
rustywallet export --key - --format bip21 --address-type segwit --amount 0.01 --label "Coffee"
rustywallet export --key - --format descriptor --address-type taproot
rustywallet export --key - --format bip38 --password "strong-passphrase"
```

### 12. `qr` — Coldcard BBQr Animated QR Split/Join & Terminal/SVG Renderer

```bash
# Encode a PSBT into BBQr Base32 animated frames and render scannable Unicode QR codes
rustywallet qr encode "cHNidP8..." --file-type psbt --encoding base32 --max-version 12

# Export vector SVGs for each BBQr frame into ./qr-frames
rustywallet qr encode --file unsigned.psbt --file-type psbt --svg-dir ./qr-frames

# Pipe raw BBQr frames (even out-of-order or with duplicates) back to decoded payload
rustywallet qr encode "Air-gapped hello" --frames-only | rustywallet qr decode - --json
```

### 13. `labels` — BIP-329 Wallet Labels (`JSONL`)

```bash
# Strictly validate BIP-329 JSONL (exits 0 if valid, 1 if invalid)
rustywallet labels validate wallet-labels.jsonl --json

# Merge & deduplicate multiple BIP-329 JSONL files
rustywallet labels import sparrow.jsonl coldcard.jsonl --output merged.jsonl

# Filter and export labels from JSONL or directly from an encrypted local vault
rustywallet labels export merged.jsonl --type output
RUSTYWALLET_PASSWORD="strong-passphrase" rustywallet labels export --vault ./treasury.vault.json
```

### 14. `vault` — Authenticated Encrypted Local Vault (`scrypt` + `ChaCha20` + `HMAC-SHA256`)

```bash
# Initialize a new encrypted vault (reads password from stdin or RUSTYWALLET_PASSWORD)
echo "strong-passphrase" | rustywallet vault init ./treasury.vault.json \
  --name "Treasury" --network mainnet \
  --descriptor "wpkh(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5)" \
  --password -

# Inspect encrypted envelope metadata without unlocking (or pass --decrypt / --password)
rustywallet vault show ./treasury.vault.json --json

# Add BIP-329 labels (single record or --from-jsonl bulk import; re-seals with fresh salt & nonce)
RUSTYWALLET_PASSWORD="strong-passphrase" rustywallet vault add-label ./treasury.vault.json \
  --type output --ref "deadbeef:0" --label "Cold UTXO" --spendable true

# Authenticate (constant-time HMAC-SHA256) and inspect decrypted vault contents
RUSTYWALLET_PASSWORD="strong-passphrase" rustywallet vault unlock ./treasury.vault.json --json
```

### 15. `policy` — Taproot Vault Policy Compiler (`BIP-341` / `BIP-342` MAST)

```bash
# Inheritance vault (owner key-path immediate; heir CSV script-path after ~1 year) + terminal QR
rustywallet policy inheritance \
  --owner 79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798 \
  --heir  c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5 \
  --csv-blocks 52560 --network mainnet --qr

# Social Recovery vault (owner key-path + M-of-N BIP-342 OP_CHECKSIGADD guardians)
rustywallet policy social-recovery --owner <OWNER_HEX> \
  --guardian <G1_HEX> --guardian <G2_HEX> --threshold 2 --csv-blocks 4320 --network testnet --json

# 2-Leaf Taproot HTLC (defaults to BIP-341 unspendable NUMS internal key)
rustywallet policy htlc --receiver <RECV_HEX> --refund <REFUND_HEX> \
  --payment-hash <64_CHAR_SHA256_HEX> --csv-blocks 144 --network regtest --json
```

### 16. `mcp` — Non-Custodial Bitcoin MCP Server *(default `mcp` feature)*

```bash
# Launch the watch-only, policy-guarded MCP stdio server (persistent rolling 24h ledger by default)
rustywallet mcp --max-tx-sats 100000 --daily-limit-sats 500000

# Custom spend-ledger path, explicit reset after corruption, or ephemeral opt-out (parity with `rustywallet-mcp`)
rustywallet mcp --state-file ./mcp-ledger.json --daily-limit-sats 500000
rustywallet mcp --reset-ledger
rustywallet mcp --ephemeral-ledger

# Load a custom SpendingPolicy JSON file (mainnet disabled unless --allow-mainnet is explicit)
rustywallet mcp --policy ./spending-policy.json
```

See the [AI Agent MCP Server Guide](./mcp-server.md) for host JSON configs and full tool reference.

### 17. `electrum` & `mempool` — Live Network Clients *(default `network` feature)*

```bash
# Electrum TLS queries (rustls + webpki-roots)
rustywallet electrum balance bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4 --json
rustywallet electrum utxo bc1q...
rustywallet electrum history bc1q...
rustywallet electrum tx <txid>
rustywallet electrum fees --blocks 3
rustywallet electrum height
rustywallet electrum broadcast <raw_tx_hex>

# Mempool.space REST API (mainnet, testnet, testnet4, signet)
rustywallet mempool fees --network mainnet --json
rustywallet mempool address bc1q... --network testnet4
rustywallet mempool utxo bc1q... --network testnet4
rustywallet mempool tx <txid>
rustywallet mempool height --network signet
rustywallet mempool broadcast <raw_tx_hex> --network testnet4
```

### 18. `tui` — Interactive 5-Tab Terminal Workbench *(default `tui` feature)*

Launch a cross-platform (Linux, macOS, Windows), offline-first 5-tab terminal workbench with a live animated Coldcard BBQr QR player, Taproot MAST vault policy compiler, universal cryptographic inspector, ephemeral BIP39/84/86 HD wallet, and opt-in Mempool.space fee monitor:

```bash
# Launch on default Wallet & HD tab (mainnet)
rustywallet tui

# Jump directly to a tab or switch to testnet
rustywallet tui --tab vault --network testnet
rustywallet tui --tab qr
rustywallet tui --tab inspect
rustywallet tui --tab network
```

- **Tabs:** `[1] Wallet & HD`, `[2] Universal Inspector`, `[3] Taproot Vaults`, `[4] Air-Gap BBQr QR`, `[5] Network & Fees`
- **Keys:** `1`–`5`/`Tab` switch tabs, `↑`/`↓`/`j`/`k` navigate, `r` regenerate/reset, `s` reveal secret / cycle samples, `e` edit inspector input, `n` mainnet/testnet, `m`/`+`/`-` vault template & CSV timelock, `g` send to BBQr QR tab, `Space`/`←`/`→`/`i` QR play/step/invert, `f` manual fee refresh, `?` help, `q`/`Ctrl+C` clean quit.

### 19. `completions` — Shell Autocomplete Scripts

```bash
rustywallet completions bash > ~/.local/share/bash-completion/completions/rustywallet
rustywallet completions zsh > ~/.zfunc/_rustywallet
rustywallet completions fish > ~/.config/fish/completions/rustywallet.fish
rustywallet completions powershell > rustywallet.ps1
```
