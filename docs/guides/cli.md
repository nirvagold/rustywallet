# CLI Guide (`rustywallet-cli`)

`rustywallet-cli` installs the `rustywallet` binary — a fast, zero-panic 17-command Swiss-Army-Knife Bitcoin and cryptocurrency developer CLI.

## Installation

```bash
# Full CLI (offline crypto/wallet tools + Electrum & Mempool.space queries)
cargo install rustywallet-cli

# Air-gapped / offline-only build (zero tokio or networking dependencies)
cargo install rustywallet-cli --no-default-features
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

### 12. `electrum` & `mempool` — Live Network Clients *(default `network` feature)*

```bash
# Electrum TLS queries (no API rate limits)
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

### 13. `completions` — Shell Autocomplete Scripts

```bash
rustywallet completions bash > ~/.local/share/bash-completion/completions/rustywallet
rustywallet completions zsh > ~/.zfunc/_rustywallet
rustywallet completions fish > ~/.config/fish/completions/rustywallet.fish
rustywallet completions powershell > rustywallet.ps1
```
