# Bitcoin AI Agent MCP Server (`rustywallet-mcp`)

`rustywallet-mcp` is a **non-custodial, policy-guarded Bitcoin Model Context Protocol (MCP) server** in pure Rust. It enables AI agents — **Claude Code, Cursor, Antigravity, OpenAI Codex, OpenClaw**, and custom MCP hosts — to inspect addresses, derive watch-only HD wallets and BIP-380 descriptors, decode transactions and Lightning BOLT11/BOLT12 payloads, verify signatures, orchestrate watch-only multi-party signing proposals (ECDSA / MuSig2 / FROST), and construct **policy-enforced unsigned PSBTs** over stdio JSON-RPC 2.0 — **without ever touching or exposing private keys**.

---

## Security & Non-Custodial Threat Model

| Guardrail | Default Value | Enforcement |
| --- | --- | --- |
| **Strictly Watch-Only** | Always on | Rejects `xprv`/`tprv`/`yprv`/`zprv`/`uprv`/`vprv` and WIF private keys on sight; never echoes secrets in errors or logs |
| **Mainnet Safety Lock** | `allow_mainnet = false` | Safe on testnet, signet, and regtest out of the box; mainnet must be explicitly opted into |
| **Per-Transaction Cap** | `100,000` sats (`0.001` BTC) | Hard `Denied` for any spend above `max_sats_per_tx` |
| **Rolling 24h Daily Budget** | `500,000` sats (`0.005` BTC) | Tracks cumulative approved spend over a sliding `86,400s` window (`PolicyEngine`) |
| **Human Approval Gate** | `50,000` sats | Returns `RequiresHumanApproval` above threshold for hardware-wallet operator review |
| **Destination Allowlist** | Optional (`false`) | When `require_allowlist = true`, verifies **all** outputs (including change) against `allowed_destinations` |
| **Fee Ceilings** | `100` sat/vB · `50,000` sats | Checked arithmetic (overflow-safe); PSBTs with missing `witness_utxo` fail closed |
| **Hardened Stdio Transport** | `4 MiB` max message | Supports newline-delimited JSON-RPC and `Content-Length` framing; `#![forbid(unsafe_code)]`, zero panics on malformed UTF-8/JSON |

---

## Quick Start

### Option A: Launch via the `rustywallet` CLI (`rustywallet mcp`)

```bash
cargo install rustywallet-cli

# Testnet-safe by default (allow_mainnet = false)
rustywallet mcp --max-tx-sats 100000 --daily-limit-sats 500000

# Load a custom JSON policy file
rustywallet mcp --policy ./spending-policy.json
```

### Option B: Install the Standalone `rustywallet-mcp` Binary

```bash
# Full MCP server (15 offline tools + 3 Electrum/Mempool network tools)
cargo install rustywallet-mcp

# Strictly offline MCP server (15 core tools, zero Electrum/Mempool networking)
cargo install rustywallet-mcp --no-default-features
```

### Example `spending-policy.json`

```json
{
  "allow_mainnet": false,
  "max_sats_per_tx": 100000,
  "daily_limit_sats": 500000,
  "require_allowlist": true,
  "allowed_destinations": [
    "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"
  ],
  "require_human_approval_above_sats": 50000,
  "max_fee_rate_sat_vb": 100,
  "max_fee_sats": 25000
}
```

---

## AI Agent Host Configurations

You can point any MCP host at either `rustywallet` (`["mcp", ...]`) or the standalone `rustywallet-mcp` binary:

### Claude Code (`~/.claude.json` or `.mcp.json`)

```json
{
  "mcpServers": {
    "rustywallet": {
      "command": "rustywallet",
      "args": ["mcp", "--max-tx-sats", "100000", "--daily-limit-sats", "500000"]
    }
  }
}
```

### Cursor (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "rustywallet": {
      "command": "rustywallet",
      "args": ["mcp", "--policy", "/path/to/spending-policy.json"]
    }
  }
}
```

### Antigravity (`mcp_config.json`) & Codex

```json
{
  "mcpServers": {
    "rustywallet": {
      "command": "rustywallet-mcp",
      "args": ["--max-tx-sats", "100000", "--daily-limit-sats", "500000"]
    }
  }
}
```

---

## Available MCP Tools (18)

### Offline Core Tools (15 — always enabled)

| Tool | Description |
| --- | --- |
| `bitcoin_address_inspect` | Validate and inspect P2PKH, P2SH, P2WPKH, P2WSH, P2TR, BIP-352 Silent Payment, and Ethereum addresses (`scriptPubKey`, Electrum scripthash) |
| `bitcoin_xpub_derive` | Watch-only BIP44/49/84/86 derivation from `xpub`/`tpub`/`ypub`/`zpub`/`upub`/`vpub` |
| `bitcoin_descriptor_inspect` | Parse and validate BIP-380–386 watch-only output descriptors and checksums |
| `bitcoin_descriptor_derive` | Derive ranges of addresses, `scriptPubKey`s, and Electrum scripthashes |
| `bitcoin_tx_inspect` | Decode legacy or SegWit raw transaction hex (`txid`, `wtxid`, `vsize`, `weight`, RBF, inputs/outputs) |
| `bitcoin_tx_estimate_fee` | Estimate transaction weight, vsize, total fee, and dust relay threshold |
| `bitcoin_psbt_inspect` | Inspect BIP-174 / BIP-370 PSBTs with decoded transaction summary and live policy preview |
| `bitcoin_psbt_build_unsigned` | Construct policy-enforced unsigned BIP-174 PSBTs from UTXOs, outputs, optional change, and fee rate |
| `bitcoin_psbt_combine` | Combine partial signatures across 2–32 compatible PSBTs |
| `bitcoin_psbt_finalize_extract` | Finalize signed PSBTs and extract broadcast-ready consensus raw transaction hex |
| `bitcoin_lightning_decode` | Auto-detect and decode BOLT11 invoices (`lnbc`/`lntb`/`lnbcrt`) and BOLT12 offers (`lno1`) |
| `bitcoin_verify_signature` | Verify BIP-137 Bitcoin messages, EIP-191 Ethereum messages, and BIP-340 Schnorr signatures |
| `bitcoin_policy_check` | Dry-run any spend plan or PSBT against the active `SpendingPolicy` without mutating the 24h budget |
| `bitcoin_multisig_session_create` | Create watch-only `CoordinatorSession` proposals for ECDSA M-of-N, MuSig2 (BIP-327), or FROST threshold signing |
| `bitcoin_taproot_tweak` | Compute BIP-341 Taproot tweaked output key, parity, `scriptPubKey`, and P2TR address |

### Network Tools (3 — enabled with default `network` feature)

| Tool | Description |
| --- | --- |
| `bitcoin_electrum_balance` | Query confirmed and unconfirmed balance for an address over Electrum TLS/TCP |
| `bitcoin_electrum_utxos` | List unspent transaction outputs (UTXOs) for an address via Electrum |
| `bitcoin_mempool_fees` | Fetch live recommended fee rates from Mempool.space (`mainnet`, `testnet`, `testnet4`, `signet`) |

---

## MCP Resources & Prompts

- **Resources:**
  - `rustywallet://policy` — live JSON snapshot of the active `SpendingPolicy`, trailing 24h spend, and remaining daily budget
  - `rustywallet://capabilities` — watch-only security invariants, active feature flags, and full tool/prompt catalog
- **Prompts:**
  - `audit_psbt` — structured pre-signing hardware-wallet verification checklist
  - `plan_fee_bump` — guided RBF / CPFP fee-bump planning workflow
  - `verify_receive_descriptor` — BIP-380 receive descriptor verification checklist

---

## Embedding in Rust (`rustywallet` Umbrella or `rustywallet-mcp`)

Add `rustywallet` with the `mcp` feature (or depend directly on `rustywallet-mcp = "0.1"`):

```toml
[dependencies]
rustywallet = { version = "0.3", features = ["mcp"] }
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }
```

```rust
use rustywallet::prelude::*;

#[tokio::main]
async fn main() -> Result<(), McpError> {
    let policy = SpendingPolicy {
        allow_mainnet: false,
        max_sats_per_tx: 100_000,
        daily_limit_sats: 500_000,
        require_human_approval_above_sats: Some(50_000),
        ..SpendingPolicy::default()
    };

    // Start the stdio JSON-RPC 2.0 MCP server loop
    run_mcp_stdio(policy).await
}
```

### Recommended Air-Gapped Agent Signing Flow

1. AI agent uses `bitcoin_electrum_utxos` + `bitcoin_mempool_fees` to plan a transaction.
2. AI agent calls `bitcoin_psbt_build_unsigned` — `PolicyEngine` enforces network, allowlist, per-tx, rolling 24h, and fee caps before returning an **unsigned** PSBT.
3. Operator transfers the unsigned PSBT to an air-gapped signer via **`rustywallet qr encode --file-type psbt`** (Coldcard BBQr animated QR!).
4. After hardware-wallet review and signing, the signed PSBT returns via **`rustywallet qr decode`**, is finalized with `bitcoin_psbt_finalize_extract`, and broadcast via `rustywallet electrum broadcast` or `rustywallet mempool broadcast`.

See also: [Air-Gapped Custody, BBQr QR & Taproot Vaults](./airgap-vaults.md) · [CLI Guide](./cli.md).
