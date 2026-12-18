# rustywallet-mcp

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-nirvagold-rustywallet-eebb6942/badge.svg)](https://www.tensorblock.co/mcp/servers/github-nirvagold-rustywallet-eebb6942)

The first modular, **non-custodial, policy-guarded Bitcoin Model Context Protocol (MCP) server** in Rust.

`rustywallet-mcp` lets AI agents (Claude Code, Cursor, Antigravity, Codex, OpenClaw, and any MCP client) safely inspect Bitcoin addresses, derive watch-only HD/BIP380 descriptors, decode transactions and Lightning invoices/offers, verify BIP-137/EIP-191/BIP340 signatures, orchestrate watch-only multi-party signing proposals (ECDSA / MuSig2 / FROST), and construct **policy-enforced unsigned PSBTs** over JSON-RPC 2.0 stdio — **without ever touching or exposing private keys**.

## Security Architecture

| Safeguard | Default Behavior |
|---|---|
| **Strictly Watch-Only** | Refuses `xprv`/`tprv`/`yprv`/`zprv`/`uprv`/`vprv` and WIF private keys on sight; never echoes secret inputs in errors or logs |
| **Mainnet Guard** | `allow_mainnet = false` by default (safe on testnet, signet, and regtest out of the box) |
| **Per-Transaction Cap** | `max_sats_per_tx = 100_000` sats (0.001 BTC) |
| **Rolling 24h Budget** | `daily_limit_sats = 500_000` sats (0.005 BTC) persisted atomically across restarts (`0600` on Unix) with cross-process lockfile coordination |
| **Human Approval Gate** | `require_human_approval_above_sats = 50_000` flags spends above threshold for hardware-wallet operator review and **conservatively reserves budget on emission** |
| **Allowlist Enforcement** | Optional `require_allowlist = true` verifies **all** outputs (including change) against `allowed_destinations` |
| **Fee Ceilings** | `max_fee_rate_sat_vb = 100` sat/vB and `max_fee_sats = 50_000` sats; PSBTs with unverifiable fees fail closed |
| **Hardened Transport** | Bounded 4 MiB message limit, dual framing (newline JSON + `Content-Length`), zero `unsafe`, zero panics on malformed UTF-8/JSON |

## MCP Tools (18 Total)

### Offline Core Tools (15 — always enabled, including `--no-default-features`)

| Tool | Purpose |
|---|---|
| `bitcoin_address_inspect` | Validate & inspect P2PKH, P2SH, P2WPKH, P2WSH, P2TR, BIP352 Silent Payment, and Ethereum addresses (`scriptPubKey`, Electrum scripthash) |
| `bitcoin_xpub_derive` | Watch-only BIP44/49/84/86 derivation from `xpub`/`tpub`/`ypub`/`zpub`/`upub`/`vpub` |
| `bitcoin_descriptor_inspect` | Validate BIP380-386 watch-only output descriptors and checksums |
| `bitcoin_descriptor_derive` | Range derivation of addresses, `scriptPubKey`s, and Electrum scripthashes from descriptors |
| `bitcoin_tx_inspect` | Decode raw legacy or SegWit transaction hex (`txid`, `wtxid`, `vsize`, `weight`, RBF, outputs) |
| `bitcoin_tx_estimate_fee` | Calculate transaction weight, vsize, total fee, and dust relay thresholds |
| `bitcoin_psbt_inspect` | Inspect BIP174/BIP370 PSBTs with decoded transaction details and live policy preview |
| `bitcoin_psbt_build_unsigned` | Build policy-enforced unsigned BIP174 PSBTs from UTXOs, outputs, optional change, and fee rate |
| `bitcoin_psbt_combine` | Merge partial signatures from 2–32 compatible PSBTs |
| `bitcoin_psbt_finalize_extract` | Finalize signed PSBTs and extract broadcast-ready consensus raw transaction hex |
| `bitcoin_lightning_decode` | Auto-detect and decode BOLT11 invoices (`lnbc`/`lntb`/`lnbcrt`) and BOLT12 offers (`lno1`) |
| `bitcoin_verify_signature` | Verify BIP-137 Bitcoin messages, EIP-191 Ethereum `personal_sign`, and BIP340 Schnorr signatures |
| `bitcoin_policy_check` | Dry-run any spend plan or PSBT against the active `SpendingPolicy` without mutating the 24h ledger |
| `bitcoin_multisig_session_create` | Create watch-only `CoordinatorSession` proposals for ECDSA M-of-N, MuSig2 (BIP327), or FROST threshold signing |
| `bitcoin_taproot_tweak` | Compute BIP341 Taproot tweaked output key, parity, `scriptPubKey`, and P2TR address |

### Network Tools (3 — enabled by default `network` feature)

| Tool | Purpose |
|---|---|
| `bitcoin_electrum_balance` | Query confirmed and unconfirmed balance for an address over Electrum TLS/TCP |
| `bitcoin_electrum_utxos` | List unspent transaction outputs (UTXOs) for an address via Electrum |
| `bitcoin_mempool_fees` | Fetch live recommended fee rates from Mempool.space (`mainnet`, `testnet`, `testnet4`, `signet`) |

## MCP Resources & Prompts

- **Resources**:
  - `rustywallet://policy` — active `SpendingPolicy` JSON, ledger persistence mode & path, rolling 24h spend total, and remaining daily budget
  - `rustywallet://capabilities` — watch-only guarantees, ledger persistence mode & path, enabled feature flags, and tool/resource/prompt catalog
- **Prompts**:
  - `audit_psbt` — structured pre-signing hardware-wallet audit workflow
  - `plan_fee_bump` — RBF / CPFP fee-bump planning workflow
  - `verify_receive_descriptor` — BIP380 receive descriptor verification checklist

## Installation & CLI Usage

```bash
cargo install rustywallet-mcp
```

Run directly over stdio (testnet-safe by default):

```bash
rustywallet-mcp
```

Run with a custom spending policy file, explicit state file, or CLI overrides:

```bash
rustywallet-mcp \
  --policy ./spending-policy.json \
  --state-file ~/.local/state/rustywallet/mcp-ledger.json \
  --max-tx-sats 250000 \
  --daily-limit-sats 1000000
```

### Persistent Spend Ledger & Fail-Closed Semantics

Because MCP clients frequently re-spawn stdio servers (and may run multiple concurrent instances), `rustywallet-mcp` persists its rolling 24-hour spend ledger on disk by default:

- **Path precedence**: `--state-file <PATH>` > `RUSTYWALLET_MCP_STATE` > `$XDG_STATE_HOME/rustywallet/mcp-ledger.json` > `~/.local/state/rustywallet/mcp-ledger.json` (Unix/macOS) or `%LOCALAPPDATA%\rustywallet\mcp-ledger.json` (Windows).
- **Atomic & private**: versioned JSON (`version = 1`), capped at 4 MiB, written via same-directory temporary file (`0600` on Unix) -> `fsync` -> atomic `rename`. Entries older than 24 hours are pruned on load and on write.
- **Cross-process locking**: every budget check-and-record acquires an exclusive lockfile (`<state_file>.lock` via `create_new` with stale-lock PID/age reclamation), re-reads the ledger from disk, re-checks `daily_limit_sats`, and atomically appends — preventing concurrent server processes from double-spending the budget.
- **Fail closed**: unreadable, corrupt, oversized, symlinked, or unsupported-version ledger files cause the server to refuse to start with a clear error until the operator explicitly passes `--reset-ledger`. Backward clock skew cannot bypass the cap because future-dated entries are retained and still count toward the 24h total.
- **Conservative reservation for `RequiresHumanApproval` PSBTs**: every emitted unsigned PSBT — whether `Allowed` or `RequiresHumanApproval` — immediately reserves its external spend amount in the 24h ledger. This prevents an AI agent from flooding an operator's approval queue with unbounded aggregate value exceeding `daily_limit_sats` (e.g., emitting ten 90k-sat approval-gated PSBTs under a 500k daily cap). If the human rejects a PSBT, its reservation expires naturally after 24 hours (or can be cleared explicitly with `--reset-ledger`).
- **Ephemeral opt-out**: pass `--ephemeral-ledger` only for disposable dev/testing sessions. Ephemeral mode is printed loudly on `stderr`, in `initialize` instructions, in `rustywallet://policy` and `rustywallet://capabilities`, and in policy tool outputs.

Enable mainnet explicitly only after reviewing all limits:

```bash
rustywallet-mcp --policy ./mainnet-policy.json --allow-mainnet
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

## AI Agent Configuration

### Claude Code (`~/.claude.json` or `.mcp.json`)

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

### Cursor (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "rustywallet": {
      "command": "rustywallet-mcp",
      "args": ["--policy", "/path/to/spending-policy.json"]
    }
  }
}
```

### Antigravity (`mcp_config.json`)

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

### OpenAI Codex (`~/.codex/config.toml` or JSON MCP config)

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

## Library Usage

```rust,no_run
use rustywallet_mcp::{LedgerConfig, McpServer, SpendingPolicy};

#[tokio::main]
async fn main() -> Result<(), rustywallet_mcp::McpError> {
    let policy = SpendingPolicy {
        allow_mainnet: false,
        max_sats_per_tx: 100_000,
        daily_limit_sats: 500_000,
        ..SpendingPolicy::default()
    };

    let mut server = McpServer::with_ledger(policy, LedgerConfig::from_env()?)?;
    server.run_stdio().await
}
```

Build strictly offline without Electrum/Mempool networking crates:

```bash
cargo build -p rustywallet-mcp --no-default-features
```

## MCP Registry

- Official MCP Registry name: `mcp-name: io.github.nirvagold/rustywallet-mcp`

## License

MIT
