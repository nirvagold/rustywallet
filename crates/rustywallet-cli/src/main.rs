use clap::{Parser, Subcommand};
use colored::Colorize;

mod commands;
mod output;
mod utils;

use output::{OutputMode, SilentExit};

#[derive(Parser)]
#[command(name = "rustywallet")]
#[command(
    version,
    about = "Swiss-Army-Knife Bitcoin & cryptocurrency developer CLI",
    long_about = "Offline-first Bitcoin & cryptocurrency developer toolkit: interactive terminal workbench (TUI), keys, BIP39/32/44/84/86/85 HD wallets, address inspection, BIP380-386 descriptors, BIP174/370 PSBTs, raw tx decoding, BIP-137/EIP-191/BIP340 Schnorr signing, Coldcard BBQr animated QRs, BIP-329 labels, encrypted local vaults, Taproot vault policy compiler, non-custodial AI agent MCP server, vanity generation, Lightning BOLT11/12, Electrum & Mempool.space."
)]
struct Cli {
    /// Emit machine-readable JSON output to stdout
    #[arg(long, global = true)]
    json: bool,

    /// Disable ANSI color output
    #[arg(long, global = true)]
    no_color: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate random secp256k1 private key(s)
    #[command(visible_alias = "keygen")]
    Generate {
        /// Output format (hex, wif, or all)
        #[arg(short, long, default_value = "hex", value_parser = ["hex", "wif", "all"])]
        format: String,

        /// Network (mainnet or testnet)
        #[arg(short, long, default_value = "mainnet", value_parser = ["mainnet", "testnet"])]
        network: String,

        /// Number of keys to generate
        #[arg(short, long, default_value_t = 1)]
        count: usize,
    },

    /// Generate or validate BIP39 mnemonic phrase
    Mnemonic {
        /// Word count for generation
        #[arg(short, long, default_value = "12", value_parser = ["12", "15", "18", "21", "24"])]
        words: String,

        /// Optional BIP39 passphrase (or '-' for stdin, or RUSTYWALLET_PASSPHRASE)
        #[arg(short, long)]
        passphrase: Option<String>,

        /// Validate an existing mnemonic phrase (or '-' to read from stdin)
        #[arg(short, long)]
        validate: Option<String>,

        /// Show derived 64-byte seed hex and master fingerprint
        #[arg(long)]
        show_seed: bool,

        /// Network for master key fingerprint display
        #[arg(short, long, default_value = "mainnet", value_parser = ["mainnet", "testnet"])]
        network: String,
    },

    /// Derive or inspect Bitcoin, Taproot, Silent Payment, and Ethereum addresses
    Address {
        #[command(subcommand)]
        action: AddressAction,
    },

    /// HD wallet derivation (BIP32/44/84/86/85) from mnemonic, xprv, or watch-only xpub
    Hd {
        /// BIP39 mnemonic phrase (or '-' for stdin, or RUSTYWALLET_MNEMONIC)
        #[arg(short, long)]
        mnemonic: Option<String>,

        /// Master extended private key xprv/tprv (or '-' for stdin)
        #[arg(long)]
        xprv: Option<String>,

        /// Watch-only account extended public key xpub/tpub (or '-' for stdin)
        #[arg(long)]
        xpub: Option<String>,

        /// Optional BIP39 passphrase (or '-' for stdin, or RUSTYWALLET_PASSPHRASE)
        #[arg(short, long)]
        passphrase: Option<String>,

        /// Explicit derivation path (defaults automatically to BIP44/84/86 matching --address-type)
        #[arg(long)]
        path: Option<String>,

        /// Address type (auto-selects BIP44/84/86 path when --path is omitted)
        #[arg(short = 't', long, default_value = "segwit", value_parser = ["legacy", "segwit", "taproot", "ethereum"])]
        address_type: String,

        /// BIP44/84/86 account index
        #[arg(long, default_value_t = 0)]
        account: u32,

        /// Chain branch (0 = external receive, 1 = internal change)
        #[arg(long, default_value_t = 0)]
        change: u32,

        /// Starting address index
        #[arg(long, default_value_t = 0)]
        index: u32,

        /// Number of sequential addresses to derive
        #[arg(short, long, default_value_t = 1)]
        count: u32,

        /// Network (mainnet or testnet)
        #[arg(short, long, default_value = "mainnet", value_parser = ["mainnet", "testnet"])]
        network: String,

        /// Also print account xpub and watch-only output descriptor
        #[arg(long)]
        show_xpub: bool,

        /// Derive a BIP85 deterministic child mnemonic at the given index
        #[arg(long)]
        bip85: Option<u32>,

        /// Word count for --bip85 child mnemonic (12, 18, or 24)
        #[arg(long, default_value_t = 12, value_parser = clap::value_parser!(u8).range(12..=24))]
        bip85_words: u8,
    },

    /// Sign a message or 32-byte digest (BIP-137, EIP-191, raw ECDSA, BIP340 Schnorr)
    Sign {
        /// Private key in hex/WIF/mini-key (or '-' for stdin, or RUSTYWALLET_KEY)
        #[arg(short, long)]
        key: Option<String>,

        /// Message text (or 64-char hex digest for raw/schnorr unless --hash is set)
        #[arg(short, long)]
        message: String,

        /// Signature format
        #[arg(short, long, default_value = "bitcoin", value_parser = ["bitcoin", "ethereum", "raw", "schnorr"])]
        format: String,

        /// SHA-256 hash --message before signing (for raw/schnorr formats)
        #[arg(long)]
        hash: bool,
    },

    /// Verify a signature against an address or public key (exits 1 if invalid)
    Verify {
        /// Address or public key hex (P2PKH, P2WPKH, ETH, 33/65-byte pubkey, or 32-byte x-only pubkey)
        #[arg(short, long)]
        address: String,

        /// Original message text (or 64-char hex digest for raw/schnorr unless --hash is set)
        #[arg(short, long)]
        message: String,

        /// Signature to verify
        #[arg(short, long)]
        signature: String,

        /// Signature format
        #[arg(short, long, default_value = "bitcoin", value_parser = ["bitcoin", "ethereum", "raw", "schnorr"])]
        format: String,

        /// SHA-256 hash --message before verifying (for raw/schnorr formats)
        #[arg(long)]
        hash: bool,
    },

    /// Inspect, derive addresses from, or checksum BIP380-386 output descriptors
    Descriptor {
        #[command(subcommand)]
        action: DescriptorAction,
    },

    /// Inspect raw Bitcoin transactions and estimate transaction fees / vsize / dust
    Tx {
        #[command(subcommand)]
        action: TxAction,
    },

    /// Inspect, combine, finalize, and extract BIP174 / BIP370 PSBTs
    Psbt {
        #[command(subcommand)]
        action: PsbtAction,
    },

    /// Multi-threaded vanity address generator & difficulty estimator
    Vanity {
        /// Pattern prefix(es) to search for (repeatable)
        #[arg(short, long, required = true)]
        pattern: Vec<String>,

        /// Address type
        #[arg(short = 't', long = "type", default_value = "legacy", value_parser = ["legacy", "segwit", "taproot", "ethereum"])]
        addr_type: String,

        /// Network (mainnet or testnet)
        #[arg(short, long, default_value = "mainnet", value_parser = ["mainnet", "testnet"])]
        network: String,

        /// Match pattern case-insensitively
        #[arg(short = 'i', long)]
        case_insensitive: bool,

        /// Worker thread count
        #[arg(long)]
        threads: Option<usize>,

        /// Stop after at most N key attempts
        #[arg(long)]
        max_attempts: Option<u64>,

        /// Only print difficulty & expected time estimate without searching
        #[arg(long)]
        estimate_only: bool,
    },

    /// Lightning Network tools (BOLT11 invoice, BOLT12 offer, payment preimage/hash)
    Lightning {
        #[command(subcommand)]
        action: LightningAction,
    },

    /// Auto-detect and import keys (WIF/hex/mini-key/BIP38/mnemonic), descriptors, or wallet files
    Import {
        /// Input secret/descriptor string (or '-' for stdin)
        input: Option<String>,

        /// Read input from a file (e.g. Sparrow/Electrum/Bitcoin Core wallet JSON)
        #[arg(short, long)]
        file: Option<String>,

        /// Password for BIP38 encrypted keys (or '-' for stdin, or RUSTYWALLET_PASSWORD)
        #[arg(short, long)]
        password: Option<String>,

        /// Network for derived address preview
        #[arg(short, long, default_value = "mainnet", value_parser = ["mainnet", "testnet"])]
        network: String,
    },

    /// Export a private key as WIF, hex, JSON, paper wallet, descriptor, BIP21 URI, or BIP38
    Export {
        /// Private key in hex/WIF/mini-key (or '-' for stdin, or RUSTYWALLET_KEY)
        #[arg(short, long)]
        key: Option<String>,

        /// Export format
        #[arg(short, long, default_value = "paper", value_parser = ["wif", "hex", "json", "paper", "descriptor", "bip21", "bip38"])]
        format: String,

        /// Address type (for paper, descriptor, bip21)
        #[arg(short = 't', long, default_value = "segwit", value_parser = ["legacy", "segwit", "taproot"])]
        address_type: String,

        /// Network (mainnet or testnet)
        #[arg(short, long, default_value = "mainnet", value_parser = ["mainnet", "testnet"])]
        network: String,

        /// Password for BIP38 encryption (or '-' for stdin, or RUSTYWALLET_PASSWORD)
        #[arg(short, long)]
        password: Option<String>,

        /// Optional BTC amount for BIP21 URI
        #[arg(long)]
        amount: Option<f64>,

        /// Optional label for BIP21 URI
        #[arg(long)]
        label: Option<String>,

        /// Optional message for BIP21 URI
        #[arg(long)]
        message: Option<String>,
    },

    /// Air-gapped BBQr animated QR split/join and pure-Rust terminal/SVG QR rendering
    Qr {
        #[command(subcommand)]
        action: QrAction,
    },

    /// Import, export, deduplicate, and validate BIP-329 wallet labels (JSONL)
    Labels {
        #[command(subcommand)]
        action: LabelsAction,
    },

    /// Authenticated encrypted local vault (scrypt + ChaCha20 + HMAC-SHA256)
    Vault {
        #[command(subcommand)]
        action: VaultAction,
    },

    /// Compile Taproot vault policies (Inheritance, Social Recovery, HTLC) into BIP341 MAST
    Policy {
        #[command(subcommand)]
        action: PolicyAction,
    },

    /// Launch the non-custodial, policy-guarded Bitcoin MCP stdio server for AI agents
    #[cfg(feature = "mcp")]
    Mcp {
        /// Optional SpendingPolicy JSON file path
        #[arg(long)]
        policy: Option<String>,

        /// Permit mainnet spending (disabled by default for safety)
        #[arg(long)]
        allow_mainnet: bool,

        /// Override per-transaction spending cap (satoshis)
        #[arg(long)]
        max_tx_sats: Option<u64>,

        /// Override rolling 24-hour spending cap (satoshis)
        #[arg(long)]
        daily_limit_sats: Option<u64>,

        /// Path to persistent rolling 24-hour spend ledger JSON file (env: RUSTYWALLET_MCP_STATE)
        #[arg(long, conflicts_with = "ephemeral_ledger")]
        state_file: Option<String>,

        /// Explicit opt-out: keep 24-hour spend ledger in memory only (resets on restart)
        #[arg(long, conflicts_with_all = ["state_file", "reset_ledger"])]
        ephemeral_ledger: bool,

        /// Explicitly reset the persistent spend ledger on startup (required for corrupt ledger recovery)
        #[arg(long, conflicts_with = "ephemeral_ledger")]
        reset_ledger: bool,
    },

    /// Query balances, UTXOs, history, fees, and broadcast via Electrum protocol
    #[cfg(feature = "network")]
    Electrum {
        /// Electrum server hostname
        #[arg(long, default_value = "electrum.blockstream.info")]
        server: String,

        /// Custom server port (defaults to 50002 SSL / 50001 TCP)
        #[arg(long)]
        port: Option<u16>,

        /// Use plaintext TCP instead of TLS/SSL
        #[arg(long)]
        no_ssl: bool,

        #[command(subcommand)]
        action: commands::network::ElectrumAction,
    },

    /// Query recommended fees, addresses, UTXOs, txs, and broadcast via Mempool.space API
    #[cfg(feature = "network")]
    Mempool {
        /// Network (mainnet, testnet, testnet4, signet)
        #[arg(short, long, default_value = "mainnet", value_parser = ["mainnet", "testnet", "testnet4", "signet"])]
        network: String,

        /// Custom Mempool/Esplora base API URL
        #[arg(long)]
        url: Option<String>,

        #[command(subcommand)]
        action: commands::network::MempoolAction,
    },

    /// Launch the interactive 5-tab Bitcoin developer terminal workbench (TUI)
    #[cfg(feature = "tui")]
    Tui {
        /// Initial tab to open
        #[arg(short, long, default_value = "wallet", value_parser = ["wallet", "inspect", "vault", "qr", "network"])]
        tab: String,

        /// Initial Bitcoin network (mainnet or testnet)
        #[arg(short, long, default_value = "mainnet", value_parser = ["mainnet", "testnet"])]
        network: String,
    },

    /// Generate shell completion scripts (bash, zsh, fish, powershell)
    Completions {
        /// Target shell
        #[arg(value_parser = ["bash", "zsh", "fish", "powershell"])]
        shell: String,
    },
}

#[derive(Subcommand)]
enum AddressAction {
    /// Derive address(es) from a private key
    Derive {
        /// Private key in hex/WIF/mini-key (or '-' for stdin, or RUSTYWALLET_KEY)
        #[arg(short, long)]
        key: Option<String>,

        /// Address type (legacy, segwit, taproot, ethereum, or all)
        #[arg(short = 't', long = "type", default_value = "segwit", value_parser = ["legacy", "segwit", "taproot", "ethereum", "all"])]
        addr_type: String,

        /// Network (mainnet or testnet)
        #[arg(short, long, default_value = "mainnet", value_parser = ["mainnet", "testnet"])]
        network: String,
    },

    /// Validate and inspect any Bitcoin, Taproot, Silent Payment, or Ethereum address
    Inspect {
        /// Address string to inspect
        address: String,
    },
}

#[derive(Subcommand)]
enum DescriptorAction {
    /// Parse and inspect an output descriptor
    Inspect {
        /// Descriptor string (or '-' for stdin)
        descriptor: String,

        /// Network for sample address derivation
        #[arg(short, long, default_value = "mainnet", value_parser = ["mainnet", "testnet"])]
        network: String,
    },

    /// Derive a range of addresses and scriptPubKeys from a descriptor
    Derive {
        /// Descriptor string (or '-' for stdin)
        descriptor: String,

        /// Starting derivation index
        #[arg(long, default_value_t = 0)]
        start: u32,

        /// Number of addresses to derive
        #[arg(short, long, default_value_t = 5)]
        count: u32,

        /// Network
        #[arg(short, long, default_value = "mainnet", value_parser = ["mainnet", "testnet"])]
        network: String,
    },

    /// Compute and attach a BIP380 checksum to a descriptor
    Checksum {
        /// Descriptor string (or '-' for stdin)
        descriptor: String,
    },
}

#[derive(Subcommand)]
enum TxAction {
    /// Decode and inspect a raw Bitcoin transaction (hex or '-' for stdin)
    Inspect {
        /// Raw transaction hex (or '-' for stdin)
        raw_tx: String,
    },

    /// Estimate transaction virtual size, weight, fee, and dust threshold
    Fee {
        /// Number of transaction inputs
        #[arg(short, long, default_value_t = 1)]
        inputs: usize,

        /// Number of transaction outputs
        #[arg(short, long, default_value_t = 2)]
        outputs: usize,

        /// Input script type
        #[arg(long, default_value = "p2wpkh", value_parser = ["p2pkh", "p2sh-p2wpkh", "p2wpkh", "p2tr"])]
        input_type: String,

        /// Output script type
        #[arg(long, default_value = "p2wpkh", value_parser = ["p2pkh", "p2sh", "p2wpkh", "p2tr"])]
        output_type: String,

        /// Target fee rate in sat/vB
        #[arg(short, long, default_value_t = 10)]
        rate: u64,

        /// Optional output amount in satoshis to test against the dust limit
        #[arg(long)]
        check_dust: Option<u64>,
    },
}

#[derive(Subcommand)]
enum PsbtAction {
    /// Decode and inspect a PSBT (base64, hex, or '-' for stdin)
    Inspect {
        /// PSBT base64 or hex (or '-' for stdin)
        psbt: String,
    },

    /// Combine two or more PSBTs into a single merged PSBT
    Combine {
        /// PSBTs to combine (base64 or hex)
        #[arg(required = true)]
        psbts: Vec<String>,
    },

    /// Finalize all inputs of a signed PSBT
    Finalize {
        /// PSBT base64 or hex (or '-' for stdin)
        psbt: String,
    },

    /// Extract the final raw signed transaction hex from a finalized PSBT
    Extract {
        /// Finalized PSBT base64 or hex (or '-' for stdin)
        psbt: String,
    },
}

#[derive(Subcommand)]
enum LightningAction {
    /// Decode and inspect a BOLT11 Lightning invoice
    Invoice {
        /// BOLT11 invoice string (lnbc... / lntb... / '-' for stdin)
        invoice: String,
    },

    /// Decode and inspect a BOLT12 Lightning offer
    Offer {
        /// BOLT12 offer string (lno1... / '-' for stdin)
        offer: String,
    },

    /// Generate a random 32-byte payment preimage + SHA-256 payment hash (or hash an existing preimage)
    Preimage {
        /// Optional existing 32-byte preimage hex
        #[arg(long)]
        preimage: Option<String>,
    },
}

#[derive(Subcommand)]
enum QrAction {
    /// Split data (PSBT, raw TX, JSON, text, binary) into BBQr frames and render terminal/SVG QRs
    Encode {
        /// Payload string (Base64/hex for PSBT, hex for TX/binary, or UTF-8 text; '-' for stdin)
        input: Option<String>,

        /// Read payload from a file path instead of positional argument
        #[arg(short, long)]
        file: Option<String>,

        /// BBQr file type
        #[arg(short = 't', long = "file-type", default_value = "text", value_parser = ["psbt", "tx", "json", "text", "binary", "cbor"])]
        file_type: String,

        /// BBQr payload encoding
        #[arg(short, long, default_value = "base32", value_parser = ["base32", "hex"])]
        encoding: String,

        /// Maximum QR version (1..=15)
        #[arg(long, default_value_t = 15, value_parser = clap::value_parser!(u8).range(1..=15))]
        max_version: u8,

        /// Explicit maximum payload characters per BBQr frame (overrides --max-version capacity)
        #[arg(long)]
        max_chunk: Option<usize>,

        /// QR error correction level
        #[arg(long, default_value = "low", value_parser = ["low", "medium"])]
        ec: String,

        /// Invert Unicode QR polarity (ideal for dark terminal backgrounds)
        #[arg(long)]
        invert: bool,

        /// Print raw BBQr frame strings only without rendering Unicode QR codes
        #[arg(long)]
        frames_only: bool,

        /// Export each QR frame as a vector SVG file (frame-00.svg, ...) into this directory
        #[arg(long)]
        svg_dir: Option<String>,
    },

    /// Reassemble BBQr animated QR frames (supports out-of-order & duplicate frames)
    Decode {
        /// BBQr frame string(s) (or '-' to read whitespace/newline-separated frames from stdin)
        frames: Vec<String>,

        /// Read BBQr frames from a text file (one per line)
        #[arg(short, long)]
        file: Option<String>,

        /// Write raw decoded payload bytes to a file path
        #[arg(short, long)]
        output: Option<String>,
    },
}

#[derive(Subcommand)]
enum LabelsAction {
    /// Strictly validate a BIP-329 JSONL file or stdin (exits 1 if invalid)
    Validate {
        /// Path to BIP-329 .jsonl file (or '-' for stdin)
        input: String,
    },

    /// Import, validate, and deduplicate one or more BIP-329 JSONL files
    Import {
        /// BIP-329 .jsonl file path(s) (or '-' for stdin)
        #[arg(required = true)]
        inputs: Vec<String>,

        /// Filter imported labels by BIP-329 record type
        #[arg(short = 't', long = "type", value_parser = ["tx", "addr", "pubkey", "input", "output", "xpub"])]
        record_type: Option<String>,

        /// Write merged & deduplicated BIP-329 JSONL to a file
        #[arg(short, long)]
        output: Option<String>,
    },

    /// Export canonical BIP-329 JSONL from a labels file or an encrypted local vault
    Export {
        /// Path to BIP-329 .jsonl file (or '-' for stdin)
        input: Option<String>,

        /// Export embedded BIP-329 labels directly from an encrypted vault file
        #[arg(long)]
        vault: Option<String>,

        /// Vault password when exporting from --vault (or '-' for stdin, or RUSTYWALLET_PASSWORD)
        #[arg(short, long)]
        password: Option<String>,

        /// Filter exported labels by BIP-329 record type
        #[arg(short = 't', long = "type", value_parser = ["tx", "addr", "pubkey", "input", "output", "xpub"])]
        record_type: Option<String>,

        /// Filter exported labels by exact BIP-329 ref ID
        #[arg(long = "ref")]
        ref_id: Option<String>,

        /// Write canonical BIP-329 JSONL to a file instead of stdout
        #[arg(short, long)]
        output: Option<String>,
    },
}

#[derive(Subcommand)]
enum VaultAction {
    /// Initialize and encrypt a new local vault file (scrypt + ChaCha20 + HMAC-SHA256)
    Init {
        /// Destination encrypted vault JSON file path
        path: String,

        /// Human-readable vault name
        #[arg(short, long, default_value = "default")]
        name: String,

        /// Target Bitcoin network
        #[arg(long, default_value = "mainnet", value_parser = ["mainnet", "testnet", "signet", "regtest"])]
        network: String,

        /// Validated BIP-380/386 output descriptor to store (repeatable)
        #[arg(short, long = "descriptor")]
        descriptors: Vec<String>,

        /// Watch-only extended public key to store (repeatable)
        #[arg(long = "xpub")]
        xpubs: Vec<String>,

        /// Encryption password (or '-' for stdin, or RUSTYWALLET_PASSWORD)
        #[arg(short, long)]
        password: Option<String>,

        /// Overwrite existing vault file if present
        #[arg(long)]
        force: bool,

        /// Use fast scrypt KDF (N=1024) for testing/development only (NOT for real funds)
        #[arg(long)]
        fast_kdf: bool,
    },

    /// Authenticate (HMAC-SHA256) and decrypt a local vault file
    Unlock {
        /// Path to encrypted vault file
        path: String,

        /// Decryption password (or '-' for stdin, or RUSTYWALLET_PASSWORD)
        #[arg(short, long)]
        password: Option<String>,

        /// Also print decrypted secret values (redacted by default)
        #[arg(long)]
        show_secrets: bool,
    },

    /// Inspect encrypted vault metadata (or pass --password/--decrypt to also show summary)
    Show {
        /// Path to encrypted vault file
        path: String,

        /// Optional decryption password (or '-' for stdin) to unlock & display summary
        #[arg(short, long)]
        password: Option<String>,

        /// Decrypt using RUSTYWALLET_PASSWORD environment variable
        #[arg(long)]
        decrypt: bool,
    },

    /// Add or import BIP-329 label(s) into an encrypted vault (re-seals with fresh salt & nonce)
    AddLabel {
        /// Path to encrypted vault file
        path: String,

        /// Vault password (or '-' for stdin, or RUSTYWALLET_PASSWORD)
        #[arg(short, long)]
        password: Option<String>,

        /// BIP-329 record type (required unless --from-jsonl is used)
        #[arg(short = 't', long = "type", value_parser = ["tx", "addr", "pubkey", "input", "output", "xpub"])]
        record_type: Option<String>,

        /// BIP-329 reference ID (txid, address, pubkey, txid:vout, or xpub)
        #[arg(long = "ref")]
        ref_id: Option<String>,

        /// Human-readable label text
        #[arg(short, long)]
        label: Option<String>,

        /// Optional BIP-380 key origin descriptor prefix
        #[arg(long)]
        origin: Option<String>,

        /// Output spendability flag (strictly valid only for --type output)
        #[arg(long)]
        spendable: Option<bool>,

        /// Optional relative derivation path (e.g. /0/0)
        #[arg(long)]
        keypath: Option<String>,

        /// Bulk-import BIP-329 labels from a .jsonl file (or '-' for stdin)
        #[arg(long)]
        from_jsonl: Option<String>,
    },
}

#[derive(Subcommand)]
enum PolicyAction {
    /// Compile an Inheritance Taproot vault (owner key-path + heir CSV script-path)
    Inheritance {
        /// Owner x-only (64 hex) or compressed (66 hex) public key
        #[arg(long)]
        owner: String,

        /// Heir x-only (64 hex) or compressed (66 hex) public key
        #[arg(long)]
        heir: String,

        /// Relative block delay for heir claim leaf (BIP68: 1..=65535, e.g. 52560 ≈ 1 year)
        #[arg(long)]
        csv_blocks: u32,

        /// Target Bitcoin network
        #[arg(short, long, default_value = "mainnet", value_parser = ["mainnet", "testnet", "signet", "regtest"])]
        network: String,

        /// Render the compiled P2TR vault address as a terminal Unicode QR code
        #[arg(long)]
        qr: bool,
    },

    /// Compile a Social Recovery Taproot vault (owner key-path + M-of-N OP_CHECKSIGADD guardians)
    SocialRecovery {
        /// Owner x-only (64 hex) or compressed (66 hex) public key
        #[arg(long)]
        owner: String,

        /// Guardian public key(s) in hex (repeatable or comma-separated)
        #[arg(long = "guardian", required = true)]
        guardians: Vec<String>,

        /// Required guardian signature threshold M (1..=N)
        #[arg(long)]
        threshold: usize,

        /// Relative block delay for guardian recovery leaf (BIP68: 1..=65535)
        #[arg(long)]
        csv_blocks: u32,

        /// Target Bitcoin network
        #[arg(short, long, default_value = "mainnet", value_parser = ["mainnet", "testnet", "signet", "regtest"])]
        network: String,

        /// Render the compiled P2TR vault address as a terminal Unicode QR code
        #[arg(long)]
        qr: bool,
    },

    /// Compile a 2-leaf Taproot HTLC vault (SHA-256 hashlock claim + CSV timeout refund)
    Htlc {
        /// Optional cooperative key-path internal key (defaults to BIP341 unspendable NUMS point H)
        #[arg(long)]
        internal_key: Option<String>,

        /// Receiver x-only (64 hex) or compressed (66 hex) public key for claim leaf
        #[arg(long)]
        receiver: String,

        /// Refund x-only (64 hex) or compressed (66 hex) public key for timeout leaf
        #[arg(long)]
        refund: String,

        /// 32-byte SHA-256 payment hash (64 hex chars)
        #[arg(long)]
        payment_hash: String,

        /// Relative block delay for refund leaf (BIP68: 1..=65535)
        #[arg(long)]
        csv_blocks: u32,

        /// Target Bitcoin network
        #[arg(short, long, default_value = "mainnet", value_parser = ["mainnet", "testnet", "signet", "regtest"])]
        network: String,

        /// Render the compiled P2TR vault address as a terminal Unicode QR code
        #[arg(long)]
        qr: bool,
    },
}

fn main() {
    let cli = Cli::parse();

    if cli.no_color || cli.json {
        colored::control::set_override(false);
    }

    let mode = OutputMode::from_json_flag(cli.json);

    let result = match cli.command {
        Commands::Generate {
            format,
            network,
            count,
        } => commands::generate::run(&format, &network, count, mode),

        Commands::Mnemonic {
            words,
            passphrase,
            validate,
            show_seed,
            network,
        } => commands::mnemonic::run(
            &words,
            passphrase.as_deref(),
            validate.as_deref(),
            show_seed,
            &network,
            mode,
        ),

        Commands::Address { action } => match action {
            AddressAction::Derive {
                key,
                addr_type,
                network,
            } => commands::address::run_derive(key.as_deref(), &addr_type, &network, mode),
            AddressAction::Inspect { address } => commands::address::run_inspect(&address, mode),
        },

        Commands::Hd {
            mnemonic,
            xprv,
            xpub,
            passphrase,
            path,
            address_type,
            account,
            change,
            index,
            count,
            network,
            show_xpub,
            bip85,
            bip85_words,
        } => commands::hd::run(
            commands::hd::HdArgs {
                mnemonic,
                xprv,
                xpub,
                passphrase,
                path,
                address_type,
                account,
                change,
                index,
                count,
                network,
                show_xpub,
                bip85,
                bip85_words: bip85_words as usize,
            },
            mode,
        ),

        Commands::Sign {
            key,
            message,
            format,
            hash,
        } => commands::sign::run(key.as_deref(), &message, &format, hash, mode),

        Commands::Verify {
            address,
            message,
            signature,
            format,
            hash,
        } => commands::verify::run(&address, &message, &signature, &format, hash, mode),

        Commands::Descriptor { action } => match action {
            DescriptorAction::Inspect {
                descriptor,
                network,
            } => commands::descriptor::run_inspect(&descriptor, &network, mode),
            DescriptorAction::Derive {
                descriptor,
                start,
                count,
                network,
            } => commands::descriptor::run_derive(&descriptor, start, count, &network, mode),
            DescriptorAction::Checksum { descriptor } => {
                commands::descriptor::run_checksum(&descriptor, mode)
            }
        },

        Commands::Tx { action } => match action {
            TxAction::Inspect { raw_tx } => commands::tx::run_inspect(&raw_tx, mode),
            TxAction::Fee {
                inputs,
                outputs,
                input_type,
                output_type,
                rate,
                check_dust,
            } => commands::tx::run_fee(
                inputs,
                outputs,
                &input_type,
                &output_type,
                rate,
                check_dust,
                mode,
            ),
        },

        Commands::Psbt { action } => match action {
            PsbtAction::Inspect { psbt } => commands::psbt::run_inspect(&psbt, mode),
            PsbtAction::Combine { psbts } => commands::psbt::run_combine(&psbts, mode),
            PsbtAction::Finalize { psbt } => commands::psbt::run_finalize(&psbt, mode),
            PsbtAction::Extract { psbt } => commands::psbt::run_extract(&psbt, mode),
        },

        Commands::Vanity {
            pattern,
            addr_type,
            network,
            case_insensitive,
            threads,
            max_attempts,
            estimate_only,
        } => commands::vanity::run(
            commands::vanity::VanityArgs {
                patterns: pattern,
                addr_type,
                network,
                case_insensitive,
                threads,
                max_attempts,
                estimate_only,
            },
            mode,
        ),

        Commands::Lightning { action } => match action {
            LightningAction::Invoice { invoice } => {
                commands::lightning::run_invoice(&invoice, mode)
            }
            LightningAction::Offer { offer } => commands::lightning::run_offer(&offer, mode),
            LightningAction::Preimage { preimage } => {
                commands::lightning::run_preimage(preimage.as_deref(), mode)
            }
        },

        Commands::Import {
            input,
            file,
            password,
            network,
        } => commands::io::run_import(
            input.as_deref(),
            file.as_deref(),
            password.as_deref(),
            &network,
            mode,
        ),

        Commands::Export {
            key,
            format,
            address_type,
            network,
            password,
            amount,
            label,
            message,
        } => commands::io::run_export(
            commands::io::ExportArgs {
                key,
                format,
                address_type,
                network,
                password,
                amount,
                label,
                message,
            },
            mode,
        ),

        Commands::Qr { action } => match action {
            QrAction::Encode {
                input,
                file,
                file_type,
                encoding,
                max_version,
                max_chunk,
                ec,
                invert,
                frames_only,
                svg_dir,
            } => commands::qr::run_encode(
                commands::qr::QrEncodeArgs {
                    input,
                    file,
                    file_type,
                    encoding,
                    max_version,
                    max_chunk,
                    ec,
                    invert,
                    frames_only,
                    svg_dir,
                },
                mode,
            ),
            QrAction::Decode {
                frames,
                file,
                output,
            } => commands::qr::run_decode(&frames, file.as_deref(), output.as_deref(), mode),
        },

        Commands::Labels { action } => match action {
            LabelsAction::Validate { input } => commands::labels::run_validate(&input, mode),
            LabelsAction::Import {
                inputs,
                record_type,
                output,
            } => commands::labels::run_import(
                &inputs,
                record_type.as_deref(),
                output.as_deref(),
                mode,
            ),
            LabelsAction::Export {
                input,
                vault,
                password,
                record_type,
                ref_id,
                output,
            } => commands::labels::run_export(
                input.as_deref(),
                vault.as_deref(),
                password.as_deref(),
                record_type.as_deref(),
                ref_id.as_deref(),
                output.as_deref(),
                mode,
            ),
        },

        Commands::Vault { action } => match action {
            VaultAction::Init {
                path,
                name,
                network,
                descriptors,
                xpubs,
                password,
                force,
                fast_kdf,
            } => commands::vault::run_init(
                commands::vault::VaultInitArgs {
                    path,
                    name,
                    network,
                    descriptors,
                    xpubs,
                    password,
                    force,
                    fast_kdf,
                },
                mode,
            ),
            VaultAction::Unlock {
                path,
                password,
                show_secrets,
            } => commands::vault::run_unlock(&path, password.as_deref(), show_secrets, mode),
            VaultAction::Show {
                path,
                password,
                decrypt,
            } => commands::vault::run_show(&path, password.as_deref(), decrypt, mode),
            VaultAction::AddLabel {
                path,
                password,
                record_type,
                ref_id,
                label,
                origin,
                spendable,
                keypath,
                from_jsonl,
            } => commands::vault::run_add_label(
                commands::vault::VaultAddLabelArgs {
                    path,
                    password,
                    record_type,
                    ref_id,
                    label,
                    origin,
                    spendable,
                    keypath,
                    from_jsonl,
                },
                mode,
            ),
        },

        Commands::Policy { action } => match action {
            PolicyAction::Inheritance {
                owner,
                heir,
                csv_blocks,
                network,
                qr,
            } => commands::policy::run_inheritance(&owner, &heir, csv_blocks, &network, qr, mode),
            PolicyAction::SocialRecovery {
                owner,
                guardians,
                threshold,
                csv_blocks,
                network,
                qr,
            } => commands::policy::run_social_recovery(
                &owner, &guardians, threshold, csv_blocks, &network, qr, mode,
            ),
            PolicyAction::Htlc {
                internal_key,
                receiver,
                refund,
                payment_hash,
                csv_blocks,
                network,
                qr,
            } => commands::policy::run_htlc(
                commands::policy::HtlcArgs {
                    internal_key,
                    receiver,
                    refund,
                    payment_hash,
                    csv_blocks,
                    network,
                    show_qr: qr,
                },
                mode,
            ),
        },

        #[cfg(feature = "mcp")]
        Commands::Mcp {
            policy,
            allow_mainnet,
            max_tx_sats,
            daily_limit_sats,
            state_file,
            ephemeral_ledger,
            reset_ledger,
        } => commands::mcp::run(commands::mcp::McpRunArgs {
            policy_path: policy.as_deref(),
            allow_mainnet,
            max_tx_sats,
            daily_limit_sats,
            state_file: state_file.as_deref(),
            ephemeral_ledger,
            reset_ledger,
        }),

        #[cfg(feature = "network")]
        Commands::Electrum {
            server,
            port,
            no_ssl,
            action,
        } => commands::network::run_electrum(&server, port, no_ssl, action, mode),

        #[cfg(feature = "network")]
        Commands::Mempool {
            network,
            url,
            action,
        } => commands::network::run_mempool(&network, url.as_deref(), action, mode),

        #[cfg(feature = "tui")]
        Commands::Tui { tab, network } => commands::tui::run(&tab, &network),

        Commands::Completions { shell } => commands::completions::run(&shell),
    };

    if let Err(e) = result {
        if let Some(silent) = e.downcast_ref::<SilentExit>() {
            std::process::exit(silent.code);
        }
        eprintln!("{} {}", "Error:".red().bold(), e);
        std::process::exit(1);
    }
}
