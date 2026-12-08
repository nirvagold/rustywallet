# Security Policy

Security is foundational to Bitcoin wallet software. We appreciate responsible
disclosure and work to address confirmed vulnerabilities quickly and
transparently.

## Supported Versions

Security fixes are applied on `main` and released on the latest minor version
of each workspace crate:

| Crate Group | Supported Version |
| --- | --- |
| All 28 crates in `crates/*` | Latest published minor release (`main`) |
| Older minor / pre-release versions | Not supported — please upgrade |

## Reporting a Vulnerability

**Please do NOT report security vulnerabilities via public GitHub issues,
discussions, or pull requests.**

Instead, report vulnerabilities privately through one of the following channels:

1. **GitHub Private Vulnerability Reporting (Preferred):**
   [Open a private security advisory](https://github.com/nirvagold/rustywallet/security/advisories/new)
2. **Email:** Send details to `nirvagold@gmail.com` with `[SECURITY]` in the
   subject line.

### What to Include

- Affected crate(s) and version(s) (or commit SHA)
- Clear description of the vulnerability and potential impact (e.g., key
  recovery, signature forgery, secret leakage, consensus mismatch, DoS/panic on
  untrusted input)
- Minimal proof of concept or reproduction steps
- Any suggested remediation or mitigation, if known

### Response Timeline

- **Acknowledgment:** Within 48 hours
- **Initial triage & severity assessment:** Within 5 business days
- **Coordinated disclosure:** Once a fix is verified and released, we will
  publish a GitHub Security Advisory (and RustSec advisory if warranted) and
  credit reporters who wish to be acknowledged.

## Scope

This policy covers all 28 crates in the `rustywallet` workspace:

- **Keys, Mnemonics & HD Derivation:** `rustywallet-keys`,
  `rustywallet-mnemonic`, `rustywallet-hd`, `rustywallet-import`,
  `rustywallet-export`, `rustywallet-batch`, `rustywallet-vanity`
- **Cryptographic Protocols & Signing:** `rustywallet-signer`,
  `rustywallet-taproot`, `rustywallet-musig`, `rustywallet-frost`,
  `rustywallet-silent`, `rustywallet-multisig`, `rustywallet-coinjoin`
- **Transactions, PSBT, Descriptors & Lightning:** `rustywallet-address`,
  `rustywallet-tx`, `rustywallet-psbt`, `rustywallet-descriptor`,
  `rustywallet-lightning`
- **Air-Gapped Custody & AI Agent MCP:** `rustywallet-airgap` (authenticated
  encrypted vaults with bounded 256 MiB scrypt KDF, BBQr QR, BIP-329, Taproot
  vault policies), `rustywallet-mcp` (`#![forbid(unsafe_code)]`, watch-only by
  default, `SpendingPolicy` guard blocking mainnet unless opted in, 4 MiB
  bounded stdio framing)
- **Network & Scanning:** `rustywallet-electrum`, `rustywallet-mempool`,
  `rustywallet-checker`, `rustywallet-recovery`, `rustywallet-bloom`
- **SDK & CLI:** `rustywallet`, `rustywallet-cli`

## Security Architecture & Practices

- **Memory Hygiene:** Sensitive key material (private keys, seeds, mnemonics,
  and signing nonces) is designed to be zeroized on drop via `zeroize` and
  redacted in `Debug` output to prevent accidental log exposure.
- **Cryptographic Randomness:** Key and mnemonic generation uses the operating
  system CSPRNG (`rand` / `getrandom`).
- **Elliptic Curve Operations:** Core secp256k1 signing and verification
  delegates to battle-tested `libsecp256k1` bindings (`secp256k1`).
- **Transport Security:** `rustywallet-electrum` uses modern TLS (`rustls` +
  `webpki-roots`, excluding compromised eMudhra CA certificates) and supports
  explicit SSL certificate pinning.
- **Continuous Supply-Chain Auditing:** Dependencies are checked via RustSec
  (`cargo audit`) on pushes, pull requests, and a weekly schedule, alongside
  automated Dependabot updates.

## Audit Status

`rustywallet` has **not yet undergone a formal third-party cryptographic
security audit**. While crates are verified with 1,419+ unit/integration/doc
tests, property-based tests (`proptest`), adversarial parser fuzzing, official
BIP/BOLT test vectors, byte-identical cross-validation against `bitcoin 0.32`,
and 10 live `bitcoind 28.0 -regtest` on-chain consensus tests in CI, users
should independently review the code and test thoroughly on testnet/signet
before using it to secure significant mainnet funds.
