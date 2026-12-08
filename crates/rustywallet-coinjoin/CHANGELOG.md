# Changelog

All notable changes to this project will be documented in this file.

## [0.4.0] - 2026-12-08

### Changed (Breaking)
- `CoinJoinSession::submit_signature` (plus new `submit_input_witness`, `submit_p2wpkh_signature`, `submit_p2tr_signature`, and `extract_signed_tx`) now cryptographically verifies every submitted witness against BIP143 (P2WPKH ECDSA + `HASH160(pubkey)`) or BIP341 (P2TR key-path Schnorr over all prevouts) via `bitcoin 0.32`, attaches verified witnesses to `CoinJoinTransaction::witnesses`, rejects unverified/garbage bytes, and transitions to `SessionState::Complete` only when every input has a verified witness.
- `compute_commitment` now blinds participant commitments with a fresh 32-byte `OsRng` salt and returns `ParticipantCommitment { commitment, salt }`; `verify_commitment` takes the salt and compares digests in constant time via `subtle::ConstantTimeEq`.

### Fixed
- Removed non-test `.unwrap()` calls (including `coordinator.rs` `build_transaction` and shuffle key extraction) and hardened amount/fee arithmetic with checked/saturating operations.
- Clarified in README and crate docs that no network transport (BIP78 HTTP client/server, Tor, or coordinator/P2P networking) is included.

## [0.2.1] - 2026-12-07

### Changed
- Dependency manifest cleanup


## [0.2.0] - 2026-01-04

### Added
- **PSBT CoinJoin Builder**: New `PsbtCoinJoinBuilder` for building CoinJoin transactions as PSBTs
- **PSBT PayJoin**: New `PsbtPayJoin` for BIP78 PayJoin workflow with PSBT support
- **Combine PSBTs**: `combine_participant_psbts()` function to merge signatures from multiple participants
- **Finalize CoinJoin**: `finalize_coinjoin_psbt()` function with validation that all inputs are signed
- **Property Tests**: Added property-based tests for PSBT merge correctness

### Changed
- Updated dependencies to use rustywallet-psbt v0.2
- Improved documentation with PSBT workflow examples

## [0.1.0] - 2026-01-03

### Added
- Initial release
- PayJoin (BIP78) sender and receiver
- CoinJoin transaction builder
- Equal output amount enforcement
- Output shuffling
- Participant management
- Fee calculation utilities
