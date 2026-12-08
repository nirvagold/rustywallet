//! Transaction builder.

use crate::coin_selection::select_coins;
use crate::error::{Result, TxError};
use crate::fee::{estimate_fee_typed, is_dust, InputType, OutputType, DUST_THRESHOLD_P2WPKH};
use crate::types::{Transaction, TxInput, TxOutput, Utxo};

/// Transaction builder for creating unsigned transactions.
#[derive(Debug, Clone)]
pub struct TxBuilder {
    inputs: Vec<(Utxo, Option<[u8; 33]>)>, // UTXO + optional pubkey for signing
    outputs: Vec<TxOutput>,
    change_address: Option<String>,
    fee_rate: u64,
    version: i32,
    locktime: u32,
}

impl Default for TxBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl TxBuilder {
    /// Create a new transaction builder.
    pub fn new() -> Self {
        Self {
            inputs: Vec::new(),
            outputs: Vec::new(),
            change_address: None,
            fee_rate: 1, // 1 sat/vB default
            version: 2,
            locktime: 0,
        }
    }

    /// Add an input from a UTXO.
    pub fn add_input(mut self, utxo: Utxo) -> Self {
        self.inputs.push((utxo, None));
        self
    }

    /// Add an input with the public key for signing.
    pub fn add_input_with_key(mut self, utxo: Utxo, pubkey: [u8; 33]) -> Self {
        self.inputs.push((utxo, Some(pubkey)));
        self
    }

    /// Add an output to any standard Bitcoin address (P2PKH, P2SH, P2WPKH, P2WSH, P2TR).
    pub fn add_output_address(mut self, address: &str, value: u64) -> Result<Self> {
        let script = address_to_script(address)?;
        self.outputs.push(TxOutput::new(value, script));
        Ok(self)
    }

    /// Add an output to a P2PKH (or any supported) address.
    pub fn add_output_p2pkh(self, address: &str, value: u64) -> Result<Self> {
        self.add_output_address(address, value)
    }

    /// Add an output with raw script.
    pub fn add_output(mut self, value: u64, script_pubkey: Vec<u8>) -> Self {
        self.outputs.push(TxOutput::new(value, script_pubkey));
        self
    }

    /// Set the change address.
    pub fn set_change_address(mut self, address: &str) -> Self {
        self.change_address = Some(address.to_string());
        self
    }

    /// Set the fee rate in satoshis per virtual byte.
    pub fn set_fee_rate(mut self, sat_per_vb: u64) -> Self {
        self.fee_rate = sat_per_vb;
        self
    }

    /// Set transaction version.
    pub fn set_version(mut self, version: i32) -> Self {
        self.version = version;
        self
    }

    /// Set locktime.
    pub fn set_locktime(mut self, locktime: u32) -> Self {
        self.locktime = locktime;
        self
    }

    /// Build the unsigned transaction.
    pub fn build(self) -> Result<UnsignedTx> {
        if self.inputs.is_empty() {
            return Err(TxError::NoInputs);
        }
        if self.outputs.is_empty() {
            return Err(TxError::NoOutputs);
        }

        // Check for dust outputs
        for output in &self.outputs {
            if is_dust(output.value, true) {
                return Err(TxError::DustOutput(output.value));
            }
        }

        // Calculate totals (saturating to prevent overflow)
        let input_total: u64 = self
            .inputs
            .iter()
            .fold(0u64, |acc, (u, _)| acc.saturating_add(u.value));
        let output_total: u64 = self
            .outputs
            .iter()
            .fold(0u64, |acc, o| acc.saturating_add(o.value));

        // Estimate fee using concrete input/output script types where known
        let input_types: Vec<InputType> = self
            .inputs
            .iter()
            .map(|(u, _)| {
                InputType::from_script_pubkey(&u.script_pubkey).unwrap_or(InputType::P2wpkh)
            })
            .collect();
        let mut output_types: Vec<OutputType> = self
            .outputs
            .iter()
            .map(|o| OutputType::from_script_pubkey(&o.script_pubkey).unwrap_or(OutputType::P2pkh))
            .collect();
        if let Some(addr) = &self.change_address {
            let change_type = address_to_script(addr)
                .ok()
                .and_then(|s| OutputType::from_script_pubkey(&s))
                .unwrap_or(OutputType::P2pkh);
            output_types.push(change_type);
        }
        let fee = estimate_fee_typed(&input_types, &output_types, self.fee_rate);

        // Check if we have enough
        let needed = match output_total.checked_add(fee) {
            Some(n) => n,
            None => {
                return Err(TxError::InsufficientFunds {
                    needed: u64::MAX,
                    available: input_total,
                });
            }
        };
        if input_total < needed {
            return Err(TxError::InsufficientFunds {
                needed,
                available: input_total,
            });
        }

        // Build transaction
        let mut tx = Transaction {
            version: self.version,
            inputs: Vec::new(),
            outputs: self.outputs.clone(),
            locktime: self.locktime,
        };

        // Add inputs
        let mut input_info = Vec::new();
        for (utxo, pubkey) in &self.inputs {
            let input = TxInput::new(utxo.txid, utxo.vout);
            tx.inputs.push(input);
            input_info.push(InputInfo {
                utxo: utxo.clone(),
                pubkey: *pubkey,
            });
        }

        // Add change output if needed
        let change = input_total.saturating_sub(output_total).saturating_sub(fee);
        if change > DUST_THRESHOLD_P2WPKH {
            if let Some(addr) = &self.change_address {
                let script = address_to_script(addr)?;
                tx.outputs.push(TxOutput::new(change, script));
            }
        }

        Ok(UnsignedTx {
            tx,
            input_info,
            fee,
        })
    }

    /// Build transaction with automatic coin selection.
    pub fn build_with_coin_selection(mut self, utxos: &[Utxo]) -> Result<UnsignedTx> {
        let output_total: u64 = self
            .outputs
            .iter()
            .fold(0u64, |acc, o| acc.saturating_add(o.value));

        // Select coins
        let (selected, _) = select_coins(utxos, output_total, self.fee_rate)?;

        // Add selected UTXOs as inputs
        for utxo in selected {
            self = self.add_input(utxo);
        }

        self.build()
    }
}

/// Information about an input for signing.
#[derive(Debug, Clone)]
pub struct InputInfo {
    /// The UTXO being spent
    pub utxo: Utxo,
    /// Public key (if provided)
    pub pubkey: Option<[u8; 33]>,
}

/// An unsigned transaction ready for signing.
#[derive(Debug, Clone)]
pub struct UnsignedTx {
    /// The transaction
    pub tx: Transaction,
    /// Input information for signing
    pub input_info: Vec<InputInfo>,
    /// Calculated fee
    pub fee: u64,
}

impl UnsignedTx {
    /// Get the transaction.
    pub fn transaction(&self) -> &Transaction {
        &self.tx
    }

    /// Get the fee.
    pub fn fee(&self) -> u64 {
        self.fee
    }
}

/// Convert an address string to scriptPubKey with full Base58Check / Bech32 / Bech32m checksum validation.
///
/// Supports P2PKH (`1...`, `m...`, `n...`), P2SH (`3...`, `2...`),
/// P2WPKH (`bc1q...`, `tb1q...`, `bcrt1q...`), P2WSH, and P2TR (`bc1p...`, `tb1p...`, `bcrt1p...`).
fn address_to_script(address: &str) -> Result<Vec<u8>> {
    // Try SegWit (Bech32 / Bech32m) first if it has a known Bitcoin HRP
    let lower = address.to_ascii_lowercase();
    if lower.starts_with("bc1") || lower.starts_with("tb1") || lower.starts_with("bcrt1") {
        let (hrp, version, program) = bech32::segwit::decode(address)
            .map_err(|e| TxError::InvalidAddress(format!("Invalid Bech32/Bech32m address: {e}")))?;

        let hrp_str = hrp.as_str();
        if hrp_str != "bc" && hrp_str != "tb" && hrp_str != "bcrt" {
            return Err(TxError::InvalidAddress(format!(
                "Unsupported Bech32 HRP: {hrp_str}"
            )));
        }

        return match (version.to_u8(), program.len()) {
            (0, 20) => {
                let mut hash = [0u8; 20];
                hash.copy_from_slice(&program);
                Ok(crate::script::build_p2wpkh_script(&hash))
            }
            (0, 32) => {
                let mut script = Vec::with_capacity(34);
                script.push(0x00);
                script.push(0x20);
                script.extend_from_slice(&program);
                Ok(script)
            }
            (1, 32) => {
                let mut xonly = [0u8; 32];
                xonly.copy_from_slice(&program);
                Ok(crate::script::build_p2tr_script(&xonly))
            }
            (ver, len) => Err(TxError::InvalidAddress(format!(
                "Unsupported witness program version {ver} with length {len}"
            ))),
        };
    }

    // Try Base58Check (P2PKH / P2SH) with full double-SHA256 checksum verification
    let decoded = bs58::decode(address)
        .with_check(None)
        .into_vec()
        .map_err(|e| TxError::InvalidAddress(format!("Invalid Base58Check address: {e}")))?;

    if decoded.len() != 21 {
        return Err(TxError::InvalidAddress(format!(
            "Invalid Base58Check payload length: expected 21, got {}",
            decoded.len()
        )));
    }

    let mut hash = [0u8; 20];
    hash.copy_from_slice(&decoded[1..21]);

    match decoded[0] {
        // Mainnet / testnet P2PKH
        0x00 | 0x6f => Ok(crate::script::build_p2pkh_script(&hash)),
        // Mainnet / testnet P2SH
        0x05 | 0xc4 => {
            let mut script = Vec::with_capacity(23);
            script.push(0xa9); // OP_HASH160
            script.push(0x14); // Push 20 bytes
            script.extend_from_slice(&hash);
            script.push(0x87); // OP_EQUAL
            Ok(script)
        }
        ver => Err(TxError::InvalidAddress(format!(
            "Unsupported Base58Check version byte: 0x{ver:02x}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_utxo(value: u64) -> Utxo {
        Utxo {
            txid: [0u8; 32],
            vout: 0,
            value,
            script_pubkey: vec![0x76, 0xa9, 0x14], // Partial P2PKH
            address: "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa".to_string(),
        }
    }

    #[test]
    fn test_builder_no_inputs() {
        let result = TxBuilder::new().add_output(50_000, vec![0x00]).build();
        assert!(matches!(result, Err(TxError::NoInputs)));
    }

    #[test]
    fn test_builder_no_outputs() {
        let result = TxBuilder::new().add_input(make_utxo(100_000)).build();
        assert!(matches!(result, Err(TxError::NoOutputs)));
    }

    #[test]
    fn test_builder_dust_output() {
        let result = TxBuilder::new()
            .add_input(make_utxo(100_000))
            .add_output(100, vec![0x00, 0x14]) // Dust
            .build();
        assert!(matches!(result, Err(TxError::DustOutput(_))));
    }

    #[test]
    fn test_builder_success() {
        let result = TxBuilder::new()
            .add_input(make_utxo(100_000))
            .add_output(
                50_000,
                vec![
                    0x76, 0xa9, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x88, 0xac,
                ],
            )
            .set_fee_rate(1)
            .build();

        assert!(result.is_ok());
        let unsigned = result.unwrap();
        assert_eq!(unsigned.tx.inputs.len(), 1);
        assert_eq!(unsigned.tx.outputs.len(), 1);
    }
}
