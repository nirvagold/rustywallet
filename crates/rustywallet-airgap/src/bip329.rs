//! Official BIP-329 Wallet Labels Export Format (JSON Lines).
//!
//! Implements structured parsing, validation, deduplication, merging, filtering, and
//! deterministic JSONL export for Bitcoin wallet labels per
//! [BIP-329](https://github.com/bitcoin/bips/blob/master/bip-0329.mediawiki).

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::error::{AirgapError, Result};

/// BIP-329 label record type (`"type"` field).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RecordType {
    /// Transaction (`"tx"`).
    Tx,
    /// Address (`"addr"`).
    Addr,
    /// Public key (`"pubkey"`).
    Pubkey,
    /// Transaction input `txid:vin` (`"input"`).
    Input,
    /// Transaction output `txid:vout` (`"output"`).
    Output,
    /// Extended public key (`"xpub"`).
    Xpub,
}

impl RecordType {
    /// Return the canonical lowercase BIP-329 type string.
    pub const fn as_str(self) -> &'static str {
        match self {
            RecordType::Tx => "tx",
            RecordType::Addr => "addr",
            RecordType::Pubkey => "pubkey",
            RecordType::Input => "input",
            RecordType::Output => "output",
            RecordType::Xpub => "xpub",
        }
    }
}

impl fmt::Display for RecordType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RecordType {
    type Err = AirgapError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "tx" => Ok(RecordType::Tx),
            "addr" => Ok(RecordType::Addr),
            "pubkey" => Ok(RecordType::Pubkey),
            "input" => Ok(RecordType::Input),
            "output" => Ok(RecordType::Output),
            "xpub" => Ok(RecordType::Xpub),
            other => Err(AirgapError::Bip329(format!(
                "unknown BIP-329 record type '{other}'"
            ))),
        }
    }
}

/// A single BIP-329 wallet label record (one line of a `.jsonl` export).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LabelRecord {
    /// Record type (`tx`, `addr`, `pubkey`, `input`, `output`, `xpub`).
    #[serde(rename = "type")]
    pub record_type: RecordType,

    /// Reference identifier (txid, address, pubkey hex, `txid:vout`, or xpub).
    #[serde(rename = "ref")]
    pub ref_id: String,

    /// Human-readable label text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,

    /// BIP-380 key origin descriptor prefix (e.g. `"wpkh([d34db33f/84h/0h/0h])"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,

    /// Output spendability flag (strictly allowed ONLY when `record_type == RecordType::Output`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spendable: Option<bool>,

    /// Associated block height(s) (e.g. confirmation height or height history).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heights: Option<Vec<u32>>,

    /// ISO-8601 timestamp string (e.g. `"2025-01-23T11:40:35Z"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<String>,

    /// Transaction fee in satoshis.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee: Option<u64>,

    /// Signed value in satoshis (positive for received/output, negative for spent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<i64>,

    /// Exchange rate map by currency code (e.g. `{"USD": 105620.0}`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate: Option<BTreeMap<String, f64>>,

    /// Relative derivation path from key origin (e.g. `"/0/0"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keypath: Option<String>,

    /// Fair market value map by currency code (e.g. `{"USD": 1234.56}`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fmv: Option<BTreeMap<String, f64>>,
}

impl Zeroize for LabelRecord {
    fn zeroize(&mut self) {
        self.ref_id.zeroize();
        if let Some(ref mut v) = self.label {
            v.zeroize();
        }
        if let Some(ref mut v) = self.origin {
            v.zeroize();
        }
        if let Some(ref mut v) = self.time {
            v.zeroize();
        }
        if let Some(ref mut v) = self.keypath {
            v.zeroize();
        }
        if let Some(ref mut v) = self.heights {
            v.zeroize();
        }
        if let Some(ref mut m) = self.rate {
            m.clear();
        }
        if let Some(ref mut m) = self.fmv {
            m.clear();
        }
        self.spendable = None;
        self.fee = None;
        self.value = None;
    }
}

impl LabelRecord {
    /// Construct a minimal BIP-329 record with `record_type` and `ref_id`.
    pub fn new(record_type: RecordType, ref_id: impl Into<String>) -> Self {
        Self {
            record_type,
            ref_id: ref_id.into(),
            label: None,
            origin: None,
            spendable: None,
            heights: None,
            time: None,
            fee: None,
            value: None,
            rate: None,
            keypath: None,
            fmv: None,
        }
    }

    /// Set the human-readable label.
    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }

    /// Set the key origin descriptor string.
    pub fn with_origin(mut self, origin: impl Into<String>) -> Self {
        self.origin = Some(origin.into());
        self
    }

    /// Set the `spendable` flag (valid only for `RecordType::Output`).
    pub fn with_spendable(mut self, spendable: bool) -> Self {
        self.spendable = Some(spendable);
        self
    }

    /// Set associated block heights.
    pub fn with_heights(mut self, heights: Vec<u32>) -> Self {
        self.heights = Some(heights);
        self
    }

    /// Set ISO-8601 timestamp string.
    pub fn with_time(mut self, time: impl Into<String>) -> Self {
        self.time = Some(time.into());
        self
    }

    /// Set transaction fee in satoshis.
    pub fn with_fee(mut self, fee: u64) -> Self {
        self.fee = Some(fee);
        self
    }

    /// Set signed value in satoshis.
    pub fn with_value(mut self, value: i64) -> Self {
        self.value = Some(value);
        self
    }

    /// Set exchange rate map.
    pub fn with_rate(mut self, rate: BTreeMap<String, f64>) -> Self {
        self.rate = Some(rate);
        self
    }

    /// Set derivation keypath string.
    pub fn with_keypath(mut self, keypath: impl Into<String>) -> Self {
        self.keypath = Some(keypath.into());
        self
    }

    /// Set fair market value map.
    pub fn with_fmv(mut self, fmv: BTreeMap<String, f64>) -> Self {
        self.fmv = Some(fmv);
        self
    }

    /// Validate BIP-329 structural invariants without panicking.
    ///
    /// Enforces:
    /// - `ref_id` must be non-empty and not whitespace-only.
    /// - `spendable` is strictly prohibited on any type other than [`RecordType::Output`].
    /// - Currency maps (`rate`, `fmv`) must have non-empty currency keys and finite numbers.
    pub fn validate(&self) -> Result<()> {
        if self.ref_id.trim().is_empty() {
            return Err(AirgapError::Bip329(
                "BIP-329 record 'ref' must not be empty".into(),
            ));
        }
        if self.spendable.is_some() && self.record_type != RecordType::Output {
            return Err(AirgapError::Bip329(format!(
                "BIP-329 'spendable' field is only valid for 'output' records, not '{}'",
                self.record_type
            )));
        }
        if let Some(ref rate) = self.rate {
            validate_currency_map("rate", rate)?;
        }
        if let Some(ref fmv) = self.fmv {
            validate_currency_map("fmv", fmv)?;
        }
        Ok(())
    }

    /// Merge non-`None` optional fields from `other` into `self` (assuming matching type & ref).
    fn merge_fields_from(&mut self, other: &LabelRecord) {
        if other.label.is_some() {
            self.label = other.label.clone();
        }
        if other.origin.is_some() {
            self.origin = other.origin.clone();
        }
        if other.spendable.is_some() {
            self.spendable = other.spendable;
        }
        if other.heights.is_some() {
            self.heights = other.heights.clone();
        }
        if other.time.is_some() {
            self.time = other.time.clone();
        }
        if other.fee.is_some() {
            self.fee = other.fee;
        }
        if other.value.is_some() {
            self.value = other.value;
        }
        if other.rate.is_some() {
            self.rate = other.rate.clone();
        }
        if other.keypath.is_some() {
            self.keypath = other.keypath.clone();
        }
        if other.fmv.is_some() {
            self.fmv = other.fmv.clone();
        }
    }
}

fn validate_currency_map(field: &str, map: &BTreeMap<String, f64>) -> Result<()> {
    for (currency, &amount) in map {
        if currency.trim().is_empty() {
            return Err(AirgapError::Bip329(format!(
                "BIP-329 '{field}' contains empty currency code"
            )));
        }
        if !amount.is_finite() {
            return Err(AirgapError::Bip329(format!(
                "BIP-329 '{field}.{currency}' must be a finite number"
            )));
        }
    }
    Ok(())
}

/// Strictly parse BIP-329 JSON Lines (`.jsonl`) text into validated [`LabelRecord`]s.
///
/// Blank / whitespace-only lines are ignored. Any malformed JSON line or record violating
/// BIP-329 rules returns an error indicating the 1-based line number.
pub fn parse_jsonl(input: &str) -> Result<Vec<LabelRecord>> {
    let mut records = Vec::new();
    for (idx, raw_line) in input.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let line_no = idx + 1;
        let record: LabelRecord = serde_json::from_str(line).map_err(|e| {
            AirgapError::Bip329(format!("line {line_no}: invalid BIP-329 JSON: {e}"))
        })?;
        record
            .validate()
            .map_err(|e| AirgapError::Bip329(format!("line {line_no}: {e}")))?;
        records.push(record);
    }
    Ok(records)
}

/// Validate and serialize a slice of [`LabelRecord`]s into strict BIP-329 JSONL format.
pub fn export_jsonl(records: &[LabelRecord]) -> Result<String> {
    let mut lines = Vec::with_capacity(records.len());
    for (idx, record) in records.iter().enumerate() {
        record
            .validate()
            .map_err(|e| AirgapError::Bip329(format!("record {}: {e}", idx + 1)))?;
        let json = serde_json::to_string(record)?;
        lines.push(json);
    }
    Ok(lines.join("\n"))
}

/// In-memory deduplicated store of BIP-329 [`LabelRecord`]s keyed by `(RecordType, ref_id)`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct LabelStore {
    records: BTreeMap<(RecordType, String), LabelRecord>,
}

impl LabelStore {
    /// Create a new empty label store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Parse BIP-329 JSONL text and load all records into a deduplicated [`LabelStore`].
    ///
    /// Duplicate `(type, ref)` entries later in the stream merge into earlier entries.
    pub fn from_jsonl(input: &str) -> Result<Self> {
        let parsed = parse_jsonl(input)?;
        let mut store = Self::new();
        store.merge_records(parsed)?;
        Ok(store)
    }

    /// Export all records in deterministic `(type, ref)` sorted order as BIP-329 JSONL.
    pub fn to_jsonl(&self) -> Result<String> {
        let list: Vec<LabelRecord> = self.records.values().cloned().collect();
        export_jsonl(&list)
    }

    /// Validate and insert a record, replacing any previous entry with the same `(type, ref)`.
    pub fn insert(&mut self, record: LabelRecord) -> Result<Option<LabelRecord>> {
        record.validate()?;
        let key = (record.record_type, record.ref_id.clone());
        Ok(self.records.insert(key, record))
    }

    /// Validate and insert or merge a record into an existing `(type, ref)` entry.
    ///
    /// Existing fields are preserved when the incoming record leaves them `None`.
    pub fn upsert_merge(&mut self, record: LabelRecord) -> Result<()> {
        record.validate()?;
        let key = (record.record_type, record.ref_id.clone());
        if let Some(existing) = self.records.get_mut(&key) {
            existing.merge_fields_from(&record);
        } else {
            self.records.insert(key, record);
        }
        Ok(())
    }

    /// Merge another [`LabelStore`] into `self`, deduplicating by `(type, ref)`.
    pub fn merge(&mut self, other: &LabelStore) {
        for (key, incoming) in &other.records {
            if let Some(existing) = self.records.get_mut(key) {
                existing.merge_fields_from(incoming);
            } else {
                self.records.insert(key.clone(), incoming.clone());
            }
        }
    }

    /// Validate and merge an iterator of [`LabelRecord`]s, returning the count processed.
    pub fn merge_records<I>(&mut self, records: I) -> Result<usize>
    where
        I: IntoIterator<Item = LabelRecord>,
    {
        let mut count = 0usize;
        for record in records {
            self.upsert_merge(record)?;
            count += 1;
        }
        Ok(count)
    }

    /// Look up a record by exact `(record_type, ref_id)`.
    pub fn get(&self, record_type: RecordType, ref_id: &str) -> Option<&LabelRecord> {
        self.records.get(&(record_type, ref_id.to_string()))
    }

    /// Remove and return a record by exact `(record_type, ref_id)`.
    pub fn remove(&mut self, record_type: RecordType, ref_id: &str) -> Option<LabelRecord> {
        self.records.remove(&(record_type, ref_id.to_string()))
    }

    /// Filter all records matching `record_type`.
    pub fn by_type(&self, record_type: RecordType) -> Vec<&LabelRecord> {
        self.records
            .values()
            .filter(|r| r.record_type == record_type)
            .collect()
    }

    /// Filter all records matching `ref_id` across all record types.
    pub fn by_ref(&self, ref_id: &str) -> Vec<&LabelRecord> {
        self.records
            .values()
            .filter(|r| r.ref_id == ref_id)
            .collect()
    }

    /// Iterate over all stored records in deterministic sorted order.
    pub fn records(&self) -> impl Iterator<Item = &LabelRecord> {
        self.records.values()
    }

    /// Consume the store and return all records in deterministic sorted order.
    pub fn into_records(self) -> Vec<LabelRecord> {
        self.records.into_values().collect()
    }

    /// Total number of unique records stored.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Returns `true` if the store contains no records.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_BIP329: &str = concat!(
        r#"{"type":"tx","ref":"f91d0a8a78462bc59398f2c5d7a84fcff491c26ba54c4833478b202796c8aafd","label":"Transaction","origin":"wpkh([d34db33f/84'/0'/0'])","heights":[840000],"time":"2025-01-23T11:40:35Z","fee":450,"value":-50000,"rate":{"USD":105620.0}}"#,
        "\n",
        r#"{"type":"addr","ref":"bc1q34aq5drpuwy3wgl9lhup9892qp6svr8ldzyy7c","label":"Address","keypath":"/0/0"}"#,
        "\n",
        r#"{"type":"pubkey","ref":"0283409659355b6d1cc3c32decd5d561abaac86c37a353b52895a5e6c196d6f448","label":"Public Key"}"#,
        "\n",
        r#"{"type":"input","ref":"f91d0a8a78462bc59398f2c5d7a84fcff491c26ba54c4833478b202796c8aafd:0","label":"Input"}"#,
        "\n",
        r#"{"type":"output","ref":"f91d0a8a78462bc59398f2c5d7a84fcff491c26ba54c4833478b202796c8aafd:1","label":"Vault Change","spendable":false,"value":250000,"fmv":{"USD":264.05}}"#,
        "\n",
        r#"{"type":"xpub","ref":"xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8","label":"Coldcard Account 0"}"#
    );

    #[test]
    fn parse_and_export_all_six_bip329_types() {
        let records = parse_jsonl(SAMPLE_BIP329).expect("valid BIP-329 JSONL");
        assert_eq!(records.len(), 6);
        assert_eq!(records[0].record_type, RecordType::Tx);
        assert_eq!(records[0].heights.as_deref(), Some(&[840_000][..]));
        assert_eq!(records[0].fee, Some(450));
        assert_eq!(records[0].value, Some(-50_000));
        assert_eq!(records[1].record_type, RecordType::Addr);
        assert_eq!(records[1].keypath.as_deref(), Some("/0/0"));
        assert_eq!(records[2].record_type, RecordType::Pubkey);
        assert_eq!(records[3].record_type, RecordType::Input);
        assert_eq!(records[4].record_type, RecordType::Output);
        assert_eq!(records[4].spendable, Some(false));
        assert_eq!(records[5].record_type, RecordType::Xpub);

        let exported = export_jsonl(&records).expect("export");
        let reparsed = parse_jsonl(&exported).expect("reparse");
        assert_eq!(records, reparsed);
    }

    #[test]
    fn strict_validation_rejects_empty_ref_and_non_output_spendable() {
        // Empty or whitespace ref rejected
        let empty_ref = r#"{"type":"tx","ref":"","label":"bad"}"#;
        assert!(parse_jsonl(empty_ref).is_err());

        let ws_ref = r#"{"type":"addr","ref":"   ","label":"bad"}"#;
        assert!(parse_jsonl(ws_ref).is_err());

        // `spendable` rejected on every non-output type
        for ty in ["tx", "addr", "pubkey", "input", "xpub"] {
            let line = format!(r#"{{"type":"{ty}","ref":"abc123","spendable":true}}"#);
            assert!(
                parse_jsonl(&line).is_err(),
                "expected spendable rejection for type {ty}"
            );
        }

        // `spendable` accepted on output
        let ok_output = r#"{"type":"output","ref":"abc123:0","spendable":true}"#;
        assert!(parse_jsonl(ok_output).is_ok());

        // Non-finite rate rejected
        let mut bad_rate = BTreeMap::new();
        bad_rate.insert("USD".to_string(), f64::NAN);
        let rec = LabelRecord::new(RecordType::Tx, "txid1").with_rate(bad_rate);
        assert!(rec.validate().is_err());
    }

    #[test]
    fn label_store_merge_dedup_and_filter() {
        let mut store1 = LabelStore::from_jsonl(SAMPLE_BIP329).expect("load store1");
        assert_eq!(store1.len(), 6);

        let mut store2 = LabelStore::new();
        // Update existing addr record with origin while preserving existing keypath
        store2
            .insert(
                LabelRecord::new(
                    RecordType::Addr,
                    "bc1q34aq5drpuwy3wgl9lhup9892qp6svr8ldzyy7c",
                )
                .with_origin("wpkh([d34db33f/84h/0h/0h])"),
            )
            .unwrap();
        // Add a brand-new output record
        store2
            .insert(
                LabelRecord::new(RecordType::Output, "deadbeef:0")
                    .with_label("Frozen UTXO")
                    .with_spendable(false),
            )
            .unwrap();

        store1.merge(&store2);
        assert_eq!(store1.len(), 7);

        let addr = store1
            .get(
                RecordType::Addr,
                "bc1q34aq5drpuwy3wgl9lhup9892qp6svr8ldzyy7c",
            )
            .expect("addr present");
        assert_eq!(addr.label.as_deref(), Some("Address"));
        assert_eq!(addr.keypath.as_deref(), Some("/0/0"));
        assert_eq!(addr.origin.as_deref(), Some("wpkh([d34db33f/84h/0h/0h])"));

        assert_eq!(store1.by_type(RecordType::Output).len(), 2);
        assert_eq!(store1.by_ref("deadbeef:0").len(), 1);

        let roundtrip = LabelStore::from_jsonl(&store1.to_jsonl().unwrap()).unwrap();
        assert_eq!(store1, roundtrip);
    }

    #[test]
    fn adversarial_malformed_jsonl_never_panics() {
        for evil in [
            "{",
            "null",
            "[]",
            "\"just a string\"",
            r#"{"type":"unknown","ref":"abc"}"#,
            r#"{"type":"tx"}"#,
            r#"{"type":"tx","ref":"abc"}{"type":"tx","ref":"def"}"#,
        ] {
            assert!(parse_jsonl(evil).is_err());
        }
        // Blank lines only -> empty vec
        assert!(parse_jsonl("\n   \n\r\n").unwrap().is_empty());
    }
}
