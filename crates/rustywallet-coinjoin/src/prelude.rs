//! Prelude module for convenient imports.
//!
//! # Example
//!
//! ```
//! use rustywallet_coinjoin::prelude::*;
//! ```

pub use crate::builder::{CoinJoinBuilder, CoinJoinTransaction};
pub use crate::coordinator::{
    compute_commitment, compute_commitment_with_salt, decode_witness_stack, encode_witness_stack,
    verify_commitment, CoinJoinSession, JoinResponse, ParticipantCommitment, SessionAnnouncement,
    SessionState,
};
pub use crate::error::{CoinJoinError, Result};
pub use crate::mixer::{
    analyze_privacy, find_best_denomination, split_into_denominations, OutputMixer,
    PrivacyAnalysis, DENOMINATIONS,
};
pub use crate::payjoin::{PayJoinProposal, PayJoinReceiver, PayJoinRequest, PayJoinSender};
pub use crate::psbt_builder::{
    combine_participant_psbts, finalize_coinjoin_psbt, PsbtCoinJoinBuilder,
};
pub use crate::psbt_payjoin::PsbtPayJoin;
pub use crate::types::{FeeStrategy, InputRef, OutputDef, Participant};
