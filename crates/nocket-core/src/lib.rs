#![no_std]

//! Shared `#![no_std] + alloc`, `wasm32`-clean Nockchain multi-RPC verification core.
//!
//! Workspace Laws:
//! - Re-exports peek consensus nouns from `nocket-pow` ONLY ([`BigNum`], [`Digest`], [`Header`],
//!   [`ProofKind`], [`Target`], [`Work`], [`VerifyError`]); never re-exports `verify_page`,
//!   `verify_header_pack`, `encode_header_pack`, or `nocket_pow` as a module.
//! - `wire` is strictly private; `prost` and `nocket_proto` types never appear in the public API.
//! - Pure kernel with zero I/O, zero endpoint URLs, and zero transport/signer traits.

extern crate alloc;

pub mod checkpoint;
pub mod filter;
pub mod ledger;
pub mod quorum;
pub mod reducer;
pub mod rpc;
mod wire;

pub use nocket_pow::work::{
    check_timestamp_not_in_future, BLOCKS_PER_EPOCH, MAX_FUTURE_TIMESTAMP_SECS,
    URBIT_DA_UNIX_EPOCH_SECONDS,
};
pub use nocket_pow::{
    coinbase_v1_first_name, compute_coinbase_v1_root, compute_tx_ids_root, BigNum, Digest, Header,
    ProofKind, Target, VerifyError, Work, MAX_BASE58_LEN, MAX_COINBASE_ENTRIES, MAX_TXS_PER_BLOCK,
};
