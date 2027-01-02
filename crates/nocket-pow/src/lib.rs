#![no_std]

//! `#![no_std] + alloc`, `wasm32`-clean Nockchain PoW cryptographic TCB.
//!
//! Sole owner of [`Header`], [`Work`], [`Target`], [`Digest`], [`ProofKind`],
//! [`ConsensusRules`], [`EPOCH_TABLE`], the `NPK1` proof-pack codec, and the sole
//! `Header` constructors ([`verify_page`], [`verify_header_pack`]).

extern crate alloc;

mod aipow;
mod asert;
mod bignum;
mod epoch;
mod error;
mod header;
mod jam;
mod pack;
mod tip5;
mod zkpow;

pub use aipow::setup::{
    verify_embedded_setup_table, AI_POW_V0_VERIFIER_SETUP_TABLE_DIGEST,
    AI_POW_V1_VERIFIER_SETUP_TABLE_DIGEST,
};
pub use bignum::{BigNum, Target, Work};
pub use epoch::{
    epoch_for_height, ConsensusRules, EpochEntry, ProofVersion, SetupTier,
    AI_POW_ACTIVATION_HEIGHT, CANONICAL_POW_POLYNOMIAL_HEIGHT, CONSENSUS_BATCH_PHASE, EPOCH_TABLE,
    HARDEN_PHASE, POW_LEN, PROOF_VERSION_1_START, PROOF_VERSION_2_START, PROOF_VERSION_3_START,
    ZK_ASERT_ACTIVATION_HEIGHT, ZK_POW_V5_PHASE,
};
pub use error::{PackError, VerifyError};
pub use header::{
    coinbase_v1_first_name, compute_coinbase_v1_root, compute_tx_ids_root, Digest, Header,
    ProofKind, MAX_BASE58_LEN, MAX_COINBASE_ENTRIES, MAX_TXS_PER_BLOCK,
};
pub use pack::{
    concat_header_packs, encode_header_pack, extract_pow_artifact_jam, frame_single_entry_pack,
    pack_verified_pages, split_header_pack, verify_header_pack, verify_page, ConcatenatedPack,
    SplitPack, SplitPackEntry,
};
pub use zkpow::constraints::{verify_embedded_zk_constraints, ZKPOW_CONSTRAINTS_V2_BLAKE3};

/// Difficulty and work algebra helpers used by consensus verification.
pub mod work {
    pub use crate::asert::{
        asert_next_target, check_epoch_counter_link, check_epoch_counter_value,
        check_sequence_consensus, check_single_header_consensus, check_timestamp_not_in_future,
        checkpoint_block_work_lower_bound, exact_regime_anchor_target, max_target_for_kind,
        AsertRegime, SequenceHeaderRef, ANTI_COMPOUND_WINDOW, ASERT_HALF_LIFE_SECS, ASERT_RADIX,
        ASERT_RBITS, ASERT_RELATIVE_TOLERANCE_BPS, BLOCKS_PER_EPOCH, MAX_CROSS_LANE_WORK_DROP,
        MAX_FUTURE_TIMESTAMP_SECS, MAX_UNWINDOWED_CUMULATIVE_EXPANSION,
        MAX_UNWINDOWED_STEP_EXPANSION, MIN_PAST_BLOCKS, URBIT_DA_UNIX_EPOCH_SECONDS,
    };
    pub use crate::bignum::{
        block_work, effective_jackpot_threshold, hash_le_target, AI_POW_MAX_CONSENSUS_TARGET,
        MAX_TIP5_ATOM,
    };
}
