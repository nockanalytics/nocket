//! Pure, reorg-safe local balance ledger over BIP-158 filter-hit blocks.
//!
//! Workspace Laws:
//! - `#![no_std] + alloc`, `#![forbid(unsafe_code)]`, `wasm32`-clean, zero I/O.
//! - Watchlist entries are restricted to [`Identity::FirstName`] because stock `GetTransactionDetails`
//!   reports every input and output by `name.first` (`Digest`), never by `SchnorrPubkey`.
//! - Fail-honest accounting: multi-lock v1 spends (whose per-lock input amounts are absent from
//!   `GetTransactionDetails`) and unexpanded `CoinbaseSplit::V0Summary` blocks never silently guess
//!   or approximate — they transition the identity's [`BalanceStatus`] to [`BalanceStatus::Bounded`].
//! - When a PoW-verified [`Header`] is supplied, [`WatchLedger::apply_hit_block`] verifies
//!   `Header::tx_ids_root()` and `Header::coinbase_root()` exhaustively.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use nocket_pow::{
    coinbase_v1_first_name, compute_coinbase_v1_root, compute_tx_ids_root, Digest, Header,
    VerifyError,
};

use crate::filter::{validate_block_txs, FilterExtractError, MAX_WATCHLIST_LEN};
use crate::rpc::{BlockDetails, CoinbaseSplit, Identity, TxDetails, TxDetailsPayload};

/// Maximum hit blocks retained simultaneously in [`WatchLedger`].
pub const MAX_APPLIED_HIT_BLOCKS: usize = 65_536;
/// Maximum explicit ambiguous spend tx records retained per watched identity.
pub const MAX_RECORDED_AMBIGUOUS_SPENDS: usize = 256;
/// Maximum explicit incomplete v0 coinbase heights retained per watched identity.
pub const MAX_RECORDED_INCOMPLETE_COINBASE_HEIGHTS: usize = 256;

/// Record of a v1 multi-lock spend involving a watched identity whose exact debit is unknowable
/// from stock `GetTransactionDetails` alone (`0 <= actual_debit <= max_nicks`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AmbiguousSpend {
    pub tx_id: Digest,
    pub height: u64,
    pub max_nicks: u64,
}

/// Sparse per-identity accounting delta produced by one hit block.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IdentityBlockDelta {
    pub received_nicks: u128,
    pub exact_spent_nicks: u128,
    pub ambiguous_spends: Vec<AmbiguousSpend>,
    pub ambiguous_count: u64,
    pub ambiguous_max_sum: u128,
    pub incomplete_coinbase: bool,
}

/// Sparse accounting delta applied to [`WatchLedger`] for one confirmed hit block.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlockLedgerDelta {
    pub height: u64,
    pub block_id: Digest,
    pub header_verified: bool,
    pub entries: BTreeMap<Digest, IdentityBlockDelta>,
}

/// Honest closed balance classification for one watched `Identity::FirstName`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BalanceStatus {
    /// Every credit and debit was exact, with no missing coinbases and `received >= spent`.
    Exact { balance_nicks: u128 },
    /// Bounded interval due to multi-lock v1 spends (`max_nicks: Some`) or unexpanded v0
    /// coinbase blocks (`max_nicks: None`, since an unknown coinbase credit could raise the ceiling).
    Bounded {
        min_nicks: u128,
        max_nicks: Option<u128>,
    },
    /// Exact debits exceeded exact credits with no unexpanded coinbases — signals missing earlier
    /// chain history or a skipped filter block rather than silently clamping to zero.
    Underflow {
        total_received: u128,
        exact_spent: u128,
    },
}

impl BalanceStatus {
    /// Canonical JSON encoding shared by WASM and CLI consumers (exact base-10 decimal strings for
    /// `u128` nick amounts so JS/Python/jq consumers lose zero precision).
    pub fn to_json(&self) -> String {
        match *self {
            Self::Exact { balance_nicks } => {
                format!("{{\"tag\":\"exact\",\"balance_nicks\":\"{balance_nicks}\"}}")
            }
            Self::Bounded {
                min_nicks,
                max_nicks: Some(max),
            } => format!(
                "{{\"tag\":\"bounded\",\"min_nicks\":\"{min_nicks}\",\"max_nicks\":\"{max}\"}}"
            ),
            Self::Bounded {
                min_nicks,
                max_nicks: None,
            } => format!("{{\"tag\":\"bounded\",\"min_nicks\":\"{min_nicks}\",\"max_nicks\":null}}"),
            Self::Underflow {
                total_received,
                exact_spent,
            } => format!(
                "{{\"tag\":\"underflow\",\"total_received\":\"{total_received}\",\"exact_spent\":\"{exact_spent}\"}}"
            ),
        }
    }
}

/// Full local balance summary for a watched `Identity::FirstName`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IdentityBalance {
    pub first_name: Digest,
    pub total_received: u128,
    pub exact_spent: u128,
    pub ambiguous_count: u64,
    pub ambiguous_max_sum: u128,
    pub ambiguous_spends: Vec<AmbiguousSpend>,
    pub incomplete_coinbase_count: u64,
    pub incomplete_coinbase_heights: Vec<u64>,
    pub status: BalanceStatus,
}

impl IdentityBalance {
    /// Single-owner canonical JSON encoding shared by WASM and CLI consumers.
    pub fn to_json(&self) -> String {
        let mut amb_json = String::from("[");
        for (idx, spend) in self.ambiguous_spends.iter().enumerate() {
            if idx > 0 {
                amb_json.push(',');
            }
            amb_json.push_str(&format!(
                "{{\"tx_id\":\"{}\",\"height\":\"{}\",\"max_nicks\":\"{}\"}}",
                spend.tx_id.to_base58(),
                spend.height,
                spend.max_nicks,
            ));
        }
        amb_json.push(']');

        let mut inc_json = String::from("[");
        for (idx, h) in self.incomplete_coinbase_heights.iter().enumerate() {
            if idx > 0 {
                inc_json.push(',');
            }
            inc_json.push_str(&format!("\"{h}\""));
        }
        inc_json.push(']');

        let status_json = self.status.to_json();
        format!(
            "{{\"first_name\":\"{}\",\"total_received\":\"{}\",\"exact_spent\":\"{}\",\"ambiguous_count\":\"{}\",\"ambiguous_max_sum\":\"{}\",\"ambiguous_spends\":{amb_json},\"incomplete_coinbase_count\":\"{}\",\"incomplete_coinbase_heights\":{inc_json},\"status\":{status_json}}}",
            self.first_name.to_base58(),
            self.total_received,
            self.exact_spent,
            self.ambiguous_count,
            self.ambiguous_max_sum,
            self.incomplete_coinbase_count,
        )
    }
}

/// Closed fail-closed error enum for [`WatchLedger`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LedgerError {
    WatchlistTooLarge,
    UnsupportedLegacyPubkey,
    TooManyAppliedBlocks,
    AlreadyApplied {
        height: u64,
    },
    BlockConflict {
        height: u64,
        existing: Digest,
        incoming: Digest,
    },
    InvalidBlock(FilterExtractError),
    HeaderMetadataMismatch,
    HeaderCommitmentMismatch,
    HeaderVerifyError(VerifyError),
    ArithmeticOverflow,
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WatchlistTooLarge => write!(f, "watchlist exceeds MAX_WATCHLIST_LEN"),
            Self::UnsupportedLegacyPubkey => {
                write!(
                    f,
                    "WatchLedger requires Identity::FirstName (stock GetTransactionDetails exposes name.first only)"
                )
            }
            Self::TooManyAppliedBlocks => {
                write!(f, "applied hit blocks exceed MAX_APPLIED_HIT_BLOCKS")
            }
            Self::AlreadyApplied { height } => {
                write!(
                    f,
                    "block at height {height} is already applied to WatchLedger"
                )
            }
            Self::BlockConflict { height, .. } => {
                write!(
                    f,
                    "conflicting block_id at height {height}; call rollback_from first"
                )
            }
            Self::InvalidBlock(e) => write!(f, "invalid block or tx details: {e}"),
            Self::HeaderMetadataMismatch => {
                write!(f, "BlockDetails metadata disagrees with verified Header")
            }
            Self::HeaderCommitmentMismatch => {
                write!(
                    f,
                    "BlockDetails tx_ids or coinbase disagrees with verified Header commitment"
                )
            }
            Self::HeaderVerifyError(e) => write!(f, "header commitment verification error: {e}"),
            Self::ArithmeticOverflow => write!(f, "ledger balance arithmetic overflow"),
        }
    }
}

impl core::error::Error for LedgerError {}

/// Single-owner failure classification for verifying an untrusted [`BlockDetails`] against a
/// PoW-verified [`Header`]. Shared by [`WatchLedger::apply_hit_block`] and `reducer::finish_query`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum HeaderVerifyFailure {
    Metadata(&'static str),
    Commitment(&'static str),
    Verify(VerifyError),
}

/// Verify every consensus metadata field and cryptographic Merkle commitment (`tx_ids_root`,
/// `coinbase_root`) of `details` against PoW-verified `hdr`.
pub(crate) fn verify_block_details_against_header(
    details: &BlockDetails,
    hdr: &Header,
) -> Result<(), HeaderVerifyFailure> {
    if !details.pow_present {
        return Err(HeaderVerifyFailure::Metadata("pow_present"));
    }
    if details.version != hdr.version() {
        return Err(HeaderVerifyFailure::Metadata("version"));
    }
    if details.height != hdr.height() {
        return Err(HeaderVerifyFailure::Metadata("height"));
    }
    if details.block_id != hdr.block_id() {
        return Err(HeaderVerifyFailure::Metadata("block_id"));
    }
    if details.parent != hdr.parent() {
        return Err(HeaderVerifyFailure::Metadata("parent"));
    }
    if details.timestamp != hdr.timestamp() {
        return Err(HeaderVerifyFailure::Metadata("timestamp"));
    }
    if details.epoch_counter != hdr.epoch_counter() {
        return Err(HeaderVerifyFailure::Metadata("epoch_counter"));
    }
    if details.target != *hdr.target() {
        return Err(HeaderVerifyFailure::Metadata("target"));
    }
    if details.accumulated_work != *hdr.accumulated_work() {
        return Err(HeaderVerifyFailure::Metadata("accumulated_work"));
    }
    if details.msg_raw.as_slice() != hdr.msg() {
        return Err(HeaderVerifyFailure::Metadata("msg_raw"));
    }
    let tx_ids_root = compute_tx_ids_root(&details.tx_ids).map_err(HeaderVerifyFailure::Verify)?;
    if tx_ids_root != hdr.tx_ids_root() {
        return Err(HeaderVerifyFailure::Commitment("tx_ids_root"));
    }
    match &details.coinbase {
        CoinbaseSplit::V1(entries) => {
            let cb_root = compute_coinbase_v1_root(entries).map_err(HeaderVerifyFailure::Verify)?;
            if cb_root != hdr.coinbase_root() {
                return Err(HeaderVerifyFailure::Commitment("coinbase_root"));
            }
        }
        CoinbaseSplit::V0Entries(_) | CoinbaseSplit::V0Summary { .. } => {
            return Err(HeaderVerifyFailure::Commitment("coinbase_root"));
        }
    }
    Ok(())
}

/// Pure, reorg-safe local balance ledger tracking watched `Identity::FirstName` digests.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WatchLedger {
    watchlist: BTreeSet<Digest>,
    applied_blocks: BTreeMap<u64, BlockLedgerDelta>,
}

impl WatchLedger {
    /// Construct a new empty ledger for `watchlist`.
    ///
    /// Accepts [`Identity::FirstName`] entries only; refuses [`Identity::LegacyPubkey`] and lists
    /// exceeding [`MAX_WATCHLIST_LEN`].
    pub fn new(watchlist: &[Identity]) -> Result<Self, LedgerError> {
        if watchlist.len() > MAX_WATCHLIST_LEN {
            return Err(LedgerError::WatchlistTooLarge);
        }
        let mut set = BTreeSet::new();
        for &item in watchlist {
            match item {
                Identity::FirstName(d) => {
                    set.insert(d);
                }
                Identity::LegacyPubkey(_) => {
                    return Err(LedgerError::UnsupportedLegacyPubkey);
                }
            }
        }
        Ok(Self {
            watchlist: set,
            applied_blocks: BTreeMap::new(),
        })
    }

    pub fn watchlist(&self) -> &BTreeSet<Digest> {
        &self.watchlist
    }

    pub fn applied_block_count(&self) -> usize {
        self.applied_blocks.len()
    }

    /// Return `true` iff `(height, block_id)` is already recorded in this ledger.
    pub fn has_block(&self, height: u64, block_id: Digest) -> bool {
        self.applied_blocks
            .get(&height)
            .is_some_and(|b| b.block_id == block_id)
    }

    /// Remove all applied blocks with `height >= from_height` (exact reorg rollback).
    pub fn rollback_from(&mut self, from_height: u64) -> usize {
        let split = self.applied_blocks.split_off(&from_height);
        split.len()
    }

    /// Validate and atomically apply one confirmed hit block (`details` + all `txs`) to the ledger.
    ///
    /// When `verified_header` is `Some(hdr)`, exhaustively checks `pow_present`, `version`,
    /// `height`, `block_id`, `parent`, `timestamp`, `epoch_counter`, `target`,
    /// `accumulated_work`, `msg`, `tx_ids_root`, and `CoinbaseSplit::V1` `coinbase_root` before
    /// committing. On any error, `self` is left completely unchanged.
    pub fn apply_hit_block(
        &mut self,
        details: &BlockDetails,
        txs: &[TxDetails],
        verified_header: Option<&Header>,
    ) -> Result<BlockLedgerDelta, LedgerError> {
        validate_block_txs(details, txs).map_err(LedgerError::InvalidBlock)?;

        if let Some(existing) = self.applied_blocks.get(&details.height) {
            if existing.block_id == details.block_id {
                return Err(LedgerError::AlreadyApplied {
                    height: details.height,
                });
            }
            return Err(LedgerError::BlockConflict {
                height: details.height,
                existing: existing.block_id,
                incoming: details.block_id,
            });
        }

        if self.applied_blocks.len() >= MAX_APPLIED_HIT_BLOCKS {
            return Err(LedgerError::TooManyAppliedBlocks);
        }

        let header_verified = if let Some(hdr) = verified_header {
            verify_block_details_against_header(details, hdr).map_err(|err| match err {
                HeaderVerifyFailure::Metadata(_) => LedgerError::HeaderMetadataMismatch,
                HeaderVerifyFailure::Commitment(_) => LedgerError::HeaderCommitmentMismatch,
                HeaderVerifyFailure::Verify(e) => LedgerError::HeaderVerifyError(e),
            })?;
            true
        } else {
            false
        };

        let mut entries: BTreeMap<Digest, IdentityBlockDelta> = BTreeMap::new();
        fn get_or_init(
            map: &mut BTreeMap<Digest, IdentityBlockDelta>,
            id: Digest,
        ) -> &mut IdentityBlockDelta {
            map.entry(id).or_insert_with(|| IdentityBlockDelta {
                received_nicks: 0,
                exact_spent_nicks: 0,
                ambiguous_spends: Vec::new(),
                ambiguous_count: 0,
                ambiguous_max_sum: 0,
                incomplete_coinbase: false,
            })
        }

        // 1. Coinbase credits (v1 recipient hash mapped to on-chain coinbase note `first_name`).
        match &details.coinbase {
            CoinbaseSplit::V1(cb_entries) => {
                for &(recipient_hash, amount) in cb_entries {
                    let first_name = coinbase_v1_first_name(recipient_hash)
                        .map_err(LedgerError::HeaderVerifyError)?;
                    if self.watchlist.contains(&first_name) {
                        let slot = get_or_init(&mut entries, first_name);
                        slot.received_nicks = slot
                            .received_nicks
                            .checked_add(u128::from(amount))
                            .ok_or(LedgerError::ArithmeticOverflow)?;
                    }
                }
            }
            CoinbaseSplit::V0Entries(_) | CoinbaseSplit::V0Summary { .. } => {
                // `V0Entries` carries `SchnorrPubkey` (not `first_name`), and `V0Summary` omits
                // recipients; mark watched `FirstName`s as having an unexpanded coinbase so we
                // never falsely report `Exact`.
                for &watched in &self.watchlist {
                    let slot = get_or_init(&mut entries, watched);
                    slot.incomplete_coinbase = true;
                }
            }
        }

        // 2. Transaction outputs & inputs.
        for tx in txs {
            for output in &tx.outputs {
                if self.watchlist.contains(&output.target_digest) {
                    let slot = get_or_init(&mut entries, output.target_digest);
                    slot.received_nicks = slot
                        .received_nicks
                        .checked_add(u128::from(output.amount))
                        .ok_or(LedgerError::ArithmeticOverflow)?;
                }
            }

            match &tx.payload {
                TxDetailsPayload::V0 { inputs, .. } => {
                    for inp in inputs {
                        if self.watchlist.contains(&inp.note_first_name) {
                            let slot = get_or_init(&mut entries, inp.note_first_name);
                            slot.exact_spent_nicks = slot
                                .exact_spent_nicks
                                .checked_add(u128::from(inp.amount))
                                .ok_or(LedgerError::ArithmeticOverflow)?;
                        }
                    }
                }
                TxDetailsPayload::V1 { inputs } => {
                    let value_moved = tx
                        .total_output
                        .checked_add(tx.fee)
                        .ok_or(LedgerError::ArithmeticOverflow)?;
                    let mut unique_locks = BTreeSet::new();
                    for inp in inputs {
                        unique_locks.insert(inp.note_first_name);
                    }
                    if unique_locks.len() == 1 {
                        if let Some(&sole_lock) = unique_locks.iter().next() {
                            if self.watchlist.contains(&sole_lock) {
                                let slot = get_or_init(&mut entries, sole_lock);
                                slot.exact_spent_nicks = slot
                                    .exact_spent_nicks
                                    .checked_add(u128::from(value_moved))
                                    .ok_or(LedgerError::ArithmeticOverflow)?;
                            }
                        }
                    } else {
                        for lock in unique_locks {
                            if self.watchlist.contains(&lock) {
                                let slot = get_or_init(&mut entries, lock);
                                slot.ambiguous_count = slot
                                    .ambiguous_count
                                    .checked_add(1)
                                    .ok_or(LedgerError::ArithmeticOverflow)?;
                                slot.ambiguous_max_sum = slot
                                    .ambiguous_max_sum
                                    .checked_add(u128::from(value_moved))
                                    .ok_or(LedgerError::ArithmeticOverflow)?;
                                if slot.ambiguous_spends.len() < MAX_RECORDED_AMBIGUOUS_SPENDS {
                                    slot.ambiguous_spends.push(AmbiguousSpend {
                                        tx_id: tx.tx_id,
                                        height: details.height,
                                        max_nicks: value_moved,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }

        let delta = BlockLedgerDelta {
            height: details.height,
            block_id: details.block_id,
            header_verified,
            entries,
        };
        self.applied_blocks.insert(details.height, delta.clone());
        Ok(delta)
    }

    /// Compute the honest local balance summary for a watched `first_name`.
    /// Returns `None` if `first_name` is not in the ledger's watchlist.
    pub fn balance(&self, first_name: Digest) -> Option<IdentityBalance> {
        if !self.watchlist.contains(&first_name) {
            return None;
        }

        let mut total_received = 0u128;
        let mut exact_spent = 0u128;
        let mut ambiguous_count = 0u64;
        let mut ambiguous_max_sum = 0u128;
        let mut ambiguous_spends = Vec::new();
        let mut incomplete_coinbase_count = 0u64;
        let mut incomplete_coinbase_heights = Vec::new();

        for (&height, block) in &self.applied_blocks {
            let Some(d) = block.entries.get(&first_name) else {
                continue;
            };
            // Under `MAX_APPLIED_HIT_BLOCKS (2^16)` and per-block I/O caps (`< 2^18` `u64`s),
            // cumulative sums are strictly `< 2^98 << u128::MAX` and counts are `< 2^30 << u64::MAX`.
            total_received += d.received_nicks;
            exact_spent += d.exact_spent_nicks;
            ambiguous_count += d.ambiguous_count;
            ambiguous_max_sum += d.ambiguous_max_sum;
            for &spend in &d.ambiguous_spends {
                if ambiguous_spends.len() >= MAX_RECORDED_AMBIGUOUS_SPENDS {
                    break;
                }
                ambiguous_spends.push(spend);
            }
            if d.incomplete_coinbase {
                incomplete_coinbase_count += 1;
                if incomplete_coinbase_heights.len() < MAX_RECORDED_INCOMPLETE_COINBASE_HEIGHTS {
                    incomplete_coinbase_heights.push(height);
                }
            }
        }

        // Closed 4-way precedence (never guesses or silently clamps):
        // 1. Any unexpanded v0 coinbase -> Bounded(max: None) (unknown credit could cover spend).
        // 2. Exact spent > total received -> Underflow (missing earlier history / skipped filter).
        // 3. Any multi-lock v1 spend -> Bounded(max: Some(net)).
        // 4. Otherwise -> Exact.
        let status = if incomplete_coinbase_count > 0 {
            let min_nicks = total_received
                .saturating_sub(exact_spent)
                .saturating_sub(ambiguous_max_sum);
            BalanceStatus::Bounded {
                min_nicks,
                max_nicks: None,
            }
        } else if exact_spent > total_received {
            BalanceStatus::Underflow {
                total_received,
                exact_spent,
            }
        } else {
            let net = total_received - exact_spent;
            if ambiguous_count > 0 {
                BalanceStatus::Bounded {
                    min_nicks: net.saturating_sub(ambiguous_max_sum),
                    max_nicks: Some(net),
                }
            } else {
                BalanceStatus::Exact { balance_nicks: net }
            }
        };

        Some(IdentityBalance {
            first_name,
            total_received,
            exact_spent,
            ambiguous_count,
            ambiguous_max_sum,
            ambiguous_spends,
            incomplete_coinbase_count,
            incomplete_coinbase_heights,
            status,
        })
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    fn test_digest(seed: u64) -> Digest {
        match Digest::from_belts([seed, seed + 1, seed + 2, seed + 3, seed + 4]) {
            Ok(d) => d,
            Err(e) => panic!("valid test digest: {e}"),
        }
    }

    #[test]
    fn identity_balance_to_json_encodes_all_four_statuses_and_large_u128_exactly() {
        let fn_d = test_digest(10);
        let tx_d = test_digest(20);
        // Exceeds JS IEEE-754 2^53 safe integer range (`9_007_199_254_740_991`) and u64::MAX.
        let huge_nicks: u128 = 18_446_744_073_709_551_616 + 123_456_789;
        let fn_b58 = fn_d.to_base58();
        let tx_b58 = tx_d.to_base58();

        let exact = IdentityBalance {
            first_name: fn_d,
            total_received: huge_nicks,
            exact_spent: 100,
            ambiguous_count: 0,
            ambiguous_max_sum: 0,
            ambiguous_spends: Vec::new(),
            incomplete_coinbase_count: 0,
            incomplete_coinbase_heights: Vec::new(),
            status: BalanceStatus::Exact {
                balance_nicks: huge_nicks - 100,
            },
        };
        assert_eq!(
            exact.to_json(),
            format!(
                "{{\"first_name\":\"{fn_b58}\",\"total_received\":\"{huge_nicks}\",\"exact_spent\":\"100\",\"ambiguous_count\":\"0\",\"ambiguous_max_sum\":\"0\",\"ambiguous_spends\":[],\"incomplete_coinbase_count\":\"0\",\"incomplete_coinbase_heights\":[],\"status\":{{\"tag\":\"exact\",\"balance_nicks\":\"{}\"}}}}",
                huge_nicks - 100,
            )
        );

        let bounded_range = IdentityBalance {
            first_name: fn_d,
            total_received: 500,
            exact_spent: 50,
            ambiguous_count: 1,
            ambiguous_max_sum: 200,
            ambiguous_spends: vec![AmbiguousSpend {
                tx_id: tx_d,
                height: 40_960,
                max_nicks: 200,
            }],
            incomplete_coinbase_count: 0,
            incomplete_coinbase_heights: Vec::new(),
            status: BalanceStatus::Bounded {
                min_nicks: 250,
                max_nicks: Some(450),
            },
        };
        assert_eq!(
            bounded_range.to_json(),
            format!(
                "{{\"first_name\":\"{fn_b58}\",\"total_received\":\"500\",\"exact_spent\":\"50\",\"ambiguous_count\":\"1\",\"ambiguous_max_sum\":\"200\",\"ambiguous_spends\":[{{\"tx_id\":\"{tx_b58}\",\"height\":\"40960\",\"max_nicks\":\"200\"}}],\"incomplete_coinbase_count\":\"0\",\"incomplete_coinbase_heights\":[],\"status\":{{\"tag\":\"bounded\",\"min_nicks\":\"250\",\"max_nicks\":\"450\"}}}}"
            )
        );

        let bounded_lower = IdentityBalance {
            first_name: fn_d,
            total_received: 100,
            exact_spent: 0,
            ambiguous_count: 0,
            ambiguous_max_sum: 0,
            ambiguous_spends: Vec::new(),
            incomplete_coinbase_count: 2,
            incomplete_coinbase_heights: vec![10, 11],
            status: BalanceStatus::Bounded {
                min_nicks: 100,
                max_nicks: None,
            },
        };
        assert_eq!(
            bounded_lower.to_json(),
            format!(
                "{{\"first_name\":\"{fn_b58}\",\"total_received\":\"100\",\"exact_spent\":\"0\",\"ambiguous_count\":\"0\",\"ambiguous_max_sum\":\"0\",\"ambiguous_spends\":[],\"incomplete_coinbase_count\":\"2\",\"incomplete_coinbase_heights\":[\"10\",\"11\"],\"status\":{{\"tag\":\"bounded\",\"min_nicks\":\"100\",\"max_nicks\":null}}}}"
            )
        );

        let underflow = IdentityBalance {
            first_name: fn_d,
            total_received: 25,
            exact_spent: 900,
            ambiguous_count: 0,
            ambiguous_max_sum: 0,
            ambiguous_spends: Vec::new(),
            incomplete_coinbase_count: 0,
            incomplete_coinbase_heights: Vec::new(),
            status: BalanceStatus::Underflow {
                total_received: 25,
                exact_spent: 900,
            },
        };
        assert_eq!(
            underflow.to_json(),
            format!(
                "{{\"first_name\":\"{fn_b58}\",\"total_received\":\"25\",\"exact_spent\":\"900\",\"ambiguous_count\":\"0\",\"ambiguous_max_sum\":\"0\",\"ambiguous_spends\":[],\"incomplete_coinbase_count\":\"0\",\"incomplete_coinbase_heights\":[],\"status\":{{\"tag\":\"underflow\",\"total_received\":\"25\",\"exact_spent\":\"900\"}}}}"
            )
        );
    }
}
