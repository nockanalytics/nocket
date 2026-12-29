//! Pure orchestration helpers for `nocket build-filters` and `nocket verify-filters`.
//!
//! Workspace Laws:
//! - Zero GCS encoding, `NGF1` decoding, or `FilterHeader` math in this crate: every cryptographic
//!   and structural operation delegates directly to `nocket_core::filter`.
//! - Fails closed on mid-build parent-hash reorgs, unconfirmed transactions, unexpanded v0
//!   coinbases, and missing `--prev-header` when building or verifying `first_height > 0`.

use std::fmt;
use std::process::ExitCode;

use nocket_core::filter::{
    compute_filter_header_chain, decode_filter_batch, encode_filter_batch,
    extract_block_identities, verify_filter_header_chain, BlockFilter, FilterError,
    FilterExtractError, FilterHeader, MAX_FILTERS_PER_BATCH,
};
use nocket_core::rpc::{BlockSelector, TxLookup};
use nocket_core::Digest;

use crate::driver::{DriverError, VaneDriver};
use crate::filter_mirror::Sha256Hex;

/// Validated height range + anchor header for `nocket build-filters`.
///
/// Strictly private fields: [`BuildFiltersPlan::new`] is the sole constructor, making out-of-range
/// or unanchored plans unrepresentable by type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BuildFiltersPlan {
    from_height: u64,
    to_height: u64,
    prev_header: FilterHeader,
}

impl BuildFiltersPlan {
    /// Validate `build-filters` range and `--prev-header` flags before opening any RPC connection.
    pub fn new(
        from_height: u64,
        to_height: u64,
        prev_header_hex: Option<&str>,
    ) -> Result<Self, FilterCliError> {
        if from_height > to_height {
            return Err(FilterCliError::InvalidRange {
                from: from_height,
                to: to_height,
            });
        }
        let count = to_height
            .checked_sub(from_height)
            .and_then(|d| d.checked_add(1))
            .ok_or(FilterCliError::RangeTooLarge { count: u64::MAX })?;
        if count > MAX_FILTERS_PER_BATCH as u64 {
            return Err(FilterCliError::RangeTooLarge { count });
        }
        let prev_header = match prev_header_hex {
            Some(hex) => {
                FilterHeader::from_hex(hex).map_err(|_| FilterCliError::InvalidPrevHeaderHex)?
            }
            None if from_height == 0 => FilterHeader::GENESIS_PREV,
            None => {
                return Err(FilterCliError::PrevHeaderRequiredForNonZeroFrom { from: from_height });
            }
        };
        if from_height == 0 && prev_header != FilterHeader::GENESIS_PREV {
            return Err(FilterCliError::GenesisMustUseZeroPrevHeader);
        }
        Ok(Self {
            from_height,
            to_height,
            prev_header,
        })
    }

    pub const fn from_height(self) -> u64 {
        self.from_height
    }

    pub const fn to_height(self) -> u64 {
        self.to_height
    }

    pub const fn prev_header(self) -> FilterHeader {
        self.prev_header
    }

    /// Validated inclusive block count (`1..=MAX_FILTERS_PER_BATCH`).
    pub const fn count(self) -> usize {
        (self.to_height - self.from_height + 1) as usize
    }
}

/// Validated pre-read flags for `nocket verify-filters`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifyFiltersPlan {
    prev_header: Option<FilterHeader>,
    expected_end_header: Option<FilterHeader>,
    expected_first_height: Option<u64>,
    expected_last_height: Option<u64>,
}

impl VerifyFiltersPlan {
    /// Validate `verify-filters` CLI flags before opening any disk file.
    pub fn new(
        prev_header_hex: Option<&str>,
        expected_end_header_hex: Option<&str>,
        expected_first_height: Option<u64>,
        expected_last_height: Option<u64>,
    ) -> Result<Self, FilterCliError> {
        if let (Some(first), Some(last)) = (expected_first_height, expected_last_height) {
            if first > last {
                return Err(FilterCliError::InvalidRange {
                    from: first,
                    to: last,
                });
            }
        }
        let prev_header = match prev_header_hex {
            Some(hex) => Some(
                FilterHeader::from_hex(hex).map_err(|_| FilterCliError::InvalidPrevHeaderHex)?,
            ),
            None => None,
        };
        let expected_end_header = match expected_end_header_hex {
            Some(hex) => Some(
                FilterHeader::from_hex(hex)
                    .map_err(|_| FilterCliError::InvalidExpectedEndHeaderHex)?,
            ),
            None => None,
        };
        Ok(Self {
            prev_header,
            expected_end_header,
            expected_first_height,
            expected_last_height,
        })
    }
}

/// Paired `(prev, end)` `FILT-02` `FilterHeader` commitment across a verified batch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FilterHeaderSpan {
    pub prev: FilterHeader,
    pub end: FilterHeader,
}

/// Canonical metadata descriptor shared by `build-filters --json` and `verify-filters --json`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FilterBatchDescriptor {
    pub first_height: u64,
    pub last_height: u64,
    pub count: usize,
    pub header_chain: Option<FilterHeaderSpan>,
    pub tip_block_id: Digest,
    pub total_elements: u64,
    pub byte_len: usize,
    pub sha256: String,
}

impl FilterBatchDescriptor {
    /// Format canonical single-line JSON metadata matching `docs/filters-v1.md`.
    pub fn to_json(&self) -> String {
        let (prev_json, end_json) = match self.header_chain {
            Some(span) => (
                format!("\"{}\"", span.prev.to_hex()),
                format!("\"{}\"", span.end.to_hex()),
            ),
            None => (String::from("null"), String::from("null")),
        };
        format!(
            "{{\"schema_version\":1,\"first_height\":{},\"last_height\":{},\"count\":{},\"prev_filter_header\":{prev_json},\"end_filter_header\":{end_json},\"tip_block_id\":\"{}\",\"total_elements\":{},\"byte_len\":{},\"sha256\":\"{}\"}}",
            self.first_height,
            self.last_height,
            self.count,
            self.tip_block_id.to_base58(),
            self.total_elements,
            self.byte_len,
            self.sha256,
        )
    }
}

/// Verified canonical filter-batch output ready for atomic disk write and JSON reporting.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BuiltFilterBatch {
    pub descriptor: FilterBatchDescriptor,
    pub header_chain: FilterHeaderSpan,
    pub bytes: Vec<u8>,
}

/// Closed error enum for `build-filters` and `verify-filters`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FilterCliError {
    InvalidRange {
        from: u64,
        to: u64,
    },
    RangeTooLarge {
        count: u64,
    },
    InvalidPrevHeaderHex,
    InvalidExpectedEndHeaderHex,
    GenesisMustUseZeroPrevHeader,
    PrevHeaderRequiredForNonZeroFrom {
        from: u64,
    },
    ExpectedEndHeaderRequiresPrevHeader {
        first_height: u64,
    },
    Driver(DriverError),
    BlockHeightMismatch {
        requested: u64,
        observed: u64,
    },
    ParentLinkBroken {
        height: u64,
        expected_parent: Digest,
        observed_parent: Digest,
    },
    UnconfirmedBlockTx {
        height: u64,
        tx_id: Digest,
    },
    Extract(FilterExtractError),
    Filter(FilterError),
    ExpectedHeightMismatch {
        bound: &'static str,
        expected: u64,
        observed: u64,
    },
}

impl FilterCliError {
    /// Deterministic CLI exit code matching `nocket`:
    /// - `2`: invalid CLI flags / range / unexpanded block input
    /// - `3`: hard upstream protocol divergence
    /// - `4`: quorum/skew/timeout, mid-build reorg, or filter/commitment verification failure
    pub fn exit_code(&self) -> ExitCode {
        match self {
            Self::InvalidRange { .. }
            | Self::RangeTooLarge { .. }
            | Self::InvalidPrevHeaderHex
            | Self::InvalidExpectedEndHeaderHex
            | Self::GenesisMustUseZeroPrevHeader
            | Self::PrevHeaderRequiredForNonZeroFrom { .. }
            | Self::ExpectedEndHeaderRequiresPrevHeader { .. }
            | Self::Extract(_) => ExitCode::from(2),
            Self::Driver(err) => err.exit_code(),
            Self::BlockHeightMismatch { .. }
            | Self::ParentLinkBroken { .. }
            | Self::UnconfirmedBlockTx { .. }
            | Self::Filter(_)
            | Self::ExpectedHeightMismatch { .. } => ExitCode::from(4),
        }
    }
}

impl fmt::Display for FilterCliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRange { from, to } => {
                write!(f, "invalid height range: --from ({from}) > --to ({to})")
            }
            Self::RangeTooLarge { count } => write!(
                f,
                "height range spans {count} blocks, exceeding MAX_FILTERS_PER_BATCH ({MAX_FILTERS_PER_BATCH})"
            ),
            Self::InvalidPrevHeaderHex => {
                write!(f, "--prev-header must be 64 lowercase hex characters")
            }
            Self::InvalidExpectedEndHeaderHex => {
                write!(
                    f,
                    "--expected-end-header must be 64 lowercase hex characters"
                )
            }
            Self::GenesisMustUseZeroPrevHeader => write!(
                f,
                "height 0 requires --prev-header to be 64 zero hex characters (GENESIS_PREV)"
            ),
            Self::PrevHeaderRequiredForNonZeroFrom { from } => write!(
                f,
                "--prev-header is required when --from ({from}) > 0 (pass 64 zero hex characters explicitly to start a new chain)"
            ),
            Self::ExpectedEndHeaderRequiresPrevHeader { first_height } => write!(
                f,
                "--expected-end-header requires --prev-header when first_height ({first_height}) > 0"
            ),
            Self::Driver(err) => write!(f, "{err}"),
            Self::BlockHeightMismatch {
                requested,
                observed,
            } => write!(
                f,
                "upstream returned block height #{observed} for requested height #{requested}"
            ),
            Self::ParentLinkBroken { height, .. } => write!(
                f,
                "parent link mismatch at height #{height} (chain reorged mid-build)"
            ),
            Self::UnconfirmedBlockTx { height, tx_id } => write!(
                f,
                "transaction {} listed in block #{height} is not confirmed",
                tx_id.to_base58()
            ),
            Self::Extract(err) => write!(f, "filter identity extraction failed: {err}"),
            Self::Filter(err) => write!(f, "filter batch verification failed: {err}"),
            Self::ExpectedHeightMismatch {
                bound,
                expected,
                observed,
            } => write!(
                f,
                "{bound} mismatch: expected #{expected}, observed #{observed}"
            ),
        }
    }
}

impl std::error::Error for FilterCliError {}

/// Fetch quorum-verified blocks and transactions for `plan.from_height()..=plan.to_height()`,
/// enforce parent-hash chain continuity, and build a canonical `NGF1` batch + `FilterHeader`.
pub async fn build_filter_batch_from_driver(
    driver: &VaneDriver,
    plan: BuildFiltersPlan,
) -> Result<BuiltFilterBatch, FilterCliError> {
    let mut filters: Vec<BlockFilter> = Vec::with_capacity(plan.count());
    let mut prev_block_id: Option<Digest> = None;
    let mut total_elements = 0u64;

    for height in plan.from_height()..=plan.to_height() {
        let block_qv = driver
            .block(BlockSelector::Height(height))
            .await
            .map_err(FilterCliError::Driver)?;
        let details = block_qv.value;
        if details.height != height {
            return Err(FilterCliError::BlockHeightMismatch {
                requested: height,
                observed: details.height,
            });
        }
        if let Some(expected_parent) = prev_block_id {
            if details.parent != expected_parent {
                return Err(FilterCliError::ParentLinkBroken {
                    height,
                    expected_parent,
                    observed_parent: details.parent,
                });
            }
        }

        let mut txs = Vec::with_capacity(details.tx_ids.len());
        for &tx_id in &details.tx_ids {
            let tx_qv = driver.tx(tx_id).await.map_err(FilterCliError::Driver)?;
            match tx_qv.value {
                TxLookup::Confirmed(tx_details) => txs.push(tx_details),
                TxLookup::Pending => {
                    return Err(FilterCliError::UnconfirmedBlockTx { height, tx_id });
                }
            }
        }

        let identities =
            extract_block_identities(&details, &txs).map_err(FilterCliError::Extract)?;
        let filter = BlockFilter::encode(details.height, details.block_id, &identities)
            .map_err(FilterCliError::Filter)?;
        // Bounded by `MAX_FILTERS_PER_BATCH (2_048) * MAX_FILTER_ELEMENTS (100_000) < 2.1e8 << u64::MAX`.
        total_elements += u64::from(filter.element_count());
        prev_block_id = Some(details.block_id);
        filters.push(filter);
    }

    let bytes = encode_filter_batch(&filters).map_err(FilterCliError::Filter)?;
    let end_header = compute_filter_header_chain(plan.prev_header(), &filters)
        .map_err(FilterCliError::Filter)?;
    let tip_block_id = filters
        .last()
        .map(BlockFilter::block_id)
        .ok_or(FilterCliError::Filter(FilterError::EmptyBatch))?;

    let header_chain = FilterHeaderSpan {
        prev: plan.prev_header(),
        end: end_header,
    };
    let sha256 = sha256_hex(&bytes);
    let byte_len = bytes.len();

    Ok(BuiltFilterBatch {
        descriptor: FilterBatchDescriptor {
            first_height: plan.from_height(),
            last_height: plan.to_height(),
            count: filters.len(),
            header_chain: Some(header_chain),
            tip_block_id,
            total_elements,
            byte_len,
            sha256,
        },
        header_chain,
        bytes,
    })
}

/// Strictly decode and verify a raw `NGF1` filter batch against a validated [`VerifyFiltersPlan`].
pub fn verify_filter_batch_bytes(
    bytes: &[u8],
    plan: VerifyFiltersPlan,
) -> Result<FilterBatchDescriptor, FilterCliError> {
    let filters = decode_filter_batch(bytes).map_err(FilterCliError::Filter)?;
    let first = filters
        .first()
        .ok_or(FilterCliError::Filter(FilterError::EmptyBatch))?;
    let last = filters
        .last()
        .ok_or(FilterCliError::Filter(FilterError::EmptyBatch))?;

    if let Some(expected) = plan.expected_first_height {
        if first.height() != expected {
            return Err(FilterCliError::ExpectedHeightMismatch {
                bound: "first_height",
                expected,
                observed: first.height(),
            });
        }
    }
    if let Some(expected) = plan.expected_last_height {
        if last.height() != expected {
            return Err(FilterCliError::ExpectedHeightMismatch {
                bound: "last_height",
                expected,
                observed: last.height(),
            });
        }
    }

    if first.height() == 0
        && plan
            .prev_header
            .is_some_and(|p| p != FilterHeader::GENESIS_PREV)
    {
        return Err(FilterCliError::GenesisMustUseZeroPrevHeader);
    }

    let effective_prev = match plan.prev_header {
        Some(p) => Some(p),
        None if first.height() == 0 => Some(FilterHeader::GENESIS_PREV),
        None => None,
    };

    let header_chain = match (effective_prev, plan.expected_end_header) {
        (Some(prev), Some(expected_end)) => {
            let end = verify_filter_header_chain(prev, &filters, expected_end)
                .map_err(FilterCliError::Filter)?;
            Some(FilterHeaderSpan { prev, end })
        }
        (Some(prev), None) => {
            let end =
                compute_filter_header_chain(prev, &filters).map_err(FilterCliError::Filter)?;
            Some(FilterHeaderSpan { prev, end })
        }
        (None, Some(_)) => {
            return Err(FilterCliError::ExpectedEndHeaderRequiresPrevHeader {
                first_height: first.height(),
            });
        }
        (None, None) => None,
    };

    // Bounded by `MAX_FILTERS_PER_BATCH (2_048) * MAX_FILTER_ELEMENTS (100_000) < 2.1e8 << u64::MAX`.
    let total_elements: u64 = filters.iter().map(|f| u64::from(f.element_count())).sum();

    Ok(FilterBatchDescriptor {
        first_height: first.height(),
        last_height: last.height(),
        count: filters.len(),
        header_chain,
        tip_block_id: last.block_id(),
        total_elements,
        byte_len: bytes.len(),
        sha256: sha256_hex(bytes),
    })
}

/// Lowercase hex encoding helper (shared across CLI modules).
pub fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

/// Lowercase 64-character SHA-256 hex digest helper (delegating to [`Sha256Hex`]).
pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256Hex::of_bytes(bytes).to_hex()
}

#[cfg(test)]
mod tests {
    use nocket_core::filter::BlockFilter;
    use nocket_core::rpc::Identity;

    use super::*;

    fn d(seed: u64) -> Digest {
        match Digest::from_belts([seed, seed + 1, seed + 2, seed + 3, seed + 4]) {
            Ok(v) => v,
            Err(e) => panic!("digest {seed}: {e}"),
        }
    }

    #[test]
    fn build_filters_plan_enforces_range_ceiling_hex_and_genesis_anchor() {
        assert_eq!(
            BuildFiltersPlan::new(10, 9, None),
            Err(FilterCliError::InvalidRange { from: 10, to: 9 })
        );
        assert_eq!(
            BuildFiltersPlan::new(0, MAX_FILTERS_PER_BATCH as u64, None),
            Err(FilterCliError::RangeTooLarge {
                count: MAX_FILTERS_PER_BATCH as u64 + 1,
            })
        );
        assert_eq!(
            BuildFiltersPlan::new(0, 0, Some(&"00".repeat(31))),
            Err(FilterCliError::InvalidPrevHeaderHex)
        );
        assert_eq!(
            BuildFiltersPlan::new(0, 0, Some(&"aa".repeat(32))),
            Err(FilterCliError::GenesisMustUseZeroPrevHeader)
        );
        assert_eq!(
            BuildFiltersPlan::new(2048, 4095, None),
            Err(FilterCliError::PrevHeaderRequiredForNonZeroFrom { from: 2048 })
        );
        let ok_genesis = match BuildFiltersPlan::new(0, MAX_FILTERS_PER_BATCH as u64 - 1, None) {
            Ok(p) => p,
            Err(e) => panic!("{e}"),
        };
        assert_eq!(ok_genesis.from_height(), 0);
        assert_eq!(ok_genesis.to_height(), MAX_FILTERS_PER_BATCH as u64 - 1);
        assert_eq!(ok_genesis.count(), MAX_FILTERS_PER_BATCH);
        assert_eq!(ok_genesis.prev_header(), FilterHeader::GENESIS_PREV);

        let prev = FilterHeader([0xab; 32]);
        let ok_epoch = match BuildFiltersPlan::new(2048, 4095, Some(&prev.to_hex())) {
            Ok(p) => p,
            Err(e) => panic!("{e}"),
        };
        assert_eq!(ok_epoch.from_height(), 2048);
        assert_eq!(ok_epoch.to_height(), 4095);
        assert_eq!(ok_epoch.prev_header(), prev);
    }

    #[test]
    fn verify_filter_batch_bytes_checks_range_commitments_genesis_and_missing_prev() {
        let f10 = match BlockFilter::encode(10, d(10), &[Identity::FirstName(d(100))]) {
            Ok(f) => f,
            Err(e) => panic!("{e}"),
        };
        let f11 = match BlockFilter::encode(11, d(11), &[]) {
            Ok(f) => f,
            Err(e) => panic!("{e}"),
        };
        let bytes = match encode_filter_batch(&[f10.clone(), f11.clone()]) {
            Ok(b) => b,
            Err(e) => panic!("{e}"),
        };
        let prev = FilterHeader([0x33; 32]);
        let end = match compute_filter_header_chain(prev, &[f10, f11]) {
            Ok(h) => h,
            Err(e) => panic!("{e}"),
        };

        // Structural-only verify when first_height > 0 and neither header flag is passed.
        let plan_struct = match VerifyFiltersPlan::new(None, None, Some(10), Some(11)) {
            Ok(p) => p,
            Err(e) => panic!("{e}"),
        };
        let structural = match verify_filter_batch_bytes(&bytes, plan_struct) {
            Ok(v) => v,
            Err(e) => panic!("structural verify failed: {e}"),
        };
        assert_eq!(structural.header_chain, None);
        assert_eq!(structural.total_elements, 1);

        // Passing --expected-end-header without --prev-header for first_height > 0 fails closed (exit 2).
        let plan_missing_prev = match VerifyFiltersPlan::new(None, Some(&end.to_hex()), None, None)
        {
            Ok(p) => p,
            Err(e) => panic!("{e}"),
        };
        assert_eq!(
            verify_filter_batch_bytes(&bytes, plan_missing_prev),
            Err(FilterCliError::ExpectedEndHeaderRequiresPrevHeader { first_height: 10 })
        );

        // Passing both --prev-header and matching --expected-end-header succeeds.
        let plan_full = match VerifyFiltersPlan::new(
            Some(&prev.to_hex()),
            Some(&end.to_hex()),
            Some(10),
            Some(11),
        ) {
            Ok(p) => p,
            Err(e) => panic!("{e}"),
        };
        let full = match verify_filter_batch_bytes(&bytes, plan_full) {
            Ok(v) => v,
            Err(e) => panic!("full verify failed: {e}"),
        };
        assert_eq!(full.header_chain, Some(FilterHeaderSpan { prev, end }));

        // Wrong expected end header fails closed with FilterHeaderMismatch (exit 4).
        let wrong_end = FilterHeader([0xff; 32]);
        let plan_wrong = match VerifyFiltersPlan::new(
            Some(&prev.to_hex()),
            Some(&wrong_end.to_hex()),
            None,
            None,
        ) {
            Ok(p) => p,
            Err(e) => panic!("{e}"),
        };
        let bad = verify_filter_batch_bytes(&bytes, plan_wrong);
        assert!(matches!(
            bad,
            Err(FilterCliError::Filter(
                FilterError::FilterHeaderMismatch { .. }
            ))
        ));

        // Height-0 batch with non-zero --prev-header fails closed with GenesisMustUseZeroPrevHeader (exit 2).
        let f0 = match BlockFilter::encode(0, d(1), &[]) {
            Ok(f) => f,
            Err(e) => panic!("{e}"),
        };
        let b0 = match encode_filter_batch(&[f0]) {
            Ok(b) => b,
            Err(e) => panic!("{e}"),
        };
        let plan_bad_gen = match VerifyFiltersPlan::new(Some(&prev.to_hex()), None, None, None) {
            Ok(p) => p,
            Err(e) => panic!("{e}"),
        };
        let bad_gen = verify_filter_batch_bytes(&b0, plan_bad_gen);
        assert_eq!(bad_gen, Err(FilterCliError::GenesisMustUseZeroPrevHeader));
        assert_eq!(
            FilterCliError::GenesisMustUseZeroPrevHeader.exit_code(),
            ExitCode::from(2)
        );
    }
}
