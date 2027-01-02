//! Spendable `WalletGetBalance` privacy layer for `nocket serve`.
//!
//! Architecture & security invariants:
//! - Single owner of proxy privacy constants, opaque [`PrivacyConfig`], asymmetric cross-upstream
//!   decoy harvesting, sticky per-identity cohort ranking, CSPRNG shuffling/jitter, and type-safe
//!   [`AttemptSchedule`] construction.
//! - Zero protobuf response decoding in `nocket-proxy`: single-upstream harvesting drives a
//!   temporary 1-of-1 [`VaneDriver`] so every upstream wire reply is decoded strictly inside
//!   `nocket-core`, and decoy `WalletGetBalance` replies are discarded as raw bytes.
//! - Zero PII in logs, `Display`, or `Debug`: manual redacted `Debug` implementations omit
//!   `session_salt`, pool digests, raw file paths, and raw line contents.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use nocket_core::quorum::UpstreamId;
use nocket_core::reducer::PageCursorId;
use nocket_core::rpc::{
    BalanceSnapshot, BlockDetails, BlockSelector, CoinbaseSplit, Identity, ReadRpc, TxDetails,
    TxDetailsPayload, TxLookup,
};
use nocket_core::{coinbase_v1_first_name, Digest};
use sha2::{Digest as _, Sha256};
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::config::{EndpointUrl, VaneConfig};
use crate::driver::{DriverError, VaneDriver};
use crate::fs_io::{read_bounded_regular_file, FileReadError};
use crate::transport::encode_read_rpc_request;

/// Default decoy count per `WalletGetBalance` call (`4`-anonymity on `nocket serve`).
pub const DEFAULT_PRIVACY_DECOYS: usize = 3;
/// Maximum permitted decoy count per `WalletGetBalance` call.
pub const MAX_PRIVACY_DECOYS: usize = 15;
/// Default maximum CSPRNG-uniform per-slot jitter delay (milliseconds).
pub const DEFAULT_PRIVACY_JITTER_MS: u64 = 150;
/// Maximum permitted CSPRNG-uniform per-slot jitter delay (milliseconds).
pub const MAX_PRIVACY_JITTER_MS: u64 = 2_000;

/// Maximum static `--decoy-pool` file size (64 KiB).
pub const MAX_DECOY_POOL_FILE_BYTES: usize = 64 * 1024;
/// Maximum unique digests accepted in a static `--decoy-pool` file.
pub const MAX_STATIC_DECOY_POOL_SIZE: usize = 1_024;
/// Hard cap on live digests harvested from any single upstream.
pub const MAX_HARVESTED_PER_UPSTREAM: usize = 64;
/// Target minimum live digests harvested per upstream (when chain/timeout supply allows).
pub const TARGET_MIN_HARVESTED_LIVE: usize = 32;
/// Maximum distinct real identities cached per upstream for disjoint sticky cohort allocation.
pub const MAX_CACHED_IDENTITY_COHORTS: usize = 1_024;
/// Maximum distinct v1 output digests extracted from any single block during harvesting.
pub const MAX_HARVESTED_PER_BLOCK: usize = 8;

/// Mainnet v1 harvest height floor (matching `docs/filters-v1.md:51`; no Rust constant exists in
/// `nocket-core`/`nocket-pow`/`nocket-proto`). Clamped to `tip_height_j` on short chains.
pub const V1_HARVEST_MIN_HEIGHT: u64 = 40_960;
/// Number of `GetBlocks` pages walked from tip per upstream to discover recent partitioned txs.
pub const HARVEST_RECENT_BLOCK_PAGES: usize = 3;
/// Page size requested per `GetBlocks` page during recent tx discovery.
pub const HARVEST_RECENT_BLOCKS_PER_PAGE: u32 = 100;
/// Maximum total blocks sampled per upstream via `GetBlockDetails` across post-v1 history.
pub const MAX_HARVEST_BLOCKS_PER_UPSTREAM: usize = 32;
/// Maximum transaction fetches per block during harvesting.
pub const MAX_HARVEST_TXS_PER_BLOCK: usize = 4;
/// Maximum cumulative transaction fetches per upstream during harvesting.
pub const MAX_HARVEST_TXS_PER_UPSTREAM: usize = 24;
/// Cap on recent partitioned tx IDs gathered across `GetBlocks` pages before sampling.
pub const RECENT_TX_DISCOVERY_CAP: usize = 24;
/// Maximum source-side liveness probes per upstream during harvesting.
pub const MAX_LIVENESS_PROBES_PER_UPSTREAM: usize = 64;
/// Page item limit used on source-side liveness probes to detect whale multi-page addresses.
pub const LIVENESS_PROBE_LIMIT: u32 = 64;
/// Per-probe timeout during harvesting so whale addresses that stall slow upstreams are skipped.
pub const LIVENESS_PROBE_TIMEOUT: Duration = Duration::from_secs(10);
/// Bounded per-upstream concurrency for block/tx fetches during harvesting.
pub const HARVEST_CONCURRENCY: usize = 4;
/// Initial unpaced liveness probe burst per upstream.
pub const HARVEST_PROBE_INITIAL_BURST: usize = 8;
/// Minimum wall-clock interval per liveness probe after the initial burst (zero extra sleep
/// when an upstream RPC itself takes longer than this interval; skipped after the final probe).
pub const HARVEST_PROBE_MIN_INTERVAL: Duration = Duration::from_millis(750);
/// Maximum wall-clock duration allowed for one upstream's harvest task.
pub const HARVEST_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(55);
/// Maximum cumulative wall-clock duration allowed for one full harvest round.
pub const HARVEST_TOTAL_TIMEOUT: Duration = Duration::from_secs(60);
/// Minimum cold-start wait budget for `ensure_ready` (clamped to `HARVEST_TOTAL_TIMEOUT`).
pub const HARVEST_MIN_WAIT_TIMEOUT: Duration = Duration::from_secs(30);
/// Minimum cooldown after a failed harvest round before retrying.
pub const HARVEST_RETRY_COOLDOWN: Duration = Duration::from_secs(5);
/// Maximum concurrent `wallet_get_balance` callers allowed to wait on an in-flight harvest.
pub const MAX_CONCURRENT_HARVEST_WAITERS: usize = 32;

const COHORT_DOMAIN: &[u8] = b"nocket.proxy.decoy-cohort.v1";
const HEIGHT_PARTITION_DOMAIN: &[u8] = b"nocket.proxy.height-partition.v1";
const SMALL_CHAIN_ENUMERATION_SPAN: u64 = 1_024;

/// Crate-internal entropy failure (never panics; fails closed to `PrivacyRuntimeError`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct EntropyError;

/// Crate-internal CSPRNG abstraction over `getrandom::fill` (never exported publicly).
pub(crate) trait RngSource: Send + Sync {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), EntropyError>;
}

/// Production OS CSPRNG backed strictly by `getrandom::fill`.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct OsRng;

impl RngSource for OsRng {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), EntropyError> {
        getrandom::fill(dest).map_err(|_| EntropyError)
    }
}

fn next_u64(rng: &dyn RngSource) -> Result<u64, EntropyError> {
    let mut buf = [0u8; 8];
    rng.fill_bytes(&mut buf)?;
    Ok(u64::from_le_bytes(buf))
}

/// Unbiased rejection-sampled uniform integer in `0..bound` (`bound <= 1 => 0`).
pub(crate) fn uniform_below(rng: &dyn RngSource, bound: u64) -> Result<u64, EntropyError> {
    if bound <= 1 {
        return Ok(0);
    }
    let threshold = bound.wrapping_neg() % bound;
    loop {
        let raw = next_u64(rng)?;
        if raw >= threshold {
            return Ok(raw % bound);
        }
    }
}

fn fisher_yates_shuffle<T>(rng: &dyn RngSource, items: &mut [T]) -> Result<(), EntropyError> {
    let len = items.len();
    for i in (1..len).rev() {
        let j = uniform_below(rng, (i + 1) as u64)? as usize;
        items.swap(i, j);
    }
    Ok(())
}

/// Closed, strictly redacted error enum for privacy configuration and static decoy pool loading.
///
/// Never echoes raw file paths, line text, or digests.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PrivacyConfigError {
    EmptyUpstreams,
    DecoyCountOutOfRange,
    JitterOutOfRange,
    DecoyPoolRequiresPrivacy,
    JitterRequiresPrivacy,
    AsymmetricRequiresTwoUpstreams,
    StaticPoolTooLarge,
    InsufficientDecoyPool { required: usize, observed: usize },
    UpstreamCountMismatch { expected: usize, observed: usize },
    PoolFileRead(FileReadError),
    InvalidPoolFileUtf8,
    InvalidPoolFileDigest { line: usize },
    EntropyUnavailable,
}

impl fmt::Display for PrivacyConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyUpstreams => write!(f, "privacy mode requires at least one upstream"),
            Self::DecoyCountOutOfRange => write!(
                f,
                "--privacy-decoys must be between 0 and {MAX_PRIVACY_DECOYS}"
            ),
            Self::JitterOutOfRange => write!(
                f,
                "--privacy-jitter-ms must be between 0 and {MAX_PRIVACY_JITTER_MS}"
            ),
            Self::DecoyPoolRequiresPrivacy => {
                write!(f, "--decoy-pool cannot be used when --privacy-decoys is 0")
            }
            Self::JitterRequiresPrivacy => write!(
                f,
                "--privacy-jitter-ms > 0 cannot be used when --privacy-decoys is 0"
            ),
            Self::AsymmetricRequiresTwoUpstreams => write!(
                f,
                "asymmetric privacy mode requires at least 2 independent upstreams (or supply --decoy-pool / pass --privacy-decoys 0)"
            ),
            Self::StaticPoolTooLarge => write!(
                f,
                "decoy pool exceeds maximum of {MAX_STATIC_DECOY_POOL_SIZE} unique digests"
            ),
            Self::InsufficientDecoyPool { required, observed } => write!(
                f,
                "decoy pool contains {observed} unique digest(s); at least {required} required (decoy_count + 1)"
            ),
            Self::UpstreamCountMismatch { expected, observed } => write!(
                f,
                "privacy configuration upstream count ({expected}) does not match driver upstream count ({observed})"
            ),
            Self::PoolFileRead(err) => write!(f, "failed to read decoy pool file: {err}"),
            Self::InvalidPoolFileUtf8 => write!(f, "decoy pool file is not valid UTF-8"),
            Self::InvalidPoolFileDigest { line } => {
                write!(f, "invalid base58 v1 first-name digest on line {line} of decoy pool file")
            }
            Self::EntropyUnavailable => {
                write!(f, "OS cryptographic entropy unavailable for privacy session initialization")
            }
        }
    }
}

impl std::error::Error for PrivacyConfigError {}

/// Closed, strictly redacted runtime error enum for privacy cover planning and execution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrivacyRuntimeError {
    PoolUnavailable,
    WaiterLimitReached,
    EntropyUnavailable,
}

impl fmt::Display for PrivacyRuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PoolUnavailable => write!(f, "privacy decoy pool unavailable"),
            Self::WaiterLimitReached => write!(f, "privacy harvest waiter limit reached"),
            Self::EntropyUnavailable => write!(f, "OS cryptographic entropy unavailable"),
        }
    }
}

impl std::error::Error for PrivacyRuntimeError {}

/// Combined error returned by [`PrivacyCoordinator::execute_covered_balance`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CoveredBalanceError {
    Privacy(PrivacyRuntimeError),
    Driver(DriverError),
}

#[derive(Clone, Eq, PartialEq)]
enum DecoyPoolSourceInner {
    AsymmetricCrossUpstream,
    StaticPool(Vec<Digest>),
}

impl fmt::Debug for DecoyPoolSourceInner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AsymmetricCrossUpstream => write!(f, "AsymmetricCrossUpstream"),
            Self::StaticPool(pool) => f
                .debug_struct("StaticPool")
                .field("len", &pool.len())
                .finish(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum PrivacyConfigInner {
    Disabled,
    StickyCohorts {
        upstream_count: usize,
        decoy_count: usize,
        max_jitter: Duration,
        source: DecoyPoolSourceInner,
    },
}

/// Opaque, validated privacy configuration for [`crate::server::VerifyingProxyServer`].
///
/// Constructible strictly through [`Self::disabled`] or [`Self::new`] ("parse, don't validate").
/// Manual redacted `Debug` never prints decoy digests.
#[derive(Clone, Eq, PartialEq)]
pub struct PrivacyConfig(PrivacyConfigInner);

impl fmt::Debug for PrivacyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PrivacyConfig").field(&self.0).finish()
    }
}

impl PrivacyConfig {
    /// Disable privacy cover completely (passthrough verifying proxy).
    pub const fn disabled() -> Self {
        Self(PrivacyConfigInner::Disabled)
    }

    /// Construct a validated privacy configuration, failing closed on any policy violation.
    pub fn new(
        decoy_count: usize,
        max_jitter_ms: Option<u64>,
        static_pool: Option<Vec<Digest>>,
        upstream_count: usize,
    ) -> Result<Self, PrivacyConfigError> {
        if decoy_count == 0 {
            if static_pool.is_some() {
                return Err(PrivacyConfigError::DecoyPoolRequiresPrivacy);
            }
            if matches!(max_jitter_ms, Some(ms) if ms > 0) {
                return Err(PrivacyConfigError::JitterRequiresPrivacy);
            }
            return Ok(Self::disabled());
        }

        if upstream_count == 0 {
            return Err(PrivacyConfigError::EmptyUpstreams);
        }
        if decoy_count > MAX_PRIVACY_DECOYS {
            return Err(PrivacyConfigError::DecoyCountOutOfRange);
        }

        let jitter_ms = max_jitter_ms.unwrap_or(DEFAULT_PRIVACY_JITTER_MS);
        if jitter_ms > MAX_PRIVACY_JITTER_MS {
            return Err(PrivacyConfigError::JitterOutOfRange);
        }

        let source = match static_pool {
            None => {
                if upstream_count < 2 {
                    return Err(PrivacyConfigError::AsymmetricRequiresTwoUpstreams);
                }
                DecoyPoolSourceInner::AsymmetricCrossUpstream
            }
            Some(raw) => {
                let unique: BTreeSet<Digest> = raw.into_iter().collect();
                if unique.len() > MAX_STATIC_DECOY_POOL_SIZE {
                    return Err(PrivacyConfigError::StaticPoolTooLarge);
                }
                let required = decoy_count.saturating_add(1);
                if unique.len() < required {
                    return Err(PrivacyConfigError::InsufficientDecoyPool {
                        required,
                        observed: unique.len(),
                    });
                }
                DecoyPoolSourceInner::StaticPool(unique.into_iter().collect())
            }
        };

        Ok(Self(PrivacyConfigInner::StickyCohorts {
            upstream_count,
            decoy_count,
            max_jitter: Duration::from_millis(jitter_ms),
            source,
        }))
    }

    pub const fn is_disabled(&self) -> bool {
        matches!(self.0, PrivacyConfigInner::Disabled)
    }

    pub const fn expected_upstream_count(&self) -> Option<usize> {
        match self.0 {
            PrivacyConfigInner::Disabled => None,
            PrivacyConfigInner::StickyCohorts { upstream_count, .. } => Some(upstream_count),
        }
    }

    /// Safe redacted human-readable summary for CLI startup output (zero digests/salt).
    pub fn summary(&self) -> String {
        match &self.0 {
            PrivacyConfigInner::Disabled => String::from("disabled"),
            PrivacyConfigInner::StickyCohorts {
                decoy_count,
                max_jitter,
                source,
                ..
            } => {
                let src = match source {
                    DecoyPoolSourceInner::AsymmetricCrossUpstream => "asymmetric".to_owned(),
                    DecoyPoolSourceInner::StaticPool(pool) => {
                        format!("static({} digests)", pool.len())
                    }
                };
                format!(
                    "sticky-cohorts (decoys={decoy_count}, jitter<={}ms, source={src})",
                    max_jitter.as_millis()
                )
            }
        }
    }
}

/// Strictly parse a static `--decoy-pool` file (bounded regular file, UTF-8, full-line `#` comments,
/// strict `Digest::from_base58` per line; redacted errors never echo line text or paths).
pub fn load_static_decoy_pool(path: &Path) -> Result<Vec<Digest>, PrivacyConfigError> {
    let bytes = read_bounded_regular_file(path, MAX_DECOY_POOL_FILE_BYTES)
        .map_err(PrivacyConfigError::PoolFileRead)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| PrivacyConfigError::InvalidPoolFileUtf8)?;
    let mut unique = BTreeSet::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let digest = Digest::from_base58(trimmed)
            .map_err(|_| PrivacyConfigError::InvalidPoolFileDigest { line: idx + 1 })?;
        unique.insert(digest);
        if unique.len() > MAX_STATIC_DECOY_POOL_SIZE {
            return Err(PrivacyConfigError::StaticPoolTooLarge);
        }
    }
    Ok(unique.into_iter().collect())
}

/// Single decoy wire request paired with its CSPRNG-uniform pre-dispatch delay.
#[derive(Clone, Eq, PartialEq)]
pub struct DecoySlot {
    delay: Duration,
    req_bytes: Vec<u8>,
}

impl fmt::Debug for DecoySlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecoySlot")
            .field("delay_ms", &self.delay.as_millis())
            .field("req_len", &self.req_bytes.len())
            .finish()
    }
}

impl DecoySlot {
    pub const fn delay(&self) -> Duration {
        self.delay
    }

    pub fn req_bytes(&self) -> &[u8] {
        &self.req_bytes
    }
}

/// Per-upstream attempt slot sequence structurally guaranteeing exactly ONE real slot surrounded
/// by `before_real.len() + after_real.len() == decoy_count` decoys.
///
/// All fields are strictly private; constructible exclusively via
/// [`PrivacyCoordinator::build_attempt_schedule`].
#[derive(Clone, Eq, PartialEq)]
pub struct UpstreamAttemptSlots {
    before_real: Vec<DecoySlot>,
    real_delay: Duration,
    after_real: Vec<DecoySlot>,
}

impl fmt::Debug for UpstreamAttemptSlots {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpstreamAttemptSlots")
            .field("decoys", &(self.before_real.len() + self.after_real.len()))
            .finish()
    }
}

impl UpstreamAttemptSlots {
    pub fn before_real(&self) -> &[DecoySlot] {
        &self.before_real
    }

    pub const fn real_delay(&self) -> Duration {
        self.real_delay
    }

    pub fn after_real(&self) -> &[DecoySlot] {
        &self.after_real
    }
}

/// Opaque validated per-attempt decoy schedule keyed strictly by [`UpstreamId`].
#[derive(Clone, Eq, PartialEq)]
pub struct AttemptSchedule {
    slots: BTreeMap<UpstreamId, UpstreamAttemptSlots>,
}

impl fmt::Debug for AttemptSchedule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttemptSchedule")
            .field("upstreams", &self.slots.len())
            .finish()
    }
}

impl AttemptSchedule {
    /// Single pre-`StartQuery` gate confirming exact `UpstreamId` key-set equality.
    pub fn matches_upstream_ids(&self, expected: &[UpstreamId]) -> bool {
        self.slots.len() == expected.len() && expected.iter().all(|id| self.slots.contains_key(id))
    }

    pub fn get(&self, upstream: UpstreamId) -> Option<&UpstreamAttemptSlots> {
        self.slots.get(&upstream)
    }
}

/// Validated sticky cohorts keyed by `UpstreamId` (`0..N`), each containing `decoy_count` distinct
/// digests excluding `real`.
#[derive(Clone, Eq, PartialEq)]
pub struct CoveredCohorts {
    cohorts: BTreeMap<UpstreamId, Vec<Digest>>,
}

impl fmt::Debug for CoveredCohorts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoveredCohorts")
            .field("upstreams", &self.cohorts.len())
            .finish()
    }
}

/// Closed two-variant cover plan returned on active `WalletGetBalance` calls.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BalanceCoverPlan {
    Covered(CoveredCohorts),
    Unavailable(PrivacyRuntimeError),
}

/// Deterministically rank `pool \ {real}` by domain-separated SHA-256 and select `decoy_count`
/// sticky decoys for `(session_salt, upstream, real)`.
pub fn select_sticky_cohort(
    session_salt: &[u8; 32],
    upstream: UpstreamId,
    real: Digest,
    pool: &[Digest],
    decoy_count: usize,
) -> Option<Vec<Digest>> {
    if decoy_count == 0 {
        return Some(Vec::new());
    }
    let real_bytes = real.to_le_bytes();
    let up_bytes = upstream.0.to_le_bytes();
    let mut ranked: Vec<([u8; 32], Digest)> = Vec::with_capacity(pool.len());
    let mut seen = BTreeSet::new();
    for &candidate in pool {
        if candidate == real || !seen.insert(candidate) {
            continue;
        }
        let mut hasher = Sha256::new();
        hasher.update(COHORT_DOMAIN);
        hasher.update(session_salt);
        hasher.update(up_bytes);
        hasher.update(real_bytes);
        hasher.update(candidate.to_le_bytes());
        let rank: [u8; 32] = hasher.finalize().into();
        ranked.push((rank, candidate));
    }
    if ranked.len() < decoy_count {
        return None;
    }
    ranked.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    Some(
        ranked
            .into_iter()
            .take(decoy_count)
            .map(|(_, d)| d)
            .collect(),
    )
}

/// Single-owner per-session keyed pseudorandom partition mapping each block height `h` to a
/// unique owner upstream index in `0..upstream_count`.
///
/// Disjoint across all `N` upstreams with zero public `h % N` congruence. Total and panic-free
/// (`upstream_count <= 1 => 0`).
pub(crate) fn height_partition_owner(
    session_salt: &[u8; 32],
    height: u64,
    upstream_count: usize,
) -> usize {
    if upstream_count <= 1 {
        return 0;
    }
    let mut hasher = Sha256::new();
    hasher.update(HEIGHT_PARTITION_DOMAIN);
    hasher.update(session_salt);
    hasher.update(height.to_le_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    let word = u64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    (word % (upstream_count as u64)) as usize
}

/// Uniformly sample up to `MAX_HARVEST_BLOCKS_PER_UPSTREAM` distinct heights in `[min_h, tip_height]`
/// owned by `upstream_index` under `height_partition_owner(session_salt, h, upstream_count)`.
///
/// Zero forced tip-pinning and strictly bounded on short chains (exact enumeration for spans
/// `<= SMALL_CHAIN_ENUMERATION_SPAN`, bounded uniform sampling for mainnet-scale spans).
pub(crate) fn sample_partitioned_heights(
    rng: &dyn RngSource,
    session_salt: &[u8; 32],
    upstream_index: usize,
    upstream_count: usize,
    min_h: u64,
    tip_height: u64,
) -> Result<Vec<u64>, EntropyError> {
    if upstream_count == 0 || upstream_index >= upstream_count || min_h > tip_height {
        return Ok(Vec::new());
    }
    let span = tip_height.saturating_sub(min_h).saturating_add(1);
    if span <= SMALL_CHAIN_ENUMERATION_SPAN {
        let mut owned: Vec<u64> = (min_h..=tip_height)
            .filter(|&h| height_partition_owner(session_salt, h, upstream_count) == upstream_index)
            .collect();
        fisher_yates_shuffle(rng, &mut owned)?;
        owned.truncate(MAX_HARVEST_BLOCKS_PER_UPSTREAM);
        owned.sort_unstable();
        return Ok(owned);
    }

    let max_draws = MAX_HARVEST_BLOCKS_PER_UPSTREAM
        .saturating_mul(upstream_count)
        .saturating_mul(8);
    let mut chosen = BTreeSet::new();
    for _ in 0..max_draws {
        if chosen.len() >= MAX_HARVEST_BLOCKS_PER_UPSTREAM {
            break;
        }
        let off = uniform_below(rng, span)?;
        let Some(h) = min_h.checked_add(off) else {
            continue;
        };
        if height_partition_owner(session_salt, h, upstream_count) == upstream_index {
            chosen.insert(h);
        }
    }
    Ok(chosen.into_iter().collect())
}

/// Extract newly created v1 coinbase `first_name`s (capped at `limit`).
fn extract_v1_coinbase_first_names(details: &BlockDetails, limit: usize) -> BTreeSet<Digest> {
    let mut out = BTreeSet::new();
    if let CoinbaseSplit::V1(entries) = &details.coinbase {
        for &(lock_hash, _) in entries {
            if out.len() >= limit {
                break;
            }
            if let Ok(first_name) = coinbase_v1_first_name(lock_hash) {
                out.insert(first_name);
            }
        }
    }
    out
}

/// Extract newly created v1 transaction output `first_name`s (`TxDetailsPayload::V1` outputs only,
/// never spent `tx.inputs`, capped at `limit`).
fn extract_v1_tx_output_first_names(txs: &[TxDetails], limit: usize) -> BTreeSet<Digest> {
    let mut out = BTreeSet::new();
    for tx in txs {
        if out.len() >= limit {
            break;
        }
        if !matches!(tx.payload, TxDetailsPayload::V1 { .. }) {
            continue;
        }
        for output in &tx.outputs {
            if out.len() >= limit {
                break;
            }
            out.insert(output.target_digest);
        }
    }
    out
}

/// Run an iterator of items through a bounded-concurrency [`JoinSet`] until drained or `deadline`.
async fn run_bounded_until_deadline<I, T, F, Fut>(
    items: I,
    concurrency: usize,
    deadline: Instant,
    mut spawn_fn: F,
    mut on_output: impl FnMut(T),
) where
    I: IntoIterator,
    T: Send + 'static,
    F: FnMut(I::Item) -> Fut,
    Fut: Future<Output = T> + Send + 'static,
{
    let mut iter = items.into_iter();
    let mut set: JoinSet<T> = JoinSet::new();
    for _ in 0..concurrency.max(1) {
        if let Some(item) = iter.next() {
            set.spawn(spawn_fn(item));
        }
    }
    loop {
        let joined = match tokio::time::timeout_at(deadline, set.join_next()).await {
            Ok(Some(res)) => res,
            Ok(None) => break,
            Err(_) => {
                set.abort_all();
                break;
            }
        };
        if let Ok(output) = joined {
            on_output(output);
        }
        if let Some(item) = iter.next() {
            set.spawn(spawn_fn(item));
        }
    }
}

/// CSPRNG-shuffle `candidates` and append unseen digests into `probe_list` (capped at
/// `MAX_LIVENESS_PROBES_PER_UPSTREAM`).
fn push_shuffled_tier(
    probe_list: &mut Vec<Digest>,
    inserted: &mut BTreeSet<Digest>,
    rng: &dyn RngSource,
    mut candidates: Vec<Digest>,
    max_take: usize,
) -> Result<(), EntropyError> {
    if candidates.is_empty()
        || max_take == 0
        || probe_list.len() >= MAX_LIVENESS_PROBES_PER_UPSTREAM
    {
        return Ok(());
    }
    fisher_yates_shuffle(rng, &mut candidates)?;
    let mut added = 0usize;
    for digest in candidates {
        if added >= max_take || probe_list.len() >= MAX_LIVENESS_PROBES_PER_UPSTREAM {
            break;
        }
        if inserted.insert(digest) {
            probe_list.push(digest);
            added += 1;
        }
    }
    Ok(())
}

/// Immutable per-upstream decoy pools ready for cohort selection.
struct ReadyPools {
    per_upstream: BTreeMap<UpstreamId, Vec<Digest>>,
}

#[derive(Clone)]
enum HarvestOutcome {
    Pending,
    Ready(Arc<ReadyPools>),
    Failed,
}

enum HarvestPhase {
    Idle,
    InFlight(watch::Receiver<HarvestOutcome>),
    Ready(Arc<ReadyPools>),
}

struct HarvestState {
    phase: HarvestPhase,
    last_attempt_at: Option<Instant>,
}

/// Drop guard guaranteeing a detached harvest task never leaves `HarvestPhase::InFlight` wedged
/// and stamps `last_attempt_at` on failure so `HARVEST_RETRY_COOLDOWN` enforces a full post-failure
/// delay (`SEC-V2-02`).
struct InFlightResetGuard {
    state: Arc<Mutex<HarvestState>>,
    tx: Option<watch::Sender<HarvestOutcome>>,
    disarmed: bool,
}

impl InFlightResetGuard {
    fn new(state: Arc<Mutex<HarvestState>>, tx: watch::Sender<HarvestOutcome>) -> Self {
        Self {
            state,
            tx: Some(tx),
            disarmed: false,
        }
    }

    fn publish_ready(mut self, pools: Arc<ReadyPools>) {
        self.disarmed = true;
        {
            let mut guard = lock_harvest(&self.state);
            guard.phase = HarvestPhase::Ready(Arc::clone(&pools));
            guard.last_attempt_at = None;
        }
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(HarvestOutcome::Ready(pools));
        }
    }
}

impl Drop for InFlightResetGuard {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        {
            let mut guard = lock_harvest(&self.state);
            if matches!(guard.phase, HarvestPhase::InFlight(_)) {
                guard.phase = HarvestPhase::Idle;
                guard.last_attempt_at = Some(Instant::now());
            }
        }
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(HarvestOutcome::Failed);
        }
    }
}

fn lock_harvest(state: &Mutex<HarvestState>) -> MutexGuard<'_, HarvestState> {
    match state.lock() {
        Ok(guard) => guard,
        Err(_) => std::process::abort(),
    }
}

struct UpstreamHarvestResult {
    upstream_index: usize,
    preferred_live: Vec<Digest>,
    fallback_live: Vec<Digest>,
    all_seen: BTreeSet<Digest>,
}

struct HarvestUpstreamTask {
    upstream_index: usize,
    upstream_count: usize,
    endpoint: EndpointUrl,
    connect_timeout: Duration,
    rpc_timeout: Duration,
    decoy_count: usize,
    session_salt: [u8; 32],
    deadline: Instant,
    rng: Arc<dyn RngSource>,
}

async fn harvest_single_upstream(task: HarvestUpstreamTask) -> UpstreamHarvestResult {
    let HarvestUpstreamTask {
        upstream_index,
        upstream_count,
        endpoint,
        connect_timeout,
        rpc_timeout,
        decoy_count,
        session_salt,
        deadline,
        rng,
    } = task;
    let empty = UpstreamHarvestResult {
        upstream_index,
        preferred_live: Vec::new(),
        fallback_live: Vec::new(),
        all_seen: BTreeSet::new(),
    };
    if upstream_count == 0 || upstream_index >= upstream_count {
        return empty;
    }

    let raw_ep = vec![endpoint.canonical_uri()];
    let Ok(cfg) = VaneConfig::new(&raw_ep, Some(1), 0, connect_timeout, rpc_timeout, 0) else {
        return empty;
    };
    let Ok(harvester) = VaneDriver::new(cfg, 1) else {
        return empty;
    };
    let harvester = Arc::new(harvester);

    // Phase 1: Walk up to `HARVEST_RECENT_BLOCK_PAGES` `GetBlocks` pages to determine `tip_height`
    // and discover recent transaction IDs strictly in this upstream's keyed height partition.
    let mut tip_height = 0u64;
    let mut min_h = 0u64;
    let mut recent_tx_ids: BTreeSet<Digest> = BTreeSet::new();
    let mut cursor = None;
    for page_idx in 0..HARVEST_RECENT_BLOCK_PAGES {
        let Ok(Ok((page_qv, next_cursor))) = tokio::time::timeout_at(
            deadline,
            harvester.blocks_page(HARVEST_RECENT_BLOCKS_PER_PAGE, 0, cursor),
        )
        .await
        else {
            if page_idx == 0 {
                return empty;
            }
            break;
        };
        if page_idx == 0 {
            tip_height = page_qv.value.current_height;
            min_h = if tip_height >= V1_HARVEST_MIN_HEIGHT {
                V1_HARVEST_MIN_HEIGHT
            } else {
                0
            };
        }
        for summary in &page_qv.value.blocks {
            if summary.height >= min_h
                && height_partition_owner(&session_salt, summary.height, upstream_count)
                    == upstream_index
            {
                for &tx_id in summary.tx_ids.iter().take(MAX_HARVEST_TXS_PER_BLOCK) {
                    recent_tx_ids.insert(tx_id);
                }
            }
        }
        if recent_tx_ids.len() >= RECENT_TX_DISCOVERY_CAP {
            break;
        }
        match next_cursor {
            Some(c) => cursor = Some(c),
            None => break,
        }
    }

    // Phase 2: Uniformly sample up to `MAX_HARVEST_BLOCKS_PER_UPSTREAM` post-v1 blocks strictly in
    // this upstream's keyed height partition (zero forced tip-pinning, zero `h % N` congruence).
    let Ok(mut heights) = sample_partitioned_heights(
        rng.as_ref(),
        &session_salt,
        upstream_index,
        upstream_count,
        min_h,
        tip_height,
    ) else {
        return empty;
    };
    if heights.is_empty() && recent_tx_ids.is_empty() {
        return empty;
    }
    if fisher_yates_shuffle(rng.as_ref(), &mut heights).is_err() {
        return empty;
    }

    let mut all_seen = BTreeSet::new();
    let mut recent_tx_counts: BTreeMap<Digest, usize> = BTreeMap::new();
    let mut hist_tx_candidates = BTreeSet::new();
    let mut coinbase_counts: BTreeMap<Digest, usize> = BTreeMap::new();
    let mut hist_tx_ids: BTreeSet<Digest> = BTreeSet::new();

    run_bounded_until_deadline(
        heights,
        HARVEST_CONCURRENCY,
        deadline,
        |h| {
            let drv = Arc::clone(&harvester);
            async move {
                drv.block(BlockSelector::Height(h))
                    .await
                    .ok()
                    .map(|qv| qv.value)
            }
        },
        |maybe_details| {
            if let Some(details) = maybe_details {
                for digest in extract_v1_coinbase_first_names(&details, MAX_HARVESTED_PER_BLOCK) {
                    all_seen.insert(digest);
                    *coinbase_counts.entry(digest).or_insert(0) += 1;
                }
                for &tx_id in details.tx_ids.iter().take(MAX_HARVEST_TXS_PER_BLOCK) {
                    hist_tx_ids.insert(tx_id);
                }
            }
        },
    )
    .await;

    // Phase 3: Concurrently fetch up to `MAX_HARVEST_TXS_PER_UPSTREAM` transactions mixing
    // historical and recent residue-class txs for UTXO age diversity, extracting v1 outputs via
    // the single `extract_v1_tx_output_first_names` helper.
    let mut hist_vec: Vec<Digest> = hist_tx_ids.into_iter().collect();
    let mut recent_vec: Vec<Digest> = recent_tx_ids
        .into_iter()
        .filter(|id| !hist_vec.contains(id))
        .collect();
    if fisher_yates_shuffle(rng.as_ref(), &mut hist_vec).is_err()
        || fisher_yates_shuffle(rng.as_ref(), &mut recent_vec).is_err()
    {
        return UpstreamHarvestResult {
            upstream_index,
            preferred_live: Vec::new(),
            fallback_live: Vec::new(),
            all_seen,
        };
    }

    let hist_tx_budget = (MAX_HARVEST_TXS_PER_UPSTREAM * 3 / 4).max(1);
    let mut selected_txs: Vec<(Digest, bool)> = Vec::with_capacity(MAX_HARVEST_TXS_PER_UPSTREAM);
    selected_txs.extend(
        hist_vec
            .iter()
            .copied()
            .take(hist_tx_budget)
            .map(|id| (id, false)),
    );
    let rem_recent = MAX_HARVEST_TXS_PER_UPSTREAM.saturating_sub(selected_txs.len());
    selected_txs.extend(
        recent_vec
            .iter()
            .copied()
            .take(rem_recent)
            .map(|id| (id, true)),
    );
    if selected_txs.len() < MAX_HARVEST_TXS_PER_UPSTREAM {
        let rem_hist = MAX_HARVEST_TXS_PER_UPSTREAM.saturating_sub(selected_txs.len());
        selected_txs.extend(
            hist_vec
                .iter()
                .copied()
                .skip(hist_tx_budget)
                .take(rem_hist)
                .map(|id| (id, false)),
        );
    }

    run_bounded_until_deadline(
        selected_txs,
        HARVEST_CONCURRENCY,
        deadline,
        |(tid, is_recent)| {
            let drv = Arc::clone(&harvester);
            async move {
                let td = match drv.tx(tid).await.ok().map(|qv| qv.value) {
                    Some(TxLookup::Confirmed(td)) => Some(td),
                    _ => None,
                };
                (is_recent, td)
            }
        },
        |(is_recent, maybe_tx)| {
            if let Some(tx_details) = maybe_tx {
                for digest in
                    extract_v1_tx_output_first_names(&[tx_details], MAX_HARVESTED_PER_BLOCK)
                {
                    all_seen.insert(digest);
                    if is_recent {
                        *recent_tx_counts.entry(digest).or_insert(0) += 1;
                    } else {
                        hist_tx_candidates.insert(digest);
                    }
                }
            }
        },
    )
    .await;

    if all_seen.is_empty() {
        return empty;
    }

    // Phase 4: Historical-first probe queue capping Phase 1 recent-window live outputs to `<= 20%`
    // of `target_live` (`recent_live_cap`) so recent tip activity cannot crowd out uniform
    // historical UTXOs or allow an active peer to predict decoys from `[T_start - 300, T_start]`.
    let target_live = decoy_count
        .saturating_mul(8)
        .clamp(TARGET_MIN_HARVESTED_LIVE, MAX_HARVESTED_PER_UPSTREAM);
    let recent_live_cap = (target_live / 5).max(2);
    let hist_all: Vec<Digest> = hist_tx_candidates.iter().copied().collect();
    let recent_unique: Vec<Digest> = recent_tx_counts
        .iter()
        .filter(|&(_, &cnt)| cnt == 1)
        .map(|(&d, _)| d)
        .collect();
    let recent_recurring: Vec<Digest> = recent_tx_counts
        .iter()
        .filter(|&(_, &cnt)| cnt > 1)
        .map(|(&d, _)| d)
        .collect();
    let unique_cb: Vec<Digest> = coinbase_counts
        .iter()
        .filter(|&(_, &cnt)| cnt == 1)
        .map(|(&d, _)| d)
        .collect();
    let recurring_cb: Vec<Digest> = coinbase_counts
        .iter()
        .filter(|&(_, &cnt)| cnt > 1)
        .map(|(&d, _)| d)
        .collect();

    let mut probe_list = Vec::with_capacity(all_seen.len().min(MAX_LIVENESS_PROBES_PER_UPSTREAM));
    let mut inserted = BTreeSet::new();
    let mut tier1_mix = Vec::new();
    if push_shuffled_tier(
        &mut tier1_mix,
        &mut inserted,
        rng.as_ref(),
        hist_all,
        MAX_LIVENESS_PROBES_PER_UPSTREAM,
    )
    .is_err()
        || push_shuffled_tier(
            &mut tier1_mix,
            &mut inserted,
            rng.as_ref(),
            recent_unique.clone(),
            recent_live_cap.saturating_mul(2),
        )
        .is_err()
        || fisher_yates_shuffle(rng.as_ref(), &mut tier1_mix).is_err()
    {
        return UpstreamHarvestResult {
            upstream_index,
            preferred_live: Vec::new(),
            fallback_live: Vec::new(),
            all_seen,
        };
    }
    probe_list.extend(tier1_mix);

    for tier in [unique_cb, recurring_cb, recent_unique, recent_recurring] {
        if push_shuffled_tier(
            &mut probe_list,
            &mut inserted,
            rng.as_ref(),
            tier,
            MAX_LIVENESS_PROBES_PER_UPSTREAM,
        )
        .is_err()
        {
            return UpstreamHarvestResult {
                upstream_index,
                preferred_live: Vec::new(),
                fallback_live: Vec::new(),
                all_seen,
            };
        }
    }

    let mut preferred: Vec<Digest> = Vec::new();
    let mut fallback_live: Vec<Digest> = Vec::new();
    let mut deferred_recent: Vec<Digest> = Vec::new();
    let mut recent_live_accepted = 0usize;
    let mut probes_sent = 0usize;
    let probe_timeout = LIVENESS_PROBE_TIMEOUT.min(rpc_timeout);

    let tagged_probes: Vec<(Digest, bool)> = probe_list
        .into_iter()
        .map(|c| {
            let is_recent_only = recent_tx_counts.contains_key(&c)
                && !hist_tx_candidates.contains(&c)
                && !coinbase_counts.contains_key(&c);
            (c, is_recent_only)
        })
        .collect();
    let mut remaining_non_recent = tagged_probes.iter().filter(|(_, r)| !*r).count();

    #[allow(clippy::too_many_arguments)]
    async fn probe_and_pace_candidate(
        harvester: &VaneDriver,
        c: Digest,
        is_recent_only: bool,
        probe_timeout: Duration,
        deadline: Instant,
        target_live: usize,
        has_more: bool,
        probes_sent: &mut usize,
        preferred: &mut Vec<Digest>,
        fallback_live: &mut Vec<Digest>,
        recent_live_accepted: &mut usize,
    ) -> bool {
        let probe_start = Instant::now();
        let remaining = deadline.saturating_duration_since(probe_start);
        let this_timeout = probe_timeout.min(remaining);
        if this_timeout.is_zero() {
            return false;
        }
        *probes_sent += 1;
        if let Ok(Ok((qv, next_cursor))) = tokio::time::timeout(
            this_timeout,
            harvester.balance_page(Identity::FirstName(c), LIVENESS_PROBE_LIMIT, 0, None),
        )
        .await
        {
            if !qv.value.notes.is_empty() {
                if next_cursor.is_none() {
                    preferred.push(c);
                    if is_recent_only {
                        *recent_live_accepted += 1;
                    }
                } else {
                    fallback_live.push(c);
                }
            }
        }
        if *probes_sent >= HARVEST_PROBE_INITIAL_BURST && preferred.len() < target_live && has_more
        {
            let elapsed = probe_start.elapsed();
            if let Some(wait) = HARVEST_PROBE_MIN_INTERVAL.checked_sub(elapsed) {
                if tokio::time::timeout_at(deadline, tokio::time::sleep(wait))
                    .await
                    .is_err()
                {
                    return false;
                }
            }
        }
        true
    }

    for (idx, (c, is_recent_only)) in tagged_probes.iter().copied().enumerate() {
        if !is_recent_only {
            remaining_non_recent = remaining_non_recent.saturating_sub(1);
        }
        if preferred.len() >= target_live || Instant::now() >= deadline {
            break;
        }
        if is_recent_only && recent_live_accepted >= recent_live_cap && remaining_non_recent > 0 {
            deferred_recent.push(c);
            continue;
        }
        let has_more = idx + 1 < tagged_probes.len() || !deferred_recent.is_empty();
        if !probe_and_pace_candidate(
            &harvester,
            c,
            is_recent_only,
            probe_timeout,
            deadline,
            target_live,
            has_more,
            &mut probes_sent,
            &mut preferred,
            &mut fallback_live,
            &mut recent_live_accepted,
        )
        .await
        {
            break;
        }
    }

    // If historical + coinbase candidates fell short of `target_live`, backfill from deferred recent.
    let deferred_len = deferred_recent.len();
    for (d_idx, c) in deferred_recent.into_iter().enumerate() {
        if preferred.len() >= target_live || Instant::now() >= deadline {
            break;
        }
        if !probe_and_pace_candidate(
            &harvester,
            c,
            true,
            probe_timeout,
            deadline,
            target_live,
            d_idx + 1 < deferred_len,
            &mut probes_sent,
            &mut preferred,
            &mut fallback_live,
            &mut recent_live_accepted,
        )
        .await
        {
            break;
        }
    }

    let preferred_live: Vec<Digest> = preferred
        .into_iter()
        .take(MAX_HARVESTED_PER_UPSTREAM)
        .collect();
    let fallback_live: Vec<Digest> = fallback_live
        .into_iter()
        .take(MAX_HARVESTED_PER_UPSTREAM)
        .collect();

    UpstreamHarvestResult {
        upstream_index,
        preferred_live,
        fallback_live,
        all_seen,
    }
}

/// Assemble pairwise-asymmetric pools with explicit self-harvest subtraction (`SEC-02`):
/// `pool_for_upstream[i] = sorted( (⋃_{j != i} preferred_live[j]) \ all_seen_from[i] )`,
/// topping up from `fallback_live` ONLY if non-whale candidates are below `decoy_count + 1`.
fn build_asymmetric_pools(
    results: &[UpstreamHarvestResult],
    upstream_count: usize,
    decoy_count: usize,
) -> Option<ReadyPools> {
    let required = decoy_count.saturating_add(1);
    let mut per_upstream = BTreeMap::new();

    for i in 0..upstream_count {
        let self_seen = results
            .iter()
            .find(|r| r.upstream_index == i)
            .map(|r| &r.all_seen);
        let mut union = BTreeSet::new();
        for r in results {
            if r.upstream_index == i {
                continue;
            }
            for &digest in &r.preferred_live {
                if self_seen.is_none_or(|seen| !seen.contains(&digest)) {
                    union.insert(digest);
                }
            }
        }
        if union.len() < required {
            for r in results {
                if r.upstream_index == i {
                    continue;
                }
                for &digest in &r.fallback_live {
                    if self_seen.is_none_or(|seen| !seen.contains(&digest)) {
                        union.insert(digest);
                    }
                }
            }
        }
        if union.len() < required {
            return None;
        }
        per_upstream.insert(UpstreamId(i as u16), union.into_iter().collect());
    }

    Some(ReadyPools { per_upstream })
}

#[derive(Default)]
struct UpstreamCohortState {
    identities: BTreeMap<Digest, Vec<Digest>>,
    claimed: BTreeSet<Digest>,
}

#[derive(Default)]
struct CohortRegistry {
    per_upstream: BTreeMap<UpstreamId, UpstreamCohortState>,
}

impl fmt::Debug for CohortRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let total_identities: usize = self
            .per_upstream
            .values()
            .map(|st| st.identities.len())
            .sum();
        f.debug_struct("CohortRegistry")
            .field("upstreams", &self.per_upstream.len())
            .field("cached_identities", &total_identities)
            .finish()
    }
}

impl CohortRegistry {
    fn resolve_for_upstream(
        &mut self,
        session_salt: &[u8; 32],
        upstream: UpstreamId,
        real: Digest,
        pool: &[Digest],
        decoy_count: usize,
        max_cached_identities: usize,
    ) -> Option<Vec<Digest>> {
        let state = self.per_upstream.entry(upstream).or_default();
        if let Some(existing) = state.identities.get(&real) {
            return Some(existing.clone());
        }

        // Sibling-reuse (Scenario B): if `real` was already chosen as a decoy for an earlier
        // identity `r_prev`, emit the exact same `(decoy_count + 1)`-set `{r_prev, real, ...}`
        // instead of allocating disjoint decoys that would isolate `{real}` via intersection.
        if let Some((&r_prev, prev_decoys)) = state
            .identities
            .iter()
            .find(|(_, decoys)| decoys.contains(&real))
        {
            let mut mirrored = Vec::with_capacity(decoy_count);
            mirrored.push(r_prev);
            for &d in prev_decoys {
                if d != real {
                    mirrored.push(d);
                }
            }
            if state.identities.len() < max_cached_identities {
                state.identities.insert(real, mirrored.clone());
                state.claimed.insert(real);
            }
            return Some(mirrored);
        }

        // Disjoint session-sticky allocation (only while below cap so we never mutate `claimed`
        // without caching the identity, preventing cap-vs-stickiness collapse).
        if state.identities.len() < max_cached_identities {
            let unused: Vec<Digest> = pool
                .iter()
                .copied()
                .filter(|&c| c != real && !state.claimed.contains(&c))
                .collect();
            if unused.len() >= decoy_count {
                let chosen =
                    select_sticky_cohort(session_salt, upstream, real, &unused, decoy_count)?;
                state.claimed.insert(real);
                for &d in &chosen {
                    state.claimed.insert(d);
                }
                state.identities.insert(real, chosen.clone());
                return Some(chosen);
            }
        }

        // Pool-exhaustion / at-cap fallback: exclude previously queried real identities so we
        // preserve Scenario A (sibling-as-decoy exclusion) whenever enough non-real candidates
        // exist, and record the assignment while below `max_cached_identities` so Scenario B
        // (sibling-reuse) and stickiness persist across subsequent polls.
        let non_real: Vec<Digest> = pool
            .iter()
            .copied()
            .filter(|&c| c != real && !state.identities.contains_key(&c))
            .collect();
        let fallback_pool: &[Digest] = if non_real.len() >= decoy_count {
            &non_real
        } else {
            pool
        };
        let chosen =
            select_sticky_cohort(session_salt, upstream, real, fallback_pool, decoy_count)?;
        if state.identities.len() < max_cached_identities {
            state.claimed.insert(real);
            state.identities.insert(real, chosen.clone());
        }
        Some(chosen)
    }
}

fn lock_cohorts(state: &Mutex<CohortRegistry>) -> MutexGuard<'_, CohortRegistry> {
    match state.lock() {
        Ok(guard) => guard,
        Err(_) => std::process::abort(),
    }
}

/// Single-subject privacy coordinator owning `session_salt`, detached harvest state, sticky cohort
/// planning, and per-attempt schedule construction.
pub struct PrivacyCoordinator {
    upstream_ids: Vec<UpstreamId>,
    endpoints: Arc<[EndpointUrl]>,
    connect_timeout: Duration,
    rpc_timeout: Duration,
    decoy_count: usize,
    max_jitter: Duration,
    session_salt: [u8; 32],
    rng: Arc<dyn RngSource>,
    harvest_state: Arc<Mutex<HarvestState>>,
    cohort_cache: Mutex<CohortRegistry>,
    waiter_gate: Arc<Semaphore>,
}

impl fmt::Debug for PrivacyCoordinator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivacyCoordinator")
            .field("upstreams", &self.upstream_ids.len())
            .field("decoy_count", &self.decoy_count)
            .field("max_jitter_ms", &self.max_jitter.as_millis())
            .field("session_salt", &"<redacted>")
            .finish()
    }
}

impl PrivacyCoordinator {
    /// Construct a `PrivacyCoordinator` from a validated active [`PrivacyConfig`] and driver
    /// transport metadata.
    pub fn from_config_for_driver(
        driver: &VaneDriver,
        config: &PrivacyConfig,
    ) -> Result<Option<Self>, PrivacyConfigError> {
        Self::from_config_with_rng(driver, config, Arc::new(OsRng))
    }

    pub(crate) fn from_config_with_rng(
        driver: &VaneDriver,
        config: &PrivacyConfig,
        rng: Arc<dyn RngSource>,
    ) -> Result<Option<Self>, PrivacyConfigError> {
        let PrivacyConfigInner::StickyCohorts {
            upstream_count,
            decoy_count,
            max_jitter,
            source,
        } = &config.0
        else {
            return Ok(None);
        };

        let driver_n = driver.upstream_count();
        if *upstream_count != driver_n {
            return Err(PrivacyConfigError::UpstreamCountMismatch {
                expected: *upstream_count,
                observed: driver_n,
            });
        }

        let mut session_salt = [0u8; 32];
        rng.fill_bytes(&mut session_salt)
            .map_err(|_| PrivacyConfigError::EntropyUnavailable)?;

        let upstream_ids: Vec<UpstreamId> = driver.upstream_ids().to_vec();
        let initial_phase = match source {
            DecoyPoolSourceInner::AsymmetricCrossUpstream => HarvestPhase::Idle,
            DecoyPoolSourceInner::StaticPool(pool) => {
                let mut per_upstream = BTreeMap::new();
                for &up in &upstream_ids {
                    per_upstream.insert(up, pool.clone());
                }
                HarvestPhase::Ready(Arc::new(ReadyPools { per_upstream }))
            }
        };

        Ok(Some(Self {
            upstream_ids,
            endpoints: Arc::from(driver.endpoints().to_vec()),
            connect_timeout: driver.connect_timeout(),
            rpc_timeout: driver.rpc_timeout(),
            decoy_count: *decoy_count,
            max_jitter: *max_jitter,
            session_salt,
            rng,
            harvest_state: Arc::new(Mutex::new(HarvestState {
                phase: initial_phase,
                last_attempt_at: None,
            })),
            cohort_cache: Mutex::new(CohortRegistry::default()),
            waiter_gate: Arc::new(Semaphore::new(MAX_CONCURRENT_HARVEST_WAITERS)),
        }))
    }

    /// Trigger non-blocking background pool warmup if currently idle (safe to call on `nocket serve`
    /// startup; no-op for static pools or already-running/ready harvests).
    pub fn trigger_warmup(&self) {
        let mut guard = lock_harvest(&self.harvest_state);
        if matches!(guard.phase, HarvestPhase::Idle) {
            let _ = self.spawn_detached_harvest_locked(&mut guard);
        }
    }

    fn spawn_detached_harvest_locked(
        &self,
        guard: &mut HarvestState,
    ) -> watch::Receiver<HarvestOutcome> {
        let (tx, rx) = watch::channel(HarvestOutcome::Pending);
        guard.phase = HarvestPhase::InFlight(rx.clone());

        let state = Arc::clone(&self.harvest_state);
        let endpoints = Arc::clone(&self.endpoints);
        let connect_timeout = self.connect_timeout;
        let rpc_timeout = self.rpc_timeout;
        let decoy_count = self.decoy_count;
        let session_salt = self.session_salt;
        let rng = Arc::clone(&self.rng);

        tokio::spawn(async move {
            let reset_guard = InFlightResetGuard::new(state, tx);
            let upstream_count = endpoints.len();

            let harvest_fut = async {
                let mut set: JoinSet<UpstreamHarvestResult> = JoinSet::new();
                for (j, ep) in endpoints.iter().cloned().enumerate() {
                    let rng_j = Arc::clone(&rng);
                    set.spawn(async move {
                        let deadline = Instant::now() + HARVEST_UPSTREAM_TIMEOUT;
                        harvest_single_upstream(HarvestUpstreamTask {
                            upstream_index: j,
                            upstream_count,
                            endpoint: ep,
                            connect_timeout,
                            rpc_timeout,
                            decoy_count,
                            session_salt,
                            deadline,
                            rng: rng_j,
                        })
                        .await
                    });
                }

                let mut results = Vec::with_capacity(upstream_count);
                while let Some(joined) = set.join_next().await {
                    if let Ok(res) = joined {
                        results.push(res);
                    }
                }
                build_asymmetric_pools(&results, upstream_count, decoy_count)
            };

            if let Ok(Some(ready_pools)) =
                tokio::time::timeout(HARVEST_TOTAL_TIMEOUT, harvest_fut).await
            {
                reset_guard.publish_ready(Arc::new(ready_pools));
            }
            // Otherwise `reset_guard` drops, reverting `InFlight -> Idle`, stamping
            // `last_attempt_at = Some(Instant::now())`, and broadcasting `HarvestOutcome::Failed`.
        });

        rx
    }

    async fn ensure_ready(&self) -> Result<Arc<ReadyPools>, PrivacyRuntimeError> {
        // Fast path without taking a harvest-waiter permit when pools are already ready.
        {
            let guard = lock_harvest(&self.harvest_state);
            if let HarvestPhase::Ready(pools) = &guard.phase {
                return Ok(Arc::clone(pools));
            }
        }

        let _waiter_permit: OwnedSemaphorePermit = self
            .waiter_gate
            .clone()
            .try_acquire_owned()
            .map_err(|_| PrivacyRuntimeError::WaiterLimitReached)?;

        let mut rx = {
            let mut guard = lock_harvest(&self.harvest_state);
            match &guard.phase {
                HarvestPhase::Ready(pools) => return Ok(Arc::clone(pools)),
                HarvestPhase::InFlight(existing_rx) => existing_rx.clone(),
                HarvestPhase::Idle => {
                    if let Some(last) = guard.last_attempt_at {
                        if last.elapsed() < HARVEST_RETRY_COOLDOWN {
                            return Err(PrivacyRuntimeError::PoolUnavailable);
                        }
                    }
                    self.spawn_detached_harvest_locked(&mut guard)
                }
            }
        };

        let wait_timeout = self
            .rpc_timeout
            .max(HARVEST_MIN_WAIT_TIMEOUT)
            .min(HARVEST_TOTAL_TIMEOUT);
        let outcome = match tokio::time::timeout(
            wait_timeout,
            rx.wait_for(|o| !matches!(o, HarvestOutcome::Pending)),
        )
        .await
        {
            Ok(Ok(guard)) => match &*guard {
                HarvestOutcome::Ready(pools) => Ok(Arc::clone(pools)),
                HarvestOutcome::Failed | HarvestOutcome::Pending => {
                    Err(PrivacyRuntimeError::PoolUnavailable)
                }
            },
            Ok(Err(_)) | Err(_) => Err(PrivacyRuntimeError::PoolUnavailable),
        };
        outcome
    }

    #[cfg(test)]
    pub(crate) fn available_harvest_waiter_permits(&self) -> usize {
        self.waiter_gate.available_permits()
    }

    /// Plan sticky disjoint decoy cohorts for a v1 `first_name` query (both page 1 and continuations).
    pub async fn plan_balance_cover(&self, real: Digest) -> BalanceCoverPlan {
        let pools = match self.ensure_ready().await {
            Ok(p) => p,
            Err(err) => return BalanceCoverPlan::Unavailable(err),
        };
        let mut cohorts = BTreeMap::new();
        let mut registry = lock_cohorts(&self.cohort_cache);
        for &upstream in &self.upstream_ids {
            let Some(pool) = pools.per_upstream.get(&upstream) else {
                return BalanceCoverPlan::Unavailable(PrivacyRuntimeError::PoolUnavailable);
            };
            let Some(selected) = registry.resolve_for_upstream(
                &self.session_salt,
                upstream,
                real,
                pool,
                self.decoy_count,
                MAX_CACHED_IDENTITY_COHORTS,
            ) else {
                return BalanceCoverPlan::Unavailable(PrivacyRuntimeError::PoolUnavailable);
            };
            cohorts.insert(upstream, selected);
        }
        BalanceCoverPlan::Covered(CoveredCohorts { cohorts })
    }

    /// Draw a single CSPRNG-uniform jitter delay in `0..=max_jitter`.
    pub fn jitter_delay(&self) -> Result<Duration, PrivacyRuntimeError> {
        let max_ms = self.max_jitter.as_millis() as u64;
        if max_ms == 0 {
            return Ok(Duration::ZERO);
        }
        let chosen = uniform_below(self.rng.as_ref(), max_ms.saturating_add(1))
            .map_err(|_| PrivacyRuntimeError::EntropyUnavailable)?;
        Ok(Duration::from_millis(chosen))
    }

    /// Construct a fresh per-attempt CSPRNG-shuffled [`AttemptSchedule`] with mandatory slot-0 +
    /// inter-slot jitter delays (`TC-08`, `SEC-11`).
    ///
    /// Decoy slots carry matching `(limit, max_bytes)` and empty `page` (indistinguishable from
    /// real page-1 requests; on continuation `page 2+`, the real request carries a non-empty
    /// `page_token` while single-page decoys still carry `page: ""`, as documented in `README.md`).
    pub fn build_attempt_schedule(
        &self,
        cohorts: &CoveredCohorts,
        limit: u32,
        max_bytes: u64,
    ) -> Result<AttemptSchedule, PrivacyRuntimeError> {
        let mut slots = BTreeMap::new();
        for &upstream in &self.upstream_ids {
            let Some(decoys) = cohorts.cohorts.get(&upstream) else {
                return Err(PrivacyRuntimeError::PoolUnavailable);
            };
            let mut shuffled = decoys.clone();
            fisher_yates_shuffle(self.rng.as_ref(), &mut shuffled)
                .map_err(|_| PrivacyRuntimeError::EntropyUnavailable)?;

            let real_pos = uniform_below(self.rng.as_ref(), (shuffled.len() + 1) as u64)
                .map_err(|_| PrivacyRuntimeError::EntropyUnavailable)?
                as usize;

            let mut decoy_slots = Vec::with_capacity(shuffled.len());
            for d in shuffled {
                let delay = self.jitter_delay()?;
                let req_bytes = encode_read_rpc_request(&ReadRpc::WalletGetBalance {
                    selector: Identity::FirstName(d),
                    limit,
                    max_bytes,
                    page: String::new(),
                });
                decoy_slots.push(DecoySlot { delay, req_bytes });
            }
            let real_delay = self.jitter_delay()?;
            let after_real = decoy_slots.split_off(real_pos);
            let before_real = decoy_slots;

            slots.insert(
                upstream,
                UpstreamAttemptSlots {
                    before_real,
                    real_delay,
                    after_real,
                },
            );
        }
        Ok(AttemptSchedule { slots })
    }

    /// Execute a single covered `WalletGetBalance` page (page 1 or continuation) through `driver`'s
    /// single execute loop.
    ///
    /// Strictly single-attempt: zero automatic `HeightSkew` retry loop, closing the active
    /// upstream binary-search retry oracle (`PRIV-01`). Consuming wallets must wait for their next
    /// scheduled poll interval on `Code::Unavailable` rather than firing an immediate retry.
    pub async fn execute_covered_balance(
        &self,
        driver: &VaneDriver,
        real: Digest,
        limit: u32,
        max_bytes: u64,
        cursor: Option<PageCursorId>,
        cohorts: &CoveredCohorts,
    ) -> Result<
        (
            nocket_core::quorum::QuorumValue<BalanceSnapshot>,
            Option<PageCursorId>,
        ),
        CoveredBalanceError,
    > {
        let schedule = self
            .build_attempt_schedule(cohorts, limit, max_bytes)
            .map_err(CoveredBalanceError::Privacy)?;
        driver
            .execute_balance_attempt(
                Identity::FirstName(real),
                limit,
                max_bytes,
                cursor,
                Some(&schedule),
            )
            .await
            .map_err(CoveredBalanceError::Driver)
    }
}

#[cfg(test)]
#[path = "privacy_tests.rs"]
mod tests;
