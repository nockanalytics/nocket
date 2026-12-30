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
use crate::driver::{DriverError, VaneDriver, SKEW_RETRY_BACKOFF};
use crate::fs_io::{read_bounded_regular_file, FileReadError};
use crate::transport::encode_read_rpc_request;

/// Default decoy count per `WalletGetBalance` page-1 query (`4`-anonymity on `nocket serve`).
pub const DEFAULT_PRIVACY_DECOYS: usize = 3;
/// Maximum permitted decoy count per `WalletGetBalance` page-1 query.
pub const MAX_PRIVACY_DECOYS: usize = 15;
/// Default maximum CSPRNG-uniform per-slot jitter delay (milliseconds).
pub const DEFAULT_PRIVACY_JITTER_MS: u64 = 150;
/// Maximum permitted CSPRNG-uniform per-slot jitter delay (milliseconds).
pub const MAX_PRIVACY_JITTER_MS: u64 = 2_000;

/// Maximum static `--decoy-pool` file size (64 KiB).
pub const MAX_DECOY_POOL_FILE_BYTES: usize = 64 * 1024;
/// Maximum unique digests accepted in a static `--decoy-pool` file.
pub const MAX_STATIC_DECOY_POOL_SIZE: usize = 1_024;
/// Hard cap (and target) on live digests harvested from any single upstream.
pub const MAX_HARVESTED_PER_UPSTREAM: usize = 64;
/// Maximum distinct v1 output digests extracted from any single block during harvesting.
pub const MAX_HARVESTED_PER_BLOCK: usize = 8;

/// Mainnet v1 harvest height floor (matching `docs/filters-v1.md:51`; no Rust constant exists in
/// `nocket-core`/`nocket-pow`/`nocket-proto`). Clamped to `tip_height_j` on short chains.
pub const V1_HARVEST_MIN_HEIGHT: u64 = 40_960;
/// Number of `GetBlocks` pages walked from tip per upstream to discover recent residue-class txs.
pub const HARVEST_RECENT_BLOCK_PAGES: usize = 3;
/// Page size requested per `GetBlocks` page during recent tx discovery.
pub const HARVEST_RECENT_BLOCKS_PER_PAGE: u32 = 100;
/// Number of most-recent residue-class blocks sampled per upstream via `GetBlockDetails`.
pub const RECENT_HARVEST_BLOCKS_PER_UPSTREAM: usize = 2;
/// Maximum total blocks sampled per upstream via `GetBlockDetails` (recent + historical).
pub const MAX_HARVEST_BLOCKS_PER_UPSTREAM: usize = 10;
/// Maximum transaction fetches per block during harvesting.
pub const MAX_HARVEST_TXS_PER_BLOCK: usize = 4;
/// Maximum cumulative transaction fetches per upstream during harvesting.
pub const MAX_HARVEST_TXS_PER_UPSTREAM: usize = 10;
/// Cap on recent residue-class tx IDs gathered across `GetBlocks` pages before sampling.
pub const RECENT_TX_DISCOVERY_CAP: usize = 20;
/// Number of shuffled historical tx output digests interleaved into Tier 1 for UTXO age diversity.
pub const TIER1_HISTORICAL_MIX: usize = 2;
/// Maximum source-side liveness probes per upstream during harvesting.
pub const MAX_LIVENESS_PROBES_PER_UPSTREAM: usize = 48;
/// Page item limit used on source-side liveness probes to detect whale multi-page addresses.
pub const LIVENESS_PROBE_LIMIT: u32 = 64;
/// Per-probe timeout during harvesting so whale addresses that stall slow upstreams are skipped.
pub const LIVENESS_PROBE_TIMEOUT: Duration = Duration::from_secs(10);
/// Bounded per-upstream concurrency for block/tx fetches during harvesting.
pub const HARVEST_CONCURRENCY: usize = 4;
/// Initial unpaced liveness probe burst per upstream (leaves headroom below common public RPC caps).
pub const HARVEST_PROBE_INITIAL_BURST: usize = 3;
/// Minimum wall-clock interval per liveness probe after the initial burst (`<= 29 rpm`, zero extra
/// sleep when an upstream RPC itself takes longer than this interval).
pub const HARVEST_PROBE_MIN_INTERVAL: Duration = Duration::from_millis(2_050);
/// Maximum wall-clock duration allowed for one upstream's harvest task.
pub const HARVEST_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(50);
/// Maximum cumulative wall-clock duration allowed for one full harvest round.
pub const HARVEST_TOTAL_TIMEOUT: Duration = Duration::from_secs(55);
/// Minimum cooldown after a failed harvest round before retrying.
pub const HARVEST_RETRY_COOLDOWN: Duration = Duration::from_secs(5);
/// Maximum concurrent `wallet_get_balance` callers allowed to wait on an in-flight harvest.
pub const MAX_CONCURRENT_HARVEST_WAITERS: usize = 32;

const COHORT_DOMAIN: &[u8] = b"nocket.proxy.decoy-cohort.v1";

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
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecoySlot {
    delay: Duration,
    req_bytes: Vec<u8>,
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
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UpstreamAttemptSlots {
    before_real: Vec<DecoySlot>,
    real_delay: Duration,
    after_real: Vec<DecoySlot>,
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
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttemptSchedule {
    slots: BTreeMap<UpstreamId, UpstreamAttemptSlots>,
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

/// Closed two-variant cover plan returned on active page-1 `WalletGetBalance` calls.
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

/// Pure, barrier-free arithmetic residue-class height partitioning for upstream `j` out of `N`:
/// selects strictly heights `h` in `[min_h, tip_height]` satisfying `h % N == j`, returning the
/// highest `RECENT_HARVEST_BLOCKS_PER_UPSTREAM` heights plus up to
/// `MAX_HARVEST_BLOCKS_PER_UPSTREAM - recent.len()` CSPRNG-sampled historical heights (sorted
/// ascending, strictly bounded on short chains with zero infinite loops).
pub(crate) fn partition_residue_heights(
    rng: &dyn RngSource,
    upstream_index: usize,
    upstream_count: usize,
    min_h: u64,
    tip_height: u64,
) -> Result<Vec<u64>, EntropyError> {
    if upstream_count == 0 || upstream_index >= upstream_count || min_h > tip_height {
        return Ok(Vec::new());
    }
    let n_u64 = upstream_count as u64;
    let j_u64 = upstream_index as u64;
    let rem = min_h % n_u64;
    let delta = (j_u64 + n_u64 - rem) % n_u64;
    let Some(first_h) = min_h.checked_add(delta) else {
        return Ok(Vec::new());
    };
    if first_h > tip_height {
        return Ok(Vec::new());
    }
    let count_j = (tip_height - first_h) / n_u64 + 1;
    let recent_start_k = count_j.saturating_sub(RECENT_HARVEST_BLOCKS_PER_UPSTREAM as u64);

    let mut indices: Vec<u64> = (recent_start_k..count_j).collect();
    let hist_budget = MAX_HARVEST_BLOCKS_PER_UPSTREAM.saturating_sub(indices.len());

    if hist_budget > 0 && recent_start_k > 0 {
        let hist_k = sample_distinct_below(rng, recent_start_k, hist_budget)?;
        indices.extend(hist_k);
    }

    indices.sort_unstable();
    let heights = indices
        .into_iter()
        .filter_map(|k| {
            k.checked_mul(n_u64)
                .and_then(|off| first_h.checked_add(off))
        })
        .collect();
    Ok(heights)
}

/// Bounded distinct sampling of `min(count, limit)` integers from `0..limit` using enumerate when
/// `limit <= count` and Floyd's exact O(count) algorithm otherwise (zero rejection-loop stalls).
fn sample_distinct_below(
    rng: &dyn RngSource,
    limit: u64,
    count: usize,
) -> Result<Vec<u64>, EntropyError> {
    if limit == 0 || count == 0 {
        return Ok(Vec::new());
    }
    let target = (count as u64).min(limit) as usize;
    if limit <= target as u64 {
        let mut all: Vec<u64> = (0..limit).collect();
        fisher_yates_shuffle(rng, &mut all)?;
        return Ok(all);
    }
    let start = limit - target as u64;
    let mut chosen = BTreeSet::new();
    for j in start..limit {
        let t = uniform_below(rng, j + 1)?;
        if !chosen.insert(t) {
            chosen.insert(j);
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
    // and discover recent transaction IDs strictly in residue class `h % N == j` (without burning
    // `GetBlockDetails` burst quota on empty coinbase-only blocks).
    let n_u64 = upstream_count as u64;
    let j_u64 = upstream_index as u64;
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
            if summary.height >= min_h && summary.height % n_u64 == j_u64 {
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

    // Phase 2: Sample up to `MAX_HARVEST_BLOCKS_PER_UPSTREAM` CSPRNG historical + recent
    // residue-class blocks (`h % N == j`) via `GetBlockDetails` for UTXO age diversity and
    // coinbase fallback on tx-free chains.
    let Ok(mut heights) = partition_residue_heights(
        rng.as_ref(),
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

    let hist_tx_budget = (MAX_HARVEST_TXS_PER_UPSTREAM / 3).max(1);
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

    // Phase 4: Build a deduplicated, CSPRNG-shuffled probe queue interleaving up to
    // `TIER1_HISTORICAL_MIX` historical tx outputs with single-appearance recent tx outputs (UTXO
    // age diversity + high live hit rate), followed by remaining tx outputs and coinbases.
    let target_live = decoy_count
        .saturating_add(3)
        .clamp(6, MAX_HARVESTED_PER_UPSTREAM);
    let recent_unique: Vec<Digest> = recent_tx_counts
        .iter()
        .filter(|&(_, &cnt)| cnt == 1)
        .map(|(&d, _)| d)
        .collect();
    let hist_all: Vec<Digest> = hist_tx_candidates.into_iter().collect();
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
        hist_all.clone(),
        TIER1_HISTORICAL_MIX,
    )
    .is_err()
        || push_shuffled_tier(
            &mut tier1_mix,
            &mut inserted,
            rng.as_ref(),
            recent_unique,
            MAX_LIVENESS_PROBES_PER_UPSTREAM,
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

    for tier in [hist_all, recent_recurring, unique_cb, recurring_cb] {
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
    let probe_timeout = LIVENESS_PROBE_TIMEOUT.min(rpc_timeout);

    for (probe_idx, c) in probe_list.into_iter().enumerate() {
        if preferred.len() >= target_live || Instant::now() >= deadline {
            break;
        }
        let probe_start = Instant::now();
        let remaining = deadline.saturating_duration_since(probe_start);
        let this_timeout = probe_timeout.min(remaining);
        if this_timeout.is_zero() {
            break;
        }
        if let Ok(Ok((qv, next_cursor))) = tokio::time::timeout(
            this_timeout,
            harvester.balance_page(Identity::FirstName(c), LIVENESS_PROBE_LIMIT, 0, None),
        )
        .await
        {
            if !qv.value.notes.is_empty() {
                if next_cursor.is_none() {
                    preferred.push(c);
                } else {
                    fallback_live.push(c);
                }
            }
        }
        if probe_idx + 1 >= HARVEST_PROBE_INITIAL_BURST && preferred.len() < target_live {
            let elapsed = probe_start.elapsed();
            if let Some(wait) = HARVEST_PROBE_MIN_INTERVAL.checked_sub(elapsed) {
                if tokio::time::timeout_at(deadline, tokio::time::sleep(wait))
                    .await
                    .is_err()
                {
                    break;
                }
            }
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

        let wait_timeout = self.rpc_timeout.min(HARVEST_TOTAL_TIMEOUT);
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

    /// Plan sticky decoy cohorts for a page-1 v1 `first_name` query.
    pub async fn plan_balance_cover(&self, real: Digest) -> BalanceCoverPlan {
        let pools = match self.ensure_ready().await {
            Ok(p) => p,
            Err(err) => return BalanceCoverPlan::Unavailable(err),
        };
        let mut cohorts = BTreeMap::new();
        for &upstream in &self.upstream_ids {
            let Some(pool) = pools.per_upstream.get(&upstream) else {
                return BalanceCoverPlan::Unavailable(PrivacyRuntimeError::PoolUnavailable);
            };
            let Some(selected) =
                select_sticky_cohort(&self.session_salt, upstream, real, pool, self.decoy_count)
            else {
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

    /// Construct a fresh per-attempt CSPRNG-shuffled [`AttemptSchedule`] with byte-identical
    /// `PageRequest` fields and mandatory slot-0 + inter-slot jitter delays (`TC-08`, `SEC-11`).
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

    /// Execute a covered page-1 `WalletGetBalance` through `driver`'s single execute loop,
    /// reshuffling on every `HeightSkew` retry with randomized backoff (`SEC-09`).
    pub async fn execute_covered_balance(
        &self,
        driver: &VaneDriver,
        real: Digest,
        limit: u32,
        max_bytes: u64,
        cohorts: &CoveredCohorts,
    ) -> Result<
        (
            nocket_core::quorum::QuorumValue<BalanceSnapshot>,
            Option<nocket_core::reducer::PageCursorId>,
        ),
        CoveredBalanceError,
    > {
        let mut attempt = 0usize;
        let max_retries = driver.skew_retries();
        loop {
            let schedule = self
                .build_attempt_schedule(cohorts, limit, max_bytes)
                .map_err(CoveredBalanceError::Privacy)?;
            match driver
                .execute_balance_attempt(
                    Identity::FirstName(real),
                    limit,
                    max_bytes,
                    None,
                    Some(&schedule),
                )
                .await
            {
                Ok(res) => return Ok(res),
                Err(DriverError::HeightSkew(_)) if attempt < max_retries => {
                    attempt += 1;
                    let extra_jitter = self.jitter_delay().map_err(CoveredBalanceError::Privacy)?;
                    tokio::time::sleep(SKEW_RETRY_BACKOFF + extra_jitter).await;
                }
                Err(err) => return Err(CoveredBalanceError::Driver(err)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs::{self, File};
    use std::io::Write as _;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    fn must<T, E: fmt::Debug>(res: Result<T, E>, ctx: &str) -> T {
        match res {
            Ok(v) => v,
            Err(e) => panic!("{ctx}: {e:?}"),
        }
    }

    fn d(seed: u64) -> Digest {
        must(
            Digest::from_belts([seed, seed + 1, seed + 2, seed + 3, seed + 4]),
            "valid digest",
        )
    }

    /// Deterministic scripted RNG for unit tests (`TC-05`, `TC-14`).
    struct ScriptedRng {
        values: Vec<u64>,
        cursor: AtomicUsize,
    }

    impl ScriptedRng {
        fn new(values: Vec<u64>) -> Self {
            Self {
                values,
                cursor: AtomicUsize::new(0),
            }
        }
    }

    impl RngSource for ScriptedRng {
        fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), EntropyError> {
            let mut offset = 0usize;
            while offset < dest.len() {
                let idx = self.cursor.fetch_add(1, Ordering::SeqCst);
                let val = self.values[idx % self.values.len()];
                let bytes = val.to_le_bytes();
                let take = (dest.len() - offset).min(8);
                dest[offset..offset + take].copy_from_slice(&bytes[..take]);
                offset += take;
            }
            Ok(())
        }
    }

    /// Simple deterministic SplitMix64 RNG for multi-seed tests.
    struct SeededRng {
        state: Mutex<u64>,
    }

    impl SeededRng {
        fn new(seed: u64) -> Self {
            Self {
                state: Mutex::new(seed),
            }
        }
    }

    impl RngSource for SeededRng {
        fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), EntropyError> {
            let mut st = match self.state.lock() {
                Ok(g) => g,
                Err(_) => return Err(EntropyError),
            };
            let mut offset = 0usize;
            while offset < dest.len() {
                *st = st.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = *st;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^= z >> 31;
                let bytes = z.to_le_bytes();
                let take = (dest.len() - offset).min(8);
                dest[offset..offset + take].copy_from_slice(&bytes[..take]);
                offset += take;
            }
            Ok(())
        }
    }

    #[test]
    fn sticky_cohort_excludes_real_and_varies_across_real_salt_and_upstream() {
        let pool: Vec<Digest> = (100..140).map(d).collect();
        let salt_a = [0x11u8; 32];
        let salt_b = [0x22u8; 32];
        let real_in_pool = pool[7];
        let real_other = d(999);

        let c1 = match select_sticky_cohort(&salt_a, UpstreamId(0), real_in_pool, &pool, 3) {
            Some(c) => c,
            None => panic!("expected 3 decoys"),
        };
        assert_eq!(c1.len(), 3);
        assert!(!c1.contains(&real_in_pool));
        assert_eq!(c1.iter().copied().collect::<BTreeSet<_>>().len(), 3);

        // Deterministic stickiness across repeated calls.
        let c1_repeat = match select_sticky_cohort(&salt_a, UpstreamId(0), real_in_pool, &pool, 3) {
            Some(c) => c,
            None => panic!("expected repeat 3 decoys"),
        };
        assert_eq!(c1, c1_repeat);

        // Varying real, salt, and upstream_id each change the selected cohort.
        let c_diff_real = match select_sticky_cohort(&salt_a, UpstreamId(0), real_other, &pool, 3) {
            Some(c) => c,
            None => panic!("expected cohort for other real"),
        };
        let c_diff_salt = match select_sticky_cohort(&salt_b, UpstreamId(0), real_in_pool, &pool, 3)
        {
            Some(c) => c,
            None => panic!("expected cohort for other salt"),
        };
        let c_diff_up = match select_sticky_cohort(&salt_a, UpstreamId(1), real_in_pool, &pool, 3) {
            Some(c) => c,
            None => panic!("expected cohort for other upstream"),
        };
        assert_ne!(c1, c_diff_real);
        assert_ne!(c1, c_diff_salt);
        assert_ne!(c1, c_diff_up);

        // Insufficient pool after excluding `real` fails closed.
        let tiny_pool = vec![real_in_pool, d(200), d(201)];
        assert_eq!(
            select_sticky_cohort(&salt_a, UpstreamId(0), real_in_pool, &tiny_pool, 3),
            None
        );
    }

    #[test]
    fn uniform_below_handles_edge_bounds_and_exercises_rejection_loop() {
        let scripted = ScriptedRng::new(vec![0, 5]);
        assert_eq!(must(uniform_below(&scripted, 0), "bound 0"), 0);
        assert_eq!(must(uniform_below(&scripted, 1), "bound 1"), 0);

        // For bound = 3: 2^64 % 3 == 1, so threshold = 3u64.wrapping_neg() % 3 == 1.
        // Script raw = 0 (< threshold, MUST reject), then raw = 5 (>= threshold -> 5 % 3 == 2).
        let rej_rng = ScriptedRng::new(vec![0, 5]);
        let val = must(uniform_below(&rej_rng, 3), "bound 3 rejection");
        assert_eq!(val, 2);
        assert_eq!(
            rej_rng.cursor.load(Ordering::SeqCst),
            2,
            "rejection loop must consume biased 0 and accept 5"
        );
    }

    #[test]
    fn partition_residue_heights_matches_hand_computed_vectors() {
        let rng = SeededRng::new(42);

        // Hand-computed triple (N=3, min_h=10, tip=25):
        // j=0: [12, 15, 18, 21, 24] (recent 4: 15, 18, 21, 24)
        // j=1: [10, 13, 16, 19, 22, 25] (recent 4: 16, 19, 22, 25)
        // j=2: [11, 14, 17, 20, 23] (recent 4: 14, 17, 20, 23)
        let h0 = must(partition_residue_heights(&rng, 0, 3, 10, 25), "j=0");
        let h1 = must(partition_residue_heights(&rng, 1, 3, 10, 25), "j=1");
        let h2 = must(partition_residue_heights(&rng, 2, 3, 10, 25), "j=2");
        assert_eq!(h0, vec![12, 15, 18, 21, 24]);
        assert_eq!(h1, vec![10, 13, 16, 19, 22, 25]);
        assert_eq!(h2, vec![11, 14, 17, 20, 23]);

        // Short chain (N=2, min_h=0, tip=2):
        let s0 = must(partition_residue_heights(&rng, 0, 2, 0, 2), "short j=0");
        let s1 = must(partition_residue_heights(&rng, 1, 2, 0, 2), "short j=1");
        assert_eq!(s0, vec![0, 2]);
        assert_eq!(s1, vec![1]);

        // Mainnet-scale range (N=2, min_h=40_960, tip=210_000):
        let m0 = must(
            partition_residue_heights(&rng, 0, 2, 40_960, 210_000),
            "mainnet j=0",
        );
        let m1 = must(
            partition_residue_heights(&rng, 1, 2, 40_960, 210_000),
            "mainnet j=1",
        );
        assert_eq!(m0.len(), MAX_HARVEST_BLOCKS_PER_UPSTREAM);
        assert_eq!(m1.len(), MAX_HARVEST_BLOCKS_PER_UPSTREAM);
        assert_eq!(
            &m0[m0.len() - RECENT_HARVEST_BLOCKS_PER_UPSTREAM..],
            &[209_998, 210_000]
        );
        assert_eq!(
            &m1[m1.len() - RECENT_HARVEST_BLOCKS_PER_UPSTREAM..],
            &[209_997, 209_999]
        );
        let set0: BTreeSet<u64> = m0.iter().copied().collect();
        let set1: BTreeSet<u64> = m1.iter().copied().collect();
        assert!(set0.is_disjoint(&set1));
    }

    #[test]
    fn privacy_config_validation_and_redacted_debug() {
        assert_eq!(
            PrivacyConfig::new(0, None, None, 1),
            Ok(PrivacyConfig::disabled())
        );
        assert_eq!(
            PrivacyConfig::new(0, Some(0), None, 1),
            Ok(PrivacyConfig::disabled())
        );
        assert_eq!(
            PrivacyConfig::new(0, Some(10), None, 2),
            Err(PrivacyConfigError::JitterRequiresPrivacy)
        );
        assert_eq!(
            PrivacyConfig::new(0, None, Some(vec![d(1)]), 2),
            Err(PrivacyConfigError::DecoyPoolRequiresPrivacy)
        );
        assert_eq!(
            PrivacyConfig::new(3, None, None, 0),
            Err(PrivacyConfigError::EmptyUpstreams)
        );
        assert_eq!(
            PrivacyConfig::new(3, None, None, 1),
            Err(PrivacyConfigError::AsymmetricRequiresTwoUpstreams)
        );
        assert_eq!(
            PrivacyConfig::new(MAX_PRIVACY_DECOYS + 1, None, None, 2),
            Err(PrivacyConfigError::DecoyCountOutOfRange)
        );
        assert_eq!(
            PrivacyConfig::new(3, Some(MAX_PRIVACY_JITTER_MS + 1), None, 2),
            Err(PrivacyConfigError::JitterOutOfRange)
        );
        assert_eq!(
            PrivacyConfig::new(3, None, Some(vec![d(1), d(2), d(2), d(3)]), 1),
            Err(PrivacyConfigError::InsufficientDecoyPool {
                required: 4,
                observed: 3
            })
        );

        let secret_digest = d(777);
        let static_cfg = must(
            PrivacyConfig::new(2, Some(50), Some(vec![secret_digest, d(778), d(779)]), 1),
            "valid static pool config",
        );
        let dbg_str = format!("{static_cfg:?}");
        assert!(
            !dbg_str.contains(&secret_digest.to_base58()),
            "Debug must redact pool digests: {dbg_str}"
        );
        assert!(dbg_str.contains("StaticPool"));
    }

    #[test]
    fn load_static_decoy_pool_rejects_bad_files_and_redacts_errors() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|dur| dur.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "nocket_decoy_pool_test_{}_{nonce}",
            std::process::id()
        ));
        must(fs::create_dir_all(&dir), "create temp dir");

        // Valid file with blank lines, full-line comments, and duplicates.
        let valid_path = dir.join("pool.txt");
        let content = format!(
            "# comment line\n\n  {}  \n{}\n{}\n",
            d(10).to_base58(),
            d(11).to_base58(),
            d(10).to_base58()
        );
        must(fs::write(&valid_path, content), "write valid pool");
        let loaded = must(load_static_decoy_pool(&valid_path), "load valid pool");
        assert_eq!(loaded, vec![d(10), d(11)]);

        // Inline comment must fail on line 2 and redact raw line text & path.
        let inline_path = dir.join("inline_secret_name.txt");
        let bad_line = format!("{} # INLINE_SECRET_TOKEN", d(10).to_base58());
        must(
            fs::write(&inline_path, format!("# ok\n{bad_line}\n")),
            "write inline comment pool",
        );
        let err = match load_static_decoy_pool(&inline_path) {
            Ok(v) => panic!("inline comment must fail, got {v:?}"),
            Err(e) => e,
        };
        assert_eq!(err, PrivacyConfigError::InvalidPoolFileDigest { line: 2 });
        let msg = err.to_string();
        assert!(msg.contains("line 2"));
        assert!(!msg.contains("INLINE_SECRET_TOKEN"));
        assert!(!msg.contains("inline_secret_name"));

        // Invalid UTF-8.
        let utf8_path = dir.join("bad_utf8.txt");
        must(
            fs::write(&utf8_path, [0xffu8, 0xfe, 0xfd]),
            "write bad utf8",
        );
        assert_eq!(
            load_static_decoy_pool(&utf8_path),
            Err(PrivacyConfigError::InvalidPoolFileUtf8)
        );

        // Oversized file.
        let big_path = dir.join("oversized.txt");
        {
            let mut f = must(File::create(&big_path), "create big file");
            let buf = vec![b'a'; MAX_DECOY_POOL_FILE_BYTES + 1];
            must(f.write_all(&buf), "write big file");
        }
        assert_eq!(
            load_static_decoy_pool(&big_path),
            Err(PrivacyConfigError::PoolFileRead(FileReadError::TooLarge {
                max_bytes: MAX_DECOY_POOL_FILE_BYTES
            }))
        );

        // Directory / non-regular refused.
        assert_eq!(
            load_static_decoy_pool(&dir),
            Err(PrivacyConfigError::PoolFileRead(
                FileReadError::SymlinkOrNonRegular
            ))
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn coordinator_redacted_debug_and_schedule_upstream_gate() {
        let cfg = must(
            VaneConfig::new(
                &[
                    "http://127.0.0.1:50051".to_owned(),
                    "http://127.0.0.1:50052".to_owned(),
                ],
                Some(2),
                1,
                Duration::from_secs(1),
                Duration::from_secs(5),
                0,
            ),
            "vane config",
        );
        let drv = must(VaneDriver::new(cfg, 1), "vane driver");
        let pcfg = must(
            PrivacyConfig::new(
                2,
                Some(10),
                Some(vec![d(1), d(2), d(3), d(4)]),
                drv.upstream_count(),
            ),
            "privacy config",
        );
        let fixed_salt_rng = Arc::new(ScriptedRng::new(vec![0xdead_beef_cafe_babe]));
        let coord = match must(
            PrivacyCoordinator::from_config_with_rng(&drv, &pcfg, fixed_salt_rng),
            "coordinator",
        ) {
            Some(c) => c,
            None => panic!("expected active coordinator"),
        };

        let dbg_str = format!("{coord:?}");
        assert!(dbg_str.contains("<redacted>"));
        assert!(!dbg_str.contains("deadbeef"));
        assert!(!dbg_str.contains(&d(1).to_base58()));

        let mut map = BTreeMap::new();
        map.insert(UpstreamId(0), vec![d(1), d(2)]);
        map.insert(UpstreamId(1), vec![d(3), d(4)]);
        let cohorts = CoveredCohorts { cohorts: map };
        let sched = must(coord.build_attempt_schedule(&cohorts, 17, 1024), "schedule");

        assert!(sched.matches_upstream_ids(&[UpstreamId(0), UpstreamId(1)]));
        assert!(!sched.matches_upstream_ids(&[UpstreamId(0)]));
        assert!(!sched.matches_upstream_ids(&[UpstreamId(0), UpstreamId(2)]));
        for up in [UpstreamId(0), UpstreamId(1)] {
            let slots = match sched.get(up) {
                Some(s) => s,
                None => panic!("expected slots for {up:?}"),
            };
            assert_eq!(slots.before_real().len() + slots.after_real().len(), 2);
        }
    }

    #[test]
    fn inflight_reset_guard_reverts_to_idle_and_stamps_cooldown_on_drop() {
        let state = Arc::new(Mutex::new(HarvestState {
            phase: HarvestPhase::Idle,
            last_attempt_at: None,
        }));
        let (tx, rx) = watch::channel(HarvestOutcome::Pending);
        {
            let mut g = lock_harvest(&state);
            g.phase = HarvestPhase::InFlight(rx.clone());
        }
        {
            let _guard = InFlightResetGuard::new(Arc::clone(&state), tx);
            // Drop without calling `publish_ready` (simulating failure/panic/timeout).
        }
        let g = lock_harvest(&state);
        assert!(matches!(g.phase, HarvestPhase::Idle));
        assert!(g.last_attempt_at.is_some());
        assert!(matches!(*rx.borrow(), HarvestOutcome::Failed));
    }
}
