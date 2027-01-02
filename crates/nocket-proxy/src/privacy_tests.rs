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
    let c_diff_salt = match select_sticky_cohort(&salt_b, UpstreamId(0), real_in_pool, &pool, 3) {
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
fn keyed_height_partition_and_sampling_break_mod_congruence_and_enforce_bounds() {
    let rng = SeededRng::new(42);
    let salt_a = [0x11u8; 32];
    let salt_b = [0x22u8; 32];

    // 1. Panic-free boundary handling for upstream_count == 0 and 1.
    assert_eq!(height_partition_owner(&salt_a, 100, 0), 0);
    assert_eq!(height_partition_owner(&salt_a, 100, 1), 0);
    assert!(must(
        sample_partitioned_heights(&rng, &salt_a, 0, 0, 0, 100),
        "n=0"
    )
    .is_empty());
    assert!(must(
        sample_partitioned_heights(&rng, &salt_a, 2, 2, 0, 100),
        "idx>=n"
    )
    .is_empty());
    assert!(must(
        sample_partitioned_heights(&rng, &salt_a, 0, 2, 50, 10),
        "min>tip"
    )
    .is_empty());

    // 2. Disjoint partition across N = 2, 3, 5 with both even and odd heights in EVERY owner
    //    bucket (proving the `h % 2` / `h % N` passive congruence oracle is eliminated).
    for n in [2usize, 3, 5] {
        let mut per_owner: Vec<BTreeSet<u64>> = vec![BTreeSet::new(); n];
        for h in 0..2_000u64 {
            let owner = height_partition_owner(&salt_a, h, n);
            assert!(owner < n);
            assert!(per_owner[owner].insert(h));
        }
        let total: usize = per_owner.iter().map(BTreeSet::len).sum();
        assert_eq!(total, 2_000);
        for (j, set) in per_owner.iter().enumerate() {
            let has_even = set.iter().any(|h| h % 2 == 0);
            let has_odd = set.iter().any(|h| h % 2 == 1);
            assert!(has_even && has_odd, "N={n} j={j} must mix even & odd");
        }
    }

    // Varying session_salt changes ownership assignment.
    let diffs = (0..200u64)
        .filter(|&h| height_partition_owner(&salt_a, h, 2) != height_partition_owner(&salt_b, h, 2))
        .count();
    assert!(
        diffs > 20,
        "different session_salt must re-partition heights"
    );

    // 3. Short-chain exact enumeration (span <= SMALL_CHAIN_ENUMERATION_SPAN).
    let s0 = must(
        sample_partitioned_heights(&rng, &salt_a, 0, 3, 10, 40),
        "short j=0",
    );
    let s1 = must(
        sample_partitioned_heights(&rng, &salt_a, 1, 3, 10, 40),
        "short j=1",
    );
    let s2 = must(
        sample_partitioned_heights(&rng, &salt_a, 2, 3, 10, 40),
        "short j=2",
    );
    let mut union = BTreeSet::new();
    for (j, hs) in [(&s0, 0usize), (&s1, 1), (&s2, 2)] {
        for &h in j {
            assert!((10..=40).contains(&h));
            assert_eq!(height_partition_owner(&salt_a, h, 3), hs);
            assert!(union.insert(h));
        }
    }
    assert_eq!(union.len(), 31);

    // 4. Mainnet-scale uniform sampling (40_960..=210_000): disjoint, bounded, zero forced tip pin.
    let m0 = must(
        sample_partitioned_heights(&rng, &salt_a, 0, 2, 40_960, 210_000),
        "mainnet j=0",
    );
    let m1 = must(
        sample_partitioned_heights(&rng, &salt_a, 1, 2, 40_960, 210_000),
        "mainnet j=1",
    );
    assert_eq!(m0.len(), MAX_HARVEST_BLOCKS_PER_UPSTREAM);
    assert_eq!(m1.len(), MAX_HARVEST_BLOCKS_PER_UPSTREAM);
    assert!(m0
        .iter()
        .all(|&h| height_partition_owner(&salt_a, h, 2) == 0));
    assert!(m1
        .iter()
        .all(|&h| height_partition_owner(&salt_a, h, 2) == 1));
    assert!(m0.iter().any(|h| h % 2 == 0) && m0.iter().any(|h| h % 2 == 1));
    assert!(m1.iter().any(|h| h % 2 == 0) && m1.iter().any(|h| h % 2 == 1));
    let set0: BTreeSet<u64> = m0.iter().copied().collect();
    let set1: BTreeSet<u64> = m1.iter().copied().collect();
    assert!(set0.is_disjoint(&set1));
    assert!(
        m0.iter().any(|&h| h < 190_000) && m1.iter().any(|&h| h < 190_000),
        "sampling must cover historical post-v1 blocks rather than clustering at tip"
    );
}

#[test]
fn cohort_registry_enforces_disjointness_sibling_reuse_and_cap_stickiness() {
    let salt = [0x55u8; 32];
    let up = UpstreamId(0);
    let pool: Vec<Digest> = (1000..1032).map(d).collect();
    assert_eq!(pool.len(), 32);

    // 1. 10 distinct identities (outside pool) get 100% mutually disjoint sticky cohorts (30/32 decoys).
    let mut reg = CohortRegistry::default();
    let mut all_assigned = BTreeSet::new();
    let mut first_cohorts = Vec::new();
    for i in 0..10u64 {
        let real = d(5000 + i);
        let c = match reg.resolve_for_upstream(
            &salt,
            up,
            real,
            &pool,
            3,
            MAX_CACHED_IDENTITY_COHORTS,
        ) {
            Some(v) => v,
            None => panic!("expected cohort for id {i}"),
        };
        assert_eq!(c.len(), 3);
        for &dec in &c {
            assert!(
                all_assigned.insert(dec),
                "cohort {i} overlapped previously claimed decoy"
            );
        }
        first_cohorts.push((real, c));
    }
    // Re-querying any cached identity returns the exact sticky cohort.
    for (real, expected) in &first_cohorts {
        let again =
            reg.resolve_for_upstream(&salt, up, *real, &pool, 3, MAX_CACHED_IDENTITY_COHORTS);
        assert_eq!(again.as_ref(), Some(expected));
    }

    // 2. Sibling-as-decoy Scenario A: R1 is inside pool; after querying R1, R2 MUST NOT pick R1.
    let mut reg_a = CohortRegistry::default();
    let r1 = pool[0];
    let c_r1 =
        match reg_a.resolve_for_upstream(&salt, up, r1, &pool, 3, MAX_CACHED_IDENTITY_COHORTS) {
            Some(v) => v,
            None => panic!("c_r1"),
        };
    assert!(!c_r1.contains(&r1));
    for i in 0..9u64 {
        let rx = d(6000 + i);
        let cx = match reg_a.resolve_for_upstream(
            &salt,
            up,
            rx,
            &pool,
            3,
            MAX_CACHED_IDENTITY_COHORTS,
        ) {
            Some(v) => v,
            None => panic!("cx"),
        };
        assert!(
            !cx.contains(&r1),
            "sibling must never pick previously queried real R1"
        );
    }

    // 3. Sibling-as-decoy Scenario B: R1 picks R2 as a decoy; when R2 is queried next,
    //    R2 emits `C(R1) \ {R2} U {R1}` so both queries emit the exact same (D+1)-set!
    let r2_was_decoy = c_r1[0];
    let c_r2 = match reg_a.resolve_for_upstream(
        &salt,
        up,
        r2_was_decoy,
        &pool,
        3,
        MAX_CACHED_IDENTITY_COHORTS,
    ) {
        Some(v) => v,
        None => panic!("c_r2"),
    };
    let mut set_r1: BTreeSet<Digest> = c_r1.iter().copied().collect();
    set_r1.insert(r1);
    let mut set_r2: BTreeSet<Digest> = c_r2.iter().copied().collect();
    set_r2.insert(r2_was_decoy);
    assert_eq!(
        set_r1, set_r2,
        "sibling-reuse must emit identical (D+1)-set"
    );

    // 4. Cap-vs-stickiness safety: when registry hits cap (2), uncached identities fall back
    //    deterministically without mutating `claimed`, so repeated polls remain identical.
    let mut reg_cap = CohortRegistry::default();
    let _ = reg_cap.resolve_for_upstream(&salt, up, d(7001), &pool, 3, 2);
    let _ = reg_cap.resolve_for_upstream(&salt, up, d(7002), &pool, 3, 2);
    let over_1 = reg_cap.resolve_for_upstream(&salt, up, d(7003), &pool, 3, 2);
    let over_2 = reg_cap.resolve_for_upstream(&salt, up, d(7003), &pool, 3, 2);
    assert_eq!(
        over_1, over_2,
        "at-cap fallback must stay 100% sticky across polls"
    );

    // 4b. Pool-exhaustion fallback (below cap) MUST still exclude previously queried real
    //     identities (Scenario A) and record the fallback cohort so Scenario B stays intact.
    let small_pool: Vec<Digest> = (8000..8005).map(d).collect();
    let mut reg_exh = CohortRegistry::default();
    let first_real = small_pool[0];
    let _ = reg_exh.resolve_for_upstream(&salt, up, first_real, &small_pool, 3, 16);
    let second_real = d(9001);
    let second_cohort =
        match reg_exh.resolve_for_upstream(&salt, up, second_real, &small_pool, 3, 16) {
            Some(v) => v,
            None => panic!("expected pool-exhaustion fallback cohort"),
        };
    assert_eq!(second_cohort.len(), 3);
    assert!(
        !second_cohort.contains(&first_real),
        "pool-exhaustion fallback must exclude previously queried real identities"
    );
    // Repeating second_real returns the exact cached cohort.
    assert_eq!(
        reg_exh.resolve_for_upstream(&salt, up, second_real, &small_pool, 3, 16),
        Some(second_cohort)
    );

    // 5. Redacted Debug on CohortRegistry never echoes digests.
    let reg_dbg = format!("{reg:?}");
    assert!(!reg_dbg.contains(&pool[0].to_base58()));
    assert!(!reg_dbg.contains(&d(5000).to_base58()));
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

    // Redacted Debug on AttemptSchedule, UpstreamAttemptSlots, and DecoySlot never leaks bytes.
    let sched_dbg = format!("{sched:?}");
    assert!(!sched_dbg.contains(&d(1).to_base58()));
    assert!(!sched_dbg.contains("before_real"));
    for up in [UpstreamId(0), UpstreamId(1)] {
        let slots = match sched.get(up) {
            Some(s) => s,
            None => panic!("expected slots for {up:?}"),
        };
        let slots_dbg = format!("{slots:?}");
        assert!(!slots_dbg.contains("before_real"));
        assert!(!slots_dbg.contains("real_delay"));
        for decoy in slots.before_real().iter().chain(slots.after_real().iter()) {
            let decoy_dbg = format!("{decoy:?}");
            assert!(!decoy_dbg.contains(&d(1).to_base58()));
            assert!(!decoy_dbg.contains("req_bytes"));
        }
    }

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
