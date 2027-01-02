//! Non-vacuous pure reducer state machine tests (real mainnet PoW, watchlist privacy, k-of-n
//! filter quorum, timeout/outage/split-brain divergence, opaque per-upstream pagination cursors,
//! partial broadcast acceptance, occupancy caps, and NKS1 untrusted-bytes persistence).

use nocket_core::filter::{encode_filter_batch, BlockFilter, FilterError, MAX_WATCHLIST_LEN};
use nocket_core::quorum::{
    BroadcastSummary, Divergence, HeightSkew, KofN, QuorumOutcome, SkewPolicy, UpstreamFailure,
    UpstreamId,
};
use nocket_core::reducer::{
    reduce, Card, Event, KernelState, PageCursorId, QueryFailure, QueryResult, ReducerError,
    RequestId, SaveError, TransportFailure, MAX_HEADERS_PER_PACK, MAX_IN_FLIGHT_FILTER_SYNCS,
    MAX_IN_FLIGHT_HEADER_TIPS,
};
use nocket_core::rpc::{Identity, MoldError, ReadRpc, RpcKind, SchnorrPubkey};
use nocket_core::{Digest, VerifyError};
use nocket_pow::{encode_header_pack, extract_pow_artifact_jam, verify_page};
use nocket_proto::common::{v1 as pb_v1, v2 as pb_v2};
use nocket_proto::public::v2 as pb_pub;
use prost::Message as _;

const MAINNET_205500: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_aipow_205500.jam");
const MAINNET_205501: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_aipow_205501.jam");
const GOLDILOCKS_P: u64 = 0xffff_ffff_0000_0001;

fn d(seed: u64) -> Digest {
    match Digest::from_belts([seed, seed + 1, seed + 2, seed + 3, seed + 4]) {
        Ok(v) => v,
        Err(e) => panic!("valid digest: {e}"),
    }
}

fn pb_hash(x: Digest) -> pb_v1::Hash {
    let b = x.belts();
    pb_v1::Hash {
        belt_1: Some(pb_v1::Belt { value: b[0] }),
        belt_2: Some(pb_v1::Belt { value: b[1] }),
        belt_3: Some(pb_v1::Belt { value: b[2] }),
        belt_4: Some(pb_v1::Belt { value: b[3] }),
        belt_5: Some(pb_v1::Belt { value: b[4] }),
    }
}

fn kofn(k: usize, ids: &[u16]) -> KofN {
    match KofN::new(k, ids.iter().map(|&i| UpstreamId(i)).collect()) {
        Ok(p) => p,
        Err(e) => panic!("valid KofN: {e}"),
    }
}

fn encode_blocks_resp(current_height: u64, blocks: &[(u64, u64, u64)], token: &str) -> Vec<u8> {
    pb_pub::GetBlocksResponse {
        result: Some(pb_pub::get_blocks_response::Result::Blocks(
            pb_pub::BlocksData {
                blocks: blocks
                    .iter()
                    .map(|&(h, id_seed, parent_seed)| pb_pub::BlockEntry {
                        block_id: Some(pb_hash(d(id_seed))),
                        height: h,
                        parent: Some(pb_hash(d(parent_seed))),
                        timestamp: 1_000 + h,
                        tx_ids: vec![],
                    })
                    .collect(),
                current_height,
                page: Some(pb_v1::PageResponse {
                    next_page_token: token.into(),
                }),
            },
        )),
    }
    .encode_to_vec()
}

fn encode_balance_resp(
    height: u64,
    block_id_seed: u64,
    first_seed: u64,
    note_last_seeds: &[u64],
    token: &str,
) -> Vec<u8> {
    let first = d(first_seed);
    let notes = note_last_seeds
        .iter()
        .map(|&last_seed| {
            let last = d(last_seed);
            pb_v2::BalanceEntry {
                name: Some(pb_v1::Name {
                    first: Some(pb_hash(first)),
                    last: Some(pb_hash(last)),
                }),
                note: Some(pb_v2::Note {
                    note_version: Some(pb_v2::note::NoteVersion::V1(pb_v2::NoteV1 {
                        version: Some(pb_v1::NoteVersion { value: 1 }),
                        origin_page: Some(pb_v1::BlockHeight { value: 100 }),
                        name: Some(pb_v1::Name {
                            first: Some(pb_hash(first)),
                            last: Some(pb_hash(last)),
                        }),
                        note_data: Some(pb_v2::NoteData { entries: vec![] }),
                        assets: Some(pb_v1::Nicks { value: 500 }),
                    })),
                }),
            }
        })
        .collect();
    pb_pub::WalletGetBalanceResponse {
        result: Some(pb_pub::wallet_get_balance_response::Result::Balance(
            pb_v2::Balance {
                notes,
                height: Some(pb_v1::BlockHeight { value: height }),
                block_id: Some(pb_hash(d(block_id_seed))),
                page: Some(pb_v1::PageResponse {
                    next_page_token: token.into(),
                }),
            },
        )),
    }
    .encode_to_vec()
}

#[test]
fn real_mainnet_pow_header_tip_proof_pack_filter_quorum_and_nks1_persistence() {
    // 1. 2-of-3 HeaderTip wait-for-all: 2 agreeing real #205,500 pages emit ZERO resolved cards;
    //    3rd valid #205,501 page triggers Quorum(#205,500) ONLY on the 3rd event.
    let s3 = KernelState::init(kofn(2, &[0, 1, 2]), SkewPolicy::default_policy());
    let (s3, cards) = reduce(
        s3,
        Event::StartHeaderTip {
            request_id: RequestId(1),
        },
    );
    assert_eq!(
        cards,
        vec![
            Card::FetchTipPage {
                request_id: RequestId(1),
                upstream: UpstreamId(0)
            },
            Card::FetchTipPage {
                request_id: RequestId(1),
                upstream: UpstreamId(1)
            },
            Card::FetchTipPage {
                request_id: RequestId(1),
                upstream: UpstreamId(2)
            },
        ]
    );
    let (s3, cards) = reduce(
        s3,
        Event::VerifiedPage {
            request_id: RequestId(1),
            upstream: UpstreamId(0),
            bytes: MAINNET_205500.to_vec(),
        },
    );
    assert!(cards.is_empty());
    let (s3, cards) = reduce(
        s3,
        Event::VerifiedPage {
            request_id: RequestId(1),
            upstream: UpstreamId(1),
            bytes: MAINNET_205500.to_vec(),
        },
    );
    // CRITICAL: Must NOT short-circuit before upstream 2 replies!
    assert!(cards.is_empty());
    assert!(s3.verified_tip().is_none());

    let (s3, cards) = reduce(
        s3,
        Event::VerifiedPage {
            request_id: RequestId(1),
            upstream: UpstreamId(2),
            bytes: MAINNET_205501.to_vec(),
        },
    );
    assert_eq!(s3.active_request_count(), 0);
    assert!(matches!(
        cards.as_slice(),
        [Card::HeaderTipResolved {
            request_id: RequestId(1),
            outcome: QuorumOutcome::Quorum(qv),
        }] if qv.value.height() == 205_500 && qv.agreeing == vec![UpstreamId(0), UpstreamId(1)]
    ));
    let tip_500 = match s3.verified_tip() {
        Some(h) => h.clone(),
        None => panic!("expected verified tip #205,500"),
    };
    assert_eq!(tip_500.height(), 205_500);

    // 2. NKS1 tag 0x01 (page anchor) on_save / on_load round-trip + 1-byte tamper -> SaveError::Verify.
    let watched = Identity::FirstName(d(777));
    let near_miss = Identity::FirstName(d(778));
    let (s3, wl_cards) = reduce(
        s3,
        Event::SetWatchlist {
            entries: vec![watched],
        },
    );
    assert!(wl_cards.is_empty());
    let saved_page = match s3.on_save() {
        Ok(b) => b,
        Err(e) => panic!("on_save page failed: {e}"),
    };
    let loaded_page = match KernelState::on_load(&saved_page) {
        Ok(st) => st,
        Err(e) => panic!("on_load page failed: {e}"),
    };
    assert_eq!(loaded_page.k_of_n(), s3.k_of_n());
    assert_eq!(loaded_page.watchlist(), &[watched]);
    assert_eq!(loaded_page.verified_header(205_500), Some(&tip_500));
    assert_eq!(loaded_page.verified_tip(), Some(&tip_500));

    let mut tampered_page_mid = saved_page.clone();
    let mid_idx = tampered_page_mid.len() / 2;
    tampered_page_mid[mid_idx] ^= 0x01;
    assert!(matches!(
        KernelState::on_load(&tampered_page_mid),
        Err(SaveError::Verify(_))
    ));
    let mut tampered_page_tail = saved_page;
    let last_idx = tampered_page_tail.len() - 1;
    tampered_page_tail[last_idx] ^= 0x01;
    assert!(matches!(
        KernelState::on_load(&tampered_page_tail),
        Err(SaveError::Verify(_))
    ));

    // 3. 2-of-2 StartHeaderTip with differing valid pages (#205,500 vs #205,501) -> HeightSkew, tip stays None.
    //    Also test 1 tampered page -> UpstreamFailure::Verify -> QuorumNotMet.
    let s2 = KernelState::init(kofn(2, &[0, 1]), SkewPolicy::default_policy());
    let (s2, _) = reduce(
        s2,
        Event::StartHeaderTip {
            request_id: RequestId(10),
        },
    );
    let (s2, _) = reduce(
        s2,
        Event::VerifiedPage {
            request_id: RequestId(10),
            upstream: UpstreamId(0),
            bytes: MAINNET_205500.to_vec(),
        },
    );
    let (s2, cards) = reduce(
        s2,
        Event::VerifiedPage {
            request_id: RequestId(10),
            upstream: UpstreamId(1),
            bytes: MAINNET_205501.to_vec(),
        },
    );
    assert_eq!(
        cards,
        vec![Card::HeaderTipResolved {
            request_id: RequestId(10),
            outcome: QuorumOutcome::HeightSkew(HeightSkew {
                observed_heights: vec![(UpstreamId(0), 205_500), (UpstreamId(1), 205_501)],
                window_skew: 1,
                max_allowed_skew: 2,
            }),
        }]
    );
    assert!(s2.verified_tip().is_none());

    let (s2, _) = reduce(
        s2,
        Event::StartHeaderTip {
            request_id: RequestId(11),
        },
    );
    let (s2, _) = reduce(
        s2,
        Event::VerifiedPage {
            request_id: RequestId(11),
            upstream: UpstreamId(0),
            bytes: MAINNET_205500.to_vec(),
        },
    );
    let (s2, cards) = reduce(
        s2,
        Event::VerifiedPage {
            request_id: RequestId(11),
            upstream: UpstreamId(1),
            bytes: b"not-a-jam-page".to_vec(),
        },
    );
    assert!(matches!(
        cards.as_slice(),
        [Card::HeaderTipResolved {
            request_id: RequestId(11),
            outcome: QuorumOutcome::QuorumNotMet(nm),
        }] if nm.ok_count == 1 && matches!(nm.failures.as_slice(), [(UpstreamId(1), UpstreamFailure::Verify(_))])
    ));
    assert!(s2.verified_tip().is_none());

    // 4. StartFilterSync before heights are verified fails closed with UnverifiedFilterHeight!
    let (s2, cards) = reduce(
        s2,
        Event::StartFilterSync {
            request_id: RequestId(20),
            from_height: 205_500,
            to_height: 205_501,
        },
    );
    assert_eq!(
        cards,
        vec![Card::EventRejected {
            request_id: Some(RequestId(20)),
            reason: ReducerError::UnverifiedFilterHeight(205_500),
        }]
    );

    // 5. Real NPK1 ProofPack (#205,500 + #205,501), plus TooManyPackHeaders & non-NPK1 InvalidPackFormat.
    let mut over_pack = b"NPK1".to_vec();
    over_pack.extend_from_slice(&((MAX_HEADERS_PER_PACK as u32) + 1).to_le_bytes());
    let (s2, cards) = reduce(
        s2,
        Event::ProofPack {
            request_id: RequestId(21),
            bytes: over_pack,
        },
    );
    assert_eq!(
        cards,
        vec![Card::EventRejected {
            request_id: Some(RequestId(21)),
            reason: ReducerError::TooManyPackHeaders,
        }]
    );

    let (s2, cards) = reduce(
        s2,
        Event::ProofPack {
            request_id: RequestId(22),
            bytes: b"BAD!\xff\xff\xff\xff".to_vec(),
        },
    );
    assert!(matches!(
        cards.as_slice(),
        [Card::ProofPackRejected {
            request_id: RequestId(22),
            error: VerifyError::InvalidPackFormat(_),
        }]
    ));

    let h0 = tip_500.clone();
    let h1 = match verify_page(MAINNET_205501) {
        Ok(h) => h,
        Err(e) => panic!("verify_page 205501 failed: {e}"),
    };
    let pow0 = match extract_pow_artifact_jam(MAINNET_205500) {
        Ok(p) => p,
        Err(e) => panic!("extract pow0 failed: {e}"),
    };
    let pow1 = match extract_pow_artifact_jam(MAINNET_205501) {
        Ok(p) => p,
        Err(e) => panic!("extract pow1 failed: {e}"),
    };
    let pack_bytes = match encode_header_pack(&[(&h0, &pow0), (&h1, &pow1)]) {
        Ok(b) => b,
        Err(e) => panic!("encode_header_pack failed: {e}"),
    };
    let mut bad_pack = pack_bytes.clone();
    let mid = bad_pack.len() - 10;
    bad_pack[mid] ^= 0xff;
    let (s2, cards) = reduce(
        s2,
        Event::ProofPack {
            request_id: RequestId(23),
            bytes: bad_pack,
        },
    );
    assert!(matches!(
        cards.as_slice(),
        [Card::ProofPackRejected {
            request_id: RequestId(23),
            ..
        }]
    ));
    assert!(s2.verified_tip().is_none());

    let (s2, cards) = reduce(
        s2,
        Event::ProofPack {
            request_id: RequestId(24),
            bytes: pack_bytes,
        },
    );
    assert!(matches!(
        cards.as_slice(),
        [Card::ProofPackVerified {
            request_id: RequestId(24),
            first_height: 205_500,
            last_height: 205_501,
            tip,
            reorg_fork_height: None,
        }] if tip.height() == 205_501
    ));
    assert_eq!(s2.verified_header_count(), 2);
    let h500_id = match s2.verified_header(205_500) {
        Some(h) => h.block_id(),
        None => panic!("expected #205,500"),
    };
    let h501_id = match s2.verified_header(205_501) {
        Some(h) => h.block_id(),
        None => panic!("expected #205,501"),
    };

    // 6. NKS1 tag 0x02 (NPK1 pack anchor): restores BOTH #205,500 & #205,501; 1-byte flip -> SaveError::Verify.
    let (s2, _) = reduce(
        s2,
        Event::SetWatchlist {
            entries: vec![watched],
        },
    );
    let saved_pack = match s2.on_save() {
        Ok(b) => b,
        Err(e) => panic!("on_save pack failed: {e}"),
    };
    let loaded_pack = match KernelState::on_load(&saved_pack) {
        Ok(st) => st,
        Err(e) => panic!("on_load pack failed: {e}"),
    };
    assert_eq!(loaded_pack.verified_header_count(), 2);
    assert_eq!(
        loaded_pack.verified_header(205_500).map(|h| h.block_id()),
        Some(h500_id)
    );
    assert_eq!(
        loaded_pack.verified_header(205_501).map(|h| h.block_id()),
        Some(h501_id)
    );
    assert_eq!(
        loaded_pack.verified_tip().map(|h| h.height()),
        Some(205_501)
    );

    let mut tampered_pack = saved_pack;
    let last_p = tampered_pack.len() - 1;
    tampered_pack[last_p] ^= 0x01;
    assert!(matches!(
        KernelState::on_load(&tampered_pack),
        Err(SaveError::Verify(_))
    ));

    // 7. Watchlist privacy + k-of-n filter quorum (hit at #205,500, near-miss at #205,501) +
    //    filter divergence (ConflictingFilterBatch) + spoofed block_id + wrong range!
    let f500_hit = match BlockFilter::encode(205_500, h500_id, &[watched]) {
        Ok(f) => f,
        Err(e) => panic!("{e}"),
    };
    let f501_miss = match BlockFilter::encode(205_501, h501_id, &[near_miss]) {
        Ok(f) => f,
        Err(e) => panic!("{e}"),
    };
    let batch_good = match encode_filter_batch(&[f500_hit, f501_miss.clone()]) {
        Ok(b) => b,
        Err(e) => panic!("{e}"),
    };
    let f500_censor = match BlockFilter::encode(205_500, h500_id, &[]) {
        Ok(f) => f,
        Err(e) => panic!("{e}"),
    };
    let batch_censor = match encode_filter_batch(&[f500_censor, f501_miss]) {
        Ok(b) => b,
        Err(e) => panic!("{e}"),
    };

    let (s2, cards) = reduce(
        s2,
        Event::StartFilterSync {
            request_id: RequestId(30),
            from_height: 205_500,
            to_height: 205_501,
        },
    );
    // Typed match proving FetchFilters carries ONLY (request_id, upstream, from_height, to_height) — zero watchlist!
    assert_eq!(
        cards,
        vec![
            Card::FetchFilters {
                request_id: RequestId(30),
                upstream: UpstreamId(0),
                from_height: 205_500,
                to_height: 205_501,
            },
            Card::FetchFilters {
                request_id: RequestId(30),
                upstream: UpstreamId(1),
                from_height: 205_500,
                to_height: 205_501,
            },
        ]
    );
    let (s2, cards) = reduce(
        s2,
        Event::FilterBatch {
            request_id: RequestId(30),
            upstream: UpstreamId(0),
            bytes: batch_good.clone(),
        },
    );
    assert!(cards.is_empty());
    let (s2, cards) = reduce(
        s2,
        Event::FilterBatch {
            request_id: RequestId(30),
            upstream: UpstreamId(1),
            bytes: batch_good.clone(),
        },
    );
    assert!(matches!(
        cards.as_slice(),
        [Card::FilterScanResolved {
            request_id: RequestId(30),
            from_height: 205_500,
            to_height: 205_501,
            outcome: QuorumOutcome::Quorum(qv),
        }] if qv.value == vec![205_500] && qv.agreeing == vec![UpstreamId(0), UpstreamId(1)]
    ));

    // Disagreeing 2-of-2 filter batches -> Divergence::ConflictingFilterBatch.
    let (s2, _) = reduce(
        s2,
        Event::StartFilterSync {
            request_id: RequestId(31),
            from_height: 205_500,
            to_height: 205_501,
        },
    );
    let (s2, _) = reduce(
        s2,
        Event::FilterBatch {
            request_id: RequestId(31),
            upstream: UpstreamId(0),
            bytes: batch_good,
        },
    );
    let (s2, cards) = reduce(
        s2,
        Event::FilterBatch {
            request_id: RequestId(31),
            upstream: UpstreamId(1),
            bytes: batch_censor,
        },
    );
    assert!(matches!(
        cards.as_slice(),
        [Card::FilterScanResolved {
            request_id: RequestId(31),
            outcome: QuorumOutcome::Divergence(div),
            ..
        }] if matches!(**div, Divergence::ConflictingFilterBatch { .. })
    ));

    // Spoofed block_id & wrong height range fail closed inside FilterSync.
    let spoofed_f = match BlockFilter::encode(205_500, d(9999), &[]) {
        Ok(f) => f,
        Err(e) => panic!("{e}"),
    };
    let spoofed_batch = match encode_filter_batch(&[spoofed_f]) {
        Ok(b) => b,
        Err(e) => panic!("{e}"),
    };
    let wrong_range_f = match BlockFilter::encode(205_501, h501_id, &[]) {
        Ok(f) => f,
        Err(e) => panic!("{e}"),
    };
    let wrong_range_batch = match encode_filter_batch(&[wrong_range_f]) {
        Ok(b) => b,
        Err(e) => panic!("{e}"),
    };
    let (s2, _) = reduce(
        s2,
        Event::StartFilterSync {
            request_id: RequestId(32),
            from_height: 205_500,
            to_height: 205_500,
        },
    );
    let (s2, _) = reduce(
        s2,
        Event::FilterBatch {
            request_id: RequestId(32),
            upstream: UpstreamId(0),
            bytes: spoofed_batch,
        },
    );
    let (s2, cards) = reduce(
        s2,
        Event::FilterBatch {
            request_id: RequestId(32),
            upstream: UpstreamId(1),
            bytes: wrong_range_batch,
        },
    );
    assert!(matches!(
        cards.as_slice(),
        [Card::FilterScanResolved {
            request_id: RequestId(32),
            outcome: QuorumOutcome::QuorumNotMet(nm),
            ..
        }] if nm.ok_count == 0
            && matches!(nm.failures[0], (UpstreamId(0), UpstreamFailure::Filter(FilterError::BlockIdMismatch { height: 205_500, .. })))
            && matches!(nm.failures[1], (UpstreamId(1), UpstreamFailure::Filter(FilterError::RangeMismatch { .. })))
    ));

    // 8. MAX_IN_FLIGHT_FILTER_SYNCS + 1 cap & dynamic recovery after completion.
    let mut s_cap = s2;
    for i in 0..MAX_IN_FLIGHT_FILTER_SYNCS {
        let (next, c) = reduce(
            s_cap,
            Event::StartFilterSync {
                request_id: RequestId(100 + i as u64),
                from_height: 205_500,
                to_height: 205_500,
            },
        );
        assert_eq!(c.len(), 2);
        s_cap = next;
    }
    let (s_cap, cards) = reduce(
        s_cap,
        Event::StartFilterSync {
            request_id: RequestId(200),
            from_height: 205_500,
            to_height: 205_500,
        },
    );
    assert_eq!(
        cards,
        vec![Card::EventRejected {
            request_id: Some(RequestId(200)),
            reason: ReducerError::TooManyInFlightRequests,
        }]
    );
    // Complete one filter sync via timeout -> dynamic count drops and RequestId(200) is accepted!
    let (s_cap, _) = reduce(
        s_cap,
        Event::UpstreamFailed {
            request_id: RequestId(100),
            upstream: UpstreamId(0),
            failure: TransportFailure::Timeout,
        },
    );
    let (s_cap, _) = reduce(
        s_cap,
        Event::UpstreamFailed {
            request_id: RequestId(100),
            upstream: UpstreamId(1),
            failure: TransportFailure::Timeout,
        },
    );
    let (_s_cap, cards) = reduce(
        s_cap,
        Event::StartFilterSync {
            request_id: RequestId(200),
            from_height: 205_500,
            to_height: 205_500,
        },
    );
    assert_eq!(cards.len(), 2);
}

#[test]
fn query_timeout_partial_outage_split_brain_occupancy_and_broadcast() {
    // 1. 2-of-3 GetBlocks: upstream 2 times out, 0 & 1 agree -> Quorum!
    let s3 = KernelState::init(kofn(2, &[0, 1, 2]), SkewPolicy::default_policy());
    let (s3, cards) = reduce(
        s3,
        Event::StartQuery {
            request_id: RequestId(1),
            query: ReadRpc::GetBlocks {
                limit: 10,
                max_bytes: 0,
                page: None,
            },
        },
    );
    assert_eq!(cards.len(), 3);

    // Duplicate RequestId across StartQuery, StartFilterSync, AND synchronous ProofPack -> DuplicateRequestId!
    let (s3, dup_pack) = reduce(
        s3,
        Event::ProofPack {
            request_id: RequestId(1),
            bytes: vec![],
        },
    );
    assert_eq!(
        dup_pack,
        vec![Card::EventRejected {
            request_id: Some(RequestId(1)),
            reason: ReducerError::DuplicateRequestId(RequestId(1)),
        }]
    );

    // Wrong RpcKind & duplicate upstream reply -> EventRejected, in-flight request intact.
    let (s3, wrong_rpc) = reduce(
        s3,
        Event::ProtoFrame {
            request_id: RequestId(1),
            upstream: UpstreamId(0),
            rpc: RpcKind::WalletGetBalance,
            bytes: vec![],
        },
    );
    assert_eq!(
        wrong_rpc,
        vec![Card::EventRejected {
            request_id: Some(RequestId(1)),
            reason: ReducerError::RpcKindMismatch {
                request_id: RequestId(1),
                expected: RpcKind::GetBlocks,
                observed: RpcKind::WalletGetBalance,
            },
        }]
    );

    let blk_ok = encode_blocks_resp(205_500, &[(205_500, 500, 499)], "t");
    let (s3, _) = reduce(
        s3,
        Event::ProtoFrame {
            request_id: RequestId(1),
            upstream: UpstreamId(0),
            rpc: RpcKind::GetBlocks,
            bytes: blk_ok.clone(),
        },
    );
    let (s3, dup_up) = reduce(
        s3,
        Event::ProtoFrame {
            request_id: RequestId(1),
            upstream: UpstreamId(0),
            rpc: RpcKind::GetBlocks,
            bytes: blk_ok.clone(),
        },
    );
    assert_eq!(
        dup_up,
        vec![Card::EventRejected {
            request_id: Some(RequestId(1)),
            reason: ReducerError::DuplicateUpstreamReply {
                request_id: RequestId(1),
                upstream: UpstreamId(0),
            },
        }]
    );
    let (s3, c2) = reduce(
        s3,
        Event::ProtoFrame {
            request_id: RequestId(1),
            upstream: UpstreamId(1),
            rpc: RpcKind::GetBlocks,
            bytes: blk_ok.clone(),
        },
    );
    // Wait for upstream 2 before resolving!
    assert!(c2.is_empty());
    let (s3, c3) = reduce(
        s3,
        Event::UpstreamFailed {
            request_id: RequestId(1),
            upstream: UpstreamId(2),
            failure: TransportFailure::Timeout,
        },
    );
    assert!(matches!(
        c3.as_slice(),
        [Card::QueryResolved {
            request_id: RequestId(1),
            result: QueryResult::Blocks {
                outcome: QuorumOutcome::Quorum(qv),
                next_cursor: Some(PageCursorId(1)),
            },
        }] if qv.agreeing == vec![UpstreamId(0), UpstreamId(1)]
    ));

    // 2. 2-of-3 split-brain GetBlocks: 0 & 1 agree (cards empty after 2nd!), 2 conflicts -> Divergence!
    let blk_evil = encode_blocks_resp(205_500, &[(205_500, 999, 499)], "t2");
    let (s3, _) = reduce(
        s3,
        Event::StartQuery {
            request_id: RequestId(2),
            query: ReadRpc::GetBlocks {
                limit: 10,
                max_bytes: 0,
                page: None,
            },
        },
    );
    let (s3, _) = reduce(
        s3,
        Event::ProtoFrame {
            request_id: RequestId(2),
            upstream: UpstreamId(0),
            rpc: RpcKind::GetBlocks,
            bytes: blk_ok.clone(),
        },
    );
    let (s3, c_wait) = reduce(
        s3,
        Event::ProtoFrame {
            request_id: RequestId(2),
            upstream: UpstreamId(1),
            rpc: RpcKind::GetBlocks,
            bytes: blk_ok,
        },
    );
    assert!(c_wait.is_empty());
    let (_s3, c_div) = reduce(
        s3,
        Event::ProtoFrame {
            request_id: RequestId(2),
            upstream: UpstreamId(2),
            rpc: RpcKind::GetBlocks,
            bytes: blk_evil,
        },
    );
    assert!(matches!(
        c_div.as_slice(),
        [Card::QueryResolved {
            request_id: RequestId(2),
            result: QueryResult::Blocks {
                outcome: QuorumOutcome::Divergence(_),
                next_cursor: None,
            },
        }]
    ));

    // 3. 2-of-2 timeout -> QuorumNotMet; 2-of-2 Broadcast partial acceptance -> accepted [0], failed [(1, Timeout)].
    let s2 = KernelState::init(kofn(2, &[0, 1]), SkewPolicy::default_policy());
    let (s2, _) = reduce(
        s2,
        Event::StartQuery {
            request_id: RequestId(3),
            query: ReadRpc::TransactionAccepted { tx_id: d(1) },
        },
    );
    let ack_true = pb_pub::TransactionAcceptedResponse {
        result: Some(pb_pub::transaction_accepted_response::Result::Accepted(
            true,
        )),
    }
    .encode_to_vec();
    let (s2, _) = reduce(
        s2,
        Event::ProtoFrame {
            request_id: RequestId(3),
            upstream: UpstreamId(0),
            rpc: RpcKind::TransactionAccepted,
            bytes: ack_true,
        },
    );
    let (s2, c_nm) = reduce(
        s2,
        Event::UpstreamFailed {
            request_id: RequestId(3),
            upstream: UpstreamId(1),
            failure: TransportFailure::Timeout,
        },
    );
    assert!(matches!(
        c_nm.as_slice(),
        [Card::QueryResolved {
            request_id: RequestId(3),
            result: QueryResult::TransactionAccepted(QuorumOutcome::QuorumNotMet(_)),
        }]
    ));

    let (s2, bc_cards) = reduce(
        s2,
        Event::StartBroadcast {
            request_id: RequestId(4),
            tx_id: d(55),
            raw_tx_bytes: vec![1, 2, 3],
        },
    );
    assert_eq!(bc_cards.len(), 2);
    let send_ack = pb_pub::WalletSendTransactionResponse {
        result: Some(pb_pub::wallet_send_transaction_response::Result::Ack(
            pb_v1::Acknowledged {},
        )),
    }
    .encode_to_vec();
    let (s2, _) = reduce(
        s2,
        Event::ProtoFrame {
            request_id: RequestId(4),
            upstream: UpstreamId(0),
            rpc: RpcKind::WalletSendTransaction,
            bytes: send_ack,
        },
    );
    let (s2, bc_done) = reduce(
        s2,
        Event::UpstreamFailed {
            request_id: RequestId(4),
            upstream: UpstreamId(1),
            failure: TransportFailure::Timeout,
        },
    );
    assert_eq!(
        bc_done,
        vec![Card::BroadcastResolved {
            request_id: RequestId(4),
            summary: BroadcastSummary {
                accepted: vec![UpstreamId(0)],
                failed: vec![(UpstreamId(1), UpstreamFailure::Timeout)],
            },
        }]
    );

    // 4. MAX_IN_FLIGHT_HEADER_TIPS + 1 cap & dynamic recovery after resolution.
    let mut s_ht = s2;
    for i in 0..MAX_IN_FLIGHT_HEADER_TIPS {
        let (next, c) = reduce(
            s_ht,
            Event::StartHeaderTip {
                request_id: RequestId(50 + i as u64),
            },
        );
        assert_eq!(c.len(), 2);
        s_ht = next;
    }
    let (s_ht, rejected) = reduce(
        s_ht,
        Event::StartHeaderTip {
            request_id: RequestId(99),
        },
    );
    assert_eq!(
        rejected,
        vec![Card::EventRejected {
            request_id: Some(RequestId(99)),
            reason: ReducerError::TooManyInFlightRequests,
        }]
    );
    let (s_ht, _) = reduce(
        s_ht,
        Event::UpstreamFailed {
            request_id: RequestId(50),
            upstream: UpstreamId(0),
            failure: TransportFailure::Transport,
        },
    );
    let (s_ht, _) = reduce(
        s_ht,
        Event::UpstreamFailed {
            request_id: RequestId(50),
            upstream: UpstreamId(1),
            failure: TransportFailure::Transport,
        },
    );
    let (s_ht, recovered) = reduce(
        s_ht,
        Event::StartHeaderTip {
            request_id: RequestId(99),
        },
    );
    assert_eq!(recovered.len(), 2);

    // 5. SetWatchlist > MAX_WATCHLIST_LEN & invalid SchnorrPubkey belt -> EventRejected.
    let huge_wl: Vec<Identity> = (0..=MAX_WATCHLIST_LEN)
        .map(|i| Identity::FirstName(d(i as u64 + 1)))
        .collect();
    let (s_ht, wl_big) = reduce(s_ht, Event::SetWatchlist { entries: huge_wl });
    assert_eq!(
        wl_big,
        vec![Card::EventRejected {
            request_id: None,
            reason: ReducerError::WatchlistTooLarge,
        }]
    );
    let bad_id = Identity::LegacyPubkey(SchnorrPubkey {
        x: [GOLDILOCKS_P, 0, 0, 0, 0, 0],
        y: [0; 6],
    });
    let (_s_ht, wl_bad) = reduce(
        s_ht,
        Event::SetWatchlist {
            entries: vec![bad_id],
        },
    );
    assert_eq!(
        wl_bad,
        vec![Card::EventRejected {
            request_id: None,
            reason: ReducerError::InvalidIdentity(MoldError::BeltOutOfField(GOLDILOCKS_P)),
        }]
    );
}

#[test]
fn opaque_per_upstream_cursors_alignment_and_monotonicity() {
    let sel_a = Identity::FirstName(d(1));
    let sel_b = Identity::FirstName(d(2));
    let s = KernelState::init(kofn(2, &[0, 1]), SkewPolicy::default_policy());

    // Page 1 WalletGetBalance with distinct opaque tokens "tok-a" / "tok-b" -> mints PageCursorId(1).
    let (s, _) = reduce(
        s,
        Event::StartQuery {
            request_id: RequestId(1),
            query: ReadRpc::WalletGetBalance {
                selector: sel_a,
                limit: 10,
                max_bytes: 0,
                page: None,
            },
        },
    );
    let (s, _) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(1),
            upstream: UpstreamId(0),
            rpc: RpcKind::WalletGetBalance,
            bytes: encode_balance_resp(205_500, 500, 1, &[10, 20], "tok-a"),
        },
    );
    let (s, cards) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(1),
            upstream: UpstreamId(1),
            rpc: RpcKind::WalletGetBalance,
            bytes: encode_balance_resp(205_500, 500, 1, &[10, 20], "tok-b"),
        },
    );
    assert!(matches!(
        cards.as_slice(),
        [Card::QueryResolved {
            request_id: RequestId(1),
            result: QueryResult::Balance {
                outcome: QuorumOutcome::Quorum(_),
                next_cursor: Some(PageCursorId(1)),
            },
        }]
    ));

    // CursorKindMismatch, CursorSelectorMismatch, UnknownCursor.
    let (s, c_kind) = reduce(
        s,
        Event::StartQuery {
            request_id: RequestId(2),
            query: ReadRpc::GetBlocks {
                limit: 10,
                max_bytes: 0,
                page: Some(PageCursorId(1)),
            },
        },
    );
    assert_eq!(
        c_kind,
        vec![Card::QueryFailed {
            request_id: RequestId(2),
            reason: QueryFailure::CursorKindMismatch(PageCursorId(1)),
        }]
    );
    let (s, c_sel) = reduce(
        s,
        Event::StartQuery {
            request_id: RequestId(3),
            query: ReadRpc::WalletGetBalance {
                selector: sel_b,
                limit: 10,
                max_bytes: 0,
                page: Some(PageCursorId(1)),
            },
        },
    );
    assert_eq!(
        c_sel,
        vec![Card::QueryFailed {
            request_id: RequestId(3),
            reason: QueryFailure::CursorSelectorMismatch(PageCursorId(1)),
        }]
    );
    let (s, c_unk) = reduce(
        s,
        Event::StartQuery {
            request_id: RequestId(4),
            query: ReadRpc::WalletGetBalance {
                selector: sel_a,
                limit: 10,
                max_bytes: 0,
                page: Some(PageCursorId(999)),
            },
        },
    );
    assert_eq!(
        c_unk,
        vec![Card::QueryFailed {
            request_id: RequestId(4),
            reason: QueryFailure::UnknownCursor(PageCursorId(999)),
        }]
    );

    // Page 2 dispatches "tok-a" strictly to UpstreamId(0) and "tok-b" strictly to UpstreamId(1).
    let (s, p2_cards) = reduce(
        s,
        Event::StartQuery {
            request_id: RequestId(5),
            query: ReadRpc::WalletGetBalance {
                selector: sel_a,
                limit: 10,
                max_bytes: 0,
                page: Some(PageCursorId(1)),
            },
        },
    );
    assert_eq!(
        p2_cards,
        vec![
            Card::CallRpc {
                request_id: RequestId(5),
                upstream: UpstreamId(0),
                call: ReadRpc::WalletGetBalance {
                    selector: sel_a,
                    limit: 10,
                    max_bytes: 0,
                    page: "tok-a".into(),
                },
            },
            Card::CallRpc {
                request_id: RequestId(5),
                upstream: UpstreamId(1),
                call: ReadRpc::WalletGetBalance {
                    selector: sel_a,
                    limit: 10,
                    max_bytes: 0,
                    page: "tok-b".into(),
                },
            },
        ]
    );

    // Page 2 note replay (seed 20 <= last_note_name seed 20) -> CursorProgressViolation!
    let (s, _) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(5),
            upstream: UpstreamId(0),
            rpc: RpcKind::WalletGetBalance,
            bytes: encode_balance_resp(205_500, 500, 1, &[20, 30], ""),
        },
    );
    let (s, c_replay) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(5),
            upstream: UpstreamId(1),
            rpc: RpcKind::WalletGetBalance,
            bytes: encode_balance_resp(205_500, 500, 1, &[20, 30], ""),
        },
    );
    assert_eq!(
        c_replay,
        vec![Card::QueryFailed {
            request_id: RequestId(5),
            reason: QueryFailure::CursorProgressViolation(PageCursorId(1)),
        }]
    );

    // Page 2 snapshot drift (height 205_501 != expected 205_500) -> SnapshotCursorMismatch!
    let (s, _) = reduce(
        s,
        Event::StartQuery {
            request_id: RequestId(6),
            query: ReadRpc::WalletGetBalance {
                selector: sel_a,
                limit: 10,
                max_bytes: 0,
                page: Some(PageCursorId(1)),
            },
        },
    );
    let (s, _) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(6),
            upstream: UpstreamId(0),
            rpc: RpcKind::WalletGetBalance,
            bytes: encode_balance_resp(205_501, 501, 1, &[30], ""),
        },
    );
    let (s, c_drift) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(6),
            upstream: UpstreamId(1),
            rpc: RpcKind::WalletGetBalance,
            bytes: encode_balance_resp(205_501, 501, 1, &[30], ""),
        },
    );
    assert_eq!(
        c_drift,
        vec![Card::QueryFailed {
            request_id: RequestId(6),
            reason: QueryFailure::SnapshotCursorMismatch {
                cursor: PageCursorId(1),
                expected_height: 205_500,
                expected_block_id: d(500),
                observed_height: 205_501,
                observed_block_id: d(501),
            },
        }]
    );

    // GetBlocks misaligned tip-skew (upstream 0 floor 205_500 vs upstream 1 floor 205_499) -> next_cursor == None!
    let (s, _) = reduce(
        s,
        Event::StartQuery {
            request_id: RequestId(7),
            query: ReadRpc::GetBlocks {
                limit: 2,
                max_bytes: 0,
                page: None,
            },
        },
    );
    let (s, _) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(7),
            upstream: UpstreamId(0),
            rpc: RpcKind::GetBlocks,
            bytes: encode_blocks_resp(205_501, &[(205_501, 501, 500), (205_500, 500, 499)], "t0"),
        },
    );
    let (s, c_misaligned) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(7),
            upstream: UpstreamId(1),
            rpc: RpcKind::GetBlocks,
            bytes: encode_blocks_resp(205_500, &[(205_500, 500, 499), (205_499, 499, 498)], "t1"),
        },
    );
    assert!(matches!(
        c_misaligned.as_slice(),
        [Card::QueryResolved {
            request_id: RequestId(7),
            result: QueryResult::Blocks {
                outcome: QuorumOutcome::Quorum(_),
                next_cursor: None,
            },
        }]
    ));

    // Aligned GetBlocks -> mints cursor; Page 2 with non-decrementing height -> CursorProgressViolation!
    let (s, _) = reduce(
        s,
        Event::StartQuery {
            request_id: RequestId(8),
            query: ReadRpc::GetBlocks {
                limit: 2,
                max_bytes: 0,
                page: None,
            },
        },
    );
    let aligned = encode_blocks_resp(205_500, &[(205_500, 500, 499), (205_499, 499, 498)], "b0");
    let (s, _) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(8),
            upstream: UpstreamId(0),
            rpc: RpcKind::GetBlocks,
            bytes: aligned.clone(),
        },
    );
    let (s, c_aligned) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(8),
            upstream: UpstreamId(1),
            rpc: RpcKind::GetBlocks,
            bytes: aligned,
        },
    );
    let blocks_cid = match c_aligned.as_slice() {
        [Card::QueryResolved {
            result:
                QueryResult::Blocks {
                    next_cursor: Some(cid),
                    ..
                },
            ..
        }] => *cid,
        other => panic!("expected minted blocks cursor, got {other:?}"),
    };

    let (s, _) = reduce(
        s,
        Event::StartQuery {
            request_id: RequestId(9),
            query: ReadRpc::GetBlocks {
                limit: 2,
                max_bytes: 0,
                page: Some(blocks_cid),
            },
        },
    );
    // Replay height 205_499 instead of 205_498 -> CursorProgressViolation!
    let replay_blk = encode_blocks_resp(205_500, &[(205_499, 499, 498)], "");
    let (s, _) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(9),
            upstream: UpstreamId(0),
            rpc: RpcKind::GetBlocks,
            bytes: replay_blk.clone(),
        },
    );
    let (_s, c_blk_replay) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(9),
            upstream: UpstreamId(1),
            rpc: RpcKind::GetBlocks,
            bytes: replay_blk,
        },
    );
    assert_eq!(
        c_blk_replay,
        vec![Card::QueryFailed {
            request_id: RequestId(9),
            reason: QueryFailure::CursorProgressViolation(blocks_cid),
        }]
    );
}

#[test]
fn reducer_enforces_request_binding_and_verified_header_commitment_cross_checks() {
    use nocket_core::reducer::pack_verified_pages;
    use nocket_core::rpc::BlockSelector;

    // Seed a 2-of-3 kernel with real verified mainnet #206,291..=#206,293 so verified_headers
    // holds authentic PoW headers and commitments.
    let pages: [&[u8]; 3] = [
        include_bytes!("../../nocket-pow/tests/fixtures/mainnet_aipow_206291.jam"),
        include_bytes!("../../nocket-pow/tests/fixtures/mainnet_zkpow_206292.jam"),
        include_bytes!("../../nocket-pow/tests/fixtures/mainnet_aipow_206293.jam"),
    ];
    let pack_291_293 = match pack_verified_pages(&pages) {
        Ok(p) => p,
        Err(e) => panic!("pack 291..=293 failed: {e}"),
    };
    let s = KernelState::init(kofn(2, &[0, 1, 2]), SkewPolicy::default_policy());
    let (s, pack_cards) = reduce(
        s,
        Event::ProofPack {
            request_id: RequestId(1),
            bytes: pack_291_293.bytes,
        },
    );
    assert!(matches!(
        pack_cards.as_slice(),
        [Card::ProofPackVerified {
            first_height: 206_291,
            last_height: 206_293,
            ..
        }]
    ));
    let h291 = match s.verified_header(206_291) {
        Some(h) => h.clone(),
        None => panic!("missing h291"),
    };
    let h292 = match s.verified_header(206_292) {
        Some(h) => h.clone(),
        None => panic!("missing h292"),
    };
    let h293 = match s.verified_header(206_293) {
        Some(h) => h.clone(),
        None => panic!("missing h293"),
    };

    let encode_bal_for_block = |height: u64, block_id: Digest, first_seed: u64, last_seed: u64| {
        let first = d(first_seed);
        let last = d(last_seed);
        pb_pub::WalletGetBalanceResponse {
            result: Some(pb_pub::wallet_get_balance_response::Result::Balance(
                pb_v2::Balance {
                    notes: vec![pb_v2::BalanceEntry {
                        name: Some(pb_v1::Name {
                            first: Some(pb_hash(first)),
                            last: Some(pb_hash(last)),
                        }),
                        note: Some(pb_v2::Note {
                            note_version: Some(pb_v2::note::NoteVersion::V1(pb_v2::NoteV1 {
                                version: Some(pb_v1::NoteVersion { value: 1 }),
                                origin_page: Some(pb_v1::BlockHeight {
                                    value: height.min(206_291),
                                }),
                                name: Some(pb_v1::Name {
                                    first: Some(pb_hash(first)),
                                    last: Some(pb_hash(last)),
                                }),
                                note_data: Some(pb_v2::NoteData { entries: vec![] }),
                                assets: Some(pb_v1::Nicks { value: 500 }),
                            })),
                        }),
                    }],
                    height: Some(pb_v1::BlockHeight { value: height }),
                    block_id: Some(pb_hash(block_id)),
                    page: Some(pb_v1::PageResponse {
                        next_page_token: String::new(),
                    }),
                },
            )),
        }
        .encode_to_vec()
    };

    // 1. 2-of-3 WalletGetBalance: 1 Byzantine upstream returns wrong first_name -> isolated as Mold
    //    so 2 honest upstreams at verified #206,293 succeed without false Divergence!
    let (s, _) = reduce(
        s,
        Event::StartQuery {
            request_id: RequestId(10),
            query: ReadRpc::WalletGetBalance {
                selector: Identity::FirstName(d(1)),
                limit: 10,
                max_bytes: 0,
                page: None,
            },
        },
    );
    let good_bal = encode_bal_for_block(206_293, h293.block_id(), 1, 10);
    let wrong_fn_bal = encode_bal_for_block(206_293, h293.block_id(), 99, 10);
    let (s, _) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(10),
            upstream: UpstreamId(0),
            rpc: RpcKind::WalletGetBalance,
            bytes: good_bal.clone(),
        },
    );
    let (s, _) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(10),
            upstream: UpstreamId(1),
            rpc: RpcKind::WalletGetBalance,
            bytes: good_bal,
        },
    );
    let (s, c_bal_iso) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(10),
            upstream: UpstreamId(2),
            rpc: RpcKind::WalletGetBalance,
            bytes: wrong_fn_bal,
        },
    );
    assert!(matches!(
        c_bal_iso.as_slice(),
        [Card::QueryResolved {
            request_id: RequestId(10),
            result: QueryResult::Balance {
                outcome: QuorumOutcome::Quorum(q),
                ..
            },
        }] if q.agreeing == vec![UpstreamId(0), UpstreamId(1)]
    ));

    // 2. Colluding Balance quorum contradicting verified #206,293 block_id -> VerifiedHeaderMismatch.
    let (s, _) = reduce(
        s,
        Event::StartQuery {
            request_id: RequestId(11),
            query: ReadRpc::WalletGetBalance {
                selector: Identity::FirstName(d(1)),
                limit: 10,
                max_bytes: 0,
                page: None,
            },
        },
    );
    let spoof_bal = encode_bal_for_block(206_293, d(9999), 1, 10);
    let (s, _) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(11),
            upstream: UpstreamId(0),
            rpc: RpcKind::WalletGetBalance,
            bytes: spoof_bal.clone(),
        },
    );
    let (s, _) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(11),
            upstream: UpstreamId(1),
            rpc: RpcKind::WalletGetBalance,
            bytes: spoof_bal.clone(),
        },
    );
    let (s, c_bal_mismatch) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(11),
            upstream: UpstreamId(2),
            rpc: RpcKind::WalletGetBalance,
            bytes: spoof_bal,
        },
    );
    assert_eq!(
        c_bal_mismatch,
        vec![Card::QueryFailed {
            request_id: RequestId(11),
            reason: QueryFailure::VerifiedHeaderMismatch {
                height: 206_293,
                field: "block_id",
                expected_block_id: h293.block_id(),
                observed_block_id: d(9999),
            },
        }]
    );

    // 3. Stale Balance snapshot (> max_height_skew=2 behind verified_tip 206_293) -> StaleSnapshot.
    let (s, _) = reduce(
        s,
        Event::StartQuery {
            request_id: RequestId(12),
            query: ReadRpc::WalletGetBalance {
                selector: Identity::FirstName(d(1)),
                limit: 10,
                max_bytes: 0,
                page: None,
            },
        },
    );
    let stale_bal = encode_bal_for_block(206_200, d(200), 1, 10);
    let (s, _) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(12),
            upstream: UpstreamId(0),
            rpc: RpcKind::WalletGetBalance,
            bytes: stale_bal.clone(),
        },
    );
    let (s, _) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(12),
            upstream: UpstreamId(1),
            rpc: RpcKind::WalletGetBalance,
            bytes: stale_bal.clone(),
        },
    );
    let (s, c_bal_stale) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(12),
            upstream: UpstreamId(2),
            rpc: RpcKind::WalletGetBalance,
            bytes: stale_bal,
        },
    );
    assert_eq!(
        c_bal_stale,
        vec![Card::QueryFailed {
            request_id: RequestId(12),
            reason: QueryFailure::StaleSnapshot {
                snapshot_height: 206_200,
                verified_height: 206_293,
                max_allowed_skew: 2,
            },
        }]
    );

    // 4. GetBlocks: empty page-1 rejected as StaleSnapshot, AND forged tx_ids_root at #206,292 rejected!
    let (s, _) = reduce(
        s,
        Event::StartQuery {
            request_id: RequestId(13),
            query: ReadRpc::GetBlocks {
                limit: 5,
                max_bytes: 0,
                page: None,
            },
        },
    );
    let empty_blocks = encode_blocks_resp(206_293, &[], "");
    let (s, _) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(13),
            upstream: UpstreamId(0),
            rpc: RpcKind::GetBlocks,
            bytes: empty_blocks.clone(),
        },
    );
    let (s, _) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(13),
            upstream: UpstreamId(1),
            rpc: RpcKind::GetBlocks,
            bytes: empty_blocks.clone(),
        },
    );
    let (s, c_empty_blks) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(13),
            upstream: UpstreamId(2),
            rpc: RpcKind::GetBlocks,
            bytes: empty_blocks,
        },
    );
    assert!(matches!(
        c_empty_blks.as_slice(),
        [Card::QueryFailed {
            request_id: RequestId(13),
            reason: QueryFailure::StaleSnapshot { .. },
        }]
    ));

    // Adjacent height linkage: forged #206,294 with wrong parent != h293.block_id() -> prev_block_id mismatch!
    let (s, _) = reduce(
        s,
        Event::StartQuery {
            request_id: RequestId(14),
            query: ReadRpc::GetBlocks {
                limit: 1,
                max_bytes: 0,
                page: None,
            },
        },
    );
    let forged_294 = pb_pub::GetBlocksResponse {
        result: Some(pb_pub::get_blocks_response::Result::Blocks(
            pb_pub::BlocksData {
                blocks: vec![pb_pub::BlockEntry {
                    block_id: Some(pb_hash(d(294))),
                    height: 206_294,
                    parent: Some(pb_hash(d(9999))), // wrong parent!
                    timestamp: h293.timestamp() + 1,
                    tx_ids: vec![],
                }],
                current_height: 206_294,
                page: Some(pb_v1::PageResponse {
                    next_page_token: "t".into(),
                }),
            },
        )),
    }
    .encode_to_vec();
    let (s, _) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(14),
            upstream: UpstreamId(0),
            rpc: RpcKind::GetBlocks,
            bytes: forged_294.clone(),
        },
    );
    let (s, _) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(14),
            upstream: UpstreamId(1),
            rpc: RpcKind::GetBlocks,
            bytes: forged_294.clone(),
        },
    );
    let (s, c_adj_parent) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(14),
            upstream: UpstreamId(2),
            rpc: RpcKind::GetBlocks,
            bytes: forged_294,
        },
    );
    assert_eq!(
        c_adj_parent,
        vec![Card::QueryFailed {
            request_id: RequestId(14),
            reason: QueryFailure::VerifiedHeaderMismatch {
                height: 206_294,
                field: "prev_block_id",
                expected_block_id: h293.block_id(),
                observed_block_id: d(9999),
            },
        }]
    );

    // Adjacent lower height linkage: forged #206,290 with block_id != h291.parent() -> next_parent mismatch!
    let (s, _) = reduce(
        s,
        Event::StartQuery {
            request_id: RequestId(15),
            query: ReadRpc::GetTransactionBlock { tx_id: d(77) },
        },
    );
    let forged_tx_290 = pb_pub::GetTransactionBlockResponse {
        result: Some(pb_pub::get_transaction_block_response::Result::Block(
            pb_pub::TransactionBlockData {
                block_id: Some(pb_hash(d(290))), // != h291.parent()
                height: 206_290,
                parent: Some(pb_hash(d(289))),
                timestamp: 1000,
            },
        )),
    }
    .encode_to_vec();
    let (s, _) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(15),
            upstream: UpstreamId(0),
            rpc: RpcKind::GetTransactionBlock,
            bytes: forged_tx_290.clone(),
        },
    );
    let (s, _) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(15),
            upstream: UpstreamId(1),
            rpc: RpcKind::GetTransactionBlock,
            bytes: forged_tx_290.clone(),
        },
    );
    let (s, c_next_parent) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(15),
            upstream: UpstreamId(2),
            rpc: RpcKind::GetTransactionBlock,
            bytes: forged_tx_290,
        },
    );
    assert_eq!(
        c_next_parent,
        vec![Card::QueryFailed {
            request_id: RequestId(15),
            reason: QueryFailure::VerifiedHeaderMismatch {
                height: 206_290,
                field: "next_parent",
                expected_block_id: h291.parent(),
                observed_block_id: d(290),
            },
        }]
    );

    // 5. GetBlockDetails selector mismatch (wrong height) isolated per-upstream; and colluding
    //    BlockDetails with real block_id/header metadata but tampered coinbase -> coinbase_root mismatch!
    let make_bd = |height: u64, cb_amount: u64| {
        pb_pub::GetBlockDetailsResponse {
            result: Some(pb_pub::get_block_details_response::Result::Details(
                pb_pub::BlockDetails {
                    block_id: Some(pb_hash(h292.block_id())),
                    height,
                    parent: Some(pb_hash(h292.parent())),
                    pow: Some(pb_pub::ProofOfWork {
                        present: true,
                        raw_proof: None,
                    }),
                    timestamp: h292.timestamp(),
                    epoch_counter: h292.epoch_counter(),
                    target: Some(pb_pub::BigNum {
                        display: String::new(),
                        raw_bytes: h292.target().as_bignum().as_le_bytes().to_vec(),
                        hex: String::new(),
                    }),
                    accumulated_work: Some(pb_pub::BigNum {
                        display: String::new(),
                        raw_bytes: h292.accumulated_work().as_bignum().as_le_bytes().to_vec(),
                        hex: String::new(),
                    }),
                    tx_ids: vec![],
                    coinbase: Some(pb_pub::CoinbaseSplit {
                        version: Some(pb_pub::coinbase_split::Version::V1(
                            pb_pub::CoinbaseSplitV1 {
                                entries: vec![pb_pub::CoinbaseSplitV1Entry {
                                    lock_hash: Some(pb_v1::Base58Hash {
                                        hash: d(77).to_base58(),
                                    }),
                                    amount: Some(pb_v1::Nicks { value: cb_amount }),
                                }],
                            },
                        )),
                    }),
                    msg: Some(pb_pub::PageMsg {
                        raw: h292.msg().to_vec(),
                        decoded: String::new(),
                    }),
                    tx_count: 0,
                    has_pow: true,
                    version: h292.version(),
                    raw_page_bytes: None,
                },
            )),
        }
        .encode_to_vec()
    };

    let (s, _) = reduce(
        s,
        Event::StartQuery {
            request_id: RequestId(16),
            query: ReadRpc::GetBlockDetails {
                selector: BlockSelector::Height(206_292),
            },
        },
    );
    let bd_tampered_cb = make_bd(206_292, 999_999);
    let bd_wrong_h = make_bd(206_299, 999_999);
    let (s, _) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(16),
            upstream: UpstreamId(0),
            rpc: RpcKind::GetBlockDetails,
            bytes: bd_tampered_cb.clone(),
        },
    );
    let (s, _) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(16),
            upstream: UpstreamId(1),
            rpc: RpcKind::GetBlockDetails,
            bytes: bd_tampered_cb,
        },
    );
    // Upstream 2 returns wrong height -> isolated as Mold; [0, 1] form quorum -> rejected on coinbase_root!
    let (s, c_bd_cb) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(16),
            upstream: UpstreamId(2),
            rpc: RpcKind::GetBlockDetails,
            bytes: bd_wrong_h,
        },
    );
    assert_eq!(
        c_bd_cb,
        vec![Card::QueryFailed {
            request_id: RequestId(16),
            reason: QueryFailure::VerifiedHeaderMismatch {
                height: 206_292,
                field: "coinbase_root",
                expected_block_id: h292.block_id(),
                observed_block_id: h292.block_id(),
            },
        }]
    );

    // 6. GetTransactionDetails: wrong tx_id rejected per-upstream so colluding wrong tx_id -> QuorumNotMet.
    let (s, _) = reduce(
        s,
        Event::StartQuery {
            request_id: RequestId(17),
            query: ReadRpc::GetTransactionDetails { tx_id: d(55) },
        },
    );
    let wrong_tx_resp = pb_pub::GetTransactionDetailsResponse {
        result: Some(pb_pub::get_transaction_details_response::Result::Details(
            pb_pub::TransactionDetails {
                tx_id: d(99).to_base58(),
                block_id: Some(pb_hash(h292.block_id())),
                height: 206_292,
                timestamp: h292.timestamp(),
                version: 1,
                size_bytes: 64,
                total_input: None,
                total_output_required: Some(
                    pb_pub::transaction_details::TotalOutputRequired::TotalOutput(pb_v1::Nicks {
                        value: 0,
                    }),
                ),
                fee_required: Some(pb_pub::transaction_details::FeeRequired::Fee(
                    pb_v1::Nicks { value: 0 },
                )),
                inputs: vec![],
                outputs: vec![],
                parent: Some(pb_hash(h292.parent())),
            },
        )),
    }
    .encode_to_vec();
    let (s, _) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(17),
            upstream: UpstreamId(0),
            rpc: RpcKind::GetTransactionDetails,
            bytes: wrong_tx_resp.clone(),
        },
    );
    let (s, _) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(17),
            upstream: UpstreamId(1),
            rpc: RpcKind::GetTransactionDetails,
            bytes: wrong_tx_resp.clone(),
        },
    );
    let (s, c_wrong_tx) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(17),
            upstream: UpstreamId(2),
            rpc: RpcKind::GetTransactionDetails,
            bytes: wrong_tx_resp,
        },
    );
    assert!(matches!(
        c_wrong_tx.as_slice(),
        [Card::QueryResolved {
            request_id: RequestId(17),
            result: QueryResult::TransactionDetails(QuorumOutcome::QuorumNotMet(qnm)),
        }] if qnm.ok_count == 0
    ));

    // 7. Identity::LegacyPubkey balance query rejects NotePayload::V1 replies per-upstream.
    let legacy_pk = match SchnorrPubkey::from_belts([1, 2, 3, 4, 5, 6], [7, 8, 9, 10, 11, 12]) {
        Ok(pk) => pk,
        Err(e) => panic!("valid schnorr pubkey: {e}"),
    };
    let (s, _) = reduce(
        s,
        Event::StartQuery {
            request_id: RequestId(18),
            query: ReadRpc::WalletGetBalance {
                selector: Identity::LegacyPubkey(legacy_pk),
                limit: 10,
                max_bytes: 0,
                page: None,
            },
        },
    );
    let v1_bal = encode_bal_for_block(206_293, h293.block_id(), 1, 10);
    let (s, _) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(18),
            upstream: UpstreamId(0),
            rpc: RpcKind::WalletGetBalance,
            bytes: v1_bal.clone(),
        },
    );
    let (s, _) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(18),
            upstream: UpstreamId(1),
            rpc: RpcKind::WalletGetBalance,
            bytes: v1_bal.clone(),
        },
    );
    let (_s, c_legacy_v1) = reduce(
        s,
        Event::ProtoFrame {
            request_id: RequestId(18),
            upstream: UpstreamId(2),
            rpc: RpcKind::WalletGetBalance,
            bytes: v1_bal,
        },
    );
    assert!(matches!(
        c_legacy_v1.as_slice(),
        [Card::QueryResolved {
            request_id: RequestId(18),
            result: QueryResult::Balance {
                outcome: QuorumOutcome::QuorumNotMet(qnm),
                next_cursor: None,
            },
        }] if qnm.ok_count == 0
    ));
}
