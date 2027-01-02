//! Non-vacuous pure quorum, skew, and adversarial divergence tests.

use std::collections::BTreeMap;

use nocket_core::quorum::{
    quorum_balance, quorum_block_details, quorum_blocks, quorum_broadcast, quorum_tx_accepted,
    quorum_tx_block, quorum_tx_details, quorum_verified_headers, BroadcastSummary, Divergence,
    HeightSkew, KofN, KofNError, PropagationSkew, QuorumInputError, QuorumNotMet, QuorumOutcome,
    SkewPolicy, UpstreamFailure, UpstreamId, UpstreamReply, MAX_UPSTREAMS,
};
use nocket_core::rpc::{
    decode_rpc_reply, BalanceReply, BalanceSnapshot, BlockDetails, BlockDetailsReply, BlockSummary,
    BlocksReply, BlocksSnapshot, CoinbaseSplit, Note, NoteDataEntry, NoteName, NotePayload,
    RpcKind, RpcReply, TxBlockRef, TxDetails, TxDetailsPayload, TxInputV1, TxLookup, TxOutput,
};
use nocket_core::{BigNum, Digest, Target, Work};
use nocket_pow::verify_page;
use nocket_proto::common::{v1 as pb_v1, v2 as pb_v2};
use nocket_proto::public::v2 as pb_pub;
use prost::Message as _;

const MAINNET_205500: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_aipow_205500.jam");
const MAINNET_205501: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_aipow_205501.jam");

fn d(v: u64) -> Digest {
    match Digest::from_belts([v, v + 1, v + 2, v + 3, v + 4]) {
        Ok(x) => x,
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

fn block_summary(height: u64, id_seed: u64, parent_seed: u64) -> BlockSummary {
    BlockSummary {
        block_id: d(id_seed),
        height,
        parent: d(parent_seed),
        timestamp: 1_000_000u64.saturating_add(height),
        tx_ids: vec![d(height.wrapping_add(10_000) % 1_000_000)],
    }
}

fn v1_note(seed: u64, origin_page: u64, assets: u64) -> Note {
    Note {
        origin_page,
        name: NoteName {
            first: d(seed),
            last: d(seed + 1000),
        },
        assets,
        payload: NotePayload::V1 {
            note_data: vec![NoteDataEntry {
                key: "k".into(),
                blob: vec![1, 2],
            }],
        },
    }
}

#[test]
fn kofn_new_and_reply_validation_fail_closed() {
    assert_eq!(
        KofN::new(0, vec![UpstreamId(0)]),
        Err(KofNError::ZeroQuorum)
    );
    assert_eq!(KofN::new(1, vec![]), Err(KofNError::EmptyUpstreams));
    assert_eq!(
        KofN::new(3, vec![UpstreamId(0), UpstreamId(1)]),
        Err(KofNError::QuorumExceedsUpstreams)
    );
    assert_eq!(
        KofN::new(2, vec![UpstreamId(1), UpstreamId(1)]),
        Err(KofNError::DuplicateUpstream(UpstreamId(1)))
    );
    let too_many: Vec<UpstreamId> = (0..=(MAX_UPSTREAMS as u16)).map(UpstreamId).collect();
    assert_eq!(KofN::new(2, too_many), Err(KofNError::TooManyUpstreams));

    let policy = kofn(2, &[0, 1]);
    assert_eq!(
        quorum_tx_accepted(
            &[UpstreamReply {
                upstream: UpstreamId(99),
                outcome: Ok(true),
            }],
            &policy
        ),
        QuorumOutcome::InvalidInput(QuorumInputError::UnknownUpstream(UpstreamId(99)))
    );
    assert_eq!(
        quorum_tx_accepted(
            &[
                UpstreamReply {
                    upstream: UpstreamId(0),
                    outcome: Ok(true),
                },
                UpstreamReply {
                    upstream: UpstreamId(0),
                    outcome: Ok(true),
                },
            ],
            &policy
        ),
        QuorumOutcome::InvalidInput(QuorumInputError::DuplicateUpstream(UpstreamId(0)))
    );
}

#[test]
fn real_mainnet_verified_headers_quorum_skew_and_dual_k() {
    let h500 = match verify_page(MAINNET_205500) {
        Ok(h) => h,
        Err(e) => panic!("mainnet 205500 verify failed: {e}"),
    };
    let h501 = match verify_page(MAINNET_205501) {
        Ok(h) => h,
        Err(e) => panic!("mainnet 205501 verify failed: {e}"),
    };

    // 2-of-2 matching real #205,500 -> Quorum.
    let p22 = kofn(2, &[0, 1]);
    let q = quorum_verified_headers(
        &[
            UpstreamReply {
                upstream: UpstreamId(1),
                outcome: Ok(h500.clone()),
            },
            UpstreamReply {
                upstream: UpstreamId(0),
                outcome: Ok(h500.clone()),
            },
        ],
        &p22,
        SkewPolicy::default_policy(),
    );
    match q {
        QuorumOutcome::Quorum(v) => {
            assert_eq!(v.value, h500);
            assert_eq!(v.agreeing, vec![UpstreamId(0), UpstreamId(1)]);
        }
        other => panic!("expected Quorum, got {other:?}"),
    }

    // 2-of-2 valid parent/child #205,500 vs #205,501 -> HeightSkew (not Divergence!).
    let skew = quorum_verified_headers(
        &[
            UpstreamReply {
                upstream: UpstreamId(0),
                outcome: Ok(h500.clone()),
            },
            UpstreamReply {
                upstream: UpstreamId(1),
                outcome: Ok(h501.clone()),
            },
        ],
        &p22,
        SkewPolicy::default_policy(),
    );
    assert_eq!(
        skew,
        QuorumOutcome::HeightSkew(HeightSkew {
            observed_heights: vec![(UpstreamId(0), 205_500), (UpstreamId(1), 205_501)],
            window_skew: 1,
            max_allowed_skew: 2,
        })
    );

    // 2-of-4 dual-k: two equal #205,500 + two equal #205,501 -> HeightSkew (MUST NOT return Quorum!).
    let p24 = kofn(2, &[0, 1, 2, 3]);
    let dual_k = quorum_verified_headers(
        &[
            UpstreamReply {
                upstream: UpstreamId(0),
                outcome: Ok(h500.clone()),
            },
            UpstreamReply {
                upstream: UpstreamId(1),
                outcome: Ok(h500),
            },
            UpstreamReply {
                upstream: UpstreamId(2),
                outcome: Ok(h501.clone()),
            },
            UpstreamReply {
                upstream: UpstreamId(3),
                outcome: Ok(h501),
            },
        ],
        &p24,
        SkewPolicy::default_policy(),
    );
    assert_eq!(
        dual_k,
        QuorumOutcome::HeightSkew(HeightSkew {
            observed_heights: vec![
                (UpstreamId(0), 205_500),
                (UpstreamId(1), 205_500),
                (UpstreamId(2), 205_501),
                (UpstreamId(3), 205_501),
            ],
            window_skew: 1,
            max_allowed_skew: 2,
        })
    );
}

#[test]
fn issue_116_wire_variance_313_vs_314_bytes_achieves_quorum_with_exact_tokens() {
    // Operator 0 is at 205_501 with reversed tx_ids and token "tok-a".
    // Operator 1 is at 205_500 with different tx_id order and token "tok-b".
    let tx_a = d(10);
    let tx_b = d(20);
    let resp0 = pb_pub::GetBlocksResponse {
        result: Some(pb_pub::get_blocks_response::Result::Blocks(
            pb_pub::BlocksData {
                blocks: vec![
                    pb_pub::BlockEntry {
                        block_id: Some(pb_hash(d(501))),
                        height: 205_501,
                        parent: Some(pb_hash(d(500))),
                        timestamp: 1001,
                        tx_ids: vec![],
                    },
                    pb_pub::BlockEntry {
                        block_id: Some(pb_hash(d(500))),
                        height: 205_500,
                        parent: Some(pb_hash(d(499))),
                        timestamp: 1000,
                        tx_ids: vec![
                            pb_v1::Base58Hash {
                                hash: tx_b.to_base58(),
                            },
                            pb_v1::Base58Hash {
                                hash: tx_a.to_base58(),
                            },
                        ],
                    },
                ],
                current_height: 205_501,
                page: Some(pb_v1::PageResponse {
                    next_page_token: "tok-a".into(),
                }),
            },
        )),
    };
    let resp1 = pb_pub::GetBlocksResponse {
        result: Some(pb_pub::get_blocks_response::Result::Blocks(
            pb_pub::BlocksData {
                blocks: vec![pb_pub::BlockEntry {
                    block_id: Some(pb_hash(d(500))),
                    height: 205_500,
                    parent: Some(pb_hash(d(499))),
                    timestamp: 1000,
                    tx_ids: vec![
                        pb_v1::Base58Hash {
                            hash: tx_a.to_base58(),
                        },
                        pb_v1::Base58Hash {
                            hash: tx_b.to_base58(),
                        },
                    ],
                }],
                current_height: 205_500,
                page: Some(pb_v1::PageResponse {
                    next_page_token: "tok-b".into(),
                }),
            },
        )),
    };

    let bytes0 = resp0.encode_to_vec();
    let bytes1 = resp1.encode_to_vec();
    assert_ne!(bytes0, bytes1);

    let r0 = match decode_rpc_reply(RpcKind::GetBlocks, &bytes0) {
        Ok(RpcReply::Blocks(Ok(r))) => r,
        other => panic!("decode 0 failed: {other:?}"),
    };
    let r1 = match decode_rpc_reply(RpcKind::GetBlocks, &bytes1) {
        Ok(RpcReply::Blocks(Ok(r))) => r,
        other => panic!("decode 1 failed: {other:?}"),
    };

    let policy = kofn(2, &[0, 1]);
    let out = quorum_blocks(
        &[
            UpstreamReply {
                upstream: UpstreamId(0),
                outcome: Ok(r0),
            },
            UpstreamReply {
                upstream: UpstreamId(1),
                outcome: Ok(r1),
            },
        ],
        &policy,
        SkewPolicy::default_policy(),
    );

    let mut expected_tokens = BTreeMap::new();
    expected_tokens.insert(UpstreamId(0), "tok-a".into());
    expected_tokens.insert(UpstreamId(1), "tok-b".into());

    match out {
        QuorumOutcome::Quorum(q) => {
            assert_eq!(q.value.current_height, 205_500);
            assert_eq!(q.value.blocks.len(), 1);
            assert_eq!(q.value.blocks[0].height, 205_500);
            assert_eq!(q.value.blocks[0].tx_ids, vec![tx_a, tx_b]);
            assert_eq!(q.agreeing, vec![UpstreamId(0), UpstreamId(1)]);
            assert_eq!(q.next_page_tokens, expected_tokens);
        }
        other => panic!("expected Quorum, got {other:?}"),
    }

    // Same wire-variance check for WalletGetBalance (reordered notes & note_data, different tokens).
    let make_bal = |rev: bool, tok: &str| {
        let mut entries = vec![
            pb_v2::NoteDataEntry {
                key: "a".into(),
                blob: vec![1],
            },
            pb_v2::NoteDataEntry {
                key: "b".into(),
                blob: vec![2],
            },
        ];
        if rev {
            entries.reverse();
        }
        let mk_entry = |seed: u64| pb_v2::BalanceEntry {
            name: Some(pb_v1::Name {
                first: Some(pb_hash(d(seed))),
                last: Some(pb_hash(d(seed + 50))),
            }),
            note: Some(pb_v2::Note {
                note_version: Some(pb_v2::note::NoteVersion::V1(pb_v2::NoteV1 {
                    version: Some(pb_v1::NoteVersion { value: 1 }),
                    origin_page: Some(pb_v1::BlockHeight { value: 100 }),
                    name: Some(pb_v1::Name {
                        first: Some(pb_hash(d(seed))),
                        last: Some(pb_hash(d(seed + 50))),
                    }),
                    note_data: Some(pb_v2::NoteData {
                        entries: entries.clone(),
                    }),
                    assets: Some(pb_v1::Nicks { value: 777 }),
                })),
            }),
        };
        let mut notes = vec![mk_entry(1), mk_entry(2)];
        if rev {
            notes.reverse();
        }
        let msg = pb_pub::WalletGetBalanceResponse {
            result: Some(pb_pub::wallet_get_balance_response::Result::Balance(
                pb_v2::Balance {
                    notes,
                    height: Some(pb_v1::BlockHeight { value: 205_500 }),
                    block_id: Some(pb_hash(d(500))),
                    page: Some(pb_v1::PageResponse {
                        next_page_token: tok.into(),
                    }),
                },
            )),
        };
        match decode_rpc_reply(RpcKind::WalletGetBalance, &msg.encode_to_vec()) {
            Ok(RpcReply::Balance(Ok(r))) => r,
            other => panic!("balance decode failed: {other:?}"),
        }
    };
    let bal_out = quorum_balance(
        &[
            UpstreamReply {
                upstream: UpstreamId(0),
                outcome: Ok(make_bal(false, "tok-a")),
            },
            UpstreamReply {
                upstream: UpstreamId(1),
                outcome: Ok(make_bal(true, "tok-b")),
            },
        ],
        &policy,
        SkewPolicy::default_policy(),
    );
    match bal_out {
        QuorumOutcome::Quorum(q) => {
            assert_eq!(q.value.height, 205_500);
            assert_eq!(q.value.notes.len(), 2);
            assert_eq!(q.next_page_tokens, expected_tokens);
        }
        other => panic!("expected Quorum on balance, got {other:?}"),
    }
}

#[test]
fn quorum_blocks_limit_1_tip_skew_window_poisoning_laggards_and_dual_k() {
    let b500 = block_summary(205_500, 500, 499);
    let b501 = block_summary(205_501, 501, 500);
    let b502 = block_summary(205_502, 502, 501);

    // 1. GetBlocks(limit = 1) benign 1-block tip skew -> HeightSkew (NOT Divergence!).
    let p22 = kofn(2, &[0, 1]);
    let limit1 = quorum_blocks(
        &[
            UpstreamReply {
                upstream: UpstreamId(0),
                outcome: Ok(BlocksReply {
                    page: BlocksSnapshot {
                        current_height: 205_501,
                        blocks: vec![b501.clone()],
                    },
                    next_page_token: "tok-0".into(),
                }),
            },
            UpstreamReply {
                upstream: UpstreamId(1),
                outcome: Ok(BlocksReply {
                    page: BlocksSnapshot {
                        current_height: 205_500,
                        blocks: vec![b500.clone()],
                    },
                    next_page_token: "tok-1".into(),
                }),
            },
        ],
        &p22,
        SkewPolicy::default_policy(),
    );
    assert_eq!(
        limit1,
        QuorumOutcome::HeightSkew(HeightSkew {
            observed_heights: vec![(UpstreamId(0), 205_501), (UpstreamId(1), 205_500)],
            window_skew: 1,
            max_allowed_skew: 2,
        })
    );

    // 2. 2-of-3 window poisoning: 0 & 1 at 205_500, malicious 2 at 205_502 with [205_502, 205_501]
    // (emptied by <= 205_500 truncation) -> Quorum on [0, 1]!
    let p23 = kofn(2, &[0, 1, 2]);
    let poisoned = quorum_blocks(
        &[
            UpstreamReply {
                upstream: UpstreamId(0),
                outcome: Ok(BlocksReply {
                    page: BlocksSnapshot {
                        current_height: 205_500,
                        blocks: vec![b500.clone()],
                    },
                    next_page_token: "t0".into(),
                }),
            },
            UpstreamReply {
                upstream: UpstreamId(1),
                outcome: Ok(BlocksReply {
                    page: BlocksSnapshot {
                        current_height: 205_500,
                        blocks: vec![b500.clone()],
                    },
                    next_page_token: "t1".into(),
                }),
            },
            UpstreamReply {
                upstream: UpstreamId(2),
                outcome: Ok(BlocksReply {
                    page: BlocksSnapshot {
                        current_height: 205_502,
                        blocks: vec![b502.clone(), b501.clone()],
                    },
                    next_page_token: "t2".into(),
                }),
            },
        ],
        &p23,
        SkewPolicy::default_policy(),
    );
    match poisoned {
        QuorumOutcome::Quorum(q) => {
            assert_eq!(q.agreeing, vec![UpstreamId(0), UpstreamId(1)]);
            assert_eq!(q.value.current_height, 205_500);
            assert_eq!(q.value.blocks, vec![b500.clone()]);
        }
        other => panic!("expected Quorum resisting window poisoning, got {other:?}"),
    }

    // 3. 2-of-3 liveness under 1 malicious laggard at height 0 -> Quorum on live pair [0, 1].
    let laggard = quorum_blocks(
        &[
            UpstreamReply {
                upstream: UpstreamId(0),
                outcome: Ok(BlocksReply {
                    page: BlocksSnapshot {
                        current_height: 205_500,
                        blocks: vec![b500.clone()],
                    },
                    next_page_token: "t0".into(),
                }),
            },
            UpstreamReply {
                upstream: UpstreamId(1),
                outcome: Ok(BlocksReply {
                    page: BlocksSnapshot {
                        current_height: 205_500,
                        blocks: vec![b500.clone()],
                    },
                    next_page_token: "t1".into(),
                }),
            },
            UpstreamReply {
                upstream: UpstreamId(2),
                outcome: Ok(BlocksReply {
                    page: BlocksSnapshot {
                        current_height: 0,
                        blocks: vec![block_summary(0, 1, 1)],
                    },
                    next_page_token: String::new(),
                }),
            },
        ],
        &p23,
        SkewPolicy::default_policy(),
    );
    assert!(
        matches!(laggard, QuorumOutcome::Quorum(q) if q.agreeing == vec![UpstreamId(0), UpstreamId(1)])
    );

    // 4. 2-of-4 dual-k far heights (205_500 vs 205_510, skew 10 > 2) -> HeightSkew with window_skew == 10!
    let b510 = block_summary(205_510, 510, 509);
    let p24 = kofn(2, &[0, 1, 2, 3]);
    let dual_far = quorum_blocks(
        &[
            UpstreamReply {
                upstream: UpstreamId(0),
                outcome: Ok(BlocksReply {
                    page: BlocksSnapshot {
                        current_height: 205_500,
                        blocks: vec![b500.clone()],
                    },
                    next_page_token: "t0".into(),
                }),
            },
            UpstreamReply {
                upstream: UpstreamId(1),
                outcome: Ok(BlocksReply {
                    page: BlocksSnapshot {
                        current_height: 205_500,
                        blocks: vec![b500.clone()],
                    },
                    next_page_token: "t1".into(),
                }),
            },
            UpstreamReply {
                upstream: UpstreamId(2),
                outcome: Ok(BlocksReply {
                    page: BlocksSnapshot {
                        current_height: 205_510,
                        blocks: vec![b510.clone()],
                    },
                    next_page_token: "t2".into(),
                }),
            },
            UpstreamReply {
                upstream: UpstreamId(3),
                outcome: Ok(BlocksReply {
                    page: BlocksSnapshot {
                        current_height: 205_510,
                        blocks: vec![b510],
                    },
                    next_page_token: "t3".into(),
                }),
            },
        ],
        &p24,
        SkewPolicy::default_policy(),
    );
    assert_eq!(
        dual_far,
        QuorumOutcome::HeightSkew(HeightSkew {
            observed_heights: vec![
                (UpstreamId(0), 205_500),
                (UpstreamId(1), 205_500),
                (UpstreamId(2), 205_510),
                (UpstreamId(3), 205_510),
            ],
            window_skew: 10,
            max_allowed_skew: 2,
        })
    );

    // 5. 2-of-2 stale skew (205_505 vs 205_500, skew 5 > 2) -> QuorumNotMet { min_k_window_skew: Some(5) }.
    let b505 = block_summary(205_505, 505, 504);
    let stale = quorum_blocks(
        &[
            UpstreamReply {
                upstream: UpstreamId(0),
                outcome: Ok(BlocksReply {
                    page: BlocksSnapshot {
                        current_height: 205_505,
                        blocks: vec![b505],
                    },
                    next_page_token: "t0".into(),
                }),
            },
            UpstreamReply {
                upstream: UpstreamId(1),
                outcome: Ok(BlocksReply {
                    page: BlocksSnapshot {
                        current_height: 205_500,
                        blocks: vec![b500],
                    },
                    next_page_token: "t1".into(),
                }),
            },
        ],
        &p22,
        SkewPolicy::default_policy(),
    );
    assert_eq!(
        stale,
        QuorumOutcome::QuorumNotMet(QuorumNotMet {
            required_k: 2,
            ok_count: 2,
            failures: vec![],
            min_k_window_skew: Some(5),
            incomparable_pagination: false,
        })
    );
}

#[test]
fn quorum_blocks_adversarial_conflicts_omissions_and_permutation_invariance() {
    let b499 = block_summary(205_499, 499, 498);
    let b500 = block_summary(205_500, 500, 499);
    let b500_evil = block_summary(205_500, 9999, 499);
    let p23 = kofn(2, &[0, 1, 2]);

    // 2-of-3 same-height conflict (even when 2 agree!) -> Divergence, invariant to input order.
    let replies_a = vec![
        UpstreamReply {
            upstream: UpstreamId(0),
            outcome: Ok(BlocksReply {
                page: BlocksSnapshot {
                    current_height: 205_500,
                    blocks: vec![b500.clone()],
                },
                next_page_token: "t0".into(),
            }),
        },
        UpstreamReply {
            upstream: UpstreamId(1),
            outcome: Ok(BlocksReply {
                page: BlocksSnapshot {
                    current_height: 205_500,
                    blocks: vec![b500.clone()],
                },
                next_page_token: "t1".into(),
            }),
        },
        UpstreamReply {
            upstream: UpstreamId(2),
            outcome: Ok(BlocksReply {
                page: BlocksSnapshot {
                    current_height: 205_500,
                    blocks: vec![b500_evil.clone()],
                },
                next_page_token: "t2".into(),
            }),
        },
    ];
    let mut replies_rev = replies_a.clone();
    replies_rev.reverse();
    let out_a = quorum_blocks(&replies_a, &p23, SkewPolicy::default_policy());
    let out_rev = quorum_blocks(&replies_rev, &p23, SkewPolicy::default_policy());
    assert_eq!(out_a, out_rev);
    assert_eq!(
        out_a,
        QuorumOutcome::Divergence(Box::new(Divergence::ConflictingRpcBlock {
            height: 205_500,
            left: (UpstreamId(0), Some(b500.clone())),
            right: (UpstreamId(2), Some(b500_evil)),
        }))
    );

    // Original empty-page censorship -> ConflictingRpcBlock with None for omitting upstream.
    let p22 = kofn(2, &[0, 1]);
    let empty_censor = quorum_blocks(
        &[
            UpstreamReply {
                upstream: UpstreamId(0),
                outcome: Ok(BlocksReply {
                    page: BlocksSnapshot {
                        current_height: 205_500,
                        blocks: vec![],
                    },
                    next_page_token: String::new(),
                }),
            },
            UpstreamReply {
                upstream: UpstreamId(1),
                outcome: Ok(BlocksReply {
                    page: BlocksSnapshot {
                        current_height: 205_500,
                        blocks: vec![b500.clone()],
                    },
                    next_page_token: "t1".into(),
                }),
            },
        ],
        &p22,
        SkewPolicy::default_policy(),
    );
    assert_eq!(
        empty_censor,
        QuorumOutcome::Divergence(Box::new(Divergence::ConflictingRpcBlock {
            height: 205_500,
            left: (UpstreamId(0), None),
            right: (UpstreamId(1), Some(b500.clone())),
        }))
    );

    // Top-height omission (upstream 0 omits 205_500 while claiming current_height 205_500).
    let top_omit = quorum_blocks(
        &[
            UpstreamReply {
                upstream: UpstreamId(0),
                outcome: Ok(BlocksReply {
                    page: BlocksSnapshot {
                        current_height: 205_500,
                        blocks: vec![b499.clone()],
                    },
                    next_page_token: "t0".into(),
                }),
            },
            UpstreamReply {
                upstream: UpstreamId(1),
                outcome: Ok(BlocksReply {
                    page: BlocksSnapshot {
                        current_height: 205_500,
                        blocks: vec![b500.clone(), b499.clone()],
                    },
                    next_page_token: "t1".into(),
                }),
            },
        ],
        &p22,
        SkewPolicy::default_policy(),
    );
    assert_eq!(
        top_omit,
        QuorumOutcome::Divergence(Box::new(Divergence::ConflictingRpcBlock {
            height: 205_500,
            left: (UpstreamId(0), None),
            right: (UpstreamId(1), Some(b500.clone())),
        }))
    );

    // End-of-chain tail omission (upstream 0 claims next_page_token == "" while missing 205_499).
    let tail_omit = quorum_blocks(
        &[
            UpstreamReply {
                upstream: UpstreamId(0),
                outcome: Ok(BlocksReply {
                    page: BlocksSnapshot {
                        current_height: 205_500,
                        blocks: vec![b500.clone()],
                    },
                    next_page_token: String::new(),
                }),
            },
            UpstreamReply {
                upstream: UpstreamId(1),
                outcome: Ok(BlocksReply {
                    page: BlocksSnapshot {
                        current_height: 205_500,
                        blocks: vec![b500, b499.clone()],
                    },
                    next_page_token: String::new(),
                }),
            },
        ],
        &p22,
        SkewPolicy::default_policy(),
    );
    assert_eq!(
        tail_omit,
        QuorumOutcome::Divergence(Box::new(Divergence::ConflictingRpcBlock {
            height: 205_499,
            left: (UpstreamId(0), None),
            right: (UpstreamId(1), Some(b499)),
        }))
    );
}

#[test]
fn quorum_balance_attacks_pagination_laggard_and_dual_k() {
    let p22 = kofn(2, &[0, 1]);
    let n1 = v1_note(1, 100, 1000);
    let n2 = v1_note(2, 100, 2000);
    let n2_evil = v1_note(2, 100, 2001);

    // 1. Same height, differing block_id -> ConflictingBalance.
    let diff_id = quorum_balance(
        &[
            UpstreamReply {
                upstream: UpstreamId(0),
                outcome: Ok(BalanceReply {
                    snapshot: BalanceSnapshot {
                        height: 205_500,
                        block_id: d(500),
                        notes: vec![n1.clone()],
                    },
                    next_page_token: String::new(),
                }),
            },
            UpstreamReply {
                upstream: UpstreamId(1),
                outcome: Ok(BalanceReply {
                    snapshot: BalanceSnapshot {
                        height: 205_500,
                        block_id: d(999),
                        notes: vec![n1.clone()],
                    },
                    next_page_token: String::new(),
                }),
            },
        ],
        &p22,
        SkewPolicy::default_policy(),
    );
    assert!(matches!(
        diff_id,
        QuorumOutcome::Divergence(d) if matches!(
            *d,
            Divergence::ConflictingBalance {
                height: 205_500,
                ..
            }
        )
    ));

    // 2. Same (h, id) with 1-nick diff -> ConflictingBalance.
    let nick_diff = quorum_balance(
        &[
            UpstreamReply {
                upstream: UpstreamId(0),
                outcome: Ok(BalanceReply {
                    snapshot: BalanceSnapshot {
                        height: 205_500,
                        block_id: d(500),
                        notes: vec![n1.clone(), n2.clone()],
                    },
                    next_page_token: String::new(),
                }),
            },
            UpstreamReply {
                upstream: UpstreamId(1),
                outcome: Ok(BalanceReply {
                    snapshot: BalanceSnapshot {
                        height: 205_500,
                        block_id: d(500),
                        notes: vec![n1.clone(), n2_evil],
                    },
                    next_page_token: String::new(),
                }),
            },
        ],
        &p22,
        SkewPolicy::default_policy(),
    );
    assert!(matches!(
        nick_diff,
        QuorumOutcome::Divergence(d) if matches!(
            *d,
            Divergence::ConflictingBalance {
                height: 205_500,
                ..
            }
        )
    ));

    // 3. Completeness attack: same notes, one has_more=true, one has_more=false -> ConflictingBalance.
    let completeness_attack = quorum_balance(
        &[
            UpstreamReply {
                upstream: UpstreamId(0),
                outcome: Ok(BalanceReply {
                    snapshot: BalanceSnapshot {
                        height: 205_500,
                        block_id: d(500),
                        notes: vec![n1.clone()],
                    },
                    next_page_token: "more".into(),
                }),
            },
            UpstreamReply {
                upstream: UpstreamId(1),
                outcome: Ok(BalanceReply {
                    snapshot: BalanceSnapshot {
                        height: 205_500,
                        block_id: d(500),
                        notes: vec![n1.clone()],
                    },
                    next_page_token: String::new(),
                }),
            },
        ],
        &p22,
        SkewPolicy::default_policy(),
    );
    assert!(matches!(
        completeness_attack,
        QuorumOutcome::Divergence(d) if matches!(
            *d,
            Divergence::ConflictingBalance {
                height: 205_500,
                ..
            }
        )
    ));

    // 4. Differing page sizes (valid strict prefix with has_more=true vs complete with has_more=false) -> QuorumNotMet { incomparable_pagination: true }.
    let page_size_diff = quorum_balance(
        &[
            UpstreamReply {
                upstream: UpstreamId(0),
                outcome: Ok(BalanceReply {
                    snapshot: BalanceSnapshot {
                        height: 205_500,
                        block_id: d(500),
                        notes: vec![n1.clone()],
                    },
                    next_page_token: "next".into(),
                }),
            },
            UpstreamReply {
                upstream: UpstreamId(1),
                outcome: Ok(BalanceReply {
                    snapshot: BalanceSnapshot {
                        height: 205_500,
                        block_id: d(500),
                        notes: vec![n1.clone(), n2.clone()],
                    },
                    next_page_token: String::new(),
                }),
            },
        ],
        &p22,
        SkewPolicy::default_policy(),
    );
    assert!(matches!(
        page_size_diff,
        QuorumOutcome::QuorumNotMet(QuorumNotMet {
            incomparable_pagination: true,
            ..
        })
    ));

    // 5. 2-of-4 dual-k at SAME (h, id) with differing server page sizes -> QuorumNotMet { incomparable_pagination: true }.
    let p24 = kofn(2, &[0, 1, 2, 3]);
    let dual_same_h = quorum_balance(
        &[
            UpstreamReply {
                upstream: UpstreamId(0),
                outcome: Ok(BalanceReply {
                    snapshot: BalanceSnapshot {
                        height: 205_500,
                        block_id: d(500),
                        notes: vec![n1.clone()],
                    },
                    next_page_token: "t0".into(),
                }),
            },
            UpstreamReply {
                upstream: UpstreamId(1),
                outcome: Ok(BalanceReply {
                    snapshot: BalanceSnapshot {
                        height: 205_500,
                        block_id: d(500),
                        notes: vec![n1.clone()],
                    },
                    next_page_token: "t1".into(),
                }),
            },
            UpstreamReply {
                upstream: UpstreamId(2),
                outcome: Ok(BalanceReply {
                    snapshot: BalanceSnapshot {
                        height: 205_500,
                        block_id: d(500),
                        notes: vec![n1.clone(), n2.clone()],
                    },
                    next_page_token: String::new(),
                }),
            },
            UpstreamReply {
                upstream: UpstreamId(3),
                outcome: Ok(BalanceReply {
                    snapshot: BalanceSnapshot {
                        height: 205_500,
                        block_id: d(500),
                        notes: vec![n1.clone(), n2.clone()],
                    },
                    next_page_token: String::new(),
                }),
            },
        ],
        &p24,
        SkewPolicy::default_policy(),
    );
    assert!(matches!(
        dual_same_h,
        QuorumOutcome::QuorumNotMet(QuorumNotMet {
            incomparable_pagination: true,
            ..
        })
    ));

    // 6. 2-of-4 dual-k at far distinct heights (205_500 vs 205_510) -> HeightSkew with window_skew == 10.
    let dual_far_h = quorum_balance(
        &[
            UpstreamReply {
                upstream: UpstreamId(0),
                outcome: Ok(BalanceReply {
                    snapshot: BalanceSnapshot {
                        height: 205_500,
                        block_id: d(500),
                        notes: vec![n1.clone()],
                    },
                    next_page_token: String::new(),
                }),
            },
            UpstreamReply {
                upstream: UpstreamId(1),
                outcome: Ok(BalanceReply {
                    snapshot: BalanceSnapshot {
                        height: 205_500,
                        block_id: d(500),
                        notes: vec![n1.clone()],
                    },
                    next_page_token: String::new(),
                }),
            },
            UpstreamReply {
                upstream: UpstreamId(2),
                outcome: Ok(BalanceReply {
                    snapshot: BalanceSnapshot {
                        height: 205_510,
                        block_id: d(510),
                        notes: vec![n1.clone(), n2.clone()],
                    },
                    next_page_token: String::new(),
                }),
            },
            UpstreamReply {
                upstream: UpstreamId(3),
                outcome: Ok(BalanceReply {
                    snapshot: BalanceSnapshot {
                        height: 205_510,
                        block_id: d(510),
                        notes: vec![n1.clone(), n2],
                    },
                    next_page_token: String::new(),
                }),
            },
        ],
        &p24,
        SkewPolicy::default_policy(),
    );
    assert_eq!(
        dual_far_h,
        QuorumOutcome::HeightSkew(HeightSkew {
            observed_heights: vec![
                (UpstreamId(0), 205_500),
                (UpstreamId(1), 205_500),
                (UpstreamId(2), 205_510),
                (UpstreamId(3), 205_510),
            ],
            window_skew: 10,
            max_allowed_skew: 2,
        })
    );

    // 7. 2-of-3: two agree on (205_500, d(500)), third is 5 blocks behind -> Quorum!
    let p23 = kofn(2, &[0, 1, 2]);
    let lag_ok = quorum_balance(
        &[
            UpstreamReply {
                upstream: UpstreamId(0),
                outcome: Ok(BalanceReply {
                    snapshot: BalanceSnapshot {
                        height: 205_500,
                        block_id: d(500),
                        notes: vec![n1.clone()],
                    },
                    next_page_token: String::new(),
                }),
            },
            UpstreamReply {
                upstream: UpstreamId(1),
                outcome: Ok(BalanceReply {
                    snapshot: BalanceSnapshot {
                        height: 205_500,
                        block_id: d(500),
                        notes: vec![n1.clone()],
                    },
                    next_page_token: String::new(),
                }),
            },
            UpstreamReply {
                upstream: UpstreamId(2),
                outcome: Ok(BalanceReply {
                    snapshot: BalanceSnapshot {
                        height: 205_495,
                        block_id: d(495),
                        notes: vec![n1],
                    },
                    next_page_token: String::new(),
                }),
            },
        ],
        &p23,
        SkewPolicy::default_policy(),
    );
    assert!(
        matches!(lag_ok, QuorumOutcome::Quorum(q) if q.agreeing == vec![UpstreamId(0), UpstreamId(1)])
    );
}

#[test]
fn block_details_tx_lookups_tx_accepted_and_broadcast() {
    let details = BlockDetails {
        block_id: d(500),
        height: 205_500,
        parent: d(499),
        pow_present: true,
        timestamp: 1000,
        epoch_counter: 10,
        target: Target::new(match BigNum::from_le_bytes(&[1]) {
            Ok(b) => b,
            Err(e) => panic!("{e}"),
        }),
        accumulated_work: Work::new(match BigNum::from_le_bytes(&[2]) {
            Ok(b) => b,
            Err(e) => panic!("{e}"),
        }),
        tx_ids: vec![],
        coinbase: CoinbaseSplit::V1(vec![(d(77), 5000)]),
        msg_raw: vec![],
        version: 1,
    };

    let p22 = kofn(2, &[0, 1]);
    // Equal consensus details with differing raw_page_bytes -> Quorum with agreed_raw_page_bytes == None.
    let bd_diff_stat = quorum_block_details(
        &[
            UpstreamReply {
                upstream: UpstreamId(0),
                outcome: Ok(BlockDetailsReply {
                    details: details.clone(),
                    raw_page_bytes: Some(147_408),
                }),
            },
            UpstreamReply {
                upstream: UpstreamId(1),
                outcome: Ok(BlockDetailsReply {
                    details: details.clone(),
                    raw_page_bytes: Some(147_409),
                }),
            },
        ],
        &p22,
    );
    assert!(matches!(
        bd_diff_stat,
        QuorumOutcome::Quorum(q) if q.agreed_raw_page_bytes.is_none()
    ));

    // Matching raw_page_bytes -> Some(147_408).
    let bd_same_stat = quorum_block_details(
        &[
            UpstreamReply {
                upstream: UpstreamId(0),
                outcome: Ok(BlockDetailsReply {
                    details: details.clone(),
                    raw_page_bytes: Some(147_408),
                }),
            },
            UpstreamReply {
                upstream: UpstreamId(1),
                outcome: Ok(BlockDetailsReply {
                    details,
                    raw_page_bytes: Some(147_408),
                }),
            },
        ],
        &p22,
    );
    assert!(matches!(
        bd_same_stat,
        QuorumOutcome::Quorum(q) if q.agreed_raw_page_bytes == Some(147_408)
    ));

    // TxBlock / TxDetails: 2 Pending + 1 Confirmed -> PropagationSkew (never suppresses confirmation!).
    let p23 = kofn(2, &[0, 1, 2]);
    let tx_ref = TxBlockRef {
        block_id: d(500),
        height: 205_500,
        parent: d(499),
        timestamp: 1000,
    };
    let prop_block = quorum_tx_block(
        &[
            UpstreamReply {
                upstream: UpstreamId(0),
                outcome: Ok(TxLookup::Pending),
            },
            UpstreamReply {
                upstream: UpstreamId(1),
                outcome: Ok(TxLookup::Pending),
            },
            UpstreamReply {
                upstream: UpstreamId(2),
                outcome: Ok(TxLookup::Confirmed(tx_ref)),
            },
        ],
        &p23,
    );
    assert_eq!(
        prop_block,
        QuorumOutcome::PropagationSkew(PropagationSkew {
            positive: vec![UpstreamId(2)],
            negative: vec![UpstreamId(0), UpstreamId(1)],
        })
    );

    // Conflicting Confirmed TxDetails -> Divergence.
    let td1 = TxDetails {
        tx_id: d(1),
        block_id: d(500),
        parent: d(499),
        height: 205_500,
        timestamp: 1000,
        size_bytes: 128,
        total_output: 100,
        fee: 10,
        outputs: vec![TxOutput {
            target_digest: d(2),
            amount: 100,
            lock_summary: "lock:abc".into(),
        }],
        payload: TxDetailsPayload::V1 {
            inputs: vec![TxInputV1 {
                note_first_name: d(3),
            }],
        },
    };
    let mut td2 = td1.clone();
    td2.fee = 11;
    let div_tx = quorum_tx_details(
        &[
            UpstreamReply {
                upstream: UpstreamId(0),
                outcome: Ok(TxLookup::Confirmed(td1.clone())),
            },
            UpstreamReply {
                upstream: UpstreamId(1),
                outcome: Ok(TxLookup::Confirmed(td2.clone())),
            },
        ],
        &p22,
    );
    assert_eq!(
        div_tx,
        QuorumOutcome::Divergence(Box::new(Divergence::ConflictingTxDetails {
            left: (UpstreamId(0), td1),
            right: (UpstreamId(1), td2),
        }))
    );

    // TransactionAccepted: true vs false -> PropagationSkew.
    let acc_skew = quorum_tx_accepted(
        &[
            UpstreamReply {
                upstream: UpstreamId(0),
                outcome: Ok(true),
            },
            UpstreamReply {
                upstream: UpstreamId(1),
                outcome: Ok(false),
            },
        ],
        &p22,
    );
    assert_eq!(
        acc_skew,
        QuorumOutcome::PropagationSkew(PropagationSkew {
            positive: vec![UpstreamId(0)],
            negative: vec![UpstreamId(1)],
        })
    );

    // Broadcast 1-of-2 accepted -> accepted.len() < k2_2.k().
    let bc = match quorum_broadcast(
        &[
            UpstreamReply {
                upstream: UpstreamId(1),
                outcome: Err(UpstreamFailure::Timeout),
            },
            UpstreamReply {
                upstream: UpstreamId(0),
                outcome: Ok(()),
            },
        ],
        &p22,
    ) {
        Ok(s) => s,
        Err(e) => panic!("broadcast failed: {e:?}"),
    };
    assert_eq!(
        bc,
        BroadcastSummary {
            accepted: vec![UpstreamId(0)],
            failed: vec![(UpstreamId(1), UpstreamFailure::Timeout)],
        }
    );
    assert!(bc.accepted.len() < p22.k());
}

#[test]
fn quorum_blocks_resists_backward_laggard_dos_and_handles_upstream_genesis_cursor() {
    // 1. 2-of-3 backward-laggard DoS resistance: honest 0 & 1 agree at 205_500 with [205_500, 205_499];
    // malicious 2 sits 2 blocks behind at 205_498 with [205_498, 205_497] (within max_height_skew=2).
    // Minimal-skew highest window selects [0, 1] at 205_500 instead of dragging common_height to 205_498!
    let b497 = block_summary(205_497, 497, 496);
    let b498 = block_summary(205_498, 498, 497);
    let b499 = block_summary(205_499, 499, 498);
    let b500 = block_summary(205_500, 500, 499);
    let p23 = kofn(2, &[0, 1, 2]);
    let res = quorum_blocks(
        &[
            UpstreamReply {
                upstream: UpstreamId(0),
                outcome: Ok(BlocksReply {
                    page: BlocksSnapshot {
                        current_height: 205_500,
                        blocks: vec![b500.clone(), b499.clone()],
                    },
                    next_page_token: "t0".into(),
                }),
            },
            UpstreamReply {
                upstream: UpstreamId(1),
                outcome: Ok(BlocksReply {
                    page: BlocksSnapshot {
                        current_height: 205_500,
                        blocks: vec![b500.clone(), b499.clone()],
                    },
                    next_page_token: "t1".into(),
                }),
            },
            UpstreamReply {
                upstream: UpstreamId(2),
                outcome: Ok(BlocksReply {
                    page: BlocksSnapshot {
                        current_height: 205_498,
                        blocks: vec![b498, b497],
                    },
                    next_page_token: "t2".into(),
                }),
            },
        ],
        &p23,
        SkewPolicy::default_policy(),
    );
    match res {
        QuorumOutcome::Quorum(q) => {
            assert_eq!(q.agreeing, vec![UpstreamId(0), UpstreamId(1)]);
            assert_eq!(q.value.current_height, 205_500);
            assert_eq!(q.value.blocks, vec![b500, b499]);
        }
        other => panic!("expected Quorum resisting backward laggard DoS, got {other:?}"),
    }

    // 2. Upstream `server.rs:2213` filters `next_cursor = (last.height - 1).filter(|h| *h > 0)`:
    // page ending at height 1 emits `next_page_token == ""` even when another operator returns [2, 1, 0].
    // Must form Quorum on [2, 1] rather than false Divergence!
    let b0 = block_summary(0, 10, 10);
    let b1 = block_summary(1, 11, 10);
    let b2 = block_summary(2, 12, 11);
    let p22 = kofn(2, &[0, 1]);
    let genesis_boundary = quorum_blocks(
        &[
            UpstreamReply {
                upstream: UpstreamId(0),
                outcome: Ok(BlocksReply {
                    page: BlocksSnapshot {
                        current_height: 2,
                        blocks: vec![b2.clone(), b1.clone()],
                    },
                    next_page_token: String::new(),
                }),
            },
            UpstreamReply {
                upstream: UpstreamId(1),
                outcome: Ok(BlocksReply {
                    page: BlocksSnapshot {
                        current_height: 2,
                        blocks: vec![b2.clone(), b1.clone(), b0],
                    },
                    next_page_token: String::new(),
                }),
            },
        ],
        &p22,
        SkewPolicy::default_policy(),
    );
    match genesis_boundary {
        QuorumOutcome::Quorum(q) => {
            assert_eq!(q.value.current_height, 2);
            assert_eq!(q.value.blocks, vec![b2, b1]);
        }
        other => panic!("expected Quorum on upstream height-1 genesis cursor, got {other:?}"),
    }
}

#[test]
fn quorum_hardening_blocks_stale_resurrection_resists_pow_fresh_dos_and_accepts_positive_k() {
    use nocket_core::quorum::{quorum_balance_at_tip, quorum_blocks_at_tip};

    let p23 = kofn(2, &[0, 1, 2]);
    let b400 = block_summary(205_400, 400, 399);
    let b500 = block_summary(205_500, 500, 499);
    let b_huge = block_summary(u64::MAX, 999, 998);

    // 1. Unverified quorum_balance (None): 2 at 205_400 + 1 at 205_500 -> HeightSkew (blocks stale resurrection).
    let bal_stale_replies = vec![
        UpstreamReply {
            upstream: UpstreamId(0),
            outcome: Ok(BalanceReply {
                snapshot: BalanceSnapshot {
                    height: 205_400,
                    block_id: d(400),
                    notes: vec![],
                },
                next_page_token: String::new(),
            }),
        },
        UpstreamReply {
            upstream: UpstreamId(1),
            outcome: Ok(BalanceReply {
                snapshot: BalanceSnapshot {
                    height: 205_400,
                    block_id: d(400),
                    notes: vec![],
                },
                next_page_token: String::new(),
            }),
        },
        UpstreamReply {
            upstream: UpstreamId(2),
            outcome: Ok(BalanceReply {
                snapshot: BalanceSnapshot {
                    height: 205_500,
                    block_id: d(500),
                    notes: vec![],
                },
                next_page_token: String::new(),
            }),
        },
    ];
    assert!(matches!(
        quorum_balance(&bal_stale_replies, &p23, SkewPolicy::default_policy()),
        QuorumOutcome::HeightSkew(s) if s.window_skew == 100
    ));
    // With PoW tip at 205_500, 205_400 is still stale -> HeightSkew.
    assert!(matches!(
        quorum_balance_at_tip(&bal_stale_replies, &p23, SkewPolicy::default_policy(), Some(205_500)),
        QuorumOutcome::HeightSkew(s) if s.window_skew == 100
    ));
    // With a stale local PoW tip (205_300 < group 205_400 < outlier 205_500), `abs_diff` MUST NOT
    // underflow to 0 and falsely suppress the leading-outlier HeightSkew guard.
    assert!(matches!(
        quorum_balance_at_tip(&bal_stale_replies, &p23, SkewPolicy::default_policy(), Some(205_300)),
        QuorumOutcome::HeightSkew(s) if s.window_skew == 100
    ));

    // 2. PoW-synced 2-of-3 DoS resistance: 2 honest at verified_tip 205_500 + 1 Byzantine claiming u64::MAX.
    let bal_dos_replies = vec![
        UpstreamReply {
            upstream: UpstreamId(0),
            outcome: Ok(BalanceReply {
                snapshot: BalanceSnapshot {
                    height: 205_500,
                    block_id: d(500),
                    notes: vec![],
                },
                next_page_token: String::new(),
            }),
        },
        UpstreamReply {
            upstream: UpstreamId(1),
            outcome: Ok(BalanceReply {
                snapshot: BalanceSnapshot {
                    height: 205_500,
                    block_id: d(500),
                    notes: vec![],
                },
                next_page_token: String::new(),
            }),
        },
        UpstreamReply {
            upstream: UpstreamId(2),
            outcome: Ok(BalanceReply {
                snapshot: BalanceSnapshot {
                    height: u64::MAX,
                    block_id: d(999),
                    notes: vec![],
                },
                next_page_token: String::new(),
            }),
        },
    ];
    assert!(matches!(
        quorum_balance_at_tip(&bal_dos_replies, &p23, SkewPolicy::default_policy(), Some(205_500)),
        QuorumOutcome::Quorum(q) if q.value.height == 205_500 && q.agreeing == vec![UpstreamId(0), UpstreamId(1)]
    ));

    // 3. Same PoW-synced vs unverified behavior on quorum_blocks_at_tip.
    let blk_stale_replies = vec![
        UpstreamReply {
            upstream: UpstreamId(0),
            outcome: Ok(BlocksReply {
                page: BlocksSnapshot {
                    current_height: 205_400,
                    blocks: vec![b400.clone()],
                },
                next_page_token: "t0".into(),
            }),
        },
        UpstreamReply {
            upstream: UpstreamId(1),
            outcome: Ok(BlocksReply {
                page: BlocksSnapshot {
                    current_height: 205_400,
                    blocks: vec![b400],
                },
                next_page_token: "t1".into(),
            }),
        },
        UpstreamReply {
            upstream: UpstreamId(2),
            outcome: Ok(BlocksReply {
                page: BlocksSnapshot {
                    current_height: 205_500,
                    blocks: vec![b500.clone()],
                },
                next_page_token: "t2".into(),
            }),
        },
    ];
    assert!(matches!(
        quorum_blocks(&blk_stale_replies, &p23, SkewPolicy::default_policy()),
        QuorumOutcome::HeightSkew(s) if s.window_skew == 100
    ));
    assert!(matches!(
        quorum_blocks_at_tip(&blk_stale_replies, &p23, SkewPolicy::default_policy(), Some(205_300)),
        QuorumOutcome::HeightSkew(s) if s.window_skew == 100
    ));
    let blk_dos_replies = vec![
        UpstreamReply {
            upstream: UpstreamId(0),
            outcome: Ok(BlocksReply {
                page: BlocksSnapshot {
                    current_height: 205_500,
                    blocks: vec![b500.clone()],
                },
                next_page_token: "t0".into(),
            }),
        },
        UpstreamReply {
            upstream: UpstreamId(1),
            outcome: Ok(BlocksReply {
                page: BlocksSnapshot {
                    current_height: 205_500,
                    blocks: vec![b500],
                },
                next_page_token: "t1".into(),
            }),
        },
        UpstreamReply {
            upstream: UpstreamId(2),
            outcome: Ok(BlocksReply {
                page: BlocksSnapshot {
                    current_height: u64::MAX,
                    blocks: vec![b_huge],
                },
                next_page_token: "t2".into(),
            }),
        },
    ];
    assert!(matches!(
        quorum_blocks_at_tip(&blk_dos_replies, &p23, SkewPolicy::default_policy(), Some(205_500)),
        QuorumOutcome::Quorum(q) if q.value.current_height == 205_500 && q.agreeing == vec![UpstreamId(0), UpstreamId(1)]
    ));

    // 4. quorum_tx_accepted: 2-of-3 [true, true, false] -> Quorum(true); [true, false, false] -> PropagationSkew.
    let acc_2_of_3_yes = quorum_tx_accepted(
        &[
            UpstreamReply {
                upstream: UpstreamId(0),
                outcome: Ok(true),
            },
            UpstreamReply {
                upstream: UpstreamId(1),
                outcome: Ok(true),
            },
            UpstreamReply {
                upstream: UpstreamId(2),
                outcome: Ok(false),
            },
        ],
        &p23,
    );
    assert!(matches!(
        acc_2_of_3_yes,
        QuorumOutcome::Quorum(q) if q.value && q.agreeing == vec![UpstreamId(0), UpstreamId(1)]
    ));
    let acc_2_of_3_split = quorum_tx_accepted(
        &[
            UpstreamReply {
                upstream: UpstreamId(0),
                outcome: Ok(true),
            },
            UpstreamReply {
                upstream: UpstreamId(1),
                outcome: Ok(false),
            },
            UpstreamReply {
                upstream: UpstreamId(2),
                outcome: Ok(false),
            },
        ],
        &p23,
    );
    assert_eq!(
        acc_2_of_3_split,
        QuorumOutcome::PropagationSkew(PropagationSkew {
            positive: vec![UpstreamId(0)],
            negative: vec![UpstreamId(1), UpstreamId(2)],
        })
    );
}
