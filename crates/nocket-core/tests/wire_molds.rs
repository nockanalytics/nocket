//! Non-vacuous wire mold integration tests: encode raw protobuf bytes via `nocket-proto` +
//! `prost` and decode strictly through `nocket_core::rpc::decode_rpc_reply`.

use nocket_core::rpc::{
    decode_rpc_reply, encode_note_v2_proto, encode_transaction_accepted_request,
    encode_wallet_get_balance_request, encode_wallet_send_transaction_request, BlockDetailsReply,
    CoinbaseSplit, Identity, LegacyLock, MoldError, Note, NoteDataEntry, NoteName, NotePayload,
    NoteSource, OperatorRpcError, RpcErrorCode, RpcKind, RpcReply, SchnorrPubkey, TimeLockIntent,
    TimeLockRangeAbsolute, TxDetailsPayload, TxLookup, MAX_BIGNUM_TEXT_BYTES, MAX_ERROR_TEXT_BYTES,
    MAX_NOTES_PER_PAGE, MAX_NOTE_DATA_BLOB_BYTES, MAX_PAGE_MSG_BYTES, MAX_PAGE_TOKEN_BYTES,
    MAX_RAW_TX_BYTES, MAX_RPC_REPLY_BYTES, MAX_WIRE_FIELDS,
};
use nocket_core::{BigNum, Digest, Target, Work};
use nocket_proto::common::{v1 as pb_v1, v2 as pb_v2};
use nocket_proto::public::v2 as pb_pub;
use prost::Message as _;

const GOLDILOCKS_P: u64 = 0xffff_ffff_0000_0001;

fn mk_digest(v: u64) -> Digest {
    match Digest::from_belts([v, v + 1, v + 2, v + 3, v + 4]) {
        Ok(d) => d,
        Err(e) => panic!("valid digest failed: {e}"),
    }
}

fn pb_hash(d: Digest) -> pb_v1::Hash {
    let b = d.belts();
    pb_v1::Hash {
        belt_1: Some(pb_v1::Belt { value: b[0] }),
        belt_2: Some(pb_v1::Belt { value: b[1] }),
        belt_3: Some(pb_v1::Belt { value: b[2] }),
        belt_4: Some(pb_v1::Belt { value: b[3] }),
        belt_5: Some(pb_v1::Belt { value: b[4] }),
    }
}

fn pb_six(vals: [u64; 6]) -> pb_v1::SixBelt {
    pb_v1::SixBelt {
        belt_1: Some(pb_v1::Belt { value: vals[0] }),
        belt_2: Some(pb_v1::Belt { value: vals[1] }),
        belt_3: Some(pb_v1::Belt { value: vals[2] }),
        belt_4: Some(pb_v1::Belt { value: vals[3] }),
        belt_5: Some(pb_v1::Belt { value: vals[4] }),
        belt_6: Some(pb_v1::Belt { value: vals[5] }),
    }
}

fn mk_pubkey(seed: u64) -> SchnorrPubkey {
    let x = [seed, seed + 1, seed + 2, seed + 3, seed + 4, seed + 5];
    let y = [
        seed + 10,
        seed + 11,
        seed + 12,
        seed + 13,
        seed + 14,
        seed + 15,
    ];
    match SchnorrPubkey::from_belts(x, y) {
        Ok(pk) => pk,
        Err(e) => panic!("valid pubkey failed: {e}"),
    }
}

fn pb_pubkey(pk: SchnorrPubkey) -> pb_v1::SchnorrPubkey {
    pb_v1::SchnorrPubkey {
        value: Some(pb_v1::CheetahPoint {
            x: Some(pb_six(pk.x)),
            y: Some(pb_six(pk.y)),
            inf: false,
        }),
    }
}

fn pb_name(first: Digest, last: Digest) -> pb_v1::Name {
    pb_v1::Name {
        first: Some(pb_hash(first)),
        last: Some(pb_hash(last)),
    }
}

fn valid_v1_balance_entry(seed: u64, origin_page: u64) -> pb_v2::BalanceEntry {
    let first = mk_digest(seed);
    let last = mk_digest(seed + 100);
    pb_v2::BalanceEntry {
        name: Some(pb_name(first, last)),
        note: Some(pb_v2::Note {
            note_version: Some(pb_v2::note::NoteVersion::V1(pb_v2::NoteV1 {
                version: Some(pb_v1::NoteVersion { value: 1 }),
                origin_page: Some(pb_v1::BlockHeight { value: origin_page }),
                name: Some(pb_name(first, last)),
                note_data: Some(pb_v2::NoteData {
                    entries: vec![
                        pb_v2::NoteDataEntry {
                            key: "zeta".into(),
                            blob: vec![0xaa, 0xbb],
                        },
                        pb_v2::NoteDataEntry {
                            key: "alpha".into(),
                            blob: vec![0x01],
                        },
                    ],
                }),
                assets: Some(pb_v1::Nicks { value: 5_000 }),
            })),
        }),
    }
}

fn valid_v0_balance_entry(seed: u64, origin_page: u64) -> pb_v2::BalanceEntry {
    let first = mk_digest(seed);
    let last = mk_digest(seed + 200);
    let pk_hi = mk_pubkey(200);
    let pk_lo = mk_pubkey(100);
    pb_v2::BalanceEntry {
        name: Some(pb_name(first, last)),
        note: Some(pb_v2::Note {
            note_version: Some(pb_v2::note::NoteVersion::Legacy(Box::new(pb_v1::Note {
                origin_page: Some(pb_v1::BlockHeight { value: origin_page }),
                timelock: Some(pb_v1::TimeLockIntent {
                    value: Some(pb_v1::time_lock_intent::Value::Absolute(
                        pb_v1::TimeLockRangeAbsolute {
                            min: Some(pb_v1::BlockHeight { value: 100 }),
                            max: None,
                        },
                    )),
                }),
                name: Some(pb_name(first, last)),
                lock: Some(pb_v1::Lock {
                    keys_required: 1,
                    // Intentionally unsorted to verify canonical mold sorting.
                    schnorr_pubkeys: vec![pb_pubkey(pk_hi), pb_pubkey(pk_lo)],
                }),
                source: Some(pb_v1::Source {
                    hash: Some(pb_hash(mk_digest(999))),
                    coinbase: true,
                }),
                assets: Some(pb_v1::Nicks { value: 1_234 }),
                version: Some(pb_v1::NoteVersion { value: 0 }),
            }))),
        }),
    }
}

#[test]
fn schnorr_pubkey_base58_round_trip_and_refusals() {
    let pk = mk_pubkey(42);
    let encoded = pk.to_base58();
    assert!(encoded.len() <= 133);
    assert_eq!(SchnorrPubkey::from_base58(&encoded), Ok(pk));

    // Refusals: empty, oversized >133, non-base58 char, leading '1', wrong decoded length.
    assert!(matches!(
        SchnorrPubkey::from_base58(""),
        Err(MoldError::InvalidBase58Pubkey(_))
    ));
    let too_long: String = core::iter::repeat_n('2', 134).collect();
    assert!(matches!(
        SchnorrPubkey::from_base58(&too_long),
        Err(MoldError::InvalidBase58Pubkey(_))
    ));
    assert!(matches!(
        SchnorrPubkey::from_base58("1abc"),
        Err(MoldError::InvalidBase58Pubkey(_))
    ));
    assert!(matches!(
        SchnorrPubkey::from_base58("2qiNuGaB6nQ4v1dTBrpmsjXiSVsrJEy35pRwemXP9MqcWiCJQKLkGRc"),
        Err(MoldError::InvalidBase58Pubkey(_))
    ));

    // Wrong format prefix byte (0x02 instead of 0x01) -> InvalidBase58Pubkey.
    let mut bad_prefix = [0u8; 97];
    bad_prefix[0] = 0x02;
    let bad_prefix_b58 = bs58_encode_raw(&bad_prefix);
    assert!(matches!(
        SchnorrPubkey::from_base58(&bad_prefix_b58),
        Err(MoldError::InvalidBase58Pubkey(_))
    ));

    // Belt >= GOLDILOCKS_P inside valid 0x01-prefixed 97-byte pubkey -> BeltOutOfField.
    let mut bad_belt = [0u8; 97];
    bad_belt[0] = 0x01;
    bad_belt[1..9].copy_from_slice(&GOLDILOCKS_P.to_be_bytes());
    let bad_belt_b58 = bs58_encode_raw(&bad_belt);
    assert_eq!(
        SchnorrPubkey::from_base58(&bad_belt_b58),
        Err(MoldError::BeltOutOfField(GOLDILOCKS_P))
    );
}

fn bs58_encode_raw(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut cur = bytes.to_vec();
    let mut digits = Vec::new();
    while !cur.is_empty() {
        let mut rem = 0u32;
        let mut next = Vec::with_capacity(cur.len());
        for &b in &cur {
            let acc = (rem << 8) | u32::from(b);
            let q = (acc / 58) as u8;
            rem = acc % 58;
            if !next.is_empty() || q != 0 {
                next.push(q);
            }
        }
        digits.push(ALPHABET[rem as usize]);
        cur = next;
    }
    digits.into_iter().rev().map(|c| c as char).collect()
}

#[test]
fn wallet_get_balance_collapses_v0_and_v1_notes_canonically() {
    let resp = pb_pub::WalletGetBalanceResponse {
        result: Some(pb_pub::wallet_get_balance_response::Result::Balance(
            pb_v2::Balance {
                // Intentionally reversed order: seed 500 before seed 10.
                notes: vec![
                    valid_v1_balance_entry(500, 100),
                    valid_v0_balance_entry(10, 50),
                ],
                height: Some(pb_v1::BlockHeight { value: 205_500 }),
                block_id: Some(pb_hash(mk_digest(1))),
                page: Some(pb_v1::PageResponse {
                    next_page_token: "cursor-opaque-1".into(),
                }),
            },
        )),
    };
    let bytes = resp.encode_to_vec();
    let decoded = match decode_rpc_reply(RpcKind::WalletGetBalance, &bytes) {
        Ok(RpcReply::Balance(Ok(r))) => r,
        other => panic!("unexpected decode result: {other:?}"),
    };

    assert_eq!(decoded.next_page_token, "cursor-opaque-1");
    assert_eq!(decoded.snapshot.height, 205_500);
    assert_eq!(decoded.snapshot.notes.len(), 2);
    // Sorted by NoteName: seed 10 (v0) first, seed 500 (v1) second.
    assert_eq!(decoded.snapshot.notes[0].name.first, mk_digest(10));
    assert_eq!(decoded.snapshot.notes[1].name.first, mk_digest(500));

    match &decoded.snapshot.notes[0].payload {
        NotePayload::V0 { lock, timelock, .. } => {
            // Pubkeys sorted canonically ascending.
            assert_eq!(lock.schnorr_pubkeys, vec![mk_pubkey(100), mk_pubkey(200)]);
            assert!(matches!(timelock, Some(TimeLockIntent::Absolute(_))));
        }
        other => panic!("expected V0 payload, got {other:?}"),
    }
    match &decoded.snapshot.notes[1].payload {
        NotePayload::V1 { note_data } => {
            // NoteData entries sorted canonically by key.
            assert_eq!(note_data[0].key, "alpha");
            assert_eq!(note_data[1].key, "zeta");
        }
        other => panic!("expected V1 payload, got {other:?}"),
    }
}

#[test]
fn prescanner_accepts_base58_hashes_starting_with_3_and_7_and_blocks_wire_bombs() {
    // Find two valid canonical Digests whose base58 strings begin with '3' and '7'
    // (ASCII '3' & 7 == 3 and '7' & 7 == 7 — illegal protobuf wire types if mis-parsed as tags!).
    let mut h_starts_3 = None;
    let mut h_starts_7 = None;
    for i in 1u64..500 {
        let d = match Digest::from_belts([i, i * 17, i * 31, i * 53, i * 97]) {
            Ok(d) => d,
            Err(_) => continue,
        };
        let b58 = d.to_base58();
        if b58.starts_with('3') && h_starts_3.is_none() {
            h_starts_3 = Some(d);
        }
        if b58.starts_with('7') && h_starts_7.is_none() {
            h_starts_7 = Some(d);
        }
        if h_starts_3.is_some() && h_starts_7.is_some() {
            break;
        }
    }
    let d3 = match h_starts_3 {
        Some(d) => d,
        None => panic!("expected digest starting with '3'"),
    };
    let d7 = match h_starts_7 {
        Some(d) => d,
        None => panic!("expected digest starting with '7'"),
    };
    assert!(d3.to_base58().starts_with('3'));
    assert!(d7.to_base58().starts_with('7'));

    let resp = pb_pub::GetBlocksResponse {
        result: Some(pb_pub::get_blocks_response::Result::Blocks(
            pb_pub::BlocksData {
                blocks: vec![pb_pub::BlockEntry {
                    block_id: Some(pb_hash(mk_digest(10))),
                    height: 10,
                    parent: Some(pb_hash(mk_digest(9))),
                    timestamp: 1000,
                    tx_ids: vec![
                        pb_v1::Base58Hash {
                            hash: d3.to_base58(),
                        },
                        pb_v1::Base58Hash {
                            hash: d7.to_base58(),
                        },
                    ],
                }],
                current_height: 10,
                page: Some(pb_v1::PageResponse {
                    next_page_token: String::new(),
                }),
            },
        )),
    };
    let decoded = decode_rpc_reply(RpcKind::GetBlocks, &resp.encode_to_vec());
    assert!(matches!(decoded, Ok(RpcReply::Blocks(Ok(_)))));

    // Payload > 4 MiB -> PayloadTooLarge.
    let huge = vec![0u8; MAX_RPC_REPLY_BYTES + 1];
    assert_eq!(
        decode_rpc_reply(RpcKind::WalletGetBalance, &huge),
        Err(MoldError::PayloadTooLarge)
    );

    // Pre-decode wire field bomb using unknown varint field 15 (`0x78 0x00`) * (MAX_WIRE_FIELDS + 1)
    // so `MAX_WIRE_FIELDS` is exercised independently of per-collection repeated field ceilings.
    let count = MAX_WIRE_FIELDS + 1;
    let inner_len = count * 2;
    let mut bomb = Vec::with_capacity(16 + inner_len);
    bomb.push(0x0a); // field 1 (balance), wire type 2
    encode_varint(inner_len as u64, &mut bomb);
    for _ in 0..count {
        bomb.push(0x78); // unknown field 15, wire type 0 (varint)
        bomb.push(0x00); // varint 0
    }
    assert!(bomb.len() <= MAX_RPC_REPLY_BYTES);
    assert_eq!(
        decode_rpc_reply(RpcKind::WalletGetBalance, &bomb),
        Err(MoldError::TooManyEntries("wire_fields"))
    );
}

fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
}

#[test]
fn balance_refusal_matrix_fails_closed() {
    // Empty notes with non-empty next_page_token -> InconsistentField.
    let empty_with_tok = pb_pub::WalletGetBalanceResponse {
        result: Some(pb_pub::wallet_get_balance_response::Result::Balance(
            pb_v2::Balance {
                notes: vec![],
                height: Some(pb_v1::BlockHeight { value: 100 }),
                block_id: Some(pb_hash(mk_digest(1))),
                page: Some(pb_v1::PageResponse {
                    next_page_token: "stale".into(),
                }),
            },
        )),
    };
    assert_eq!(
        decode_rpc_reply(RpcKind::WalletGetBalance, &empty_with_tok.encode_to_vec()),
        Err(MoldError::InconsistentField("balance.next_page_token"))
    );

    // Missing height / block_id / page.
    let missing_height = pb_pub::WalletGetBalanceResponse {
        result: Some(pb_pub::wallet_get_balance_response::Result::Balance(
            pb_v2::Balance {
                notes: vec![],
                height: None,
                block_id: Some(pb_hash(mk_digest(1))),
                page: Some(pb_v1::PageResponse {
                    next_page_token: String::new(),
                }),
            },
        )),
    };
    assert_eq!(
        decode_rpc_reply(RpcKind::WalletGetBalance, &missing_height.encode_to_vec()),
        Err(MoldError::MissingField("balance.height"))
    );

    // Missing belt_3 in Hash.
    let mut bad_hash = pb_hash(mk_digest(1));
    bad_hash.belt_3 = None;
    let missing_belt = pb_pub::WalletGetBalanceResponse {
        result: Some(pb_pub::wallet_get_balance_response::Result::Balance(
            pb_v2::Balance {
                notes: vec![],
                height: Some(pb_v1::BlockHeight { value: 100 }),
                block_id: Some(bad_hash),
                page: Some(pb_v1::PageResponse {
                    next_page_token: String::new(),
                }),
            },
        )),
    };
    assert_eq!(
        decode_rpc_reply(RpcKind::WalletGetBalance, &missing_belt.encode_to_vec()),
        Err(MoldError::MissingField("balance.block_id"))
    );

    // Belt == GOLDILOCKS_P -> BeltOutOfField.
    let mut bad_p = pb_hash(mk_digest(1));
    bad_p.belt_2 = Some(pb_v1::Belt {
        value: GOLDILOCKS_P,
    });
    let belt_oob = pb_pub::WalletGetBalanceResponse {
        result: Some(pb_pub::wallet_get_balance_response::Result::Balance(
            pb_v2::Balance {
                notes: vec![],
                height: Some(pb_v1::BlockHeight { value: 100 }),
                block_id: Some(bad_p),
                page: Some(pb_v1::PageResponse {
                    next_page_token: String::new(),
                }),
            },
        )),
    };
    assert_eq!(
        decode_rpc_reply(RpcKind::WalletGetBalance, &belt_oob.encode_to_vec()),
        Err(MoldError::BeltOutOfField(GOLDILOCKS_P))
    );

    // MAX_NOTES_PER_PAGE + 1 -> TooManyEntries.
    let too_many_notes = pb_pub::WalletGetBalanceResponse {
        result: Some(pb_pub::wallet_get_balance_response::Result::Balance(
            pb_v2::Balance {
                notes: (0..=MAX_NOTES_PER_PAGE)
                    .map(|i| valid_v1_balance_entry(i as u64 + 1, 10))
                    .collect(),
                height: Some(pb_v1::BlockHeight { value: 100 }),
                block_id: Some(pb_hash(mk_digest(1))),
                page: Some(pb_v1::PageResponse {
                    next_page_token: String::new(),
                }),
            },
        )),
    };
    assert_eq!(
        decode_rpc_reply(RpcKind::WalletGetBalance, &too_many_notes.encode_to_vec()),
        Err(MoldError::TooManyEntries("balance.notes"))
    );

    // origin_page > balance.height -> InconsistentField.
    let future_note = pb_pub::WalletGetBalanceResponse {
        result: Some(pb_pub::wallet_get_balance_response::Result::Balance(
            pb_v2::Balance {
                notes: vec![valid_v1_balance_entry(10, 101)],
                height: Some(pb_v1::BlockHeight { value: 100 }),
                block_id: Some(pb_hash(mk_digest(1))),
                page: Some(pb_v1::PageResponse {
                    next_page_token: String::new(),
                }),
            },
        )),
    };
    assert_eq!(
        decode_rpc_reply(RpcKind::WalletGetBalance, &future_note.encode_to_vec()),
        Err(MoldError::InconsistentField("note.origin_page"))
    );

    // entry.name != note.name -> InconsistentField.
    let mut mismatch = valid_v1_balance_entry(10, 50);
    mismatch.name = Some(pb_name(mk_digest(999), mk_digest(1000)));
    let mismatch_resp = pb_pub::WalletGetBalanceResponse {
        result: Some(pb_pub::wallet_get_balance_response::Result::Balance(
            pb_v2::Balance {
                notes: vec![mismatch],
                height: Some(pb_v1::BlockHeight { value: 100 }),
                block_id: Some(pb_hash(mk_digest(1))),
                page: Some(pb_v1::PageResponse {
                    next_page_token: String::new(),
                }),
            },
        )),
    };
    assert_eq!(
        decode_rpc_reply(RpcKind::WalletGetBalance, &mismatch_resp.encode_to_vec()),
        Err(MoldError::InconsistentField("note.name"))
    );

    // Duplicate NoteName -> DuplicateEntry.
    let dup_notes = pb_pub::WalletGetBalanceResponse {
        result: Some(pb_pub::wallet_get_balance_response::Result::Balance(
            pb_v2::Balance {
                notes: vec![
                    valid_v1_balance_entry(10, 50),
                    valid_v1_balance_entry(10, 50),
                ],
                height: Some(pb_v1::BlockHeight { value: 100 }),
                block_id: Some(pb_hash(mk_digest(1))),
                page: Some(pb_v1::PageResponse {
                    next_page_token: String::new(),
                }),
            },
        )),
    };
    assert_eq!(
        decode_rpc_reply(RpcKind::WalletGetBalance, &dup_notes.encode_to_vec()),
        Err(MoldError::DuplicateEntry("balance.notes.name"))
    );

    // SchnorrPubkey inf == true, keys_required == 0, duplicate pubkey.
    for (desc, mutate, expected) in [
        (
            "inf == true",
            (|n: &mut pb_v1::Note| {
                if let Some(lock) = n.lock.as_mut() {
                    if let Some(pt) = lock.schnorr_pubkeys[0].value.as_mut() {
                        pt.inf = true;
                    }
                }
            }) as fn(&mut pb_v1::Note),
            MoldError::InvalidField("schnorr_pubkey.inf"),
        ),
        (
            "keys_required == 0",
            |n: &mut pb_v1::Note| {
                if let Some(lock) = n.lock.as_mut() {
                    lock.keys_required = 0;
                }
            },
            MoldError::InvalidField("note.v0.lock.keys_required"),
        ),
        (
            "duplicate pubkey",
            |n: &mut pb_v1::Note| {
                if let Some(lock) = n.lock.as_mut() {
                    let dup = lock.schnorr_pubkeys[0];
                    lock.schnorr_pubkeys[1] = dup;
                }
            },
            MoldError::DuplicateEntry("note.v0.lock.schnorr_pubkeys"),
        ),
    ] {
        let mut entry = valid_v0_balance_entry(10, 50);
        if let Some(pb_v2::Note {
            note_version: Some(pb_v2::note::NoteVersion::Legacy(ref mut v0)),
        }) = entry.note
        {
            mutate(v0);
        }
        let resp = pb_pub::WalletGetBalanceResponse {
            result: Some(pb_pub::wallet_get_balance_response::Result::Balance(
                pb_v2::Balance {
                    notes: vec![entry],
                    height: Some(pb_v1::BlockHeight { value: 100 }),
                    block_id: Some(pb_hash(mk_digest(1))),
                    page: Some(pb_v1::PageResponse {
                        next_page_token: String::new(),
                    }),
                },
            )),
        };
        assert_eq!(
            decode_rpc_reply(RpcKind::WalletGetBalance, &resp.encode_to_vec()),
            Err(expected),
            "case {desc}"
        );
    }
}

#[test]
fn blocks_block_details_tx_details_and_error_status_molds() {
    // ErrorStatus valid & unknown enum / oversized message.
    let ok_err = pb_pub::TransactionAcceptedResponse {
        result: Some(pb_pub::transaction_accepted_response::Result::Error(
            pb_v1::ErrorStatus {
                code: pb_v1::ErrorCode::NotFound as i32,
                message: "tx missing".into(),
                details: Some("mempool miss".into()),
            },
        )),
    };
    assert_eq!(
        decode_rpc_reply(RpcKind::TransactionAccepted, &ok_err.encode_to_vec()),
        Ok(RpcReply::TransactionAccepted(Err(OperatorRpcError {
            code: RpcErrorCode::NotFound,
            message: "tx missing".into(),
            details: Some("mempool miss".into()),
        })))
    );

    let bad_enum = pb_pub::TransactionAcceptedResponse {
        result: Some(pb_pub::transaction_accepted_response::Result::Error(
            pb_v1::ErrorStatus {
                code: 99,
                message: "bad".into(),
                details: None,
            },
        )),
    };
    assert_eq!(
        decode_rpc_reply(RpcKind::TransactionAccepted, &bad_enum.encode_to_vec()),
        Err(MoldError::InvalidEnumValue("error_status.code", 99))
    );

    let huge_err = pb_pub::TransactionAcceptedResponse {
        result: Some(pb_pub::transaction_accepted_response::Result::Error(
            pb_v1::ErrorStatus {
                code: pb_v1::ErrorCode::InternalError as i32,
                message: "x".repeat(MAX_ERROR_TEXT_BYTES + 1),
                details: None,
            },
        )),
    };
    assert_eq!(
        decode_rpc_reply(RpcKind::TransactionAccepted, &huge_err.encode_to_vec()),
        Err(MoldError::FieldTooLarge("error_status.message"))
    );

    // GetBlocks: empty blocks + non-empty token -> InconsistentField.
    let bad_blocks_tok = pb_pub::GetBlocksResponse {
        result: Some(pb_pub::get_blocks_response::Result::Blocks(
            pb_pub::BlocksData {
                blocks: vec![],
                current_height: 100,
                page: Some(pb_v1::PageResponse {
                    next_page_token: "loop".into(),
                }),
            },
        )),
    };
    assert_eq!(
        decode_rpc_reply(RpcKind::GetBlocks, &bad_blocks_tok.encode_to_vec()),
        Err(MoldError::InconsistentField("blocks.next_page_token"))
    );

    // GetBlocks: height gap, broken parent link, height > current_height, non-canonical base58 tx_id.
    let gap_blocks = pb_pub::GetBlocksResponse {
        result: Some(pb_pub::get_blocks_response::Result::Blocks(
            pb_pub::BlocksData {
                blocks: vec![
                    pb_pub::BlockEntry {
                        block_id: Some(pb_hash(mk_digest(100))),
                        height: 100,
                        parent: Some(pb_hash(mk_digest(98))),
                        timestamp: 1,
                        tx_ids: vec![],
                    },
                    pb_pub::BlockEntry {
                        block_id: Some(pb_hash(mk_digest(98))),
                        height: 98,
                        parent: Some(pb_hash(mk_digest(97))),
                        timestamp: 1,
                        tx_ids: vec![],
                    },
                ],
                current_height: 100,
                page: Some(pb_v1::PageResponse {
                    next_page_token: String::new(),
                }),
            },
        )),
    };
    assert_eq!(
        decode_rpc_reply(RpcKind::GetBlocks, &gap_blocks.encode_to_vec()),
        Err(MoldError::InconsistentField("blocks.height_contiguous"))
    );

    let broken_parent = pb_pub::GetBlocksResponse {
        result: Some(pb_pub::get_blocks_response::Result::Blocks(
            pb_pub::BlocksData {
                blocks: vec![
                    pb_pub::BlockEntry {
                        block_id: Some(pb_hash(mk_digest(100))),
                        height: 100,
                        parent: Some(pb_hash(mk_digest(777))),
                        timestamp: 1,
                        tx_ids: vec![],
                    },
                    pb_pub::BlockEntry {
                        block_id: Some(pb_hash(mk_digest(99))),
                        height: 99,
                        parent: Some(pb_hash(mk_digest(98))),
                        timestamp: 1,
                        tx_ids: vec![],
                    },
                ],
                current_height: 100,
                page: Some(pb_v1::PageResponse {
                    next_page_token: String::new(),
                }),
            },
        )),
    };
    assert_eq!(
        decode_rpc_reply(RpcKind::GetBlocks, &broken_parent.encode_to_vec()),
        Err(MoldError::InconsistentField("blocks.parent_link"))
    );

    let non_canonical_tx = pb_pub::GetBlocksResponse {
        result: Some(pb_pub::get_blocks_response::Result::Blocks(
            pb_pub::BlocksData {
                blocks: vec![pb_pub::BlockEntry {
                    block_id: Some(pb_hash(mk_digest(100))),
                    height: 100,
                    parent: Some(pb_hash(mk_digest(99))),
                    timestamp: 1,
                    tx_ids: vec![pb_v1::Base58Hash { hash: "12".into() }],
                }],
                current_height: 100,
                page: Some(pb_v1::PageResponse {
                    next_page_token: String::new(),
                }),
            },
        )),
    };
    assert_eq!(
        decode_rpc_reply(RpcKind::GetBlocks, &non_canonical_tx.encode_to_vec()),
        Err(MoldError::InvalidBase58Hash("block_entry.tx_ids"))
    );

    // BlockDetails: BigNum [] & [0] canonicalize to zero; [1, 0] refuses; CoinbaseSplit V0Entries -> SchnorrPubkey, V0Summary, V1.
    let pk = mk_pubkey(55);
    let make_bd = |raw_target: Vec<u8>, coinbase: pb_pub::CoinbaseSplit| pb_pub::BlockDetails {
        block_id: Some(pb_hash(mk_digest(200))),
        height: 200,
        parent: Some(pb_hash(mk_digest(199))),
        pow: Some(pb_pub::ProofOfWork {
            present: true,
            raw_proof: None,
        }),
        timestamp: 555,
        epoch_counter: 10,
        target: Some(pb_pub::BigNum {
            display: "0".into(),
            raw_bytes: raw_target,
            hex: "0x0".into(),
        }),
        accumulated_work: Some(pb_pub::BigNum {
            display: "1".into(),
            raw_bytes: vec![1],
            hex: "0x1".into(),
        }),
        tx_ids: vec![],
        coinbase: Some(coinbase),
        msg: Some(pb_pub::PageMsg {
            raw: vec![1, 2, 3],
            decoded: String::new(),
        }),
        tx_count: 0,
        has_pow: true,
        version: 1,
        raw_page_bytes: Some(147_408),
    };

    let cb_v0_entries = pb_pub::CoinbaseSplit {
        version: Some(pb_pub::coinbase_split::Version::V0(
            pb_pub::CoinbaseSplitV0 {
                entries: vec![pb_pub::CoinbaseSplitV0Entry {
                    pubkey: Some(pb_v1::Base58Pubkey {
                        key: pk.to_base58(),
                    }),
                    amount: Some(pb_v1::Nicks { value: 999 }),
                }],
                entry_count: 1,
                note: String::new(),
            },
        )),
    };
    let bd_empty_zero = pb_pub::GetBlockDetailsResponse {
        result: Some(pb_pub::get_block_details_response::Result::Details(
            make_bd(vec![], cb_v0_entries.clone()),
        )),
    };
    let bd_single_zero = pb_pub::GetBlockDetailsResponse {
        result: Some(pb_pub::get_block_details_response::Result::Details(
            make_bd(vec![0], cb_v0_entries),
        )),
    };
    let d1 = match decode_rpc_reply(RpcKind::GetBlockDetails, &bd_empty_zero.encode_to_vec()) {
        Ok(RpcReply::BlockDetails(Ok(r))) => r,
        other => panic!("expected ok BlockDetails: {other:?}"),
    };
    let d2 = match decode_rpc_reply(RpcKind::GetBlockDetails, &bd_single_zero.encode_to_vec()) {
        Ok(RpcReply::BlockDetails(Ok(r))) => r,
        other => panic!("expected ok BlockDetails: {other:?}"),
    };
    assert_eq!(d1, d2);
    assert_eq!(
        d1,
        BlockDetailsReply {
            details: nocket_core::rpc::BlockDetails {
                block_id: mk_digest(200),
                height: 200,
                parent: mk_digest(199),
                pow_present: true,
                timestamp: 555,
                epoch_counter: 10,
                target: Target::new(match BigNum::from_le_bytes(&[0]) {
                    Ok(b) => b,
                    Err(e) => panic!("{e}"),
                }),
                accumulated_work: Work::new(match BigNum::from_le_bytes(&[1]) {
                    Ok(b) => b,
                    Err(e) => panic!("{e}"),
                }),
                tx_ids: vec![],
                coinbase: CoinbaseSplit::V0Entries(vec![(pk, 999)]),
                msg_raw: vec![1, 2, 3],
                version: 1,
            },
            raw_page_bytes: Some(147_408),
        }
    );

    // Non-canonical BigNum [1, 0] -> NonCanonicalBigNum.
    let cb_v0_summary = pb_pub::CoinbaseSplit {
        version: Some(pb_pub::coinbase_split::Version::V0(
            pb_pub::CoinbaseSplitV0 {
                entries: vec![],
                entry_count: 3,
                note: "V0 coinbase (sig-based)".into(),
            },
        )),
    };
    let bad_bn = pb_pub::GetBlockDetailsResponse {
        result: Some(pb_pub::get_block_details_response::Result::Details(
            make_bd(vec![1, 0], cb_v0_summary.clone()),
        )),
    };
    assert_eq!(
        decode_rpc_reply(RpcKind::GetBlockDetails, &bad_bn.encode_to_vec()),
        Err(MoldError::NonCanonicalBigNum)
    );

    // Oversized BigNum.display & PageMsg.decoded refused; pow.present != has_pow; tx_count mismatch.
    let mut bad_display = make_bd(vec![1], cb_v0_summary.clone());
    if let Some(t) = bad_display.target.as_mut() {
        t.display = "a".repeat(MAX_BIGNUM_TEXT_BYTES + 1);
    }
    assert_eq!(
        decode_rpc_reply(
            RpcKind::GetBlockDetails,
            &pb_pub::GetBlockDetailsResponse {
                result: Some(pb_pub::get_block_details_response::Result::Details(
                    bad_display
                )),
            }
            .encode_to_vec()
        ),
        Err(MoldError::FieldTooLarge("bignum.display"))
    );

    let mut bad_msg_decoded = make_bd(vec![1], cb_v0_summary.clone());
    if let Some(m) = bad_msg_decoded.msg.as_mut() {
        m.decoded = "a".repeat(MAX_PAGE_MSG_BYTES + 1);
    }
    assert_eq!(
        decode_rpc_reply(
            RpcKind::GetBlockDetails,
            &pb_pub::GetBlockDetailsResponse {
                result: Some(pb_pub::get_block_details_response::Result::Details(
                    bad_msg_decoded
                )),
            }
            .encode_to_vec()
        ),
        Err(MoldError::FieldTooLarge("block_details.msg.decoded"))
    );

    let mut bad_has_pow = make_bd(vec![1], cb_v0_summary.clone());
    bad_has_pow.has_pow = false;
    assert_eq!(
        decode_rpc_reply(
            RpcKind::GetBlockDetails,
            &pb_pub::GetBlockDetailsResponse {
                result: Some(pb_pub::get_block_details_response::Result::Details(
                    bad_has_pow
                )),
            }
            .encode_to_vec()
        ),
        Err(MoldError::InconsistentField("block_details.has_pow"))
    );

    let mut bad_tx_count = make_bd(vec![1], cb_v0_summary);
    bad_tx_count.tx_count = 1;
    assert_eq!(
        decode_rpc_reply(
            RpcKind::GetBlockDetails,
            &pb_pub::GetBlockDetailsResponse {
                result: Some(pb_pub::get_block_details_response::Result::Details(
                    bad_tx_count
                )),
            }
            .encode_to_vec()
        ),
        Err(MoldError::InconsistentField("block_details.tx_count"))
    );

    // TransactionDetails v0 vs v1 closed union checks.
    let tx_v1_valid = pb_pub::TransactionDetails {
        tx_id: mk_digest(10).to_base58(),
        block_id: Some(pb_hash(mk_digest(11))),
        parent: Some(pb_hash(mk_digest(12))),
        height: 500,
        timestamp: 999,
        version: 1,
        size_bytes: 256,
        total_input: None,
        total_output_required: Some(
            pb_pub::transaction_details::TotalOutputRequired::TotalOutput(pb_v1::Nicks {
                value: 300,
            }),
        ),
        fee_required: Some(pb_pub::transaction_details::FeeRequired::Fee(
            pb_v1::Nicks { value: 10 },
        )),
        inputs: vec![pb_pub::TransactionInput {
            note_name_b58: mk_digest(20).to_base58(),
            amount: None,
            source_tx_id: String::new(),
            coinbase: false,
        }],
        outputs: vec![pb_pub::TransactionOutput {
            note_name_b58: mk_digest(21).to_base58(),
            amount_required: Some(pb_pub::transaction_output::AmountRequired::Amount(
                pb_v1::Nicks { value: 300 },
            )),
            lock_summary: "lock:abc".into(),
        }],
    };
    let v1_decoded = decode_rpc_reply(
        RpcKind::GetTransactionDetails,
        &pb_pub::GetTransactionDetailsResponse {
            result: Some(pb_pub::get_transaction_details_response::Result::Details(
                tx_v1_valid.clone(),
            )),
        }
        .encode_to_vec(),
    );
    assert!(matches!(
        v1_decoded,
        Ok(RpcReply::TransactionDetails(Ok(TxLookup::Confirmed(d))))
            if matches!(d.payload, TxDetailsPayload::V1 { .. })
    ));

    // v1 with forged total_input: Some -> InconsistentField.
    let mut tx_v1_forged = tx_v1_valid.clone();
    tx_v1_forged.total_input = Some(pb_v1::Nicks { value: 310 });
    assert_eq!(
        decode_rpc_reply(
            RpcKind::GetTransactionDetails,
            &pb_pub::GetTransactionDetailsResponse {
                result: Some(pb_pub::get_transaction_details_response::Result::Details(
                    tx_v1_forged
                )),
            }
            .encode_to_vec()
        ),
        Err(MoldError::InconsistentField("tx_details.v1.total_input"))
    );

    // v0 missing total_input -> MissingField; v0 input sum mismatch -> InconsistentField.
    let mut tx_v0_missing_in = tx_v1_valid.clone();
    tx_v0_missing_in.version = 0;
    assert_eq!(
        decode_rpc_reply(
            RpcKind::GetTransactionDetails,
            &pb_pub::GetTransactionDetailsResponse {
                result: Some(pb_pub::get_transaction_details_response::Result::Details(
                    tx_v0_missing_in
                )),
            }
            .encode_to_vec()
        ),
        Err(MoldError::MissingField("tx_details.v0.total_input"))
    );

    let mut tx_v0_bad_sum = tx_v1_valid;
    tx_v0_bad_sum.version = 0;
    tx_v0_bad_sum.total_input = Some(pb_v1::Nicks { value: 999 });
    tx_v0_bad_sum.inputs = vec![pb_pub::TransactionInput {
        note_name_b58: mk_digest(20).to_base58(),
        amount: Some(pb_v1::Nicks { value: 310 }),
        source_tx_id: mk_digest(22).to_base58(),
        coinbase: false,
    }];
    assert_eq!(
        decode_rpc_reply(
            RpcKind::GetTransactionDetails,
            &pb_pub::GetTransactionDetailsResponse {
                result: Some(pb_pub::get_transaction_details_response::Result::Details(
                    tx_v0_bad_sum
                )),
            }
            .encode_to_vec()
        ),
        Err(MoldError::InconsistentField("tx_details.v0.total_input"))
    );
}

#[test]
fn timelock_absolute_and_relative_requires_both_halves_like_upstream() {
    let mut entry = valid_v0_balance_entry(10, 50);
    if let Some(pb_v2::Note {
        note_version: Some(pb_v2::note::NoteVersion::Legacy(ref mut v0)),
    }) = entry.note
    {
        v0.timelock = Some(pb_v1::TimeLockIntent {
            value: Some(pb_v1::time_lock_intent::Value::AbsoluteAndRelative(
                pb_v1::TimeLockRangeAbsoluteAndRelative {
                    absolute: Some(pb_v1::TimeLockRangeAbsolute {
                        min: Some(pb_v1::BlockHeight { value: 100 }),
                        max: None,
                    }),
                    relative: None,
                },
            )),
        });
    }
    let resp = pb_pub::WalletGetBalanceResponse {
        result: Some(pb_pub::wallet_get_balance_response::Result::Balance(
            pb_v2::Balance {
                notes: vec![entry],
                height: Some(pb_v1::BlockHeight { value: 100 }),
                block_id: Some(pb_hash(mk_digest(1))),
                page: Some(pb_v1::PageResponse {
                    next_page_token: String::new(),
                }),
            },
        )),
    };
    assert_eq!(
        decode_rpc_reply(RpcKind::WalletGetBalance, &resp.encode_to_vec()),
        Err(MoldError::MissingField(
            "note.timelock.absolute_and_relative.relative"
        ))
    );
}

fn minimal_valid_raw_tx(tx_id: Digest) -> pb_v2::RawTransaction {
    pb_v2::RawTransaction {
        version: Some(pb_v1::NoteVersion { value: 1 }),
        id: Some(pb_hash(tx_id)),
        spends: vec![pb_v2::SpendEntry {
            name: Some(pb_name(mk_digest(30), mk_digest(31))),
            spend: Some(pb_v2::Spend {
                spend_kind: Some(pb_v2::spend::SpendKind::Witness(Box::new(
                    pb_v2::WitnessSpend {
                        witness: Some(pb_v2::Witness {
                            lock_merkle_proof: None,
                            pkh_signature: None,
                            hax: Vec::new(),
                        }),
                        seeds: Vec::new(),
                        fee: Some(pb_v1::Nicks { value: 1_000 }),
                    },
                ))),
            }),
        }],
    }
}

fn push_test_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut b = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            b |= 0x80;
        }
        out.push(b);
        if value == 0 {
            break;
        }
    }
}

#[test]
fn encode_wallet_get_balance_request_roundtrips_and_enforces_bounds() {
    let first = mk_digest(70);
    let encoded = match encode_wallet_get_balance_request(
        Identity::FirstName(first),
        250,
        "cursor-abc",
        65_536,
    ) {
        Ok(b) => b,
        Err(e) => panic!("valid balance request failed: {e}"),
    };
    let decoded = match pb_pub::WalletGetBalanceRequest::decode(encoded.as_slice()) {
        Ok(r) => r,
        Err(e) => panic!("decode failed: {e}"),
    };
    assert_eq!(
        decoded.selector,
        Some(pb_pub::wallet_get_balance_request::Selector::FirstName(
            pb_v1::Base58Hash {
                hash: first.to_base58(),
            }
        ))
    );
    assert_eq!(
        decoded.page,
        Some(pb_v1::PageRequest {
            client_page_items_limit: 250,
            page_token: "cursor-abc".into(),
            max_bytes: 65_536,
        })
    );

    // Invalid belt on LegacyPubkey refused before encoding.
    let bad_pk = SchnorrPubkey {
        x: [GOLDILOCKS_P, 1, 2, 3, 4, 5],
        y: [1, 2, 3, 4, 5, 6],
    };
    assert_eq!(
        encode_wallet_get_balance_request(Identity::LegacyPubkey(bad_pk), 0, "", 0),
        Err(MoldError::BeltOutOfField(GOLDILOCKS_P))
    );

    // Oversized page token refused.
    let over_tok = "x".repeat(MAX_PAGE_TOKEN_BYTES + 1);
    assert_eq!(
        encode_wallet_get_balance_request(Identity::FirstName(first), 0, &over_tok, 0),
        Err(MoldError::FieldTooLarge("page.page_token"))
    );

    // Oversized page_limit refused.
    assert_eq!(
        encode_wallet_get_balance_request(
            Identity::FirstName(first),
            (MAX_NOTES_PER_PAGE + 1) as u32,
            "",
            0
        ),
        Err(MoldError::InvalidField("page.client_page_items_limit"))
    );
}

#[test]
fn encode_wallet_send_transaction_preserves_raw_bytes_verbatim() {
    let tx_id = mk_digest(80);
    let mut raw_tx_bytes = minimal_valid_raw_tx(tx_id).encode_to_vec();
    // Append an unknown field (field 31, wire type 2 => tag 0xfa 0x01, len 6, b"future").
    raw_tx_bytes.extend_from_slice(&[0xfa, 0x01, 0x06]);
    raw_tx_bytes.extend_from_slice(b"future");

    let encoded = match encode_wallet_send_transaction_request(tx_id, &raw_tx_bytes) {
        Ok(b) => b,
        Err(e) => panic!("valid send_tx request failed: {e}"),
    };

    // Inspect raw request wire bytes directly (never prost-decoding RawTransaction):
    // field 1 = 0x0a + len + pb_hash(tx_id), field 2 = 0x12 + varint(raw_tx_bytes.len()) + verbatim slice.
    let expected_tx_id = pb_hash(tx_id).encode_to_vec();
    let mut expected = Vec::new();
    expected.push(0x0a);
    push_test_varint(&mut expected, expected_tx_id.len() as u64);
    expected.extend_from_slice(&expected_tx_id);
    expected.push(0x12);
    push_test_varint(&mut expected, raw_tx_bytes.len() as u64);
    expected.extend_from_slice(&raw_tx_bytes);
    assert_eq!(encoded, expected);
}

#[test]
fn encode_wallet_send_transaction_refuses_smuggling_and_amplification() {
    let tx_id = mk_digest(90);
    let evil_id = mk_digest(91);

    // 1. Empty raw_tx.
    assert_eq!(
        encode_wallet_send_transaction_request(tx_id, &[]),
        Err(MoldError::MissingField("raw_tx"))
    );

    // 2. Oversized raw_tx (> MAX_RAW_TX_BYTES).
    let oversized = vec![0u8; MAX_RAW_TX_BYTES + 1];
    assert_eq!(
        encode_wallet_send_transaction_request(tx_id, &oversized),
        Err(MoldError::PayloadTooLarge)
    );

    // 3. Duplicate RawTransaction.id (first evil, second valid -> merge smuggling).
    let mut dup_id_bytes = Vec::new();
    let evil_id_enc = pb_hash(evil_id).encode_to_vec();
    dup_id_bytes.push(0x12); // field 2 (id)
    push_test_varint(&mut dup_id_bytes, evil_id_enc.len() as u64);
    dup_id_bytes.extend_from_slice(&evil_id_enc);
    dup_id_bytes.extend_from_slice(&minimal_valid_raw_tx(tx_id).encode_to_vec());
    assert_eq!(
        encode_wallet_send_transaction_request(tx_id, &dup_id_bytes),
        Err(MoldError::DuplicateEntry("raw_tx.id"))
    );

    // 4. Unknown field inside RawTransaction.id (Hash).
    let mut id_with_unknown = pb_hash(tx_id).encode_to_vec();
    id_with_unknown.extend_from_slice(&[0x30, 0x01]); // field 6, varint 1
    let ver_bytes = pb_v1::NoteVersion { value: 1 }.encode_to_vec();
    let spend_bytes = minimal_valid_raw_tx(tx_id).spends[0].encode_to_vec();
    let mut bad_id_tx = Vec::new();
    bad_id_tx.push(0x0a);
    push_test_varint(&mut bad_id_tx, ver_bytes.len() as u64);
    bad_id_tx.extend_from_slice(&ver_bytes);
    bad_id_tx.push(0x12);
    push_test_varint(&mut bad_id_tx, id_with_unknown.len() as u64);
    bad_id_tx.extend_from_slice(&id_with_unknown);
    bad_id_tx.push(0x1a);
    push_test_varint(&mut bad_id_tx, spend_bytes.len() as u64);
    bad_id_tx.extend_from_slice(&spend_bytes);
    assert_eq!(
        encode_wallet_send_transaction_request(tx_id, &bad_id_tx),
        Err(MoldError::InvalidField("raw_tx.id"))
    );

    // 5. Invalid version (99).
    let mut bad_ver = minimal_valid_raw_tx(tx_id);
    bad_ver.version = Some(pb_v1::NoteVersion { value: 99 });
    assert_eq!(
        encode_wallet_send_transaction_request(tx_id, &bad_ver.encode_to_vec()),
        Err(MoldError::InvalidField("raw_tx.version"))
    );

    // 6. Empty spends.
    let mut no_spends = minimal_valid_raw_tx(tx_id);
    no_spends.spends.clear();
    assert_eq!(
        encode_wallet_send_transaction_request(tx_id, &no_spends.encode_to_vec()),
        Err(MoldError::MissingField("raw_tx.spends"))
    );

    // 7. Mismatched outer tx_id vs raw_tx.id.
    assert_eq!(
        encode_wallet_send_transaction_request(
            evil_id,
            &minimal_valid_raw_tx(tx_id).encode_to_vec()
        ),
        Err(MoldError::InconsistentField("raw_tx.id"))
    );

    // 8. Unknown-varint > MAX_WIRE_FIELDS amplification well under MAX_RAW_TX_BYTES
    //    (exercising the global wire-field cap independently of per-collection repeated caps).
    let mut amp = Vec::with_capacity((MAX_WIRE_FIELDS + 1) * 2);
    for _ in 0..=MAX_WIRE_FIELDS {
        amp.extend_from_slice(&[0x78, 0x00]); // unknown field 15, wire type 0 (varint 0)
    }
    assert!(amp.len() < MAX_RAW_TX_BYTES);
    assert_eq!(
        encode_wallet_send_transaction_request(tx_id, &amp),
        Err(MoldError::TooManyEntries("wire_fields"))
    );

    // 9. Proto2 group wire types (3 / 4) refused.
    let mut group_tx = minimal_valid_raw_tx(tx_id).encode_to_vec();
    group_tx.extend_from_slice(&[0x23, 0x24]); // field 4 start-group (3), end-group (4)
    assert_eq!(
        encode_wallet_send_transaction_request(tx_id, &group_tx),
        Err(MoldError::WireDecode)
    );
}

#[test]
fn encode_transaction_accepted_request_matches_independent_raw_wire_bytes() {
    let tx_id = mk_digest(95);
    let b58 = tx_id.to_base58();
    let encoded = encode_transaction_accepted_request(tx_id);

    // Independent wire encoding:
    // outer: field 1 (Base58Hash tx_id) = tag 0x0a + len(inner) + inner
    // inner: field 1 (string hash) = tag 0x0a + len(b58) + b58.as_bytes()
    let mut inner = Vec::with_capacity(2 + b58.len());
    inner.push(0x0a);
    push_test_varint(&mut inner, b58.len() as u64);
    inner.extend_from_slice(b58.as_bytes());
    let mut expected = Vec::with_capacity(2 + inner.len());
    expected.push(0x0a);
    push_test_varint(&mut expected, inner.len() as u64);
    expected.extend_from_slice(&inner);
    assert_eq!(encoded, expected);
}

#[test]
fn encode_note_v2_proto_validates_invariants_and_encodes_v0_and_v1() {
    let first = mk_digest(101);
    let last = mk_digest(102);

    // Valid V1 note -> exact pb_v2::Note struct.
    let v1_note = Note {
        origin_page: 55,
        name: NoteName { first, last },
        assets: 123_456,
        payload: NotePayload::V1 {
            note_data: vec![
                NoteDataEntry {
                    key: "alpha".into(),
                    blob: vec![0x01, 0x02],
                },
                NoteDataEntry {
                    key: "beta".into(),
                    blob: vec![0xfb, 0xff],
                },
            ],
        },
    };
    let v1_bytes = match encode_note_v2_proto(&v1_note) {
        Ok(b) => b,
        Err(e) => panic!("valid v1 note encode failed: {e}"),
    };
    let v1_pb = match pb_v2::Note::decode(v1_bytes.as_slice()) {
        Ok(n) => n,
        Err(e) => panic!("decode v1 note failed: {e}"),
    };
    assert_eq!(
        v1_pb,
        pb_v2::Note {
            note_version: Some(pb_v2::note::NoteVersion::V1(pb_v2::NoteV1 {
                version: Some(pb_v1::NoteVersion { value: 1 }),
                origin_page: Some(pb_v1::BlockHeight { value: 55 }),
                name: Some(pb_name(first, last)),
                note_data: Some(pb_v2::NoteData {
                    entries: vec![
                        pb_v2::NoteDataEntry {
                            key: "alpha".into(),
                            blob: vec![0x01, 0x02],
                        },
                        pb_v2::NoteDataEntry {
                            key: "beta".into(),
                            blob: vec![0xfb, 0xff],
                        },
                    ],
                }),
                assets: Some(pb_v1::Nicks { value: 123_456 }),
            })),
        }
    );

    // Valid V0 note -> exact pb_v2::Note struct.
    let mut pks = vec![mk_pubkey(1), mk_pubkey(2)];
    pks.sort();
    let v0_note = Note {
        origin_page: 12,
        name: NoteName { first, last },
        assets: 777,
        payload: NotePayload::V0 {
            lock: LegacyLock {
                keys_required: 1,
                schnorr_pubkeys: pks.clone(),
            },
            source: NoteSource {
                hash: mk_digest(103),
                coinbase: true,
            },
            timelock: Some(TimeLockIntent::Absolute(TimeLockRangeAbsolute {
                min: Some(100),
                max: None,
            })),
        },
    };
    let v0_bytes = match encode_note_v2_proto(&v0_note) {
        Ok(b) => b,
        Err(e) => panic!("valid v0 note encode failed: {e}"),
    };
    let v0_pb = match pb_v2::Note::decode(v0_bytes.as_slice()) {
        Ok(n) => n,
        Err(e) => panic!("decode v0 note failed: {e}"),
    };
    assert_eq!(
        v0_pb,
        pb_v2::Note {
            note_version: Some(pb_v2::note::NoteVersion::Legacy(Box::new(pb_v1::Note {
                origin_page: Some(pb_v1::BlockHeight { value: 12 }),
                timelock: Some(pb_v1::TimeLockIntent {
                    value: Some(pb_v1::time_lock_intent::Value::Absolute(
                        pb_v1::TimeLockRangeAbsolute {
                            min: Some(pb_v1::BlockHeight { value: 100 }),
                            max: None,
                        }
                    )),
                }),
                name: Some(pb_name(first, last)),
                lock: Some(pb_v1::Lock {
                    keys_required: 1,
                    schnorr_pubkeys: vec![pb_pubkey(pks[0]), pb_pubkey(pks[1])],
                }),
                source: Some(pb_v1::Source {
                    hash: Some(pb_hash(mk_digest(103))),
                    coinbase: true,
                }),
                assets: Some(pb_v1::Nicks { value: 777 }),
                version: Some(pb_v1::NoteVersion { value: 0 }),
            }))),
        }
    );

    // Refuses out-of-field pubkey belt.
    let bad_belt_note = Note {
        origin_page: 1,
        name: NoteName { first, last },
        assets: 1,
        payload: NotePayload::V0 {
            lock: LegacyLock {
                keys_required: 1,
                schnorr_pubkeys: vec![SchnorrPubkey {
                    x: [GOLDILOCKS_P, 0, 0, 0, 0, 0],
                    y: [0; 6],
                }],
            },
            source: NoteSource {
                hash: mk_digest(104),
                coinbase: false,
            },
            timelock: None,
        },
    };
    assert_eq!(
        encode_note_v2_proto(&bad_belt_note),
        Err(MoldError::BeltOutOfField(GOLDILOCKS_P))
    );

    // Refuses keys_required == 0.
    let zero_k_note = Note {
        origin_page: 1,
        name: NoteName { first, last },
        assets: 1,
        payload: NotePayload::V0 {
            lock: LegacyLock {
                keys_required: 0,
                schnorr_pubkeys: vec![pks[0]],
            },
            source: NoteSource {
                hash: mk_digest(104),
                coinbase: false,
            },
            timelock: None,
        },
    };
    assert_eq!(
        encode_note_v2_proto(&zero_k_note),
        Err(MoldError::InvalidField("note.v0.lock.keys_required"))
    );

    // Refuses unsorted V0 pubkeys.
    let unsorted_v0 = Note {
        origin_page: 1,
        name: NoteName { first, last },
        assets: 1,
        payload: NotePayload::V0 {
            lock: LegacyLock {
                keys_required: 1,
                schnorr_pubkeys: vec![pks[1], pks[0]],
            },
            source: NoteSource {
                hash: mk_digest(104),
                coinbase: false,
            },
            timelock: None,
        },
    };
    assert_eq!(
        encode_note_v2_proto(&unsorted_v0),
        Err(MoldError::InvalidField("note.v0.lock.schnorr_pubkeys"))
    );

    // Refuses duplicate V1 note_data keys.
    let dup_v1 = Note {
        origin_page: 1,
        name: NoteName { first, last },
        assets: 1,
        payload: NotePayload::V1 {
            note_data: vec![
                NoteDataEntry {
                    key: "dup".into(),
                    blob: vec![1],
                },
                NoteDataEntry {
                    key: "dup".into(),
                    blob: vec![2],
                },
            ],
        },
    };
    assert_eq!(
        encode_note_v2_proto(&dup_v1),
        Err(MoldError::DuplicateEntry("note.v1.note_data.key"))
    );

    // Refuses oversized V1 note_data blob.
    let big_blob_v1 = Note {
        origin_page: 1,
        name: NoteName { first, last },
        assets: 1,
        payload: NotePayload::V1 {
            note_data: vec![NoteDataEntry {
                key: "big".into(),
                blob: vec![0u8; MAX_NOTE_DATA_BLOB_BYTES + 1],
            }],
        },
    };
    assert_eq!(
        encode_note_v2_proto(&big_blob_v1),
        Err(MoldError::FieldTooLarge("note_data.blob"))
    );
}

#[test]
fn prescan_wire_rejects_repeated_field_oom_bombs_merge_splits_and_wrong_wire_types() {
    use nocket_core::rpc::{
        MAX_BLOCKS_PER_PAGE, MAX_COINBASE_ENTRIES, MAX_LOCK_PUBKEYS, MAX_MERKLE_PATH_LEN,
        MAX_NOTES_PER_PAGE, MAX_NOTE_DATA_ENTRIES_PER_NOTE, MAX_RAW_TX_AUX_ENTRIES,
        MAX_TOTAL_LOCK_PUBKEYS_PER_PAGE, MAX_TOTAL_NOTE_DATA_ENTRIES_PER_PAGE,
        MAX_TOTAL_TX_IDS_PER_BLOCKS_PAGE, MAX_TXS_PER_BLOCK, MAX_TX_IO,
    };

    fn wrap_ld(field_num: u64, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(payload.len() + 10);
        encode_varint((field_num << 3) | 2, &mut out);
        encode_varint(payload.len() as u64, &mut out);
        out.extend_from_slice(payload);
        out
    }

    fn repeat_empty_ld(field_num: u64, count: usize) -> Vec<u8> {
        let tag = (field_num << 3) | 2;
        let mut unit = Vec::new();
        encode_varint(tag, &mut unit);
        unit.push(0x00);
        let mut out = Vec::with_capacity(unit.len() * count);
        for _ in 0..count {
            out.extend_from_slice(&unit);
        }
        out
    }

    // 1. Boxed oneof variants shrink BalanceEntry & SpendEntry dramatically.
    assert!(
        core::mem::size_of::<pb_v2::BalanceEntry>() <= 384,
        "BalanceEntry should box LegacyNote; got {} bytes",
        core::mem::size_of::<pb_v2::BalanceEntry>()
    );
    assert!(
        core::mem::size_of::<pb_v2::note::NoteVersion>() < core::mem::size_of::<pb_v1::Note>(),
        "NoteVersion::Legacy should be boxed (enum {} bytes vs LegacyNote {} bytes)",
        core::mem::size_of::<pb_v2::note::NoteVersion>(),
        core::mem::size_of::<pb_v1::Note>()
    );
    assert!(
        core::mem::size_of::<pb_v2::SpendEntry>() < 256,
        "SpendEntry should box LegacySpend/WitnessSpend; got {} bytes",
        core::mem::size_of::<pb_v2::SpendEntry>()
    );

    // 2. Empty BalanceEntry bomb (> MAX_NOTES_PER_PAGE) blocked pre-decode.
    let bal_bomb = wrap_ld(1, &repeat_empty_ld(1, MAX_NOTES_PER_PAGE + 1));
    assert_eq!(
        decode_rpc_reply(RpcKind::WalletGetBalance, &bal_bomb),
        Err(MoldError::TooManyEntries("balance.notes"))
    );

    // 3. Protobuf singular-submessage merge split: two Balance frames each with
    //    (MAX_NOTES_PER_PAGE / 2 + 1) entries total > MAX_NOTES_PER_PAGE -> blocked pre-decode!
    let half_plus = MAX_NOTES_PER_PAGE / 2 + 1;
    let half_bal = wrap_ld(1, &repeat_empty_ld(1, half_plus));
    let mut merged_bal = Vec::with_capacity(half_bal.len() * 2);
    merged_bal.extend_from_slice(&half_bal);
    merged_bal.extend_from_slice(&half_bal);
    assert_eq!(
        decode_rpc_reply(RpcKind::WalletGetBalance, &merged_bal),
        Err(MoldError::TooManyEntries("balance.notes"))
    );

    // 4. Per-note NoteData entries (> MAX_NOTE_DATA_ENTRIES_PER_NOTE) & cumulative NoteData entries.
    let bad_nd = repeat_empty_ld(1, MAX_NOTE_DATA_ENTRIES_PER_NOTE + 1);
    let note_v1 = wrap_ld(4, &bad_nd);
    let v2_note = wrap_ld(2, &note_v1);
    let entry = wrap_ld(2, &v2_note);
    let bal_nd = wrap_ld(1, &wrap_ld(1, &entry));
    assert_eq!(
        decode_rpc_reply(RpcKind::WalletGetBalance, &bal_nd),
        Err(MoldError::TooManyEntries("note.v1.note_data.entries"))
    );

    let max_per_note_nd = repeat_empty_ld(1, MAX_NOTE_DATA_ENTRIES_PER_NOTE);
    let max_note_entry = wrap_ld(1, &wrap_ld(2, &wrap_ld(2, &wrap_ld(4, &max_per_note_nd))));
    let notes_needed = (MAX_TOTAL_NOTE_DATA_ENTRIES_PER_PAGE / MAX_NOTE_DATA_ENTRIES_PER_NOTE) + 1;
    let mut cum_nd_inner = Vec::new();
    for _ in 0..notes_needed {
        cum_nd_inner.extend_from_slice(&max_note_entry);
    }
    assert_eq!(
        decode_rpc_reply(RpcKind::WalletGetBalance, &wrap_ld(1, &cum_nd_inner)),
        Err(MoldError::TooManyEntries("balance.note_data.entries"))
    );

    // 5. Per-lock SchnorrPubkeys (> MAX_LOCK_PUBKEYS) & cumulative (> MAX_TOTAL_LOCK_PUBKEYS_PER_PAGE).
    let bad_lock = wrap_ld(4, &repeat_empty_ld(2, MAX_LOCK_PUBKEYS + 1));
    let bal_lock = wrap_ld(1, &wrap_ld(1, &wrap_ld(2, &wrap_ld(1, &bad_lock))));
    assert_eq!(
        decode_rpc_reply(RpcKind::WalletGetBalance, &bal_lock),
        Err(MoldError::TooManyEntries("note.v0.lock.schnorr_pubkeys"))
    );
    let max_lock_entry = wrap_ld(
        1,
        &wrap_ld(
            2,
            &wrap_ld(1, &wrap_ld(4, &repeat_empty_ld(2, MAX_LOCK_PUBKEYS))),
        ),
    );
    let locks_needed = (MAX_TOTAL_LOCK_PUBKEYS_PER_PAGE / MAX_LOCK_PUBKEYS) + 1;
    let mut cum_lock_inner = Vec::new();
    for _ in 0..locks_needed {
        cum_lock_inner.extend_from_slice(&max_lock_entry);
    }
    assert_eq!(
        decode_rpc_reply(RpcKind::WalletGetBalance, &wrap_ld(1, &cum_lock_inner)),
        Err(MoldError::TooManyEntries("note.v0.lock.schnorr_pubkeys"))
    );

    // 6. GetBlocks blocks (> MAX_BLOCKS_PER_PAGE) and cumulative tx_ids (> MAX_TOTAL_TX_IDS_PER_BLOCKS_PAGE).
    assert_eq!(
        decode_rpc_reply(
            RpcKind::GetBlocks,
            &wrap_ld(1, &repeat_empty_ld(1, MAX_BLOCKS_PER_PAGE + 1))
        ),
        Err(MoldError::TooManyEntries("blocks.blocks"))
    );
    let full_blk = wrap_ld(1, &repeat_empty_ld(5, MAX_TXS_PER_BLOCK));
    let blks_needed = (MAX_TOTAL_TX_IDS_PER_BLOCKS_PAGE / MAX_TXS_PER_BLOCK) + 1;
    let mut cum_tx_inner = Vec::new();
    for _ in 0..blks_needed {
        cum_tx_inner.extend_from_slice(&full_blk);
    }
    assert_eq!(
        decode_rpc_reply(RpcKind::GetBlocks, &wrap_ld(1, &cum_tx_inner)),
        Err(MoldError::TooManyEntries("blocks.tx_ids"))
    );

    // 7. GetBlockDetails tx_ids (> MAX_TXS_PER_BLOCK), Coinbase V0/V1 (> MAX_COINBASE_ENTRIES),
    //    and alternating V0 + V1 oneof toggling totaling MAX_COINBASE_ENTRIES + 1.
    assert_eq!(
        decode_rpc_reply(
            RpcKind::GetBlockDetails,
            &wrap_ld(1, &repeat_empty_ld(9, MAX_TXS_PER_BLOCK + 1))
        ),
        Err(MoldError::TooManyEntries("block_details.tx_ids"))
    );
    let cb_v0_over = wrap_ld(
        1,
        &wrap_ld(
            10,
            &wrap_ld(1, &repeat_empty_ld(1, MAX_COINBASE_ENTRIES + 1)),
        ),
    );
    assert_eq!(
        decode_rpc_reply(RpcKind::GetBlockDetails, &cb_v0_over),
        Err(MoldError::TooManyEntries("coinbase.v0.entries"))
    );
    let cb_v1_over = wrap_ld(
        1,
        &wrap_ld(
            10,
            &wrap_ld(2, &repeat_empty_ld(1, MAX_COINBASE_ENTRIES + 1)),
        ),
    );
    assert_eq!(
        decode_rpc_reply(RpcKind::GetBlockDetails, &cb_v1_over),
        Err(MoldError::TooManyEntries("coinbase.v1.entries"))
    );
    let cb_half = MAX_COINBASE_ENTRIES / 2 + 1;
    let mut cb_alt = wrap_ld(1, &repeat_empty_ld(1, cb_half));
    cb_alt.extend_from_slice(&wrap_ld(2, &repeat_empty_ld(1, cb_half)));
    assert_eq!(
        decode_rpc_reply(RpcKind::GetBlockDetails, &wrap_ld(1, &wrap_ld(10, &cb_alt))),
        Err(MoldError::TooManyEntries("coinbase.v1.entries"))
    );

    // 8. TransactionDetails inputs & outputs (> MAX_TX_IO).
    assert_eq!(
        decode_rpc_reply(
            RpcKind::GetTransactionDetails,
            &wrap_ld(1, &repeat_empty_ld(10, MAX_TX_IO + 1))
        ),
        Err(MoldError::TooManyEntries("tx_details.inputs"))
    );
    assert_eq!(
        decode_rpc_reply(
            RpcKind::GetTransactionDetails,
            &wrap_ld(1, &repeat_empty_ld(11, MAX_TX_IO + 1))
        ),
        Err(MoldError::TooManyEntries("tx_details.outputs"))
    );

    // 9. RawTransaction spends (> MAX_TX_IO), seeds (> MAX_RAW_TX_AUX_ENTRIES), MerkleProof.path (> MAX_MERKLE_PATH_LEN).
    let tx_id = mk_digest(210);
    assert_eq!(
        encode_wallet_send_transaction_request(tx_id, &repeat_empty_ld(3, MAX_TX_IO + 1)),
        Err(MoldError::TooManyEntries("raw_tx.spends"))
    );
    let seeds_over = wrap_ld(
        3,
        &wrap_ld(
            2,
            &wrap_ld(2, &repeat_empty_ld(2, MAX_RAW_TX_AUX_ENTRIES + 1)),
        ),
    );
    assert_eq!(
        encode_wallet_send_transaction_request(tx_id, &seeds_over),
        Err(MoldError::TooManyEntries("raw_tx.spend.seeds"))
    );
    let merkle_over = wrap_ld(
        3,
        &wrap_ld(
            2,
            &wrap_ld(
                2,
                &wrap_ld(
                    1,
                    &wrap_ld(1, &wrap_ld(3, &repeat_empty_ld(2, MAX_MERKLE_PATH_LEN + 1))),
                ),
            ),
        ),
    );
    assert_eq!(
        encode_wallet_send_transaction_request(tx_id, &merkle_over),
        Err(MoldError::TooManyEntries("raw_tx.merkle_proof.path"))
    );

    // 10. Wrong wire type (varint = 0) on known submessage field (WalletGetBalanceResponse.balance = field 1).
    assert_eq!(
        decode_rpc_reply(RpcKind::WalletGetBalance, &[0x08, 0x01]),
        Err(MoldError::WireDecode)
    );
}
