use std::fs;
use std::path::Path;

use nocket_proto::common::v1 as common_v1;
use nocket_proto::common::v2 as common_v2;
use nocket_proto::public::v2 as public_v2;
use prost::Message;
use sha2::{Digest, Sha256};

/// Exact SHA-256 provenance pins for the 5 vendored `.proto` files from upstream
/// `nockchain/nockchain` commit `8ee50cc1fa309f123870f895477c8ba4e4595c00`.
const PINNED_PROTO_SHA256: &[(&str, &str)] = &[
    (
        "proto/nockchain/common/v1/primitives.proto",
        "644ff6a1ff3d0892f50dc756e239305b3543188a0aceb9aaf7a262328674f617",
    ),
    (
        "proto/nockchain/common/v1/pagination.proto",
        "d8dcced209e565452cf9ed17eabbccd750494a1fd9bd9605953d1a7495e67673",
    ),
    (
        "proto/nockchain/common/v1/blockchain.proto",
        "5f5547253b91ff3ec039dba42d47f95d56eee035c71fe00a2c1887b6539abbe5",
    ),
    (
        "proto/nockchain/common/v2/blockchain.proto",
        "bdc058ea16748341c964282579899cecad57113402638d6e86bb41f1991447e6",
    ),
    (
        "proto/nockchain/public/v2/nockchain.proto",
        "a724dc3d6906f6ce4d1b793418657c49d37fa81271fe8f873d2c61df98d02cbc",
    ),
];

fn encode_varint(mut value: u64, out: &mut Vec<u8>) {
    while value >= 0x80 {
        out.push(((value as u8) & 0x7f) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn push_varint_field(field_num: u32, value: u64, out: &mut Vec<u8>) {
    // Wire type 0 (varint) occupies the low 3 bits of the protobuf tag.
    encode_varint(u64::from(field_num) << 3, out);
    encode_varint(value, out);
}

fn push_bytes_field(field_num: u32, bytes: &[u8], out: &mut Vec<u8>) {
    encode_varint((u64::from(field_num) << 3) | 2, out);
    encode_varint(bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}

fn push_str_field(field_num: u32, text: &str, out: &mut Vec<u8>) {
    push_bytes_field(field_num, text.as_bytes(), out);
}

fn raw_single_u64_wrapper(value: u64) -> Vec<u8> {
    let mut buf = Vec::new();
    push_varint_field(1, value, &mut buf);
    buf
}

fn raw_hash(belts: [u64; 5]) -> Vec<u8> {
    let mut buf = Vec::new();
    for (idx, belt) in belts.into_iter().enumerate() {
        let b = raw_single_u64_wrapper(belt);
        push_bytes_field((idx as u32) + 1, &b, &mut buf);
    }
    buf
}

fn raw_name(first: [u64; 5], last: [u64; 5]) -> Vec<u8> {
    let mut buf = Vec::new();
    push_bytes_field(1, &raw_hash(first), &mut buf);
    push_bytes_field(2, &raw_hash(last), &mut buf);
    buf
}

fn raw_base58_hash(hash: &str) -> Vec<u8> {
    let mut buf = Vec::new();
    push_str_field(1, hash, &mut buf);
    buf
}

fn raw_base58_pubkey(key: &str) -> Vec<u8> {
    let mut buf = Vec::new();
    push_str_field(1, key, &mut buf);
    buf
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

#[test]
fn vendored_protos_match_pinned_upstream_sha256_digests() -> Result<(), Box<dyn std::error::Error>>
{
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    for (rel_path, expected_hex) in PINNED_PROTO_SHA256 {
        let bytes = fs::read(manifest_dir.join(rel_path))?;
        let actual_hex = hex_lower(&Sha256::digest(&bytes));
        assert_eq!(
            actual_hex, *expected_hex,
            "vendored proto {rel_path} drifted from upstream 8ee50cc1fa309f123870f895477c8ba4e4595c00"
        );
    }
    Ok(())
}

#[test]
fn roundtrip_common_v1_primitives() -> Result<(), Box<dyn std::error::Error>> {
    // ErrorStatus: code = 6 (ERROR_CODE_TIMEOUT), message = "upstream timeout", details = Some("node-a")
    let mut raw_err = Vec::new();
    push_varint_field(1, common_v1::ErrorCode::Timeout as u64, &mut raw_err);
    push_str_field(2, "upstream timeout", &mut raw_err);
    push_str_field(3, "node-a", &mut raw_err);

    let decoded_err = common_v1::ErrorStatus::decode(raw_err.as_slice())?;
    assert_eq!(decoded_err.code(), common_v1::ErrorCode::Timeout);
    assert_eq!(decoded_err.message, "upstream timeout");
    assert_eq!(decoded_err.details.as_deref(), Some("node-a"));
    assert_eq!(decoded_err.encode_to_vec(), raw_err);

    // Hash: belt_1..belt_5 = [11, 22, 33, 44, 55]
    let raw_h = raw_hash([11, 22, 33, 44, 55]);
    let decoded_h = common_v1::Hash::decode(raw_h.as_slice())?;
    assert_eq!(decoded_h.belt_1.map(|b| b.value), Some(11));
    assert_eq!(decoded_h.belt_2.map(|b| b.value), Some(22));
    assert_eq!(decoded_h.belt_3.map(|b| b.value), Some(33));
    assert_eq!(decoded_h.belt_4.map(|b| b.value), Some(44));
    assert_eq!(decoded_h.belt_5.map(|b| b.value), Some(55));
    assert_eq!(decoded_h.encode_to_vec(), raw_h);
    Ok(())
}

#[test]
fn roundtrip_common_v1_pagination() -> Result<(), Box<dyn std::error::Error>> {
    // PageRequest: client_page_items_limit = 50, page_token = "cursor-opaque-1", max_bytes = 65536
    let mut raw_req = Vec::new();
    push_varint_field(1, 50, &mut raw_req);
    push_str_field(2, "cursor-opaque-1", &mut raw_req);
    push_varint_field(3, 65_536, &mut raw_req);

    let decoded_req = common_v1::PageRequest::decode(raw_req.as_slice())?;
    assert_eq!(decoded_req.client_page_items_limit, 50);
    assert_eq!(decoded_req.page_token, "cursor-opaque-1");
    assert_eq!(decoded_req.max_bytes, 65_536);
    assert_eq!(decoded_req.encode_to_vec(), raw_req);

    // PageResponse: next_page_token = "cursor-opaque-2"
    let mut raw_resp = Vec::new();
    push_str_field(1, "cursor-opaque-2", &mut raw_resp);

    let decoded_resp = common_v1::PageResponse::decode(raw_resp.as_slice())?;
    assert_eq!(decoded_resp.next_page_token, "cursor-opaque-2");
    assert_eq!(decoded_resp.encode_to_vec(), raw_resp);
    Ok(())
}

#[test]
fn roundtrip_common_v1_blockchain() -> Result<(), Box<dyn std::error::Error>> {
    // Source: hash = [1, 2, 3, 4, 5], coinbase = true
    let mut raw_src = Vec::new();
    push_bytes_field(1, &raw_hash([1, 2, 3, 4, 5]), &mut raw_src);
    push_varint_field(2, 1, &mut raw_src);

    let decoded_src = common_v1::Source::decode(raw_src.as_slice())?;
    assert_eq!(
        decoded_src
            .hash
            .as_ref()
            .and_then(|h| h.belt_5)
            .map(|b| b.value),
        Some(5)
    );
    assert!(decoded_src.coinbase);
    assert_eq!(decoded_src.encode_to_vec(), raw_src);

    // TimeLockRangeAbsolute: min = Some(BlockHeight(100)), max = Some(BlockHeight(200))
    let mut raw_range = Vec::new();
    push_bytes_field(1, &raw_single_u64_wrapper(100), &mut raw_range);
    push_bytes_field(2, &raw_single_u64_wrapper(200), &mut raw_range);

    let decoded_range = common_v1::TimeLockRangeAbsolute::decode(raw_range.as_slice())?;
    assert_eq!(decoded_range.min.map(|h| h.value), Some(100));
    assert_eq!(decoded_range.max.map(|h| h.value), Some(200));
    assert_eq!(decoded_range.encode_to_vec(), raw_range);
    Ok(())
}

#[test]
fn roundtrip_common_v2_blockchain() -> Result<(), Box<dyn std::error::Error>> {
    // NoteDataEntry { key = "lock", blob = [0xde, 0xad] }
    let mut raw_nd_entry = Vec::new();
    push_str_field(1, "lock", &mut raw_nd_entry);
    push_bytes_field(2, &[0xde, 0xad], &mut raw_nd_entry);

    // NoteData { entries = [raw_nd_entry] }
    let mut raw_note_data = Vec::new();
    push_bytes_field(1, &raw_nd_entry, &mut raw_note_data);

    // NoteV1: version=1, origin_page=205000, name=Name([1..5],[6..10]), note_data, assets=42000
    let entry_name = raw_name([1, 2, 3, 4, 5], [6, 7, 8, 9, 10]);
    let mut raw_note_v1 = Vec::new();
    push_bytes_field(1, &raw_single_u64_wrapper(1), &mut raw_note_v1);
    push_bytes_field(2, &raw_single_u64_wrapper(205_000), &mut raw_note_v1);
    push_bytes_field(3, &entry_name, &mut raw_note_v1);
    push_bytes_field(4, &raw_note_data, &mut raw_note_v1);
    push_bytes_field(5, &raw_single_u64_wrapper(42_000), &mut raw_note_v1);

    // Note { note_version = v1 (tag 2) }
    let mut raw_note = Vec::new();
    push_bytes_field(2, &raw_note_v1, &mut raw_note);

    // BalanceEntry { name, note }
    let mut raw_entry = Vec::new();
    push_bytes_field(1, &entry_name, &mut raw_entry);
    push_bytes_field(2, &raw_note, &mut raw_entry);

    // PageResponse { next_page_token = "next-page-1" }
    let mut raw_page = Vec::new();
    push_str_field(1, "next-page-1", &mut raw_page);

    // Balance { notes = [entry], height = 206186, block_id = Some([11..15]), page }
    let mut raw_balance = Vec::new();
    push_bytes_field(1, &raw_entry, &mut raw_balance);
    push_bytes_field(2, &raw_single_u64_wrapper(206_186), &mut raw_balance);
    push_bytes_field(3, &raw_hash([11, 12, 13, 14, 15]), &mut raw_balance);
    push_bytes_field(4, &raw_page, &mut raw_balance);

    let decoded = common_v2::Balance::decode(raw_balance.as_slice())?;
    assert_eq!(decoded.notes.len(), 1);
    assert_eq!(decoded.height.map(|h| h.value), Some(206_186));
    assert_eq!(
        decoded
            .block_id
            .as_ref()
            .and_then(|h| h.belt_1)
            .map(|b| b.value),
        Some(11)
    );
    assert_eq!(
        decoded.page.as_ref().map(|p| p.next_page_token.as_str()),
        Some("next-page-1")
    );
    let entry = decoded.notes.first().ok_or("missing BalanceEntry")?;
    let note_v1 = match entry.note.as_ref().and_then(|n| n.note_version.as_ref()) {
        Some(common_v2::note::NoteVersion::V1(v1)) => v1,
        other => return Err(format!("expected NoteVersion::V1, got {other:?}").into()),
    };
    assert_eq!(note_v1.version.map(|v| v.value), Some(1));
    assert_eq!(note_v1.origin_page.map(|h| h.value), Some(205_000));
    assert_eq!(note_v1.assets.map(|a| a.value), Some(42_000));
    let nd_entry = note_v1
        .note_data
        .as_ref()
        .and_then(|nd| nd.entries.first())
        .ok_or("missing NoteDataEntry")?;
    assert_eq!(nd_entry.key, "lock");
    assert_eq!(nd_entry.blob, vec![0xde, 0xad]);
    assert_eq!(decoded.encode_to_vec(), raw_balance);
    Ok(())
}

#[test]
fn roundtrip_public_v2_nockchain() -> Result<(), Box<dyn std::error::Error>> {
    // BlockEntry: block_id=[1..5], height=206186, parent=[6..10], timestamp=1766560000, tx_ids=["tx-1"]
    let mut raw_block = Vec::new();
    push_bytes_field(1, &raw_hash([1, 2, 3, 4, 5]), &mut raw_block);
    push_varint_field(2, 206_186, &mut raw_block);
    push_bytes_field(3, &raw_hash([6, 7, 8, 9, 10]), &mut raw_block);
    push_varint_field(4, 1_766_560_000, &mut raw_block);
    push_bytes_field(5, &raw_base58_hash("tx-1"), &mut raw_block);

    let decoded_block = public_v2::BlockEntry::decode(raw_block.as_slice())?;
    assert_eq!(
        decoded_block
            .block_id
            .as_ref()
            .and_then(|h| h.belt_1)
            .map(|b| b.value),
        Some(1)
    );
    assert_eq!(decoded_block.height, 206_186);
    assert_eq!(
        decoded_block
            .parent
            .as_ref()
            .and_then(|h| h.belt_5)
            .map(|b| b.value),
        Some(10)
    );
    assert_eq!(decoded_block.timestamp, 1_766_560_000);
    assert_eq!(decoded_block.tx_ids.len(), 1);
    assert_eq!(
        decoded_block.tx_ids.first().map(|h| h.hash.as_str()),
        Some("tx-1")
    );
    assert_eq!(decoded_block.encode_to_vec(), raw_block);

    // GetBlockDetailsRequest { selector = height (tag 1) = 206186 }
    let mut raw_details_req = Vec::new();
    push_varint_field(1, 206_186, &mut raw_details_req);
    let decoded_details = public_v2::GetBlockDetailsRequest::decode(raw_details_req.as_slice())?;
    assert_eq!(
        decoded_details.selector,
        Some(public_v2::get_block_details_request::Selector::Height(
            206_186
        ))
    );
    assert_eq!(decoded_details.encode_to_vec(), raw_details_req);

    // WalletGetBalanceRequest { address = "pk-1", page = PageRequest(25, "tok-1", 4096) }
    let mut raw_page_req = Vec::new();
    push_varint_field(1, 25, &mut raw_page_req);
    push_str_field(2, "tok-1", &mut raw_page_req);
    push_varint_field(3, 4096, &mut raw_page_req);

    let mut raw_bal_req = Vec::new();
    push_bytes_field(1, &raw_base58_pubkey("pk-1"), &mut raw_bal_req);
    push_bytes_field(3, &raw_page_req, &mut raw_bal_req);

    let decoded_bal_req = public_v2::WalletGetBalanceRequest::decode(raw_bal_req.as_slice())?;
    assert_eq!(
        decoded_bal_req.selector,
        Some(public_v2::wallet_get_balance_request::Selector::Address(
            common_v1::Base58Pubkey {
                key: "pk-1".to_string()
            }
        ))
    );
    assert_eq!(
        decoded_bal_req.page.as_ref().map(|p| (
            p.client_page_items_limit,
            p.page_token.as_str(),
            p.max_bytes
        )),
        Some((25, "tok-1", 4096))
    );
    assert_eq!(decoded_bal_req.encode_to_vec(), raw_bal_req);

    // TransactionAcceptedRequest / GetTransactionBlockRequest / GetTransactionDetailsRequest
    let mut raw_accepted = Vec::new();
    push_bytes_field(1, &raw_base58_hash("tx-2"), &mut raw_accepted);
    let decoded_accepted = public_v2::TransactionAcceptedRequest::decode(raw_accepted.as_slice())?;
    assert_eq!(
        decoded_accepted.tx_id.as_ref().map(|h| h.hash.as_str()),
        Some("tx-2")
    );
    assert_eq!(decoded_accepted.encode_to_vec(), raw_accepted);

    let mut raw_tx_blk = Vec::new();
    push_bytes_field(1, &raw_base58_hash("tx-3"), &mut raw_tx_blk);
    let decoded_tx_blk = public_v2::GetTransactionBlockRequest::decode(raw_tx_blk.as_slice())?;
    assert_eq!(
        decoded_tx_blk.tx_id.as_ref().map(|h| h.hash.as_str()),
        Some("tx-3")
    );
    assert_eq!(decoded_tx_blk.encode_to_vec(), raw_tx_blk);

    let mut raw_tx_det = Vec::new();
    push_bytes_field(1, &raw_base58_hash("tx-4"), &mut raw_tx_det);
    let decoded_tx_det = public_v2::GetTransactionDetailsRequest::decode(raw_tx_det.as_slice())?;
    assert_eq!(
        decoded_tx_det.tx_id.as_ref().map(|h| h.hash.as_str()),
        Some("tx-4")
    );
    assert_eq!(decoded_tx_det.encode_to_vec(), raw_tx_det);

    // BlockDetails (all 15 fields non-default, including ProofOfWork, BigNum, CoinbaseSplitV1, PageMsg)
    let mut raw_pow = Vec::new();
    push_varint_field(1, 1, &mut raw_pow);
    push_bytes_field(2, &[0xca, 0xfe, 0xba, 0xbe], &mut raw_pow);

    let mut raw_target = Vec::new();
    push_str_field(1, "target-b58", &mut raw_target);
    push_bytes_field(2, &[0x01, 0x02, 0x03], &mut raw_target);
    push_str_field(3, "0x030201", &mut raw_target);

    let mut raw_work = Vec::new();
    push_str_field(1, "work-b58", &mut raw_work);
    push_bytes_field(2, &[0x04, 0x05, 0x06], &mut raw_work);
    push_str_field(3, "0x060504", &mut raw_work);

    let mut raw_cb_entry = Vec::new();
    push_bytes_field(1, &raw_base58_hash("lock-1"), &mut raw_cb_entry);
    push_bytes_field(2, &raw_single_u64_wrapper(65_536), &mut raw_cb_entry);

    let mut raw_cb_v1 = Vec::new();
    push_bytes_field(1, &raw_cb_entry, &mut raw_cb_v1);

    let mut raw_coinbase = Vec::new();
    push_bytes_field(2, &raw_cb_v1, &mut raw_coinbase);

    let mut raw_msg = Vec::new();
    push_bytes_field(1, b"nock", &mut raw_msg);
    push_str_field(2, "nock", &mut raw_msg);

    let mut raw_block_details = Vec::new();
    push_bytes_field(1, &raw_hash([11, 12, 13, 14, 15]), &mut raw_block_details);
    push_varint_field(2, 206_186, &mut raw_block_details);
    push_bytes_field(3, &raw_hash([16, 17, 18, 19, 20]), &mut raw_block_details);
    push_bytes_field(4, &raw_pow, &mut raw_block_details);
    push_varint_field(5, 1_766_560_123, &mut raw_block_details);
    push_varint_field(6, 42, &mut raw_block_details);
    push_bytes_field(7, &raw_target, &mut raw_block_details);
    push_bytes_field(8, &raw_work, &mut raw_block_details);
    push_bytes_field(9, &raw_base58_hash("tx-5"), &mut raw_block_details);
    push_bytes_field(10, &raw_coinbase, &mut raw_block_details);
    push_bytes_field(11, &raw_msg, &mut raw_block_details);
    push_varint_field(12, 1, &mut raw_block_details);
    push_varint_field(13, 1, &mut raw_block_details);
    push_varint_field(14, 1, &mut raw_block_details);
    push_varint_field(15, 8_192, &mut raw_block_details);

    let decoded_bd = public_v2::BlockDetails::decode(raw_block_details.as_slice())?;
    assert_eq!(
        decoded_bd
            .block_id
            .as_ref()
            .and_then(|h| h.belt_1)
            .map(|b| b.value),
        Some(11)
    );
    assert_eq!(decoded_bd.height, 206_186);
    assert_eq!(
        decoded_bd
            .parent
            .as_ref()
            .and_then(|h| h.belt_5)
            .map(|b| b.value),
        Some(20)
    );
    let pow = decoded_bd.pow.as_ref().ok_or("missing ProofOfWork")?;
    assert!(pow.present);
    assert_eq!(
        pow.raw_proof.as_deref(),
        Some(&[0xca, 0xfe, 0xba, 0xbe][..])
    );
    assert_eq!(decoded_bd.timestamp, 1_766_560_123);
    assert_eq!(decoded_bd.epoch_counter, 42);
    let target = decoded_bd.target.as_ref().ok_or("missing target")?;
    assert_eq!(target.display, "target-b58");
    assert_eq!(target.raw_bytes, vec![0x01, 0x02, 0x03]);
    assert_eq!(target.hex, "0x030201");
    let work = decoded_bd
        .accumulated_work
        .as_ref()
        .ok_or("missing accumulated_work")?;
    assert_eq!(work.display, "work-b58");
    assert_eq!(work.raw_bytes, vec![0x04, 0x05, 0x06]);
    assert_eq!(work.hex, "0x060504");
    assert_eq!(decoded_bd.tx_ids.len(), 1);
    assert_eq!(
        decoded_bd.tx_ids.first().map(|h| h.hash.as_str()),
        Some("tx-5")
    );
    let cb_v1 = match decoded_bd
        .coinbase
        .as_ref()
        .and_then(|c| c.version.as_ref())
    {
        Some(public_v2::coinbase_split::Version::V1(v1)) => v1,
        other => return Err(format!("expected CoinbaseSplit::V1, got {other:?}").into()),
    };
    let cb_entry = cb_v1
        .entries
        .first()
        .ok_or("missing CoinbaseSplitV1Entry")?;
    assert_eq!(
        cb_entry.lock_hash.as_ref().map(|h| h.hash.as_str()),
        Some("lock-1")
    );
    assert_eq!(cb_entry.amount.map(|a| a.value), Some(65_536));
    let msg = decoded_bd.msg.as_ref().ok_or("missing PageMsg")?;
    assert_eq!(msg.raw, b"nock");
    assert_eq!(msg.decoded, "nock");
    assert_eq!(decoded_bd.tx_count, 1);
    assert!(decoded_bd.has_pow);
    assert_eq!(decoded_bd.version, 1);
    assert_eq!(decoded_bd.raw_page_bytes, Some(8_192));
    assert_eq!(decoded_bd.encode_to_vec(), raw_block_details);

    Ok(())
}
