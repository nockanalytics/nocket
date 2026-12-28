//! Non-vacuous GCS block filter & `NGF1` batch codec tests.

use nocket_core::filter::{
    decode_filter_batch, encode_filter_batch, BlockFilter, FilterError, GCS_M, GCS_P,
    MAX_FILTER_BATCH_BYTES, MAX_WATCHLIST_LEN, NGF1_MAGIC,
};
use nocket_core::rpc::{Identity, MoldError, SchnorrPubkey};
use nocket_core::{Digest, VerifyError};

const GOLDILOCKS_P: u64 = 0xffff_ffff_0000_0001;

fn d(seed: u64) -> Digest {
    match Digest::from_belts([seed, seed + 1, seed + 2, seed + 3, seed + 4]) {
        Ok(v) => v,
        Err(e) => panic!("valid digest: {e}"),
    }
}

fn pk(seed: u64) -> SchnorrPubkey {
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
        Ok(v) => v,
        Err(e) => panic!("valid pubkey: {e}"),
    }
}

/// Independent Golomb-Rice + NGF1 builder (does NOT call `BlockFilter::encode` or
/// `encode_filter_batch`) so encode/decode cannot share a mirrored bug.
fn independent_single_ngf1(height: u64, block_id: Digest, item: Identity) -> Vec<u8> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"nocket.gcs.v1");
    hasher.update(&block_id.to_le_bytes());
    hasher.update(&[item.tag()]);
    match item {
        Identity::FirstName(x) => {
            hasher.update(&x.to_le_bytes());
        }
        Identity::LegacyPubkey(k) => {
            hasher.update(&k.to_le_bytes());
        }
    }
    let out = hasher.finalize();
    let b = out.as_bytes();
    let h = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    let v = ((u128::from(h) * u128::from(GCS_M)) >> 64) as u64;

    // Encode single value `v` (delta = v): `q` ones, `0`, then `GCS_P` bits MSB-first.
    let q = v >> GCS_P;
    let r = v & ((1u64 << GCS_P) - 1);
    let mut bits = vec![true; q as usize];
    bits.push(false);
    for shift in (0..GCS_P).rev() {
        bits.push(((r >> shift) & 1) != 0);
    }
    let mut filter_bytes = Vec::new();
    let mut cur = 0u8;
    let mut nbits = 0u8;
    for bit in bits {
        cur = (cur << 1) | u8::from(bit);
        nbits += 1;
        if nbits == 8 {
            filter_bytes.push(cur);
            cur = 0;
            nbits = 0;
        }
    }
    if nbits > 0 {
        filter_bytes.push(cur << (8 - nbits));
    }

    let mut ngf1 = Vec::new();
    ngf1.extend_from_slice(NGF1_MAGIC);
    ngf1.extend_from_slice(&1u32.to_le_bytes());
    ngf1.extend_from_slice(&height.to_le_bytes());
    ngf1.extend_from_slice(&block_id.to_le_bytes());
    ngf1.extend_from_slice(&1u32.to_le_bytes());
    ngf1.extend_from_slice(&(filter_bytes.len() as u32).to_le_bytes());
    ngf1.extend_from_slice(&filter_bytes);
    ngf1
}

#[test]
fn independent_handcrafted_ngf1_decodes_and_distinguishes_hit_from_near_miss() {
    let block_id = d(205_500);
    let target = Identity::FirstName(d(42));
    // 1-bit flipped belt in near-miss digest.
    let near_miss = Identity::FirstName(match Digest::from_belts([43, 43, 44, 45, 46]) {
        Ok(x) => x,
        Err(e) => panic!("{e}"),
    });

    let raw = independent_single_ngf1(205_500, block_id, target);
    let decoded = match decode_filter_batch(&raw) {
        Ok(v) => v,
        Err(e) => panic!("independent NGF1 failed decode: {e}"),
    };
    assert_eq!(decoded.len(), 1);
    assert_eq!(decoded[0].height(), 205_500);
    assert_eq!(decoded[0].block_id(), block_id);
    assert_eq!(decoded[0].element_count(), 1);
    assert_eq!(decoded[0].matches_any(&[target]), Ok(true));
    assert_eq!(decoded[0].matches_any(&[near_miss]), Ok(false));
    assert_eq!(decoded[0].matches_any(&[]), Ok(false));

    // Must match `BlockFilter::encode` + `encode_filter_batch` byte-for-byte.
    let encoded = match BlockFilter::encode(205_500, block_id, &[target]) {
        Ok(f) => f,
        Err(e) => panic!("{e}"),
    };
    let encoded_batch = match encode_filter_batch(&[encoded]) {
        Ok(b) => b,
        Err(e) => panic!("{e}"),
    };
    assert_eq!(encoded_batch, raw);
}

#[test]
fn gcs_matches_both_identity_variants_and_rejects_near_misses() {
    let block_id = d(500);
    let id_v1 = Identity::FirstName(d(100));
    let id_v0 = Identity::LegacyPubkey(pk(200));
    let near_v1 = Identity::FirstName(d(101));
    let near_v0 = Identity::LegacyPubkey(pk(201));

    let f = match BlockFilter::encode(205_500, block_id, &[id_v1, id_v0, id_v1]) {
        Ok(f) => f,
        Err(e) => panic!("encode failed: {e}"),
    };
    // Deduplicated to 2 elements.
    assert_eq!(f.element_count(), 2);
    assert_eq!(f.matches_any(&[id_v1]), Ok(true));
    assert_eq!(f.matches_any(&[id_v0]), Ok(true));
    assert_eq!(f.matches_any(&[near_v1]), Ok(false));
    assert_eq!(f.matches_any(&[near_v0]), Ok(false));

    // 10 misses -> false; 10 misses + 1 hit -> true.
    let mut misses: Vec<Identity> = (300..310).map(|s| Identity::FirstName(d(s))).collect();
    assert_eq!(f.matches_any(&misses), Ok(false));
    misses.push(id_v0);
    assert_eq!(f.matches_any(&misses), Ok(true));
}

#[test]
fn filter_refuses_corrupted_padding_on_hit_unary_bomb_and_malformed_ngf1() {
    let block_id = d(500);
    let item = Identity::FirstName(d(77));
    let valid_f = match BlockFilter::encode(205_500, block_id, &[item]) {
        Ok(f) => f,
        Err(e) => panic!("{e}"),
    };
    let valid_batch = match encode_filter_batch(std::slice::from_ref(&valid_f)) {
        Ok(b) => b,
        Err(e) => panic!("{e}"),
    };

    // 1. Matching item AND flipped trailing pad bit -> NonCanonicalPadding (never Ok!).
    // A 1-element filter has q + 1 + 19 bits; choose a seed whose total bits is not a multiple of 8.
    let mut padded_batch = None;
    for seed in 1u64..100 {
        let candidate = Identity::FirstName(d(seed));
        let f = match BlockFilter::encode(205_500, block_id, &[candidate]) {
            Ok(f) => f,
            Err(_) => continue,
        };
        let mut raw = match encode_filter_batch(&[f]) {
            Ok(b) => b,
            Err(_) => continue,
        };
        let last_idx = raw.len() - 1;
        raw[last_idx] ^= 0x01;
        if decode_filter_batch(&raw) == Err(FilterError::NonCanonicalPadding) {
            padded_batch = Some(raw);
            break;
        }
    }
    assert!(
        padded_batch.is_some(),
        "expected non-zero trailing pad bit to return NonCanonicalPadding"
    );

    // 2. Appended trailing byte inside the filter data -> TrailingBytes.
    let mut extra_data_batch = Vec::new();
    extra_data_batch.extend_from_slice(NGF1_MAGIC);
    extra_data_batch.extend_from_slice(&1u32.to_le_bytes());
    extra_data_batch.extend_from_slice(&205_500u64.to_le_bytes());
    extra_data_batch.extend_from_slice(&block_id.to_le_bytes());
    extra_data_batch.extend_from_slice(&1u32.to_le_bytes());
    let mut ext = valid_f.as_bytes().to_vec();
    ext.push(0x00);
    extra_data_batch.extend_from_slice(&(ext.len() as u32).to_le_bytes());
    extra_data_batch.extend_from_slice(&ext);
    assert_eq!(
        decode_filter_batch(&extra_data_batch),
        Err(FilterError::TrailingBytes)
    );

    // 3. Appended trailing byte after valid NGF1 batch -> TrailingBytes.
    let mut trailing = valid_batch.clone();
    trailing.push(0x00);
    assert_eq!(
        decode_filter_batch(&trailing),
        Err(FilterError::TrailingBytes)
    );

    // 4. Unary-q bomb (all 0xFF bytes, element_count = 1) -> ValueOutOfRange in O(1) bits.
    let mut unary_bomb = Vec::new();
    unary_bomb.extend_from_slice(NGF1_MAGIC);
    unary_bomb.extend_from_slice(&1u32.to_le_bytes());
    unary_bomb.extend_from_slice(&205_500u64.to_le_bytes());
    unary_bomb.extend_from_slice(&block_id.to_le_bytes());
    unary_bomb.extend_from_slice(&1u32.to_le_bytes());
    unary_bomb.extend_from_slice(&64u32.to_le_bytes());
    unary_bomb.extend_from_slice(&[0xffu8; 64]);
    assert_eq!(
        decode_filter_batch(&unary_bomb),
        Err(FilterError::ValueOutOfRange)
    );

    // 5. Empty filter valid; zero-element filter with non-empty data -> NonEmptyZeroElementFilter.
    let empty_f = match BlockFilter::encode(205_500, block_id, &[]) {
        Ok(f) => f,
        Err(e) => panic!("{e}"),
    };
    assert_eq!(empty_f.element_count(), 0);
    assert!(empty_f.as_bytes().is_empty());
    assert_eq!(empty_f.matches_any(&[item]), Ok(false));
    assert_eq!(empty_f.matches_any(&[]), Ok(false));

    let mut non_empty_zero = Vec::new();
    non_empty_zero.extend_from_slice(NGF1_MAGIC);
    non_empty_zero.extend_from_slice(&1u32.to_le_bytes());
    non_empty_zero.extend_from_slice(&205_500u64.to_le_bytes());
    non_empty_zero.extend_from_slice(&block_id.to_le_bytes());
    non_empty_zero.extend_from_slice(&0u32.to_le_bytes());
    non_empty_zero.extend_from_slice(&1u32.to_le_bytes());
    non_empty_zero.push(0x00);
    assert_eq!(
        decode_filter_batch(&non_empty_zero),
        Err(FilterError::NonEmptyZeroElementFilter)
    );

    // 6. Watchlist > MAX_WATCHLIST_LEN & invalid SchnorrPubkey belt.
    let huge_wl: Vec<Identity> = (0..=MAX_WATCHLIST_LEN)
        .map(|i| Identity::FirstName(d(i as u64 + 1)))
        .collect();
    assert_eq!(
        valid_f.matches_any(&huge_wl),
        Err(FilterError::WatchlistTooLarge)
    );

    let bad_pk = Identity::LegacyPubkey(SchnorrPubkey {
        x: [GOLDILOCKS_P, 0, 0, 0, 0, 0],
        y: [0; 6],
    });
    assert_eq!(
        valid_f.matches_any(&[bad_pk]),
        Err(FilterError::InvalidIdentity(MoldError::BeltOutOfField(
            GOLDILOCKS_P
        )))
    );

    // 7. Framing DoS & boundary refusals: OOM count bomb, bad magic, empty, oversized, non-contiguous, bad belt.
    assert_eq!(
        decode_filter_batch(b"NGF1\xff\xff\xff\xff\x00\x00\x00\x00"),
        Err(FilterError::TooManyFilters)
    );
    let mut oom_in_range = Vec::new();
    oom_in_range.extend_from_slice(NGF1_MAGIC);
    oom_in_range.extend_from_slice(&100u32.to_le_bytes());
    oom_in_range.extend_from_slice(&[0u8; 16]);
    assert_eq!(
        decode_filter_batch(&oom_in_range),
        Err(FilterError::EntryCountExceedsPayload)
    );
    assert_eq!(
        decode_filter_batch(b"BAD!\x01\x00\x00\x00"),
        Err(FilterError::BadMagic)
    );
    assert_eq!(
        decode_filter_batch(b"NGF1\x00\x00\x00\x00"),
        Err(FilterError::EmptyBatch)
    );
    assert_eq!(
        decode_filter_batch(&vec![0u8; MAX_FILTER_BATCH_BYTES + 1]),
        Err(FilterError::PayloadTooLarge)
    );

    // Out-of-field belt in NGF1 block_id -> InvalidDigest.
    let mut bad_belt_ngf1 = valid_batch;
    bad_belt_ngf1[16..24].copy_from_slice(&GOLDILOCKS_P.to_le_bytes());
    assert_eq!(
        decode_filter_batch(&bad_belt_ngf1),
        Err(FilterError::InvalidDigest(VerifyError::BeltOutOfField(
            GOLDILOCKS_P
        )))
    );

    // Non-contiguous heights on encode & decode.
    let f100 = match BlockFilter::encode(100, d(100), &[]) {
        Ok(f) => f,
        Err(e) => panic!("{e}"),
    };
    let f102 = match BlockFilter::encode(102, d(102), &[]) {
        Ok(f) => f,
        Err(e) => panic!("{e}"),
    };
    assert_eq!(
        encode_filter_batch(&[f100, f102]),
        Err(FilterError::NonContiguousHeights {
            prev: 100,
            next: 102
        })
    );
    assert_eq!(encode_filter_batch(&[]), Err(FilterError::EmptyBatch));
}
