//! Mutation-killing unit tests for `nocket_core::ledger::WatchLedger`.

use nocket_core::ledger::{BalanceStatus, LedgerError, WatchLedger};
use nocket_core::rpc::{
    BlockDetails, CoinbaseSplit, Identity, SchnorrPubkey, TxDetails, TxDetailsPayload, TxInputV0,
    TxInputV1, TxOutput,
};
use nocket_core::{coinbase_v1_first_name, BigNum, Digest, Target, Work};
use nocket_pow::verify_page;

const MAINNET_206292_ZKPOW: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_zkpow_206292.jam");

fn d(seed: u64) -> Digest {
    match Digest::from_belts([seed, seed + 1, seed + 2, seed + 3, seed + 4]) {
        Ok(v) => v,
        Err(e) => panic!("digest {seed}: {e}"),
    }
}

fn bn(val: u8) -> BigNum {
    match BigNum::from_le_bytes(&[val]) {
        Ok(v) => v,
        Err(e) => panic!("bignum {val}: {e}"),
    }
}

fn block_with(
    height: u64,
    block_id: Digest,
    parent: Digest,
    coinbase: CoinbaseSplit,
    tx_ids: Vec<Digest>,
) -> BlockDetails {
    BlockDetails {
        block_id,
        height,
        parent,
        pow_present: true,
        timestamp: 1_000 + height,
        epoch_counter: 1,
        target: Target::new(bn(1)),
        accumulated_work: Work::new(bn(1)),
        tx_ids,
        coinbase,
        msg_raw: vec![],
        version: 1,
    }
}

fn v1_tx(
    details: &BlockDetails,
    tx_id: Digest,
    inputs: Vec<Digest>,
    outputs: Vec<(Digest, u64)>,
    fee: u64,
) -> TxDetails {
    let total_output: u64 = outputs.iter().map(|(_, amt)| *amt).sum();
    TxDetails {
        tx_id,
        block_id: details.block_id,
        parent: details.parent,
        height: details.height,
        timestamp: details.timestamp,
        size_bytes: 256,
        total_output,
        fee,
        outputs: outputs
            .into_iter()
            .map(|(target_digest, amount)| TxOutput {
                target_digest,
                amount,
                lock_summary: String::from("lock:v1"),
            })
            .collect(),
        payload: TxDetailsPayload::V1 {
            inputs: inputs
                .into_iter()
                .map(|note_first_name| TxInputV1 { note_first_name })
                .collect(),
        },
    }
}

#[test]
fn rejects_legacy_pubkey_watchlist_fail_closed() {
    let pk = match SchnorrPubkey::from_belts([1, 2, 3, 4, 5, 6], [7, 8, 9, 10, 11, 12]) {
        Ok(v) => v,
        Err(e) => panic!("{e}"),
    };
    assert_eq!(
        WatchLedger::new(&[Identity::LegacyPubkey(pk)]),
        Err(LedgerError::UnsupportedLegacyPubkey)
    );
}

#[test]
fn exact_v1_coinbase_receive_self_spend_change_and_reorg_rollback() {
    let miner_pkh = d(100);
    let miner_cb_first = match coinbase_v1_first_name(miner_pkh) {
        Ok(v) => v,
        Err(e) => panic!("{e}"),
    };
    let alice = d(200);
    let bob = d(300);

    let mut ledger = match WatchLedger::new(&[
        Identity::FirstName(miner_cb_first),
        Identity::FirstName(alice),
    ]) {
        Ok(l) => l,
        Err(e) => panic!("{e}"),
    };

    // Block 10: miner receives 1_000 nicks coinbase.
    let b10 = block_with(
        10,
        d(1010),
        d(1009),
        CoinbaseSplit::V1(vec![(miner_pkh, 1_000)]),
        vec![],
    );
    assert!(ledger.apply_hit_block(&b10, &[], None).is_ok());

    // Block 11: miner spends coinbase (sole_lock) -> 400 to alice + 550 change back to miner_cb_first + 50 fee.
    let tx11 = d(11_001);
    let b11 = block_with(11, d(1011), d(1010), CoinbaseSplit::V1(vec![]), vec![tx11]);
    let tx11_details = v1_tx(
        &b11,
        tx11,
        vec![miner_cb_first],
        vec![(alice, 400), (miner_cb_first, 550)],
        50,
    );
    assert!(ledger.apply_hit_block(&b11, &[tx11_details], None).is_ok());

    // Miner: +1000 (cb) +550 (change) -1000 (sole_lock spend of 950+50) = Exact(550).
    let miner_bal = match ledger.balance(miner_cb_first) {
        Some(b) => b,
        None => panic!("miner watched"),
    };
    assert_eq!(
        miner_bal.status,
        BalanceStatus::Exact { balance_nicks: 550 }
    );
    assert_eq!(miner_bal.total_received, 1_550);
    assert_eq!(miner_bal.exact_spent, 1_000);

    // Alice: +400 = Exact(400).
    let alice_bal = match ledger.balance(alice) {
        Some(b) => b,
        None => panic!("alice watched"),
    };
    assert_eq!(
        alice_bal.status,
        BalanceStatus::Exact { balance_nicks: 400 }
    );
    // Unwatched Bob returns None.
    assert_eq!(ledger.balance(bob), None);

    // Conflicting block at height 11 without rollback MUST be rejected and leave state unchanged.
    let b11_fork = block_with(11, d(9999), d(1010), CoinbaseSplit::V1(vec![]), vec![]);
    assert_eq!(
        ledger.apply_hit_block(&b11_fork, &[], None),
        Err(LedgerError::BlockConflict {
            height: 11,
            existing: d(1011),
            incoming: d(9999),
        })
    );
    assert!(ledger.has_block(11, d(1011)));

    // Roll back height >= 11, then apply replacement block 11_fork (empty).
    assert_eq!(ledger.rollback_from(11), 1);
    assert!(ledger.apply_hit_block(&b11_fork, &[], None).is_ok());
    assert_eq!(
        ledger.balance(miner_cb_first).map(|b| b.status),
        Some(BalanceStatus::Exact {
            balance_nicks: 1_000
        })
    );
    assert_eq!(
        ledger.balance(alice).map(|b| b.status),
        Some(BalanceStatus::Exact { balance_nicks: 0 })
    );
}

#[test]
fn multi_lock_v1_spend_reports_honest_bounded_range_and_never_underflows() {
    let alice = d(201);
    let bob = d(202);
    let carol = d(203);

    let mut ledger = match WatchLedger::new(&[Identity::FirstName(alice)]) {
        Ok(l) => l,
        Err(e) => panic!("{e}"),
    };

    // Block 1: Alice receives 100 nicks via v0 tx.
    let tx1 = d(1001);
    let b1 = block_with(1, d(101), d(100), CoinbaseSplit::V1(vec![]), vec![tx1]);
    let tx1_d = TxDetails {
        tx_id: tx1,
        block_id: b1.block_id,
        parent: b1.parent,
        height: 1,
        timestamp: b1.timestamp,
        size_bytes: 200,
        total_output: 100,
        fee: 10,
        outputs: vec![TxOutput {
            target_digest: alice,
            amount: 100,
            lock_summary: String::from("v0"),
        }],
        payload: TxDetailsPayload::V0 {
            total_input: 110,
            inputs: vec![TxInputV0 {
                note_first_name: bob,
                amount: 110,
                source_tx_id: d(99),
                coinbase: false,
            }],
        },
    };
    assert!(ledger.apply_hit_block(&b1, &[tx1_d], None).is_ok());

    // Block 2: Multi-lock v1 tx spending from BOTH alice and bob (total_output + fee = 10_050 >> 100).
    let tx2 = d(1002);
    let b2 = block_with(2, d(102), d(101), CoinbaseSplit::V1(vec![]), vec![tx2]);
    let tx2_d = v1_tx(&b2, tx2, vec![alice, bob], vec![(carol, 10_000)], 50);
    assert!(ledger.apply_hit_block(&b2, &[tx2_d], None).is_ok());

    let bal = match ledger.balance(alice) {
        Some(b) => b,
        None => panic!("alice watched"),
    };
    assert_eq!(bal.ambiguous_count, 1);
    assert_eq!(bal.ambiguous_max_sum, 10_050);
    assert_eq!(bal.ambiguous_spends.len(), 1);
    assert_eq!(bal.ambiguous_spends[0].tx_id, tx2);
    // Lower bound saturates cleanly at 0 (never underflows!), upper bound stays exact 100.
    assert_eq!(
        bal.status,
        BalanceStatus::Bounded {
            min_nicks: 0,
            max_nicks: Some(100),
        }
    );
}

#[test]
fn unexpanded_v0_coinbase_and_spend_without_prior_receive_precedence() {
    let alice = d(301);
    let bob = d(302);

    let mut ledger = match WatchLedger::new(&[Identity::FirstName(alice)]) {
        Ok(l) => l,
        Err(e) => panic!("{e}"),
    };

    // Spend without prior receive -> explicit Underflow (never clamps to 0!).
    let tx50 = d(5001);
    let b50 = block_with(50, d(5050), d(5049), CoinbaseSplit::V1(vec![]), vec![tx50]);
    let tx50_d = v1_tx(&b50, tx50, vec![alice], vec![(bob, 200)], 10);
    assert!(ledger.apply_hit_block(&b50, &[tx50_d], None).is_ok());
    assert_eq!(
        ledger.balance(alice).map(|b| b.status),
        Some(BalanceStatus::Underflow {
            total_received: 0,
            exact_spent: 210,
        })
    );

    // Adding an unexpanded V0Summary coinbase block at height 5 means missing coinbase credit
    // could cover the spend -> transitions to Bounded { min_nicks: 0, max_nicks: None }.
    let b5 = block_with(
        5,
        d(5005),
        d(5004),
        CoinbaseSplit::V0Summary {
            entry_count: 1,
            note: String::from("unexpanded"),
        },
        vec![],
    );
    assert!(ledger.apply_hit_block(&b5, &[], None).is_ok());
    let bal = match ledger.balance(alice) {
        Some(b) => b,
        None => panic!("alice"),
    };
    assert_eq!(bal.incomplete_coinbase_count, 1);
    assert_eq!(bal.incomplete_coinbase_heights, vec![5]);
    assert_eq!(
        bal.status,
        BalanceStatus::Bounded {
            min_nicks: 0,
            max_nicks: None,
        }
    );
}

#[test]
fn verified_header_enforces_tx_ids_and_coinbase_v1_commitments_exhaustively() {
    let hdr = match verify_page(MAINNET_206292_ZKPOW) {
        Ok(h) => h,
        Err(e) => panic!("verify_page #206,292: {e}"),
    };
    // Real mainnet #206,292 coinbase split (protocol fund 20% + miner 80%, 0 txs).
    let protocol_fund_pkh =
        match Digest::from_base58("9EhcJiGhAPcWLYrR9DL4ZPjU2Z9XT6FT2ZFkEEwmSQv7ES2TMC7p6Up") {
            Ok(v) => v,
            Err(e) => panic!("protocol fund pkh: {e}"),
        };
    let miner_pkh =
        match Digest::from_base58("8VcYwRR5uzvBpYSDYqmek2jTLUhHckjVQ1vZ5EbWjPg7d8gNavecgoF") {
            Ok(v) => v,
            Err(e) => panic!("miner pkh: {e}"),
        };
    let fund_first_name =
        match Digest::from_base58("8TvVfU7sbFoY8qV53ffUdBag7Kcqw8LXjsnYgY71nQ1biWE6giRYzkn") {
            Ok(v) => v,
            Err(e) => panic!("fund first_name: {e}"),
        };
    let mut ledger = match WatchLedger::new(&[Identity::FirstName(fund_first_name)]) {
        Ok(l) => l,
        Err(e) => panic!("{e}"),
    };

    let honest = BlockDetails {
        block_id: hdr.block_id(),
        height: hdr.height(),
        parent: hdr.parent(),
        pow_present: true,
        timestamp: hdr.timestamp(),
        epoch_counter: hdr.epoch_counter(),
        target: hdr.target().clone(),
        accumulated_work: hdr.accumulated_work().clone(),
        tx_ids: vec![],
        coinbase: CoinbaseSplit::V1(vec![
            (protocol_fund_pkh, 20_132_659),
            (miner_pkh, 80_530_637),
        ]),
        msg_raw: hdr.msg().to_vec(),
        version: hdr.version(),
    };

    // Malicious RPC passing V0Summary alongside a verified v1 Header MUST NOT bypass coinbase_root.
    let mut bad_v0_cb = honest.clone();
    bad_v0_cb.coinbase = CoinbaseSplit::V0Summary {
        entry_count: 0,
        note: String::from("spoofed"),
    };
    assert_eq!(
        ledger.apply_hit_block(&bad_v0_cb, &[], Some(&hdr)),
        Err(LedgerError::HeaderCommitmentMismatch)
    );
    assert_eq!(ledger.applied_block_count(), 0);

    // Wrong version, timestamp, accumulated_work, pow_present, or msg_raw all fail metadata check atomically.
    let mut bad_ver = honest.clone();
    bad_ver.version = 0;
    assert_eq!(
        ledger.apply_hit_block(&bad_ver, &[], Some(&hdr)),
        Err(LedgerError::HeaderMetadataMismatch)
    );
    let mut bad_ts = honest.clone();
    bad_ts.timestamp = hdr.timestamp().wrapping_add(1);
    assert_eq!(
        ledger.apply_hit_block(&bad_ts, &[], Some(&hdr)),
        Err(LedgerError::HeaderMetadataMismatch)
    );
    let mut bad_work = honest.clone();
    bad_work.accumulated_work = Work::new(bn(1));
    assert_eq!(
        ledger.apply_hit_block(&bad_work, &[], Some(&hdr)),
        Err(LedgerError::HeaderMetadataMismatch)
    );
    let mut bad_pow = honest.clone();
    bad_pow.pow_present = false;
    assert_eq!(
        ledger.apply_hit_block(&bad_pow, &[], Some(&hdr)),
        Err(LedgerError::HeaderMetadataMismatch)
    );
    let mut bad_msg = honest.clone();
    bad_msg.msg_raw.push(0x42);
    assert_eq!(
        ledger.apply_hit_block(&bad_msg, &[], Some(&hdr)),
        Err(LedgerError::HeaderMetadataMismatch)
    );
    assert_eq!(ledger.applied_block_count(), 0);

    // Single-nick coinbase tamper fails HeaderCommitmentMismatch atomically.
    let mut bad_v1_cb = honest.clone();
    bad_v1_cb.coinbase = CoinbaseSplit::V1(vec![
        (protocol_fund_pkh, 20_132_660),
        (miner_pkh, 80_530_637),
    ]);
    assert_eq!(
        ledger.apply_hit_block(&bad_v1_cb, &[], Some(&hdr)),
        Err(LedgerError::HeaderCommitmentMismatch)
    );
    assert_eq!(ledger.applied_block_count(), 0);

    // Injected bogus tx_id (with matching synthetic tx) fails tx_ids_root check atomically.
    let fake_tx_id = d(888);
    let mut bad_txs_block = honest.clone();
    bad_txs_block.tx_ids = vec![fake_tx_id];
    let fake_tx = v1_tx(
        &bad_txs_block,
        fake_tx_id,
        vec![d(901)],
        vec![(d(902), 1)],
        0,
    );
    assert_eq!(
        ledger.apply_hit_block(&bad_txs_block, &[fake_tx], Some(&hdr)),
        Err(LedgerError::HeaderCommitmentMismatch)
    );
    assert_eq!(ledger.applied_block_count(), 0);

    // Honest twin: exact mainnet #206,292 details + verified Header succeeds and credits the exact
    // protocol-fund coinbase note (`fund_first_name`) with `header_verified == true`.
    let delta = match ledger.apply_hit_block(&honest, &[], Some(&hdr)) {
        Ok(d) => d,
        Err(e) => panic!("honest mainnet #206,292 failed: {e}"),
    };
    assert!(delta.header_verified);
    assert_eq!(ledger.applied_block_count(), 1);
    assert_eq!(
        ledger.balance(fund_first_name).map(|b| b.status),
        Some(BalanceStatus::Exact {
            balance_nicks: 20_132_659,
        })
    );
    // Re-applying the same verified block fails closed with AlreadyApplied.
    assert_eq!(
        ledger.apply_hit_block(&honest, &[], Some(&hdr)),
        Err(LedgerError::AlreadyApplied { height: 206_292 })
    );
}

#[test]
fn large_u128_exact_balance_stays_exact_across_single_and_multiple_blocks() {
    let alice = d(701);
    let bob = d(702);
    let mut ledger = match WatchLedger::new(&[Identity::FirstName(alice)]) {
        Ok(l) => l,
        Err(e) => panic!("{e}"),
    };

    // Single block carrying two large v1 txs summing > u64::MAX must stay Exact (never downgrade to Bounded).
    let half_plus = (u64::MAX / 2) + 100;
    let tx1 = d(7101);
    let tx2 = d(7102);
    let b1 = block_with(
        1,
        d(7201),
        d(7200),
        CoinbaseSplit::V1(vec![]),
        vec![tx1, tx2],
    );
    let t1 = v1_tx(&b1, tx1, vec![bob], vec![(alice, half_plus)], 0);
    let t2 = v1_tx(&b1, tx2, vec![bob], vec![(alice, half_plus)], 0);
    assert!(ledger.apply_hit_block(&b1, &[t1, t2], None).is_ok());

    let expected = u128::from(half_plus) * 2;
    assert!(expected > u128::from(u64::MAX));
    assert_eq!(
        ledger.balance(alice).map(|b| b.status),
        Some(BalanceStatus::Exact {
            balance_nicks: expected,
        })
    );
}
