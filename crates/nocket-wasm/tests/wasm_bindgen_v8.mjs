// Real Node.js V8 behavioral gate over the generated `wasm-bindgen --target nodejs` bindings
// for `crates/nocket-wasm`. Exercises constructor validation, live mainnet mixed-puzzle packs
// (#206,291 AiPow -> #206,292 ZkPow V5 -> #206,293 AiPow), V3 singleton (#147,499), lossless
// BigInt chain-work monotonicity, NKS1 save/reload + tamper refusal, STARK/FRI tamper refusal,
// disconnected pack refusal, and MAX_PROOF_PACK_BYTES enforcement.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { gzipSync } from "node:zlib";
import { moldKernelLimits } from "../../../packages/nocket-web/src/packs.js";

const pkgDir = process.argv[2];
const packsDir = process.argv[3];
if (!pkgDir || !packsDir) {
  console.error(
    "usage: node crates/nocket-wasm/tests/wasm_bindgen_v8.mjs <wasm_bindgen_nodejs_dir> <packs_dir>"
  );
  process.exit(2);
}

const require = createRequire(import.meta.url);
const {
  decodeCheckpointJson,
  encodeGetBlockDetailsRequest,
  encodeGetTransactionDetailsRequest,
  encodeTransactionAcceptedRequest,
  encodeWalletGetBalanceByFirstNameRequest,
  encodeWalletSendTransactionRequest,
  kernelLimitsJson,
  NocketBalanceRound,
  NocketBroadcastRound,
  NocketFilterScanner,
  NocketTxAcceptedRound,
  NocketWasm,
} = require(path.resolve(pkgDir, "nocket_wasm.js"));

const wasmBytes = readFileSync(path.resolve(pkgDir, "nocket_wasm_bg.wasm"));
const jsBytes = readFileSync(path.resolve(pkgDir, "nocket_wasm.js"));
const wasmGz = gzipSync(wasmBytes, { level: 9 });
const jsGz = gzipSync(jsBytes, { level: 9 });

const packV3 = readFileSync(path.resolve(packsDir, "pack_v3.npk1"));
const pack291 = readFileSync(path.resolve(packsDir, "pack_291.npk1"));
const pack292 = readFileSync(path.resolve(packsDir, "pack_292.npk1"));
const pack3 = readFileSync(path.resolve(packsDir, "pack3.npk1"));
const packV5StarkTamper = readFileSync(
  path.resolve(packsDir, "pack_v5_stark_tamper.npk1")
);
const filter292Only = readFileSync(path.resolve(packsDir, "filter_206292_only.ngf1"));
const rpcBlock292 = readFileSync(path.resolve(packsDir, "rpc_block_206292.bin"));
const filtersMeta = JSON.parse(readFileSync(path.resolve(packsDir, "filters_e2e.json"), "utf8"));
const cp291Nkc1 = readFileSync(path.resolve(packsDir, "checkpoint_206291.nkc1"));
const cp292FaNkc1 = readFileSync(path.resolve(packsDir, "checkpoint_206292_with_fa.nkc1"));
const cp291StarkNkc1 = readFileSync(path.resolve(packsDir, "checkpoint_206291_stark_v1.nkc1"));
const checkpointsMeta = JSON.parse(
  readFileSync(path.resolve(packsDir, "checkpoints_meta.json"), "utf8")
);

function assertThrowsJsonCode(fn, expectedCode, label) {
  let caught = null;
  try {
    fn();
  } catch (err) {
    caught = err;
  }
  assert.notEqual(caught, null, `${label}: expected throw`);
  assert.equal(
    typeof caught,
    "string",
    `${label}: expected JSON string error, got ${typeof caught}: ${String(caught)}`
  );
  const parsed = JSON.parse(caught);
  assert.deepEqual(parsed, { code: expectedCode }, `${label}: unexpected error JSON`);
}

const t0 = performance.now();

// 1. Constructor validation throws exact typed JSON error code (TC-04).
assertThrowsJsonCode(() => new NocketWasm(0, 1), "zero_quorum", "zero quorum");
assertThrowsJsonCode(() => new NocketWasm(1, 0), "empty_upstreams", "empty upstreams");
assertThrowsJsonCode(() => new NocketWasm(3, 2), "quorum_exceeds_upstreams", "k > n");

// 2. Single-block ZkPow V3 (#147,499) verifies cleanly.
{
  const v3 = new NocketWasm(1, 1);
  assert.equal(v3.verifiedTipJson(), undefined);
  assert.equal(v3.verifiedHeaderCount(), 0);
  const res = JSON.parse(v3.pokeProofPack(1, packV3));
  assert.equal(res.tag, "verified");
  assert.equal(res.request_id, 1);
  assert.equal(res.first_height, "147499");
  assert.equal(res.last_height, "147499");
  assert.equal(res.tip.pow_kind, "zkpow");
  assert.equal(
    res.tip.block_id,
    "9vKX1PJTgBe1fpfiCdCrr7om1GCYomqccFcv4mqqiEFLoXzmmCaDC5D"
  );
  assert.equal(v3.verifiedHeaderCount(), 1);
  v3.free();
}

// 3. Big-endian accumulated_work_hex strict monotonicity across #206,291 < #206,292 < #206,293 (SEC-01).
let work291;
let work292;
{
  const w1 = new NocketWasm(1, 1);
  const r1 = JSON.parse(w1.pokeProofPack(1, pack291));
  assert.equal(r1.tag, "verified");
  assert.equal(r1.tip.height, "206291");
  assert.equal(r1.tip.pow_kind, "aipow");
  work291 = BigInt(r1.tip.accumulated_work_hex);
  w1.free();

  const w2 = new NocketWasm(1, 1);
  const r2 = JSON.parse(w2.pokeProofPack(2, pack292));
  assert.equal(r2.tag, "verified");
  assert.equal(r2.tip.height, "206292");
  assert.equal(r2.tip.pow_kind, "zkpow");
  work292 = BigInt(r2.tip.accumulated_work_hex);
  w2.free();
}

// 4. Full 3-block mixed mainnet chain (#206,291 AiPow -> #206,292 ZkPow V5 -> #206,293 AiPow).
const vane = new NocketWasm(1, 1);
const mixedRes = JSON.parse(vane.pokeProofPack(10, pack3));
assert.equal(mixedRes.tag, "verified");
assert.equal(mixedRes.request_id, 10);
assert.equal(mixedRes.first_height, "206291");
assert.equal(mixedRes.last_height, "206293");
assert.equal(mixedRes.tip.height, "206293");
assert.equal(
  mixedRes.tip.block_id,
  "62pkTGeAai3vL27vmER1DQF1w2JBNqneUrCnk7ddH1eN5XpsWDzhMz9"
);
assert.equal(
  mixedRes.tip.parent,
  "7jHmxzZXqSuqZjNJcKDAH1vAYVvt17UJ1XkSENj28zDwyYRA1eyDLXj"
);
assert.equal(mixedRes.tip.pow_kind, "aipow");
assert.equal(mixedRes.tip.timestamp, "9223372093658978871");
assert.ok(
  BigInt(mixedRes.tip.timestamp) > BigInt(Number.MAX_SAFE_INTEGER),
  "mainnet @da timestamp must be lossless BigInt > MAX_SAFE_INTEGER"
);
assert.equal(mixedRes.tip.epoch_counter, "661");
assert.equal(mixedRes.tip.accumulated_work_hex, "0x3d9c375be72e1f01a");
assert.equal(mixedRes.tip.verified_header_count, 3);
assert.equal(vane.verifiedHeaderCount(), 3);

const work293 = BigInt(mixedRes.tip.accumulated_work_hex);
assert.ok(
  work291 < work292 && work292 < work293,
  `expected strict big-endian work growth: ${work291} < ${work292} < ${work293}`
);

const tipJsonBeforeSave = vane.verifiedTipJson();
assert.equal(tipJsonBeforeSave, JSON.stringify(mixedRes.tip));

// 5. NKS1 save -> load round-trip + 1-bit tamper throws exact {"code":"verify_failed"} (TC-04).
const savedNks1 = vane.saveNks1();
assert.equal(
  Buffer.from(savedNks1.subarray(0, 4)).toString("ascii"),
  "NKS1",
  "saveNks1 must start with NKS1 magic"
);
const restored = NocketWasm.loadNks1(savedNks1);
assert.equal(restored.verifiedTipJson(), tipJsonBeforeSave);
assert.equal(restored.verifiedHeaderCount(), 3);
restored.free();

// Flip 1 bit inside the first block's saved anchor proof payload so loadNks1 rejects
// cryptographically (`verify_failed`) without wasting 20s re-verifying an earlier AiPow block.
const badNks1 = new Uint8Array(savedNks1);
badNks1[400] ^= 0x01;
assertThrowsJsonCode(
  () => NocketWasm.loadNks1(badNks1),
  "verify_failed",
  "1-bit tampered NKS1 anchor"
);

// 6. Disconnected pack (#147,499 onto #206,291..=#206,293) -> event_rejected / disconnected_proof_pack.
const discRes = JSON.parse(vane.pokeProofPack(11, packV3));
assert.deepEqual(discRes, {
  tag: "event_rejected",
  request_id: 11,
  code: "disconnected_proof_pack",
});
assert.equal(vane.verifiedTipJson(), tipJsonBeforeSave);

// 7. Oversized pack (MAX_PROOF_PACK_BYTES + 1) -> event_rejected / payload_too_large.
const oversized = new Uint8Array(4 * 1024 * 1024 + 1);
const overRes = JSON.parse(vane.pokeProofPack(12, oversized));
assert.deepEqual(overRes, {
  tag: "event_rejected",
  request_id: 12,
  code: "payload_too_large",
});
assert.equal(vane.verifiedTipJson(), tipJsonBeforeSave);
vane.free();

// 8. Real STARK-tampered #206,292 pack -> rejected with exact `zk_composition_mismatch`; tip stays empty.
{
  const fresh = new NocketWasm(1, 1);
  const tamperRes = JSON.parse(fresh.pokeProofPack(13, packV5StarkTamper));
  assert.deepEqual(tamperRes, {
    tag: "rejected",
    request_id: 13,
    code: "zk_composition_mismatch",
  });
  assert.equal(fresh.verifiedTipJson(), undefined);
  fresh.free();
}

// 9. planPack splits multi-block pack3 into exact canonical singletons and skips verified overlap.
{
  const planner = new NocketWasm(1, 1);
  const coldPlan = planner.planPack(20, pack3);
  const coldManifest = JSON.parse(coldPlan.manifestJson());
  assert.equal(coldManifest.first_height, "206291");
  assert.equal(coldManifest.last_height, "206293");
  assert.equal(coldManifest.verify_from_index, 0);
  assert.equal(coldManifest.entries.length, 3);
  assert.deepEqual(Buffer.from(coldPlan.entryPack(0)), Buffer.from(pack291));
  assert.deepEqual(Buffer.from(coldPlan.entryPack(1)), Buffer.from(pack292));
  coldPlan.free();

  // After verifying #206,291, planning pack3 (#206,291..=#206,293) starts at index 1 (#206,292).
  const r291 = JSON.parse(planner.pokeProofPack(21, pack291));
  assert.equal(r291.tag, "verified");
  const incPlan = planner.planPack(22, pack3);
  const incManifest = JSON.parse(incPlan.manifestJson());
  assert.equal(incManifest.verify_from_index, 1);
  assert.equal(incManifest.entries[1].height, "206292");
  incPlan.free();

  // Disconnected pack fails closed in planPack with exact closed-tag event_rejected JSON.
  let planErr = null;
  try {
    planner.planPack(23, packV3);
  } catch (err) {
    planErr = err;
  }
  assert.deepEqual(JSON.parse(planErr), {
    tag: "event_rejected",
    request_id: 23,
    code: "disconnected_proof_pack",
  });
  planner.free();
}

// 10. Private filter scanner (NocketFilterScanner) + gRPC-Web encoders on real mainnet #206,292.
{
  const limits = JSON.parse(kernelLimitsJson());
  assert.equal(limits.filter_epoch_size, 2048);
  assert.equal(limits.ngf1_magic, "NGF1");
  assert.equal(
    limits.rpc_path_get_block_details,
    "/nockchain.public.v2.NockchainBlockService/GetBlockDetails"
  );
  assert.equal(
    limits.rpc_path_get_transaction_details,
    "/nockchain.public.v2.NockchainBlockService/GetTransactionDetails"
  );
  assert.ok(Array.isArray(limits.scanner_error_codes) && limits.scanner_error_codes.length >= 81);
  assert.equal(limits.nkc1_magic, "NKC1");
  assert.equal(limits.max_checkpoint_anchor_bytes, 256);
  assert.equal(limits.max_checkpoint_bytes, 524553);
  assert.equal(limits.anchor_too_large_save_code, "anchor_too_large");
  assert.deepEqual(limits.tamper_reducer_error_codes, [
    "header_conflict_with_verified_cache",
    "checkpoint_conflict",
  ]);
  assert.equal(limits.checkpoint_error_codes.length, 44);
  assert.ok(limits.save_error_codes.includes("checkpoint_downgrade"));
  assert.ok(limits.save_error_codes.includes("checkpoint_mismatch"));
  assert.ok(limits.save_error_codes.includes("anchor_too_large"));
  for (const code of limits.checkpoint_error_codes) {
    assert.ok(
      limits.scanner_error_codes.includes(code),
      `scanner_error_codes missing checkpoint code ${code}`
    );
  }

  assert.deepEqual(
    Array.from(encodeGetBlockDetailsRequest(0n)),
    [0x00, 0x00, 0x00, 0x00, 0x02, 0x08, 0x00]
  );
  const txReq = encodeGetTransactionDetailsRequest(filtersMeta.tx_receive_id);
  assert.equal(txReq[0], 0x00);
  assert.ok(txReq.length > 5);
  assertThrowsJsonCode(
    () => encodeGetTransactionDetailsRequest("not-base58!"),
    "invalid_base58_digest",
    "invalid tx_id in request encoder"
  );

  const verifier = new NocketWasm(1, 1);
  const v292 = JSON.parse(verifier.pokeProofPack(30, pack292));
  assert.equal(v292.tag, "verified");

  const scanner = new NocketFilterScanner();
  const initialStatus = JSON.parse(scanner.statusJson());
  assert.deepEqual(initialStatus, {
    first_height: null,
    tip_height: null,
    tip_block_id: null,
    tip_filter_header: null,
    header_bound_count: 0,
    applied_block_count: 0,
    watchlist: [],
    balances: [],
  });

  // Refuse invalid digest.
  assertThrowsJsonCode(
    () => scanner.addWatchFirstName("invalid-0OIl"),
    "invalid_base58_digest",
    "invalid first_name digest"
  );

  const wl = JSON.parse(scanner.addWatchFirstName(filtersMeta.fund_first_name));
  assert.deepEqual(wl, [filtersMeta.fund_first_name]);

  const scanRes = JSON.parse(
    scanner.scanFilterBatch(
      filter292Only,
      filtersMeta.genesis_prev,
      filtersMeta.single_206292_end,
      206292n,
      206292n,
      verifier
    )
  );
  assert.equal(scanRes.header_bound_count, 1);
  assert.deepEqual(scanRes.hit_heights, ["206292"]);
  assert.equal(scanRes.already_scanned, false);

  scanner.beginHitBlock(206292n, scanRes.hit_block_ids[0], 2, 2);
  scanner.pushBlockDetailsFrame(0, rpcBlock292, "absent");
  scanner.pushBlockDetailsFrame(1, rpcBlock292, "absent");
  const start = JSON.parse(scanner.finalizeBlockDetails());
  assert.deepEqual(start.tx_ids, []);

  const commit = JSON.parse(scanner.commitHitBlock(verifier));
  assert.equal(commit.header_verified, true);
  assert.equal(commit.applied_block_count, 1);

  scanner.markBatchScanned(206292n);
  scanner.finalizeScan(
    206292n,
    206292n,
    scanRes.tip_block_id,
    filtersMeta.single_206292_end,
    verifier
  );

  const finalStatus = JSON.parse(scanner.statusJson());
  assert.equal(finalStatus.first_height, "206292");
  assert.equal(finalStatus.tip_height, "206292");
  assert.equal(finalStatus.header_bound_count, 1);
  assert.equal(finalStatus.applied_block_count, 1);
  assert.equal(finalStatus.balances.length, 1);
  assert.deepEqual(finalStatus.balances[0].status, {
    tag: "exact",
    balance_nicks: "20132659",
  });

  scanner.free();
  verifier.free();
}

// 11. T4 NKC1 Checkpoint WASM gate: decodeCheckpointJson, newWithCheckpoint, pinCheckpoint,
//     checkpoint-anchored pack3 verification, anti-downgrade, and anti-swap in real Node V8.
{
  // (a) decodeCheckpointJson matches exact canonical JSON for Pinned and StarkV1.
  assert.deepEqual(JSON.parse(decodeCheckpointJson(cp291Nkc1)), checkpointsMeta.cp_206291_json);
  assert.deepEqual(
    JSON.parse(decodeCheckpointJson(cp292FaNkc1)),
    checkpointsMeta.cp_206292_with_fa_json
  );
  assert.deepEqual(
    JSON.parse(decodeCheckpointJson(cp291StarkNkc1)),
    checkpointsMeta.cp_206291_stark_v1_json
  );

  // (b) newWithCheckpoint rejects StarkV1 with unsupported_proof_kind.
  assertThrowsJsonCode(
    () => NocketWasm.newWithCheckpoint(1, 1, cp291StarkNkc1),
    "unsupported_proof_kind",
    "newWithCheckpoint StarkV1"
  );

  // (c) pinCheckpoint rejection restores state cleanly (no state poisoning).
  const pinTester = new NocketWasm(1, 1);
  assert.equal(pinTester.checkpointJson(), undefined);
  assertThrowsJsonCode(
    () => pinTester.pinCheckpoint(cp291StarkNkc1),
    "invalid_checkpoint",
    "pinCheckpoint StarkV1"
  );
  assert.equal(pinTester.checkpointJson(), undefined);
  const pinnedJson = pinTester.pinCheckpoint(cp291Nkc1);
  assert.deepEqual(JSON.parse(pinnedJson), checkpointsMeta.cp_206291_json);
  assert.equal(pinTester.checkpointJson(), pinnedJson);
  assertThrowsJsonCode(
    () => pinTester.pinCheckpoint(cp292FaNkc1),
    "checkpoint_already_pinned",
    "pinCheckpoint second different checkpoint"
  );
  assert.equal(pinTester.checkpointJson(), pinnedJson);
  pinTester.free();

  // (d) Pinned #206,291 verifies pack3, rejects packV3 with checkpoint_conflict, round-trips
  //     saveNks1 -> loadNks1WithCheckpoint, and refuses unpinned / mismatched NKS1.
  const pinned = NocketWasm.newWithCheckpoint(1, 1, cp291Nkc1);
  const badPackRes = JSON.parse(pinned.pokeProofPack(40, packV3));
  assert.deepEqual(badPackRes, {
    tag: "event_rejected",
    request_id: 40,
    code: "checkpoint_conflict",
  });
  const okPackRes = JSON.parse(pinned.pokeProofPack(41, pack3));
  assert.equal(okPackRes.tag, "verified");
  assert.equal(okPackRes.tip.height, "206293");
  const savedPinned = pinned.saveNks1();
  const reloadedPinned = NocketWasm.loadNks1WithCheckpoint(savedPinned, cp291Nkc1);
  assert.equal(reloadedPinned.checkpointJson(), pinned.checkpointJson());
  assert.equal(reloadedPinned.verifiedHeaderCount(), 3);
  reloadedPinned.free();
  pinned.free();

  assertThrowsJsonCode(
    () => NocketWasm.loadNks1WithCheckpoint(savedPinned, cp292FaNkc1),
    "checkpoint_mismatch",
    "loadNks1WithCheckpoint wrong checkpoint"
  );
  assertThrowsJsonCode(
    () => NocketWasm.loadNks1WithCheckpoint(savedNks1, cp291Nkc1),
    "checkpoint_downgrade",
    "loadNks1WithCheckpoint unpinned NKS1"
  );

  // (e) planPack + unverifiedSuffixPack skips pre-checkpoint #206,291 when pinned at #206,292
  //     inside pack3 and skips cached #206,291 on warm catch-up, preserving exact NKS1 parity.
  const midPinned = NocketWasm.newWithCheckpoint(1, 1, cp292FaNkc1);
  const midPlan = midPinned.planPack(42, pack3);
  const midManifest = JSON.parse(midPlan.manifestJson());
  assert.equal(midManifest.verify_from_index, 1);
  const midSuffix = midPlan.unverifiedSuffixPack();
  midPlan.free();
  const midRes = JSON.parse(midPinned.pokeProofPack(42, midSuffix));
  assert.equal(midRes.tag, "verified");
  assert.equal(midRes.first_height, "206292");
  assert.equal(midRes.last_height, "206293");
  assert.equal(midRes.tip.verified_header_count, 2);
  midPinned.free();

  const warmPinned = NocketWasm.newWithCheckpoint(1, 1, cp291Nkc1);
  assert.equal(JSON.parse(warmPinned.pokeProofPack(43, pack291)).tag, "verified");
  const warmPlan = warmPinned.planPack(44, pack3);
  assert.equal(JSON.parse(warmPlan.manifestJson()).verify_from_index, 1);
  const warmSuffix = warmPlan.unverifiedSuffixPack();
  warmPlan.free();
  const warmRes = JSON.parse(warmPinned.pokeProofPack(44, warmSuffix));
  assert.equal(warmRes.tag, "verified");
  assert.equal(warmRes.first_height, "206292");
  assert.equal(warmRes.last_height, "206293");
  assert.equal(warmRes.tip.verified_header_count, 3);
  const reloadedWarm = NocketWasm.loadNks1WithCheckpoint(warmPinned.saveNks1(), cp291Nkc1);
  assert.equal(JSON.parse(reloadedWarm.verifiedTipJson()).height, "206293");
  assert.equal(reloadedWarm.verifiedHeaderCount(), 2);
  reloadedWarm.free();
  warmPinned.free();
}

// 12. Wallet RPC & Quorum Bindings (PR 1): moldKernelLimits, request encoders, multi-page
//     NocketBalanceRound with JSON-special note_data + canonical proto_note_b64, NocketBroadcastRound,
//     and NocketTxAcceptedRound in real Node V8 WASM.
{
  const moldedLimits = moldKernelLimits(kernelLimitsJson());
  assert.equal(
    moldedLimits.rpcPathWalletGetBalance,
    "/nockchain.public.v2.NockchainService/WalletGetBalance"
  );
  assert.equal(
    moldedLimits.rpcPathWalletSendTransaction,
    "/nockchain.public.v2.NockchainService/WalletSendTransaction"
  );
  assert.equal(
    moldedLimits.rpcPathTransactionAccepted,
    "/nockchain.public.v2.NockchainService/TransactionAccepted"
  );
  assert.equal(moldedLimits.maxRawTxBytes, 1048576);
  assert.equal(moldedLimits.maxPageTokenBytes, 1024);
  assert.equal(moldedLimits.maxNotesPerPage, 2000);
  assert.equal(moldedLimits.maxWalletBalancePages, 64);
  assert.equal(moldedLimits.maxWalletBalanceNotes, 20000);
  assert.equal(moldedLimits.maxWalletHeightSkew, 64);
  assert.equal(moldedLimits.defaultMaxHeightSkew, 2);
  assert.ok(moldedLimits.walletRpcErrorCodes.has("incomparable_pagination"));
  assert.ok(moldedLimits.walletRpcErrorCodes.has("snapshot_cursor_mismatch"));
  assert.ok(moldedLimits.walletRpcErrorCodes.has("propagation_skew"));

  const walletMeta = JSON.parse(
    readFileSync(path.resolve(packsDir, "wallet_rpc_meta.json"), "utf8")
  );
  const balP1U0 = readFileSync(path.resolve(packsDir, "wallet_balance_p1_u0.bin"));
  const balP1U1 = readFileSync(path.resolve(packsDir, "wallet_balance_p1_u1.bin"));
  const balP2 = readFileSync(path.resolve(packsDir, "wallet_balance_p2.bin"));
  const sendAck = readFileSync(path.resolve(packsDir, "wallet_send_ack.bin"));
  const sendPokeFailed = readFileSync(path.resolve(packsDir, "wallet_send_poke_failed.bin"));
  const txAccTrue = readFileSync(path.resolve(packsDir, "wallet_tx_accepted_true.bin"));
  const txAccFalse = readFileSync(path.resolve(packsDir, "wallet_tx_accepted_false.bin"));
  const rawTxV1 = readFileSync(path.resolve(packsDir, "wallet_raw_tx_v1.bin"));

  // Request encoders
  const balReq = encodeWalletGetBalanceByFirstNameRequest(walletMeta.first_name, undefined, 50);
  assert.equal(balReq[0], 0x00);
  assert.ok(balReq.length > 5);
  assertThrowsJsonCode(
    () => encodeWalletGetBalanceByFirstNameRequest(walletMeta.first_name, undefined, 2001),
    "page_limit_too_large",
    "balance request page_limit > MAX_NOTES_PER_PAGE"
  );

  const sendReq = encodeWalletSendTransactionRequest(walletMeta.tx_id, rawTxV1);
  assert.equal(sendReq[0], 0x00);
  assert.ok(sendReq.length > 5 + rawTxV1.length);

  const accReq = encodeTransactionAcceptedRequest(walletMeta.tx_id);
  assert.equal(accReq[0], 0x00);
  assert.ok(accReq.length > 5);

  // 2-of-2 multi-page NocketBalanceRound with distinctive JSON-special note_data & u64::MAX.
  const balRound = new NocketBalanceRound(walletMeta.first_name, 2, 2, 2n);
  assertThrowsJsonCode(
    () => balRound.beginNextPage(),
    "page_not_finalized",
    "beginNextPage before finalizePage"
  );
  balRound.pushFrame(0, balP1U0, "absent");
  assertThrowsJsonCode(
    () => balRound.finalizePage(),
    "round_incomplete",
    "finalizePage before upstream 1 reports"
  );
  balRound.pushFrame(1, balP1U1, "absent");
  const p1 = JSON.parse(balRound.finalizePage());
  assert.equal(p1.height, "18446744073709551615");
  assert.equal(p1.block_id, walletMeta.block_id);
  assert.deepEqual(p1.agreeing, [0, 1]);
  assert.equal(p1.has_more, true);
  assert.deepEqual(p1.next_page_tokens, { 0: 'tok"0', 1: "tok\\1" });
  assert.equal(p1.notes.length, 1);
  assert.deepEqual(p1.notes[0], {
    version: 1,
    origin_page: "18446744073709551615",
    name_first: walletMeta.first_name,
    name_last: walletMeta.last_p1,
    assets: "18446744073709551615",
    note_data: [{ key: 'a"b\\c\n\u0000', blob_b64: "+/8=" }],
    proto_note_b64: walletMeta.canonical_p1_proto_note_b64,
  });

  balRound.beginNextPage();
  balRound.pushFrame(0, balP2, "absent");
  balRound.pushFrame(1, balP2, "absent");
  const p2 = JSON.parse(balRound.finalizePage());
  assert.equal(p2.has_more, false);
  assert.deepEqual(p2.next_page_tokens, {});
  assert.equal(p2.notes.length, 1);
  assert.equal(p2.notes[0].name_last, walletMeta.last_p2);
  assert.equal(p2.notes[0].assets, "65536");
  assertThrowsJsonCode(
    () => balRound.beginNextPage(),
    "no_more_pages",
    "beginNextPage after has_more=false"
  );
  balRound.free();

  // 1-of-2 NocketBroadcastRound asserting quorum_met=false and operator_code="poke_failed".
  const bcast = new NocketBroadcastRound(2, 2);
  bcast.pushFrame(0, sendAck, "absent");
  bcast.pushFrame(1, sendPokeFailed, "absent");
  const bcastRes = JSON.parse(bcast.finalize());
  assert.deepEqual(bcastRes, {
    required_k: 2,
    accepted_count: 1,
    quorum_met: false,
    accepted: [0],
    failed: [{ upstream_id: 1, reason: "operator_error", operator_code: "poke_failed" }],
  });
  bcast.free();

  // NocketTxAcceptedRound split -> propagation_skew.
  const accRound = new NocketTxAcceptedRound(2, 2);
  accRound.pushFrame(0, txAccTrue, "absent");
  accRound.pushFrame(1, txAccFalse, "absent");
  assertThrowsJsonCode(
    () => accRound.finalize(),
    "propagation_skew",
    "txAccepted split true/false"
  );
  accRound.free();
}

const elapsedMs = performance.now() - t0;
console.log(
  `nocket-wasm V8 gate OK in ${elapsedMs.toFixed(1)} ms (wasm raw=${wasmBytes.length} B / gz=${wasmGz.length} B, js raw=${jsBytes.length} B / gz=${jsGz.length} B)`
);
