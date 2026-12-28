// Integration tests driving pure `sync.js` + real `nocket-wasm` (`wasm-bindgen --target nodejs`)
// + real `runFetchPack` + real `opfs.js` across every fail-closed and catch-up path (`TC-10`,
// `TC-13`, `TC-14`).
//
// Run:
//   NOCKET_WASM_NODEJS_DIR=target/wasm-bindgen-nodejs NOCKET_TEST_PACKS_DIR=<packs_dir> \
//     node --test packages/nocket-web/tests/sync.test.mjs

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import test from "node:test";

import { createMemoryNks1Store } from "../src/opfs.js";
import {
  moldKernelLimits,
  moldPokeOutcome,
  moldVerifiedTipJson,
  parseHeadManifest,
  runFetchPack,
  sha256Hex,
  toVaneError,
} from "../src/packs.js";
import { initSyncState, reduce } from "../src/sync.js";

const pkgDir = process.env.NOCKET_WASM_NODEJS_DIR;
const packsDir = process.env.NOCKET_TEST_PACKS_DIR;
if (!pkgDir || !packsDir) {
  throw new Error(
    "NOCKET_WASM_NODEJS_DIR and NOCKET_TEST_PACKS_DIR environment variables are required"
  );
}

const require = createRequire(import.meta.url);
const { kernelLimitsJson, NocketWasm } = require(path.resolve(pkgDir, "nocket_wasm.js"));

const LIMITS = moldKernelLimits(kernelLimitsJson());
const MIRROR = "http://127.0.0.1:18080";

const PACK_V3 = new Uint8Array(readFileSync(path.resolve(packsDir, "pack_v3.npk1")));
const PACK_291 = new Uint8Array(readFileSync(path.resolve(packsDir, "pack_291.npk1")));
const PACK_292 = new Uint8Array(readFileSync(path.resolve(packsDir, "pack_292.npk1")));
const PACK_3 = new Uint8Array(readFileSync(path.resolve(packsDir, "pack3.npk1")));

const FIXTURE_IDS = JSON.parse(readFileSync(path.resolve(packsDir, "fixture_ids.json"), "utf8"));
const ID_147499 = FIXTURE_IDS["147499"];
const ID_206291 = FIXTURE_IDS["206291"];
const ID_206292 = FIXTURE_IDS["206292"];
const ID_206293 = FIXTURE_IDS["206293"];

async function buildManifest({
  firstHeight,
  lastHeight,
  aipowCount,
  zkpowCount,
  tipBlockId,
  tailBytes,
  latestBytes,
}) {
  const tailSha = await sha256Hex(tailBytes);
  const blockSha = await sha256Hex(latestBytes);
  const obj = {
    schema_version: 1,
    network: "mainnet",
    updated_at_unix_s: 1798300000,
    tail: {
      path: `packs/v1/tails/${firstHeight}-${lastHeight}-${tailSha.slice(0, 16)}.npk1`,
      first_height: firstHeight,
      last_height: lastHeight,
      count: lastHeight - firstHeight + 1,
      aipow_count: aipowCount,
      zkpow_count: zkpowCount,
      tip_block_id: tipBlockId,
      byte_len: tailBytes.byteLength,
      sha256: tailSha,
    },
    latest_block: {
      path: `packs/v1/blocks/${lastHeight}-${blockSha.slice(0, 16)}.npk1`,
      byte_len: latestBytes.byteLength,
      sha256: blockSha,
    },
  };
  return parseHeadManifest(new TextEncoder().encode(JSON.stringify(obj)), LIMITS);
}

/**
 * Production-shaped sync harness driving `sync.js` + real `NocketWasm` + real `runFetchPack`.
 */
function createHarness({ fetchImpl, initialSavedBytes = null }) {
  const store = createMemoryNks1Store(LIMITS);
  let kernel = null;
  let syncState = initSyncState(MIRROR);
  const seenCards = [];
  let pokeCount = 0;
  let saveCount = 0;
  let clearCount = 0;

  async function boot() {
    if (initialSavedBytes !== null) {
      await store.save(initialSavedBytes);
    }
    let tip = null;
    let restoredFromOpfs = false;
    try {
      const saved = await store.load();
      if (saved !== null) {
        kernel = NocketWasm.loadNks1(saved);
        tip = moldVerifiedTipJson(kernel.verifiedTipJson(), LIMITS);
        restoredFromOpfs = tip !== null;
      } else {
        kernel = new NocketWasm(LIMITS.defaultRequiredK, LIMITS.defaultUpstreamCount);
      }
    } catch {
      clearCount += 1;
      await store.clear();
      kernel = new NocketWasm(LIMITS.defaultRequiredK, LIMITS.defaultUpstreamCount);
    }
    await step({ type: "boot_loaded", tip, restoredFromOpfs, storage: store.mode });
  }

  async function step(event) {
    const { state, cards } = reduce(syncState, event);
    syncState = state;
    for (const card of cards) {
      seenCards.push(card);
      if (card.type === "fetch_pack") {
        try {
          const bytes = await runFetchPack(fetchImpl, MIRROR, card, LIMITS);
          await step({ type: "pack_fetched", kind: card.kind, bytes });
        } catch (err) {
          await step({ type: "pack_failed", error: toVaneError(err, "network_error"), nowMs: 1000 });
        }
      } else if (card.type === "poke_pack") {
        pokeCount += 1;
        const raw = kernel.pokeProofPack(card.requestId, card.bytes);
        const outcome = moldPokeOutcome(raw, LIMITS);
        await step({ type: "poke_completed", outcome, verifyMs: 1, nowMs: 1000 });
      } else if (card.type === "save_nks1") {
        saveCount += 1;
        await store.save(kernel.saveNks1());
      } else if (card.type === "invalidate_kernel") {
        if (kernel !== null) {
          kernel.free();
          kernel = null;
        }
      } else if (card.type === "reset_kernel_and_opfs") {
        clearCount += 1;
        await store.clear();
        if (kernel !== null) {
          kernel.free();
        }
        kernel = new NocketWasm(LIMITS.defaultRequiredK, LIMITS.defaultUpstreamCount);
      }
    }
  }

  function destroy() {
    if (kernel !== null) {
      kernel.free();
      kernel = null;
    }
  }

  return {
    boot,
    step,
    destroy,
    getState: () => syncState,
    getKernel: () => kernel,
    getCounts: () => ({ pokeCount, saveCount, clearCount }),
    getCards: () => seenCards,
  };
}

test("manifest_tip_mismatch frees/nulls kernel, skips save_nks1, stops polling, and preserves tip (SEC-02, TC-10)", async () => {
  const goodManifest = await buildManifest({
    firstHeight: 206292,
    lastHeight: 206292,
    aipowCount: 0,
    zkpowCount: 1,
    tipBlockId: ID_206292,
    tailBytes: PACK_292,
    latestBytes: PACK_292,
  });
  const lyingManifest = await buildManifest({
    firstHeight: 206292,
    lastHeight: 206292,
    aipowCount: 0,
    zkpowCount: 1,
    tipBlockId: ID_147499, // lies about block_id at #206,292 while serving real PACK_292
    tailBytes: PACK_292,
    latestBytes: PACK_292,
  });

  const h = createHarness({
    fetchImpl: async () => new Response(PACK_292, { status: 200 }),
  });
  try {
    await h.boot();
    await h.step({ type: "sync_requested", nowMs: 100 });
    await h.step({ type: "head_fetched", manifest: goodManifest, nowMs: 100 });
    assert.equal(h.getState().state, "verified");
    const preTip = h.getState().tip;
    const savesBefore = h.getCounts().saveCount;

    // Now mirror lies about tip_block_id at the same height #206,292
    await h.step({ type: "sync_requested", nowMs: 200 });
    await h.step({ type: "head_fetched", manifest: lyingManifest, nowMs: 200 });

    assert.equal(h.getState().state, "tamper_detected");
    assert.equal(h.getState().error.kind, "vane");
    assert.equal(h.getState().error.code, "manifest_tip_mismatch");
    assert.deepEqual(h.getState().tip, preTip);
    assert.equal(h.getKernel(), null, "kernel must be freed and nulled on manifest_tip_mismatch");
    assert.equal(h.getCounts().saveCount, savesBefore, "OPFS must NOT be written on mismatch");
    assert.ok(h.getCards().some((c) => c.type === "invalidate_kernel"));
    assert.ok(h.getCards().some((c) => c.type === "stop_polling"));
  } finally {
    h.destroy();
  }
});

test("stale_mirror regression fails closed without fetching packs and preserves verified tip (TC-10)", async () => {
  const m292 = await buildManifest({
    firstHeight: 206292,
    lastHeight: 206292,
    aipowCount: 0,
    zkpowCount: 1,
    tipBlockId: ID_206292,
    tailBytes: PACK_292,
    latestBytes: PACK_292,
  });
  const mStale = await buildManifest({
    firstHeight: 147499,
    lastHeight: 147499,
    aipowCount: 0,
    zkpowCount: 1,
    tipBlockId: ID_147499,
    tailBytes: PACK_V3,
    latestBytes: PACK_V3,
  });

  const h = createHarness({
    fetchImpl: async () => new Response(PACK_292, { status: 200 }),
  });
  try {
    await h.boot();
    await h.step({ type: "sync_requested", nowMs: 100 });
    await h.step({ type: "head_fetched", manifest: m292, nowMs: 100 });
    const preTip = h.getState().tip;
    const pokesBefore = h.getCounts().pokeCount;

    await h.step({ type: "sync_requested", nowMs: 200 });
    await h.step({ type: "head_fetched", manifest: mStale, nowMs: 200 });

    assert.equal(h.getState().state, "error");
    assert.equal(h.getState().error.kind, "vane");
    assert.equal(h.getState().error.code, "stale_mirror");
    assert.deepEqual(h.getState().tip, preTip);
    assert.equal(h.getCounts().pokeCount, pokesBefore);
  } finally {
    h.destroy();
  }
});

test("runFetchPack SHA-256 mismatch emits pack_integrity_mismatch with zero pokeProofPack calls (TC-14)", async () => {
  const m292 = await buildManifest({
    firstHeight: 206292,
    lastHeight: 206292,
    aipowCount: 0,
    zkpowCount: 1,
    tipBlockId: ID_206292,
    tailBytes: PACK_292,
    latestBytes: PACK_292,
  });
  const corrupted = new Uint8Array(PACK_292);
  corrupted[10] ^= 0xff;

  const h = createHarness({
    fetchImpl: async () => new Response(corrupted, { status: 200 }),
  });
  try {
    await h.boot();
    await h.step({ type: "sync_requested", nowMs: 100 });
    await h.step({ type: "head_fetched", manifest: m292, nowMs: 100 });

    assert.equal(h.getState().state, "error");
    assert.equal(h.getState().error.kind, "vane");
    assert.equal(h.getState().error.code, "pack_integrity_mismatch");
    assert.equal(h.getCounts().pokeCount, 0);
  } finally {
    h.destroy();
  }
});

test("event_rejected taxonomy distinguishes disconnected_proof_pack/payload_too_large (error) vs header_conflict_with_verified_cache (tamper_detected) and ignores stale requestId (TC-13, TC-14)", async () => {
  const m292 = await buildManifest({
    firstHeight: 206292,
    lastHeight: 206292,
    aipowCount: 0,
    zkpowCount: 1,
    tipBlockId: ID_206292,
    tailBytes: PACK_292,
    latestBytes: PACK_292,
  });
  const h = createHarness({
    fetchImpl: async () => new Response(PACK_292, { status: 200 }),
  });
  try {
    await h.boot();
    await h.step({ type: "sync_requested", nowMs: 100 });
    await h.step({ type: "head_fetched", manifest: m292, nowMs: 100 });
    const tip292 = h.getState().tip;

    // 1. Live `disconnected_proof_pack` from real NocketWasm.pokeProofPack -> `error` (kernel & tip kept)
    let st = h.getState();
    const pendingReq = {
      ...st,
      state: "syncing",
      pending: Object.freeze({ manifest: m292, kind: "tail", requestId: 41 }),
    };
    const discRaw = h.getKernel().pokeProofPack(41, PACK_V3);
    const discOutcome = moldPokeOutcome(discRaw, LIMITS);
    assert.deepEqual(discOutcome, {
      tag: "event_rejected",
      requestId: 41,
      error: { kind: "kernel_event_rejected", code: "disconnected_proof_pack" },
    });
    const afterDisc = reduce(pendingReq, {
      type: "poke_completed",
      outcome: discOutcome,
      verifyMs: 1,
      nowMs: 300,
    });
    assert.equal(afterDisc.state.state, "error");
    assert.deepEqual(afterDisc.state.error, {
      kind: "kernel_event_rejected",
      code: "disconnected_proof_pack",
    });
    assert.deepEqual(afterDisc.state.tip, tip292);
    assert.equal(
      afterDisc.cards.some((c) => c.type === "stop_polling" || c.type === "invalidate_kernel"),
      false
    );

    // 2. Live `payload_too_large` from real NocketWasm.pokeProofPack -> `error` (NOT tamper_detected)
    const pendingHuge = {
      ...st,
      state: "syncing",
      pending: Object.freeze({ manifest: m292, kind: "tail", requestId: 42 }),
    };
    const hugeRaw = h.getKernel().pokeProofPack(42, new Uint8Array(LIMITS.maxProofPackBytes + 1));
    const hugeOutcome = moldPokeOutcome(hugeRaw, LIMITS);
    assert.deepEqual(hugeOutcome.error, { kind: "kernel_event_rejected", code: "payload_too_large" });
    const afterHuge = reduce(pendingHuge, {
      type: "poke_completed",
      outcome: hugeOutcome,
      verifyMs: 1,
      nowMs: 301,
    });
    assert.equal(afterHuge.state.state, "error");
    assert.deepEqual(afterHuge.state.error, {
      kind: "kernel_event_rejected",
      code: "payload_too_large",
    });
    assert.deepEqual(afterHuge.state.tip, tip292);

    // 3. Stale/mismatched requestId (999 != 42) -> strict no-op (TC-13)
    const stale = reduce(pendingHuge, {
      type: "poke_completed",
      outcome: { ...hugeOutcome, requestId: 999 },
      verifyMs: 1,
      nowMs: 302,
    });
    assert.equal(stale.cards.length, 0);
    assert.equal(stale.state, pendingHuge);

    // 4. `header_conflict_with_verified_cache` -> `tamper_detected` + `stop_polling`, tip kept
    const conflictOutcome = moldPokeOutcome(
      JSON.stringify({
        tag: "event_rejected",
        request_id: 42,
        code: "header_conflict_with_verified_cache",
      }),
      LIMITS
    );
    const afterConflict = reduce(pendingHuge, {
      type: "poke_completed",
      outcome: conflictOutcome,
      verifyMs: 1,
      nowMs: 303,
    });
    assert.equal(afterConflict.state.state, "tamper_detected");
    assert.deepEqual(afterConflict.state.error, {
      kind: "kernel_event_rejected",
      code: "header_conflict_with_verified_cache",
    });
    assert.deepEqual(afterConflict.state.tip, tip292);
    assert.ok(afterConflict.cards.some((c) => c.type === "stop_polling"));
  } finally {
    h.destroy();
  }
});

test("disconnected_gap fails closed preserving tip until explicit reset, and corrupt OPFS clears cleanly (SEC-01, TC-10)", async () => {
  const mV3 = await buildManifest({
    firstHeight: 147499,
    lastHeight: 147499,
    aipowCount: 0,
    zkpowCount: 1,
    tipBlockId: ID_147499,
    tailBytes: PACK_V3,
    latestBytes: PACK_V3,
  });
  const m292 = await buildManifest({
    firstHeight: 206292,
    lastHeight: 206292,
    aipowCount: 0,
    zkpowCount: 1,
    tipBlockId: ID_206292,
    tailBytes: PACK_292,
    latestBytes: PACK_292,
  });

  // Boot with corrupt NKS1 bytes -> store.clear() called, then clean network verify succeeds
  const corruptNks1 = new Uint8Array([0x4e, 0x4b, 0x53, 0x31, 0xff, 0xff, 0xff]);
  let servePack = PACK_V3;
  const h = createHarness({
    initialSavedBytes: corruptNks1,
    fetchImpl: async () => new Response(servePack, { status: 200 }),
  });
  try {
    await h.boot();
    assert.equal(h.getCounts().clearCount, 1, "corrupt OPFS NKS1 must be cleared on startup");
    assert.equal(h.getState().tip, null);

    await h.step({ type: "sync_requested", nowMs: 100 });
    await h.step({ type: "head_fetched", manifest: mV3, nowMs: 100 });
    assert.equal(h.getState().state, "verified");
    assert.equal(h.getState().tip.height, 147499n);
    const pokesAfterV3 = h.getCounts().pokeCount;

    // Now mirror jumps to #206,292 -> disconnected_gap fail-closed with zero pack fetch
    servePack = PACK_292;
    await h.step({ type: "sync_requested", nowMs: 200 });
    await h.step({ type: "head_fetched", manifest: m292, nowMs: 200 });
    assert.equal(h.getState().state, "error");
    assert.equal(h.getState().error.kind, "vane");
    assert.equal(h.getState().error.code, "disconnected_gap");
    assert.equal(h.getState().tip.height, 147499n);
    assert.equal(h.getCounts().pokeCount, pokesAfterV3);

    // Explicit reset + sync succeeds cleanly to #206,292
    await h.step({ type: "reset" });
    assert.equal(h.getState().state, "idle");
    assert.equal(h.getState().tip, null);
    await h.step({ type: "sync_requested", nowMs: 300 });
    await h.step({ type: "head_fetched", manifest: m292, nowMs: 300 });
    assert.equal(h.getState().state, "verified");
    assert.equal(h.getState().tip.height, 206292n);
  } finally {
    h.destroy();
  }
});

test("overlapping multi-block tail catch-up (#206,291 -> #206,291..=#206,293) fetches tail and verifies #206,293 (TC-14)", async () => {
  const m291 = await buildManifest({
    firstHeight: 206291,
    lastHeight: 206291,
    aipowCount: 1,
    zkpowCount: 0,
    tipBlockId: ID_206291,
    tailBytes: PACK_291,
    latestBytes: PACK_291,
  });
  const mTail3 = await buildManifest({
    firstHeight: 206291,
    lastHeight: 206293,
    aipowCount: 2,
    zkpowCount: 1,
    tipBlockId: ID_206293,
    tailBytes: PACK_3,
    latestBytes: PACK_291, // unused on tail fetch
  });

  const fetchedPaths = [];
  const h = createHarness({
    fetchImpl: async (url) => {
      const p = new URL(url).pathname.slice(1);
      fetchedPaths.push(p);
      if (p === m291.tail.path) {
        return new Response(PACK_291, { status: 200 });
      }
      if (p === mTail3.tail.path) {
        return new Response(PACK_3, { status: 200 });
      }
      return new Response("not found", { status: 404 });
    },
  });
  try {
    await h.boot();
    await h.step({ type: "sync_requested", nowMs: 100 });
    await h.step({ type: "head_fetched", manifest: m291, nowMs: 100 });
    assert.equal(h.getState().tip.height, 206291n);

    await h.step({ type: "sync_requested", nowMs: 200 });
    await h.step({ type: "head_fetched", manifest: mTail3, nowMs: 200 });
    assert.equal(h.getState().state, "verified");
    assert.equal(h.getState().tip.height, 206293n);
    assert.equal(h.getState().tip.blockId, ID_206293);
    assert.equal(h.getState().tip.verifiedHeaderCount, 3);
    assert.equal(h.getState().progress, null);
    assert.equal(fetchedPaths.at(-1), mTail3.tail.path);
  } finally {
    h.destroy();
  }
});

test("verify_progress emits bounded progress for matching requestId, ignores stale/invalid events, and clears on completion (TC-13)", async () => {
  const mTail3 = await buildManifest({
    firstHeight: 206291,
    lastHeight: 206293,
    aipowCount: 2,
    zkpowCount: 1,
    tipBlockId: ID_206293,
    tailBytes: PACK_3,
    latestBytes: PACK_291,
  });

  let state = initSyncState(MIRROR);
  ({ state } = reduce(state, {
    type: "boot_loaded",
    tip: null,
    restoredFromOpfs: false,
    storage: "memory",
  }));
  ({ state } = reduce(state, { type: "sync_requested", nowMs: 100 }));
  ({ state } = reduce(state, { type: "head_fetched", manifest: mTail3, nowMs: 100 }));
  ({ state } = reduce(state, { type: "pack_fetched", kind: "tail", bytes: PACK_3 }));
  const reqId = state.pending.requestId;
  assert.equal(state.progress, null);

  // Stale requestId is a strict no-op.
  const stale = reduce(state, {
    type: "verify_progress",
    requestId: reqId + 99,
    completed: 1,
    total: 3,
  });
  assert.equal(stale.cards.length, 0);
  assert.equal(stale.state.progress, null);

  // Out-of-range completed > total is a strict no-op.
  const invalid = reduce(state, {
    type: "verify_progress",
    requestId: reqId,
    completed: 4,
    total: 3,
  });
  assert.equal(invalid.cards.length, 0);
  assert.equal(invalid.state.progress, null);

  // Valid progress emits status with frozen { completed, total } and per-block states.
  const sampleBlocks = [
    { height: 206291n, blockId: ID_206291, powKind: "aipow", state: "verified" },
    { height: 206292n, blockId: ID_206292, powKind: "zkpow", state: "verified" },
    { height: 206293n, blockId: ID_206293, powKind: "aipow", state: "proving" },
  ];
  const prog = reduce(state, {
    type: "verify_progress",
    requestId: reqId,
    completed: 2,
    total: 3,
    blocks: sampleBlocks,
  });
  assert.equal(prog.cards.length, 1);
  assert.equal(prog.cards[0].type, "emit_status");
  assert.deepEqual(prog.cards[0].status.progress, { completed: 2, total: 3 });
  assert.equal(prog.cards[0].status.blocks.length, 3);
  assert.equal(prog.cards[0].status.blocks[2].state, "proving");

  // Malformed blocks payload is ignored fail-closed.
  const badBlocks = reduce(state, {
    type: "verify_progress",
    requestId: reqId,
    completed: 1,
    total: 3,
    blocks: [{ height: 206291n, blockId: ID_206291, powKind: "aipow", state: "bogus" }],
  });
  assert.equal(badBlocks.cards.length, 0);

  // Pause clears progress and non-verified proving blocks immediately when tip is null.
  const paused = reduce(prog.state, { type: "pause" });
  assert.equal(paused.state.state, "paused");
  assert.equal(paused.state.progress, null);
  assert.equal(paused.state.blocks, null);

  // Pause after a multi-block verified tail preserves all verified blocks (does not shrink to 1).
  const verifiedTailState = Object.freeze({
    ...prog.state,
    state: "verified",
    progress: null,
    pending: null,
    tip: Object.freeze({
      height: 206293n,
      blockId: ID_206293,
      parent: ID_206292,
      powKind: "aipow",
      timestamp: 100n,
      epochCounter: 1n,
      accumulatedWorkHex: "0xff",
      verifiedHeaderCount: 3,
    }),
    blocks: Object.freeze([
      Object.freeze({ height: 206291n, blockId: ID_206291, powKind: "aipow", state: "verified" }),
      Object.freeze({ height: 206292n, blockId: ID_206292, powKind: "zkpow", state: "verified" }),
      Object.freeze({ height: 206293n, blockId: ID_206293, powKind: "aipow", state: "verified" }),
    ]),
  });
  const pausedAfterVerify = reduce(verifiedTailState, { type: "pause" });
  assert.equal(pausedAfterVerify.state.blocks.length, 3);
  assert.ok(pausedAfterVerify.state.blocks.every((b) => b.state === "verified"));
});
