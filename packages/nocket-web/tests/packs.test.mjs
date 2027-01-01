import assert from "node:assert/strict";
import test from "node:test";

import { createOpfsNks1Store, openNks1Store } from "../src/opfs.js";
import {
  assertVerifiedMatchesManifest,
  MAX_CHECKPOINT_ANCHOR_BYTES,
  MAX_CHECKPOINT_BYTES,
  MAX_HEAD_JSON_BYTES,
  moldCheckpointJson,
  moldKernelLimits,
  moldPackPlan,
  moldPokeOutcome,
  moldVerifiedTipJson,
  moldWasmCodeError,
  NKC1_MAGIC_BYTES,
  NKC1_PREFIX_KEY_BYTES,
  PackMoldError,
  parseCheckpointBytes,
  parseHeadManifest,
  parseMirrorOrigin,
  parsePackPath,
  parsePollConfig,
  parseSameOriginWorkerUrl,
  postGrpcWebUnary,
  readBoundedResponse,
  runFetchPack,
  sha256Hex,
} from "../src/packs.js";

const SAMPLE_LIMITS = moldKernelLimits(
  JSON.stringify({
    max_proof_pack_bytes: 4 * 1024 * 1024,
    max_headers_per_pack: 2048,
    max_save_bytes: 5 * 1024 * 1024,
    max_base58_len: 55,
    nks1_magic: "NKS1",
    default_required_k: 1,
    default_upstream_count: 1,
    verify_error_codes: ["zk_composition_mismatch", "zk_fri_verification_failed"],
    reducer_error_codes: [
      "disconnected_proof_pack",
      "payload_too_large",
      "header_conflict_with_verified_cache",
      "invalid_checkpoint",
      "checkpoint_already_pinned",
      "checkpoint_conflict",
    ],
    filter_epoch_size: 2048,
    max_filter_batch_bytes: 4 * 1024 * 1024,
    max_filters_per_batch: 2048,
    max_watchlist_len: 4096,
    max_rpc_reply_bytes: 4 * 1024 * 1024,
    max_grpc_web_trailers_bytes: 8192,
    max_grpc_web_response_bytes: 4 * 1024 * 1024 + 10 + 8192,
    max_grpc_web_request_bytes: 1024 * 1024 + 1024,
    max_concurrent_tx_rounds: 4,
    max_txs_per_block: 10000,
    max_upstreams: 32,
    ngf1_magic: "NGF1",
    filter_genesis_prev_hex: "0".repeat(64),
    rpc_path_get_block_details: "/nockchain.public.v2.NockchainBlockService/GetBlockDetails",
    rpc_path_get_transaction_details:
      "/nockchain.public.v2.NockchainBlockService/GetTransactionDetails",
    rpc_path_wallet_get_balance: "/nockchain.public.v2.NockchainService/WalletGetBalance",
    rpc_path_wallet_send_transaction:
      "/nockchain.public.v2.NockchainService/WalletSendTransaction",
    rpc_path_transaction_accepted: "/nockchain.public.v2.NockchainService/TransactionAccepted",
    scanner_error_codes: ["block_id_mismatch", "divergence", "unsupported_legacy_pubkey"],
    nkc1_magic: "NKC1",
    max_checkpoint_anchor_bytes: MAX_CHECKPOINT_ANCHOR_BYTES,
    max_checkpoint_bytes: MAX_CHECKPOINT_BYTES,
    checkpoint_error_codes: [
      "bad_magic",
      "unsupported_proof_kind",
      "discontinuous_range",
      "block_id_mismatch",
    ],
    save_error_codes: [
      "anchor_too_large",
      "checkpoint_downgrade",
      "checkpoint_mismatch",
      "verify_failed",
    ],
    anchor_too_large_save_code: "anchor_too_large",
    tamper_reducer_error_codes: [
      "header_conflict_with_verified_cache",
      "checkpoint_conflict",
    ],
    max_raw_tx_bytes: 1024 * 1024,
    max_page_token_bytes: 1024,
    max_notes_per_page: 2000,
    max_wallet_balance_pages: 64,
    max_wallet_balance_notes: 20000,
    max_wallet_height_skew: 64,
    default_max_height_skew: 2,
    wallet_rpc_error_codes: [
      "divergence",
      "height_skew",
      "propagation_skew",
      "quorum_not_met",
      "incomparable_pagination",
      "snapshot_cursor_mismatch",
    ],
  })
);

function assertMoldCode(fn, expectedCode) {
  assert.throws(fn, (err) => {
    assert.ok(err instanceof PackMoldError, `expected PackMoldError, got ${err}`);
    assert.equal(err.code, expectedCode);
    return true;
  });
}

async function assertRejectsMoldCode(promise, expectedCode) {
  await assert.rejects(promise, (err) => {
    assert.ok(err instanceof PackMoldError, `expected PackMoldError, got ${err}`);
    assert.equal(err.code, expectedCode);
    return true;
  });
}

function makeValidManifestObject() {
  return {
    schema_version: 1,
    network: "mainnet",
    updated_at_unix_s: 1798300000,
    tail: {
      path: "packs/v1/tails/206291-206293-0123456789abcdef.npk1",
      first_height: 206291,
      last_height: 206293,
      count: 3,
      aipow_count: 2,
      zkpow_count: 1,
      tip_block_id: "62pkTGeAai3vL27vmER1DQF1w2JBNqneUrCnk7ddH1eN5XpsWDzhMz9",
      byte_len: 410645,
      sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    },
    latest_block: {
      path: "packs/v1/blocks/206293-fedcba9876543210.npk1",
      byte_len: 147280,
      sha256: "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
    },
  };
}

test("parseMirrorOrigin enforces HTTPS or loopback HTTP and rejects whitespace/query/fragment/path", () => {
  assert.equal(parseMirrorOrigin("https://snapshots.nockanalytics.com"), "https://snapshots.nockanalytics.com");
  assert.equal(parseMirrorOrigin("https://snapshots.nockanalytics.com/"), "https://snapshots.nockanalytics.com");
  assert.equal(parseMirrorOrigin("http://127.0.0.1:8080"), "http://127.0.0.1:8080");
  assert.equal(parseMirrorOrigin("http://[::1]:8080"), "http://[::1]:8080");

  for (const bad of [
    "",
    " https://snapshots.nockanalytics.com",
    "https://snapshots.nockanalytics.com ",
    "http://snapshots.nockanalytics.com",
    "http://localhost:8080",
    "https://snapshots.nockanalytics.com/packs/v1",
    "https://snapshots.nockanalytics.com?",
    "https://snapshots.nockanalytics.com#",
    "https://user:pass@snapshots.nockanalytics.com",
    "javascript:alert(1)",
  ]) {
    assertMoldCode(() => parseMirrorOrigin(bad), "invalid_mirror_origin");
  }
});

test("parseSameOriginWorkerUrl blocks cross-origin and blob:/data:/javascript: URLs", () => {
  const base = "https://nockanalytics.com/node";
  assert.equal(
    parseSameOriginWorkerUrl("/nocket/worker.js", base),
    "https://nockanalytics.com/nocket/worker.js"
  );
  assert.equal(
    parseSameOriginWorkerUrl("https://nockanalytics.com/nocket/worker.js", base),
    "https://nockanalytics.com/nocket/worker.js"
  );
  for (const bad of [
    "https://evil.example/worker.js",
    "http://nockanalytics.com/nocket/worker.js",
    "https://user:pass@nockanalytics.com/nocket/worker.js",
    "blob:https://nockanalytics.com/1234-5678",
    "data:text/javascript,alert(1)",
    "javascript:void(0)",
    " /nocket/worker.js",
    "/nocket/\\worker.js",
    "/nocket/\tworker.js",
    "chrome-extension://abcdefghijklmnopabcdefghijklmnop/worker.js",
  ]) {
    assertMoldCode(() => parseSameOriginWorkerUrl(bad, base), "invalid_worker_url");
  }

  // Chrome MV3 chrome-extension: strict same-ID enforcement (`SEC-04`).
  const extBase = "chrome-extension://abcdefghijklmnopabcdefghijklmnop/offscreen.html";
  assert.equal(
    parseSameOriginWorkerUrl("/nocket/worker.js", extBase),
    "chrome-extension://abcdefghijklmnopabcdefghijklmnop/nocket/worker.js"
  );
  assert.equal(
    parseSameOriginWorkerUrl(
      "chrome-extension://abcdefghijklmnopabcdefghijklmnop/nocket/worker.js",
      extBase
    ),
    "chrome-extension://abcdefghijklmnopabcdefghijklmnop/nocket/worker.js"
  );
  for (const badExt of [
    "chrome-extension://bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/nocket/worker.js",
    "chrome-extension://zzzz/nocket/worker.js",
    "chrome-extension://abcdefghijklmnopabcdefghijklmnop",
    "chrome-extension://abcdefghijklmnopabcdefghijklmnop/",
    "chrome-extension://abcdefghijklmnopabcdefghijklmnop:8080/worker.js",
    "chrome-extension://user:pass@abcdefghijklmnopabcdefghijklmnop/worker.js",
    "\\\\evil.com/worker.js",
    "/a\tb/worker.js",
    "https://nockanalytics.com/nocket/worker.js",
    "blob:chrome-extension://abcdefghijklmnopabcdefghijklmnop/1234",
  ]) {
    assertMoldCode(() => parseSameOriginWorkerUrl(badExt, extBase), "invalid_worker_url");
  }
  assertMoldCode(
    () =>
      parseSameOriginWorkerUrl(
        "chrome-extension://abcdefghijklmnopabcdefghijklmnop/worker.js",
        "chrome-extension://abcdefghijklmnopabcdefghijklmnop:9000/offscreen.html"
      ),
    "invalid_worker_url"
  );
});

test("postGrpcWebUnary validates origin, path, timeout, pre-abort, and cancels bodies on early reject", async () => {
  const reqBytes = new Uint8Array([0x00, 0x00, 0x00, 0x00, 0x02, 0x08, 0x00]);
  const allowed = new Set([SAMPLE_LIMITS.rpcPathWalletGetBalance]);

  await assertRejectsMoldCode(
    postGrpcWebUnary(
      async () => {
        throw new Error("must not call fetch");
      },
      "http://evil.example",
      SAMPLE_LIMITS.rpcPathWalletGetBalance,
      reqBytes,
      SAMPLE_LIMITS,
      allowed
    ),
    "invalid_mirror_origin"
  );

  await assertRejectsMoldCode(
    postGrpcWebUnary(
      async () => {
        throw new Error("must not call fetch");
      },
      "https://rpc.example",
      "/nockchain.public.v2.NockchainService/WalletGetBalance?foo=1",
      reqBytes,
      SAMPLE_LIMITS,
      new Set(["/nockchain.public.v2.NockchainService/WalletGetBalance?foo=1"])
    ),
    "disallowed_rpc_path"
  );

  const preAborted = new AbortController();
  preAborted.abort("cancel");
  let fetchCount = 0;
  await assertRejectsMoldCode(
    postGrpcWebUnary(
      async () => {
        fetchCount += 1;
        return new Response(new Uint8Array(5), { status: 200 });
      },
      "https://rpc.example",
      SAMPLE_LIMITS.rpcPathWalletGetBalance,
      reqBytes,
      SAMPLE_LIMITS,
      allowed,
      { signal: preAborted.signal }
    ),
    "aborted"
  );
  assert.equal(fetchCount, 0);

  for (const badTimeout of [0, -1, Infinity, 2_147_483_648, 10.5]) {
    await assertRejectsMoldCode(
      postGrpcWebUnary(
        async () => new Response(new Uint8Array(5), { status: 200 }),
        "https://rpc.example",
        SAMPLE_LIMITS.rpcPathWalletGetBalance,
        reqBytes,
        SAMPLE_LIMITS,
        allowed,
        { timeoutMs: badTimeout }
      ),
      "invalid_timeout"
    );
  }

  for (const [respInit, expectedCode] of [
    [{ status: 500, headers: { "content-type": "application/grpc-web+proto" } }, "http_status"],
    [{ status: 200, headers: { "content-type": "application/json" } }, "invalid_content_type"],
    [
      {
        status: 200,
        headers: { "content-type": "application/grpc-web+proto", "grpc-status": "14" },
      },
      "grpc_status_error",
    ],
  ]) {
    let canceled = false;
    const fakeResponse = {
      status: respInit.status,
      type: "cors",
      headers: new Headers(respInit.headers),
      body: {
        async cancel() {
          canceled = true;
        },
      },
    };
    await assertRejectsMoldCode(
      postGrpcWebUnary(
        async () => fakeResponse,
        "https://rpc.example",
        SAMPLE_LIMITS.rpcPathWalletGetBalance,
        reqBytes,
        SAMPLE_LIMITS,
        allowed
      ),
      expectedCode
    );
    assert.equal(canceled, true, `expected body.cancel() for ${expectedCode}`);
  }
});

test("parsePollConfig enforces closed union without clamping or sentinel 0", () => {
  assert.deepEqual(parsePollConfig({ kind: "off" }), { kind: "off" });
  assert.deepEqual(parsePollConfig({ kind: "interval", ms: 5_000 }), { kind: "interval", ms: 5_000 });
  assert.deepEqual(parsePollConfig({ kind: "interval", ms: 300_000 }), { kind: "interval", ms: 300_000 });

  for (const bad of [
    null,
    {},
    { kind: "off", ms: 5_000 },
    { kind: "interval", ms: 0 },
    { kind: "interval", ms: 4_999 },
    { kind: "interval", ms: 300_001 },
    { kind: "interval", ms: 10_000.5 },
    { kind: "interval", ms: 10_000, extra: true },
  ]) {
    assertMoldCode(() => parsePollConfig(bad), "invalid_poll_config");
  }
});

test("parsePackPath enforces docs/packs-v1.md §3 total mold with bigint heights", () => {
  const tail = parsePackPath("packs/v1/tails/0-18446744073709551615-0123456789abcdef.npk1");
  assert.deepEqual(tail, {
    kind: "tail",
    firstHeight: 0n,
    lastHeight: 18446744073709551615n,
    sha256Prefix: "0123456789abcdef",
    path: "packs/v1/tails/0-18446744073709551615-0123456789abcdef.npk1",
  });

  const block = parsePackPath("packs/v1/blocks/206293-fedcba9876543210.npk1");
  assert.deepEqual(block, {
    kind: "block",
    height: 206293n,
    sha256Prefix: "fedcba9876543210",
    path: "packs/v1/blocks/206293-fedcba9876543210.npk1",
  });

  for (const bad of [
    "packs/v1/tails/206294-206293-0123456789abcdef.npk1", // first > last
    "packs/v1/tails/01-2-0123456789abcdef.npk1", // leading zero
    "packs/v1/tails/1-18446744073709551616-0123456789abcdef.npk1", // u64 overflow
    "packs/v1/blocks/206293-FEDCBA9876543210.npk1", // uppercase hex
    "packs/v1/blocks/206293-fedcba987654321.npk1", // 15 hex chars
    "/packs/v1/blocks/206293-fedcba9876543210.npk1", // leading slash
    "packs/v1/blocks/../206293-fedcba9876543210.npk1", // traversal
    "packs/v1//blocks/206293-fedcba9876543210.npk1", // double slash
    "packs/v1\\blocks\\206293-fedcba9876543210.npk1", // backslash
    "packs/v1/blocks/206293-fedcba9876543210.npk1?x=1", // query
    "packs/v1/blocks/206293-fedcba9876543210.npk1#x", // fragment
    "packs/v1/blocks/%2e%2e-fedcba9876543210.npk1", // percent encoding
    "https://evil.example/packs/v1/blocks/206293-fedcba9876543210.npk1",
  ]) {
    assertMoldCode(() => parsePackPath(bad), "invalid_pack_path");
  }
});

test("parseHeadManifest validates strict own-keys, bigint heights, bounds, and cross-field parity", () => {
  const validObj = makeValidManifestObject();
  const validBytes = new TextEncoder().encode(JSON.stringify(validObj));
  const manifest = parseHeadManifest(validBytes, SAMPLE_LIMITS);
  assert.equal(manifest.tail.firstHeight, 206291n);
  assert.equal(manifest.tail.lastHeight, 206293n);
  assert.equal(manifest.latestBlock.height, 206293n);

  // Oversized head.json (> 16 KiB)
  assertMoldCode(
    () => parseHeadManifest(new Uint8Array(MAX_HEAD_JSON_BYTES + 1), SAMPLE_LIMITS),
    "invalid_head_manifest"
  );

  // Prototype-pollution / extra keys rejected
  const protoJson = `{"__proto__":{"polluted":true},${JSON.stringify(validObj).slice(1)}`;
  assertMoldCode(
    () => parseHeadManifest(new TextEncoder().encode(protoJson), SAMPLE_LIMITS),
    "invalid_head_manifest"
  );

  const mutations = [
    (o) => { o.schema_version = 2; },
    (o) => { o.network = "testnet"; },
    (o) => { o.extra = 1; },
    (o) => { o.tail.count = 4; },
    (o) => { o.tail.aipow_count = 3; },
    (o) => { o.tail.byte_len = SAMPLE_LIMITS.maxProofPackBytes + 1; },
    (o) => { o.tail.sha256 = "f".repeat(64); }, // prefix mismatch
    (o) => { o.tail.tip_block_id = "1".repeat(56); }, // > maxBase58Len (55)
    (o) => { o.latest_block.path = "packs/v1/blocks/206292-fedcba9876543210.npk1"; }, // height != tail.last_height
  ];
  for (const mutate of mutations) {
    const copy = structuredClone(validObj);
    mutate(copy);
    assertMoldCode(
      () => parseHeadManifest(new TextEncoder().encode(JSON.stringify(copy)), SAMPLE_LIMITS),
      "invalid_head_manifest"
    );
  }
});

test("readBoundedResponse is total on redirects, null body, Content-Length, and streaming byte cap", async () => {
  // 1. opaqueredirect & 302 -> redirect_forbidden
  await assertRejectsMoldCode(
    readBoundedResponse({ type: "opaqueredirect", status: 0, headers: new Headers(), body: null }, 1024),
    "redirect_forbidden"
  );
  await assertRejectsMoldCode(
    readBoundedResponse({ type: "basic", status: 302, headers: new Headers(), body: null }, 1024),
    "redirect_forbidden"
  );

  // 2. Non-200 -> http_status
  await assertRejectsMoldCode(
    readBoundedResponse(new Response("err", { status: 503 }), 1024),
    "http_status"
  );

  // 3. body === null: Content-Length "0" -> empty Uint8Array; missing/non-zero -> http_status (TC-15)
  const empty = await readBoundedResponse(
    { type: "basic", status: 200, headers: new Headers({ "content-length": "0" }), body: null },
    1024
  );
  assert.equal(empty.byteLength, 0);
  await assertRejectsMoldCode(
    readBoundedResponse({ type: "basic", status: 200, headers: new Headers(), body: null }, 1024),
    "http_status"
  );
  await assertRejectsMoldCode(
    readBoundedResponse(
      { type: "basic", status: 200, headers: new Headers({ "content-length": "10" }), body: null },
      1024
    ),
    "http_status"
  );

  // 4. Oversized Content-Length header pre-check
  await assertRejectsMoldCode(
    readBoundedResponse(
      { type: "basic", status: 200, headers: new Headers({ "content-length": "2048" }), body: null },
      1024
    ),
    "response_too_large"
  );

  // 5. Streaming decompressed body exceeding maxBytes with omitted Content-Length
  const stream = new ReadableStream({
    start(controller) {
      controller.enqueue(new Uint8Array(600));
      controller.enqueue(new Uint8Array(600));
      controller.close();
    },
  });
  await assertRejectsMoldCode(
    readBoundedResponse(new Response(stream, { status: 200 }), 1024),
    "response_too_large"
  );
});

test("runFetchPack enforces exact byte_len and SHA-256 before returning bytes", async () => {
  const payload = new Uint8Array([1, 2, 3, 4, 5]);
  const goodSha = await sha256Hex(payload);
  const card = {
    type: "fetch_pack",
    kind: "latest_block",
    path: `packs/v1/blocks/206292-${goodSha.slice(0, 16)}.npk1`,
    expectedByteLen: payload.byteLength,
    expectedSha256: goodSha,
  };

  const goodBytes = await runFetchPack(
    async () => new Response(payload, { status: 200 }),
    "http://127.0.0.1:8080",
    card,
    SAMPLE_LIMITS
  );
  assert.deepEqual(goodBytes, payload);

  // Wrong byte_len -> pack_integrity_mismatch
  await assertRejectsMoldCode(
    runFetchPack(
      async () => new Response(new Uint8Array([1, 2, 3]), { status: 200 }),
      "http://127.0.0.1:8080",
      card,
      SAMPLE_LIMITS
    ),
    "pack_integrity_mismatch"
  );

  // Same length, 1-bit flipped -> pack_integrity_mismatch
  const flipped = new Uint8Array(payload);
  flipped[0] ^= 0x01;
  await assertRejectsMoldCode(
    runFetchPack(
      async () => new Response(flipped, { status: 200 }),
      "http://127.0.0.1:8080",
      card,
      SAMPLE_LIMITS
    ),
    "pack_integrity_mismatch"
  );
});

test("moldVerifiedTipJson, moldPokeOutcome, and assertVerifiedMatchesManifest use unified bigint noun", () => {
  const tipJson = JSON.stringify({
    height: 206293,
    block_id: "62pkTGeAai3vL27vmER1DQF1w2JBNqneUrCnk7ddH1eN5XpsWDzhMz9",
    parent: "7jHmxzZXqSuqZjNJcKDAH1vAYVvt17UJ1XkSENj28zDwyYRA1eyDLXj",
    pow_kind: "aipow",
    timestamp: "9223372093658978871",
    epoch_counter: "661",
    accumulated_work_hex: "0x3d9c375be72e1f01a",
    verified_header_count: 3,
  });
  const tip = moldVerifiedTipJson(tipJson, SAMPLE_LIMITS);
  assert.equal(tip.height, 206293n);
  assert.equal(tip.timestamp, 9223372093658978871n);
  assert.equal(tip.epochCounter, 661n);

  const knownReject = moldPokeOutcome(
    JSON.stringify({ tag: "rejected", request_id: 7, code: "zk_composition_mismatch" }),
    SAMPLE_LIMITS
  );
  assert.deepEqual(knownReject.error, { kind: "kernel_verify", code: "zk_composition_mismatch" });

  const unknownReject = moldPokeOutcome(
    JSON.stringify({ tag: "rejected", request_id: 8, code: "future_unknown_code" }),
    SAMPLE_LIMITS
  );
  assert.deepEqual(unknownReject.error, {
    kind: "unrecognized_kernel_code",
    rawCode: "future_unknown_code",
  });

  const manifest = parseHeadManifest(
    new TextEncoder().encode(JSON.stringify(makeValidManifestObject())),
    SAMPLE_LIMITS
  );
  const okOutcome = {
    tag: "verified",
    requestId: 1,
    firstHeight: 206291n,
    lastHeight: 206293n,
    tip,
  };
  assertVerifiedMatchesManifest(okOutcome, manifest, "tail");
  assertMoldCode(
    () =>
      assertVerifiedMatchesManifest(
        { ...okOutcome, tip: { ...tip, blockId: "9vKX1PJTgBe1fpfiCdCrr7om1GCYomqccFcv4mqqiEFLoXzmmCaDC5D" } },
        manifest,
        "tail"
      ),
    "manifest_tip_mismatch"
  );
});

test("OPFS adapter enforces NKS1 magic, pre-read size cap, and degrades explicitly when SyncAccessHandle missing", async () => {
  // Missing createSyncAccessHandle -> explicit memory mode (TC-05)
  const memStore = await openNks1Store(SAMPLE_LIMITS, {
    async getDirectory() {
      return {
        async getDirectoryHandle() {
          return {
            async getFileHandle() {
              return { createWritable: async () => ({}) }; // no createSyncAccessHandle!
            },
          };
        },
      };
    },
  });
  assert.equal(memStore.mode, "memory");

  // Non-NKS1 JSON bytes refused with opfs_invalid_magic (TC-10)
  await assertRejectsMoldCode(
    memStore.save(new TextEncoder().encode('{"tip":206293}')),
    "opfs_invalid_magic"
  );

  // Pre-read size cap in OPFS load (SEC-04 / TC-10): never calls handle.read when size > maxSaveBytes
  let readCalled = false;
  let closed = false;
  const fakeDir = {
    async getFileHandle() {
      return {
        async createSyncAccessHandle() {
          return {
            getSize: () => SAMPLE_LIMITS.maxSaveBytes + 1,
            read: () => {
              readCalled = true;
              return 0;
            },
            close: () => {
              closed = true;
            },
          };
        },
      };
    },
  };
  const opfsStore = createOpfsNks1Store(fakeDir, SAMPLE_LIMITS);
  await assertRejectsMoldCode(opfsStore.load(), "opfs_too_large");
  assert.equal(readCalled, false);
  assert.equal(closed, true);
});

test("moldPackPlan validates exact schema, consecutive heights, and verify_from_index bounds", () => {
  const valid = {
    first_height: 206291,
    last_height: 206292,
    verify_from_index: 1,
    entries: [
      {
        height: 206291,
        block_id: "9vKX1PJTgBe1fpfiCdCrr7om1GCYomqccFcv4mqqiEFLoXzmmCaDC5D",
        parent: "7jHmxzZXqSuqZjNJcKDAH1vAYVvt17UJ1XkSENj28zDwyYRA1eyDLXj",
        pow_kind: "aipow",
      },
      {
        height: 206292,
        block_id: "62pkTGeAai3vL27vmER1DQF1w2JBNqneUrCnk7ddH1eN5XpsWDzhMz9",
        parent: "9vKX1PJTgBe1fpfiCdCrr7om1GCYomqccFcv4mqqiEFLoXzmmCaDC5D",
        pow_kind: "zkpow",
      },
    ],
  };
  const molded = moldPackPlan(JSON.stringify(valid), SAMPLE_LIMITS);
  assert.equal(molded.firstHeight, 206291n);
  assert.equal(molded.lastHeight, 206292n);
  assert.equal(molded.verifyFromIndex, 1);
  assert.equal(molded.entries.length, 2);
  assert.equal(molded.entries[0].height, 206291n);
  assert.equal(molded.entries[1].powKind, "zkpow");

  // Out-of-bounds verify_from_index fails closed.
  assertMoldCode(
    () => moldPackPlan(JSON.stringify({ ...valid, verify_from_index: 2 }), SAMPLE_LIMITS),
    "invalid_wasm_json"
  );
  // Non-consecutive heights fail closed.
  assertMoldCode(
    () =>
      moldPackPlan(
        JSON.stringify({
          ...valid,
          last_height: 206293,
          entries: [valid.entries[0], { ...valid.entries[1], height: 206293 }],
        }),
        SAMPLE_LIMITS
      ),
    "invalid_wasm_json"
  );
  // Empty entries fail closed.
  assertMoldCode(
    () => moldPackPlan(JSON.stringify({ ...valid, entries: [] }), SAMPLE_LIMITS),
    "invalid_wasm_json"
  );
});

test("parseCheckpointBytes, moldCheckpointJson, moldWasmCodeError, isTamper, and scoped OPFS fail closed", async () => {
  assert.equal(NKC1_PREFIX_KEY_BYTES, 265);

  // parseCheckpointBytes: defensive copy, magic, min/max bounds.
  const validRaw = new Uint8Array([...NKC1_MAGIC_BYTES, 0x01, 0x00]);
  const copy = parseCheckpointBytes(validRaw);
  assert.deepEqual(copy, validRaw);
  validRaw[4] = 0xff;
  assert.equal(copy[4], 0x01, "parseCheckpointBytes must return an independent defensive copy");

  assertMoldCode(() => parseCheckpointBytes("NKC1"), "invalid_checkpoint");
  assertMoldCode(() => parseCheckpointBytes(new Uint8Array([0x4e, 0x4b, 0x43])), "invalid_checkpoint");
  assertMoldCode(() => parseCheckpointBytes(new Uint8Array([0x4e, 0x4b, 0x53, 0x31])), "invalid_checkpoint");
  const tooLarge = new Uint8Array(MAX_CHECKPOINT_BYTES + 1);
  tooLarge.set(NKC1_MAGIC_BYTES, 0);
  assertMoldCode(() => parseCheckpointBytes(tooLarge), "invalid_checkpoint");

  // moldCheckpointJson: valid Pinned, filter_anchor, StarkV1, and strict refusal matrix.
  assert.equal(moldCheckpointJson(undefined, SAMPLE_LIMITS), null);
  assert.equal(moldCheckpointJson(null, SAMPLE_LIMITS), null);
  assertMoldCode(() => moldCheckpointJson(123, SAMPLE_LIMITS), "invalid_wasm_json");

  const baseCp = {
    schema_version: 1,
    network: "mainnet",
    checkpoint_id: "a".repeat(64),
    height: "206292",
    block_id: "62pkTGeAai3vL27vmER1DQF1w2JBNqneUrCnk7ddH1eN5XpsWDzhMz9",
    parent: "7jHmxzZXqSuqZjNJcKDAH1vAYVvt17UJ1XkSENj28zDwyYRA1eyDLXj",
    timestamp: "9223372093658978871",
    epoch_counter: "661",
    target_hex: "0xff",
    accumulated_work_hex: "0x3d9c375be72e1f01a",
    filter_anchor: {
      first_height: "204800",
      filter_header: "b".repeat(64),
    },
    proof: { tag: "pinned" },
  };
  const molded = moldCheckpointJson(JSON.stringify(baseCp), SAMPLE_LIMITS);
  assert.equal(molded.height, 206292n);
  assert.equal(molded.filterAnchor.firstHeight, 204800n);
  assert.equal(molded.proof.tag, "pinned");

  const starkMolded = moldCheckpointJson(
    JSON.stringify({
      ...baseCp,
      filter_anchor: null,
      proof: { tag: "stark_v1", byte_len: 16, digest: "c".repeat(64) },
    }),
    SAMPLE_LIMITS
  );
  assert.equal(starkMolded.filterAnchor, null);
  assert.deepEqual(starkMolded.proof, { tag: "stark_v1", byteLen: 16, digest: "c".repeat(64) });

  const badMutations = [
    (o) => { o.extra = true; },
    (o) => { delete o.checkpoint_id; },
    (o) => { o.network = "testnet"; },
    (o) => { o.target_hex = "0x0"; },
    (o) => { o.accumulated_work_hex = "0x0"; },
    (o) => { o.parent = o.block_id; },
    (o) => { o.filter_anchor.first_height = "204801"; }, // unaligned
    (o) => { o.filter_anchor.first_height = "206848"; }, // > height
    (o) => { o.filter_anchor.filter_header = "0".repeat(64); }, // genesis prev
    (o) => { o.proof = { tag: "unknown" }; },
    (o) => { o.proof = { tag: "stark_v1", byte_len: 524289, digest: "c".repeat(64) }; },
  ];
  for (const mutate of badMutations) {
    const copyObj = structuredClone(baseCp);
    mutate(copyObj);
    assertMoldCode(
      () => moldCheckpointJson(JSON.stringify(copyObj), SAMPLE_LIMITS),
      "invalid_wasm_json"
    );
  }

  // moldPokeOutcome tags isTamper strictly from limits.tamperReducerErrorCodes.
  const tamperOut = moldPokeOutcome(
    JSON.stringify({ tag: "event_rejected", request_id: 1, code: "checkpoint_conflict" }),
    SAMPLE_LIMITS
  );
  assert.equal(tamperOut.error.isTamper, true);
  const nonTamperOut = moldPokeOutcome(
    JSON.stringify({ tag: "event_rejected", request_id: 2, code: "disconnected_proof_pack" }),
    SAMPLE_LIMITS
  );
  assert.equal(nonTamperOut.error.isTamper, false);

  // moldWasmCodeError projects recognized and unrecognized codes cleanly.
  assert.deepEqual(
    moldWasmCodeError('{"code":"unsupported_proof_kind"}', SAMPLE_LIMITS, "invalid_checkpoint"),
    { kind: "vane", code: "unsupported_proof_kind", detail: "unsupported_proof_kind" }
  );
  assert.deepEqual(
    moldWasmCodeError('{"code":"anchor_too_large"}', SAMPLE_LIMITS, "opfs_too_large"),
    { kind: "vane", code: "anchor_too_large", detail: "anchor_too_large" }
  );
  assert.deepEqual(
    moldWasmCodeError('{"code":"unknown_future_code"}', SAMPLE_LIMITS, "invalid_checkpoint"),
    { kind: "unrecognized_kernel_code", rawCode: "unknown_future_code" }
  );

  // Scoped OPFS file name uses state-<checkpointId>.nks1 and rejects traversal/non-hex IDs.
  const seenFileNames = [];
  const dirStub = {
    async getFileHandle(name) {
      seenFileNames.push(name);
      const err = new Error("missing");
      err.name = "NotFoundError";
      throw err;
    },
  };
  const cpId = "d".repeat(64);
  const scopedStore = createOpfsNks1Store(dirStub, SAMPLE_LIMITS, cpId);
  assert.equal(await scopedStore.load(), null);
  assert.deepEqual(seenFileNames, [`state-${cpId}.nks1`]);
  assertMoldCode(() => createOpfsNks1Store(dirStub, SAMPLE_LIMITS, "../evil"), "invalid_checkpoint");
  await assertRejectsMoldCode(openNks1Store(SAMPLE_LIMITS, undefined, "ZZZ"), "invalid_checkpoint");
});

test("moldKernelLimits validates wallet RPC paths, skew ordering, and wallet_rpc_error_codes", () => {
  const baseLimitsObj = {
    max_proof_pack_bytes: 4 * 1024 * 1024,
    max_headers_per_pack: 2048,
    max_save_bytes: 5 * 1024 * 1024,
    max_base58_len: 55,
    nks1_magic: "NKS1",
    default_required_k: 1,
    default_upstream_count: 1,
    verify_error_codes: ["zk_composition_mismatch"],
    reducer_error_codes: ["header_conflict_with_verified_cache", "checkpoint_conflict"],
    filter_epoch_size: 2048,
    max_filter_batch_bytes: 4 * 1024 * 1024,
    max_filters_per_batch: 2048,
    max_watchlist_len: 4096,
    max_rpc_reply_bytes: 4 * 1024 * 1024,
    max_grpc_web_trailers_bytes: 8192,
    max_grpc_web_response_bytes: 4 * 1024 * 1024 + 10 + 8192,
    max_grpc_web_request_bytes: 1024 * 1024 + 1024,
    max_concurrent_tx_rounds: 4,
    max_txs_per_block: 10000,
    max_upstreams: 32,
    ngf1_magic: "NGF1",
    filter_genesis_prev_hex: "0".repeat(64),
    rpc_path_get_block_details: "/nockchain.public.v2.NockchainBlockService/GetBlockDetails",
    rpc_path_get_transaction_details:
      "/nockchain.public.v2.NockchainBlockService/GetTransactionDetails",
    rpc_path_wallet_get_balance: "/nockchain.public.v2.NockchainService/WalletGetBalance",
    rpc_path_wallet_send_transaction:
      "/nockchain.public.v2.NockchainService/WalletSendTransaction",
    rpc_path_transaction_accepted: "/nockchain.public.v2.NockchainService/TransactionAccepted",
    scanner_error_codes: ["divergence"],
    nkc1_magic: "NKC1",
    max_checkpoint_anchor_bytes: MAX_CHECKPOINT_ANCHOR_BYTES,
    max_checkpoint_bytes: MAX_CHECKPOINT_BYTES,
    checkpoint_error_codes: ["bad_magic"],
    save_error_codes: ["anchor_too_large"],
    anchor_too_large_save_code: "anchor_too_large",
    tamper_reducer_error_codes: [
      "header_conflict_with_verified_cache",
      "checkpoint_conflict",
    ],
    max_raw_tx_bytes: 1024 * 1024,
    max_page_token_bytes: 1024,
    max_notes_per_page: 2000,
    max_wallet_balance_pages: 64,
    max_wallet_balance_notes: 20000,
    max_wallet_height_skew: 64,
    default_max_height_skew: 2,
    wallet_rpc_error_codes: ["divergence", "incomparable_pagination"],
  };

  for (const mutate of [
    (o) => { o.default_max_height_skew = 65; }, // exceeds max_wallet_height_skew
    (o) => { o.rpc_path_wallet_get_balance = "nockchain.public.v2.NockchainService/WalletGetBalance"; },
    (o) => { o.rpc_path_wallet_send_transaction = "no-leading-slash"; },
    (o) => { o.rpc_path_transaction_accepted = ""; },
    (o) => { o.wallet_rpc_error_codes = []; },
  ]) {
    const copy = structuredClone(baseLimitsObj);
    mutate(copy);
    assertMoldCode(() => moldKernelLimits(JSON.stringify(copy)), "invalid_wasm_json");
  }
});
