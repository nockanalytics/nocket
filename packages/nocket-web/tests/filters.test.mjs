import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import test from "node:test";

import {
  callGrpcWebUnary,
  composeFilterStatus,
  filterCacheKey,
  isValidWatchInput,
  MAX_FILTER_HEAD_JSON_BYTES,
  MAX_FILTER_INDEX_JSON_BYTES,
  MAX_WATCH_INPUT_LEN,
  moldScannerError,
  moldScannerStatus,
  parseFilterConfig,
  parseFilterHeadManifest,
  parseFilterIndexManifest,
  parseFilterPath,
  runFetchFilterObject,
  runPrivateFilterScan,
} from "../src/filters.js";
import { createMemoryFilterCacheStore, openFilterCacheStore } from "../src/opfs.js";
import { moldKernelLimits, PackMoldError, readBoundedResponse } from "../src/packs.js";

const GENESIS_PREV = "0".repeat(64);
const END_H1 = "a".repeat(64);
const END_H2 = "b".repeat(64);
const SHA_A = "0123456789abcdef".repeat(4);
const SHA_B = "fedcba9876543210".repeat(4);
const SHA_IDX = "1122334455667788".repeat(4);
const TIP_BLOCK_ID = "62pkTGeAai3vL27vmER1DQF1w2JBNqneUrCnk7ddH1eN5XpsWDzhMz9";
const FUND_FIRST_NAME = "8TvVfU7sbFoY8qV53ffUdBag7Kcqw8LXjsnYgY71nQ1biWE6giRYzkn";

const SAMPLE_LIMITS = moldKernelLimits(
  JSON.stringify({
    max_proof_pack_bytes: 4 * 1024 * 1024,
    max_headers_per_pack: 2048,
    max_save_bytes: 5 * 1024 * 1024,
    max_base58_len: 55,
    nks1_magic: "NKS1",
    default_required_k: 1,
    default_upstream_count: 1,
    verify_error_codes: ["zk_composition_mismatch"],
    reducer_error_codes: [
      "disconnected_proof_pack",
      "payload_too_large",
      "header_conflict_with_verified_cache",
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
    filter_genesis_prev_hex: GENESIS_PREV,
    rpc_path_get_block_details: "/nockchain.public.v2.NockchainBlockService/GetBlockDetails",
    rpc_path_get_transaction_details:
      "/nockchain.public.v2.NockchainBlockService/GetTransactionDetails",
    rpc_path_wallet_get_balance: "/nockchain.public.v2.NockchainService/WalletGetBalance",
    rpc_path_wallet_send_transaction:
      "/nockchain.public.v2.NockchainService/WalletSendTransaction",
    rpc_path_transaction_accepted: "/nockchain.public.v2.NockchainService/TransactionAccepted",
    scanner_error_codes: [
      "block_id_mismatch",
      "divergence",
      "unsupported_legacy_pubkey",
      "first_height_changed",
    ],
    nkc1_magic: "NKC1",
    max_checkpoint_anchor_bytes: 256,
    max_checkpoint_bytes: 524553,
    checkpoint_error_codes: ["bad_magic", "unsupported_proof_kind"],
    save_error_codes: ["anchor_too_large", "checkpoint_downgrade", "checkpoint_mismatch"],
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

function sha256HexSync(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function makeHeadObj({ withIndex = true, withTail = true } = {}) {
  const index = withIndex
    ? {
        path: `filters/v1/index/204799-${SHA_IDX.slice(0, 16)}.json`,
        epoch_count: 1,
        first_height: 202752,
        last_height: 204799,
        end_filter_header: END_H1,
        byte_len: 512,
        sha256: SHA_IDX,
      }
    : null;
  const tail = withTail
    ? {
        path: `filters/v1/tails/${withIndex ? 204800 : 202752}-${withIndex ? 206292 : 202800}-${SHA_B.slice(0, 16)}.ngf1`,
        first_height: withIndex ? 204800 : 202752,
        last_height: withIndex ? 206292 : 202800,
        prev_filter_header: withIndex ? END_H1 : GENESIS_PREV,
        end_filter_header: END_H2,
        byte_len: 4096,
        sha256: SHA_B,
      }
    : null;
  return {
    schema_version: 1,
    network: "mainnet",
    epoch_size: 2048,
    first_height: 202752,
    updated_at_unix_s: 1798300000,
    tip_height: withTail ? tail.last_height : index.last_height,
    tip_block_id: TIP_BLOCK_ID,
    tip_filter_header: withTail ? tail.end_filter_header : index.end_filter_header,
    index,
    tail,
  };
}

test("parseFilterPath enforces 3-variant alignment, canonical u64, sha256_prefix, and filterCacheKey rules", () => {
  const ep = parseFilterPath("filters/v1/epochs/0-2047-0123456789abcdef.ngf1", SAMPLE_LIMITS);
  assert.deepEqual(ep, {
    kind: "epoch",
    firstHeight: 0n,
    lastHeight: 2047n,
    sha256Prefix: "0123456789abcdef",
    path: "filters/v1/epochs/0-2047-0123456789abcdef.ngf1",
  });
  assert.equal(filterCacheKey(ep), "epochs-0-2047-0123456789abcdef.ngf1");

  const maxAligned = 18446744073709549568n; // largest multiple of 2048 <= u64::MAX
  const maxEnd = 18446744073709551615n; // u64::MAX (maxAligned + 2047)
  const epMax = parseFilterPath(
    `filters/v1/epochs/${maxAligned}-${maxEnd}-0123456789abcdef.ngf1`,
    SAMPLE_LIMITS
  );
  assert.equal(epMax.lastHeight, maxEnd);

  const tail = parseFilterPath("filters/v1/tails/204800-206292-fedcba9876543210.ngf1", SAMPLE_LIMITS);
  assert.deepEqual(tail, {
    kind: "tail",
    firstHeight: 204800n,
    lastHeight: 206292n,
    sha256Prefix: "fedcba9876543210",
    path: "filters/v1/tails/204800-206292-fedcba9876543210.ngf1",
  });
  // filterCacheKey MUST refuse rolling tail paths.
  assertMoldCode(() => filterCacheKey(tail), "invalid_filter_path");

  const idx = parseFilterPath("filters/v1/index/204799-1122334455667788.json", SAMPLE_LIMITS);
  assert.deepEqual(idx, {
    kind: "index",
    lastEpochEnd: 204799n,
    sha256Prefix: "1122334455667788",
    path: "filters/v1/index/204799-1122334455667788.json",
  });
  assert.equal(filterCacheKey(idx), "index-204799-1122334455667788.json");

  for (const bad of [
    "filters/v1/epochs/1-2048-0123456789abcdef.ngf1", // unaligned start
    "filters/v1/epochs/0-2046-0123456789abcdef.ngf1", // short epoch
    "filters/v1/epochs/00-2047-0123456789abcdef.ngf1", // leading zero
    "filters/v1/epochs/0-2047-0123456789ABCDEF.ngf1", // uppercase hex
    "filters/v1/tails/204801-206292-fedcba9876543210.ngf1", // unaligned tail start
    "filters/v1/tails/204800-204799-fedcba9876543210.ngf1", // first > last
    "filters/v1/tails/204800-206848-fedcba9876543210.ngf1", // span > 2048
    "filters/v1/index/204800-1122334455667788.json", // not epoch_end
    "filters/v1/index/18446744073709551616-1122334455667788.json", // u64 overflow
    "/filters/v1/epochs/0-2047-0123456789abcdef.ngf1", // leading slash
    "filters/v1/epochs/../0-2047-0123456789abcdef.ngf1", // traversal
    "filters/v1/epochs/0-2047-0123456789abcdef.ngf1?x=1", // query
  ]) {
    assertMoldCode(() => parseFilterPath(bad, SAMPLE_LIMITS), "invalid_filter_path");
  }
});

test("parseFilterHeadManifest and parseFilterIndexManifest enforce continuity, bounds, and sha256_prefix", () => {
  for (const opts of [
    { withIndex: true, withTail: true },
    { withIndex: true, withTail: false },
    { withIndex: false, withTail: true },
  ]) {
    const raw = makeHeadObj(opts);
    const parsed = parseFilterHeadManifest(
      new TextEncoder().encode(JSON.stringify(raw)),
      SAMPLE_LIMITS
    );
    assert.equal(parsed.firstHeight, 202752n);
    assert.equal(typeof parsed.tipHeight, "bigint");
  }

  // Both index and tail null refused.
  const bothNull = makeHeadObj({ withIndex: false, withTail: true });
  bothNull.tail = null;
  assertMoldCode(
    () =>
      parseFilterHeadManifest(new TextEncoder().encode(JSON.stringify(bothNull)), SAMPLE_LIMITS),
    "invalid_filter_manifest"
  );

  // Oversized head.json (> 16_384 B)
  assertMoldCode(
    () => parseFilterHeadManifest(new Uint8Array(MAX_FILTER_HEAD_JSON_BYTES + 1), SAMPLE_LIMITS),
    "invalid_filter_manifest"
  );

  const headMutations = [
    (o) => {
      o.schema_version = 2;
    },
    (o) => {
      o.network = "testnet";
    },
    (o) => {
      o.epoch_size = 1024;
    },
    (o) => {
      o.index.sha256 = "f".repeat(64);
    }, // sha256_prefix mismatch
    (o) => {
      o.tail.sha256 = "0".repeat(64);
    }, // sha256_prefix mismatch
    (o) => {
      o.tail.prev_filter_header = GENESIS_PREV;
    }, // breaks index->tail chain
    (o) => {
      o.index.epoch_count = 2;
    }, // epoch_count mismatch
    (o) => {
      o.tip_filter_header = END_H1;
    }, // tip mismatch
  ];
  for (const mutate of headMutations) {
    const copy = makeHeadObj({ withIndex: true, withTail: true });
    mutate(copy);
    assertMoldCode(
      () => parseFilterHeadManifest(new TextEncoder().encode(JSON.stringify(copy)), SAMPLE_LIMITS),
      "invalid_filter_manifest"
    );
  }

  // Index manifest tests
  const headParsed = parseFilterHeadManifest(
    new TextEncoder().encode(JSON.stringify(makeHeadObj({ withIndex: true, withTail: true }))),
    SAMPLE_LIMITS
  );
  const validIndex = {
    schema_version: 1,
    network: "mainnet",
    epoch_size: 2048,
    epochs: [
      {
        path: `filters/v1/epochs/202752-204799-${SHA_A.slice(0, 16)}.ngf1`,
        first_height: 202752,
        last_height: 204799,
        prev_filter_header: GENESIS_PREV,
        end_filter_header: END_H1,
        byte_len: 1024,
        sha256: SHA_A,
      },
    ],
  };
  const parsedIdx = parseFilterIndexManifest(
    new TextEncoder().encode(JSON.stringify(validIndex)),
    headParsed.index,
    SAMPLE_LIMITS
  );
  assert.equal(parsedIdx.epochs.length, 1);
  assert.equal(parsedIdx.epochs[0].firstHeight, 202752n);

  // Oversized index.json (> 262_144 B)
  assertMoldCode(
    () =>
      parseFilterIndexManifest(
        new Uint8Array(MAX_FILTER_INDEX_JSON_BYTES + 1),
        headParsed.index,
        SAMPLE_LIMITS
      ),
    "invalid_filter_manifest"
  );

  // Non-GENESIS_PREV on epoch 0 refused.
  const badGen = structuredClone(validIndex);
  badGen.epochs[0].prev_filter_header = END_H2;
  assertMoldCode(
    () =>
      parseFilterIndexManifest(
        new TextEncoder().encode(JSON.stringify(badGen)),
        headParsed.index,
        SAMPLE_LIMITS
      ),
    "invalid_filter_manifest"
  );

  // Chain break between epochs[0] and epochs[1] refused.
  const twoEpochsBroken = {
    schema_version: 1,
    network: "mainnet",
    epoch_size: 2048,
    epochs: [
      validIndex.epochs[0],
      {
        path: `filters/v1/epochs/204800-206847-${SHA_B.slice(0, 16)}.ngf1`,
        first_height: 204800,
        last_height: 206847,
        prev_filter_header: GENESIS_PREV, // broken! must be END_H1
        end_filter_header: END_H2,
        byte_len: 1024,
        sha256: SHA_B,
      },
    ],
  };
  assertMoldCode(
    () =>
      parseFilterIndexManifest(
        new TextEncoder().encode(JSON.stringify(twoEpochsBroken)),
        null,
        SAMPLE_LIMITS
      ),
    "invalid_filter_manifest"
  );
});

test("moldScannerStatus and composeFilterStatus preserve fresh unfinalized nulls and reject partial nulls", () => {
  const freshRaw = JSON.stringify({
    first_height: null,
    tip_height: null,
    tip_block_id: null,
    tip_filter_header: null,
    header_bound_count: 0,
    applied_block_count: 0,
    watchlist: [],
    balances: [],
  });
  const kernelSnap = moldScannerStatus(freshRaw, SAMPLE_LIMITS);
  const composed = composeFilterStatus(kernelSnap, {
    state: "idle",
    storage: "opfs",
    cachedEpochs: 0,
    downloadedEpochs: 0,
    restoredFromOpfs: false,
    error: null,
  });
  assert.equal(Object.keys(composed).length, 14);
  assert.equal(composed.firstHeight, null);
  assert.equal(composed.tipHeight, null);
  assert.equal(composed.tipBlockId, null);
  assert.equal(composed.tipFilterHeader, null);
  assert.equal(composed.headerBoundCount, 0);
  assert.equal(composed.appliedBlockCount, 0);
  assert.deepEqual(composed.watchlist, []);
  assert.deepEqual(composed.balances, []);

  // Partial-null tip_* MUST fail closed.
  const partialNull = JSON.stringify({
    first_height: "202752",
    tip_height: "206292",
    tip_block_id: null,
    tip_filter_header: END_H2,
    header_bound_count: 0,
    applied_block_count: 0,
    watchlist: [],
    balances: [],
  });
  assertMoldCode(() => moldScannerStatus(partialNull, SAMPLE_LIMITS), "invalid_wasm_json");

  // composeFilterStatus MUST fail closed on error: undefined, non-object error, or non-object kernelStatus.
  assertMoldCode(
    () =>
      composeFilterStatus(kernelSnap, {
        state: "idle",
        storage: "opfs",
        cachedEpochs: 0,
        downloadedEpochs: 0,
        restoredFromOpfs: false,
        error: undefined,
      }),
    "invalid_wasm_json"
  );
  assertMoldCode(
    () =>
      composeFilterStatus(kernelSnap, {
        state: "error",
        storage: "opfs",
        cachedEpochs: 0,
        downloadedEpochs: 0,
        restoredFromOpfs: false,
        error: "raw-string",
      }),
    "invalid_wasm_json"
  );
  assertMoldCode(
    () =>
      composeFilterStatus(null, {
        state: "idle",
        storage: "opfs",
        cachedEpochs: 0,
        downloadedEpochs: 0,
        restoredFromOpfs: false,
        error: null,
      }),
    "invalid_wasm_json"
  );

  // Single-owner isValidWatchInput enforces non-empty, trimmed, <= MAX_WATCH_INPUT_LEN (133).
  assert.equal(isValidWatchInput(FUND_FIRST_NAME), true);
  assert.equal(isValidWatchInput("a".repeat(MAX_WATCH_INPUT_LEN)), true);
  assert.equal(isValidWatchInput("a".repeat(MAX_WATCH_INPUT_LEN + 1)), false);
  assert.equal(isValidWatchInput(` ${FUND_FIRST_NAME}`), false);
  assert.equal(isValidWatchInput(`${FUND_FIRST_NAME} `), false);
  assert.equal(isValidWatchInput(""), false);

  // moldScannerError consumes limits.scannerErrorCodes as a closed union and flags unknown codes.
  assert.deepEqual(moldScannerError(JSON.stringify({ code: "divergence" }), SAMPLE_LIMITS), {
    kind: "kernel_scanner",
    code: "divergence",
  });
  assert.deepEqual(
    moldScannerError(JSON.stringify({ code: "unknown_future_code" }), SAMPLE_LIMITS),
    {
      kind: "unrecognized_kernel_code",
      rawCode: "unknown_future_code",
    }
  );
});

test("parseFilterConfig validates origins, quorum, and derives deterministic filterConfigKey without watchlist", () => {
  const c1 = parseFilterConfig(
    {
      rpcOrigins: ["https://rpc-b.example", "https://rpc-a.example"],
      requiredK: 2,
      watchlist: [FUND_FIRST_NAME],
    },
    "https://mirror.example",
    SAMPLE_LIMITS
  );
  const c2 = parseFilterConfig(
    {
      rpcOrigins: ["https://rpc-a.example", "https://rpc-b.example"],
      requiredK: 2,
    },
    "https://mirror.example",
    SAMPLE_LIMITS
  );
  assert.equal(c1.filterConfigKey, c2.filterConfigKey);
  assert.ok(!c1.filterConfigKey.includes(FUND_FIRST_NAME));

  assertMoldCode(
    () =>
      parseFilterConfig(
        { rpcOrigins: ["https://rpc-a.example", "https://rpc-a.example"], requiredK: 1 },
        "https://mirror.example",
        SAMPLE_LIMITS
      ),
    "invalid_filter_config"
  );
  assertMoldCode(
    () =>
      parseFilterConfig(
        { rpcOrigins: ["https://rpc-a.example"], requiredK: 2 },
        "https://mirror.example",
        SAMPLE_LIMITS
      ),
    "invalid_filter_config"
  );
});

test("runFetchFilterObject enforces redirects, byte ceiling, sha256, abort, cache hit/eviction, and 32 MiB cap", async () => {
  const payload = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
  const digest = sha256HexSync(payload);
  const pathStr = `filters/v1/epochs/0-2047-${digest.slice(0, 16)}.ngf1`;
  const parsedPath = parseFilterPath(pathStr, SAMPLE_LIMITS);
  const desc = { path: pathStr, parsedPath, byteLen: payload.byteLength, sha256: digest };

  // 1. Fetch -> cache -> second fetch hits cache with 0 network requests.
  const cache = createMemoryFilterCacheStore(SAMPLE_LIMITS);
  let netCalls = 0;
  const okFetch = async (_url, init) => {
    netCalls += 1;
    assert.equal(init.redirect, "error");
    assert.equal(init.referrerPolicy, "no-referrer");
    return new Response(payload, { status: 200 });
  };
  const r1 = await runFetchFilterObject(okFetch, "https://mirror.example", desc, 1024, cache);
  assert.equal(r1.fromCache, false);
  assert.deepEqual(r1.bytes, payload);
  assert.equal(netCalls, 1);

  const r2 = await runFetchFilterObject(okFetch, "https://mirror.example", desc, 1024, cache);
  assert.equal(r2.fromCache, true);
  assert.equal(netCalls, 1);

  // 2. Corrupt cache entry is evicted and re-fetched cleanly.
  const corrupted = new Uint8Array(payload);
  corrupted[0] ^= 0xff;
  await cache.saveObject(parsedPath, corrupted, 1024);
  const r3 = await runFetchFilterObject(okFetch, "https://mirror.example", desc, 1024, cache);
  assert.equal(r3.fromCache, false);
  assert.deepEqual(r3.bytes, payload);
  assert.equal(netCalls, 2);

  // 3. 302 redirect refused.
  await assertRejectsMoldCode(
    runFetchFilterObject(
      async () => ({ type: "basic", status: 302, headers: new Headers(), body: null }),
      "https://mirror.example",
      desc,
      1024,
      null
    ),
    "redirect_forbidden"
  );

  // 4. Streaming overflow refused.
  await assertRejectsMoldCode(
    runFetchFilterObject(
      async () => new Response(new Uint8Array(64), { status: 200 }),
      "https://mirror.example",
      desc,
      16,
      null
    ),
    "response_too_large"
  );

  // 5. SHA-256 tamper refused.
  await assertRejectsMoldCode(
    runFetchFilterObject(
      async () => new Response(corrupted, { status: 200 }),
      "https://mirror.example",
      desc,
      1024,
      null
    ),
    "filter_integrity_mismatch"
  );

  // 6. Mid-stream AbortSignal cancels readBoundedResponse cleanly.
  const ac = new AbortController();
  const slowStream = new ReadableStream({
    pull(controller) {
      controller.enqueue(new Uint8Array([1, 2, 3]));
      ac.abort("user_cancel");
    },
  });
  await assertRejectsMoldCode(
    readBoundedResponse(new Response(slowStream, { status: 200 }), 1024, ac.signal),
    "aborted"
  );

  // 7. 32 MiB memory cache FIFO eviction cap.
  const bigCache = createMemoryFilterCacheStore(SAMPLE_LIMITS);
  const chunk = new Uint8Array(4 * 1024 * 1024); // 4 MiB each -> 9 entries = 36 MiB > 32 MiB
  const paths = [];
  for (let i = 0; i < 9; i += 1) {
    const start = i * 2048;
    const end = start + 2047;
    const p = parseFilterPath(
      `filters/v1/epochs/${start}-${end}-${String(i).padStart(16, "0")}.ngf1`,
      SAMPLE_LIMITS
    );
    paths.push(p);
    await bigCache.saveObject(p, chunk, SAMPLE_LIMITS.maxFilterBatchBytes);
  }
  assert.equal(await bigCache.loadObject(paths[0], SAMPLE_LIMITS.maxFilterBatchBytes), null);
  assert.notEqual(await bigCache.loadObject(paths[8], SAMPLE_LIMITS.maxFilterBatchBytes), null);
});

test("callGrpcWebUnary enforces path allowlist, strict headers, referrerPolicy, and timeout", async () => {
  const reqBytes = new Uint8Array([0x00, 0x00, 0x00, 0x00, 0x02, 0x08, 0x00]);

  // Refuses WalletGetBalance fail-closed (`PRIV-01`).
  await assertRejectsMoldCode(
    callGrpcWebUnary(
      async () => {
        throw new Error("must not call fetch");
      },
      "https://rpc.example",
      "/nockchain.public.v2.NockchainService/WalletGetBalance",
      reqBytes,
      SAMPLE_LIMITS
    ),
    "disallowed_rpc_path"
  );

  // Refuses application/grpc-web-text and application/grpc-web+json.
  for (const badCt of ["application/grpc-web-text", "application/grpc-web+json", "application/json"]) {
    await assertRejectsMoldCode(
      callGrpcWebUnary(
        async () =>
          new Response(new Uint8Array([0, 0, 0, 0, 0]), {
            status: 200,
            headers: { "content-type": badCt },
          }),
        "https://rpc.example",
        SAMPLE_LIMITS.rpcPathGetBlockDetails,
        reqBytes,
        SAMPLE_LIMITS
      ),
      "invalid_content_type"
    );
  }

  // Refuses compressed grpc-encoding.
  await assertRejectsMoldCode(
    callGrpcWebUnary(
      async () =>
        new Response(new Uint8Array([0, 0, 0, 0, 0]), {
          status: 200,
          headers: {
            "content-type": "application/grpc-web+proto",
            "grpc-encoding": "gzip",
          },
        }),
      "https://rpc.example",
      SAMPLE_LIMITS.rpcPathGetBlockDetails,
      reqBytes,
      SAMPLE_LIMITS
    ),
    "unsupported_grpc_encoding"
  );

  // Refuses non-zero HTTP grpc-status.
  await assertRejectsMoldCode(
    callGrpcWebUnary(
      async () =>
        new Response(new Uint8Array([0, 0, 0, 0, 0]), {
          status: 200,
          headers: {
            "content-type": "application/grpc-web+proto",
            "grpc-status": "14",
          },
        }),
      "https://rpc.example",
      SAMPLE_LIMITS.rpcPathGetBlockDetails,
      reqBytes,
      SAMPLE_LIMITS
    ),
    "grpc_status_error"
  );

  // Verifies referrerPolicy: "no-referrer" and redirect: "error".
  let seenInit = null;
  const okRes = await callGrpcWebUnary(
    async (_url, init) => {
      seenInit = init;
      return new Response(new Uint8Array([0, 0, 0, 0, 0]), {
        status: 200,
        headers: {
          "content-type": "application/grpc-web+proto",
          "grpc-status": "0",
        },
      });
    },
    "https://rpc.example",
    SAMPLE_LIMITS.rpcPathGetBlockDetails,
    reqBytes,
    SAMPLE_LIMITS
  );
  assert.equal(okRes.httpGrpcStatus, "ok");
  assert.equal(seenInit.referrerPolicy, "no-referrer");
  assert.equal(seenInit.redirect, "error");

  // Absent grpc-status HTTP header -> "absent"; Unicode whitespace around "0" rejected (strict OWS).
  const absentRes = await callGrpcWebUnary(
    async () =>
      new Response(new Uint8Array([0, 0, 0, 0, 0]), {
        status: 200,
        headers: { "content-type": "application/grpc-web+proto" },
      }),
    "https://rpc.example",
    SAMPLE_LIMITS.rpcPathGetBlockDetails,
    reqBytes,
    SAMPLE_LIMITS
  );
  assert.equal(absentRes.httpGrpcStatus, "absent");

  // Timeout aborts hung upstream cleanly.
  await assertRejectsMoldCode(
    callGrpcWebUnary(
      async (_url, init) =>
        new Promise((_resolve, reject) => {
          init.signal.addEventListener("abort", () => reject(new Error("aborted")));
        }),
      "https://rpc.example",
      SAMPLE_LIMITS.rpcPathGetBlockDetails,
      reqBytes,
      SAMPLE_LIMITS,
      { timeoutMs: 30 }
    ),
    "timeout"
  );
});

test("corrupt watchlist.json surfaces corrupt_watchlist without overwriting OPFS", async () => {
  let writeCount = 0;
  const corruptBytes = new TextEncoder().encode("{not-valid-json");
  const fakeSyncHandle = {
    getSize: () => corruptBytes.byteLength,
    read: (buf) => {
      buf.set(corruptBytes);
      return corruptBytes.byteLength;
    },
    truncate: () => {
      writeCount += 1;
    },
    write: () => {
      writeCount += 1;
    },
    flush: () => {},
    close: () => {},
  };
  const fakeDir = {
    getDirectoryHandle: async () => fakeDir,
    removeEntry: async () => {},
    getFileHandle: async (name) => {
      if (name.startsWith(".probe")) {
        return { createSyncAccessHandle: async () => ({ close: () => {} }) };
      }
      if (name === "watchlist.json") {
        return { createSyncAccessHandle: async () => fakeSyncHandle };
      }
      const err = new Error("NotFoundError");
      err.name = "NotFoundError";
      throw err;
    },
  };
  const opfsStore = await openFilterCacheStore(SAMPLE_LIMITS, {
    getDirectory: async () => fakeDir,
  });
  assert.equal(opfsStore.mode, "opfs");
  await assertRejectsMoldCode(opfsStore.loadWatchlist(), "corrupt_watchlist");
  assert.equal(writeCount, 0, "corrupt watchlist MUST NOT be overwritten");

  // Short OPFS write surfaces exact `opfs_write_failed` and cleans up the partial file.
  let removedName = null;
  const shortWriteDir = {
    getDirectoryHandle: async () => shortWriteDir,
    removeEntry: async (name) => {
      removedName = name;
    },
    getFileHandle: async (name) => {
      if (name.startsWith(".probe")) {
        return { createSyncAccessHandle: async () => ({ close: () => {} }) };
      }
      return {
        createSyncAccessHandle: async () => ({
          truncate: () => {},
          write: () => 2, // short write (< full byteLength)
          flush: () => {},
          close: () => {},
        }),
      };
    },
  };
  const shortStore = await openFilterCacheStore(SAMPLE_LIMITS, {
    getDirectory: async () => shortWriteDir,
  });
  assert.equal(shortStore.mode, "opfs");
  const epPath = parseFilterPath(
    "filters/v1/epochs/0-2047-0123456789abcdef.ngf1",
    SAMPLE_LIMITS
  );
  await assertRejectsMoldCode(
    shortStore.saveObject(epPath, new Uint8Array([1, 2, 3, 4, 5]), 1024),
    "opfs_write_failed"
  );
  assert.equal(removedName, filterCacheKey(epPath));
});

const wasmNodeDir = process.env.NOCKET_WASM_NODEJS_DIR;
const testPacksDir = process.env.NOCKET_TEST_PACKS_DIR;

test(
  "runPrivateFilterScan integration with compiled WASM: balance discovery, unchanged rescan (0 RPCs), divergence abort & retry",
  { skip: !wasmNodeDir || !testPacksDir },
  async () => {
    const require = createRequire(import.meta.url);
    const {
      encodeGetBlockDetailsRequest,
      encodeGetTransactionDetailsRequest,
      kernelLimitsJson,
      NocketFilterScanner,
      NocketWasm,
    } = require(path.resolve(wasmNodeDir, "nocket_wasm.js"));

    const liveLimits = moldKernelLimits(kernelLimitsJson());
    const meta = JSON.parse(readFileSync(path.resolve(testPacksDir, "filters_e2e.json"), "utf8"));
    const ids = JSON.parse(readFileSync(path.resolve(testPacksDir, "fixture_ids.json"), "utf8"));
    const pack291 = readFileSync(path.resolve(testPacksDir, "pack_291.npk1"));
    const pack292 = readFileSync(path.resolve(testPacksDir, "pack_292.npk1"));
    const epoch99 = readFileSync(path.resolve(testPacksDir, "filter_epoch_99.ngf1"));
    const tail292 = readFileSync(path.resolve(testPacksDir, "filter_tail_206292.ngf1"));
    const tail293 = readFileSync(path.resolve(testPacksDir, "filter_tail_206293.ngf1"));

    const rpcByHeight = new Map([
      [202755, readFileSync(path.resolve(testPacksDir, "rpc_block_202755.bin"))],
      [204805, readFileSync(path.resolve(testPacksDir, "rpc_block_204805.bin"))],
      [204810, readFileSync(path.resolve(testPacksDir, "rpc_block_204810.bin"))],
      [206292, readFileSync(path.resolve(testPacksDir, "rpc_block_206292.bin"))],
      [206293, readFileSync(path.resolve(testPacksDir, "rpc_block_206293.bin"))],
    ]);
    const rpcByTx = new Map([
      [meta.tx_receive_id, readFileSync(path.resolve(testPacksDir, "rpc_tx_receive.bin"))],
      [meta.tx_spend_id, readFileSync(path.resolve(testPacksDir, "rpc_tx_spend.bin"))],
      [meta.tx_bonus_id, readFileSync(path.resolve(testPacksDir, "rpc_tx_bonus.bin"))],
    ]);
    const divergentTxBonus = readFileSync(
      path.resolve(testPacksDir, "rpc_tx_bonus_divergent.bin")
    );

    const epoch99Sha = sha256HexSync(epoch99);
    const epoch99Path = `filters/v1/epochs/202752-204799-${epoch99Sha.slice(0, 16)}.ngf1`;
    const indexJson = Buffer.from(
      JSON.stringify({
        schema_version: 1,
        network: "mainnet",
        epoch_size: 2048,
        epochs: [
          {
            path: epoch99Path,
            first_height: 202752,
            last_height: 204799,
            prev_filter_header: meta.genesis_prev,
            end_filter_header: meta.epoch_99_end,
            byte_len: epoch99.byteLength,
            sha256: epoch99Sha,
          },
        ],
      })
    );
    const indexSha = sha256HexSync(indexJson);
    const indexPath = `filters/v1/index/204799-${indexSha.slice(0, 16)}.json`;

    function makeHead(tailBuf, lastHeight, tipBlockId, endHeader) {
      const tSha = sha256HexSync(tailBuf);
      const tPath = `filters/v1/tails/204800-${lastHeight}-${tSha.slice(0, 16)}.ngf1`;
      return {
        tPath,
        body: Buffer.from(
          JSON.stringify({
            schema_version: 1,
            network: "mainnet",
            epoch_size: 2048,
            first_height: 202752,
            updated_at_unix_s: 1798300000,
            tip_height: lastHeight,
            tip_block_id: tipBlockId,
            tip_filter_header: endHeader,
            index: {
              path: indexPath,
              epoch_count: 1,
              first_height: 202752,
              last_height: 204799,
              end_filter_header: meta.epoch_99_end,
              byte_len: indexJson.byteLength,
              sha256: indexSha,
            },
            tail: {
              path: tPath,
              first_height: 204800,
              last_height: lastHeight,
              prev_filter_header: meta.epoch_99_end,
              end_filter_header: endHeader,
              byte_len: tailBuf.byteLength,
              sha256: tSha,
            },
          })
        ),
      };
    }

    const head292 = makeHead(tail292, 206292, ids["206292"], meta.tail_206292_end);
    const head293 = makeHead(tail293, 206293, ids["206293"], meta.tail_206293_end);

    let activeHead = head292;
    let rpc2Diverge = false;
    let rpcCount = 0;

    function decodeHeightFromBlockReq(body) {
      // [0x00][4B len][0x08][varint height]
      let h = 0;
      let shift = 0;
      for (let i = 6; i < body.length; i += 1) {
        h += (body[i] & 0x7f) * 2 ** shift;
        if ((body[i] & 0x80) === 0) break;
        shift += 7;
      }
      return h;
    }

    function decodeTxIdFromTxReq(body) {
      const text = Buffer.from(body.subarray(5)).toString("utf8");
      for (const txId of rpcByTx.keys()) {
        if (text.includes(txId)) return txId;
      }
      return null;
    }

    const mockFetch = async (url, init) => {
      const u = new URL(url);
      if (u.origin === "https://mirror.example") {
        if (u.pathname === "/filters/v1/head.json") return new Response(activeHead.body, { status: 200 });
        if (u.pathname === `/${indexPath}`) return new Response(indexJson, { status: 200 });
        if (u.pathname === `/${epoch99Path}`) return new Response(epoch99, { status: 200 });
        if (u.pathname === `/${head292.tPath}`) return new Response(tail292, { status: 200 });
        if (u.pathname === `/${head293.tPath}`) return new Response(tail293, { status: 200 });
        return new Response("not found", { status: 404 });
      }
      rpcCount += 1;
      const body = init.body;
      if (u.pathname === liveLimits.rpcPathGetBlockDetails) {
        const h = decodeHeightFromBlockReq(body);
        const bin = rpcByHeight.get(h);
        return new Response(bin, {
          status: 200,
          headers: { "content-type": "application/grpc-web+proto" },
        });
      }
      if (u.pathname === liveLimits.rpcPathGetTransactionDetails) {
        const txId = decodeTxIdFromTxReq(body);
        const bin =
          rpc2Diverge && u.origin === "https://rpc2.example" && txId === meta.tx_bonus_id
            ? divergentTxBonus
            : rpcByTx.get(txId);
        return new Response(bin, {
          status: 200,
          headers: { "content-type": "application/grpc-web+proto" },
        });
      }
      return new Response("unexpected", { status: 404 });
    };

    const verifier = new NocketWasm(1, 1);
    assert.equal(JSON.parse(verifier.pokeProofPack(1, pack291)).tag, "verified");
    assert.equal(JSON.parse(verifier.pokeProofPack(2, pack292)).tag, "verified");

    const scanner = new NocketFilterScanner();
    scanner.setWatchlist([meta.fund_first_name, meta.fp_first_name]);
    const cache = createMemoryFilterCacheStore(liveLimits);
    const filterConfig = parseFilterConfig(
      {
        filterMirrorOrigin: "https://mirror.example",
        rpcOrigins: ["https://rpc1.example", "https://rpc2.example"],
        requiredK: 2,
      },
      "https://mirror.example",
      liveLimits
    );

    // 1. Initial scan discovers exact net balance 60_132_659n and 0n on false positive, headerBoundCount == 2.
    const st1 = await runPrivateFilterScan({
      scanner,
      getVerifier: () => verifier,
      encodeBlockReq: encodeGetBlockDetailsRequest,
      encodeTxReq: encodeGetTransactionDetailsRequest,
      filterConfig,
      limits: liveLimits,
      fetchImpl: mockFetch,
      opfsCache: cache,
      storage: "memory",
    });
    assert.equal(st1.state, "synced");
    assert.equal(st1.downloadedEpochs, 1);
    assert.equal(st1.cachedEpochs, 0);
    assert.equal(st1.headerBoundCount, 2);
    assert.equal(st1.appliedBlockCount, 4);
    const fundBal = st1.balances.find((b) => b.firstName === meta.fund_first_name);
    const fpBal = st1.balances.find((b) => b.firstName === meta.fp_first_name);
    assert.deepEqual(fundBal.status, { tag: "exact", balanceNicks: 60132659n });
    assert.deepEqual(fpBal.status, { tag: "exact", balanceNicks: 0n });

    // 2. Unchanged re-scan uses cached epoch & causes ZERO RPC calls!
    const rpcBeforeRescan = rpcCount;
    const st2 = await runPrivateFilterScan({
      scanner,
      getVerifier: () => verifier,
      encodeBlockReq: encodeGetBlockDetailsRequest,
      encodeTxReq: encodeGetTransactionDetailsRequest,
      filterConfig,
      limits: liveLimits,
      fetchImpl: mockFetch,
      opfsCache: cache,
      storage: "memory",
    });
    assert.equal(rpcCount, rpcBeforeRescan, "unchanged re-scan must make 0 RPC calls");
    assert.equal(st2.cachedEpochs, 1);
    assert.equal(st2.downloadedEpochs, 0);

    // 3. Tail extends to #206,293 while rpc2 diverges -> fails closed with `divergence`, prior balance untouched!
    activeHead = head293;
    rpc2Diverge = true;
    await assert.rejects(
      runPrivateFilterScan({
        scanner,
        getVerifier: () => verifier,
        encodeBlockReq: encodeGetBlockDetailsRequest,
        encodeTxReq: encodeGetTransactionDetailsRequest,
        filterConfig,
        limits: liveLimits,
        fetchImpl: mockFetch,
        opfsCache: cache,
        storage: "memory",
      }),
      (err) => typeof err === "string" && JSON.parse(err).code === "divergence"
    );
    const afterDiv = moldScannerStatus(scanner.statusJson(), liveLimits);
    assert.equal(
      afterDiv.balances.find((b) => b.firstName === meta.fund_first_name).status.balanceNicks,
      60132659n
    );

    // 4. Heal rpc2 and retry -> commits #206,293 (+5_000_000n => 65_132_659n)!
    rpc2Diverge = false;
    const st3 = await runPrivateFilterScan({
      scanner,
      getVerifier: () => verifier,
      encodeBlockReq: encodeGetBlockDetailsRequest,
      encodeTxReq: encodeGetTransactionDetailsRequest,
      filterConfig,
      limits: liveLimits,
      fetchImpl: mockFetch,
      opfsCache: cache,
      storage: "memory",
    });
    assert.equal(
      st3.balances.find((b) => b.firstName === meta.fund_first_name).status.balanceNicks,
      65132659n
    );

    // 5. Local policy/request errors (`invalid_rpc_request`) MUST fail closed immediately instead
    // of being swallowed into upstream transport failure (`quorum_not_met`).
    const freshScanner = new NocketFilterScanner();
    freshScanner.setWatchlist([meta.fund_first_name]);
    await assertRejectsMoldCode(
      runPrivateFilterScan({
        scanner: freshScanner,
        getVerifier: () => verifier,
        encodeBlockReq: () => new Uint8Array([1, 2]), // < 5 bytes -> invalid_rpc_request
        encodeTxReq: encodeGetTransactionDetailsRequest,
        filterConfig,
        limits: liveLimits,
        fetchImpl: mockFetch,
        opfsCache: createMemoryFilterCacheStore(liveLimits),
        storage: "memory",
      }),
      "invalid_rpc_request"
    );

    // 6. Missing PoW verifier handle MUST fail closed (`verifier_unavailable`) with zero network
    // requests and untouched scanner state (zero silent fallback to unverified scanning).
    let netCallsWithNullVerifier = 0;
    await assertRejectsMoldCode(
      runPrivateFilterScan({
        scanner: freshScanner,
        getVerifier: () => null,
        encodeBlockReq: encodeGetBlockDetailsRequest,
        encodeTxReq: encodeGetTransactionDetailsRequest,
        filterConfig,
        limits: liveLimits,
        fetchImpl: async () => {
          netCallsWithNullVerifier += 1;
          throw new Error("must not make HTTP requests without verifier");
        },
        opfsCache: createMemoryFilterCacheStore(liveLimits),
        storage: "memory",
      }),
      "verifier_unavailable"
    );
    assert.equal(netCallsWithNullVerifier, 0);
    assert.equal(freshScanner.appliedBlockCount(), 0);
    freshScanner.free();

    scanner.free();
    verifier.free();
  }
);
