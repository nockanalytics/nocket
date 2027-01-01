import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import test from "node:test";

import { moldKernelLimits, PackMoldError } from "../src/packs.js";
import {
  buildBalanceAttemptSchedule,
  createWalletRpcClient,
  decodeCanonicalBase64Std,
  moldBalancePageJson,
  moldBroadcastJson,
  moldTxAcceptedJson,
  moldWalletRpcError,
  parseWalletRpcConfig,
  SKEW_RETRY_BACKOFF_MS,
  uniformBelow,
} from "../src/wallet_rpc.js";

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
    max_checkpoint_anchor_bytes: 256,
    max_checkpoint_bytes: 524553,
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
    wallet_rpc_error_codes: [
      "divergence",
      "height_skew",
      "propagation_skew",
      "quorum_not_met",
      "incomparable_pagination",
      "snapshot_cursor_mismatch",
      "unsupported_legacy_pubkey",
      "inconsistent_field",
      "too_many_balance_pages",
    ],
  })
);

const DIGEST_A = "8TvVfU7sbFoY8qV53ffUdBag7Kcqw8LXjsnYgY71nQ1biWE6giRYzkn";
const DIGEST_B = "9EhcJiGhAPcWLYrR9DL4ZPjU2Z9XT6FT2ZFkEEwmSQv7ES2TMC7p6Up";
const DIGEST_C = "8VcYwRR5uzvBpYSDYqmek2jTLUhHckjVQ1vZ5EbWjPg7d8gNavecgoF";
const DIGEST_D = "62pkTGeAai3vL27vmER1DQF1w2JBNqneUrCnk7ddH1eN5XpsWDzhMz9";
const DIGEST_E = "7jHmxzZXqSuqZjNJcKDAH1vAYVvt17UJ1XkSENj28zDwyYRA1eyDLXj";
const DIGEST_F = "9vKX1PJTgBe1fpfiCdCrr7om1GCYomqccFcv4mqqiEFLoXzmmCaDC5D";

function assertMoldCode(fn, expectedCode) {
  assert.throws(fn, (err) => {
    assert.ok(err instanceof PackMoldError, `expected PackMoldError, got ${err}`);
    assert.equal(err.code, expectedCode);
    return true;
  });
}

function makeScriptedCrypto(u32Draws, digestFn = null) {
  let cursor = 0;
  return {
    getRandomValues(arr) {
      if (arr instanceof Uint32Array) {
        for (let i = 0; i < arr.length; i += 1) {
          assert.ok(cursor < u32Draws.length, `exhausted scripted u32 draws at ${cursor}`);
          arr[i] = u32Draws[cursor] >>> 0;
          cursor += 1;
        }
        return arr;
      }
      return webcrypto.getRandomValues(arr);
    },
    subtle: {
      async digest(alg, data) {
        if (digestFn) {
          return digestFn(alg, data);
        }
        return webcrypto.subtle.digest(alg, data);
      },
    },
  };
}

function makeGrpcWebResponse(bytes, headers = {}) {
  return new Response(bytes, {
    status: 200,
    headers: {
      "content-type": "application/grpc-web+proto",
      ...headers,
    },
  });
}

function encodeVarint(value) {
  const out = [];
  let v = BigInt(value);
  do {
    let b = Number(v & 0x7fn);
    v >>= 7n;
    if (v !== 0n) {
      b |= 0x80;
    }
    out.push(b);
  } while (v !== 0n);
  return out;
}

function pbBytes(fieldNum, data) {
  const tag = encodeVarint((BigInt(fieldNum) << 3n) | 2n);
  const len = encodeVarint(data.length);
  const out = new Uint8Array(tag.length + len.length + data.length);
  out.set(tag, 0);
  out.set(len, tag.length);
  out.set(data, tag.length + len.length);
  return out;
}

function pbVarint(fieldNum, val) {
  const tag = encodeVarint(BigInt(fieldNum) << 3n);
  const enc = encodeVarint(val);
  return new Uint8Array([...tag, ...enc]);
}

function concatBytes(parts) {
  const total = parts.reduce((acc, p) => acc + p.byteLength, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.byteLength;
  }
  return out;
}

function makeEmptyBalanceFrame(height, blockSeedByte) {
  // Build valid minimal WalletGetBalanceResponse { balance: { height, block_id, page: {} } }
  const belts = [];
  for (let i = 1; i <= 5; i += 1) {
    belts.push(pbBytes(i, pbVarint(1, blockSeedByte + i)));
  }
  const hash = concatBytes(belts);
  const heightMsg = pbVarint(1, height);
  const bal = concatBytes([pbBytes(2, heightMsg), pbBytes(3, hash), pbBytes(4, new Uint8Array(0))]);
  const resp = pbBytes(1, bal);
  const trailer = new TextEncoder().encode("grpc-status: 0\r\n");
  const framed = new Uint8Array(5 + resp.byteLength + 5 + trailer.byteLength);
  framed[0] = 0x00;
  new DataView(framed.buffer).setUint32(1, resp.byteLength, false);
  framed.set(resp, 5);
  framed[5 + resp.byteLength] = 0x80;
  new DataView(framed.buffer).setUint32(5 + resp.byteLength + 1, trailer.byteLength, false);
  framed.set(trailer, 5 + resp.byteLength + 5);
  return framed;
}

// Parse UTF-8 first_name string out of a gRPC-Web framed WalletGetBalanceRequest
// (data frame 5B -> outer field 2 Base58Hash -> inner field 1 string hash).
function decodeFirstNameFromBalanceRequestFrame(frameBytes) {
  const proto = frameBytes.subarray(5);
  let pos = 0;
  const readVarint = () => {
    let val = 0;
    let shift = 0;
    while (pos < proto.length) {
      const b = proto[pos++];
      val |= (b & 0x7f) << shift;
      if ((b & 0x80) === 0) return val;
      shift += 7;
    }
    throw new Error("truncated varint");
  };
  while (pos < proto.length) {
    const tag = readVarint();
    const field = tag >> 3;
    const wt = tag & 7;
    if (wt === 2) {
      const len = readVarint();
      const slice = proto.subarray(pos, pos + len);
      pos += len;
      if (field === 2) {
        // Base58Hash { string hash = 1 }
        const innerLen = slice[1];
        return new TextDecoder().decode(slice.subarray(2, 2 + innerLen));
      }
    } else if (wt === 0) {
      readVarint();
    }
  }
  throw new Error("first_name field not found");
}

function decodePageLimitFromBalanceRequestFrame(frameBytes) {
  const proto = frameBytes.subarray(5);
  let pos = 0;
  const readVarint = () => {
    let val = 0;
    let shift = 0;
    while (pos < proto.length) {
      const b = proto[pos++];
      val |= (b & 0x7f) << shift;
      if ((b & 0x80) === 0) return val;
      shift += 7;
    }
    throw new Error("truncated varint");
  };
  while (pos < proto.length) {
    const tag = readVarint();
    const field = tag >> 3;
    const wt = tag & 7;
    if (wt === 2) {
      const len = readVarint();
      const slice = proto.subarray(pos, pos + len);
      pos += len;
      if (field === 3) {
        // PageRequest { uint32 client_page_items_limit = 1; string page_token = 2; ... }
        let ip = 0;
        let limit = 0;
        let token = "";
        const readInnerVarint = () => {
          let v = 0;
          let s = 0;
          while (ip < slice.length) {
            const b = slice[ip++];
            v |= (b & 0x7f) << s;
            if ((b & 0x80) === 0) return v;
            s += 7;
          }
          throw new Error("truncated inner varint");
        };
        while (ip < slice.length) {
          const itag = readInnerVarint();
          const ifield = itag >> 3;
          const iwt = itag & 7;
          if (ifield === 1 && iwt === 0) {
            limit = readInnerVarint();
          } else if (ifield === 2 && iwt === 2) {
            const slen = readInnerVarint();
            token = new TextDecoder().decode(slice.subarray(ip, ip + slen));
            ip += slen;
          } else if (iwt === 0) {
            readInnerVarint();
          } else if (iwt === 2) {
            const slen = readInnerVarint();
            ip += slen;
          }
        }
        return { limit, token };
      }
    } else if (wt === 0) {
      readVarint();
    }
  }
  return { limit: 0, token: "" };
}

test("parseWalletRpcConfig enforces required privacy, canonical origins, and decoy pool bounds", () => {
  const validOff = parseWalletRpcConfig(
    {
      rpcOrigins: ["https://rpc1.example/", "https://rpc2.example"],
      requiredK: 2,
      privacy: { mode: "off" },
    },
    SAMPLE_LIMITS
  );
  assert.deepEqual(validOff.rpcOrigins, ["https://rpc1.example", "https://rpc2.example"]);
  assert.equal(validOff.maxHeightSkew, 2);
  assert.equal(validOff.privacy.mode, "off");

  const validStatic = parseWalletRpcConfig(
    {
      rpcOrigins: ["https://rpc1.example"],
      requiredK: 1,
      privacy: {
        mode: "static_pool",
        decoys: 2,
        jitterMs: 0,
        decoyPool: [DIGEST_A, DIGEST_B, DIGEST_C],
      },
    },
    SAMPLE_LIMITS
  );
  assert.equal(validStatic.privacy.decoys, 2);
  assert.equal(validStatic.privacy.jitterMs, 0);

  const badConfigs = [
    // Omitted privacy MUST fail closed (`TC-02`, `SEC-03`).
    { rpcOrigins: ["https://rpc1.example"], requiredK: 1 },
    // Unknown key.
    { rpcOrigins: ["https://rpc1.example"], requiredK: 1, privacy: { mode: "off" }, extra: 1 },
    // Duplicate canonical origins.
    {
      rpcOrigins: ["https://rpc1.example", "https://RPC1.example/"],
      requiredK: 1,
      privacy: { mode: "off" },
    },
    // requiredK > rpcOrigins.length.
    { rpcOrigins: ["https://rpc1.example"], requiredK: 2, privacy: { mode: "off" } },
    // maxHeightSkew > maxWalletHeightSkew.
    {
      rpcOrigins: ["https://rpc1.example"],
      requiredK: 1,
      maxHeightSkew: 65,
      privacy: { mode: "off" },
    },
    // decoys = 0 or 16.
    {
      rpcOrigins: ["https://rpc1.example"],
      requiredK: 1,
      privacy: { mode: "static_pool", decoys: 0, jitterMs: 0, decoyPool: [DIGEST_A] },
    },
    {
      rpcOrigins: ["https://rpc1.example"],
      requiredK: 1,
      privacy: {
        mode: "static_pool",
        decoys: 16,
        jitterMs: 0,
        decoyPool: Array.from({ length: 17 }, (_, i) => `A${String(i + 1).repeat(10)}`),
      },
    },
    // jitterMs > 2000.
    {
      rpcOrigins: ["https://rpc1.example"],
      requiredK: 1,
      privacy: {
        mode: "static_pool",
        decoys: 1,
        jitterMs: 2001,
        decoyPool: [DIGEST_A, DIGEST_B],
      },
    },
    // decoyPool.length < decoys + 1.
    {
      rpcOrigins: ["https://rpc1.example"],
      requiredK: 1,
      privacy: {
        mode: "static_pool",
        decoys: 2,
        jitterMs: 0,
        decoyPool: [DIGEST_A, DIGEST_B],
      },
    },
    // Duplicate entry in decoyPool.
    {
      rpcOrigins: ["https://rpc1.example"],
      requiredK: 1,
      privacy: {
        mode: "static_pool",
        decoys: 1,
        jitterMs: 0,
        decoyPool: [DIGEST_A, DIGEST_A],
      },
    },
  ];
  for (const bad of badConfigs) {
    assertMoldCode(() => parseWalletRpcConfig(bad, SAMPLE_LIMITS), "invalid_wallet_rpc_config");
  }
});

test("decodeCanonicalBase64Std and wallet RPC response molds reject non-canonical/malformed shapes", () => {
  assert.deepEqual(decodeCanonicalBase64Std("+/8="), new Uint8Array([0xfb, 0xff]));
  assert.deepEqual(decodeCanonicalBase64Std("", { allowEmpty: true }), new Uint8Array(0));

  for (const badB64 of ["-_8=", "AB==", "AAA", "A===", "AA=A", "+/8= "]) {
    assertMoldCode(() => decodeCanonicalBase64Std(badB64), "invalid_wasm_json");
  }
  assertMoldCode(() => decodeCanonicalBase64Std("", { allowEmpty: false }), "invalid_wasm_json");

  const validPage = {
    height: "100",
    block_id: DIGEST_D,
    agreeing: [0, 1],
    has_more: true,
    next_page_tokens: { 0: "tok0", 1: "tok1" },
    notes: [
      {
        version: 1,
        origin_page: "50",
        name_first: DIGEST_A,
        name_last: DIGEST_B,
        assets: "65536",
        note_data: [{ key: "k", blob_b64: "+/8=" }],
        proto_note_b64: "Zm9v",
      },
    ],
  };
  const moldedPage = moldBalancePageJson(JSON.stringify(validPage), SAMPLE_LIMITS, 2);
  assert.equal(Object.getPrototypeOf(moldedPage.nextPageTokens), null);
  assert.equal(moldedPage.notes[0].noteId, `${DIGEST_A}:${DIGEST_B}`);

  // Reject __proto__ key in next_page_tokens (must construct raw JSON string to preserve own key).
  const protoJson = JSON.stringify(validPage).replace(
    '"next_page_tokens":{"0":"tok0","1":"tok1"}',
    '"next_page_tokens":{"__proto__":"x","0":"tok0","1":"tok1"}'
  );
  assertMoldCode(() => moldBalancePageJson(protoJson, SAMPLE_LIMITS, 2), "invalid_wasm_json");

  // Reject multi-byte UTF-8 next_page_token exceeding 1024 UTF-8 bytes despite < 1024 UTF-16 code units.
  const utf8Over = structuredClone(validPage);
  utf8Over.next_page_tokens["0"] = "€".repeat(342); // 342 chars * 3 bytes = 1026 bytes > 1024!
  assertMoldCode(
    () => moldBalancePageJson(JSON.stringify(utf8Over), SAMPLE_LIMITS, 2),
    "invalid_wasm_json"
  );

  // Reject empty proto_note_b64, V0 with non-empty note_data, non-empty tokens when !has_more.
  for (const mutate of [
    (o) => { o.notes[0].proto_note_b64 = ""; },
    (o) => { o.notes[0].proto_note_b64 = "-_8="; },
    (o) => { o.notes[0].proto_note_b64 = "AB=="; },
    (o) => { o.notes[0].version = 0; }, // note_data is non-empty!
    (o) => { o.has_more = false; }, // next_page_tokens still non-empty!
    (o) => { o.agreeing = [1, 0]; }, // not strictly ascending
  ]) {
    const copy = structuredClone(validPage);
    mutate(copy);
    assertMoldCode(
      () => moldBalancePageJson(JSON.stringify(copy), SAMPLE_LIMITS, 2),
      "invalid_wasm_json"
    );
  }

  // Broadcast disjoint partition enforcement.
  const validBcast = {
    required_k: 2,
    accepted_count: 1,
    quorum_met: false,
    accepted: [0],
    failed: [{ upstream_id: 1, reason: "operator_error", operator_code: "poke_failed" }],
  };
  const moldedBcast = moldBroadcastJson(JSON.stringify(validBcast), [
    "https://rpc0.example",
    "https://rpc1.example",
  ]);
  assert.equal(moldedBcast.perUpstream.length, 2);
  assert.equal(moldedBcast.perUpstream[1].operatorCode, "poke_failed");

  for (const mutate of [
    (o) => { o.failed = []; }, // missing upstream 1
    (o) => { o.failed[0].upstream_id = 0; }, // overlaps accepted
    (o) => { o.failed[0].operator_code = null; }, // operator_error requires code
    (o) => { o.failed[0].reason = "timeout"; }, // non-operator must have null code
  ]) {
    const copy = structuredClone(validBcast);
    mutate(copy);
    assertMoldCode(
      () => moldBroadcastJson(JSON.stringify(copy), ["https://rpc0.example", "https://rpc1.example"]),
      "invalid_wasm_json"
    );
  }

  // TxAccepted non-empty strictly ascending agreeing.
  assertMoldCode(
    () => moldTxAcceptedJson(JSON.stringify({ accepted: true, agreeing: [] }), 2),
    "invalid_wasm_json"
  );
  assertMoldCode(
    () => moldTxAcceptedJson(JSON.stringify({ accepted: true, agreeing: [0, 0] }), 2),
    "invalid_wasm_json"
  );

  // moldWalletRpcError rejects empty code string and flags unknown codes.
  assert.deepEqual(moldWalletRpcError('{"code":"divergence"}', SAMPLE_LIMITS), {
    kind: "kernel_wallet_rpc",
    code: "divergence",
  });
  assert.deepEqual(moldWalletRpcError('{"code":"future_code"}', SAMPLE_LIMITS), {
    kind: "unrecognized_kernel_code",
    rawCode: "future_code",
  });
  assert.equal(moldWalletRpcError('{"code":""}', SAMPLE_LIMITS).kind, "vane");
});

test("uniformBelow rejection-samples unbiased values and handles power-of-2 bounds on draw 1", () => {
  // Reject 0xffff_ffff (>= 0x1_0000_0000 - 1 = 0xffff_ffff for bound=3), accept 5 -> 5 % 3 === 2.
  const c1 = makeScriptedCrypto([0xffff_ffff, 5]);
  assert.equal(uniformBelow(c1, 3), 2);

  // Power-of-2 bounds (`SEC-11`): MUST accept 0xffff_ffff on the very first draw (zero wraparound!).
  for (const bound of [2, 4, 16, 0x1_0000_0000]) {
    const cPow2 = makeScriptedCrypto([0xffff_ffff]);
    assert.equal(uniformBelow(cPow2, bound), 0xffff_ffff % bound);
  }
  assert.equal(uniformBelow(makeScriptedCrypto([]), 1), 0);

  for (const bad of [0, -1, 1.5, 0x1_0000_0001]) {
    assertMoldCode(() => uniformBelow(webcrypto, bad), "invalid_random_bound");
  }
});

test("buildBalanceAttemptSchedule produces exact scripted schedule and excludes real when real ranks lowest in pool", async () => {
  const salt = new Uint8Array(32).fill(0x42);
  const pool = [DIGEST_A, DIGEST_B, DIGEST_C, DIGEST_D, DIGEST_E, DIGEST_F];

  // 1. Exact scripted CSPRNG test (`TC-04`): pins cohort, exact shuffle order, and exact per-slot jitter.
  //    2 upstreams, decoys = 2 -> 3 slots per upstream -> Fisher-Yates draws (bound=3, bound=2) + 3 jitter draws (bound=11).
  const draws = [
    // Upstream 0: swap(2, 0), swap(1, 1) -> [decoy1, decoy0, real]; jitters: [7, 2, 9]
    0, 1, 7, 2, 9,
    // Upstream 1: swap(2, 2), swap(1, 0) -> [decoy0, real, decoy1]; jitters: [0, 10, 4]
    2, 0, 0, 10, 4,
  ];
  const privacy = { mode: "static_pool", decoys: 2, jitterMs: 10, decoyPool: pool };
  const sched = await buildBalanceAttemptSchedule({
    sessionSalt: salt,
    realFirstName: DIGEST_A,
    upstreamCount: 2,
    privacy,
    cryptoImpl: makeScriptedCrypto(draws),
  });

  // Independently compute expected top-2 sticky decoys per upstream via SHA-256.
  const expectedCohort = async (upstreamIdx) => {
    const enc = new TextEncoder();
    const dom = enc.encode("nocket.web.decoy-cohort.v1");
    const realB = enc.encode(DIGEST_A);
    const items = [];
    for (const c of pool.filter((x) => x !== DIGEST_A)) {
      const cb = enc.encode(c);
      const buf = new Uint8Array(dom.length + 32 + 2 + realB.length + 1 + cb.length);
      let o = 0;
      buf.set(dom, o); o += dom.length;
      buf.set(salt, o); o += 32;
      buf[o++] = (upstreamIdx >> 8) & 0xff;
      buf[o++] = upstreamIdx & 0xff;
      buf.set(realB, o); o += realB.length;
      buf[o++] = 0x00;
      buf.set(cb, o);
      const h = new Uint8Array(await webcrypto.subtle.digest("SHA-256", buf));
      items.push({ c, h });
    }
    items.sort((a, b) => {
      for (let i = 0; i < 32; i += 1) {
        if (a.h[i] !== b.h[i]) return a.h[i] - b.h[i];
      }
      return 0;
    });
    return [items[0].c, items[1].c];
  };
  const u0Decoys = await expectedCohort(0);
  const u1Decoys = await expectedCohort(1);
  assert.notDeepEqual(u0Decoys, u1Decoys, "independent upstreams should pick distinct sticky cohorts");

  assert.deepEqual(sched[0], [
    { firstName: u0Decoys[1], isReal: false, jitterMs: 7 },
    { firstName: u0Decoys[0], isReal: false, jitterMs: 2 },
    { firstName: DIGEST_A, isReal: true, jitterMs: 9 },
  ]);
  assert.deepEqual(sched[1], [
    { firstName: u1Decoys[0], isReal: false, jitterMs: 0 },
    { firstName: DIGEST_A, isReal: true, jitterMs: 10 },
    { firstName: u1Decoys[1], isReal: false, jitterMs: 4 },
  ]);

  // 2. TC-13 real-in-pool hazard: force SHA-256 to rank DIGEST_A lowest (0x00...) so removing
  //    `cand !== realFirstName` would pick DIGEST_A as a decoy!
  const minPoolWithReal = [DIGEST_A, DIGEST_B, DIGEST_C]; // exact length === decoys(2) + 1
  const rankRealLowestCrypto = makeScriptedCrypto([0, 0, 0, 0, 0], async (_alg, data) => {
    const bytes = new Uint8Array(data);
    const tail = new TextDecoder().decode(bytes.subarray(bytes.lastIndexOf(0x00) + 1));
    const out = new Uint8Array(32).fill(tail === DIGEST_A ? 0x00 : 0x55);
    return out.buffer;
  });
  const realInPoolSched = await buildBalanceAttemptSchedule({
    sessionSalt: salt,
    realFirstName: DIGEST_A,
    upstreamCount: 1,
    privacy: { mode: "static_pool", decoys: 2, jitterMs: 0, decoyPool: minPoolWithReal },
    cryptoImpl: rankRealLowestCrypto,
  });
  assert.equal(realInPoolSched[0].length, 3);
  const realSlots = realInPoolSched[0].filter((s) => s.firstName === DIGEST_A);
  assert.equal(realSlots.length, 1);
  assert.equal(realSlots[0].isReal, true);
  assert.deepEqual(
    realInPoolSched[0]
      .filter((s) => !s.isReal)
      .map((s) => s.firstName)
      .sort(),
    [DIGEST_B, DIGEST_C].sort()
  );
});

const WASM_DIR = process.env.NOCKET_WASM_NODEJS_DIR;
const PACKS_DIR = process.env.NOCKET_TEST_PACKS_DIR;

if (WASM_DIR && PACKS_DIR) {
  const require = createRequire(import.meta.url);
  const wasm = require(path.resolve(WASM_DIR, "nocket_wasm.js"));
  const liveLimits = moldKernelLimits(wasm.kernelLimitsJson());
  const walletMeta = JSON.parse(
    readFileSync(path.resolve(PACKS_DIR, "wallet_rpc_meta.json"), "utf8")
  );
  const balP1U0 = readFileSync(path.resolve(PACKS_DIR, "wallet_balance_p1_u0.bin"));
  const balP1U1 = readFileSync(path.resolve(PACKS_DIR, "wallet_balance_p1_u1.bin"));
  const balP2 = readFileSync(path.resolve(PACKS_DIR, "wallet_balance_p2.bin"));
  const sendAck = readFileSync(path.resolve(PACKS_DIR, "wallet_send_ack.bin"));
  const sendPokeFailed = readFileSync(path.resolve(PACKS_DIR, "wallet_send_poke_failed.bin"));
  const txAccTrue = readFileSync(path.resolve(PACKS_DIR, "wallet_tx_accepted_true.bin"));
  const txAccFalse = readFileSync(path.resolve(PACKS_DIR, "wallet_tx_accepted_false.bin"));
  const rawTxV1 = readFileSync(path.resolve(PACKS_DIR, "wallet_raw_tx_v1.bin"));

  const FULL_DECOY_POOL = [
    walletMeta.first_name, // real is in pool too (`TC-13`)
    DIGEST_B,
    DIGEST_C,
    DIGEST_D,
    DIGEST_E,
    DIGEST_F,
  ];

  test("createWalletRpcClient pre-validates canonical decoyPool against WASM at construction (SEC-01)", () => {
    // `"z".repeat(55)` passes JS `parseBase58Digest` regex + length <= 55, but exceeds Goldilocks P^5
    // in WASM `Digest::from_base58`! Must fail closed with redacted `invalid_wallet_rpc_config`.
    assertMoldCode(
      () =>
        createWalletRpcClient({
          wasm,
          limits: liveLimits,
          config: {
            rpcOrigins: ["https://rpc0.example"],
            requiredK: 1,
            privacy: {
              mode: "static_pool",
              decoys: 1,
              jitterMs: 0,
              decoyPool: [DIGEST_B, "z".repeat(55)],
            },
          },
          fetchImpl: async () => {
            throw new Error("must not fetch");
          },
          cryptoImpl: webcrypto,
        }),
      "invalid_wallet_rpc_config"
    );
  });

  test("production-path stickiness across 2 polls, jitter sleep tracking, jitterMs=0, and explicit mode=off", async () => {
    const emptyFrame = makeEmptyBalanceFrame(200, 7);

    // 1. Default CSPRNG client: 2 polls must send IDENTICAL decoy sets per upstream (`TC-05`).
    const capturedByPoll = [[[], []], [[], []]];
    let pollIdx = 0;
    const recordedSleeps = [];
    const client = createWalletRpcClient({
      wasm,
      limits: liveLimits,
      config: {
        rpcOrigins: ["https://rpc0.example", "https://rpc1.example"],
        requiredK: 2,
        privacy: {
          mode: "static_pool",
          decoys: 2,
          jitterMs: 10,
          decoyPool: FULL_DECOY_POOL,
        },
      },
      fetchImpl: async (url, init) => {
        const upIdx = url.startsWith("https://rpc0.example") ? 0 : 1;
        const fn = decodeFirstNameFromBalanceRequestFrame(init.body);
        if (fn !== walletMeta.first_name) {
          capturedByPoll[pollIdx][upIdx].push(fn);
        }
        return makeGrpcWebResponse(emptyFrame);
      },
      cryptoImpl: webcrypto,
      sleepImpl: async (ms) => {
        recordedSleeps.push(ms);
      },
    });

    pollIdx = 0;
    const r1 = await client.fetchBalanceByFirstName(walletMeta.first_name);
    pollIdx = 1;
    const r2 = await client.fetchBalanceByFirstName(walletMeta.first_name);
    assert.equal(r1.ok, true);
    assert.equal(r2.ok, true);
    for (let u = 0; u < 2; u += 1) {
      assert.equal(capturedByPoll[0][u].length, 2);
      assert.equal(capturedByPoll[1][u].length, 2);
      assert.deepEqual([...capturedByPoll[0][u]].sort(), [...capturedByPoll[1][u]].sort());
    }
    assert.ok(recordedSleeps.every((ms) => ms >= 1 && ms <= 10));

    // Different sessionSalt yields a different cohort (check across a larger pool).
    const saltA = new Uint8Array(32).fill(0x11);
    const saltB = new Uint8Array(32).fill(0x22);
    const captureWithSalt = async (salt) => {
      const seen = [];
      const c = createWalletRpcClient({
        wasm,
        limits: liveLimits,
        sessionSalt: salt,
        config: {
          rpcOrigins: ["https://rpc0.example"],
          requiredK: 1,
          privacy: {
            mode: "static_pool",
            decoys: 2,
            jitterMs: 0,
            decoyPool: FULL_DECOY_POOL,
          },
        },
        fetchImpl: async (_url, init) => {
          const fn = decodeFirstNameFromBalanceRequestFrame(init.body);
          if (fn !== walletMeta.first_name) seen.push(fn);
          return makeGrpcWebResponse(emptyFrame);
        },
        cryptoImpl: webcrypto,
        sleepImpl: async () => {
          throw new Error("jitterMs=0 must not call sleepImpl");
        },
      });
      const res = await c.fetchBalanceByFirstName(walletMeta.first_name);
      assert.equal(res.ok, true);
      assert.equal(seen.length, 2);
      return seen.sort();
    };
    const cohA = await captureWithSalt(saltA);
    const cohB = await captureWithSalt(saltB);
    assert.notDeepEqual(cohA, cohB);

    // 2. Explicit `privacy: { mode: "off" }` (`TC-06`) -> 1 POST per upstream, 0 decoys, 0 sleeps.
    const offCalls = [];
    const offSleeps = [];
    const offClient = createWalletRpcClient({
      wasm,
      limits: liveLimits,
      config: {
        rpcOrigins: ["https://rpc0.example", "https://rpc1.example"],
        requiredK: 2,
        privacy: { mode: "off" },
      },
      fetchImpl: async (url, init) => {
        offCalls.push({ url, fn: decodeFirstNameFromBalanceRequestFrame(init.body) });
        return makeGrpcWebResponse(emptyFrame);
      },
      cryptoImpl: webcrypto,
      sleepImpl: async (ms) => {
        offSleeps.push(ms);
      },
    });
    const offRes = await offClient.fetchBalanceByFirstName(walletMeta.first_name);
    assert.equal(offRes.ok, true);
    assert.equal(offCalls.length, 2);
    assert.deepEqual(
      offCalls.map((c) => c.fn),
      [walletMeta.first_name, walletMeta.first_name]
    );
    assert.equal(offSleeps.length, 0);
  });

  test("2-of-2 multi-page covered balance enforces sequential dispatch, decoy drain/isolation, exact pageLimit, and page cap", async () => {
    const inFlightPerUpstream = [0, 0];
    let maxConcurrentPerUpstream = 0;
    let totalDecoyBodyReads = 0;
    let page1Requests = 0;
    const page2Upstreams = [];
    const sleepLog = [];

    // Scripted RNG so every page-1 jitter & page-2 jitter is strictly > 0 and verifiable (`TC-09`).
    const draws = [
      // Page 1 up0: 2 shuffle + 3 jitters [3, 4, 5]
      1, 0, 3, 4, 5,
      // Page 1 up1: 2 shuffle + 3 jitters [6, 7, 8]
      0, 1, 6, 7, 8,
      // Page 2 up0 & up1 jitters: [9, 10]
      9, 10,
    ];
    const client = createWalletRpcClient({
      wasm,
      limits: liveLimits,
      sessionSalt: new Uint8Array(32).fill(0x33),
      config: {
        rpcOrigins: ["https://rpc0.example", "https://rpc1.example"],
        requiredK: 2,
        privacy: {
          mode: "static_pool",
          decoys: 2,
          jitterMs: 10,
          decoyPool: FULL_DECOY_POOL,
        },
      },
      fetchImpl: async (url, init) => {
        const upIdx = url.startsWith("https://rpc0.example") ? 0 : 1;
        inFlightPerUpstream[upIdx] += 1;
        maxConcurrentPerUpstream = Math.max(maxConcurrentPerUpstream, inFlightPerUpstream[upIdx]);
        try {
          const fn = decodeFirstNameFromBalanceRequestFrame(init.body);
          const { limit, token } = decodePageLimitFromBalanceRequestFrame(init.body);
          assert.equal(limit, 50, "every real and decoy request must carry exact pageLimit");

          if (token === "") {
            page1Requests += 1;
            if (fn !== walletMeta.first_name) {
              // Decoy 0 returns HTTP 500 (isolated); decoy 1 returns HTTP 200 whose body MUST drain.
              if (fn === DIGEST_B) {
                return new Response(new Uint8Array(0), { status: 500 });
              }
              const decoyPayload = makeEmptyBalanceFrame(200, 9);
              const stream = new ReadableStream({
                start(controller) {
                  controller.enqueue(decoyPayload);
                  controller.close();
                  totalDecoyBodyReads += 1;
                },
              });
              return new Response(stream, {
                status: 200,
                headers: { "content-type": "application/grpc-web+proto" },
              });
            }
            return makeGrpcWebResponse(upIdx === 0 ? balP1U0 : balP1U1);
          }

          page2Upstreams.push({ upIdx, token });
          assert.equal(token, upIdx === 0 ? 'tok"0' : "tok\\1");
          return makeGrpcWebResponse(balP2);
        } finally {
          inFlightPerUpstream[upIdx] -= 1;
        }
      },
      cryptoImpl: makeScriptedCrypto(draws),
      sleepImpl: async (ms) => {
        sleepLog.push(ms);
      },
    });

    const res = await client.fetchBalanceByFirstName(walletMeta.first_name, { pageLimit: 50 });
    assert.equal(res.ok, true);
    assert.equal(maxConcurrentPerUpstream, 1, "per-upstream slots MUST dispatch sequentially");
    assert.equal(page1Requests, 6, "all 2*(1+2)=6 page-1 slots must drain");
    assert.ok(totalDecoyBodyReads >= 1);
    assert.equal(page2Upstreams.length, 2);
    assert.deepEqual([...sleepLog].sort((a, b) => a - b), [3, 4, 5, 6, 7, 8, 9, 10]);

    assert.equal(res.height, 18446744073709551615n);
    assert.equal(res.blockId, walletMeta.block_id);
    assert.deepEqual(res.agreeing, [0, 1]);
    assert.equal(res.pagesFetched, 2);
    assert.equal(res.notes.length, 2);
    assert.deepEqual(res.notes[0], {
      noteId: `${walletMeta.first_name}:${walletMeta.last_p1}`,
      version: 1,
      originPage: 18446744073709551615n,
      nameFirst: walletMeta.first_name,
      nameLast: walletMeta.last_p1,
      assetsNicks: 18446744073709551615n,
      noteData: [{ key: 'a"b\\c\n\u0000', blobB64: "+/8=" }],
      protoNoteB64: walletMeta.canonical_p1_proto_note_b64,
    });
    assert.equal(res.notes[1].assetsNicks, 65536n);

    // Pagination cap fail-closed (`TC-14`, `SEC-12`): maxWalletBalancePages = 1 on 2-page fixture!
    const cappedClient = createWalletRpcClient({
      wasm,
      limits: { ...liveLimits, maxWalletBalancePages: 1 },
      config: {
        rpcOrigins: ["https://rpc0.example", "https://rpc1.example"],
        requiredK: 2,
        privacy: { mode: "off" },
      },
      fetchImpl: async (url) =>
        makeGrpcWebResponse(url.startsWith("https://rpc0.example") ? balP1U0 : balP1U1),
      cryptoImpl: webcrypto,
    });
    const cappedRes = await cappedClient.fetchBalanceByFirstName(walletMeta.first_name);
    assert.equal(cappedRes.ok, false);
    assert.equal(cappedRes.error.kind, "vane");
    assert.equal(cappedRes.error.code, "too_many_balance_pages");
  });

  test("height_skew retries with exact jittered backoff while divergence never retries (TC-12)", async () => {
    const f100 = makeEmptyBalanceFrame(100, 1);
    const f102 = makeEmptyBalanceFrame(102, 2);
    const f100Conflict = makeEmptyBalanceFrame(100, 9);

    // 1. Static pool jitterMs = 20: attempt 1 skews -> sleeps exact 300 + drawnJitter(17) -> attempt 2 succeeds.
    let attemptCalls = 0;
    const sleeps = [];
    const draws = [
      // Attempt 1 (decoys=1, 2 upstreams): 2*(1 shuffle + 2 jitters) = 6 draws
      0, 1, 2, 1, 3, 4,
      // Retry backoff jitter draw (bound = 21): 17 -> sleep = 317!
      17,
      // Attempt 2: 6 draws
      1, 5, 6, 0, 7, 8,
    ];
    const skewClient = createWalletRpcClient({
      wasm,
      limits: liveLimits,
      sessionSalt: new Uint8Array(32).fill(0x55),
      config: {
        rpcOrigins: ["https://rpc0.example", "https://rpc1.example"],
        requiredK: 2,
        maxHeightSkew: 2,
        maxSkewRetries: 1,
        privacy: {
          mode: "static_pool",
          decoys: 1,
          jitterMs: 20,
          decoyPool: [DIGEST_B, DIGEST_C],
        },
      },
      fetchImpl: async (url, init) => {
        const upIdx = url.startsWith("https://rpc0.example") ? 0 : 1;
        const fn = decodeFirstNameFromBalanceRequestFrame(init.body);
        if (fn !== walletMeta.first_name) {
          return makeGrpcWebResponse(f100);
        }
        attemptCalls += 1;
        if (attemptCalls <= 2) {
          return makeGrpcWebResponse(upIdx === 0 ? f100 : f102);
        }
        return makeGrpcWebResponse(f102);
      },
      cryptoImpl: makeScriptedCrypto(draws),
      sleepImpl: async (ms) => {
        sleeps.push(ms);
      },
    });
    const skewRes = await skewClient.fetchBalanceByFirstName(walletMeta.first_name);
    assert.equal(skewRes.ok, true);
    assert.equal(skewRes.height, 102n);
    assert.ok(
      sleeps.includes(SKEW_RETRY_BACKOFF_MS + 17),
      `expected exact retry sleep ${SKEW_RETRY_BACKOFF_MS + 17}, got ${JSON.stringify(sleeps)}`
    );

    // 2. jitterMs = 0 skew retry records exact 300ms backoff (`TC-12`).
    let zeroCalls = 0;
    const zeroSleeps = [];
    const zeroClient = createWalletRpcClient({
      wasm,
      limits: liveLimits,
      config: {
        rpcOrigins: ["https://rpc0.example", "https://rpc1.example"],
        requiredK: 2,
        maxHeightSkew: 2,
        maxSkewRetries: 1,
        privacy: { mode: "static_pool", decoys: 1, jitterMs: 0, decoyPool: [DIGEST_B, DIGEST_C] },
      },
      fetchImpl: async (url, init) => {
        const upIdx = url.startsWith("https://rpc0.example") ? 0 : 1;
        if (decodeFirstNameFromBalanceRequestFrame(init.body) !== walletMeta.first_name) {
          return makeGrpcWebResponse(f100);
        }
        zeroCalls += 1;
        return makeGrpcWebResponse(zeroCalls <= 2 ? (upIdx === 0 ? f100 : f102) : f102);
      },
      cryptoImpl: webcrypto,
      sleepImpl: async (ms) => {
        zeroSleeps.push(ms);
      },
    });
    const zeroRes = await zeroClient.fetchBalanceByFirstName(walletMeta.first_name);
    assert.equal(zeroRes.ok, true);
    assert.deepEqual(zeroSleeps, [SKEW_RETRY_BACKOFF_MS]);

    // 3. Hard divergence NEVER retries.
    let divFetchCount = 0;
    const divClient = createWalletRpcClient({
      wasm,
      limits: liveLimits,
      config: {
        rpcOrigins: ["https://rpc0.example", "https://rpc1.example"],
        requiredK: 2,
        maxSkewRetries: 3,
        privacy: { mode: "off" },
      },
      fetchImpl: async (url) => {
        divFetchCount += 1;
        return makeGrpcWebResponse(url.startsWith("https://rpc0.example") ? f100 : f100Conflict);
      },
      cryptoImpl: webcrypto,
    });
    const divRes = await divClient.fetchBalanceByFirstName(walletMeta.first_name);
    assert.deepEqual(divRes, {
      ok: false,
      error: { kind: "kernel_wallet_rpc", code: "divergence" },
    });
    assert.equal(divFetchCount, 2);
  });

  test("zero-leakage pre-validation, broadcastTransaction, and checkTransactionAccepted", async () => {
    let fetchCount = 0;
    const client = createWalletRpcClient({
      wasm,
      limits: liveLimits,
      config: {
        rpcOrigins: ["https://rpc0.example", "https://rpc1.example"],
        requiredK: 2,
        privacy: { mode: "static_pool", decoys: 1, jitterMs: 0, decoyPool: [DIGEST_B, DIGEST_C] },
      },
      fetchImpl: async () => {
        fetchCount += 1;
        throw new Error("must not call fetch");
      },
      cryptoImpl: webcrypto,
    });

    // Legacy v0 Schnorr pubkey (exact canonical 132-char bs58([0x01, 0x00*96])) -> exact kernel code + fetchCount === 0.
    const legacyPubkey =
      "2XBmFA5EdCHrrDcUApnMG1rj98soCzPfRyo9s24FpguVCyRD3ZidJ1DBN6tKn3zsh8Lp9xjpfxXRn9MHsUF3cGrzDgWgBx3x2fzEC6EQ5xdR8t4CR1vBXTBvrrx86kpLChbd";
    const pubkeyRes = await client.fetchBalanceByFirstName(legacyPubkey);
    assert.deepEqual(pubkeyRes, {
      ok: false,
      error: { kind: "kernel_wallet_rpc", code: "unsupported_legacy_pubkey" },
    });
    assert.equal(fetchCount, 0);

    // pageLimit = 2**32 refused before WASM u32 wrap (`SEC-07`).
    const badLimRes = await client.fetchBalanceByFirstName(walletMeta.first_name, {
      pageLimit: 2 ** 32,
    });
    assert.equal(badLimRes.ok, false);
    assert.equal(badLimRes.error.kind, "vane");
    assert.equal(badLimRes.error.code, "invalid_page_limit");
    assert.equal(fetchCount, 0);

    // Pre-aborted signal -> aborted + fetchCount === 0 (`SEC-08`).
    const ac = new AbortController();
    ac.abort("user_cancel");
    const abRes = await client.fetchBalanceByFirstName(walletMeta.first_name, {
      signal: ac.signal,
    });
    assert.equal(abRes.ok, false);
    assert.equal(abRes.error.code, "aborted");
    assert.equal(fetchCount, 0);

    // Tampered raw_tx (wrong tx_id) -> exact kernel inconsistent_field + fetchCount === 0 (`TC-08`).
    const badSendRes = await client.broadcastTransaction(DIGEST_B, rawTxV1);
    assert.deepEqual(badSendRes, {
      ok: false,
      error: { kind: "kernel_wallet_rpc", code: "inconsistent_field" },
    });
    assert.equal(fetchCount, 0);

    // 1-of-2 broadcastTransaction with poke_failed: sends ONCE per upstream (zero retries).
    let bcastCalls = 0;
    const bcastClient = createWalletRpcClient({
      wasm,
      limits: liveLimits,
      config: {
        rpcOrigins: ["https://rpc0.example", "https://rpc1.example"],
        requiredK: 2,
        privacy: { mode: "off" },
      },
      fetchImpl: async (url) => {
        bcastCalls += 1;
        return makeGrpcWebResponse(url.startsWith("https://rpc0.example") ? sendAck : sendPokeFailed);
      },
      cryptoImpl: webcrypto,
    });
    const bcastRes = await bcastClient.broadcastTransaction(walletMeta.tx_id, rawTxV1);
    assert.equal(bcastCalls, 2);
    assert.deepEqual(bcastRes, {
      ok: true,
      requiredK: 2,
      acceptedCount: 1,
      quorumMet: false,
      accepted: [0],
      failed: [{ upstreamId: 1, reason: "operator_error", operatorCode: "poke_failed" }],
      perUpstream: [
        {
          upstreamId: 0,
          origin: "https://rpc0.example",
          ok: true,
          reason: null,
          operatorCode: null,
        },
        {
          upstreamId: 1,
          origin: "https://rpc1.example",
          ok: false,
          reason: "operator_error",
          operatorCode: "poke_failed",
        },
      ],
    });

    // checkTransactionAccepted: split -> propagation_skew; 2-of-3 with HTTP grpc-status: 14 -> ok.
    const splitClient = createWalletRpcClient({
      wasm,
      limits: liveLimits,
      config: {
        rpcOrigins: ["https://rpc0.example", "https://rpc1.example"],
        requiredK: 2,
        privacy: { mode: "off" },
      },
      fetchImpl: async (url) =>
        makeGrpcWebResponse(url.startsWith("https://rpc0.example") ? txAccTrue : txAccFalse),
      cryptoImpl: webcrypto,
    });
    assert.deepEqual(await splitClient.checkTransactionAccepted(walletMeta.tx_id), {
      ok: false,
      error: { kind: "kernel_wallet_rpc", code: "propagation_skew" },
    });

    const threeClient = createWalletRpcClient({
      wasm,
      limits: liveLimits,
      config: {
        rpcOrigins: ["https://rpc0.example", "https://rpc1.example", "https://rpc2.example"],
        requiredK: 2,
        privacy: { mode: "off" },
      },
      fetchImpl: async (url) => {
        if (url.startsWith("https://rpc2.example")) {
          return makeGrpcWebResponse(new Uint8Array(5), { "grpc-status": "14" });
        }
        return makeGrpcWebResponse(txAccTrue);
      },
      cryptoImpl: webcrypto,
    });
    assert.deepEqual(await threeClient.checkTransactionAccepted(walletMeta.tx_id), {
      ok: true,
      accepted: true,
      agreeing: [0, 1],
    });

    // Non-abort sleepImpl rejection on a decoy slot MUST fail closed (never skip decoy and send real).
    let leakedAfterSleepThrow = 0;
    const sleepFailClient = createWalletRpcClient({
      wasm,
      limits: liveLimits,
      sessionSalt: new Uint8Array(32).fill(0x99),
      config: {
        rpcOrigins: ["https://rpc0.example"],
        requiredK: 1,
        privacy: {
          mode: "static_pool",
          decoys: 1,
          jitterMs: 10,
          decoyPool: [DIGEST_B, DIGEST_C],
        },
      },
      // Shuffle draw 0 swaps real [0] with decoy [1], so decoy runs FIRST; jitters [5, 6].
      cryptoImpl: makeScriptedCrypto([0, 5, 6]),
      sleepImpl: async () => {
        throw new Error("timer subsystem unavailable");
      },
      fetchImpl: async () => {
        leakedAfterSleepThrow += 1;
        return makeGrpcWebResponse(makeEmptyBalanceFrame(100, 1));
      },
    });
    const sleepFailRes = await sleepFailClient.fetchBalanceByFirstName(walletMeta.first_name);
    assert.equal(sleepFailRes.ok, false);
    assert.equal(sleepFailRes.error.kind, "vane");
    assert.equal(sleepFailRes.error.code, "wallet_rpc_error");
    assert.equal(leakedAfterSleepThrow, 0, "must not send real slot uncovered when decoy sleep fails");
  });
}
