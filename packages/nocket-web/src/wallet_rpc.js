// Pure browser wallet RPC vane & sticky-cohort k-anonymity coordinator over `nocket-wasm`.
//
// Workspace Laws:
// - Zero protobuf decoding, zero quorum math, zero `Math.random()`, zero PII in error strings.
// - All protocol/RPC/page/skew bounds come strictly from `moldKernelLimits(kernelLimitsJson())`.
// - Browser-only privacy & retry policy constants live exclusively in this module (`TC-01`).

import { MAX_WATCH_INPUT_LEN } from "./filters.js";
import {
  assertExactOwnKeys,
  DEFAULT_RPC_TIMEOUT_MS,
  isPlainObject,
  PackMoldError,
  parseBase58Digest,
  parseCanonicalU64String,
  parseMirrorOrigin,
  parsePositiveSafeInt,
  parseSafeNonNegInt,
  postGrpcWebUnary,
  toVaneError,
} from "./packs.js";

// Browser-vane privacy & retry policy constants (unowned by zero-I/O `nocket-core` / `nocket-wasm`).
export const MAX_PRIVACY_DECOYS = 15;
export const MAX_PRIVACY_JITTER_MS = 2_000;
export const MAX_STATIC_DECOY_POOL_SIZE = 1_024;
export const MAX_WALLET_COHORT_IDENTITIES = 64;
export const MAX_CACHED_IDENTITY_COHORTS = 1_024;
export const DEFAULT_MAX_SKEW_RETRIES = 3;
export const MAX_SKEW_RETRIES = 5;
export const SKEW_RETRY_BACKOFF_MS = 300;
export const MIN_RPC_TIMEOUT_MS = 1_000;
export const MAX_RPC_TIMEOUT_MS = 120_000;

const COHORT_DOMAIN_BYTES = new TextEncoder().encode("nocket.web.decoy-cohort.v1");
const PARTITION_DOMAIN_BYTES = new TextEncoder().encode("nocket.web.decoy-partition.v1");
const UTF8_ENCODER = new TextEncoder();
const UINT32_MOD = 0x1_0000_0000;

const CONFIG_ALLOWED_KEYS = new Set([
  "rpcOrigins",
  "requiredK",
  "privacy",
  "maxHeightSkew",
  "rpcTimeoutMs",
  "maxSkewRetries",
]);
const PRIVACY_OFF_KEYS = new Set(["mode"]);
const PRIVACY_STATIC_POOL_ALLOWED_KEYS = new Set([
  "mode",
  "decoys",
  "jitterMs",
  "decoyPool",
  "walletIdentities",
]);

const BALANCE_PAGE_KEYS = new Set([
  "height",
  "block_id",
  "agreeing",
  "has_more",
  "next_page_tokens",
  "notes",
]);
const BALANCE_NOTE_KEYS = new Set([
  "version",
  "origin_page",
  "name_first",
  "name_last",
  "assets",
  "note_data",
  "proto_note_b64",
]);
const NOTE_DATA_ENTRY_KEYS = new Set(["key", "blob_b64"]);
const BROADCAST_KEYS = new Set([
  "required_k",
  "accepted_count",
  "quorum_met",
  "accepted",
  "failed",
]);
const BROADCAST_FAILED_KEYS = new Set(["upstream_id", "reason", "operator_code"]);
const VALID_BROADCAST_REASONS = new Set(["timeout", "transport", "operator_error", "mold_error"]);
const TX_ACCEPTED_KEYS = new Set(["accepted", "agreeing"]);

const B64_STD_DECODE = (() => {
  const table = new Int16Array(128).fill(-1);
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  for (let i = 0; i < alphabet.length; i += 1) {
    table[alphabet.charCodeAt(i)] = i;
  }
  return table;
})();

/**
 * Total RFC 4648 standard Base64 decoder (`TC-03`, `SEC-10`).
 * Rejects non-standard chars (`-`, `_`, whitespace), invalid length/padding, non-zero trailing
 * padding bits, and empty input when `allowEmpty === false`.
 */
export function decodeCanonicalBase64Std(raw, { allowEmpty = true } = {}) {
  if (typeof raw !== "string") {
    throw new PackMoldError("invalid_wasm_json", "base64 value must be a string");
  }
  if (raw.length === 0) {
    if (!allowEmpty) {
      throw new PackMoldError("invalid_wasm_json", "base64 value must be non-empty");
    }
    return new Uint8Array(0);
  }
  if (raw.length % 4 !== 0) {
    throw new PackMoldError("invalid_wasm_json", "base64 length must be a multiple of 4");
  }

  let pad = 0;
  if (raw.charCodeAt(raw.length - 1) === 61 /* '=' */) {
    pad = 1;
    if (raw.charCodeAt(raw.length - 2) === 61 /* '=' */) {
      pad = 2;
    }
  }
  const outLen = (raw.length / 4) * 3 - pad;
  const out = new Uint8Array(outLen);
  let outIdx = 0;

  for (let i = 0; i < raw.length; i += 4) {
    const isLast = i + 4 === raw.length;
    const c0 = raw.charCodeAt(i);
    const c1 = raw.charCodeAt(i + 1);
    const c2 = raw.charCodeAt(i + 2);
    const c3 = raw.charCodeAt(i + 3);

    if (c0 >= 128 || c1 >= 128 || c2 >= 128 || c3 >= 128) {
      throw new PackMoldError("invalid_wasm_json", "non-ASCII character in base64");
    }
    const v0 = B64_STD_DECODE[c0];
    const v1 = B64_STD_DECODE[c1];
    if (v0 < 0 || v1 < 0) {
      throw new PackMoldError("invalid_wasm_json", "invalid character in base64");
    }

    if (isLast && pad === 2) {
      if (c2 !== 61 || c3 !== 61) {
        throw new PackMoldError("invalid_wasm_json", "malformed base64 padding");
      }
      if ((v1 & 0x0f) !== 0) {
        throw new PackMoldError("invalid_wasm_json", "non-zero trailing base64 padding bits");
      }
      out[outIdx] = (v0 << 2) | (v1 >> 4);
      outIdx += 1;
    } else if (isLast && pad === 1) {
      const v2 = B64_STD_DECODE[c2];
      if (v2 < 0 || c3 !== 61) {
        throw new PackMoldError("invalid_wasm_json", "malformed base64 padding");
      }
      if ((v2 & 0x03) !== 0) {
        throw new PackMoldError("invalid_wasm_json", "non-zero trailing base64 padding bits");
      }
      out[outIdx] = (v0 << 2) | (v1 >> 4);
      out[outIdx + 1] = ((v1 & 0x0f) << 4) | (v2 >> 2);
      outIdx += 2;
    } else {
      const v2 = B64_STD_DECODE[c2];
      const v3 = B64_STD_DECODE[c3];
      if (v2 < 0 || v3 < 0) {
        throw new PackMoldError("invalid_wasm_json", "invalid character or misplaced padding in base64");
      }
      out[outIdx] = (v0 << 2) | (v1 >> 4);
      out[outIdx + 1] = ((v1 & 0x0f) << 4) | (v2 >> 2);
      out[outIdx + 2] = ((v2 & 0x03) << 6) | v3;
      outIdx += 3;
    }
  }

  return out;
}

function parseJsonObject(rawJson, label) {
  if (typeof rawJson !== "string") {
    throw new PackMoldError("invalid_wasm_json", `${label} must be a string`);
  }
  let parsed;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    throw new PackMoldError("invalid_wasm_json", `${label} is invalid JSON`);
  }
  if (!isPlainObject(parsed)) {
    throw new PackMoldError("invalid_wasm_json", `${label} must be a plain object`);
  }
  return parsed;
}

function parseStrictlyAscendingUpstreamIds(raw, upstreamCount, { allowEmpty = false, label }) {
  if (!Array.isArray(raw)) {
    throw new PackMoldError("invalid_wasm_json", `${label} must be an array`);
  }
  if (!allowEmpty && raw.length === 0) {
    throw new PackMoldError("invalid_wasm_json", `${label} must be non-empty`);
  }
  const out = [];
  let prev = -1;
  for (let i = 0; i < raw.length; i += 1) {
    const id = parseSafeNonNegInt(raw[i], "invalid_wasm_json", `${label}[${i}]`);
    if (id >= upstreamCount) {
      throw new PackMoldError("invalid_wasm_json", `${label}[${i}] exceeds upstreamCount`);
    }
    if (id <= prev) {
      throw new PackMoldError("invalid_wasm_json", `${label} must be strictly ascending`);
    }
    prev = id;
    out.push(id);
  }
  return Object.freeze(out);
}

/**
 * Total mold for `createWalletRpcClient` config (`TC-02`, `SEC-01`, `SEC-03`).
 * Requires explicit `privacy` (`{ mode: "off" }` or `{ mode: "static_pool", decoys, jitterMs, decoyPool }`).
 */
export function parseWalletRpcConfig(raw, limits) {
  if (!isPlainObject(raw)) {
    throw new PackMoldError("invalid_wallet_rpc_config", "wallet RPC config must be a plain object");
  }
  for (const key of Object.keys(raw)) {
    if (!CONFIG_ALLOWED_KEYS.has(key)) {
      throw new PackMoldError("invalid_wallet_rpc_config", `unexpected wallet RPC config key: ${key}`);
    }
  }

  if (!Array.isArray(raw.rpcOrigins) || raw.rpcOrigins.length === 0) {
    throw new PackMoldError("invalid_wallet_rpc_config", "rpcOrigins must be a non-empty array");
  }
  if (raw.rpcOrigins.length > limits.maxUpstreams) {
    throw new PackMoldError("invalid_wallet_rpc_config", "rpcOrigins exceeds maxUpstreams");
  }
  const rpcOrigins = [];
  const seenOrigins = new Set();
  for (let i = 0; i < raw.rpcOrigins.length; i += 1) {
    let origin;
    try {
      origin = parseMirrorOrigin(raw.rpcOrigins[i]);
    } catch {
      throw new PackMoldError("invalid_wallet_rpc_config", `rpcOrigins[${i}] is not a valid origin`);
    }
    if (seenOrigins.has(origin)) {
      throw new PackMoldError("invalid_wallet_rpc_config", `duplicate canonical rpcOrigins[${i}]`);
    }
    seenOrigins.add(origin);
    rpcOrigins.push(origin);
  }

  const requiredK = parsePositiveSafeInt(
    raw.requiredK,
    "invalid_wallet_rpc_config",
    "requiredK"
  );
  if (requiredK > rpcOrigins.length) {
    throw new PackMoldError("invalid_wallet_rpc_config", "requiredK exceeds rpcOrigins length");
  }

  const maxHeightSkew =
    raw.maxHeightSkew === undefined
      ? limits.defaultMaxHeightSkew
      : parseSafeNonNegInt(raw.maxHeightSkew, "invalid_wallet_rpc_config", "maxHeightSkew");
  if (maxHeightSkew > limits.maxWalletHeightSkew) {
    throw new PackMoldError("invalid_wallet_rpc_config", "maxHeightSkew exceeds maxWalletHeightSkew");
  }

  const rpcTimeoutMs =
    raw.rpcTimeoutMs === undefined
      ? DEFAULT_RPC_TIMEOUT_MS
      : parsePositiveSafeInt(raw.rpcTimeoutMs, "invalid_wallet_rpc_config", "rpcTimeoutMs");
  if (rpcTimeoutMs < MIN_RPC_TIMEOUT_MS || rpcTimeoutMs > MAX_RPC_TIMEOUT_MS) {
    throw new PackMoldError(
      "invalid_wallet_rpc_config",
      `rpcTimeoutMs must be in [${MIN_RPC_TIMEOUT_MS}, ${MAX_RPC_TIMEOUT_MS}]`
    );
  }

  if (!isPlainObject(raw.privacy)) {
    throw new PackMoldError(
      "invalid_wallet_rpc_config",
      "privacy is required and must be a closed config object"
    );
  }
  let privacy;
  if (raw.privacy.mode === "off") {
    assertExactOwnKeys(raw.privacy, PRIVACY_OFF_KEYS, "invalid_wallet_rpc_config", "privacy");
    privacy = Object.freeze({ mode: "off" });
  } else if (raw.privacy.mode === "static_pool") {
    for (const key of Object.keys(raw.privacy)) {
      if (!PRIVACY_STATIC_POOL_ALLOWED_KEYS.has(key)) {
        throw new PackMoldError(
          "invalid_wallet_rpc_config",
          `unexpected privacy config key: ${key}`
        );
      }
    }
    if (
      !Object.prototype.hasOwnProperty.call(raw.privacy, "decoys") ||
      !Object.prototype.hasOwnProperty.call(raw.privacy, "jitterMs") ||
      !Object.prototype.hasOwnProperty.call(raw.privacy, "decoyPool")
    ) {
      throw new PackMoldError(
        "invalid_wallet_rpc_config",
        "static_pool privacy requires decoys, jitterMs, and decoyPool"
      );
    }
    const decoys = parsePositiveSafeInt(
      raw.privacy.decoys,
      "invalid_wallet_rpc_config",
      "privacy.decoys"
    );
    if (decoys > MAX_PRIVACY_DECOYS) {
      throw new PackMoldError(
        "invalid_wallet_rpc_config",
        `privacy.decoys exceeds ${MAX_PRIVACY_DECOYS}`
      );
    }
    const jitterMs = parseSafeNonNegInt(
      raw.privacy.jitterMs,
      "invalid_wallet_rpc_config",
      "privacy.jitterMs"
    );
    if (jitterMs > MAX_PRIVACY_JITTER_MS) {
      throw new PackMoldError(
        "invalid_wallet_rpc_config",
        `privacy.jitterMs exceeds ${MAX_PRIVACY_JITTER_MS}`
      );
    }
    if (!Array.isArray(raw.privacy.decoyPool)) {
      throw new PackMoldError("invalid_wallet_rpc_config", "privacy.decoyPool must be an array");
    }
    if (raw.privacy.decoyPool.length > MAX_STATIC_DECOY_POOL_SIZE) {
      throw new PackMoldError(
        "invalid_wallet_rpc_config",
        `privacy.decoyPool exceeds ${MAX_STATIC_DECOY_POOL_SIZE}`
      );
    }
    if (raw.privacy.decoyPool.length < decoys + 1) {
      throw new PackMoldError(
        "invalid_wallet_rpc_config",
        "privacy.decoyPool must contain at least decoys + 1 unique digests"
      );
    }
    const decoyPool = [];
    const seenDecoys = new Set();
    for (let i = 0; i < raw.privacy.decoyPool.length; i += 1) {
      let digest;
      try {
        digest = parseBase58Digest(
          raw.privacy.decoyPool[i],
          limits.maxBase58Len,
          "invalid_wallet_rpc_config",
          `privacy.decoyPool[${i}]`
        );
      } catch {
        throw new PackMoldError(
          "invalid_wallet_rpc_config",
          `privacy.decoyPool[${i}] is not a valid base58 digest`
        );
      }
      if (seenDecoys.has(digest)) {
        throw new PackMoldError(
          "invalid_wallet_rpc_config",
          `duplicate entry in privacy.decoyPool at index ${i}`
        );
      }
      seenDecoys.add(digest);
      decoyPool.push(digest);
    }

    let walletIdentities;
    if (raw.privacy.walletIdentities !== undefined) {
      if (!Array.isArray(raw.privacy.walletIdentities) || raw.privacy.walletIdentities.length === 0) {
        throw new PackMoldError(
          "invalid_wallet_rpc_config",
          "privacy.walletIdentities must be a non-empty array when provided"
        );
      }
      if (raw.privacy.walletIdentities.length > MAX_WALLET_COHORT_IDENTITIES) {
        throw new PackMoldError(
          "invalid_wallet_rpc_config",
          `privacy.walletIdentities exceeds ${MAX_WALLET_COHORT_IDENTITIES}`
        );
      }
      const parsedIds = [];
      const seenIds = new Set();
      for (let i = 0; i < raw.privacy.walletIdentities.length; i += 1) {
        let digest;
        try {
          digest = parseBase58Digest(
            raw.privacy.walletIdentities[i],
            limits.maxBase58Len,
            "invalid_wallet_rpc_config",
            `privacy.walletIdentities[${i}]`
          );
        } catch {
          throw new PackMoldError(
            "invalid_wallet_rpc_config",
            `privacy.walletIdentities[${i}] is not a valid base58 digest`
          );
        }
        if (seenIds.has(digest)) {
          throw new PackMoldError(
            "invalid_wallet_rpc_config",
            `duplicate entry in privacy.walletIdentities at index ${i}`
          );
        }
        seenIds.add(digest);
        parsedIds.push(digest);
      }
      const eligibleCount = decoyPool.filter((d) => !seenIds.has(d)).length;
      if (eligibleCount < decoys + 1) {
        throw new PackMoldError(
          "invalid_wallet_rpc_config",
          "privacy.decoyPool has insufficient digests after excluding walletIdentities"
        );
      }
      walletIdentities = Object.freeze(parsedIds);
    }

    const privacyObj = {
      mode: "static_pool",
      decoys,
      jitterMs,
      decoyPool: Object.freeze(decoyPool),
    };
    if (walletIdentities !== undefined) {
      privacyObj.walletIdentities = walletIdentities;
    }
    privacy = Object.freeze(privacyObj);
  } else {
    throw new PackMoldError(
      "invalid_wallet_rpc_config",
      "privacy.mode must be 'off' or 'static_pool'"
    );
  }

  let maxSkewRetries;
  if (privacy.mode === "static_pool") {
    maxSkewRetries =
      raw.maxSkewRetries === undefined
        ? 0
        : parseSafeNonNegInt(raw.maxSkewRetries, "invalid_wallet_rpc_config", "maxSkewRetries");
    if (maxSkewRetries > 0) {
      throw new PackMoldError(
        "invalid_wallet_rpc_config",
        "maxSkewRetries must be 0 when privacy mode is active"
      );
    }
  } else {
    maxSkewRetries =
      raw.maxSkewRetries === undefined
        ? DEFAULT_MAX_SKEW_RETRIES
        : parseSafeNonNegInt(raw.maxSkewRetries, "invalid_wallet_rpc_config", "maxSkewRetries");
    if (maxSkewRetries > MAX_SKEW_RETRIES) {
      throw new PackMoldError(
        "invalid_wallet_rpc_config",
        `maxSkewRetries exceeds ${MAX_SKEW_RETRIES}`
      );
    }
  }

  return Object.freeze({
    rpcOrigins: Object.freeze(rpcOrigins),
    requiredK,
    maxHeightSkew,
    rpcTimeoutMs,
    maxSkewRetries,
    privacy,
  });
}

/**
 * Mold a raw error thrown by wallet RPC WASM bindings or browser transport into a closed error noun.
 */
export function moldWalletRpcError(err, limits) {
  if (typeof err === "string") {
    try {
      const parsed = JSON.parse(err);
      if (
        isPlainObject(parsed) &&
        Object.keys(parsed).length === 1 &&
        typeof parsed.code === "string" &&
        parsed.code.length > 0
      ) {
        if (limits.walletRpcErrorCodes.has(parsed.code)) {
          return Object.freeze({ kind: "kernel_wallet_rpc", code: parsed.code });
        }
        return Object.freeze({ kind: "unrecognized_kernel_code", rawCode: parsed.code });
      }
    } catch {
      // Fall through to generic vane error.
    }
  }
  return toVaneError(err, "wallet_rpc_error");
}

/**
 * Total mold over `NocketBalanceRound.finalizePage()` canonical JSON (`SEC-06`, `TC-03`).
 */
export function moldBalancePageJson(rawJson, limits, upstreamCount) {
  parsePositiveSafeInt(upstreamCount, "invalid_wasm_json", "upstreamCount");
  const parsed = parseJsonObject(rawJson, "balancePage");
  assertExactOwnKeys(parsed, BALANCE_PAGE_KEYS, "invalid_wasm_json", "balancePage");

  const height = parseCanonicalU64String(parsed.height, "invalid_wasm_json", "balancePage.height");
  const blockId = parseBase58Digest(
    parsed.block_id,
    limits.maxBase58Len,
    "invalid_wasm_json",
    "balancePage.block_id"
  );
  const agreeing = parseStrictlyAscendingUpstreamIds(parsed.agreeing, upstreamCount, {
    allowEmpty: false,
    label: "balancePage.agreeing",
  });
  if (typeof parsed.has_more !== "boolean") {
    throw new PackMoldError("invalid_wasm_json", "balancePage.has_more must be boolean");
  }
  const hasMore = parsed.has_more;

  const expectedTokenKeys = hasMore ? new Set(agreeing.map((id) => String(id))) : new Set();
  assertExactOwnKeys(
    parsed.next_page_tokens,
    expectedTokenKeys,
    "invalid_wasm_json",
    "balancePage.next_page_tokens"
  );
  const nextPageTokens = Object.create(null);
  for (const id of agreeing) {
    if (!hasMore) {
      break;
    }
    const key = String(id);
    const tok = parsed.next_page_tokens[key];
    if (typeof tok !== "string" || tok.length === 0) {
      throw new PackMoldError(
        "invalid_wasm_json",
        "balancePage.next_page_tokens entry must be a non-empty string"
      );
    }
    if (UTF8_ENCODER.encode(tok).byteLength > limits.maxPageTokenBytes) {
      throw new PackMoldError(
        "invalid_wasm_json",
        "balancePage.next_page_tokens entry exceeds maxPageTokenBytes"
      );
    }
    nextPageTokens[key] = tok;
  }
  Object.freeze(nextPageTokens);

  if (!Array.isArray(parsed.notes) || parsed.notes.length > limits.maxNotesPerPage) {
    throw new PackMoldError(
      "invalid_wasm_json",
      "balancePage.notes must be an array within maxNotesPerPage"
    );
  }
  const notes = [];
  for (let i = 0; i < parsed.notes.length; i += 1) {
    const rawNote = parsed.notes[i];
    assertExactOwnKeys(rawNote, BALANCE_NOTE_KEYS, "invalid_wasm_json", `balancePage.notes[${i}]`);
    if (rawNote.version !== 0 && rawNote.version !== 1) {
      throw new PackMoldError("invalid_wasm_json", `balancePage.notes[${i}].version must be 0 or 1`);
    }
    const originPage = parseCanonicalU64String(
      rawNote.origin_page,
      "invalid_wasm_json",
      `balancePage.notes[${i}].origin_page`
    );
    const nameFirst = parseBase58Digest(
      rawNote.name_first,
      limits.maxBase58Len,
      "invalid_wasm_json",
      `balancePage.notes[${i}].name_first`
    );
    const nameLast = parseBase58Digest(
      rawNote.name_last,
      limits.maxBase58Len,
      "invalid_wasm_json",
      `balancePage.notes[${i}].name_last`
    );
    const assetsNicks = parseCanonicalU64String(
      rawNote.assets,
      "invalid_wasm_json",
      `balancePage.notes[${i}].assets`
    );
    if (!Array.isArray(rawNote.note_data)) {
      throw new PackMoldError("invalid_wasm_json", `balancePage.notes[${i}].note_data must be array`);
    }
    if (rawNote.version === 0 && rawNote.note_data.length !== 0) {
      throw new PackMoldError(
        "invalid_wasm_json",
        `balancePage.notes[${i}].note_data must be empty for version 0`
      );
    }
    const noteData = [];
    for (let j = 0; j < rawNote.note_data.length; j += 1) {
      const entry = rawNote.note_data[j];
      assertExactOwnKeys(
        entry,
        NOTE_DATA_ENTRY_KEYS,
        "invalid_wasm_json",
        `balancePage.notes[${i}].note_data[${j}]`
      );
      if (typeof entry.key !== "string") {
        throw new PackMoldError("invalid_wasm_json", `note_data[${j}].key must be a string`);
      }
      decodeCanonicalBase64Std(entry.blob_b64, { allowEmpty: true });
      noteData.push(Object.freeze({ key: entry.key, blobB64: entry.blob_b64 }));
    }
    decodeCanonicalBase64Std(rawNote.proto_note_b64, { allowEmpty: false });
    notes.push(
      Object.freeze({
        noteId: `${nameFirst}:${nameLast}`,
        version: rawNote.version,
        originPage,
        nameFirst,
        nameLast,
        assetsNicks,
        noteData: Object.freeze(noteData),
        protoNoteB64: rawNote.proto_note_b64,
      })
    );
  }

  return Object.freeze({
    height,
    blockId,
    agreeing,
    hasMore,
    nextPageTokens,
    notes: Object.freeze(notes),
  });
}

/**
 * Total mold over `NocketBroadcastRound.finalize()` canonical JSON (`SEC-06`).
 */
export function moldBroadcastJson(rawJson, rpcOrigins) {
  if (!Array.isArray(rpcOrigins) || rpcOrigins.length === 0) {
    throw new PackMoldError("invalid_wasm_json", "rpcOrigins must be non-empty");
  }
  const upstreamCount = rpcOrigins.length;
  const parsed = parseJsonObject(rawJson, "broadcastResult");
  assertExactOwnKeys(parsed, BROADCAST_KEYS, "invalid_wasm_json", "broadcastResult");

  const requiredK = parsePositiveSafeInt(
    parsed.required_k,
    "invalid_wasm_json",
    "broadcastResult.required_k"
  );
  if (requiredK > upstreamCount) {
    throw new PackMoldError("invalid_wasm_json", "broadcastResult.required_k exceeds upstreamCount");
  }
  const acceptedCount = parseSafeNonNegInt(
    parsed.accepted_count,
    "invalid_wasm_json",
    "broadcastResult.accepted_count"
  );
  if (typeof parsed.quorum_met !== "boolean") {
    throw new PackMoldError("invalid_wasm_json", "broadcastResult.quorum_met must be boolean");
  }
  const accepted = parseStrictlyAscendingUpstreamIds(parsed.accepted, upstreamCount, {
    allowEmpty: true,
    label: "broadcastResult.accepted",
  });
  if (acceptedCount !== accepted.length) {
    throw new PackMoldError(
      "invalid_wasm_json",
      "broadcastResult.accepted_count does not match accepted.length"
    );
  }
  if (parsed.quorum_met !== (acceptedCount >= requiredK)) {
    throw new PackMoldError("invalid_wasm_json", "broadcastResult.quorum_met mismatch");
  }

  if (!Array.isArray(parsed.failed)) {
    throw new PackMoldError("invalid_wasm_json", "broadcastResult.failed must be an array");
  }
  const acceptedSet = new Set(accepted);
  const failed = [];
  const failedById = new Map();
  let prevFailedId = -1;
  for (let i = 0; i < parsed.failed.length; i += 1) {
    const item = parsed.failed[i];
    assertExactOwnKeys(
      item,
      BROADCAST_FAILED_KEYS,
      "invalid_wasm_json",
      `broadcastResult.failed[${i}]`
    );
    const upstreamId = parseSafeNonNegInt(
      item.upstream_id,
      "invalid_wasm_json",
      `broadcastResult.failed[${i}].upstream_id`
    );
    if (upstreamId >= upstreamCount) {
      throw new PackMoldError("invalid_wasm_json", "broadcastResult.failed upstream_id out of range");
    }
    if (upstreamId <= prevFailedId) {
      throw new PackMoldError("invalid_wasm_json", "broadcastResult.failed must be strictly ascending");
    }
    if (acceptedSet.has(upstreamId)) {
      throw new PackMoldError(
        "invalid_wasm_json",
        "broadcastResult.failed overlaps with broadcastResult.accepted"
      );
    }
    prevFailedId = upstreamId;

    if (typeof item.reason !== "string" || !VALID_BROADCAST_REASONS.has(item.reason)) {
      throw new PackMoldError("invalid_wasm_json", "broadcastResult.failed has invalid reason");
    }
    if (item.reason === "operator_error") {
      if (typeof item.operator_code !== "string" || item.operator_code.length === 0) {
        throw new PackMoldError(
          "invalid_wasm_json",
          "broadcastResult.failed operator_error requires non-empty operator_code"
        );
      }
    } else if (item.operator_code !== null) {
      throw new PackMoldError(
        "invalid_wasm_json",
        "broadcastResult.failed non-operator_error must have null operator_code"
      );
    }
    const moldedFail = Object.freeze({
      upstreamId,
      reason: item.reason,
      operatorCode: item.operator_code,
    });
    failed.push(moldedFail);
    failedById.set(upstreamId, moldedFail);
  }

  if (accepted.length + failed.length !== upstreamCount) {
    throw new PackMoldError(
      "invalid_wasm_json",
      "broadcastResult accepted + failed does not partition upstreams"
    );
  }

  const perUpstream = [];
  for (let id = 0; id < upstreamCount; id += 1) {
    if (acceptedSet.has(id)) {
      perUpstream.push(
        Object.freeze({
          upstreamId: id,
          origin: rpcOrigins[id],
          ok: true,
          reason: null,
          operatorCode: null,
        })
      );
    } else {
      const fail = failedById.get(id);
      perUpstream.push(
        Object.freeze({
          upstreamId: id,
          origin: rpcOrigins[id],
          ok: false,
          reason: fail.reason,
          operatorCode: fail.operatorCode,
        })
      );
    }
  }

  return Object.freeze({
    requiredK,
    acceptedCount,
    quorumMet: parsed.quorum_met,
    accepted,
    failed: Object.freeze(failed),
    perUpstream: Object.freeze(perUpstream),
  });
}

/**
 * Total mold over `NocketTxAcceptedRound.finalize()` canonical JSON (`SEC-06`).
 */
export function moldTxAcceptedJson(rawJson, upstreamCount) {
  parsePositiveSafeInt(upstreamCount, "invalid_wasm_json", "upstreamCount");
  const parsed = parseJsonObject(rawJson, "txAccepted");
  assertExactOwnKeys(parsed, TX_ACCEPTED_KEYS, "invalid_wasm_json", "txAccepted");
  if (typeof parsed.accepted !== "boolean") {
    throw new PackMoldError("invalid_wasm_json", "txAccepted.accepted must be boolean");
  }
  const agreeing = parseStrictlyAscendingUpstreamIds(parsed.agreeing, upstreamCount, {
    allowEmpty: false,
    label: "txAccepted.agreeing",
  });
  return Object.freeze({
    accepted: parsed.accepted,
    agreeing,
  });
}

/**
 * Unbiased CSPRNG rejection-sampled integer in `[0, bound)` for safe integer `1 <= bound <= 2^32`
 * (`TC-04`, `TC-09`, `SEC-11`).
 */
export function uniformBelow(cryptoImpl, bound) {
  if (typeof bound !== "number" || !Number.isSafeInteger(bound) || bound < 1 || bound > UINT32_MOD) {
    throw new PackMoldError("invalid_random_bound", `bound must be an integer in [1, ${UINT32_MOD}]`);
  }
  if (!cryptoImpl || typeof cryptoImpl.getRandomValues !== "function") {
    throw new PackMoldError("invalid_crypto", "crypto.getRandomValues is required");
  }
  if (bound === 1) {
    return 0;
  }
  // Exact IEEE-754 safe integer: for power-of-2 bounds, `UINT32_MOD % bound === 0` so
  // `threshold === UINT32_MOD` and all uint32 draws satisfy `raw < threshold` (`SEC-11`).
  const threshold = UINT32_MOD - (UINT32_MOD % bound);
  const buf = new Uint32Array(1);
  for (;;) {
    cryptoImpl.getRandomValues(buf);
    const raw = buf[0];
    if (raw < threshold) {
      return raw % bound;
    }
  }
}

function compareBytesLex(a, b) {
  const len = Math.min(a.byteLength, b.byteLength);
  for (let i = 0; i < len; i += 1) {
    if (a[i] !== b[i]) {
      return a[i] - b[i];
    }
  }
  return a.byteLength - b.byteLength;
}

async function cohortRankDigest(cryptoImpl, sessionSalt, upstreamIndex, realBytes, candBytes) {
  const totalLen =
    COHORT_DOMAIN_BYTES.byteLength + 32 + 2 + realBytes.byteLength + 1 + candBytes.byteLength;
  const buf = new Uint8Array(totalLen);
  let off = 0;
  buf.set(COHORT_DOMAIN_BYTES, off);
  off += COHORT_DOMAIN_BYTES.byteLength;
  buf.set(sessionSalt, off);
  off += 32;
  buf[off] = (upstreamIndex >> 8) & 0xff;
  buf[off + 1] = upstreamIndex & 0xff;
  off += 2;
  buf.set(realBytes, off);
  off += realBytes.byteLength;
  buf[off] = 0x00;
  off += 1;
  buf.set(candBytes, off);
  const digestBuf = await cryptoImpl.subtle.digest("SHA-256", buf);
  return new Uint8Array(digestBuf);
}

async function partitionRankDigest(cryptoImpl, sessionSalt, upstreamIndex, candBytes) {
  const totalLen = PARTITION_DOMAIN_BYTES.byteLength + 32 + 2 + candBytes.byteLength;
  const buf = new Uint8Array(totalLen);
  let off = 0;
  buf.set(PARTITION_DOMAIN_BYTES, off);
  off += PARTITION_DOMAIN_BYTES.byteLength;
  buf.set(sessionSalt, off);
  off += 32;
  buf[off] = (upstreamIndex >> 8) & 0xff;
  buf[off + 1] = upstreamIndex & 0xff;
  off += 2;
  buf.set(candBytes, off);
  const digestBuf = await cryptoImpl.subtle.digest("SHA-256", buf);
  return new Uint8Array(digestBuf);
}

function drawInclusiveJitter(cryptoImpl, maxJitterMs) {
  if (maxJitterMs === 0) {
    return 0;
  }
  return uniformBelow(cryptoImpl, maxJitterMs + 1);
}

function compareRankEntries(a, b) {
  const cmp = compareBytesLex(a.score, b.score);
  if (cmp !== 0) {
    return cmp;
  }
  return a.firstName < b.firstName ? -1 : a.firstName > b.firstName ? 1 : 0;
}

async function rankCandidatesForReal(cryptoImpl, sessionSalt, upstreamIdx, realFirstName, candidates) {
  const realBytes = UTF8_ENCODER.encode(realFirstName);
  const ranked = [];
  for (let cIdx = 0; cIdx < candidates.length; cIdx += 1) {
    const score = await cohortRankDigest(
      cryptoImpl,
      sessionSalt,
      upstreamIdx,
      realBytes,
      UTF8_ENCODER.encode(candidates[cIdx])
    );
    ranked.push({ firstName: candidates[cIdx], score });
  }
  ranked.sort(compareRankEntries);
  return ranked.map((entry) => entry.firstName);
}

async function permutePoolForUpstream(cryptoImpl, sessionSalt, upstreamIdx, eligiblePool) {
  const ranked = [];
  for (let cIdx = 0; cIdx < eligiblePool.length; cIdx += 1) {
    const score = await partitionRankDigest(
      cryptoImpl,
      sessionSalt,
      upstreamIdx,
      UTF8_ENCODER.encode(eligiblePool[cIdx])
    );
    ranked.push({ firstName: eligiblePool[cIdx], score });
  }
  ranked.sort(compareRankEntries);
  return ranked.map((entry) => entry.firstName);
}

/**
 * Single-owner pure shuffled+jittered slot builder shared by page 1 and continuation pages (`page 2+`).
 */
function buildShuffledSlotsForUpstream(realFirstName, decoyList, jitterMs, cryptoImpl) {
  const slots = [{ firstName: realFirstName, isReal: true }];
  for (let k = 0; k < decoyList.length; k += 1) {
    slots.push({ firstName: decoyList[k], isReal: false });
  }
  // Unbiased CSPRNG Fisher-Yates shuffle.
  for (let i = slots.length - 1; i >= 1; i -= 1) {
    const j = uniformBelow(cryptoImpl, i + 1);
    const tmp = slots[i];
    slots[i] = slots[j];
    slots[j] = tmp;
  }
  return Object.freeze(
    slots.map((slot) =>
      Object.freeze({
        firstName: slot.firstName,
        isReal: slot.isReal,
        jitterMs: drawInclusiveJitter(cryptoImpl, jitterMs),
      })
    )
  );
}

/**
 * Pure sticky-cohort per-upstream attempt schedule builder (`TC-04`, `TC-09`, `TC-13`).
 */
export async function buildBalanceAttemptSchedule({
  sessionSalt,
  realFirstName,
  upstreamCount,
  privacy,
  cryptoImpl = globalThis.crypto,
}) {
  if (!(sessionSalt instanceof Uint8Array) || sessionSalt.byteLength !== 32) {
    throw new PackMoldError("invalid_session_salt", "sessionSalt must be a 32-byte Uint8Array");
  }
  if (
    typeof upstreamCount !== "number" ||
    !Number.isSafeInteger(upstreamCount) ||
    upstreamCount < 1 ||
    upstreamCount > 0xffff
  ) {
    throw new PackMoldError("invalid_wallet_rpc_config", "upstreamCount must be in [1, 65535]");
  }
  if (typeof realFirstName !== "string" || realFirstName.length === 0) {
    throw new PackMoldError("invalid_wallet_rpc_config", "realFirstName must be a non-empty string");
  }
  if (!privacy || typeof privacy !== "object") {
    throw new PackMoldError("invalid_wallet_rpc_config", "privacy config is required");
  }

  if (privacy.mode === "off") {
    const perUpstream = [];
    for (let i = 0; i < upstreamCount; i += 1) {
      perUpstream.push(
        Object.freeze([Object.freeze({ firstName: realFirstName, isReal: true, jitterMs: 0 })])
      );
    }
    return Object.freeze(perUpstream);
  }

  if (privacy.mode !== "static_pool") {
    throw new PackMoldError("invalid_wallet_rpc_config", "unsupported privacy.mode");
  }
  if (!cryptoImpl || !cryptoImpl.subtle || typeof cryptoImpl.subtle.digest !== "function") {
    throw new PackMoldError("invalid_crypto", "crypto.subtle.digest is required");
  }

  const walletIdentities = Array.isArray(privacy.walletIdentities) ? privacy.walletIdentities : null;
  const walletIdSet = walletIdentities !== null ? new Set(walletIdentities) : null;
  const eligiblePool =
    walletIdSet !== null
      ? privacy.decoyPool.filter((cand) => !walletIdSet.has(cand))
      : privacy.decoyPool;
  const candidates = eligiblePool.filter((cand) => cand !== realFirstName);
  if (candidates.length < privacy.decoys) {
    throw new PackMoldError(
      "insufficient_decoy_pool",
      "decoy pool does not contain enough distinct non-target digests"
    );
  }

  const identityIdx = walletIdentities !== null ? walletIdentities.indexOf(realFirstName) : -1;
  const capacity = Math.floor(eligiblePool.length / privacy.decoys);
  const perUpstream = [];

  for (let upstreamIdx = 0; upstreamIdx < upstreamCount; upstreamIdx += 1) {
    let selectedDecoys;
    if (identityIdx >= 0 && identityIdx < capacity) {
      const permuted = await permutePoolForUpstream(
        cryptoImpl,
        sessionSalt,
        upstreamIdx,
        eligiblePool
      );
      selectedDecoys = permuted.slice(
        identityIdx * privacy.decoys,
        (identityIdx + 1) * privacy.decoys
      );
    } else {
      const ranked = await rankCandidatesForReal(
        cryptoImpl,
        sessionSalt,
        upstreamIdx,
        realFirstName,
        candidates
      );
      selectedDecoys = ranked.slice(0, privacy.decoys);
    }
    perUpstream.push(
      buildShuffledSlotsForUpstream(realFirstName, selectedDecoys, privacy.jitterMs, cryptoImpl)
    );
  }

  return Object.freeze(perUpstream);
}

/**
 * Default AbortSignal-aware sleep helper (`TC-09`, `SEC-02`).
 */
function defaultAbortableSleep(ms, signal) {
  if (signal && signal.aborted) {
    return Promise.reject(new PackMoldError("aborted", "sleep aborted"));
  }
  if (ms <= 0) {
    return Promise.resolve();
  }
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer);
      reject(new PackMoldError("aborted", "sleep aborted"));
    };
    const timer = setTimeout(() => {
      if (signal) {
        signal.removeEventListener("abort", onAbort);
      }
      resolve();
    }, ms);
    if (signal) {
      signal.addEventListener("abort", onAbort, { once: true });
    }
  });
}

function assertRequiredWasmExports(wasm) {
  const required = [
    "encodeWalletGetBalanceByFirstNameRequest",
    "encodeWalletSendTransactionRequest",
    "encodeTransactionAcceptedRequest",
    "NocketBalanceRound",
    "NocketBroadcastRound",
    "NocketTxAcceptedRound",
  ];
  if (!wasm || typeof wasm !== "object") {
    throw new PackMoldError("invalid_wasm_module", "wasm module object is required");
  }
  for (const name of required) {
    if (typeof wasm[name] !== "function") {
      throw new PackMoldError("invalid_wasm_module", `missing required wasm export: ${name}`);
    }
  }
}

function validateOptionalPageLimit(pageLimit) {
  if (pageLimit === undefined) {
    return undefined;
  }
  if (
    typeof pageLimit !== "number" ||
    !Number.isSafeInteger(pageLimit) ||
    pageLimit < 0 ||
    pageLimit > 0xffff_ffff
  ) {
    throw new PackMoldError("invalid_page_limit", "pageLimit must be a uint32 integer");
  }
  return pageLimit;
}

/**
 * Create a browser wallet RPC client over PR 1's `nocket-wasm` bindings with fail-closed
 * sticky-cohort k-anonymity cover, multi-page cursor pinning, and zero-retry broadcast.
 */
export function createWalletRpcClient({
  wasm,
  limits,
  config,
  fetchImpl = globalThis.fetch,
  cryptoImpl = globalThis.crypto,
  sleepImpl = defaultAbortableSleep,
  sessionSalt = undefined,
  getVerifier = undefined,
}) {
  assertRequiredWasmExports(wasm);
  if (typeof fetchImpl !== "function") {
    throw new PackMoldError("invalid_wallet_rpc_config", "fetchImpl must be a function");
  }
  if (typeof sleepImpl !== "function") {
    throw new PackMoldError("invalid_wallet_rpc_config", "sleepImpl must be a function");
  }
  if (getVerifier !== undefined && typeof getVerifier !== "function") {
    throw new PackMoldError("invalid_wallet_rpc_config", "getVerifier must be a function when provided");
  }
  if (
    getVerifier !== undefined &&
    typeof wasm.NocketBalanceRound.prototype?.finalizePageWithVerifier !== "function"
  ) {
    throw new PackMoldError(
      "invalid_wasm_module",
      "missing required wasm method: finalizePageWithVerifier"
    );
  }
  if (
    !cryptoImpl ||
    typeof cryptoImpl.getRandomValues !== "function" ||
    !cryptoImpl.subtle ||
    typeof cryptoImpl.subtle.digest !== "function"
  ) {
    throw new PackMoldError("invalid_crypto", "cryptoImpl with getRandomValues and subtle.digest is required");
  }

  const parsedConfig = parseWalletRpcConfig(config, limits);

  let privateSalt;
  if (sessionSalt !== undefined) {
    if (!(sessionSalt instanceof Uint8Array) || sessionSalt.byteLength !== 32) {
      throw new PackMoldError("invalid_session_salt", "sessionSalt must be a 32-byte Uint8Array");
    }
    privateSalt = new Uint8Array(sessionSalt);
  } else {
    privateSalt = new Uint8Array(32);
    cryptoImpl.getRandomValues(privateSalt);
  }

  // Pre-validate every static decoy pool and walletIdentities entry against WASM's canonical
  // `Digest::from_base58` so no non-canonical/out-of-field string can degrade k-anonymity (`SEC-01`).
  if (parsedConfig.privacy.mode === "static_pool") {
    for (let i = 0; i < parsedConfig.privacy.decoyPool.length; i += 1) {
      try {
        wasm.encodeWalletGetBalanceByFirstNameRequest(
          parsedConfig.privacy.decoyPool[i],
          undefined,
          0
        );
      } catch {
        throw new PackMoldError(
          "invalid_wallet_rpc_config",
          "decoyPool contains invalid base58 digest"
        );
      }
    }
    if (parsedConfig.privacy.walletIdentities !== undefined) {
      for (let i = 0; i < parsedConfig.privacy.walletIdentities.length; i += 1) {
        try {
          wasm.encodeWalletGetBalanceByFirstNameRequest(
            parsedConfig.privacy.walletIdentities[i],
            undefined,
            0
          );
        } catch {
          throw new PackMoldError(
            "invalid_wallet_rpc_config",
            "walletIdentities contains invalid base58 digest"
          );
        }
      }
    }
  }

  const allowedWalletPaths = new Set([
    limits.rpcPathWalletGetBalance,
    limits.rpcPathWalletSendTransaction,
    limits.rpcPathTransactionAccepted,
  ]);
  const upstreamCount = parsedConfig.rpcOrigins.length;

  // Precompute immutable static-pool cohort inputs once per client instance.
  const staticWalletIdentities =
    parsedConfig.privacy.mode === "static_pool"
      ? (parsedConfig.privacy.walletIdentities ?? null)
      : null;
  const staticWalletIdSet =
    staticWalletIdentities !== null ? new Set(staticWalletIdentities) : null;
  const staticEligiblePool =
    parsedConfig.privacy.mode === "static_pool"
      ? staticWalletIdSet !== null
        ? parsedConfig.privacy.decoyPool.filter((cand) => !staticWalletIdSet.has(cand))
        : parsedConfig.privacy.decoyPool
      : null;
  const staticCapacity =
    parsedConfig.privacy.mode === "static_pool"
      ? Math.floor(staticEligiblePool.length / parsedConfig.privacy.decoys)
      : 0;

  // Per-upstream sibling-safe disjoint cohort registry serialized across async SHA-256 calls.
  const assignedCohorts = Array.from({ length: upstreamCount }, () => new Map());
  const claimedDecoys = Array.from({ length: upstreamCount }, () => new Set());
  let walletIdentitiesSeeded = false;
  let cohortLock = Promise.resolve();

  function withCohortLock(fn) {
    const next = cohortLock.then(fn, fn);
    cohortLock = next.then(
      () => undefined,
      () => undefined
    );
    return next;
  }

  async function resolveStickyDecoysByUpstream(firstNameB58) {
    if (parsedConfig.privacy.mode === "off") {
      return Array.from({ length: upstreamCount }, () => []);
    }
    return withCohortLock(async () => {
      const privacy = parsedConfig.privacy;
      const walletIdentities = staticWalletIdentities;
      const walletIdSet = staticWalletIdSet;
      const eligiblePool = staticEligiblePool;
      const capacity = staticCapacity;

      // Lazily pre-seed declared walletIdentities slices into both `assignedCohorts[u]` and
      // `claimedDecoys[u]` so any declared identity keeps its exact append-only slice and any
      // unlisted identity triggers Scenario B sibling-reuse if it overlaps a declared slice.
      if (walletIdentities !== null && !walletIdentitiesSeeded) {
        const seededCount = Math.min(walletIdentities.length, capacity);
        for (let u = 0; u < upstreamCount; u += 1) {
          const permuted = await permutePoolForUpstream(cryptoImpl, privateSalt, u, eligiblePool);
          for (let idx = 0; idx < seededCount; idx += 1) {
            const id = walletIdentities[idx];
            const slice = permuted.slice(idx * privacy.decoys, (idx + 1) * privacy.decoys);
            assignedCohorts[u].set(id, slice);
            claimedDecoys[u].add(id);
            for (const dec of slice) {
              claimedDecoys[u].add(dec);
            }
          }
          for (let idx = seededCount; idx < walletIdentities.length; idx += 1) {
            claimedDecoys[u].add(walletIdentities[idx]);
          }
        }
        walletIdentitiesSeeded = true;
      }

      const perUpstream = new Array(upstreamCount);
      for (let u = 0; u < upstreamCount; u += 1) {
        // Step 1: Reuse already-assigned sticky cohort (including declared walletIdentities slices).
        const existing = assignedCohorts[u].get(firstNameB58);
        if (existing !== undefined) {
          perUpstream[u] = existing;
          continue;
        }

        // Declared overflow identity (`idx >= capacity`): independent ranking over `eligiblePool`
        // (never shifts earlier slices; still excludes sibling walletIdentities).
        if (walletIdentities !== null && walletIdSet.has(firstNameB58)) {
          const candidates = eligiblePool.filter((c) => c !== firstNameB58);
          if (candidates.length < privacy.decoys) {
            throw new PackMoldError(
              "insufficient_decoy_pool",
              "decoy pool does not contain enough distinct non-target digests"
            );
          }
          const ranked = await rankCandidatesForReal(
            cryptoImpl,
            privateSalt,
            u,
            firstNameB58,
            candidates
          );
          const chosen = ranked.slice(0, privacy.decoys);
          if (assignedCohorts[u].size < MAX_CACHED_IDENTITY_COHORTS) {
            assignedCohorts[u].set(firstNameB58, chosen);
          }
          perUpstream[u] = chosen;
          continue;
        }

        // Step 2 (Sibling-reuse Scenario B): if `firstNameB58` already appeared as a decoy in a
        // previously assigned cohort `{rPrev, ...prevDecoys}`, emit the identical `(D+1)`-set
        // `{rPrev, firstNameB58, ...}` with zero single-element intersection leak!
        let reused = null;
        for (const [rPrev, prevDecoys] of assignedCohorts[u].entries()) {
          if (prevDecoys.includes(firstNameB58)) {
            reused = [rPrev, ...prevDecoys.filter((d) => d !== firstNameB58)];
            break;
          }
        }
        if (reused !== null) {
          if (assignedCohorts[u].size < MAX_CACHED_IDENTITY_COHORTS) {
            assignedCohorts[u].set(firstNameB58, reused);
            claimedDecoys[u].add(firstNameB58);
          }
          perUpstream[u] = reused;
          continue;
        }

        // Step 3: Disjoint session-sticky allocation (only below cap so `claimedDecoys` is never
        // mutated without caching, preventing cap-vs-stickiness collapse).
        const fullCandidates = eligiblePool.filter((c) => c !== firstNameB58);
        if (fullCandidates.length < privacy.decoys) {
          throw new PackMoldError(
            "insufficient_decoy_pool",
            "decoy pool does not contain enough distinct non-target digests"
          );
        }
        if (assignedCohorts[u].size < MAX_CACHED_IDENTITY_COHORTS) {
          const unused = fullCandidates.filter((c) => !claimedDecoys[u].has(c));
          if (unused.length >= privacy.decoys) {
            const ranked = await rankCandidatesForReal(
              cryptoImpl,
              privateSalt,
              u,
              firstNameB58,
              unused
            );
            const chosen = ranked.slice(0, privacy.decoys);
            assignedCohorts[u].set(firstNameB58, chosen);
            claimedDecoys[u].add(firstNameB58);
            for (const dec of chosen) {
              claimedDecoys[u].add(dec);
            }
            perUpstream[u] = chosen;
            continue;
          }
        }

        // Step 4: At-cap or pool-exhaustion pure deterministic fallback (never mutates state).
        const ranked = await rankCandidatesForReal(
          cryptoImpl,
          privateSalt,
          u,
          firstNameB58,
          fullCandidates
        );
        perUpstream[u] = ranked.slice(0, privacy.decoys);
      }
      return perUpstream;
    });
  }

  /**
   * Single-owner sequential-slot + jitter + decoy-drain execution loop shared by page 1 and `page 2+`.
   */
  async function dispatchCohortSlots({
    upstreamIds,
    slotsByUpstream,
    realFrameForUpstream,
    decoyFrames,
    signal,
  }) {
    const realResults = new Map();
    const tasks = upstreamIds.map(async (upstreamId) => {
      const origin = parsedConfig.rpcOrigins[upstreamId];
      const slots = slotsByUpstream.get(upstreamId);
      for (const slot of slots) {
        if (signal && signal.aborted) {
          break;
        }
        if (slot.jitterMs > 0) {
          try {
            await sleepImpl(slot.jitterMs, signal);
          } catch (sleepErr) {
            if (signal && signal.aborted) {
              break;
            }
            throw sleepErr;
          }
        }
        if (signal && signal.aborted) {
          break;
        }
        const bodyBytes = slot.isReal
          ? realFrameForUpstream(upstreamId)
          : decoyFrames.get(slot.firstName);
        try {
          const res = await postGrpcWebUnary(
            fetchImpl,
            origin,
            limits.rpcPathWalletGetBalance,
            bodyBytes,
            limits,
            allowedWalletPaths,
            { signal, timeoutMs: parsedConfig.rpcTimeoutMs }
          );
          if (slot.isReal) {
            realResults.set(upstreamId, { ok: true, res });
          }
          // Decoy bounded body is fully drained inside postGrpcWebUnary and discarded here.
        } catch (rpcErr) {
          if (slot.isReal) {
            realResults.set(upstreamId, { ok: false, err: rpcErr });
          } else if (signal && signal.aborted) {
            break;
          }
        }
      }
    });
    const settled = await Promise.allSettled(tasks);
    if (signal && signal.aborted) {
      throw new PackMoldError("aborted", "balance request aborted");
    }
    for (const outcome of settled) {
      if (outcome.status === "rejected") {
        throw outcome.reason;
      }
    }
    return realResults;
  }

  function feedOutcomeToRound(round, upstreamId, outcome) {
    if (outcome && outcome.ok) {
      round.pushFrame(upstreamId, outcome.res.bytes, outcome.res.httpGrpcStatus);
    } else {
      const isTimeout = Boolean(
        outcome && outcome.err instanceof PackMoldError && outcome.err.code === "timeout"
      );
      round.pushFailure(upstreamId, isTimeout);
    }
  }

  function finalizeBalancePage(round) {
    if (getVerifier !== undefined) {
      const activeVerifier = getVerifier();
      if (activeVerifier === null || activeVerifier === undefined) {
        throw new PackMoldError("verifier_unavailable", "configured verifier is unavailable");
      }
      if (typeof round.finalizePageWithVerifier !== "function") {
        throw new PackMoldError(
          "invalid_wasm_module",
          "missing required wasm method: finalizePageWithVerifier"
        );
      }
      return round.finalizePageWithVerifier(activeVerifier);
    }
    return round.finalizePage();
  }

  async function dispatchUnaryToAllUpstreams(grpcPath, reqFrame, signal) {
    const results = new Array(upstreamCount);
    const tasks = parsedConfig.rpcOrigins.map(async (origin, upstreamId) => {
      try {
        const res = await postGrpcWebUnary(
          fetchImpl,
          origin,
          grpcPath,
          reqFrame,
          limits,
          allowedWalletPaths,
          { signal, timeoutMs: parsedConfig.rpcTimeoutMs }
        );
        results[upstreamId] = { ok: true, res };
      } catch (rpcErr) {
        results[upstreamId] = { ok: false, err: rpcErr };
      }
    });
    await Promise.allSettled(tasks);
    return results;
  }

  async function fetchBalanceByFirstName(firstNameB58, { pageLimit = undefined, signal = undefined } = {}) {
    try {
      if (signal && signal.aborted) {
        throw new PackMoldError("aborted", "balance request aborted");
      }
      if (
        typeof firstNameB58 !== "string" ||
        firstNameB58.length === 0 ||
        firstNameB58.length > MAX_WATCH_INPUT_LEN
      ) {
        throw new PackMoldError("invalid_base58_digest", "firstNameB58 length out of bounds");
      }
      const checkedPageLimit = validateOptionalPageLimit(pageLimit);
      // Fail closed before encoding or network dispatch if a verifier is configured but unavailable (zero-leakage).
      if (getVerifier !== undefined) {
        const preflightVerifier = getVerifier();
        if (preflightVerifier === null || preflightVerifier === undefined) {
          throw new PackMoldError("verifier_unavailable", "configured verifier is unavailable");
        }
      }
      // Pre-encode real page-1 frame BEFORE decoy scheduling or network dispatch (zero-leakage).
      const realPage1Frame = wasm.encodeWalletGetBalanceByFirstNameRequest(
        firstNameB58,
        undefined,
        checkedPageLimit
      );

      const allUpstreamIds = Array.from({ length: upstreamCount }, (_, idx) => idx);
      const stickyDecoysByUpstream = await resolveStickyDecoysByUpstream(firstNameB58);

      // Pre-encode all decoy frames once before touching the network (`SEC-01`).
      const decoyFrames = new Map();
      for (let u = 0; u < upstreamCount; u += 1) {
        for (const decoyFirstName of stickyDecoysByUpstream[u]) {
          if (!decoyFrames.has(decoyFirstName)) {
            decoyFrames.set(
              decoyFirstName,
              wasm.encodeWalletGetBalanceByFirstNameRequest(
                decoyFirstName,
                undefined,
                checkedPageLimit
              )
            );
          }
        }
      }

      const maxAttempts = parsedConfig.privacy.mode === "off" ? parsedConfig.maxSkewRetries : 0;
      for (let attempt = 0; attempt <= maxAttempts; attempt += 1) {
        if (signal && signal.aborted) {
          throw new PackMoldError("aborted", "balance request aborted");
        }

        const page1SlotsByUpstream = new Map();
        for (let u = 0; u < upstreamCount; u += 1) {
          const slots =
            parsedConfig.privacy.mode === "static_pool"
              ? buildShuffledSlotsForUpstream(
                  firstNameB58,
                  stickyDecoysByUpstream[u],
                  parsedConfig.privacy.jitterMs,
                  cryptoImpl
                )
              : Object.freeze([Object.freeze({ firstName: firstNameB58, isReal: true, jitterMs: 0 })]);
          page1SlotsByUpstream.set(u, slots);
        }

        let round = null;
        try {
          round = new wasm.NocketBalanceRound(
            firstNameB58,
            parsedConfig.requiredK,
            upstreamCount,
            BigInt(parsedConfig.maxHeightSkew)
          );

          // Page 1: run all N upstream sequential-slot cohorts concurrently via shared dispatcher.
          const page1RealResults = await dispatchCohortSlots({
            upstreamIds: allUpstreamIds,
            slotsByUpstream: page1SlotsByUpstream,
            realFrameForUpstream: () => realPage1Frame,
            decoyFrames,
            signal,
          });

          for (let upstreamId = 0; upstreamId < upstreamCount; upstreamId += 1) {
            feedOutcomeToRound(round, upstreamId, page1RealResults.get(upstreamId));
          }

          let page;
          try {
            page = moldBalancePageJson(finalizeBalancePage(round), limits, upstreamCount);
          } catch (page1Err) {
            const molded = moldWalletRpcError(page1Err, limits);
            // Defense-in-depth: NEVER auto-retry `height_skew` under privacy mode (closes active
            // retry binary-search oracle; consuming wallets must wait for next scheduled poll).
            if (
              parsedConfig.privacy.mode === "off" &&
              molded.kind === "kernel_wallet_rpc" &&
              molded.code === "height_skew" &&
              attempt < maxAttempts
            ) {
              round.free();
              round = null;
              await sleepImpl(SKEW_RETRY_BACKOFF_MS, signal);
              continue;
            }
            return Object.freeze({ ok: false, error: molded });
          }

          // Attempt-local accumulation (never leaks across page-1 retries, `SEC-07`).
          const notes = [...page.notes];
          let pagesFetched = 1;
          let lastAgreeing = page.agreeing;
          const pinnedHeight = page.height;
          const pinnedBlockId = page.blockId;

          // Continuation pages (`page 2+`): strictly `while (page.hasMore)` with fail-closed cap
          // and full sticky-cohort decoy cover when privacy mode is active.
          while (page.hasMore) {
            if (signal && signal.aborted) {
              throw new PackMoldError("aborted", "balance request aborted");
            }
            round.beginNextPage();
            if (pagesFetched >= limits.maxWalletBalancePages) {
              throw new PackMoldError(
                "too_many_balance_pages",
                "balance pagination exceeded maxWalletBalancePages"
              );
            }

            const agreeingIds = page.agreeing;
            const tokens = page.nextPageTokens;
            const contFrames = new Map();
            const contSlotsByUpstream = new Map();
            for (const id of agreeingIds) {
              contFrames.set(
                id,
                wasm.encodeWalletGetBalanceByFirstNameRequest(
                  firstNameB58,
                  tokens[String(id)],
                  checkedPageLimit
                )
              );
              const slots =
                parsedConfig.privacy.mode === "static_pool"
                  ? buildShuffledSlotsForUpstream(
                      firstNameB58,
                      stickyDecoysByUpstream[id],
                      parsedConfig.privacy.jitterMs,
                      cryptoImpl
                    )
                  : Object.freeze([
                      Object.freeze({ firstName: firstNameB58, isReal: true, jitterMs: 0 }),
                    ]);
              contSlotsByUpstream.set(id, slots);
            }

            const contResults = await dispatchCohortSlots({
              upstreamIds: agreeingIds,
              slotsByUpstream: contSlotsByUpstream,
              realFrameForUpstream: (id) => contFrames.get(id),
              decoyFrames,
              signal,
            });

            for (const upstreamId of agreeingIds) {
              feedOutcomeToRound(round, upstreamId, contResults.get(upstreamId));
            }

            page = moldBalancePageJson(finalizeBalancePage(round), limits, upstreamCount);
            pagesFetched += 1;
            lastAgreeing = page.agreeing;
            for (const note of page.notes) {
              notes.push(note);
            }
          }

          return Object.freeze({
            ok: true,
            height: pinnedHeight,
            blockId: pinnedBlockId,
            agreeing: lastAgreeing,
            pagesFetched,
            notes: Object.freeze(notes),
          });
        } finally {
          round?.free();
        }
      }
    } catch (err) {
      return Object.freeze({ ok: false, error: moldWalletRpcError(err, limits) });
    }
  }

  /**
   * Broadcast a signed transaction ONCE to all configured upstreams (zero retries).
   * Note: If aborted post-dispatch or `quorumMet === false`, delivery is indeterminate; callers
   * MUST check `checkTransactionAccepted(txIdB58)` before rebroadcasting (`SEC-08`).
   */
  async function broadcastTransaction(txIdB58, rawTxProtoBytes, { signal = undefined } = {}) {
    try {
      if (signal && signal.aborted) {
        throw new PackMoldError("aborted", "broadcast request aborted");
      }
      if (
        typeof txIdB58 !== "string" ||
        txIdB58.length === 0 ||
        txIdB58.length > limits.maxBase58Len
      ) {
        throw new PackMoldError("invalid_base58_digest", "txIdB58 length out of bounds");
      }
      if (
        !(rawTxProtoBytes instanceof Uint8Array) ||
        rawTxProtoBytes.byteLength === 0 ||
        rawTxProtoBytes.byteLength > limits.maxRawTxBytes
      ) {
        throw new PackMoldError("invalid_rpc_request", "rawTxProtoBytes must be a non-empty bounded Uint8Array");
      }
      const reqFrame = wasm.encodeWalletSendTransactionRequest(txIdB58, rawTxProtoBytes);

      let round = null;
      try {
        round = new wasm.NocketBroadcastRound(parsedConfig.requiredK, upstreamCount);
        const results = await dispatchUnaryToAllUpstreams(
          limits.rpcPathWalletSendTransaction,
          reqFrame,
          signal
        );

        if (signal && signal.aborted) {
          throw new PackMoldError("aborted", "broadcast request aborted");
        }

        for (let upstreamId = 0; upstreamId < upstreamCount; upstreamId += 1) {
          feedOutcomeToRound(round, upstreamId, results[upstreamId]);
        }
        const molded = moldBroadcastJson(round.finalize(), parsedConfig.rpcOrigins);
        return Object.freeze({ ok: true, ...molded });
      } finally {
        round?.free();
      }
    } catch (err) {
      return Object.freeze({ ok: false, error: moldWalletRpcError(err, limits) });
    }
  }

  async function checkTransactionAccepted(txIdB58, { signal = undefined } = {}) {
    try {
      if (signal && signal.aborted) {
        throw new PackMoldError("aborted", "transaction accepted request aborted");
      }
      if (
        typeof txIdB58 !== "string" ||
        txIdB58.length === 0 ||
        txIdB58.length > limits.maxBase58Len
      ) {
        throw new PackMoldError("invalid_base58_digest", "txIdB58 length out of bounds");
      }
      const reqFrame = wasm.encodeTransactionAcceptedRequest(txIdB58);

      let round = null;
      try {
        round = new wasm.NocketTxAcceptedRound(parsedConfig.requiredK, upstreamCount);
        const results = await dispatchUnaryToAllUpstreams(
          limits.rpcPathTransactionAccepted,
          reqFrame,
          signal
        );

        if (signal && signal.aborted) {
          throw new PackMoldError("aborted", "transaction accepted request aborted");
        }

        for (let upstreamId = 0; upstreamId < upstreamCount; upstreamId += 1) {
          feedOutcomeToRound(round, upstreamId, results[upstreamId]);
        }
        const molded = moldTxAcceptedJson(round.finalize(), upstreamCount);
        return Object.freeze({ ok: true, ...molded });
      } finally {
        round?.free();
      }
    } catch (err) {
      return Object.freeze({ ok: false, error: moldWalletRpcError(err, limits) });
    }
  }

  return Object.freeze({
    fetchBalanceByFirstName,
    broadcastTransaction,
    checkTransactionAccepted,
  });
}
