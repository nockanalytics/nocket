// Pure, zero-I/O `packs/v1` and WASM-edge molds plus shared bounded HTTP fetch helpers.
//
// Browser-only `packs/v1` HTTP manifest constants (matching `docs/packs-v1.md`; unowned by
// Rust crates because `nocket-pow` / `nocket-core` have zero HTTP or network-enum concepts).
export const HEAD_MANIFEST_PATH = "packs/v1/head.json";
export const MAX_HEAD_JSON_BYTES = 16_384;
export const MANIFEST_NETWORK = "mainnet";

const MIN_POLL_INTERVAL_MS = 5_000;
const MAX_POLL_INTERVAL_MS = 300_000;
const MAX_U64 = 18446744073709551615n;

const CANONICAL_DEC_RE = /^(?:0|[1-9][0-9]*)$/;
export const HEX_16_RE = /^[0-9a-f]{16}$/;
export const HEX_64_RE = /^[0-9a-f]{64}$/;
const HEX_WORK_RE = /^0x(?:0|[1-9a-f][0-9a-f]*)$/;
const BASE58_CHARS_RE = /^[1-9A-HJ-NP-Za-km-z]+$/;
const CONTENT_LENGTH_RE = /^[0-9]+$/;

const HEAD_ROOT_KEYS = new Set([
  "schema_version",
  "network",
  "updated_at_unix_s",
  "tail",
  "latest_block",
]);
const TAIL_KEYS = new Set([
  "path",
  "first_height",
  "last_height",
  "count",
  "aipow_count",
  "zkpow_count",
  "tip_block_id",
  "byte_len",
  "sha256",
]);
const LATEST_BLOCK_KEYS = new Set(["path", "byte_len", "sha256"]);
const KERNEL_LIMIT_KEYS = new Set([
  "max_proof_pack_bytes",
  "max_headers_per_pack",
  "max_save_bytes",
  "max_base58_len",
  "nks1_magic",
  "default_required_k",
  "default_upstream_count",
  "verify_error_codes",
  "reducer_error_codes",
  "filter_epoch_size",
  "max_filter_batch_bytes",
  "max_filters_per_batch",
  "max_watchlist_len",
  "max_rpc_reply_bytes",
  "max_grpc_web_trailers_bytes",
  "max_grpc_web_response_bytes",
  "max_concurrent_tx_rounds",
  "max_txs_per_block",
  "max_upstreams",
  "ngf1_magic",
  "filter_genesis_prev_hex",
  "rpc_path_get_block_details",
  "rpc_path_get_transaction_details",
  "scanner_error_codes",
]);
const VERIFIED_TIP_KEYS = new Set([
  "height",
  "block_id",
  "parent",
  "pow_kind",
  "timestamp",
  "epoch_counter",
  "accumulated_work_hex",
  "verified_header_count",
]);
const PACK_PLAN_KEYS = new Set(["first_height", "last_height", "verify_from_index", "entries"]);
const PACK_PLAN_ENTRY_KEYS = new Set(["height", "block_id", "parent", "pow_kind"]);

/**
 * Closed vane error class carrying a typed `VaneErrorCode`.
 */
export class PackMoldError extends Error {
  /**
   * @param {string} code
   * @param {string} message
   */
  constructor(code, message) {
    super(message);
    this.name = "PackMoldError";
    this.code = code;
  }
}

/**
 * Project a caught error into the closed `NocketError` discriminated union.
 * @param {unknown} err
 * @param {string} fallbackCode
 */
export function toVaneError(err, fallbackCode = "network_error") {
  if (err instanceof PackMoldError) {
    return Object.freeze({ kind: "vane", code: err.code, detail: err.message });
  }
  const detail = err instanceof Error ? err.message : String(err);
  return Object.freeze({ kind: "vane", code: fallbackCode, detail });
}

export function isPlainObject(val) {
  if (val === null || typeof val !== "object" || Array.isArray(val)) {
    return false;
  }
  const proto = Object.getPrototypeOf(val);
  return proto === Object.prototype || proto === null;
}

export function assertExactOwnKeys(obj, expectedKeys, errorCode, label) {
  if (!isPlainObject(obj)) {
    throw new PackMoldError(errorCode, `${label} must be a plain object`);
  }
  const keys = Object.keys(obj);
  if (keys.length !== expectedKeys.size) {
    throw new PackMoldError(errorCode, `${label} has unexpected field set`);
  }
  for (const key of keys) {
    if (!expectedKeys.has(key)) {
      throw new PackMoldError(errorCode, `${label} contains unexpected key: ${key}`);
    }
  }
}

export function parseCanonicalU64String(raw, errorCode, label) {
  if (typeof raw !== "string" || !CANONICAL_DEC_RE.test(raw)) {
    throw new PackMoldError(errorCode, `${label} is not a canonical unsigned decimal`);
  }
  const val = BigInt(raw);
  if (val < 0n || val > MAX_U64) {
    throw new PackMoldError(errorCode, `${label} exceeds u64`);
  }
  return val;
}

export function parseSafeNonNegInt(val, errorCode, label) {
  if (typeof val !== "number" || !Number.isSafeInteger(val) || val < 0) {
    throw new PackMoldError(errorCode, `${label} must be a non-negative safe integer`);
  }
  return val;
}

export function parsePositiveSafeInt(val, errorCode, label) {
  const n = parseSafeNonNegInt(val, errorCode, label);
  if (n < 1) {
    throw new PackMoldError(errorCode, `${label} must be >= 1`);
  }
  return n;
}

export function parseBase58Digest(raw, maxLen, errorCode, label) {
  if (
    typeof raw !== "string" ||
    raw.length === 0 ||
    raw.length > maxLen ||
    !BASE58_CHARS_RE.test(raw)
  ) {
    throw new PackMoldError(errorCode, `${label} is not a valid base58 digest`);
  }
  return raw;
}

function parseCodeSet(raw, label) {
  if (!Array.isArray(raw) || raw.length === 0) {
    throw new PackMoldError("invalid_wasm_json", `${label} must be a non-empty array`);
  }
  const out = new Set();
  for (const item of raw) {
    if (typeof item !== "string" || item.length === 0 || out.has(item)) {
      throw new PackMoldError("invalid_wasm_json", `${label} contains invalid or duplicate code`);
    }
    out.add(item);
  }
  return out;
}

function parseAsciiMagic4(raw, label) {
  if (typeof raw !== "string" || raw.length !== 4) {
    throw new PackMoldError("invalid_wasm_json", `${label} must be 4 ASCII chars`);
  }
  const bytes = new Uint8Array(4);
  for (let i = 0; i < 4; i += 1) {
    const code = raw.charCodeAt(i);
    if (code > 0x7f) {
      throw new PackMoldError("invalid_wasm_json", `${label} must be ASCII`);
    }
    bytes[i] = code;
  }
  return bytes;
}

/**
 * Total mold over `nocket-wasm`'s `kernelLimitsJson()` export (`TC-02`, `TC-12`).
 * @param {string} rawJson
 */
export function moldKernelLimits(rawJson) {
  if (typeof rawJson !== "string") {
    throw new PackMoldError("invalid_wasm_json", "kernelLimitsJson must be a string");
  }
  let parsed;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    throw new PackMoldError("invalid_wasm_json", "kernelLimitsJson is invalid JSON");
  }
  assertExactOwnKeys(parsed, KERNEL_LIMIT_KEYS, "invalid_wasm_json", "kernelLimits");
  const maxProofPackBytes = parsePositiveSafeInt(
    parsed.max_proof_pack_bytes,
    "invalid_wasm_json",
    "max_proof_pack_bytes"
  );
  const maxHeadersPerPack = parsePositiveSafeInt(
    parsed.max_headers_per_pack,
    "invalid_wasm_json",
    "max_headers_per_pack"
  );
  const maxSaveBytes = parsePositiveSafeInt(
    parsed.max_save_bytes,
    "invalid_wasm_json",
    "max_save_bytes"
  );
  const maxBase58Len = parsePositiveSafeInt(
    parsed.max_base58_len,
    "invalid_wasm_json",
    "max_base58_len"
  );
  const nks1MagicBytes = parseAsciiMagic4(parsed.nks1_magic, "nks1_magic");
  const defaultRequiredK = parsePositiveSafeInt(
    parsed.default_required_k,
    "invalid_wasm_json",
    "default_required_k"
  );
  const defaultUpstreamCount = parsePositiveSafeInt(
    parsed.default_upstream_count,
    "invalid_wasm_json",
    "default_upstream_count"
  );
  if (defaultRequiredK > defaultUpstreamCount) {
    throw new PackMoldError("invalid_wasm_json", "default_required_k exceeds default_upstream_count");
  }
  const verifyErrorCodes = parseCodeSet(parsed.verify_error_codes, "verify_error_codes");
  const reducerErrorCodes = parseCodeSet(parsed.reducer_error_codes, "reducer_error_codes");

  const filterEpochSize = parsePositiveSafeInt(
    parsed.filter_epoch_size,
    "invalid_wasm_json",
    "filter_epoch_size"
  );
  const maxFilterBatchBytes = parsePositiveSafeInt(
    parsed.max_filter_batch_bytes,
    "invalid_wasm_json",
    "max_filter_batch_bytes"
  );
  const maxFiltersPerBatch = parsePositiveSafeInt(
    parsed.max_filters_per_batch,
    "invalid_wasm_json",
    "max_filters_per_batch"
  );
  const maxWatchlistLen = parsePositiveSafeInt(
    parsed.max_watchlist_len,
    "invalid_wasm_json",
    "max_watchlist_len"
  );
  const maxRpcReplyBytes = parsePositiveSafeInt(
    parsed.max_rpc_reply_bytes,
    "invalid_wasm_json",
    "max_rpc_reply_bytes"
  );
  const maxGrpcWebTrailersBytes = parsePositiveSafeInt(
    parsed.max_grpc_web_trailers_bytes,
    "invalid_wasm_json",
    "max_grpc_web_trailers_bytes"
  );
  const maxGrpcWebResponseBytes = parsePositiveSafeInt(
    parsed.max_grpc_web_response_bytes,
    "invalid_wasm_json",
    "max_grpc_web_response_bytes"
  );
  const maxConcurrentTxRounds = parsePositiveSafeInt(
    parsed.max_concurrent_tx_rounds,
    "invalid_wasm_json",
    "max_concurrent_tx_rounds"
  );
  const maxTxsPerBlock = parsePositiveSafeInt(
    parsed.max_txs_per_block,
    "invalid_wasm_json",
    "max_txs_per_block"
  );
  const maxUpstreams = parsePositiveSafeInt(
    parsed.max_upstreams,
    "invalid_wasm_json",
    "max_upstreams"
  );
  const ngf1MagicBytes = parseAsciiMagic4(parsed.ngf1_magic, "ngf1_magic");
  if (
    typeof parsed.filter_genesis_prev_hex !== "string" ||
    !HEX_64_RE.test(parsed.filter_genesis_prev_hex)
  ) {
    throw new PackMoldError(
      "invalid_wasm_json",
      "filter_genesis_prev_hex must be 64 lowercase hex chars"
    );
  }
  if (
    typeof parsed.rpc_path_get_block_details !== "string" ||
    !parsed.rpc_path_get_block_details.startsWith("/")
  ) {
    throw new PackMoldError("invalid_wasm_json", "rpc_path_get_block_details must start with /");
  }
  if (
    typeof parsed.rpc_path_get_transaction_details !== "string" ||
    !parsed.rpc_path_get_transaction_details.startsWith("/")
  ) {
    throw new PackMoldError(
      "invalid_wasm_json",
      "rpc_path_get_transaction_details must start with /"
    );
  }
  const scannerErrorCodes = parseCodeSet(parsed.scanner_error_codes, "scanner_error_codes");

  return Object.freeze({
    maxProofPackBytes,
    maxHeadersPerPack,
    maxSaveBytes,
    maxBase58Len,
    nks1Magic: parsed.nks1_magic,
    nks1MagicBytes,
    defaultRequiredK,
    defaultUpstreamCount,
    verifyErrorCodes,
    reducerErrorCodes,
    filterEpochSize,
    maxFilterBatchBytes,
    maxFiltersPerBatch,
    maxWatchlistLen,
    maxRpcReplyBytes,
    maxGrpcWebTrailersBytes,
    maxGrpcWebResponseBytes,
    maxConcurrentTxRounds,
    maxTxsPerBlock,
    maxUpstreams,
    ngf1Magic: parsed.ngf1_magic,
    ngf1MagicBytes,
    filterGenesisPrevHex: parsed.filter_genesis_prev_hex,
    rpcPathGetBlockDetails: parsed.rpc_path_get_block_details,
    rpcPathGetTransactionDetails: parsed.rpc_path_get_transaction_details,
    scannerErrorCodes,
  });
}

/**
 * Total mold over a raw tip object emitted by `nocket-wasm` into the single `VerifiedTip` noun (`TC-03`).
 */
export function moldVerifiedTip(obj, limits) {
  assertExactOwnKeys(obj, VERIFIED_TIP_KEYS, "invalid_wasm_json", "verifiedTip");
  const heightNum = parseSafeNonNegInt(obj.height, "invalid_wasm_json", "tip.height");
  const blockId = parseBase58Digest(obj.block_id, limits.maxBase58Len, "invalid_wasm_json", "tip.block_id");
  const parent = parseBase58Digest(obj.parent, limits.maxBase58Len, "invalid_wasm_json", "tip.parent");
  if (obj.pow_kind !== "aipow" && obj.pow_kind !== "zkpow") {
    throw new PackMoldError("invalid_wasm_json", "tip.pow_kind must be aipow or zkpow");
  }
  const timestamp = parseCanonicalU64String(obj.timestamp, "invalid_wasm_json", "tip.timestamp");
  const epochCounter = parseCanonicalU64String(obj.epoch_counter, "invalid_wasm_json", "tip.epoch_counter");
  if (typeof obj.accumulated_work_hex !== "string" || !HEX_WORK_RE.test(obj.accumulated_work_hex)) {
    throw new PackMoldError("invalid_wasm_json", "tip.accumulated_work_hex is non-canonical");
  }
  const verifiedHeaderCount = parsePositiveSafeInt(
    obj.verified_header_count,
    "invalid_wasm_json",
    "tip.verified_header_count"
  );
  return Object.freeze({
    height: BigInt(heightNum),
    blockId,
    parent,
    powKind: obj.pow_kind,
    timestamp,
    epochCounter,
    accumulatedWorkHex: obj.accumulated_work_hex,
    verifiedHeaderCount,
  });
}

/**
 * Total mold over `NocketWasm.verifiedTipJson()`.
 */
export function moldVerifiedTipJson(rawJson, limits) {
  if (rawJson === undefined || rawJson === null) {
    return null;
  }
  if (typeof rawJson !== "string") {
    throw new PackMoldError("invalid_wasm_json", "verifiedTipJson must be string or undefined");
  }
  let parsed;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    throw new PackMoldError("invalid_wasm_json", "verifiedTipJson is invalid JSON");
  }
  return moldVerifiedTip(parsed, limits);
}

/**
 * Total mold over `NocketWasm.pokeProofPack()` JSON (`TC-03`, `TC-06`, `TC-12`).
 */
export function moldPokeOutcome(rawJson, limits) {
  if (typeof rawJson !== "string") {
    throw new PackMoldError("invalid_wasm_json", "pokeProofPack result must be a string");
  }
  let parsed;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    throw new PackMoldError("invalid_wasm_json", "pokeProofPack result is invalid JSON");
  }
  if (!isPlainObject(parsed)) {
    throw new PackMoldError("invalid_wasm_json", "pokeProofPack result must be a plain object");
  }
  const requestId = parsePositiveSafeInt(parsed.request_id, "invalid_wasm_json", "request_id");
  if (parsed.tag === "verified") {
    assertExactOwnKeys(
      parsed,
      new Set(["tag", "request_id", "first_height", "last_height", "tip"]),
      "invalid_wasm_json",
      "verifiedOutcome"
    );
    const firstHeight = BigInt(parseSafeNonNegInt(parsed.first_height, "invalid_wasm_json", "first_height"));
    const lastHeight = BigInt(parseSafeNonNegInt(parsed.last_height, "invalid_wasm_json", "last_height"));
    if (firstHeight > lastHeight) {
      throw new PackMoldError("invalid_wasm_json", "first_height > last_height");
    }
    const tip = moldVerifiedTip(parsed.tip, limits);
    return Object.freeze({ tag: "verified", requestId, firstHeight, lastHeight, tip });
  }
  if (parsed.tag === "rejected") {
    assertExactOwnKeys(
      parsed,
      new Set(["tag", "request_id", "code"]),
      "invalid_wasm_json",
      "rejectedOutcome"
    );
    if (typeof parsed.code !== "string" || parsed.code.length === 0) {
      throw new PackMoldError("invalid_wasm_json", "rejected code must be a non-empty string");
    }
    const error = limits.verifyErrorCodes.has(parsed.code)
      ? Object.freeze({ kind: "kernel_verify", code: parsed.code })
      : Object.freeze({ kind: "unrecognized_kernel_code", rawCode: parsed.code });
    return Object.freeze({ tag: "rejected", requestId, error });
  }
  if (parsed.tag === "event_rejected") {
    assertExactOwnKeys(
      parsed,
      new Set(["tag", "request_id", "code"]),
      "invalid_wasm_json",
      "eventRejectedOutcome"
    );
    if (typeof parsed.code !== "string" || parsed.code.length === 0) {
      throw new PackMoldError("invalid_wasm_json", "event_rejected code must be a non-empty string");
    }
    const error = limits.reducerErrorCodes.has(parsed.code)
      ? Object.freeze({ kind: "kernel_event_rejected", code: parsed.code })
      : Object.freeze({ kind: "unrecognized_kernel_code", rawCode: parsed.code });
    return Object.freeze({ tag: "event_rejected", requestId, error });
  }
  throw new PackMoldError("invalid_wasm_json", `unknown poke tag: ${String(parsed.tag)}`);
}

/**
 * Total mold over `NocketPackPlan.manifestJson()` emitted by `nocket-wasm` (`TC-03`).
 */
export function moldPackPlan(rawJson, limits) {
  if (typeof rawJson !== "string") {
    throw new PackMoldError("invalid_wasm_json", "packPlan manifest must be a string");
  }
  let parsed;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    throw new PackMoldError("invalid_wasm_json", "packPlan manifest is invalid JSON");
  }
  assertExactOwnKeys(parsed, PACK_PLAN_KEYS, "invalid_wasm_json", "packPlan");
  const firstHeight = BigInt(parseSafeNonNegInt(parsed.first_height, "invalid_wasm_json", "packPlan.first_height"));
  const lastHeight = BigInt(parseSafeNonNegInt(parsed.last_height, "invalid_wasm_json", "packPlan.last_height"));
  if (firstHeight > lastHeight) {
    throw new PackMoldError("invalid_wasm_json", "packPlan first_height > last_height");
  }
  if (!Array.isArray(parsed.entries) || parsed.entries.length === 0) {
    throw new PackMoldError("invalid_wasm_json", "packPlan.entries must be a non-empty array");
  }
  if (parsed.entries.length > limits.maxHeadersPerPack) {
    throw new PackMoldError("invalid_wasm_json", "packPlan.entries exceeds maxHeadersPerPack");
  }
  const verifyFromIndex = parseSafeNonNegInt(
    parsed.verify_from_index,
    "invalid_wasm_json",
    "packPlan.verify_from_index"
  );
  if (verifyFromIndex >= parsed.entries.length) {
    throw new PackMoldError("invalid_wasm_json", "packPlan.verify_from_index out of bounds");
  }
  const entries = [];
  for (let i = 0; i < parsed.entries.length; i += 1) {
    const raw = parsed.entries[i];
    assertExactOwnKeys(raw, PACK_PLAN_ENTRY_KEYS, "invalid_wasm_json", `packPlan.entries[${i}]`);
    const height = BigInt(parseSafeNonNegInt(raw.height, "invalid_wasm_json", `packPlan.entries[${i}].height`));
    if (i === 0 && height !== firstHeight) {
      throw new PackMoldError("invalid_wasm_json", "packPlan.entries[0].height != first_height");
    }
    if (i > 0 && height !== entries[i - 1].height + 1n) {
      throw new PackMoldError("invalid_wasm_json", "packPlan.entries heights are not consecutive");
    }
    const blockId = parseBase58Digest(
      raw.block_id,
      limits.maxBase58Len,
      "invalid_wasm_json",
      `packPlan.entries[${i}].block_id`
    );
    const parent = parseBase58Digest(
      raw.parent,
      limits.maxBase58Len,
      "invalid_wasm_json",
      `packPlan.entries[${i}].parent`
    );
    if (raw.pow_kind !== "aipow" && raw.pow_kind !== "zkpow") {
      throw new PackMoldError("invalid_wasm_json", `packPlan.entries[${i}].pow_kind must be aipow or zkpow`);
    }
    entries.push(Object.freeze({ height, blockId, parent, powKind: raw.pow_kind }));
  }
  if (entries[entries.length - 1].height !== lastHeight) {
    throw new PackMoldError("invalid_wasm_json", "packPlan last entry height != last_height");
  }
  return Object.freeze({
    firstHeight,
    lastHeight,
    verifyFromIndex,
    entries: Object.freeze(entries),
  });
}

/**
 * Total mold for closed poll config (`TC-04`): `{ kind: "off" }` or `{ kind: "interval", ms }`
 * with `ms` strictly in `[5_000, 300_000]`. Zero sentinel `0`, zero clamping.
 */
export function parsePollConfig(raw) {
  if (!isPlainObject(raw)) {
    throw new PackMoldError("invalid_poll_config", "poll must be a plain object");
  }
  if (raw.kind === "off") {
    assertExactOwnKeys(raw, new Set(["kind"]), "invalid_poll_config", "poll");
    return Object.freeze({ kind: "off" });
  }
  if (raw.kind === "interval") {
    assertExactOwnKeys(raw, new Set(["kind", "ms"]), "invalid_poll_config", "poll");
    if (
      typeof raw.ms !== "number" ||
      !Number.isSafeInteger(raw.ms) ||
      raw.ms < MIN_POLL_INTERVAL_MS ||
      raw.ms > MAX_POLL_INTERVAL_MS
    ) {
      throw new PackMoldError(
        "invalid_poll_config",
        `poll.ms must be an integer in [${MIN_POLL_INTERVAL_MS}, ${MAX_POLL_INTERVAL_MS}]`
      );
    }
    return Object.freeze({ kind: "interval", ms: raw.ms });
  }
  throw new PackMoldError("invalid_poll_config", "poll.kind must be 'off' or 'interval'");
}

/**
 * Total mold for `packs/v1` mirror origin (`docs/packs-v1.md §4`, `SEC-04`).
 * Allows `https:` or loopback dev HTTP (`http://127.0.0.1` / `http://[::1]`).
 */
export function parseMirrorOrigin(raw) {
  if (typeof raw !== "string" || raw.length === 0 || raw !== raw.trim()) {
    throw new PackMoldError("invalid_mirror_origin", "mirrorOrigin must be a trimmed non-empty string");
  }
  if (raw.includes("?") || raw.includes("#")) {
    throw new PackMoldError("invalid_mirror_origin", "mirrorOrigin must not contain query or fragment");
  }
  let url;
  try {
    url = new URL(raw);
  } catch {
    throw new PackMoldError("invalid_mirror_origin", "mirrorOrigin is not a valid URL");
  }
  if (url.username !== "" || url.password !== "") {
    throw new PackMoldError("invalid_mirror_origin", "mirrorOrigin must not include credentials");
  }
  if (url.pathname !== "/") {
    throw new PackMoldError("invalid_mirror_origin", "mirrorOrigin must not include a path");
  }
  const isHttps = url.protocol === "https:";
  const isLoopbackHttp =
    url.protocol === "http:" && (url.hostname === "127.0.0.1" || url.hostname === "[::1]");
  if (!isHttps && !isLoopbackHttp) {
    throw new PackMoldError(
      "invalid_mirror_origin",
      "mirrorOrigin requires https: (or loopback http://127.0.0.1 / http://[::1])"
    );
  }
  return url.origin;
}

/**
 * Validate `workerUrl` is same-origin AND same HTTP(S) protocol (blocks `blob:`, `data:`,
 * `javascript:` — `SEC-03`).
 */
export function parseSameOriginWorkerUrl(raw, baseHref) {
  if (typeof raw !== "string" || raw.length === 0 || raw !== raw.trim()) {
    throw new PackMoldError("invalid_worker_url", "workerUrl must be a trimmed non-empty string");
  }
  let base;
  let resolved;
  try {
    base = new URL(baseHref);
    resolved = new URL(raw, base);
  } catch {
    throw new PackMoldError("invalid_worker_url", "workerUrl is not a valid URL");
  }
  if (resolved.protocol !== "https:" && resolved.protocol !== "http:") {
    throw new PackMoldError("invalid_worker_url", "workerUrl must use https: or http: protocol");
  }
  if (resolved.protocol !== base.protocol || resolved.origin !== base.origin) {
    throw new PackMoldError("invalid_worker_url", "workerUrl must be strictly same-origin");
  }
  return resolved.href;
}

/**
 * Total `PackPath` mold matching `docs/packs-v1.md §3` verbatim.
 */
export function parsePackPath(raw) {
  if (typeof raw !== "string" || !raw.endsWith(".npk1")) {
    throw new PackMoldError("invalid_pack_path", "pack path must end with .npk1");
  }
  if (raw.startsWith("packs/v1/tails/")) {
    const stem = raw.slice("packs/v1/tails/".length, -".npk1".length);
    const parts = stem.split("-");
    if (parts.length !== 3) {
      throw new PackMoldError("invalid_pack_path", "tail pack path must have 3 dash-separated fields");
    }
    const firstHeight = parseCanonicalU64String(parts[0], "invalid_pack_path", "tail.firstHeight");
    const lastHeight = parseCanonicalU64String(parts[1], "invalid_pack_path", "tail.lastHeight");
    if (firstHeight > lastHeight) {
      throw new PackMoldError("invalid_pack_path", "tail.firstHeight > tail.lastHeight");
    }
    if (!HEX_16_RE.test(parts[2])) {
      throw new PackMoldError("invalid_pack_path", "tail sha256 prefix must be 16 lowercase hex chars");
    }
    return Object.freeze({
      kind: "tail",
      firstHeight,
      lastHeight,
      sha256Prefix: parts[2],
      path: raw,
    });
  }
  if (raw.startsWith("packs/v1/blocks/")) {
    const stem = raw.slice("packs/v1/blocks/".length, -".npk1".length);
    const parts = stem.split("-");
    if (parts.length !== 2) {
      throw new PackMoldError("invalid_pack_path", "block pack path must have 2 dash-separated fields");
    }
    const height = parseCanonicalU64String(parts[0], "invalid_pack_path", "block.height");
    if (!HEX_16_RE.test(parts[1])) {
      throw new PackMoldError("invalid_pack_path", "block sha256 prefix must be 16 lowercase hex chars");
    }
    return Object.freeze({
      kind: "block",
      height,
      sha256Prefix: parts[1],
      path: raw,
    });
  }
  throw new PackMoldError("invalid_pack_path", "pack path must start with packs/v1/tails/ or packs/v1/blocks/");
}

/**
 * Total mold over untrusted `packs/v1/head.json` bytes (`docs/packs-v1.md §2 & §4`).
 */
export function parseHeadManifest(bytes, limits) {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength === 0 || bytes.byteLength > MAX_HEAD_JSON_BYTES) {
    throw new PackMoldError("invalid_head_manifest", "head.json byte length out of bounds");
  }
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new PackMoldError("invalid_head_manifest", "head.json is not valid UTF-8");
  }
  let raw;
  try {
    raw = JSON.parse(text);
  } catch {
    throw new PackMoldError("invalid_head_manifest", "head.json is not valid JSON");
  }
  assertExactOwnKeys(raw, HEAD_ROOT_KEYS, "invalid_head_manifest", "head.json");
  if (raw.schema_version !== 1) {
    throw new PackMoldError("invalid_head_manifest", "head.json schema_version must be 1");
  }
  if (raw.network !== MANIFEST_NETWORK) {
    throw new PackMoldError("invalid_head_manifest", `head.json network must be ${MANIFEST_NETWORK}`);
  }
  const updatedAtUnixS = parseSafeNonNegInt(
    raw.updated_at_unix_s,
    "invalid_head_manifest",
    "updated_at_unix_s"
  );

  // Tail descriptor
  assertExactOwnKeys(raw.tail, TAIL_KEYS, "invalid_head_manifest", "head.tail");
  const tailPath = parsePackPath(raw.tail.path);
  if (tailPath.kind !== "tail") {
    throw new PackMoldError("invalid_head_manifest", "head.tail.path must be a tail pack path");
  }
  const firstHeight = BigInt(parseSafeNonNegInt(raw.tail.first_height, "invalid_head_manifest", "tail.first_height"));
  const lastHeight = BigInt(parseSafeNonNegInt(raw.tail.last_height, "invalid_head_manifest", "tail.last_height"));
  if (firstHeight !== tailPath.firstHeight || lastHeight !== tailPath.lastHeight) {
    throw new PackMoldError("invalid_head_manifest", "head.tail heights do not match tail.path");
  }
  const count = parsePositiveSafeInt(raw.tail.count, "invalid_head_manifest", "tail.count");
  const aipowCount = parseSafeNonNegInt(raw.tail.aipow_count, "invalid_head_manifest", "tail.aipow_count");
  const zkpowCount = parseSafeNonNegInt(raw.tail.zkpow_count, "invalid_head_manifest", "tail.zkpow_count");
  if (BigInt(count) !== lastHeight - firstHeight + 1n) {
    throw new PackMoldError("invalid_head_manifest", "head.tail.count does not match height span");
  }
  if (count !== aipowCount + zkpowCount) {
    throw new PackMoldError("invalid_head_manifest", "head.tail.count != aipow_count + zkpow_count");
  }
  if (count > limits.maxHeadersPerPack) {
    throw new PackMoldError("invalid_head_manifest", "head.tail.count exceeds maxHeadersPerPack");
  }
  const tailByteLen = parsePositiveSafeInt(raw.tail.byte_len, "invalid_head_manifest", "tail.byte_len");
  if (tailByteLen > limits.maxProofPackBytes) {
    throw new PackMoldError("invalid_head_manifest", "head.tail.byte_len exceeds maxProofPackBytes");
  }
  if (typeof raw.tail.sha256 !== "string" || !HEX_64_RE.test(raw.tail.sha256)) {
    throw new PackMoldError("invalid_head_manifest", "head.tail.sha256 must be 64 lowercase hex chars");
  }
  if (!raw.tail.sha256.startsWith(tailPath.sha256Prefix)) {
    throw new PackMoldError("invalid_head_manifest", "head.tail.sha256 does not match path prefix");
  }
  const tipBlockId = parseBase58Digest(
    raw.tail.tip_block_id,
    limits.maxBase58Len,
    "invalid_head_manifest",
    "tail.tip_block_id"
  );

  // Latest-block descriptor
  assertExactOwnKeys(raw.latest_block, LATEST_BLOCK_KEYS, "invalid_head_manifest", "head.latest_block");
  const blockPath = parsePackPath(raw.latest_block.path);
  if (blockPath.kind !== "block") {
    throw new PackMoldError("invalid_head_manifest", "head.latest_block.path must be a block pack path");
  }
  if (blockPath.height !== lastHeight) {
    throw new PackMoldError("invalid_head_manifest", "head.latest_block height must equal tail.last_height");
  }
  const blockByteLen = parsePositiveSafeInt(
    raw.latest_block.byte_len,
    "invalid_head_manifest",
    "latest_block.byte_len"
  );
  if (blockByteLen > limits.maxProofPackBytes) {
    throw new PackMoldError("invalid_head_manifest", "head.latest_block.byte_len exceeds maxProofPackBytes");
  }
  if (typeof raw.latest_block.sha256 !== "string" || !HEX_64_RE.test(raw.latest_block.sha256)) {
    throw new PackMoldError("invalid_head_manifest", "head.latest_block.sha256 must be 64 lowercase hex chars");
  }
  if (!raw.latest_block.sha256.startsWith(blockPath.sha256Prefix)) {
    throw new PackMoldError("invalid_head_manifest", "head.latest_block.sha256 does not match path prefix");
  }

  return Object.freeze({
    schemaVersion: 1,
    network: MANIFEST_NETWORK,
    updatedAtUnixS,
    tail: Object.freeze({
      path: tailPath.path,
      firstHeight,
      lastHeight,
      count,
      aipowCount,
      zkpowCount,
      tipBlockId,
      byteLen: tailByteLen,
      sha256: raw.tail.sha256,
    }),
    latestBlock: Object.freeze({
      path: blockPath.path,
      height: blockPath.height,
      byteLen: blockByteLen,
      sha256: raw.latest_block.sha256,
    }),
  });
}

async function cancelBodyQuietly(response) {
  try {
    if (response.body && typeof response.body.cancel === "function") {
      await response.body.cancel();
    }
  } catch {
    // Best-effort cancellation on already-failed response.
  }
}

/**
 * Total single redirect + streaming decompressed byte-cap gate (`TC-07`, `TC-15`).
 * Accepts an optional `AbortSignal` to cancel streaming reads promptly on timeout/abort.
 */
export async function readBoundedResponse(response, maxBytes, signal = undefined) {
  if (signal && signal.aborted) {
    await cancelBodyQuietly(response);
    throw new PackMoldError("aborted", "response read aborted");
  }
  if (response.type === "opaqueredirect" || (response.status >= 300 && response.status < 400)) {
    await cancelBodyQuietly(response);
    throw new PackMoldError("redirect_forbidden", `HTTP redirect refused (status=${response.status})`);
  }
  if (response.status !== 200) {
    await cancelBodyQuietly(response);
    throw new PackMoldError("http_status", `unexpected HTTP status ${response.status}`);
  }
  const contentLengthRaw = response.headers ? response.headers.get("content-length") : null;
  if (contentLengthRaw !== null) {
    const trimmed = contentLengthRaw.trim();
    if (!CONTENT_LENGTH_RE.test(trimmed)) {
      await cancelBodyQuietly(response);
      throw new PackMoldError("http_status", "invalid Content-Length header");
    }
    if (BigInt(trimmed) > BigInt(maxBytes)) {
      await cancelBodyQuietly(response);
      throw new PackMoldError("response_too_large", "Content-Length exceeds maxBytes");
    }
  }
  if (response.body === null || response.body === undefined) {
    if (contentLengthRaw !== null && contentLengthRaw.trim() === "0") {
      return new Uint8Array(0);
    }
    throw new PackMoldError("http_status", "HTTP 200 response has null body");
  }
  const reader = response.body.getReader();
  const onAbort = () => {
    reader.cancel("aborted").catch(() => {
      // Best-effort cancellation on abort.
    });
  };
  if (signal) {
    signal.addEventListener("abort", onAbort, { once: true });
  }
  const chunks = [];
  let total = 0;
  try {
    for (;;) {
      if (signal && signal.aborted) {
        await reader.cancel("aborted");
        throw new PackMoldError("aborted", "response read aborted");
      }
      let step;
      try {
        step = await reader.read();
      } catch (err) {
        if (signal && signal.aborted) {
          throw new PackMoldError("aborted", "response read aborted");
        }
        throw err;
      }
      if (step.done) {
        break;
      }
      const value = step.value;
      if (!(value instanceof Uint8Array)) {
        throw new PackMoldError("http_status", "non-Uint8Array chunk from response stream");
      }
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel("response_too_large");
        throw new PackMoldError("response_too_large", `response exceeded ${maxBytes} decompressed bytes`);
      }
      chunks.push(value);
    }
  } finally {
    if (signal) {
      signal.removeEventListener("abort", onAbort);
    }
    reader.releaseLock();
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

/**
 * Lowercase 64-character SHA-256 hex digest using WebCrypto `crypto.subtle`.
 * @param {Uint8Array} bytes
 */
export async function sha256Hex(bytes) {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  const view = new Uint8Array(digest);
  let hex = "";
  for (let i = 0; i < view.length; i += 1) {
    hex += view[i].toString(16).padStart(2, "0");
  }
  return hex;
}

async function fetchMirrorBytes(fetchImpl, url, maxBytes) {
  let response;
  try {
    response = await fetchImpl(url, {
      method: "GET",
      mode: "cors",
      credentials: "omit",
      redirect: "manual",
      cache: "no-store",
    });
  } catch (err) {
    throw new PackMoldError("network_error", err instanceof Error ? err.message : String(err));
  }
  return readBoundedResponse(response, maxBytes);
}

/**
 * Shared production `fetch_head` interpreter enforcing CORS/redirect/size/manifest molds.
 */
export async function runFetchHead(fetchImpl, mirrorOrigin, limits) {
  const bytes = await fetchMirrorBytes(
    fetchImpl,
    `${mirrorOrigin}/${HEAD_MANIFEST_PATH}`,
    MAX_HEAD_JSON_BYTES
  );
  return parseHeadManifest(bytes, limits);
}

/**
 * Shared production `fetch_pack` interpreter used by `worker.js` and tested in `sync.test.mjs` (`TC-14`).
 */
export async function runFetchPack(fetchImpl, mirrorOrigin, card, limits) {
  const bytes = await fetchMirrorBytes(
    fetchImpl,
    `${mirrorOrigin}/${card.path}`,
    limits.maxProofPackBytes
  );
  if (bytes.byteLength !== card.expectedByteLen) {
    throw new PackMoldError(
      "pack_integrity_mismatch",
      `pack byte_len mismatch: got ${bytes.byteLength}, expected ${card.expectedByteLen}`
    );
  }
  const actualSha = await sha256Hex(bytes);
  if (actualSha !== card.expectedSha256) {
    throw new PackMoldError(
      "pack_integrity_mismatch",
      `pack sha256 mismatch: got ${actualSha}, expected ${card.expectedSha256}`
    );
  }
  return bytes;
}

/**
 * Post-verification cross-check comparing the single `VerifiedTip` / `bigint` height noun (`TC-03`).
 */
export function assertVerifiedMatchesManifest(verifiedOutcome, manifest, kind) {
  const expectedFirst = kind === "tail" ? manifest.tail.firstHeight : manifest.tail.lastHeight;
  const expectedLast = manifest.tail.lastHeight;
  const expectedTipId = manifest.tail.tipBlockId;
  if (
    verifiedOutcome.firstHeight !== expectedFirst ||
    verifiedOutcome.lastHeight !== expectedLast ||
    verifiedOutcome.tip.height !== expectedLast ||
    verifiedOutcome.tip.blockId !== expectedTipId
  ) {
    throw new PackMoldError(
      "manifest_tip_mismatch",
      `verified pack (${verifiedOutcome.firstHeight}..=${verifiedOutcome.lastHeight}, ${verifiedOutcome.tip.blockId}) does not match manifest (${expectedFirst}..=${expectedLast}, ${expectedTipId})`
    );
  }
}
