// Total fail-closed mold for follower `BroadcastChannel` status snapshots (`P2-6`).

import { isValidWatchInput, VALID_FILTER_STATES } from "./filters.js";
import {
  assertExactOwnKeys,
  BASE58_CHARS_RE,
  HEX_64_RE,
  HEX_WORK_RE,
  isPlainObject,
  MANIFEST_NETWORK,
  MAX_U64,
  MAX_U128,
  VALID_STORAGE_MODES,
} from "./packs.js";
import { VALID_BLOCK_STATES } from "./sync.js";

export const MAX_BROADCAST_WATCHLIST_LEN = 4096;
const MAX_BROADCAST_BLOCKS = 2048;
const MAX_BROADCAST_LEDGER_ITEMS = 256;
const MAX_BROADCAST_DIGEST_LEN = 128;
const MAX_BROADCAST_HEX_WORK_LEN = 258;

const VALID_SYNC_STATES = new Set([
  "idle",
  "syncing",
  "verified",
  "error",
  "paused",
  "tamper_detected",
]);
const VALID_POW_KINDS = new Set(["aipow", "zkpow"]);

const BROADCAST_ERROR_VANE_KEYS = new Set(["kind", "code", "detail"]);
const BROADCAST_ERROR_CODE_KEYS = new Set(["kind", "code"]);
const BROADCAST_ERROR_EVENT_REJECTED_KEYS = new Set(["kind", "code", "isTamper"]);
const BROADCAST_ERROR_UNRECOGNIZED_KEYS = new Set(["kind", "rawCode"]);
const BROADCAST_BALANCE_STATUS_EXACT_KEYS = new Set(["tag", "balanceNicks"]);
const BROADCAST_BALANCE_STATUS_BOUNDED_KEYS = new Set(["tag", "minNicks", "maxNicks"]);
const BROADCAST_BALANCE_STATUS_UNDERFLOW_KEYS = new Set(["tag", "totalReceived", "exactSpent"]);

const BROADCAST_STATUS_KEYS = new Set([
  "state",
  "storage",
  "mirrorOrigin",
  "checkpoint",
  "tip",
  "progress",
  "blocks",
  "lastVerifyMs",
  "lastCheckedAtMs",
  "restoredFromOpfs",
  "error",
  "filterStatus",
]);
const BROADCAST_CHECKPOINT_KEYS = new Set([
  "schemaVersion",
  "network",
  "checkpointId",
  "height",
  "blockId",
  "parent",
  "timestamp",
  "epochCounter",
  "targetHex",
  "accumulatedWorkHex",
  "filterAnchor",
  "proof",
]);
const BROADCAST_FILTER_ANCHOR_KEYS = new Set(["firstHeight", "filterHeader"]);
const BROADCAST_PROOF_PINNED_KEYS = new Set(["tag"]);
const BROADCAST_PROOF_STARK_KEYS = new Set(["tag", "byteLen", "digest"]);
const BROADCAST_TIP_KEYS = new Set([
  "height",
  "blockId",
  "parent",
  "powKind",
  "timestamp",
  "epochCounter",
  "accumulatedWorkHex",
  "verifiedHeaderCount",
]);
const BROADCAST_PROGRESS_KEYS = new Set(["completed", "total"]);
const BROADCAST_BLOCK_KEYS = new Set(["height", "blockId", "powKind", "state"]);
const BROADCAST_FILTER_STATUS_KEYS = new Set([
  "state",
  "storage",
  "firstHeight",
  "tipHeight",
  "tipBlockId",
  "tipFilterHeader",
  "headerBoundCount",
  "appliedBlockCount",
  "cachedEpochs",
  "downloadedEpochs",
  "restoredFromOpfs",
  "watchlist",
  "balances",
  "error",
]);
const BROADCAST_BALANCE_KEYS = new Set([
  "firstName",
  "totalReceived",
  "exactSpent",
  "ambiguousCount",
  "ambiguousMaxSum",
  "ambiguousSpends",
  "incompleteCoinbaseCount",
  "incompleteCoinbaseHeights",
  "status",
]);
const BROADCAST_AMBIGUOUS_SPEND_KEYS = new Set(["txId", "height", "maxNicks"]);

function isU64BigInt(v) {
  return typeof v === "bigint" && v >= 0n && v <= MAX_U64;
}

function isU128BigInt(v) {
  return typeof v === "bigint" && v >= 0n && v <= MAX_U128;
}

function isBoundedNonEmptyString(v, maxLen = MAX_BROADCAST_DIGEST_LEN) {
  return typeof v === "string" && v.length > 0 && v.length <= maxLen;
}

function isBoundedBase58Digest(v) {
  return isBoundedNonEmptyString(v, MAX_BROADCAST_DIGEST_LEN) && BASE58_CHARS_RE.test(v);
}

function isBoundedHexWork(v, { allowZero = false } = {}) {
  return (
    typeof v === "string" &&
    v.length <= MAX_BROADCAST_HEX_WORK_LEN &&
    HEX_WORK_RE.test(v) &&
    (allowZero || v !== "0x0")
  );
}

function isNonNegSafeInt(v) {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
}

function isNonNegFiniteNumber(v) {
  return typeof v === "number" && Number.isFinite(v) && v >= 0;
}

function moldBroadcastError(raw) {
  if (raw === null) {
    return null;
  }
  if (!isPlainObject(raw) || typeof raw.kind !== "string") {
    return undefined;
  }
  switch (raw.kind) {
    case "vane":
      assertExactOwnKeys(raw, BROADCAST_ERROR_VANE_KEYS, "invalid_broadcast", "error");
      if (!isBoundedNonEmptyString(raw.code, 128) || typeof raw.detail !== "string" || raw.detail.length > 2048) {
        return undefined;
      }
      return Object.freeze({ kind: "vane", code: raw.code, detail: raw.detail });
    case "kernel_verify":
      assertExactOwnKeys(raw, BROADCAST_ERROR_CODE_KEYS, "invalid_broadcast", "error");
      if (!isBoundedNonEmptyString(raw.code, 128)) {
        return undefined;
      }
      return Object.freeze({ kind: "kernel_verify", code: raw.code });
    case "kernel_event_rejected":
      assertExactOwnKeys(raw, BROADCAST_ERROR_EVENT_REJECTED_KEYS, "invalid_broadcast", "error");
      if (!isBoundedNonEmptyString(raw.code, 128) || typeof raw.isTamper !== "boolean") {
        return undefined;
      }
      return Object.freeze({
        kind: "kernel_event_rejected",
        code: raw.code,
        isTamper: raw.isTamper,
      });
    case "kernel_scanner":
      assertExactOwnKeys(raw, BROADCAST_ERROR_CODE_KEYS, "invalid_broadcast", "error");
      if (!isBoundedNonEmptyString(raw.code, 128)) {
        return undefined;
      }
      return Object.freeze({ kind: "kernel_scanner", code: raw.code });
    case "unrecognized_kernel_code":
      assertExactOwnKeys(raw, BROADCAST_ERROR_UNRECOGNIZED_KEYS, "invalid_broadcast", "error");
      if (!isBoundedNonEmptyString(raw.rawCode, 128)) {
        return undefined;
      }
      return Object.freeze({ kind: "unrecognized_kernel_code", rawCode: raw.rawCode });
    default:
      return undefined;
  }
}

function moldBroadcastCheckpoint(raw) {
  if (raw === null) {
    return null;
  }
  assertExactOwnKeys(raw, BROADCAST_CHECKPOINT_KEYS, "invalid_broadcast", "checkpoint");
  if (
    raw.schemaVersion !== 1 ||
    raw.network !== MANIFEST_NETWORK ||
    typeof raw.checkpointId !== "string" ||
    !HEX_64_RE.test(raw.checkpointId) ||
    !isU64BigInt(raw.height) ||
    !isBoundedBase58Digest(raw.blockId) ||
    !isBoundedBase58Digest(raw.parent) ||
    raw.blockId === raw.parent ||
    !isU64BigInt(raw.timestamp) ||
    !isU64BigInt(raw.epochCounter) ||
    !isBoundedHexWork(raw.targetHex) ||
    !isBoundedHexWork(raw.accumulatedWorkHex)
  ) {
    return undefined;
  }
  let filterAnchor = null;
  if (raw.filterAnchor !== null) {
    assertExactOwnKeys(
      raw.filterAnchor,
      BROADCAST_FILTER_ANCHOR_KEYS,
      "invalid_broadcast",
      "checkpoint.filterAnchor"
    );
    if (
      !isU64BigInt(raw.filterAnchor.firstHeight) ||
      typeof raw.filterAnchor.filterHeader !== "string" ||
      !HEX_64_RE.test(raw.filterAnchor.filterHeader)
    ) {
      return undefined;
    }
    filterAnchor = Object.freeze({
      firstHeight: raw.filterAnchor.firstHeight,
      filterHeader: raw.filterAnchor.filterHeader,
    });
  }
  if (!isPlainObject(raw.proof) || typeof raw.proof.tag !== "string") {
    return undefined;
  }
  let proof;
  if (raw.proof.tag === "pinned") {
    assertExactOwnKeys(raw.proof, BROADCAST_PROOF_PINNED_KEYS, "invalid_broadcast", "checkpoint.proof");
    proof = Object.freeze({ tag: "pinned" });
  } else if (raw.proof.tag === "stark_v1") {
    assertExactOwnKeys(raw.proof, BROADCAST_PROOF_STARK_KEYS, "invalid_broadcast", "checkpoint.proof");
    if (
      !isNonNegSafeInt(raw.proof.byteLen) ||
      raw.proof.byteLen < 1 ||
      typeof raw.proof.digest !== "string" ||
      !HEX_64_RE.test(raw.proof.digest)
    ) {
      return undefined;
    }
    proof = Object.freeze({
      tag: "stark_v1",
      byteLen: raw.proof.byteLen,
      digest: raw.proof.digest,
    });
  } else {
    return undefined;
  }
  return Object.freeze({
    schemaVersion: 1,
    network: raw.network,
    checkpointId: raw.checkpointId,
    height: raw.height,
    blockId: raw.blockId,
    parent: raw.parent,
    timestamp: raw.timestamp,
    epochCounter: raw.epochCounter,
    targetHex: raw.targetHex,
    accumulatedWorkHex: raw.accumulatedWorkHex,
    filterAnchor,
    proof,
  });
}

function moldBroadcastTip(raw) {
  if (raw === null) {
    return null;
  }
  assertExactOwnKeys(raw, BROADCAST_TIP_KEYS, "invalid_broadcast", "tip");
  if (
    !isU64BigInt(raw.height) ||
    !isBoundedBase58Digest(raw.blockId) ||
    !isBoundedBase58Digest(raw.parent) ||
    !VALID_POW_KINDS.has(raw.powKind) ||
    !isU64BigInt(raw.timestamp) ||
    !isU64BigInt(raw.epochCounter) ||
    !isBoundedHexWork(raw.accumulatedWorkHex, { allowZero: true }) ||
    !isNonNegSafeInt(raw.verifiedHeaderCount) ||
    raw.verifiedHeaderCount < 1
  ) {
    return undefined;
  }
  return Object.freeze({
    height: raw.height,
    blockId: raw.blockId,
    parent: raw.parent,
    powKind: raw.powKind,
    timestamp: raw.timestamp,
    epochCounter: raw.epochCounter,
    accumulatedWorkHex: raw.accumulatedWorkHex,
    verifiedHeaderCount: raw.verifiedHeaderCount,
  });
}

function moldBroadcastBalanceEntry(raw) {
  assertExactOwnKeys(raw, BROADCAST_BALANCE_KEYS, "invalid_broadcast", "balance");
  if (
    !isBoundedBase58Digest(raw.firstName) ||
    !isU128BigInt(raw.totalReceived) ||
    !isU128BigInt(raw.exactSpent) ||
    !isU64BigInt(raw.ambiguousCount) ||
    !isU128BigInt(raw.ambiguousMaxSum) ||
    !Array.isArray(raw.ambiguousSpends) ||
    raw.ambiguousSpends.length > MAX_BROADCAST_LEDGER_ITEMS ||
    !isU64BigInt(raw.incompleteCoinbaseCount) ||
    !Array.isArray(raw.incompleteCoinbaseHeights) ||
    raw.incompleteCoinbaseHeights.length > MAX_BROADCAST_LEDGER_ITEMS ||
    !isPlainObject(raw.status) ||
    typeof raw.status.tag !== "string"
  ) {
    return undefined;
  }
  const ambiguousSpends = [];
  for (const s of raw.ambiguousSpends) {
    assertExactOwnKeys(s, BROADCAST_AMBIGUOUS_SPEND_KEYS, "invalid_broadcast", "ambiguousSpend");
    if (!isBoundedBase58Digest(s.txId) || !isU64BigInt(s.height) || !isU64BigInt(s.maxNicks)) {
      return undefined;
    }
    ambiguousSpends.push(Object.freeze({ txId: s.txId, height: s.height, maxNicks: s.maxNicks }));
  }
  const incompleteCoinbaseHeights = [];
  for (const h of raw.incompleteCoinbaseHeights) {
    if (!isU64BigInt(h)) {
      return undefined;
    }
    incompleteCoinbaseHeights.push(h);
  }
  let status;
  if (raw.status.tag === "exact") {
    assertExactOwnKeys(
      raw.status,
      BROADCAST_BALANCE_STATUS_EXACT_KEYS,
      "invalid_broadcast",
      "balance.status"
    );
    if (!isU128BigInt(raw.status.balanceNicks)) {
      return undefined;
    }
    status = Object.freeze({ tag: "exact", balanceNicks: raw.status.balanceNicks });
  } else if (raw.status.tag === "bounded") {
    assertExactOwnKeys(
      raw.status,
      BROADCAST_BALANCE_STATUS_BOUNDED_KEYS,
      "invalid_broadcast",
      "balance.status"
    );
    if (
      !isU128BigInt(raw.status.minNicks) ||
      (raw.status.maxNicks !== null && !isU128BigInt(raw.status.maxNicks))
    ) {
      return undefined;
    }
    status = Object.freeze({
      tag: "bounded",
      minNicks: raw.status.minNicks,
      maxNicks: raw.status.maxNicks,
    });
  } else if (raw.status.tag === "underflow") {
    assertExactOwnKeys(
      raw.status,
      BROADCAST_BALANCE_STATUS_UNDERFLOW_KEYS,
      "invalid_broadcast",
      "balance.status"
    );
    if (!isU128BigInt(raw.status.totalReceived) || !isU128BigInt(raw.status.exactSpent)) {
      return undefined;
    }
    status = Object.freeze({
      tag: "underflow",
      totalReceived: raw.status.totalReceived,
      exactSpent: raw.status.exactSpent,
    });
  } else {
    return undefined;
  }
  return Object.freeze({
    firstName: raw.firstName,
    totalReceived: raw.totalReceived,
    exactSpent: raw.exactSpent,
    ambiguousCount: raw.ambiguousCount,
    ambiguousMaxSum: raw.ambiguousMaxSum,
    ambiguousSpends: Object.freeze(ambiguousSpends),
    incompleteCoinbaseCount: raw.incompleteCoinbaseCount,
    incompleteCoinbaseHeights: Object.freeze(incompleteCoinbaseHeights),
    status,
  });
}

function moldBroadcastFilterStatus(raw) {
  if (raw === null) {
    return null;
  }
  assertExactOwnKeys(raw, BROADCAST_FILTER_STATUS_KEYS, "invalid_broadcast", "filterStatus");
  if (
    !VALID_FILTER_STATES.has(raw.state) ||
    !VALID_STORAGE_MODES.has(raw.storage) ||
    (raw.firstHeight !== null && !isU64BigInt(raw.firstHeight)) ||
    !isNonNegSafeInt(raw.headerBoundCount) ||
    !isNonNegSafeInt(raw.appliedBlockCount) ||
    !isNonNegSafeInt(raw.cachedEpochs) ||
    !isNonNegSafeInt(raw.downloadedEpochs) ||
    typeof raw.restoredFromOpfs !== "boolean" ||
    !Array.isArray(raw.watchlist) ||
    raw.watchlist.length > MAX_BROADCAST_WATCHLIST_LEN ||
    !Array.isArray(raw.balances) ||
    raw.balances.length > MAX_BROADCAST_WATCHLIST_LEN
  ) {
    return undefined;
  }
  const tipAllNull =
    raw.tipHeight === null && raw.tipBlockId === null && raw.tipFilterHeader === null;
  const tipNoneNull =
    isU64BigInt(raw.tipHeight) &&
    isBoundedBase58Digest(raw.tipBlockId) &&
    typeof raw.tipFilterHeader === "string" &&
    HEX_64_RE.test(raw.tipFilterHeader);
  if (!tipAllNull && !tipNoneNull) {
    return undefined;
  }
  const watchlist = [];
  for (const w of raw.watchlist) {
    if (!isValidWatchInput(w)) {
      return undefined;
    }
    watchlist.push(w);
  }
  const balances = [];
  for (const b of raw.balances) {
    const molded = moldBroadcastBalanceEntry(b);
    if (molded === undefined) {
      return undefined;
    }
    balances.push(molded);
  }
  const error = moldBroadcastError(raw.error);
  if (error === undefined) {
    return undefined;
  }
  return Object.freeze({
    state: raw.state,
    storage: raw.storage,
    firstHeight: raw.firstHeight,
    tipHeight: raw.tipHeight,
    tipBlockId: raw.tipBlockId,
    tipFilterHeader: raw.tipFilterHeader,
    headerBoundCount: raw.headerBoundCount,
    appliedBlockCount: raw.appliedBlockCount,
    cachedEpochs: raw.cachedEpochs,
    downloadedEpochs: raw.downloadedEpochs,
    restoredFromOpfs: raw.restoredFromOpfs,
    watchlist: Object.freeze(watchlist),
    balances: Object.freeze(balances),
    error,
  });
}

/**
 * Total fail-closed mold for follower `BroadcastChannel` status snapshots.
 * Reconstructs fresh frozen objects via `assertExactOwnKeys` and returns `null` on any violation.
 */
export function moldBroadcastStatusSnapshot(
  raw,
  expectedMirrorOrigin,
  expectCheckpoint,
  expectFilters
) {
  try {
    assertExactOwnKeys(raw, BROADCAST_STATUS_KEYS, "invalid_broadcast", "status");
    if (
      !VALID_SYNC_STATES.has(raw.state) ||
      !VALID_STORAGE_MODES.has(raw.storage) ||
      raw.mirrorOrigin !== expectedMirrorOrigin ||
      (raw.lastVerifyMs !== null && !isNonNegFiniteNumber(raw.lastVerifyMs)) ||
      (raw.lastCheckedAtMs !== null && !isNonNegFiniteNumber(raw.lastCheckedAtMs)) ||
      typeof raw.restoredFromOpfs !== "boolean"
    ) {
      return null;
    }
    if (!expectCheckpoint && raw.checkpoint !== null) {
      return null;
    }
    if (expectCheckpoint && raw.state === "verified" && raw.checkpoint === null) {
      return null;
    }
    const checkpoint = moldBroadcastCheckpoint(raw.checkpoint);
    if (checkpoint === undefined) {
      return null;
    }
    if (raw.state === "verified" && raw.tip === null) {
      return null;
    }
    const tip = moldBroadcastTip(raw.tip);
    if (tip === undefined) {
      return null;
    }
    let progress = null;
    if (raw.progress !== null) {
      assertExactOwnKeys(raw.progress, BROADCAST_PROGRESS_KEYS, "invalid_broadcast", "progress");
      if (
        !isNonNegSafeInt(raw.progress.completed) ||
        !isNonNegSafeInt(raw.progress.total) ||
        raw.progress.total < 1 ||
        raw.progress.completed > raw.progress.total
      ) {
        return null;
      }
      progress = Object.freeze({
        completed: raw.progress.completed,
        total: raw.progress.total,
      });
    }
    let blocks = null;
    if (raw.blocks !== null) {
      if (!Array.isArray(raw.blocks) || raw.blocks.length > MAX_BROADCAST_BLOCKS) {
        return null;
      }
      const moldedBlocks = [];
      for (const b of raw.blocks) {
        assertExactOwnKeys(b, BROADCAST_BLOCK_KEYS, "invalid_broadcast", "block");
        if (
          !isU64BigInt(b.height) ||
          !isBoundedBase58Digest(b.blockId) ||
          !VALID_POW_KINDS.has(b.powKind) ||
          !VALID_BLOCK_STATES.has(b.state)
        ) {
          return null;
        }
        moldedBlocks.push(
          Object.freeze({
            height: b.height,
            blockId: b.blockId,
            powKind: b.powKind,
            state: b.state,
          })
        );
      }
      blocks = Object.freeze(moldedBlocks);
    }
    const error = moldBroadcastError(raw.error);
    if (error === undefined) {
      return null;
    }
    if (!expectFilters && raw.filterStatus !== null) {
      return null;
    }
    const filterStatus = moldBroadcastFilterStatus(raw.filterStatus);
    if (filterStatus === undefined) {
      return null;
    }
    return Object.freeze({
      state: raw.state,
      storage: raw.storage,
      mirrorOrigin: raw.mirrorOrigin,
      checkpoint,
      tip,
      progress,
      blocks,
      lastVerifyMs: raw.lastVerifyMs,
      lastCheckedAtMs: raw.lastCheckedAtMs,
      restoredFromOpfs: raw.restoredFromOpfs,
      error,
      filterStatus,
    });
  } catch {
    return null;
  }
}
