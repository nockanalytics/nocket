// Strict `NKS1`-only OPFS adapter (`TC-05`, `TC-09`, `SEC-04`).
//
// Single OPFS write primitive (`createSyncAccessHandle`). When OPFS or `createSyncAccessHandle`
// is unavailable (e.g. private browsing or unsupported browser), degrades explicitly to
// `{ mode: "memory" }` surfaced honestly as `storage: "memory"` on every status snapshot.

import { filterCacheKey, isValidWatchInput, MAX_WATCH_INPUT_LEN } from "./filters.js";
import { bytesToHex, HEX_64_RE, MAX_U64, PackMoldError, sha256Hex } from "./packs.js";

export const MAX_STORAGE_SCOPE_LEN = 4096;

const OPFS_DIR_NAME = "nocket-v1";
const OPFS_FILE_NAME = "state.nks1";
const OPFS_FILTERS_DIR_NAME = "filters";
const OPFS_WATCHLIST_FILE_NAME = "watchlist.json";
const MAX_MEMORY_FILTER_CACHE_BYTES = 32 * 1024 * 1024;
const NKA1_MAGIC = new Uint8Array([0x4e, 0x4b, 0x41, 0x31]); // "NKA1"
const NKA1_HEADER_BYTES = 44; // 4B magic + 8B big-endian u64 gen + 32B SHA-256

/**
 * Single-owner validator for optional OPFS `storageScope` keys (`null | undefined | trimmed <= 4096`).
 */
export function parseStorageScope(scopeKey) {
  if (scopeKey === null || scopeKey === undefined) {
    return null;
  }
  if (
    typeof scopeKey !== "string" ||
    scopeKey.length === 0 ||
    scopeKey.length > MAX_STORAGE_SCOPE_LEN ||
    scopeKey.trim() !== scopeKey
  ) {
    throw new PackMoldError(
      "invalid_storage_scope",
      `OPFS storageScope must be a trimmed non-empty string <= ${MAX_STORAGE_SCOPE_LEN} chars`
    );
  }
  return scopeKey;
}

async function resolveScopeDirName(scopeKey) {
  const checked = parseStorageScope(scopeKey);
  if (checked === null) {
    return null;
  }
  const hex = await sha256Hex(new TextEncoder().encode(checked));
  return `scope-${hex.slice(0, 32)}`;
}

let probeSeq = 0;

function uniqueProbeName() {
  if (globalThis.crypto && typeof globalThis.crypto.getRandomValues === "function") {
    const rnd = new Uint8Array(8);
    globalThis.crypto.getRandomValues(rnd);
    return `.probe-${bytesToHex(rnd)}`;
  }
  probeSeq += 1;
  return `.probe-${Date.now().toString(16)}-${probeSeq.toString(16)}`;
}

async function openScopedOpfsDir(storageApi, scopeDirName, subDirName = null) {
  const root = await storageApi.getDirectory();
  const baseDir = await root.getDirectoryHandle(OPFS_DIR_NAME, { create: true });
  const scopedDir =
    scopeDirName !== null
      ? await baseDir.getDirectoryHandle(scopeDirName, { create: true })
      : baseDir;
  const dir =
    subDirName !== null
      ? await scopedDir.getDirectoryHandle(subDirName, { create: true })
      : scopedDir;

  // Probe `createSyncAccessHandle` using a unique per-call filename so concurrent opens never
  // collide on an exclusive OPFS file lock and silently downgrade to memory mode.
  const probeName = uniqueProbeName();
  const probeHandle = await dir.getFileHandle(probeName, { create: true });
  if (typeof probeHandle.createSyncAccessHandle !== "function") {
    try {
      await dir.removeEntry(probeName);
    } catch {
      // Ignore cleanup failure.
    }
    return null;
  }
  const syncHandle = await probeHandle.createSyncAccessHandle();
  try {
    // Handle opened successfully; single write primitive confirmed.
  } finally {
    syncHandle.close();
  }
  try {
    await dir.removeEntry(probeName);
  } catch {
    // Ignore probe cleanup failure.
  }
  return dir;
}

async function readOpfsFileRaw(dirHandle, fileName, maxAllowed) {
  let fileHandle;
  try {
    fileHandle = await dirHandle.getFileHandle(fileName, { create: false });
  } catch (err) {
    if (err && err.name === "NotFoundError") {
      return { status: "missing" };
    }
    throw err;
  }
  const handle = await fileHandle.createSyncAccessHandle();
  try {
    const size = handle.getSize();
    if (size === 0) {
      return { status: "empty" };
    }
    if (size > maxAllowed) {
      return { status: "too_large", size };
    }
    const buf = new Uint8Array(size);
    const readBytes = handle.read(buf, { at: 0 });
    if (readBytes !== size) {
      return { status: "short_read", readBytes, size };
    }
    return { status: "ok", bytes: buf };
  } finally {
    handle.close();
  }
}

function hexToBytes32(hex) {
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

async function encodeNka1Frame(gen, payload) {
  const digestHex = await sha256Hex(payload);
  const frame = new Uint8Array(NKA1_HEADER_BYTES + payload.byteLength);
  frame.set(NKA1_MAGIC, 0);
  const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
  view.setBigUint64(4, gen, false);
  frame.set(hexToBytes32(digestHex), 12);
  frame.set(payload, NKA1_HEADER_BYTES);
  return frame;
}

async function parseNka1Frame(bytes, limits) {
  if (
    bytes.byteLength < NKA1_HEADER_BYTES + 4 ||
    bytes.byteLength > NKA1_HEADER_BYTES + limits.maxSaveBytes
  ) {
    return null;
  }
  for (let i = 0; i < 4; i += 1) {
    if (bytes[i] !== NKA1_MAGIC[i]) {
      return null;
    }
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const gen = view.getBigUint64(4, false);
  if (gen < 1n) {
    return null;
  }
  const payload = bytes.subarray(NKA1_HEADER_BYTES);
  const nks1Magic = limits.nks1MagicBytes;
  for (let i = 0; i < 4; i += 1) {
    if (payload[i] !== nks1Magic[i]) {
      return null;
    }
  }
  const expectedHex = bytesToHex(bytes.subarray(12, NKA1_HEADER_BYTES));
  const actualHex = await sha256Hex(payload);
  if (actualHex !== expectedHex) {
    return null;
  }
  return { gen, payload: new Uint8Array(payload) };
}

function resolveNks1FileName(checkpointId) {
  if (checkpointId === null || checkpointId === undefined) {
    return OPFS_FILE_NAME;
  }
  if (typeof checkpointId !== "string" || !HEX_64_RE.test(checkpointId)) {
    throw new PackMoldError(
      "invalid_checkpoint",
      "OPFS checkpointId must be a 64-character lowercase hex string"
    );
  }
  return `state-${checkpointId}.nks1`;
}

function assertValidNks1Bytes(bytes, limits) {
  if (!(bytes instanceof Uint8Array)) {
    throw new PackMoldError("opfs_invalid_magic", "NKS1 save payload must be a Uint8Array");
  }
  if (bytes.byteLength < 4 || bytes.byteLength > limits.maxSaveBytes) {
    throw new PackMoldError(
      bytes.byteLength > limits.maxSaveBytes ? "opfs_too_large" : "opfs_invalid_magic",
      `NKS1 save payload byteLength out of range (${bytes.byteLength})`
    );
  }
  const magic = limits.nks1MagicBytes;
  for (let i = 0; i < 4; i += 1) {
    if (bytes[i] !== magic[i]) {
      throw new PackMoldError("opfs_invalid_magic", "refusing to persist non-NKS1 bytes");
    }
  }
}

/**
 * Explicit in-memory fallback store enforcing the exact same `NKS1` magic and size invariants.
 */
export function createMemoryNks1Store(limits) {
  /** @type {Uint8Array | null} */
  let saved = null;
  return Object.freeze({
    mode: "memory",
    async load() {
      return saved === null ? null : new Uint8Array(saved);
    },
    async save(bytes) {
      assertValidNks1Bytes(bytes, limits);
      saved = new Uint8Array(bytes);
    },
    async clear() {
      saved = null;
    },
  });
}

/**
 * Create a dual-slot atomic `NKA1`-framed `SyncAccessHandle`-backed `NKS1` store over a directory
 * handle (exported for unit tests).
 */
export function createOpfsNks1Store(dirHandle, limits, checkpointId = null) {
  const baseName = resolveNks1FileName(checkpointId);
  const slotNames = { a: `${baseName}.a`, b: `${baseName}.b` };
  const maxFrameBytes = NKA1_HEADER_BYTES + limits.maxSaveBytes;

  let loaded = false;
  /** @type {"a" | "b" | null} */
  let activeSlot = null;
  let lastGen = 0n;

  async function inspectSlots() {
    let sawAnyFile = false;
    let sawOversized = false;
    /** @type {"a" | "b" | null} */
    let bestSlot = null;
    let bestGen = 0n;
    /** @type {Uint8Array | null} */
    let bestPayload = null;

    for (const slot of /** @type {const} */ (["a", "b"])) {
      const raw = await readOpfsFileRaw(dirHandle, slotNames[slot], maxFrameBytes);
      if (raw.status === "missing") {
        continue;
      }
      sawAnyFile = true;
      if (raw.status === "too_large") {
        sawOversized = true;
        continue;
      }
      if (raw.status !== "ok") {
        continue;
      }
      const parsed = await parseNka1Frame(raw.bytes, limits);
      if (parsed !== null && parsed.gen > bestGen) {
        bestSlot = slot;
        bestGen = parsed.gen;
        bestPayload = parsed.payload;
      }
    }

    if (bestSlot !== null && bestPayload !== null) {
      return { kind: "slot", slot: bestSlot, gen: bestGen, payload: bestPayload };
    }

    // Read-only legacy fallback (`state.nks1` / `state-<cp>.nks1`) for seamless one-way upgrade.
    const legacy = await readOpfsFileRaw(dirHandle, baseName, limits.maxSaveBytes);
    if (legacy.status === "too_large") {
      sawAnyFile = true;
      sawOversized = true;
    } else if (legacy.status === "ok") {
      sawAnyFile = true;
      try {
        assertValidNks1Bytes(legacy.bytes, limits);
        return { kind: "legacy", payload: legacy.bytes };
      } catch {
        // Fall through to corrupt handling.
      }
    } else if (legacy.status === "short_read") {
      sawAnyFile = true;
    }

    if (!sawAnyFile) {
      return { kind: "empty" };
    }
    if (sawOversized) {
      return { kind: "too_large" };
    }
    return { kind: "corrupt" };
  }

  return Object.freeze({
    mode: "opfs",
    async load() {
      const res = await inspectSlots();
      loaded = true;
      if (res.kind === "slot") {
        activeSlot = res.slot;
        lastGen = res.gen;
        return res.payload;
      }
      if (res.kind === "legacy") {
        activeSlot = null;
        lastGen = 0n;
        return res.payload;
      }
      if (res.kind === "empty") {
        activeSlot = null;
        lastGen = 0n;
        return null;
      }
      if (res.kind === "too_large") {
        throw new PackMoldError(
          "opfs_too_large",
          `OPFS NKS1 state exceeds maxSaveBytes ${limits.maxSaveBytes}`
        );
      }
      throw new PackMoldError(
        "opfs_corrupt",
        "persisted OPFS state failed NKA1 integrity verification"
      );
    },

    async save(bytes) {
      assertValidNks1Bytes(bytes, limits);
      if (!loaded) {
        const res = await inspectSlots();
        if (res.kind === "slot") {
          activeSlot = res.slot;
          lastGen = res.gen;
        } else {
          activeSlot = null;
          lastGen = 0n;
        }
        loaded = true;
      }
      if (lastGen === MAX_U64) {
        throw new PackMoldError("opfs_corrupt", "OPFS NKA1 generation counter exhausted");
      }
      const nextGen = lastGen + 1n;
      const nextSlot = activeSlot === "a" ? "b" : "a";
      const frame = await encodeNka1Frame(nextGen, bytes);
      await writeOpfsFile(dirHandle, slotNames[nextSlot], frame);
      activeSlot = nextSlot;
      lastGen = nextGen;
      loaded = true;
      try {
        await dirHandle.removeEntry(baseName);
      } catch {
        // Best-effort cleanup of migrated legacy file.
      }
    },

    async clear() {
      let firstErr = null;
      for (const name of [slotNames.a, slotNames.b, baseName]) {
        try {
          await dirHandle.removeEntry(name);
        } catch (err) {
          if (err && err.name === "NotFoundError") {
            continue;
          }
          if (firstErr === null) {
            firstErr = err;
          }
        }
      }
      activeSlot = null;
      lastGen = 0n;
      loaded = true;
      if (firstErr !== null) {
        throw firstErr;
      }
    },
  });
}

/**
 * Open OPFS `nocket-v1/[scope-<hash>/]state.nks1.{a,b}` (or `state-<checkpointId>.nks1.{a,b}`
 * when pinned) using `createSyncAccessHandle` only, or degrade explicitly to `{ mode: "memory" }`
 * when OPFS or `createSyncAccessHandle` is unavailable (`TC-05`, `SEC-03`).
 */
export async function openNks1Store(
  limits,
  storageApi = globalThis.navigator?.storage,
  checkpointId = null,
  scopeKey = null
) {
  resolveNks1FileName(checkpointId);
  const scopeDirName = await resolveScopeDirName(scopeKey);
  if (!storageApi || typeof storageApi.getDirectory !== "function") {
    return createMemoryNks1Store(limits);
  }
  try {
    const dir = await openScopedOpfsDir(storageApi, scopeDirName);
    return dir !== null ? createOpfsNks1Store(dir, limits, checkpointId) : createMemoryNks1Store(limits);
  } catch {
    return createMemoryNks1Store(limits);
  }
}

function maxWatchlistJsonBytes(limits) {
  return limits.maxWatchlistLen * (MAX_WATCH_INPUT_LEN + 4) + 64;
}

function parseWatchlistJsonBytes(bytes, limits) {
  const maxBytes = maxWatchlistJsonBytes(limits);
  if (bytes.byteLength === 0 || bytes.byteLength > maxBytes) {
    throw new PackMoldError("corrupt_watchlist", "watchlist.json byte length out of bounds");
  }
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new PackMoldError("corrupt_watchlist", "watchlist.json is not valid UTF-8");
  }
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new PackMoldError("corrupt_watchlist", "watchlist.json is not valid JSON");
  }
  if (!Array.isArray(parsed) || parsed.length > limits.maxWatchlistLen) {
    throw new PackMoldError("corrupt_watchlist", "watchlist.json must be a bounded string array");
  }
  const out = [];
  for (const item of parsed) {
    if (!isValidWatchInput(item)) {
      throw new PackMoldError("corrupt_watchlist", "watchlist.json contains malformed entry");
    }
    out.push(item);
  }
  return Object.freeze(out);
}

function encodeWatchlistJsonBytes(entries, limits) {
  if (!Array.isArray(entries) || entries.length > limits.maxWatchlistLen) {
    throw new PackMoldError("corrupt_watchlist", "watchlist entries exceed maxWatchlistLen");
  }
  for (const item of entries) {
    if (!isValidWatchInput(item)) {
      throw new PackMoldError("corrupt_watchlist", "refusing to persist malformed watchlist entry");
    }
  }
  const bytes = new TextEncoder().encode(JSON.stringify(entries));
  if (bytes.byteLength > maxWatchlistJsonBytes(limits)) {
    throw new PackMoldError("corrupt_watchlist", "serialized watchlist exceeds size cap");
  }
  return bytes;
}

/**
 * Bounded in-memory filter cache & watchlist store (32 MiB FIFO eviction ceiling) used when OPFS
 * or `createSyncAccessHandle` is unavailable.
 */
export function createMemoryFilterCacheStore(limits, maxCacheBytes = MAX_MEMORY_FILTER_CACHE_BYTES) {
  /** @type {Map<string, Uint8Array>} */
  const objects = new Map();
  let totalBytes = 0;
  /** @type {Uint8Array | null} */
  let watchlistBytes = null;

  return Object.freeze({
    mode: "memory",
    async loadObject(parsedPath, maxBytes) {
      const key = filterCacheKey(parsedPath);
      const hit = objects.get(key);
      if (hit === undefined) {
        return null;
      }
      if (hit.byteLength > maxBytes) {
        objects.delete(key);
        totalBytes -= hit.byteLength;
        return null;
      }
      return new Uint8Array(hit);
    },
    async saveObject(parsedPath, bytes, maxBytes) {
      const key = filterCacheKey(parsedPath);
      if (!(bytes instanceof Uint8Array) || bytes.byteLength === 0 || bytes.byteLength > maxBytes) {
        throw new PackMoldError("opfs_too_large", "filter object byte length out of range");
      }
      if (bytes.byteLength > maxCacheBytes) {
        return;
      }
      const existing = objects.get(key);
      if (existing !== undefined) {
        totalBytes -= existing.byteLength;
        objects.delete(key);
      }
      while (totalBytes + bytes.byteLength > maxCacheBytes && objects.size > 0) {
        const oldestKey = objects.keys().next().value;
        const oldest = objects.get(oldestKey);
        objects.delete(oldestKey);
        if (oldest !== undefined) {
          totalBytes -= oldest.byteLength;
        }
      }
      const copy = new Uint8Array(bytes);
      objects.set(key, copy);
      totalBytes += copy.byteLength;
    },
    async deleteObject(parsedPath) {
      const key = filterCacheKey(parsedPath);
      const existing = objects.get(key);
      if (existing !== undefined) {
        totalBytes -= existing.byteLength;
        objects.delete(key);
      }
    },
    async loadWatchlist() {
      if (watchlistBytes === null) {
        return null;
      }
      return parseWatchlistJsonBytes(watchlistBytes, limits);
    },
    async saveWatchlist(entries) {
      watchlistBytes = encodeWatchlistJsonBytes(entries, limits);
    },
    async clear() {
      objects.clear();
      totalBytes = 0;
      watchlistBytes = null;
    },
  });
}

async function readOpfsFile(dirHandle, fileName, maxBytes, tooLargeCode) {
  const raw = await readOpfsFileRaw(dirHandle, fileName, maxBytes);
  if (raw.status === "missing") {
    return null;
  }
  if (raw.status === "empty") {
    return new Uint8Array(0);
  }
  if (raw.status === "too_large") {
    throw new PackMoldError(tooLargeCode, `OPFS file size ${raw.size} exceeds limit ${maxBytes}`);
  }
  if (raw.status === "short_read") {
    throw new PackMoldError(
      tooLargeCode,
      `OPFS short read: got ${raw.readBytes}, expected ${raw.size}`
    );
  }
  return raw.bytes;
}

async function writeOpfsFile(dirHandle, fileName, bytes) {
  const fileHandle = await dirHandle.getFileHandle(fileName, { create: true });
  const handle = await fileHandle.createSyncAccessHandle();
  try {
    handle.truncate(0);
    const written = handle.write(bytes, { at: 0 });
    if (written !== bytes.byteLength) {
      throw new PackMoldError(
        "opfs_write_failed",
        `OPFS short write: wrote ${written}, expected ${bytes.byteLength}`
      );
    }
    handle.flush();
  } catch (err) {
    try {
      handle.close();
    } catch {
      // Ignore close error during cleanup.
    }
    try {
      await dirHandle.removeEntry(fileName);
    } catch {
      // Best-effort cleanup of partially written file.
    }
    throw err;
  }
  handle.close();
}

/**
 * Create a `SyncAccessHandle`-backed immutable filter object & watchlist store over an OPFS dir.
 */
export function createOpfsFilterCacheStore(dirHandle, limits) {
  return Object.freeze({
    mode: "opfs",
    async loadObject(parsedPath, maxBytes) {
      const key = filterCacheKey(parsedPath);
      const buf = await readOpfsFile(dirHandle, key, maxBytes, "opfs_too_large");
      if (buf === null || buf.byteLength === 0) {
        return null;
      }
      return buf;
    },
    async saveObject(parsedPath, bytes, maxBytes) {
      const key = filterCacheKey(parsedPath);
      if (!(bytes instanceof Uint8Array) || bytes.byteLength === 0 || bytes.byteLength > maxBytes) {
        throw new PackMoldError("opfs_too_large", "filter object byte length out of range");
      }
      await writeOpfsFile(dirHandle, key, bytes);
    },
    async deleteObject(parsedPath) {
      const key = filterCacheKey(parsedPath);
      try {
        await dirHandle.removeEntry(key);
      } catch (err) {
        if (err && err.name === "NotFoundError") {
          return;
        }
        throw err;
      }
    },
    async loadWatchlist() {
      const buf = await readOpfsFile(
        dirHandle,
        OPFS_WATCHLIST_FILE_NAME,
        maxWatchlistJsonBytes(limits),
        "corrupt_watchlist"
      );
      if (buf === null) {
        return null;
      }
      return parseWatchlistJsonBytes(buf, limits);
    },
    async saveWatchlist(entries) {
      const bytes = encodeWatchlistJsonBytes(entries, limits);
      await writeOpfsFile(dirHandle, OPFS_WATCHLIST_FILE_NAME, bytes);
    },
    async clear() {
      if (typeof dirHandle.keys === "function") {
        const names = [];
        for await (const name of dirHandle.keys()) {
          names.push(name);
        }
        for (const name of names) {
          try {
            await dirHandle.removeEntry(name);
          } catch {
            // Best-effort clear.
          }
        }
      } else {
        try {
          await dirHandle.removeEntry(OPFS_WATCHLIST_FILE_NAME);
        } catch {
          // Ignore if absent.
        }
      }
    },
  });
}

/**
 * Open OPFS `nocket-v1/[scope-<hash>/]filters/` using `createSyncAccessHandle`, or degrade
 * explicitly to bounded `{ mode: "memory" }` when unavailable.
 */
export async function openFilterCacheStore(
  limits,
  storageApi = globalThis.navigator?.storage,
  scopeKey = null
) {
  const scopeDirName = await resolveScopeDirName(scopeKey);
  if (!storageApi || typeof storageApi.getDirectory !== "function") {
    return createMemoryFilterCacheStore(limits);
  }
  try {
    const dir = await openScopedOpfsDir(storageApi, scopeDirName, OPFS_FILTERS_DIR_NAME);
    return dir !== null ? createOpfsFilterCacheStore(dir, limits) : createMemoryFilterCacheStore(limits);
  } catch {
    return createMemoryFilterCacheStore(limits);
  }
}
