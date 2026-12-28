// Strict `NKS1`-only OPFS adapter (`TC-05`, `TC-09`, `SEC-04`).
//
// Single OPFS write primitive (`createSyncAccessHandle`). When OPFS or `createSyncAccessHandle`
// is unavailable (e.g. private browsing or unsupported browser), degrades explicitly to
// `{ mode: "memory" }` surfaced honestly as `storage: "memory"` on every status snapshot.

import { PackMoldError } from "./packs.js";

const OPFS_DIR_NAME = "nocket-v1";
const OPFS_FILE_NAME = "state.nks1";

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
 * Create a `SyncAccessHandle`-backed `NKS1` store over a directory handle (exported for unit tests).
 */
export function createOpfsNks1Store(dirHandle, limits) {
  return Object.freeze({
    mode: "opfs",
    async load() {
      let fileHandle;
      try {
        fileHandle = await dirHandle.getFileHandle(OPFS_FILE_NAME, { create: false });
      } catch (err) {
        if (err && err.name === "NotFoundError") {
          return null;
        }
        throw err;
      }
      const handle = await fileHandle.createSyncAccessHandle();
      try {
        const size = handle.getSize();
        if (size === 0) {
          return null;
        }
        if (size > limits.maxSaveBytes) {
          throw new PackMoldError(
            "opfs_too_large",
            `OPFS NKS1 file size ${size} exceeds maxSaveBytes ${limits.maxSaveBytes}`
          );
        }
        const buf = new Uint8Array(size);
        const readBytes = handle.read(buf, { at: 0 });
        if (readBytes !== size) {
          throw new PackMoldError(
            "opfs_invalid_magic",
            `OPFS short read: got ${readBytes}, expected ${size}`
          );
        }
        return buf;
      } finally {
        handle.close();
      }
    },

    async save(bytes) {
      assertValidNks1Bytes(bytes, limits);
      const fileHandle = await dirHandle.getFileHandle(OPFS_FILE_NAME, { create: true });
      const handle = await fileHandle.createSyncAccessHandle();
      try {
        handle.truncate(0);
        const written = handle.write(bytes, { at: 0 });
        if (written !== bytes.byteLength) {
          throw new PackMoldError(
            "opfs_invalid_magic",
            `OPFS short write: wrote ${written}, expected ${bytes.byteLength}`
          );
        }
        handle.flush();
      } finally {
        handle.close();
      }
    },

    async clear() {
      try {
        await dirHandle.removeEntry(OPFS_FILE_NAME);
      } catch (err) {
        if (err && err.name === "NotFoundError") {
          return;
        }
        throw err;
      }
    },
  });
}

/**
 * Open OPFS `nocket-v1/state.nks1` using `createSyncAccessHandle` only, or degrade explicitly
 * to `{ mode: "memory" }` when OPFS or `createSyncAccessHandle` is unavailable (`TC-05`).
 */
export async function openNks1Store(limits, storageApi = globalThis.navigator?.storage) {
  if (!storageApi || typeof storageApi.getDirectory !== "function") {
    return createMemoryNks1Store(limits);
  }
  try {
    const root = await storageApi.getDirectory();
    const dir = await root.getDirectoryHandle(OPFS_DIR_NAME, { create: true });
    // Probe `createSyncAccessHandle` support upfront so `storage: "opfs"` guarantees one write path.
    const probeHandle = await dir.getFileHandle(OPFS_FILE_NAME, { create: true });
    if (typeof probeHandle.createSyncAccessHandle !== "function") {
      return createMemoryNks1Store(limits);
    }
    const syncHandle = await probeHandle.createSyncAccessHandle();
    const initialSize = syncHandle.getSize();
    syncHandle.close();
    if (initialSize === 0) {
      try {
        await dir.removeEntry(OPFS_FILE_NAME);
      } catch {
        // Ignore cleanup failure on empty probe file.
      }
    }
    return createOpfsNks1Store(dir, limits);
  } catch {
    return createMemoryNks1Store(limits);
  }
}
