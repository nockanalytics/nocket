// Main-thread Nocket browser controller with Web Locks multi-tab leader election and
// `BroadcastChannel` status fanout / command forwarding.

import { parseMirrorOrigin, parsePollConfig, parseSameOriginWorkerUrl } from "./packs.js";

const VALID_FOLLOWER_CMDS = new Set(["sync_now", "pause", "resume", "reset"]);

function initialClientStatus(mirrorOrigin, role) {
  return Object.freeze({
    state: "idle",
    role,
    storage: "memory",
    mirrorOrigin,
    tip: null,
    progress: null,
    blocks: null,
    lastVerifyMs: null,
    lastCheckedAtMs: null,
    restoredFromOpfs: false,
    error: null,
  });
}

/**
 * Create a main-thread Nocket lite-verifier controller.
 * Validates `mirrorOrigin`, same-origin `workerUrl` (blocking `blob:`/`data:`), and closed `poll`
 * upfront before spawning any Worker.
 *
 * @param {{
 *   workerUrl: string,
 *   mirrorOrigin: string,
 *   poll: { kind: "off" } | { kind: "interval", ms: number },
 *   channelName?: string,
 *   lockName?: string,
 * }} options
 */
export function createNocketClient(options) {
  if (!options || typeof options !== "object") {
    throw new Error("createNocketClient requires an options object");
  }
  const baseHref = globalThis.location?.href;
  if (typeof baseHref !== "string") {
    throw new Error("createNocketClient requires a browser location");
  }
  const mirrorOrigin = parseMirrorOrigin(options.mirrorOrigin);
  const workerUrl = parseSameOriginWorkerUrl(options.workerUrl, baseHref);
  const poll = parsePollConfig(options.poll);
  const lockName =
    typeof options.lockName === "string" && options.lockName.length > 0
      ? options.lockName
      : `nocket:leader:v1:${mirrorOrigin}`;
  const channelName =
    typeof options.channelName === "string" && options.channelName.length > 0
      ? options.channelName
      : `nocket:status:v1:${mirrorOrigin}`;

  const listeners = new Set();
  let started = false;
  let destroyed = false;
  let role = "follower";
  /** @type {Worker | null} */
  let worker = null;
  /** @type {BroadcastChannel | null} */
  let channel = null;
  /** @type {AbortController | null} */
  let lockAbort = null;
  /** @type {(() => void) | null} */
  let releaseLock = null;
  let lastWorkerStatus = null;
  let currentStatus = initialClientStatus(mirrorOrigin, "follower");

  function emit(status) {
    currentStatus = status;
    for (const listener of listeners) {
      try {
        listener(status);
      } catch {
        // Never let a subscriber exception break status fanout.
      }
    }
  }

  function composeStatus(workerStatus, nextRole) {
    return Object.freeze({
      ...workerStatus,
      role: nextRole,
    });
  }

  function broadcast(payload) {
    if (channel !== null) {
      try {
        channel.postMessage(payload);
      } catch {
        // Ignore closed channel during teardown.
      }
    }
  }

  function postToWorker(cmd) {
    if (worker !== null) {
      worker.postMessage(cmd);
    }
  }

  function sendCommand(cmdType) {
    if (!started || destroyed) {
      return;
    }
    if (role === "leader" && worker !== null) {
      postToWorker({ type: cmdType });
      return;
    }
    broadcast({ kind: "cmd", mirrorOrigin, cmd: cmdType });
  }

  function spawnLeaderWorker() {
    if (destroyed || worker !== null) {
      return;
    }
    role = "leader";
    worker = new Worker(workerUrl, { type: "module" });
    worker.addEventListener("message", (event) => {
      if (destroyed) {
        return;
      }
      const msg = event.data;
      if (!msg || typeof msg !== "object" || msg.kind !== "status" || !msg.status) {
        return;
      }
      lastWorkerStatus = msg.status;
      const composed = composeStatus(msg.status, "leader");
      emit(composed);
      broadcast({ kind: "status", mirrorOrigin, snapshot: msg.status });
    });
    worker.addEventListener("error", (err) => {
      if (destroyed) {
        return;
      }
      const failedWorkerStatus = Object.freeze({
        state: "error",
        storage: currentStatus.storage,
        mirrorOrigin,
        tip: currentStatus.tip,
        progress: null,
        blocks: null,
        lastVerifyMs: currentStatus.lastVerifyMs,
        lastCheckedAtMs: Date.now(),
        restoredFromOpfs: currentStatus.restoredFromOpfs,
        error: Object.freeze({
          kind: "vane",
          code: "wasm_init_failed",
          detail: err?.message || "worker crashed",
        }),
      });
      lastWorkerStatus = failedWorkerStatus;
      emit(composeStatus(failedWorkerStatus, "leader"));
      broadcast({ kind: "status", mirrorOrigin, snapshot: failedWorkerStatus });
    });
    postToWorker({ type: "start", mirrorOrigin, poll });
  }

  function setupBroadcastChannel() {
    if (typeof BroadcastChannel !== "function") {
      return;
    }
    channel = new BroadcastChannel(channelName);
    channel.addEventListener("message", (event) => {
      if (destroyed) {
        return;
      }
      const msg = event.data;
      if (!msg || typeof msg !== "object" || msg.mirrorOrigin !== mirrorOrigin) {
        return;
      }
      if (msg.kind === "hello" && role === "leader") {
        if (lastWorkerStatus !== null) {
          broadcast({ kind: "status", mirrorOrigin, snapshot: lastWorkerStatus });
        }
        return;
      }
      if (msg.kind === "cmd" && role === "leader") {
        if (typeof msg.cmd === "string" && VALID_FOLLOWER_CMDS.has(msg.cmd)) {
          postToWorker({ type: msg.cmd });
        }
        return;
      }
      if (msg.kind === "status" && role === "follower") {
        if (msg.snapshot && typeof msg.snapshot === "object" && msg.snapshot.mirrorOrigin === mirrorOrigin) {
          emit(composeStatus(msg.snapshot, "follower"));
        }
      }
    });
  }

  function start() {
    if (started || destroyed) {
      return;
    }
    started = true;
    setupBroadcastChannel();

    const hasLocks =
      typeof navigator !== "undefined" &&
      navigator.locks &&
      typeof navigator.locks.request === "function";

    if (!hasLocks || channel === null) {
      spawnLeaderWorker();
      return;
    }

    // Request latest snapshot immediately in case another tab is already leader.
    broadcast({ kind: "hello", mirrorOrigin });

    lockAbort = new AbortController();
    navigator.locks
      .request(lockName, { mode: "exclusive", signal: lockAbort.signal }, () => {
        if (destroyed) {
          return Promise.resolve();
        }
        spawnLeaderWorker();
        return new Promise((resolve) => {
          releaseLock = resolve;
        });
      })
      .catch(() => {
        // AbortError on destroy is expected; ignore.
      });
  }

  function destroy() {
    if (destroyed) {
      return;
    }
    destroyed = true;
    if (lockAbort !== null) {
      lockAbort.abort();
      lockAbort = null;
    }
    if (worker !== null) {
      try {
        worker.postMessage({ type: "shutdown" });
        worker.terminate();
      } catch {
        // Best-effort teardown.
      }
      worker = null;
    }
    if (releaseLock !== null) {
      releaseLock();
      releaseLock = null;
    }
    if (channel !== null) {
      try {
        channel.close();
      } catch {
        // Ignore.
      }
      channel = null;
    }
    listeners.clear();
  }

  return Object.freeze({
    start,
    syncNow: () => sendCommand("sync_now"),
    pause: () => sendCommand("pause"),
    resume: () => sendCommand("resume"),
    reset: () => sendCommand("reset"),
    getStatus: () => currentStatus,
    subscribe(listener) {
      listeners.add(listener);
      listener(currentStatus);
      return () => {
        listeners.delete(listener);
      };
    },
    destroy,
  });
}
