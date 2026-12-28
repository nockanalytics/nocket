// Zero-dependency real headless Chrome/Chromium E2E test over Chrome DevTools Protocol (CDP).
//
// Exercises all 7 browser scenarios under strict production-equivalent CSP:
//   default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self';
//   connect-src 'self' http://127.0.0.1:<mirrorPort>; object-src 'none'; base-uri 'self'
//
// Usage:
//   node packages/nocket-web/tests/chromium_e2e.mjs <bundle_dir> <packs_dir> [chrome_bin]

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";

const bundleDir = process.argv[2];
const packsDir = process.argv[3];
const explicitChrome = process.argv[4] || process.env.CHROME_BIN || "";

if (!bundleDir || !packsDir) {
  console.error(
    "usage: node packages/nocket-web/tests/chromium_e2e.mjs <bundle_dir> <packs_dir> [chrome_bin]"
  );
  process.exit(2);
}

function findChromeBinary() {
  const candidates = [
    explicitChrome,
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
  ].filter(Boolean);
  for (const bin of candidates) {
    if (existsSync(bin)) {
      return bin;
    }
  }
  throw new Error(`No Chrome/Chromium binary found (checked: ${candidates.join(", ")})`);
}

function sha256(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function makePackInfo(buf) {
  const digest = sha256(buf);
  return { bytes: buf, byteLen: buf.byteLength, sha256: digest, prefix: digest.slice(0, 16) };
}

const PACK_V3 = makePackInfo(readFileSync(path.resolve(packsDir, "pack_v3.npk1")));
const PACK_291 = makePackInfo(readFileSync(path.resolve(packsDir, "pack_291.npk1")));
const PACK_292 = makePackInfo(readFileSync(path.resolve(packsDir, "pack_292.npk1")));
const PACK_3 = makePackInfo(readFileSync(path.resolve(packsDir, "pack3.npk1")));
const PACK_TAMPER = makePackInfo(readFileSync(path.resolve(packsDir, "pack_v5_stark_tamper.npk1")));

const FIXTURE_IDS = JSON.parse(readFileSync(path.resolve(packsDir, "fixture_ids.json"), "utf8"));
const ID_147499 = FIXTURE_IDS["147499"];
const ID_206291 = FIXTURE_IDS["206291"];
const ID_206292 = FIXTURE_IDS["206292"];
const ID_206293 = FIXTURE_IDS["206293"];

// Build a minimal CDP client using Node 24's built-in WebSocket.
class CdpClient {
  constructor(wsUrl) {
    this.wsUrl = wsUrl;
    this.nextId = 1;
    this.pending = new Map();
    this.ws = null;
  }

  async connect() {
    this.ws = new WebSocket(this.wsUrl);
    await new Promise((resolve, reject) => {
      this.ws.addEventListener("open", resolve, { once: true });
      this.ws.addEventListener("error", reject, { once: true });
    });
    this.ws.addEventListener("message", (event) => {
      const msg = JSON.parse(String(event.data));
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) {
          reject(new Error(`CDP ${msg.error.code}: ${msg.error.message}`));
        } else {
          resolve(msg.result);
        }
      }
    });
  }

  send(method, params = {}, sessionId = undefined) {
    const id = this.nextId++;
    const payload = sessionId ? { id, method, params, sessionId } : { id, method, params };
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify(payload));
    });
  }

  close() {
    if (this.ws) {
      this.ws.close();
    }
  }
}

async function launchChrome(chromeBin, userDataDir) {
  const args = [
    "--headless=new",
    "--no-sandbox",
    "--disable-gpu",
    "--disable-dev-shm-usage",
    "--disable-extensions",
    "--no-first-run",
    "--no-default-browser-check",
    "--remote-debugging-port=0",
    `--user-data-dir=${userDataDir}`,
    "about:blank",
  ];
  const proc = spawn(chromeBin, args, {
    stdio: ["ignore", "pipe", "pipe"],
    detached: process.platform !== "win32",
  });
  const wsUrl = await new Promise((resolve, reject) => {
    let stderr = "";
    const timer = setTimeout(() => {
      reject(new Error(`Timed out waiting for Chrome DevTools WS URL. stderr:\n${stderr}`));
    }, 20_000);
    proc.stderr.on("data", (chunk) => {
      stderr += chunk.toString("utf8");
      const m = stderr.match(/DevTools listening on (ws:\/\/[^\s]+)/);
      if (m) {
        clearTimeout(timer);
        resolve(m[1]);
      }
    });
    proc.on("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`Chrome exited early (${code}). stderr:\n${stderr}`));
    });
  });
  return { proc, wsUrl };
}

function contentTypeFor(filePath) {
  if (filePath.endsWith(".js") || filePath.endsWith(".mjs")) return "text/javascript; charset=utf-8";
  if (filePath.endsWith(".wasm")) return "application/wasm";
  if (filePath.endsWith(".json")) return "application/json; charset=utf-8";
  if (filePath.endsWith(".html")) return "text/html; charset=utf-8";
  return "application/octet-stream";
}

function buildHeadJson({ firstHeight, lastHeight, aipowCount, zkpowCount, tipBlockId, tail, latest }) {
  return JSON.stringify({
    schema_version: 1,
    network: "mainnet",
    updated_at_unix_s: 1798300000,
    tail: {
      path: `packs/v1/tails/${firstHeight}-${lastHeight}-${tail.prefix}.npk1`,
      first_height: firstHeight,
      last_height: lastHeight,
      count: lastHeight - firstHeight + 1,
      aipow_count: aipowCount,
      zkpow_count: zkpowCount,
      tip_block_id: tipBlockId,
      byte_len: tail.byteLen,
      sha256: tail.sha256,
    },
    latest_block: {
      path: `packs/v1/blocks/${lastHeight}-${latest.prefix}.npk1`,
      byte_len: latest.byteLen,
      sha256: latest.sha256,
    },
  });
}

async function startMirrorServer() {
  const mirrorLog = [];
  const routes = new Map();
  let headMode = { kind: "json", body: "" };

  const server = http.createServer((req, res) => {
    const reqPath = (req.url || "/").split("?")[0];
    mirrorLog.push({ method: req.method, path: reqPath });

    res.setHeader("Access-Control-Allow-Origin", "*");
    res.setHeader("Access-Control-Allow-Methods", "GET, HEAD");
    res.setHeader("X-Content-Type-Options", "nosniff");

    if (req.method !== "GET" && req.method !== "HEAD") {
      res.writeHead(405);
      res.end();
      return;
    }

    if (reqPath === "/packs/v1/head.json") {
      if (headMode.kind === "status") {
        res.writeHead(headMode.status);
        res.end();
        return;
      }
      if (headMode.kind === "redirect") {
        res.writeHead(302, { Location: headMode.location });
        res.end();
        return;
      }
      const body = Buffer.from(headMode.body, "utf8");
      res.writeHead(200, {
        "Content-Type": "application/json; charset=utf-8",
        "Content-Length": String(body.byteLength),
      });
      res.end(req.method === "HEAD" ? undefined : body);
      return;
    }

    const packBuf = routes.get(reqPath);
    if (packBuf) {
      res.writeHead(200, {
        "Content-Type": "application/octet-stream",
        "Content-Length": String(packBuf.byteLength),
      });
      res.end(req.method === "HEAD" ? undefined : packBuf);
      return;
    }

    res.writeHead(404);
    res.end();
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const origin = `http://127.0.0.1:${port}`;

  return {
    origin,
    mirrorLog,
    setHeadJson(body) {
      headMode = { kind: "json", body };
    },
    setHeadStatus(status) {
      headMode = { kind: "status", status };
    },
    setHeadRedirect(location) {
      headMode = { kind: "redirect", location };
    },
    registerPack(relPath, buf) {
      routes.set(`/${relPath}`, buf);
    },
    npk1Count() {
      return mirrorLog.filter((r) => r.path.endsWith(".npk1")).length;
    },
    close() {
      return new Promise((resolve) => server.close(resolve));
    },
  };
}

async function startAppServer(mirrorOrigin) {
  const csp =
    `default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; ` +
    `connect-src 'self' ${mirrorOrigin}; object-src 'none'; base-uri 'self'`;

  const harnessJs = `
import { createNocketClient } from "/nocket/index.js";

const params = new URLSearchParams(window.location.search);
const mirrorOrigin = params.get("mirror");
const lockName = params.get("lock") || undefined;
const channelName = params.get("channel") || undefined;

window.__statuses = [];
window.__client = createNocketClient({
  workerUrl: "/nocket/worker.js",
  mirrorOrigin,
  poll: { kind: "off" },
  lockName,
  channelName,
});
window.__client.subscribe((s) => {
  window.__statuses.push(s);
});
window.__client.start();
`;

  const harnessHtml = `<!doctype html>
<html><head><meta charset="utf-8"><title>Nocket E2E</title></head>
<body><script type="module" src="/harness.js"></script></body></html>`;

  const server = http.createServer((req, res) => {
    const reqPath = (req.url || "/").split("?")[0];
    res.setHeader("Content-Security-Policy", csp);
    res.setHeader("X-Content-Type-Options", "nosniff");

    if (reqPath === "/" || reqPath === "/index.html") {
      const buf = Buffer.from(harnessHtml, "utf8");
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Content-Length": String(buf.byteLength) });
      res.end(buf);
      return;
    }
    if (reqPath === "/harness.js") {
      const buf = Buffer.from(harnessJs, "utf8");
      res.writeHead(200, { "Content-Type": "text/javascript; charset=utf-8", "Content-Length": String(buf.byteLength) });
      res.end(buf);
      return;
    }
    if (reqPath.startsWith("/nocket/")) {
      const rel = reqPath.slice("/nocket/".length);
      if (rel.includes("/") || rel.includes("..") || rel.includes("\\")) {
        res.writeHead(400);
        res.end();
        return;
      }
      const full = path.join(bundleDir, rel);
      if (!existsSync(full)) {
        res.writeHead(404);
        res.end();
        return;
      }
      const buf = readFileSync(full);
      res.writeHead(200, { "Content-Type": contentTypeFor(rel), "Content-Length": String(buf.byteLength) });
      res.end(buf);
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  return {
    origin: `http://127.0.0.1:${port}`,
    close() {
      return new Promise((resolve) => server.close(resolve));
    },
  };
}

async function openTab(cdp, url) {
  const { targetId } = await cdp.send("Target.createTarget", { url });
  const { sessionId } = await cdp.send("Target.attachToTarget", { targetId, flatten: true });
  await cdp.send("Runtime.enable", {}, sessionId);
  await cdp.send("Page.enable", {}, sessionId);
  return { targetId, sessionId };
}

async function closeTab(cdp, targetId) {
  await cdp.send("Target.closeTarget", { targetId });
}

async function evalJson(cdp, sessionId, expr) {
  const res = await cdp.send(
    "Runtime.evaluate",
    {
      expression: `JSON.stringify((() => { ${expr} })(), (_k, v) => typeof v === "bigint" ? v.toString() + "n" : v)`,
      awaitPromise: true,
      returnByValue: true,
    },
    sessionId
  );
  if (res.exceptionDetails) {
    throw new Error(`Page eval exception: ${JSON.stringify(res.exceptionDetails)}`);
  }
  return res.result.value === undefined ? undefined : JSON.parse(res.result.value);
}

async function waitForStatus(cdp, sessionId, predicateExpr, timeoutMs = 120_000, label = "status") {
  const deadline = Date.now() + timeoutMs;
  let last = null;
  while (Date.now() < deadline) {
    const res = await evalJson(
      cdp,
      sessionId,
      `const s = window.__client ? window.__client.getStatus() : null; return { s, matched: Boolean(s && (${predicateExpr})) };`
    );
    last = res.s;
    if (res.matched) {
      return last;
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for ${label}; last status=${JSON.stringify(last)}`);
}

function killChromeTree(proc, signal) {
  if (proc.pid === undefined) {
    return;
  }
  try {
    if (process.platform !== "win32") {
      process.kill(-proc.pid, signal);
      return;
    }
  } catch {
    // Fall back to direct child kill if the process group already exited.
  }
  try {
    proc.kill(signal);
  } catch {
    // Ignore ESRCH on already-exited process.
  }
}

async function stopChrome(proc, cdp) {
  const closed = new Promise((resolve) => {
    if (proc.exitCode !== null || proc.signalCode !== null) {
      resolve();
      return;
    }
    proc.once("close", resolve);
  });

  try {
    await Promise.race([
      cdp.send("Browser.close"),
      new Promise((resolve) => setTimeout(resolve, 1_500)),
    ]);
  } catch {
    // Connection may already be closed; proceed to signal teardown.
  }
  cdp.close();

  if (proc.exitCode === null && proc.signalCode === null) {
    killChromeTree(proc, "SIGTERM");
  }
  const exitedGracefully = await Promise.race([
    closed.then(() => true),
    new Promise((resolve) => setTimeout(() => resolve(false), 3_000)),
  ]);
  if (!exitedGracefully) {
    killChromeTree(proc, "SIGKILL");
    await Promise.race([
      closed,
      new Promise((resolve) => setTimeout(resolve, 2_000)),
    ]);
  }
}

async function runWithFreshProfile(chromeBin, fn) {
  const profileDir = mkdtempSync(path.join(os.tmpdir(), "nocket-chrome-e2e-"));
  const { proc, wsUrl } = await launchChrome(chromeBin, profileDir);
  const cdp = new CdpClient(wsUrl);
  try {
    await cdp.connect();
    return await fn(cdp);
  } finally {
    await stopChrome(proc, cdp);
    rmSync(profileDir, {
      recursive: true,
      force: true,
      maxRetries: 20,
      retryDelay: 100,
    });
  }
}

async function main() {
  const chromeBin = findChromeBinary();
  const mirror = await startMirrorServer();
  const app = await startAppServer(mirror.origin);
  const tStart = performance.now();

  try {
    const exactId291 = ID_206291;
    const exactId292 = ID_206292;

    // Register all packs on mock mirror
    mirror.registerPack(`packs/v1/tails/147499-147499-${PACK_V3.prefix}.npk1`, PACK_V3.bytes);
    mirror.registerPack(`packs/v1/blocks/147499-${PACK_V3.prefix}.npk1`, PACK_V3.bytes);
    mirror.registerPack(`packs/v1/tails/206291-206291-${PACK_291.prefix}.npk1`, PACK_291.bytes);
    mirror.registerPack(`packs/v1/blocks/206291-${PACK_291.prefix}.npk1`, PACK_291.bytes);
    mirror.registerPack(`packs/v1/blocks/206292-${PACK_292.prefix}.npk1`, PACK_292.bytes);
    mirror.registerPack(`packs/v1/tails/206291-206292-${PACK_292.prefix}.npk1`, PACK_292.bytes);
    mirror.registerPack(`packs/v1/tails/206291-206293-${PACK_3.prefix}.npk1`, PACK_3.bytes);
    mirror.registerPack(`packs/v1/blocks/206293-${PACK_3.prefix}.npk1`, PACK_3.bytes);
    mirror.registerPack(`packs/v1/blocks/206292-${PACK_TAMPER.prefix}.npk1`, PACK_TAMPER.bytes);
    mirror.registerPack(`packs/v1/tails/206291-206292-${PACK_TAMPER.prefix}.npk1`, PACK_TAMPER.bytes);

    const pageUrl = `${app.origin}/?mirror=${encodeURIComponent(mirror.origin)}`;

    // --- Profile 1: Scenarios 1, 2, 3, 4 ---
    let cold291Ms = 0;
    let inc292Ms = 0;
    await runWithFreshProfile(chromeBin, async (cdp) => {
      // Scenario 1: Cold sync (#206,291 AiPow) under strict CSP
      mirror.setHeadJson(
        buildHeadJson({
          firstHeight: 206291,
          lastHeight: 206291,
          aipowCount: 1,
          zkpowCount: 0,
          tipBlockId: exactId291,
          tail: PACK_291,
          latest: PACK_291,
        })
      );
      const tab1 = await openTab(cdp, pageUrl);
      const s1 = await waitForStatus(
        cdp,
        tab1.sessionId,
        's.state === "verified" && s.tip && s.tip.height === 206291n',
        120_000,
        "Scenario 1 (#206,291 verified)"
      );
      assert.equal(s1.storage, "opfs", "expected real browser OPFS");
      assert.equal(s1.role, "leader");
      assert.equal(s1.tip.blockId, exactId291);
      assert.equal(s1.tip.powKind, "aipow");
      assert.equal(s1.tip.verifiedHeaderCount, 1);
      cold291Ms = s1.lastVerifyMs;

      // Scenario 2: Contiguous incremental latest_block sync (#206,291 -> #206,292 ZkPow V5)
      const logLenBeforeS2 = mirror.mirrorLog.length;
      mirror.setHeadJson(
        buildHeadJson({
          firstHeight: 206291,
          lastHeight: 206292,
          aipowCount: 1,
          zkpowCount: 1,
          tipBlockId: exactId292,
          tail: PACK_292,
          latest: PACK_292,
        })
      );
      await evalJson(cdp, tab1.sessionId, "window.__client.syncNow(); return true;");
      const s2 = await waitForStatus(
        cdp,
        tab1.sessionId,
        's.state === "verified" && s.tip && s.tip.height === 206292n',
        60_000,
        "Scenario 2 (incremental #206,292)"
      );
      const s2PackPaths = mirror.mirrorLog
        .slice(logLenBeforeS2)
        .map((r) => r.path)
        .filter((p) => p.endsWith(".npk1"));
      assert.deepEqual(
        s2PackPaths,
        [`/packs/v1/blocks/206292-${PACK_292.prefix}.npk1`],
        "incremental +1 advance must fetch blocks/206292 only (not tails/)"
      );
      assert.equal(s2.tip.blockId, exactId292);
      assert.equal(s2.tip.powKind, "zkpow");
      assert.equal(s2.tip.verifiedHeaderCount, 2);
      inc292Ms = s2.lastVerifyMs;

      // Scenario 3: Multi-tab Web Locks + BroadcastChannel follower (zero extra .npk1 fetches)
      const npk1BeforeTab2 = mirror.npk1Count();
      const tab2 = await openTab(cdp, pageUrl);
      const s3 = await waitForStatus(
        cdp,
        tab2.sessionId,
        's.state === "verified" && s.role === "follower" && s.tip && s.tip.height === 206292n',
        30_000,
        "Scenario 3 (follower tab)"
      );
      assert.equal(s3.tip.blockId, exactId292);
      assert.equal(s3.error, null);
      assert.equal(
        mirror.npk1Count(),
        npk1BeforeTab2,
        "follower tab must cause zero .npk1 fetches on mirrorLog"
      );

      // Scenario 4: Page reload OPFS NKS1 restore while mirror is 503 offline (zero .npk1 fetches)
      await closeTab(cdp, tab2.targetId);
      mirror.setHeadStatus(503);
      const npk1BeforeReload = mirror.npk1Count();
      await cdp.send("Page.reload", { ignoreCache: true }, tab1.sessionId);
      const s4 = await waitForStatus(
        cdp,
        tab1.sessionId,
        "s.restoredFromOpfs === true && s.tip && s.tip.height === 206292n",
        30_000,
        "Scenario 4 (OPFS NKS1 reload)"
      );
      assert.equal(s4.storage, "opfs");
      assert.equal(s4.tip.blockId, exactId292);
      assert.equal(s4.tip.verifiedHeaderCount, 1, "saved latest_block anchor restores 1 verified header");
      assert.equal(
        mirror.npk1Count(),
        npk1BeforeReload,
        "OPFS reload while mirror offline must cause zero .npk1 fetches"
      );
    });

    // --- Profile 2: Scenario 5 (Verified non-null tip + STARK tamper with matching sha256) ---
    await runWithFreshProfile(chromeBin, async (cdp) => {
      mirror.setHeadJson(
        buildHeadJson({
          firstHeight: 206291,
          lastHeight: 206291,
          aipowCount: 1,
          zkpowCount: 0,
          tipBlockId: exactId291,
          tail: PACK_291,
          latest: PACK_291,
        })
      );
      const tab = await openTab(cdp, pageUrl);
      const preTamper = await waitForStatus(
        cdp,
        tab.sessionId,
        's.state === "verified" && s.tip && s.tip.height === 206291n',
        120_000,
        "Scenario 5 precondition (#206,291 verified)"
      );
      assert.notEqual(preTamper.tip, null);

      // Serve STARK-tampered #206,292 with matching malicious sha256 so HTTP integrity passes
      mirror.setHeadJson(
        buildHeadJson({
          firstHeight: 206291,
          lastHeight: 206292,
          aipowCount: 1,
          zkpowCount: 1,
          tipBlockId: exactId292,
          tail: PACK_TAMPER,
          latest: PACK_TAMPER,
        })
      );
      await evalJson(cdp, tab.sessionId, "window.__client.syncNow(); return true;");
      const s5 = await waitForStatus(
        cdp,
        tab.sessionId,
        's.state === "tamper_detected"',
        30_000,
        "Scenario 5 (STARK tamper_detected)"
      );
      assert.deepEqual(s5.error, {
        kind: "kernel_verify",
        code: "zk_composition_mismatch",
      });
      assert.deepEqual(s5.tip, preTamper.tip, "verified tip must remain intact after tamper refusal");
    });

    // --- Profile 3: Scenarios 6 (disconnected_gap + explicit reset -> pack3) & 7 (302 redirect) ---
    let pack3Ms = 0;
    await runWithFreshProfile(chromeBin, async (cdp) => {
      mirror.setHeadJson(
        buildHeadJson({
          firstHeight: 147499,
          lastHeight: 147499,
          aipowCount: 0,
          zkpowCount: 1,
          tipBlockId: ID_147499,
          tail: PACK_V3,
          latest: PACK_V3,
        })
      );
      const tab = await openTab(cdp, pageUrl);
      const sV3 = await waitForStatus(
        cdp,
        tab.sessionId,
        's.state === "verified" && s.tip && s.tip.height === 147499n',
        30_000,
        "Scenario 6 precondition (#147,499 verified)"
      );
      assert.equal(sV3.tip.blockId, ID_147499);

      // Switch mirror to disconnected rolling tail #206,291..=#206,293
      const npk1BeforeGap = mirror.npk1Count();
      mirror.setHeadJson(
        buildHeadJson({
          firstHeight: 206291,
          lastHeight: 206293,
          aipowCount: 2,
          zkpowCount: 1,
          tipBlockId: ID_206293,
          tail: PACK_3,
          latest: PACK_3,
        })
      );
      await evalJson(cdp, tab.sessionId, "window.__client.syncNow(); return true;");
      const sGap = await waitForStatus(
        cdp,
        tab.sessionId,
        's.state === "error" && s.error && s.error.code === "disconnected_gap"',
        30_000,
        "Scenario 6 (disconnected_gap)"
      );
      assert.equal(sGap.error.kind, "vane");
      assert.equal(sGap.tip.blockId, ID_147499, "tip must remain #147,499 on disconnected_gap");
      assert.equal(
        mirror.npk1Count(),
        npk1BeforeGap,
        "disconnected_gap must fail closed without downloading .npk1"
      );

      // Explicit reset + syncNow advances cleanly to 3-block mixed chain #206,291..=#206,293
      await evalJson(cdp, tab.sessionId, "window.__client.reset(); return true;");
      await waitForStatus(
        cdp,
        tab.sessionId,
        's.state === "idle" && s.tip === null',
        10_000,
        "Scenario 6 reset"
      );
      await evalJson(cdp, tab.sessionId, "window.__client.syncNow(); return true;");
      const s6 = await waitForStatus(
        cdp,
        tab.sessionId,
        's.state === "verified" && s.tip && s.tip.height === 206293n',
        150_000,
        "Scenario 6 (3-block mixed pack3 after reset)"
      );
      assert.equal(s6.tip.blockId, ID_206293);
      assert.equal(s6.tip.accumulatedWorkHex, "0x3d9c375be72e1f01a");
      assert.equal(s6.tip.timestamp, "9223372093658978871n");
      assert.equal(s6.tip.verifiedHeaderCount, 3);
      assert.equal(s6.progress, null, "progress must clear once verified");
      const s6ProgressEvents = await evalJson(
        cdp,
        tab.sessionId,
        "return window.__statuses.filter((s) => s.progress !== null).map((s) => s.progress);"
      );
      assert.ok(
        s6ProgressEvents.some((p) => p.completed === 0 && p.total === 3),
        `expected initial 0/3 progress event, got ${JSON.stringify(s6ProgressEvents)}`
      );
      assert.ok(
        s6ProgressEvents.some((p) => p.completed === 2 && p.total === 3),
        `expected 2/3 parallel-helper completion progress event, got ${JSON.stringify(s6ProgressEvents)}`
      );
      const sawProvingBlock = await evalJson(
        cdp,
        tab.sessionId,
        'return window.__statuses.some((s) => Array.isArray(s.blocks) && s.blocks.some((b) => b.state === "proving"));'
      );
      assert.equal(sawProvingBlock, true, "expected live per-block proving state during parallel sync");
      assert.equal(s6.blocks.length, 3, "verified 3-block tail must retain all 3 verified blocks");
      assert.ok(
        s6.blocks.every((b) => b.state === "verified"),
        `expected all 3 blocks verified, got ${JSON.stringify(s6.blocks)}`
      );
      pack3Ms = s6.lastVerifyMs;

      // Verify OPFS saved ONLY the 1-block tip anchor (#206,293) after 3-block parallel sync
      // (fast 1-block reload instead of re-verifying all 3 blocks).
      mirror.setHeadStatus(503);
      await cdp.send("Page.reload", { ignoreCache: true }, tab.sessionId);
      const s6Reload = await waitForStatus(
        cdp,
        tab.sessionId,
        "s.restoredFromOpfs === true && s.tip && s.tip.height === 206293n",
        60_000,
        "Scenario 6b (1-block OPFS reload after 3-block parallel tail)"
      );
      assert.equal(s6Reload.tip.blockId, ID_206293);
      assert.equal(
        s6Reload.tip.verifiedHeaderCount,
        1,
        "OPFS must persist only the 1-block tip anchor for fast reloads"
      );

      // Scenario 7: HTTP 302 redirect refusal -> deterministic redirect_forbidden
      mirror.setHeadRedirect(`${mirror.origin}/packs/v1/redirected.json`);
      await evalJson(cdp, tab.sessionId, "window.__client.syncNow(); return true;");
      const s7 = await waitForStatus(
        cdp,
        tab.sessionId,
        's.state === "error" && s.error && s.error.code === "redirect_forbidden"',
        15_000,
        "Scenario 7 (302 redirect_forbidden)"
      );
      assert.equal(s7.error.kind, "vane");
      assert.equal(s7.error.code, "redirect_forbidden");
      assert.equal(s7.tip.blockId, ID_206293, "tip must remain intact after redirect error");
    });

    const totalS = ((performance.now() - tStart) / 1000).toFixed(1);
    console.log(
      `nocket-web Chromium E2E OK (7/7 scenarios under strict CSP) in ${totalS}s ` +
        `(AiPow #206,291=${cold291Ms.toFixed(1)}ms, ZkPow V5 #206,292=${inc292Ms.toFixed(1)}ms, 3-block mixed=${pack3Ms.toFixed(1)}ms)`
    );
  } finally {
    await app.close();
    await mirror.close();
  }
}

await main();
