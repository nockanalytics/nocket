// Zero-dependency real headless Chrome/Chromium E2E test over Chrome DevTools Protocol (CDP).
//
// Exercises all 7 PoW verification scenarios PLUS all 5 private filter scanner scenarios under
// strict production-equivalent CSP:
//   default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self';
//   connect-src 'self' http://127.0.0.1:<mirrorPort> http://127.0.0.1:<rpc1Port> http://127.0.0.1:<rpc2Port>;
//   object-src 'none'; base-uri 'self'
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

const FILTERS_META = JSON.parse(readFileSync(path.resolve(packsDir, "filters_e2e.json"), "utf8"));
const FILTER_EPOCH_99 = makePackInfo(readFileSync(path.resolve(packsDir, "filter_epoch_99.ngf1")));
const FILTER_TAIL_292 = makePackInfo(readFileSync(path.resolve(packsDir, "filter_tail_206292.ngf1")));
const FILTER_TAIL_293 = makePackInfo(readFileSync(path.resolve(packsDir, "filter_tail_206293.ngf1")));
const FILTER_TAIL_TAMPER = makePackInfo(
  readFileSync(path.resolve(packsDir, "filter_tail_206292_tampered_id.ngf1"))
);
const RPC_BLOCKS = new Map([
  [202755, readFileSync(path.resolve(packsDir, "rpc_block_202755.bin"))],
  [204805, readFileSync(path.resolve(packsDir, "rpc_block_204805.bin"))],
  [204810, readFileSync(path.resolve(packsDir, "rpc_block_204810.bin"))],
  [206292, readFileSync(path.resolve(packsDir, "rpc_block_206292.bin"))],
  [206293, readFileSync(path.resolve(packsDir, "rpc_block_206293.bin"))],
]);
const RPC_TXS = new Map([
  [FILTERS_META.tx_receive_id, readFileSync(path.resolve(packsDir, "rpc_tx_receive.bin"))],
  [FILTERS_META.tx_spend_id, readFileSync(path.resolve(packsDir, "rpc_tx_spend.bin"))],
  [FILTERS_META.tx_bonus_id, readFileSync(path.resolve(packsDir, "rpc_tx_bonus.bin"))],
]);
const RPC_TX_BONUS_DIVERGENT = readFileSync(
  path.resolve(packsDir, "rpc_tx_bonus_divergent.bin")
);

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
  let filterHeadBody = "";
  let nextHeadDelayMs = 0;
  let inFlightHeadCount = 0;
  let maxInFlightHeadCount = 0;

  const server = http.createServer((req, res) => {
    const reqPath = (req.url || "/").split("?")[0];
    mirrorLog.push({
      method: req.method,
      url: req.url || "/",
      path: reqPath,
      headers: { ...req.headers },
      body: Buffer.alloc(0),
    });

    res.setHeader("Access-Control-Allow-Origin", "*");
    res.setHeader("Access-Control-Allow-Methods", "GET, HEAD");
    res.setHeader("X-Content-Type-Options", "nosniff");

    if (req.method !== "GET" && req.method !== "HEAD") {
      res.writeHead(405);
      res.end();
      return;
    }

    if (reqPath === "/packs/v1/head.json") {
      inFlightHeadCount += 1;
      if (inFlightHeadCount > maxInFlightHeadCount) {
        maxInFlightHeadCount = inFlightHeadCount;
      }
      const finishHead = () => {
        inFlightHeadCount -= 1;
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
      };
      if (nextHeadDelayMs > 0) {
        const delay = nextHeadDelayMs;
        nextHeadDelayMs = 0;
        setTimeout(finishHead, delay);
      } else {
        finishHead();
      }
      return;
    }

    if (reqPath === "/filters/v1/head.json") {
      const body = Buffer.from(filterHeadBody, "utf8");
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
        "Content-Type": reqPath.endsWith(".json")
          ? "application/json; charset=utf-8"
          : "application/octet-stream",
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
    setFilterHeadJson(body) {
      filterHeadBody = body;
    },
    setHeadStatus(status) {
      headMode = { kind: "status", status };
    },
    setHeadRedirect(location) {
      headMode = { kind: "redirect", location };
    },
    setNextHeadDelayMs(ms) {
      nextHeadDelayMs = ms;
    },
    resetMaxInFlightHeadCount() {
      maxInFlightHeadCount = 0;
    },
    getMaxInFlightHeadCount() {
      return maxInFlightHeadCount;
    },
    filterRequestCount() {
      return mirrorLog.filter((r) => r.path.startsWith("/filters/v1/")).length;
    },
    registerPack(relPath, buf) {
      routes.set(`/${relPath}`, buf);
    },
    npk1Count() {
      return mirrorLog.filter((r) => r.path.endsWith(".npk1")).length;
    },
    epochAndIndexCount() {
      return mirrorLog.filter(
        (r) => r.path.startsWith("/filters/v1/epochs/") || r.path.startsWith("/filters/v1/index/")
      ).length;
    },
    close() {
      return new Promise((resolve) => server.close(resolve));
    },
  };
}

function decodeHeightFromBlockReq(body) {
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
  for (const txId of RPC_TXS.keys()) {
    if (text.includes(txId)) return txId;
  }
  return null;
}

async function startMockGrpcWebServer() {
  const log = [];
  let divergeBonusTx = false;
  let holdNextTx = null;

  const server = http.createServer((req, res) => {
    res.setHeader("Access-Control-Allow-Origin", "*");
    res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "content-type, x-grpc-web, accept");
    res.setHeader("Access-Control-Expose-Headers", "grpc-status, grpc-message, grpc-encoding");

    if (req.method === "OPTIONS") {
      res.writeHead(204);
      res.end();
      return;
    }

    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const body = Buffer.concat(chunks);
      const reqPath = (req.url || "/").split("?")[0];
      log.push({
        method: req.method,
        url: req.url || "/",
        path: reqPath,
        headers: { ...req.headers },
        body,
      });

      if (reqPath === "/nockchain.public.v2.NockchainBlockService/GetBlockDetails") {
        const h = decodeHeightFromBlockReq(body);
        const bin = RPC_BLOCKS.get(h);
        if (!bin) {
          res.writeHead(404);
          res.end();
          return;
        }
        res.writeHead(200, {
          "Content-Type": "application/grpc-web+proto",
          "Content-Length": String(bin.byteLength),
        });
        res.end(bin);
        return;
      }

      if (reqPath === "/nockchain.public.v2.NockchainBlockService/GetTransactionDetails") {
        const txId = decodeTxIdFromTxReq(body);
        const bin =
          divergeBonusTx && txId === FILTERS_META.tx_bonus_id
            ? RPC_TX_BONUS_DIVERGENT
            : RPC_TXS.get(txId);
        if (!bin) {
          res.writeHead(404);
          res.end();
          return;
        }
        const sendTx = () => {
          if (res.writableEnded || res.destroyed) return;
          res.writeHead(200, {
            "Content-Type": "application/grpc-web+proto",
            "Content-Length": String(bin.byteLength),
          });
          res.end(bin);
        };
        if (holdNextTx !== null) {
          const gate = holdNextTx;
          holdNextTx = null;
          gate.onArrived();
          gate.releasePromise.then(sendTx);
          return;
        }
        sendTx();
        return;
      }

      res.writeHead(404);
      res.end();
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  return {
    origin: `http://127.0.0.1:${port}`,
    log,
    setDivergeBonusTx(v) {
      divergeBonusTx = v;
    },
    armNextTxHold() {
      let onArrived;
      let release;
      const arrivedPromise = new Promise((r) => {
        onArrived = r;
      });
      const releasePromise = new Promise((r) => {
        release = r;
      });
      holdNextTx = { onArrived, releasePromise };
      return { arrivedPromise, release };
    },
    close() {
      return new Promise((resolve) => server.close(resolve));
    },
  };
}

function base58ToBytes40(b58) {
  const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  let num = 0n;
  for (const ch of b58) {
    const idx = alphabet.indexOf(ch);
    if (idx < 0) throw new Error(`bad base58 char: ${ch}`);
    num = num * 58n + BigInt(idx);
  }
  const bytes = Buffer.alloc(40);
  for (let i = 39; i >= 0; i -= 1) {
    bytes[i] = Number(num & 0xffn);
    num >>= 8n;
  }
  return bytes;
}

function assertZeroIdentityLeak(allRequests, watchedFirstNames) {
  const needles = [];
  for (const fn of watchedFirstNames) {
    needles.push({ label: `${fn} (b58)`, buf: Buffer.from(fn, "utf8") });
    const raw40 = base58ToBytes40(fn);
    needles.push({ label: `${fn} (raw40-be)`, buf: raw40 });
    needles.push({ label: `${fn} (hex-lower)`, buf: Buffer.from(raw40.toString("hex"), "utf8") });
    needles.push({
      label: `${fn} (hex-upper)`,
      buf: Buffer.from(raw40.toString("hex").toUpperCase(), "utf8"),
    });
    // Also check reversed (40B little-endian) representation.
    const raw40Le = Buffer.from(raw40).reverse();
    needles.push({ label: `${fn} (raw40-le)`, buf: raw40Le });
    needles.push({
      label: `${fn} (hex-le)`,
      buf: Buffer.from(raw40Le.toString("hex"), "utf8"),
    });
  }

  for (const req of allRequests) {
    assert.ok(
      !req.path.includes("WalletGetBalance"),
      `PRIV-01 violated: forbidden WalletGetBalance call observed at ${req.path}`
    );
    const headerBlob = Buffer.from(
      `${req.method} ${req.url}\n${JSON.stringify(req.headers)}`,
      "utf8"
    );
    for (const needle of needles) {
      assert.equal(
        headerBlob.includes(needle.buf),
        false,
        `PRIV-01 leak in URL/headers for ${needle.label} on ${req.url}`
      );
      assert.equal(
        req.body.includes(needle.buf),
        false,
        `PRIV-01 leak in body for ${needle.label} on ${req.url}`
      );
    }
  }
}

async function startAppServer(mirrorOrigin, rpcOrigins = []) {
  const connectSources = [mirrorOrigin, ...rpcOrigins].join(" ");
  const csp =
    `default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; ` +
    `connect-src 'self' ${connectSources}; object-src 'none'; base-uri 'self'`;

  const harnessJs = `
import { createNocketClient } from "/nocket/index.js";

const params = new URLSearchParams(window.location.search);
const mirrorOrigin = params.get("mirror");
const lockName = params.get("lock") || undefined;
const channelName = params.get("channel") || undefined;
const rpc1 = params.get("rpc1");
const rpc2 = params.get("rpc2");
const watchParam = params.get("watch");
const pollMsParam = params.get("pollMs");
const checkpointHex = params.get("checkpoint");

const options = {
  workerUrl: "/nocket/worker.js",
  mirrorOrigin,
  poll: pollMsParam ? { kind: "interval", ms: Number(pollMsParam) } : { kind: "off" },
  lockName,
  channelName,
};

if (checkpointHex) {
  const bytes = new Uint8Array(checkpointHex.length / 2);
  for (let i = 0; i < bytes.length; i += 1) {
    bytes[i] = Number.parseInt(checkpointHex.slice(i * 2, i * 2 + 2), 16);
  }
  options.checkpoint = bytes;
}

if (rpc1 && rpc2) {
  const filters = {
    filterMirrorOrigin: mirrorOrigin,
    rpcOrigins: [rpc1, rpc2],
    requiredK: 2,
  };
  if (watchParam) {
    filters.watchlist = watchParam.split(",").filter(Boolean);
  }
  options.filters = filters;
}

window.__statuses = [];
window.__client = createNocketClient(options);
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
  const rpc1 = await startMockGrpcWebServer();
  const rpc2 = await startMockGrpcWebServer();
  const app = await startAppServer(mirror.origin, [rpc1.origin, rpc2.origin]);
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
    mirror.registerPack(`packs/v1/tails/206292-206292-${PACK_292.prefix}.npk1`, PACK_292.bytes);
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

    // --- Profile 4: Private Filter Scanner Scenarios 8..12 under strict CSP ---
    const epoch99Path = `filters/v1/epochs/202752-204799-${FILTER_EPOCH_99.prefix}.ngf1`;
    const filterIndexBuf = Buffer.from(
      JSON.stringify({
        schema_version: 1,
        network: "mainnet",
        epoch_size: 2048,
        epochs: [
          {
            path: epoch99Path,
            first_height: 202752,
            last_height: 204799,
            prev_filter_header: FILTERS_META.genesis_prev,
            end_filter_header: FILTERS_META.epoch_99_end,
            byte_len: FILTER_EPOCH_99.byteLen,
            sha256: FILTER_EPOCH_99.sha256,
          },
        ],
      }),
      "utf8"
    );
    const FILTER_INDEX = makePackInfo(filterIndexBuf);
    const filterIndexPath = `filters/v1/index/204799-${FILTER_INDEX.prefix}.json`;
    const tail292Path = `filters/v1/tails/204800-206292-${FILTER_TAIL_292.prefix}.ngf1`;
    const tail293Path = `filters/v1/tails/204800-206293-${FILTER_TAIL_293.prefix}.ngf1`;
    const tailTamperPath = `filters/v1/tails/204800-206292-${FILTER_TAIL_TAMPER.prefix}.ngf1`;

    mirror.registerPack(epoch99Path, FILTER_EPOCH_99.bytes);
    mirror.registerPack(filterIndexPath, FILTER_INDEX.bytes);
    mirror.registerPack(tail292Path, FILTER_TAIL_292.bytes);
    mirror.registerPack(tail293Path, FILTER_TAIL_293.bytes);
    mirror.registerPack(tailTamperPath, FILTER_TAIL_TAMPER.bytes);

    function buildFilterHeadJson({ tailPath, tailInfo, lastHeight, tipBlockId, endHeader }) {
      return JSON.stringify({
        schema_version: 1,
        network: "mainnet",
        epoch_size: 2048,
        first_height: 202752,
        updated_at_unix_s: 1798300000,
        tip_height: lastHeight,
        tip_block_id: tipBlockId,
        tip_filter_header: endHeader,
        index: {
          path: filterIndexPath,
          epoch_count: 1,
          first_height: 202752,
          last_height: 204799,
          end_filter_header: FILTERS_META.epoch_99_end,
          byte_len: FILTER_INDEX.byteLen,
          sha256: FILTER_INDEX.sha256,
        },
        tail: {
          path: tailPath,
          first_height: 204800,
          last_height: lastHeight,
          prev_filter_header: FILTERS_META.epoch_99_end,
          end_filter_header: endHeader,
          byte_len: tailInfo.byteLen,
          sha256: tailInfo.sha256,
        },
      });
    }

    const watchedList = [FILTERS_META.fund_first_name, FILTERS_META.fp_first_name];
    const filterPageUrl =
      `${app.origin}/?mirror=${encodeURIComponent(mirror.origin)}` +
      `&rpc1=${encodeURIComponent(rpc1.origin)}` +
      `&rpc2=${encodeURIComponent(rpc2.origin)}` +
      `&watch=${encodeURIComponent(watchedList.join(","))}`;

    await runWithFreshProfile(chromeBin, async (cdp) => {
      // Serve PoW #206,292 + Filter Epoch 99 + Tail 204800..=206292.
      mirror.setHeadJson(
        buildHeadJson({
          firstHeight: 206292,
          lastHeight: 206292,
          aipowCount: 0,
          zkpowCount: 1,
          tipBlockId: exactId292,
          tail: PACK_292,
          latest: PACK_292,
        })
      );
      mirror.setFilterHeadJson(
        buildFilterHeadJson({
          tailPath: tail292Path,
          tailInfo: FILTER_TAIL_292,
          lastHeight: 206292,
          tipBlockId: exactId292,
          endHeader: FILTERS_META.tail_206292_end,
        })
      );

      const mirrorLogStart = mirror.mirrorLog.length;
      const rpc1LogStart = rpc1.log.length;
      const rpc2LogStart = rpc2.log.length;

      // Scenarios 8 & 9: Private balance discovery across coinbase (#206,292) + tx output + spend
      // + PoW header binding + false-positive filter hit (0n phantom balance).
      const tab = await openTab(cdp, filterPageUrl);
      const sf1 = await waitForStatus(
        cdp,
        tab.sessionId,
        's.state === "verified" && s.filterStatus && s.filterStatus.state === "synced"',
        120_000,
        "Filter Scenarios 8+9 (balance discovery + false positive)"
      );
      assert.equal(sf1.filterStatus.storage, "opfs");
      assert.ok(sf1.filterStatus.headerBoundCount >= 1, "expected PoW header binding at #206,292");
      assert.equal(sf1.filterStatus.appliedBlockCount, 4);
      assert.equal(sf1.filterStatus.downloadedEpochs, 1);
      assert.equal(sf1.filterStatus.cachedEpochs, 0);
      const fundBal = sf1.filterStatus.balances.find(
        (b) => b.firstName === FILTERS_META.fund_first_name
      );
      const fpBal = sf1.filterStatus.balances.find(
        (b) => b.firstName === FILTERS_META.fp_first_name
      );
      assert.deepEqual(fundBal.status, { tag: "exact", balanceNicks: "60132659n" });
      assert.deepEqual(fpBal.status, { tag: "exact", balanceNicks: "0n" });

      // Scenario 8b: Tampered block_id at PoW-verified #206,292 fails closed (`block_id_mismatch`).
      mirror.setFilterHeadJson(
        buildFilterHeadJson({
          tailPath: tailTamperPath,
          tailInfo: FILTER_TAIL_TAMPER,
          lastHeight: 206292,
          tipBlockId: FILTERS_META.tail_206292_tampered_tip_id,
          endHeader: FILTERS_META.tail_206292_tampered_end,
        })
      );
      await evalJson(cdp, tab.sessionId, "window.__client.scanFiltersNow(); return true;");
      const sfTamper = await waitForStatus(
        cdp,
        tab.sessionId,
        's.filterStatus && s.filterStatus.state === "error" && s.filterStatus.error && s.filterStatus.error.code === "block_id_mismatch"',
        30_000,
        "Filter Scenario 8b (block_id_mismatch tamper refusal)"
      );
      assert.equal(sfTamper.filterStatus.error.kind, "kernel_scanner");

      // Scenario 10: 2-of-2 RPC divergence on extended tail #206,293 fails closed with `divergence`,
      // preserves confirmed 60_132_659n balance untouched, and healing RPC 2 commits #206,293 cleanly!
      rpc2.setDivergeBonusTx(true);
      mirror.setFilterHeadJson(
        buildFilterHeadJson({
          tailPath: tail293Path,
          tailInfo: FILTER_TAIL_293,
          lastHeight: 206293,
          tipBlockId: ID_206293,
          endHeader: FILTERS_META.tail_206293_end,
        })
      );
      await evalJson(cdp, tab.sessionId, "window.__client.scanFiltersNow(); return true;");
      const sfDiv = await waitForStatus(
        cdp,
        tab.sessionId,
        's.filterStatus && s.filterStatus.state === "error" && s.filterStatus.error && s.filterStatus.error.code === "divergence"',
        30_000,
        "Filter Scenario 10a (2-of-2 RPC divergence)"
      );
      const fundAfterDiv = sfDiv.filterStatus.balances.find(
        (b) => b.firstName === FILTERS_META.fund_first_name
      );
      assert.deepEqual(
        fundAfterDiv.status,
        { tag: "exact", balanceNicks: "60132659n" },
        "confirmed balance must remain untouched after RPC divergence"
      );

      rpc2.setDivergeBonusTx(false);
      await evalJson(cdp, tab.sessionId, "window.__client.scanFiltersNow(); return true;");
      const sfHealed = await waitForStatus(
        cdp,
        tab.sessionId,
        's.filterStatus && s.filterStatus.state === "synced" && s.filterStatus.tipHeight === 206293n',
        30_000,
        "Filter Scenario 10b (retry after RPC heals)"
      );
      const fundHealed = sfHealed.filterStatus.balances.find(
        (b) => b.firstName === FILTERS_META.fund_first_name
      );
      assert.deepEqual(fundHealed.status, { tag: "exact", balanceNicks: "65132659n" });

      // Scenario 12: Reload restores OPFS watchlist + cached finalized epoch/index with ZERO mirror
      // epoch/index downloads (`cachedEpochs >= 1`, `downloadedEpochs === 0`, `restoredFromOpfs === true`).
      const epochIndexReqsBeforeReload = mirror.epochAndIndexCount();
      assert.ok(
        epochIndexReqsBeforeReload >= 2,
        `expected >= 2 mirror epoch+index fetches before reload, got ${epochIndexReqsBeforeReload}`
      );
      await cdp.send("Page.reload", { ignoreCache: true }, tab.sessionId);
      const sfReload = await waitForStatus(
        cdp,
        tab.sessionId,
        's.filterStatus && s.filterStatus.state === "synced" && s.filterStatus.restoredFromOpfs === true',
        60_000,
        "Filter Scenario 12 (OPFS reload without re-downloading epochs)"
      );
      assert.equal(
        mirror.epochAndIndexCount(),
        epochIndexReqsBeforeReload,
        "reload must NOT re-download finalized epochs or index from mirror"
      );
      assert.equal(sfReload.filterStatus.cachedEpochs, 1);
      assert.equal(sfReload.filterStatus.downloadedEpochs, 0);
      assert.deepEqual(
        sfReload.filterStatus.balances.find((b) => b.firstName === FILTERS_META.fund_first_name)
          .status,
        { tag: "exact", balanceNicks: "65132659n" }
      );

      // Scenario 13: Worker control-plane `paused` gate refuses filter scans with 0 HTTP/RPC requests,
      // and in-flight scan aborted synchronously by `filter_add_watch` recovers cleanly.
      await evalJson(cdp, tab.sessionId, "window.__client.pause(); return true;");
      await waitForStatus(
        cdp,
        tab.sessionId,
        's.state === "paused"',
        15_000,
        "Filter Scenario 13a (worker paused state)"
      );
      const filterReqsWhilePaused = mirror.filterRequestCount();
      const rpc1ReqsWhilePaused = rpc1.log.length;
      await evalJson(cdp, tab.sessionId, "window.__client.scanFiltersNow(); return true;");
      await new Promise((r) => setTimeout(r, 300));
      assert.equal(
        mirror.filterRequestCount(),
        filterReqsWhilePaused,
        "paused worker must make 0 filter mirror requests on scanFiltersNow()"
      );
      assert.equal(
        rpc1.log.length,
        rpc1ReqsWhilePaused,
        "paused worker must make 0 RPC requests on scanFiltersNow()"
      );
      await evalJson(cdp, tab.sessionId, "window.__client.resume(); return true;");
      await waitForStatus(
        cdp,
        tab.sessionId,
        's.state === "verified" && s.filterStatus && s.filterStatus.state === "synced"',
        30_000,
        "Filter Scenario 13b (resume after pause)"
      );

      // Arm an in-flight GetTransactionDetails hold on rpc1, trigger a full rescan via removeWatchFirstName,
      // wait until the scan is genuinely mid-hit-block on rpc1, then synchronously abort it via addWatchFirstName!
      const hold = rpc1.armNextTxHold();
      try {
        await evalJson(
          cdp,
          tab.sessionId,
          `window.__client.removeWatchFirstName(${JSON.stringify(FILTERS_META.fp_first_name)}); return true;`
        );
        await hold.arrivedPromise;
        // Abort the in-flight scan synchronously via addWatchFirstName while rpc1 is still holding the tx response.
        await evalJson(
          cdp,
          tab.sessionId,
          `window.__client.addWatchFirstName(${JSON.stringify(FILTERS_META.fp_first_name)}); return true;`
        );
        const sfRecovered = await waitForStatus(
          cdp,
          tab.sessionId,
          's.filterStatus && s.filterStatus.state === "synced" && s.filterStatus.watchlist.length === 2',
          30_000,
          "Filter Scenario 13c (in-flight scan aborted by filter_add_watch and recovered)"
        );
        assert.deepEqual(
          sfRecovered.filterStatus.balances.find(
            (b) => b.firstName === FILTERS_META.fund_first_name
          ).status,
          { tag: "exact", balanceNicks: "65132659n" }
        );
      } finally {
        hold.release();
      }

      // Scenario 11 (PRIV-01): Non-vacuous outbound privacy audit across mirror + both RPCs.
      const capturedMirror = mirror.mirrorLog.slice(mirrorLogStart);
      const capturedRpc1 = rpc1.log.slice(rpc1LogStart);
      const capturedRpc2 = rpc2.log.slice(rpc2LogStart);
      const allRpc = [...capturedRpc1, ...capturedRpc2];
      assert.ok(capturedMirror.length >= 1, "expected mirror GET requests");
      assert.ok(
        allRpc.some((r) => r.path.endsWith("/GetBlockDetails")),
        "expected GetBlockDetails POSTs"
      );
      assert.ok(
        allRpc.some((r) => r.path.endsWith("/GetTransactionDetails")),
        "expected GetTransactionDetails POSTs"
      );
      assertZeroIdentityLeak([...capturedMirror, ...allRpc], watchedList);
    });

    // --- Profile 5: Worker serialization (poll + sync_requested) & tamper_detected filter gate ---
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
      mirror.setFilterHeadJson(
        buildFilterHeadJson({
          tailPath: tail292Path,
          tailInfo: FILTER_TAIL_292,
          lastHeight: 206292,
          tipBlockId: exactId292,
          endHeader: FILTERS_META.tail_206292_end,
        })
      );
      // Delay the first /packs/v1/head.json by 5.3s while poll=5000ms is active so the poll timer
      // fires mid-flight and MUST serialize behind the active task (`maxInFlightHeadCount === 1`).
      mirror.resetMaxInFlightHeadCount();
      mirror.setNextHeadDelayMs(5_300);

      const pollFilterUrl = `${filterPageUrl}&pollMs=5000`;
      const tab = await openTab(cdp, pollFilterUrl);
      const sPoll = await waitForStatus(
        cdp,
        tab.sessionId,
        's.state === "verified" && s.tip && s.tip.height === 206291n && s.filterStatus && s.filterStatus.state === "synced"',
        120_000,
        "Filter Scenario 14 (serialized poll + initial sync)"
      );
      assert.equal(
        mirror.getMaxInFlightHeadCount(),
        1,
        "overlapping poll tick must wait behind in-flight worker task (enqueueWorkerTask)"
      );
      assert.deepEqual(
        sPoll.filterStatus.balances.find((b) => b.firstName === FILTERS_META.fund_first_name).status,
        { tag: "exact", balanceNicks: "60132659n" }
      );

      // Scenario 15: `tamper_detected` gate with configured watchlist refuses filter scans with
      // 0 filter HTTP/RPC requests and untouched confirmed balance.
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
      await waitForStatus(
        cdp,
        tab.sessionId,
        's.state === "tamper_detected"',
        30_000,
        "Filter Scenario 15a (enter tamper_detected)"
      );
      const filterReqsBeforeTamperScan = mirror.filterRequestCount();
      const rpc1ReqsBeforeTamperScan = rpc1.log.length;
      await evalJson(cdp, tab.sessionId, "window.__client.scanFiltersNow(); return true;");
      const sfTamperGate = await waitForStatus(
        cdp,
        tab.sessionId,
        's.filterStatus && s.filterStatus.state === "error" && s.filterStatus.error && s.filterStatus.error.code === "tamper_detected"',
        15_000,
        "Filter Scenario 15b (tamper_detected refuses filter scan)"
      );
      assert.equal(
        mirror.filterRequestCount(),
        filterReqsBeforeTamperScan,
        "tamper_detected worker must make 0 filter mirror requests"
      );
      assert.equal(
        rpc1.log.length,
        rpc1ReqsBeforeTamperScan,
        "tamper_detected worker must make 0 RPC requests"
      );
      assert.deepEqual(
        sfTamperGate.filterStatus.balances.find(
          (b) => b.firstName === FILTERS_META.fund_first_name
        ).status,
        { tag: "exact", balanceNicks: "60132659n" },
        "tamper_detected gate must leave previously confirmed balance untouched"
      );
    });

    // --- Profile 6: Checkpoint-pinned verification, OPFS reload persistence, & conflict tamper ---
    const cp291Bytes = readFileSync(path.resolve(packsDir, "checkpoint_206291.nkc1"));
    const cp291Hex = Buffer.from(cp291Bytes).toString("hex");
    const cpMeta = JSON.parse(readFileSync(path.resolve(packsDir, "checkpoints_meta.json"), "utf8"));
    const expectedCp291Id = cpMeta.cp_206291_json.checkpoint_id;
    mirror.registerPack(`packs/v1/tails/206291-206291-${PACK_V3.prefix}.npk1`, PACK_V3.bytes);
    mirror.registerPack(`packs/v1/blocks/206291-${PACK_V3.prefix}.npk1`, PACK_V3.bytes);

    await runWithFreshProfile(chromeBin, async (cdp) => {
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

      const cpPageUrl = `${app.origin}/?mirror=${encodeURIComponent(mirror.origin)}&checkpoint=${cp291Hex}`;
      const tab1 = await openTab(cdp, cpPageUrl);
      const sPinned = await waitForStatus(
        cdp,
        tab1.sessionId,
        's.state === "verified" && s.tip && s.tip.height === 206293n && s.checkpoint !== null',
        120_000,
        "Checkpoint Scenario 16a (pinned cold verify)"
      );
      assert.equal(sPinned.checkpoint.checkpointId, expectedCp291Id);
      assert.equal(sPinned.checkpoint.height, "206291n");
      assert.equal(sPinned.storage, "opfs");
      await closeTab(cdp, tab1.targetId);

      // Scenario 16b: Reload restores exact pinned checkpoint & all 3 verified headers from scoped OPFS with 0 pack fetches.
      const packReqsBeforeReload = mirror.npk1Count();
      const tab2 = await openTab(cdp, cpPageUrl);
      const sReload = await waitForStatus(
        cdp,
        tab2.sessionId,
        's.state === "verified" && s.restoredFromOpfs === true && s.tip && s.tip.height === 206293n && s.checkpoint !== null',
        120_000,
        "Checkpoint Scenario 16b (pinned OPFS reload)"
      );
      assert.equal(sReload.checkpoint.checkpointId, expectedCp291Id);
      assert.equal(sReload.tip.verifiedHeaderCount, 3);
      assert.equal(
        mirror.npk1Count(),
        packReqsBeforeReload,
        "checkpoint OPFS reload must not re-download packs"
      );
      await closeTab(cdp, tab2.targetId);
    });

    await runWithFreshProfile(chromeBin, async (cdp) => {
      // Scenario 17: Conflicting pack served under pinned #206,291 fails closed with tamper_detected.
      mirror.setHeadJson(
        buildHeadJson({
          firstHeight: 206291,
          lastHeight: 206291,
          aipowCount: 1,
          zkpowCount: 0,
          tipBlockId: exactId291,
          tail: PACK_V3,
          latest: PACK_V3,
        })
      );
      const cpPageUrl = `${app.origin}/?mirror=${encodeURIComponent(mirror.origin)}&checkpoint=${cp291Hex}`;
      const tab = await openTab(cdp, cpPageUrl);
      const sTamper = await waitForStatus(
        cdp,
        tab.sessionId,
        's.state === "tamper_detected"',
        30_000,
        "Checkpoint Scenario 17 (conflicting pack tamper_detected)"
      );
      assert.equal(sTamper.checkpoint.checkpointId, expectedCp291Id);
      assert.equal(sTamper.error.code, "checkpoint_conflict");
      assert.equal(sTamper.error.isTamper, true);
      await closeTab(cdp, tab.targetId);
    });

    const totalS = ((performance.now() - tStart) / 1000).toFixed(1);
    console.log(
      `nocket-web Chromium E2E OK (17/17 PoW + private filter + checkpoint + worker control-plane scenarios under strict CSP) in ${totalS}s ` +
        `(AiPow #206,291=${cold291Ms.toFixed(1)}ms, ZkPow V5 #206,292=${inc292Ms.toFixed(1)}ms, 3-block mixed=${pack3Ms.toFixed(1)}ms)`
    );
  } finally {
    await app.close();
    await rpc1.close();
    await rpc2.close();
    await mirror.close();
  }
}

await main();
