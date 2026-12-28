// Durable Node.js V8 WebAssembly behavioral gate for `nocket-pow` (`TC-05`).
// Instantiates the compiled `wasm32-unknown-unknown` `wasm_verify_harness` binary,
// invokes its exported entry point, and fails with a non-zero exit code on any trap.

import { readFileSync } from "node:fs";
import { gzipSync } from "node:zlib";
import { performance } from "node:perf_hooks";

const wasmPath = process.argv[2];
if (!wasmPath) {
  console.error("usage: node crates/nocket-pow/tests/wasm_verify.mjs <path-to-wasm>");
  process.exit(2);
}

const wasmBytes = readFileSync(wasmPath);
const gzipBytes = gzipSync(wasmBytes, { level: 9 });

const { instance } = await WebAssembly.instantiate(wasmBytes, {});
const entry = instance.exports.main ?? instance.exports._start;
if (typeof entry !== "function") {
  console.error(
    `wasm module missing exported main/_start; exports: ${Object.keys(instance.exports).join(", ")}`
  );
  process.exit(1);
}

const t0 = performance.now();
entry();
const elapsedMs = performance.now() - t0;

console.log(
  `wasm32 V8 gate OK: #147499 (ZkPow V3), #206291->#206292->#206293 (mixed AiPow/ZkPow pack), tamper & replay checks passed in ${elapsedMs.toFixed(1)} ms (harness raw=${wasmBytes.length} B, gzip=${gzipBytes.length} B)`
);
