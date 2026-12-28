# Security Policy

## Reporting a Vulnerability

Do not open public issues for suspected security vulnerabilities. Report privately via GitHub Security Advisories with reproduction steps, affected crate/version, and impact.

## Security Invariants

1. **Fail-closed verification:** Multi-RPC quorum verification and cryptographic proof checks never silently fall back to an unverified or single-operator response when quorum or proof verification fails.
2. **Zero telemetry and zero PII in logs:** Nocket must never emit telemetry or log user addresses, balances, note names, lock roots, or raw transaction payloads.
3. **No unsafe code:** Workspace lints forbid `unsafe` (`unsafe_code = "forbid"`), `unwrap`, `expect`, `dbg!`, `todo!`, and `unimplemented!`.
4. **Browser custody boundary:** Web/WASM builds act strictly as verifiers and watch-only coordinators; raw private keys are never persisted in browser storage.
