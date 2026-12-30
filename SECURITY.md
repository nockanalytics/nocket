# Security Policy

## Reporting a Vulnerability

Do not open public issues for suspected security vulnerabilities. Report privately via GitHub Security Advisories with reproduction steps, affected crate/version, and impact.

## Security Invariants

1. **Fail-closed verification:** Multi-RPC quorum verification and cryptographic proof checks never silently fall back to an unverified or single-operator response when quorum or proof verification fails.
2. **Zero telemetry and zero PII in logs:** Nocket must never emit telemetry or log user addresses, balances, note names, lock roots, or raw transaction payloads.
3. **No unsafe code:** Workspace lints forbid `unsafe` (`unsafe_code = "forbid"`), `unwrap`, `expect`, `dbg!`, `todo!`, and `unimplemented!`.
4. **Browser custody boundary:** Web/WASM builds act strictly as verifiers and watch-only coordinators; raw private keys are never persisted in browser storage.
5. **Fail-closed proxy privacy (`nocket serve`):** When `--privacy-decoys > 0`, `nocket serve` refuses to silently fall back to unmasked `WalletGetBalance` queries if decoy pools are unavailable, refuses legacy v0 pubkey selectors (pass `--privacy-decoys 0` explicitly), uses identical `rpc_timeout` and `PageRequest` framing across real and decoy slots, and completes all decoy slots before returning.

## Privacy Threat Model & Boundaries

- **`nocket scan` (watch-only):** Watched v1 `first_name` identities stay strictly inside the local process and never appear in outbound mirror or gRPC requests (`PRIV-01`).
- **`nocket serve` (spendable local wallet proxy):** Because `nockchain.public.v2.GetTransactionDetails` does not return `NoteV1.name.last` or jammed `note_data`, spendable wallets must still issue `WalletGetBalance`. With `--privacy-decoys > 0`, `nocket serve` provides sticky-cohort *k*-anonymity (*k* = `decoys + 1`) against **passive (honest-but-curious), non-colluding upstream operators**:
  - **Protected against:** Single-query address identification, zero-balance decoy filtering (all harvested decoys are liveness-probed active v1 UTXOs, preferring single-page non-whale addresses), hardcoded-list subtraction, harvest-correlation (disjoint `h % N == j` cross-upstream harvesting with explicit self-harvest subtraction), within-session multi-poll set-intersection, `PageRequest` fingerprinting, tarpit timeout differentiation, and early-abort cancellation side-channels.
  - **Explicitly NOT protected against:**
    - Active fault-injecting Byzantine upstreams (e.g., selectively injecting `HeightSkew` on subsets of a cohort) or all-upstream collusion.
    - Cross-restart intersection if `nocket serve` is restarted from the same IP address (fresh `session_salt` rotates cohorts per process lifetime).
    - Single-upstream decoy poisoning in 2-of-2 setups (use `--decoy-pool` or `N >= 3` independent upstreams to mitigate).
    - Simultaneous multi-address wallet bursts approaching `~pool_size / decoy_count` addresses (decoy frequency collisions increase above that threshold).
    - Multi-page pagination continuation cursors (`page_token != ""`), network/IP metadata (use Tor or a VPN), and signed transaction broadcasts (`WalletSendTransaction` / `TransactionAccepted`).
