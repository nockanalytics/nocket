# Nocket

Nocket is a lightweight verifier for Nockchain. It compares data from independent RPC nodes, verifies proof-of-work locally, and provides a local verifying gRPC proxy for existing wallets.

The verification core runs natively and in the browser through WebAssembly.

## Quickstart

By default, `nocket` connects to two independent mainnet gRPC providers over TLS and requires both to agree:

- `https://grpc.nockanalytics.com`
- `https://api.nockscan.com`

```bash
# Check the chain tip and recent blocks
nocket status

# Look up a block by height or block ID
nocket block 205500

# Look up a transaction
nocket tx <BASE58_TX_ID>

# Check a balance by v1 first-name digest or legacy v0 public key
nocket balance <BASE58_FIRST_NAME_OR_PUBKEY>

# Privately scan a v1 first-name balance locally using NGF1 compact block filters
# (watched addresses never leave the device)
nocket scan --first-name <BASE58_FIRST_NAME>

# Verify the proof-of-work in a local NPK1 header pack (offline)
nocket verify-pack ./headers.npk1

# Build and verify a canonical NKC1 checkpoint offline
nocket build-checkpoint --pack ./headers.npk1 --out ./checkpoint.nkc1
nocket verify-checkpoint ./checkpoint.nkc1 --pack ./headers.npk1

# Pin a private scan to an NKC1 checkpoint (and optional checkpoint ID)
nocket scan --first-name <BASE58_FIRST_NAME> \
  --checkpoint ./checkpoint.nkc1 \
  --expected-checkpoint-id <64_LOWER_HEX_CHECKPOINT_ID>
```

## Checkpoints (`NKC1`)

`nocket` supports deterministic, offline-verifiable `NKC1` checkpoints (`docs/checkpoints-v1.md`) to pin chain history and optional `FILT-02` filter-stream commitments across CLI commands:

```bash
# Mint a Pinned NKC1 checkpoint from a PoW-verified NPK1 pack (or --page <RAW_JAM>)
# with an optional caller-asserted FILT-02 filter anchor:
nocket build-checkpoint --pack ./headers.npk1 \
  --filter-first-height 40960 \
  --filter-header <64_LOWER_HEX_FILTER_HEADER> \
  --out ./checkpoint.nkc1

# Verify an NKC1 checkpoint offline against an expected checkpoint_id, NPK1 pack, and NGF1 filter batch:
nocket verify-checkpoint ./checkpoint.nkc1 \
  --expected-checkpoint-id <64_LOWER_HEX_CHECKPOINT_ID> \
  --pack ./headers.npk1 \
  --filters ./filters.ngf1 \
  --prev-filter-header <64_LOWER_HEX_PREV_FILTER_HEADER>

# Verify an NPK1 proof pack offline and bind it against a checkpoint:
nocket verify-pack ./headers.npk1 --checkpoint ./checkpoint.nkc1

# Pin a private scan to a checkpoint:
nocket scan --first-name <BASE58_FIRST_NAME> \
  --checkpoint ./checkpoint.nkc1 \
  --expected-checkpoint-id <64_LOWER_HEX_CHECKPOINT_ID>
```

### Checkpoint Trust Boundaries

- **`Pinned` vs. `StarkV1`:** v1 builds and verifies `Pinned` checkpoints whose `checkpoint_id` (BLAKE3 over the canonical anchor payload) is compared out-of-band (or via `--expected-checkpoint-id`). The reserved `StarkV1` proof kind fails closed (`exit 4`) until a verified recursive proof format is standardized.
- **Caller-asserted `--filter-header`:** `nocket build-checkpoint` PoW-verifies the block header from `--pack` or `--page` locally, but does **not** compute or verify `--filter-header` against `NGF1` batches. Always authenticate filter anchors via `nocket verify-checkpoint --filters` (and `--pack` to cross-check post-checkpoint `block_id`s).
- **Header-only checkpoints & post-checkpoint filters:** A header-only checkpoint (omitting `--filter-first-height` / `--filter-header`) pins `block_id` and consensus header fields at the checkpoint height but does not authenticate GCS filter contents. Because Nockchain PoW block headers do not commit to GCS filters, PoW `--proof-pack` headers bind `block_id`s only and do **not** prove filter completeness against empty-filter omission by a single malicious mirror; full filter completeness requires an audited `FilterAnchor` or independent multi-mirror filter-header cross-checking.

## Local gRPC Proxy

Use `nockchain-wallet` without modification by pointing it at a local verifying proxy.

Start the proxy:

```bash
nocket serve --listen 127.0.0.1:50051
```

Connect your wallet:

```bash
nockchain-wallet --client public \
  --public-grpc-server-addr http://127.0.0.1:50051 \
  list-notes
```

The proxy checks responses against independent upstream nodes before returning them to the wallet. If the nodes disagree on consensus state, it returns a gRPC `DATA_LOSS` error instead of forwarding the response.

The proxy only listens on loopback addresses (`127.0.0.1` or `[::1]`).

### Privacy Modes & Honest Guarantees

| Command | Use Case | Privacy Model | Key Limits |
|---|---|---|---|
| `nocket scan` | Watch-only balance verification | **Zero watched addresses on wire (`PRIV-01`):** scans `NGF1` compact block filters locally and fetches only matched block heights and transaction IDs across multi-RPC quorum. | Watch-only (`GetTransactionDetails` omits `name.last` and jammed `note_data` needed to sign spends). |
| `nocket serve` | Spendable local wallet proxy (`nockchain-wallet`, Iris) | **Sticky-cohort *k*-anonymity** (*k* = `decoys + 1`, default `--privacy-decoys 3`, `--privacy-jitter-ms 150`) over liveness-probed active v1 `first_name` UTXOs (preferring historical single-page non-whale tx outputs, capping recent tip outputs to <= 20%) harvested asymmetrically across independent upstreams using a per-session keyed SHA-256 height partition (with self-harvest subtraction). Assigns sibling-safe disjoint cohorts per identity, reshuffles every page (including continuation `page 2+`) with mandatory slot-0 + inter-slot CSPRNG jitter and full-cohort completion, and disables automatic `HeightSkew` retries (closing the active retry binary-search oracle). | Passive (honest-but-curious) non-colluding upstream model only. Does **not** defeat all-upstream collusion; consuming wallets must **not** auto-retry `WalletGetBalance` on `Unavailable`/`height_skew` (wait for the next scheduled poll interval) and must **not** short-circuit multi-address poll loops on one address's error. Asymmetric background warmup takes ~20–45s on default mainnet endpoints (failing closed with `Unavailable` until ready; use `--decoy-pool` for instant readiness). Stickiness holds within one `nocket serve` process lifetime (restarting from the same IP rotates cohorts). On `page 2+`, an upstream inspecting `page_token != ""` distinguishes paginated requests from single-page decoys, and unpadded gRPC-over-TLS record length reveals the longer paginated slot index to a network observer (without plaintext `first_name`). On tx-sparse chains, fallback coinbase decoys are distinguishable from tx outputs by chain indexers. Network IP metadata (route via Tor/VPN) and `WalletSendTransaction` broadcasts remain visible. Legacy v0 pubkeys require `--privacy-decoys 0`. |

Proxy privacy options on `nocket serve`:

- `--privacy-decoys <N>` (`0..=15`, default `3`; pass `0` to disable decoy cover or query legacy v0 pubkeys).
- `--privacy-jitter-ms <MS>` (`0..=2000`, default `150` when `--privacy-decoys > 0`). Expected per-page latency is roughly `(decoys + 1) * (rpc_rtt + jitter / 2)`.
- `--decoy-pool <PATH>`: optional static newline-separated Base58 v1 `first_name` file (required if running `--privacy-decoys > 0` with a single upstream, and recommended in 2-of-2 setups if you do not trust upstreams against decoy poisoning).

## Workspace

| Crate | Purpose |
|---|---|
| `nocket-proto` | Protobuf types for `nockchain.public.v2` and `common/{v1,v2}`, canonical RPC paths, and optional native Tonic stubs. |
| `nocket-pow` | Cryptographic verification, including pure-Rust Tip5, header and work types, the embedded 28-key `ctx-v4` AI-PoW verifier, and NPK1 proof packs. |
| `nocket-core` | State management, v1/v2 wire format normalization, configurable k-of-n quorum checks, divergence detection, NGF1 compact filters, and NKS1 state persistence for untrusted input. |
| `nocket-proxy` | Native CLI and local verifying gRPC proxy using Tonic, Rustls, and WebPKI roots. |

The `proto`, `pow`, and `core` crates support `no_std` with `alloc` and can compile to `wasm32` without native networking dependencies.

State transitions in `nocket-core` use a pure reducer: `(state, event) -> (state, cards)`.

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Verification successful or clean server shutdown. |
| `2` | Invalid arguments, configuration, or input file. |
| `3` | Protocol divergence between upstream nodes. |
| `4` | Quorum not met, unresolved chain skew, timeout, or failed PoW verification. |

## Release Checksums

Tagged releases include reproducible `.tar.gz` archives and a `SHA256SUMS.txt` file for:

- macOS (Apple Silicon)
- macOS (Intel)
- Linux (x86-64)

Verify the downloaded archive:

```bash
# macOS
shasum -a 256 -c SHA256SUMS.txt --ignore-missing

# Linux
sha256sum -c SHA256SUMS.txt --ignore-missing
```

## Development

The Rust toolchain, `rustfmt`, `clippy`, and `wasm32-unknown-unknown` target are pinned in `rust-toolchain.toml`.

Install `protoc` and make it available on `PATH` or through the `PROTOC` environment variable.

### Formatting and linting

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy -p nocket-proto --features native-tonic --all-targets --locked -- -D warnings
```

### Tests

```bash
cargo test --workspace --locked
cargo test -p nocket-proto --features native-tonic --locked
```

### WebAssembly builds

```bash
cargo build --target wasm32-unknown-unknown \
  -p nocket-pow -p nocket-proto -p nocket-core --locked

cargo build --release --target wasm32-unknown-unknown \
  -p nocket-pow -p nocket-proto -p nocket-core --locked
```

## License

Dual-licensed under MIT or Apache-2.0. See `LICENSE-MIT` and `LICENSE-APACHE`.
