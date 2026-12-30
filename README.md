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

# Verify the proof-of-work in a local NPK1 header pack
nocket verify-pack ./headers.npk1
```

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
| `nocket serve` | Spendable local wallet proxy (`nockchain-wallet`, Iris) | **Sticky-cohort *k*-anonymity** (*k* = `decoys + 1`, default `--privacy-decoys 3`, `--privacy-jitter-ms 150`) over liveness-probed active v1 `first_name` UTXOs (preferring single-page non-whale addresses) harvested asymmetrically across independent upstreams (`h % N == j`, with self-harvest subtraction). Reshuffled per query with mandatory slot-0 + inter-slot CSPRNG jitter and full-cohort completion. | Passive (honest-but-curious) non-colluding upstream model only. Does **not** defeat active fault-injecting Byzantine upstreams or all-upstream collusion. Asymmetric background warmup takes ~20–40s on default mainnet endpoints (failing closed with `Unavailable` until ready; use `--decoy-pool` for instant readiness). Stickiness holds within one `nocket serve` process lifetime (restarting from the same IP rotates cohorts). Continuation pages (`page_token != ""`), network IP metadata (route via Tor/VPN), and `WalletSendTransaction` broadcasts remain visible. Legacy v0 pubkeys require `--privacy-decoys 0`. |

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
