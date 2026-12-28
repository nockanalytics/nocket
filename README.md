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
