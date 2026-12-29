# `filters/v1` — Compact Block Filter Mirror Specification

Anyone can host `NGF1` compact block filters for Nockchain lite clients. The mirror requires only static HTTP hosting, such as a CDN, Cloudflare R2, or S3.

**Security model:** Clients do not trust the filter mirror or any files it serves. Watched addresses (`Identity::FirstName` / `Identity::LegacyPubkey`) stay strictly on the client device and are never sent to the mirror or to RPC nodes. Clients verify `FilterHeader` chain continuity across independent mirrors, bind each filter's `block_id` to PoW-verified headers where available, and cross-check hit blocks and transactions across `k-of-n` independent RPC endpoints.

---

## 1. Canonical Filter Element Set (`FILT-01`)

Each block at height `H` has one deterministic BIP-158-style Golomb-Coded Set (GCS) filter (`P = 19`, `M = 784_931`, domain-separated `blake3` prefix `"nocket.gcs.v1"`, defined in `crates/nocket-core/src/filter.rs`).

The canonical element set for block `H` is the deduplicated union of:

1. **Coinbase recipients:**
   - For v1 coinbases (`CoinbaseSplit::V1`): `Identity::FirstName(coinbase_v1_first_name(recipient_hash))` for every `(recipient_hash, amount)` entry, where `coinbase_v1_first_name` derives the on-chain note `name.first` (`first:nname(hash:lock(~[[%pkh m=1 {recipient_hash}] [%tim rel=[min=~100 max=~] abs=[~ ~]]]))`, matching `tx-engine.hoon` and `nocket_pow::coinbase_v1_first_name`).
   - For v0 coinbases with expanded entries (`CoinbaseSplit::V0Entries`): `Identity::LegacyPubkey(pubkey)` for every entry.
   - Publishers MUST NOT emit a filter for a block whose v0 coinbase is unexpanded (`CoinbaseSplit::V0Summary`).
2. **Transaction outputs:** `Identity::FirstName(output.target_digest)` for every output of every transaction in `details.tx_ids`.
3. **Transaction inputs:** `Identity::FirstName(input.note_first_name)` for every input of every transaction in `details.tx_ids` (both v0 and v1).

**Empty blocks:** A block with zero touched identities encodes canonically as `element_count = 0` and an empty bitstream (`data = []`).

**Deterministic GCS encoding rule:** `element_count` equals the number of unique validated `Identity` values (`unique.len()`). Each identity is hashed into `[0, element_count * M)` and sorted ascending; hash collisions are preserved and encoded with `delta = 0` rather than deduplicated, guaranteeing byte-identical `NGF1` output across independent publishers.

**Pack limits (`crates/nocket-core/src/filter.rs`):**
- `element_count <= MAX_FILTER_ELEMENTS` (`100_000`)
- Single-block bitstream `<= MAX_FILTER_BYTES` (`524_288` bytes / 512 KiB)
- `1 <= filters_per_batch <= MAX_FILTERS_PER_BATCH` (`2_048`)
- `byte_len <= MAX_FILTER_BATCH_BYTES` (`4_194_304` bytes / 4 MiB)

---

## 2. Filter-Header Chain (`FILT-02`)

Every block filter commits to a BIP-157-style running hash chain so clients can detect withheld or altered filters across independent mirrors using a single 32-byte digest:

```text
filter_hash[h]   = BLAKE3("nocket.filter-hash.v1"
                          || le_u64(height)
                          || block_id_le_40
                          || le_u32(element_count)
                          || le_u32(filter_bytes.len())
                          || filter_bytes)

filter_header[h] = BLAKE3("nocket.filter-header.v1"
                          || filter_hash[h]
                          || prev_filter_header)
```

- At the manifest's `first_height` (height `0` for full-history mirrors, or an aligned epoch boundary such as `40960` (`20 × 2048`, the first epoch boundary after v1 activation at height `39000`) for v1-only mirrors), `prev_filter_header` MUST equal `GENESIS_PREV` (`0000...0000`, 32 zero bytes).
- For every subsequent contiguous height `h`, `prev_filter_header` MUST equal `filter_header[h - 1]`.
- Comparing `prev_filter_header` and `end_filter_header` from a single untrusted mirror proves internal consistency only; anti-withholding security requires chaining from `GENESIS_PREV` (or a locally verified checkpoint) and cross-checking `tip_filter_header` (and epoch `end_filter_header`s) across independent mirrors.

---

## 3. Static Layout & `head.json`

All object `path` values in `head.json` and epoch index files are relative to the **mirror origin root** (`${origin}/${path}`, never `${origin}/filters/v1/${path}`).

Fixed epoch width: `EPOCH_SIZE = 2048` blocks.

### 3.1 `<origin>/filters/v1/head.json`
- Maximum decompressed size: **`16_384` bytes** (`16 KiB`).
- Cache header: `Cache-Control: public, max-age=15`.

```json
{
  "schema_version": 1,
  "network": "mainnet",
  "epoch_size": 2048,
  "first_height": 0,
  "updated_at_unix_s": 1798300000,
  "tip_height": 208677,
  "tip_block_id": "CcD8obtV7LgXR5TGKsEKCMPcmiqNVFBhRKnG1KSCQg4fc7DcNa4wsyr",
  "tip_filter_header": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "index": {
    "path": "filters/v1/index/206847-abcdef0123456789.json",
    "epoch_count": 101,
    "first_height": 0,
    "last_height": 206847,
    "end_filter_header": "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
    "byte_len": 24810,
    "sha256": "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
  },
  "tail": {
    "path": "filters/v1/tails/206848-208677-1122334455667788.ngf1",
    "first_height": 206848,
    "last_height": 208677,
    "prev_filter_header": "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
    "end_filter_header": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "byte_len": 114200,
    "sha256": "1122334455667788112233445566778811223344556677881122334455667788"
  }
}
```

**Manifest continuity invariants:**
- At least one of `index` or `tail` MUST be non-null.
- `first_height % 2048 == 0`.
- If `index` is present and `tail` is null: `index.first_height == head.first_height`, `index.last_height == head.tip_height`, and `index.end_filter_header == head.tip_filter_header`.
- If `index` is null and `tail` is present: `tail.first_height == head.first_height`, `tail.last_height == head.tip_height`, `tail.prev_filter_header == GENESIS_PREV`, and `tail.end_filter_header == head.tip_filter_header`.
- If both `index` and `tail` are present: `index.first_height == head.first_height`, `tail.first_height == index.last_height + 1`, `tail.prev_filter_header == index.end_filter_header`, `tail.last_height == head.tip_height`, and `tail.end_filter_header == head.tip_filter_header`.

### 3.2 `<origin>/filters/v1/index/<last_epoch_end>-<sha256_16>.json`
- Maximum decompressed size: **`262_144` bytes** (`256 KiB`).
- Maximum epoch entries: **`MAX_INDEX_EPOCHS = 1_024`** (> 2 million blocks per index).
- Cache header: `Cache-Control: public, max-age=31536000, immutable`.
- Contains `schema_version: 1`, `network: "mainnet"`, `epoch_size: 2048`, and an ordered contiguous array `epochs` where entry `i` carries `path`, `first_height`, `last_height`, `prev_filter_header`, `end_filter_header`, `byte_len`, and `sha256`, with `epochs[0].prev_filter_header == GENESIS_PREV` and `epochs[i].prev_filter_header == epochs[i - 1].end_filter_header`.

### 3.3 Content-Addressed Immutable `.ngf1` Objects
- Finalized 2,048-block epoch filters: `<origin>/filters/v1/epochs/<first_height>-<last_height>-<sha256_16>.ngf1`
- Rolling tail filters: `<origin>/filters/v1/tails/<first_height>-<last_height>-<sha256_16>.ngf1`
- Cache header: `Cache-Control: public, max-age=31536000, immutable`.

**Required publishing order:**
1. Upload new content-addressed `.ngf1` epoch and tail objects (`epochs/...` and `tails/...`) **first**.
2. If a new finalized epoch closed, upload the new content-addressed `index/...json` **second**.
3. Retain previously referenced `tails/...` and `index/...` objects for at least `10 * head_max_age` (`>= 150` seconds) so in-flight clients reading a cached `head.json` never hit `404`.
4. Atomically overwrite `filters/v1/head.json` **last**.

---

## 4. Path Validation (`FilterPath`)

Clients MUST NOT validate manifest paths via ad-hoc substring checks or prose regexes. Every `path` string MUST be parsed into one of the three supported path types below; every other byte string MUST be rejected:

1. **`FilterPath::Epoch { first_height: u64, last_height: u64, sha256_prefix: [u8; 8] }`**
   - Exact prefix: `filters/v1/epochs/`
   - Canonical decimal `first_height`, literal `-`, canonical decimal `last_height`, literal `-`
   - Alignment: `first_height % 2048 == 0` and `last_height == first_height + 2047`
   - Exact 16 lowercase ASCII hex characters (`0-9`, `a-f`) decoded into `[u8; 8]`
   - Exact suffix: `.ngf1`
2. **`FilterPath::Tail { first_height: u64, last_height: u64, sha256_prefix: [u8; 8] }`**
   - Exact prefix: `filters/v1/tails/`
   - Canonical decimal `first_height`, literal `-`, canonical decimal `last_height`, literal `-`
   - Alignment: `first_height % 2048 == 0`, `first_height <= last_height`, and `last_height - first_height + 1 <= 2048`
   - Exact 16 lowercase ASCII hex characters (`0-9`, `a-f`) decoded into `[u8; 8]`
   - Exact suffix: `.ngf1`
3. **`FilterPath::Index { last_epoch_end: u64, sha256_prefix: [u8; 8] }`**
   - Exact prefix: `filters/v1/index/`
   - Canonical decimal `last_epoch_end`, literal `-`
   - Alignment: `last_epoch_end % 2048 == 2047`
   - Exact 16 lowercase ASCII hex characters (`0-9`, `a-f`) decoded into `[u8; 8]`
   - Exact suffix: `.json`

**Canonical decimal `u64` rule:** Either `"0"` or ASCII digits starting with `'1'..='9'` (no leading zeros, fits `u64`).

**Hash binding:** In every variant, `sha256_prefix` MUST match the first 8 bytes (16 lowercase hex characters) of the object's declared `sha256`.

This parser rejects `.` and `..` path segments, leading `/`, `//`, `\`, `%`, `?`, `#`, `:`, uppercase hex, extra path segments, and scheme/host overrides.

---

## 5. Transport, Privacy & Verification Rules

- **Transport:** HTTPS is required in production (loopback `http://127.0.0.1` / `http://[::1]` allowed for local development only). Clients MUST disable HTTP redirects (`redirect: "error"`).
- **Mirror response headers:**
  - `Access-Control-Allow-Origin: *`
  - Allow `GET` and `HEAD` only
  - `X-Content-Type-Options: nosniff`
- **Response size limits:** Clients MUST enforce `<= 16_384` bytes on `head.json`, `<= 262_144` bytes on `index/...json`, and `<= MAX_FILTER_BATCH_BYTES` (`4 MiB`) on `.ngf1` downloads over the **decompressed** response body (never trusting `Content-Length` alone).
- **Integrity & chain checks:** Downloaded `.ngf1` / index bytes MUST match exact `byte_len` and `SHA-256(bytes) == sha256`, decode canonically via `decode_filter_batch`, match declared `[first_height, last_height]`, and verify `verify_filter_header_chain(prev_filter_header, &filters, end_filter_header)`.
- **Privacy boundary:**
  - Static `.ngf1` epoch and tail downloads reveal zero watchlist information to the mirror.
  - On a local filter hit at height `H`, fetching `GetBlockDetails(height=H)` and `GetTransactionDetails(tx_id)` reveals the matched **block heights** (and client IP/timing) to the queried RPCs, **never** the watched identity itself.
  - Clients MUST NOT silently fall back to `WalletGetBalance(identity)` during private filter scanning, as that sends the raw watched identity over the wire.
- **Verification boundary on hit blocks:**
  - When a PoW-verified `Header` is present for height `H`, `WatchLedger` verifies `Header::tx_ids_root()` and `Header::coinbase_root()` cryptographically against `BlockDetails`.
  - `Header::tx_ids_root()` authenticates the set of `tx_id`s in the block, not the decoded `TransactionDetails` fields returned by public gRPC; per-transaction inputs, outputs, amounts, and fees are authenticated by `k-of-n` cross-checking across independent RPC operators.
