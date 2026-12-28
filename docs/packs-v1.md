# `packs/v1` — Proof-Pack Mirror Specification

Anyone can host `NPK1` proof packs for Nockchain lite clients. The mirror requires only static HTTP hosting, such as a CDN, Cloudflare R2, or S3.

**Security model:** Clients do not trust the mirror or any files it serves. Every header's Tip5 block ID, parent link, target, accumulated work, and `AiPow` or `ZkPow` proof is verified locally using `nocket-core` and `nocket-pow` before accepting a chain tip.

---

## 1. Canonical Pack Descriptor

Every verified `NPK1` pack has a descriptor derived from `nocket_core::reducer::PackedProofPack` plus byte length (`byte_len`) and SHA-256 (`sha256`) calculated from the file (matching `nocket pack --json`):

| Field | Type | Meaning |
|---|---|---|
| `first_height` | `u64` | Height of the first header in the pack |
| `last_height` | `u64` | Height of the last (tip) header in the pack |
| `count` | `u32` | Number of consecutive headers (`last_height - first_height + 1 == aipow_count + zkpow_count`) |
| `aipow_count` | `u32` | Number of `AiPow` headers in the pack |
| `zkpow_count` | `u32` | Number of `ZkPow` headers in the pack |
| `tip_block_id` | `string` | Canonical base58 Tip5 digest of the last header |
| `byte_len` | `u64` | Exact byte length of the `.npk1` file |
| `sha256` | `string` | Lowercase 64-character hex SHA-256 of the `.npk1` bytes |

Pack limits (`crates/nocket-core/src/reducer.rs`):
- `1 <= count <= MAX_HEADERS_PER_PACK` (`2_048`)
- `byte_len <= MAX_PROOF_PACK_BYTES` (`4_194_304` bytes / 4 MiB)

Recommended pack size: a rolling tail of `N = 12` blocks (~1.6 MiB) balances cold browser sync speed and pack size while staying well below `MAX_PROOF_PACK_BYTES`.

---

## 2. Static Layout & `head.json`

All object `path` values in `head.json` are relative to the **mirror origin root** (`${origin}/${path}`, never `${origin}/packs/v1/${path}`).

### 2.1 `<origin>/packs/v1/head.json`
- Maximum decompressed size: **`16_384` bytes** (`16 KiB`).
- Cache header: `Cache-Control: public, max-age=15`.

```json
{
  "schema_version": 1,
  "network": "mainnet",
  "updated_at_unix_s": 1798300000,
  "tail": {
    "path": "packs/v1/tails/207318-207329-0123456789abcdef.npk1",
    "first_height": 207318,
    "last_height": 207329,
    "count": 12,
    "aipow_count": 8,
    "zkpow_count": 4,
    "tip_block_id": "CcD8obtV7LgXR5TGKsEKCMPcmiqNVFBhRKnG1KSCQg4fc7DcNa4wsyr",
    "byte_len": 1644214,
    "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  },
  "latest_block": {
    "path": "packs/v1/blocks/207329-fedcba9876543210.npk1",
    "byte_len": 116656,
    "sha256": "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
  }
}
```

`latest_block` deliberately does **not** duplicate `height` or `block_id`. Its height is encoded in its typed `PackPath::Block` path (and MUST equal `tail.last_height`), and its verified header `block_id` MUST equal `tail.tip_block_id`.

### 2.2 Content-Addressed Immutable `.npk1` Objects
- Rolling tail packs: `<origin>/packs/v1/tails/<first_height>-<last_height>-<sha256_16>.npk1`
- Single-block packs: `<origin>/packs/v1/blocks/<height>-<sha256_16>.npk1`
- Cache header: `Cache-Control: public, max-age=31536000, immutable`.

**Required publishing order:**
1. Upload the new content-addressed `.npk1` files (`blocks/...` and `tails/...`) **first**.
2. Retain previously referenced `tails/...` objects for at least `10 * head_max_age` (`>= 150` seconds) so in-flight clients reading a cached `head.json` never hit `404` or a mismatched digest.
3. Atomically overwrite `packs/v1/head.json` **last**.

---

## 3. Path Validation (`PackPath`)

Clients MUST NOT validate manifest paths via ad-hoc substring checks or prose regexes. Every `path` string MUST be parsed into one of the two supported path types below; every other byte string MUST be rejected:

1. **`PackPath::Tail { first_height: u64, last_height: u64, sha256_prefix: [u8; 8] }`**
   - Exact prefix: `packs/v1/tails/`
   - Canonical decimal `first_height`, literal `-`, canonical decimal `last_height` (`first_height <= last_height`), literal `-`
   - Exact 16 lowercase ASCII hex characters (`0-9`, `a-f`) decoded into `[u8; 8]`
   - Exact suffix: `.npk1`
2. **`PackPath::Block { height: u64, sha256_prefix: [u8; 8] }`**
   - Exact prefix: `packs/v1/blocks/`
   - Canonical decimal `height`, literal `-`
   - Exact 16 lowercase ASCII hex characters (`0-9`, `a-f`) decoded into `[u8; 8]`
   - Exact suffix: `.npk1`

**Canonical decimal `u64` rule:** Either `"0"` or ASCII digits starting with `'1'..='9'` (no leading zeros, fits `u64`).

This parser rejects `.` and `..` path segments, leading `/`, `//`, `\`, `%`, `?`, `#`, `:`, uppercase hex, extra path segments, and scheme/host overrides.

---

## 4. Transport, CORS & Client Verification Rules

- **Transport:** HTTPS is required in production (loopback `http://127.0.0.1` / `http://[::1]` allowed for local development only). Clients MUST disable HTTP redirects (`redirect: "error"`) to prevent cross-origin redirect escapes.
- **Mirror response headers:**
  - `Access-Control-Allow-Origin: *`
  - Allow `GET` and `HEAD` only
  - `X-Content-Type-Options: nosniff`
- **Response size limits:** Clients MUST enforce `<= 16_384` bytes on `head.json` and `<= MAX_PROOF_PACK_BYTES` (`4 MiB`) on `.npk1` downloads over the **decompressed** response body (never trusting `Content-Length` alone).
- **Manifest consistency checks (before passing bytes to `nocket-core`):**
  1. `schema_version === 1` and `network === "mainnet"`.
  2. `tail.path` parses as `PackPath::Tail` whose `(first_height, last_height, sha256_prefix)` match `tail.first_height`, `tail.last_height`, and the first 16 hex chars of `tail.sha256`.
  3. `latest_block.path` parses as `PackPath::Block` whose `(height, sha256_prefix)` match `tail.last_height` and the first 16 hex chars of `latest_block.sha256`.
  4. `tail.count === tail.last_height - tail.first_height + 1`, `tail.count === tail.aipow_count + tail.zkpow_count`, `1 <= tail.count <= MAX_HEADERS_PER_PACK`, and both `byte_len` values are `<= MAX_PROOF_PACK_BYTES`.
  5. Downloaded `.npk1` byte length equals `byte_len` and `SHA-256(bytes)` equals `sha256`. On mismatch, clients MUST fail closed and retry/failover — `sha256` is an integrity/caching check only and **never** a trust anchor.
- **Post-verification cross-check:** After `nocket-core` verifies the pack (`Event::ProofPack` -> `Card::ProofPackVerified`), clients MUST confirm the verified `first_height`, `last_height`, and `tip.block_id` match the manifest.
- **Eclipse / withholding threat model:** Local PoW verification prevents any compromised mirror from forging blocks or inflating work, but a single mirror can still withhold the latest tip or serve a stale/minority chain. Checking `(accumulated_work, height)` across multiple independent mirrors or public gRPC-Web endpoints helps detect stale or withheld chain tips by comparing independent sources.
