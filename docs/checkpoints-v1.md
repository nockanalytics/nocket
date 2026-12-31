# `checkpoints/v1` — Checkpoint Specification (`NKC1`)

A checkpoint allows Nockchain lite clients to verify the chain from a known Nockchain block instead of verifying the entire proof-of-work history from genesis. Each checkpoint contains the block's consensus header fields and, optionally, its `FILT-02` filter-header state, and includes a `CheckpointProof`.

**Security model:**
- A `Pinned` checkpoint is an explicit, auditable trust anchor (`schema_version`, `network`, `height`, `block_id`, `parent`, `timestamp`, `epoch_counter`, `target`, `accumulated_work`, optional `filter_anchor`) that lets lite clients skip re-verifying full PoW history from genesis while verifying every block's proof of work and header from the checkpoint forward via local `AiPow` / `ZkPow` verification. A `Pinned` checkpoint MUST be obtained from a trusted source or matched against a previously trusted `checkpoint_id`; merely decoding a valid `Pinned` checkpoint does not establish trust.
- A reserved `StarkV1` proof can be decoded and validated for size for future recursive genesis-to-checkpoint Plonky3 STARK proofs, and **fails closed** with `UnsupportedProofKind` on every verification entry point until recursive verification is enabled.
- Every `CheckpointAnchor` is identified by a proof-agnostic, domain-separated `BLAKE3` digest (`checkpoint_id`), so upgrading a checkpoint from `Pinned` to `StarkV1` preserves the exact same `CheckpointId` provided all anchor fields remain unchanged.

---

## 1. Constants & Limits

Defined in `crates/nocket-core/src/checkpoint.rs`:

| Constant | Value | Meaning |
|---|---|---|
| `NKC1_MAGIC` | `b"NKC1"` (`4` bytes) | Canonical binary magic prefix |
| `CHECKPOINT_SCHEMA_VERSION` | `1` (`u16`) | Supported `NKC1` schema version |
| `CHECKPOINT_ID_DOMAIN` | `b"nocket.checkpoint.v1\0"` | Domain prefix for `CheckpointAnchor::checkpoint_id()` |
| `CHECKPOINT_STARK_V1_DIGEST_DOMAIN` | `b"nocket.checkpoint.stark-v1\0"` | Domain prefix for `StarkV1Proof::digest()` |
| `MAX_STARK_V1_PROOF_BYTES` | `524_288` (`512 KiB`) | Maximum byte length of a reserved `StarkV1` proof payload |
| `MAX_CHECKPOINT_ANCHOR_BYTES` | `256` bytes | Exact maximum canonical byte length of a `CheckpointAnchor` body |
| `MAX_CHECKPOINT_BYTES` | `524_553` bytes | Exact maximum canonical byte length of an `NKC1` blob (`4 + 256 + 1 + 4 + 524_288`) |

Supported wire tags:
- `network`: `0x01` = `Mainnet` (`"mainnet"`)
- `filter_anchor`: `0x00` = `None`, `0x01` = `Some(FilterAnchor)`
- `proof`: `0x01` = `Pinned`, `0x02` = `StarkV1`

---

## 2. `NKC1` Binary Format

All multi-byte integers are **little-endian**, matching `NPK1`, `NGF1`, and `NKS1`. Trailing bytes are not permitted.

| Order | Field | Encoding | Validation Rule |
|---|---|---|---|
| 1 | `magic` | `[u8; 4]` = `b"NKC1"` | Exact match (`BadMagic`) |
| 2 | `schema_version` | `u16 LE` | Must equal `1` (`UnsupportedSchemaVersion`) |
| 3 | `network` | `u8` | Must equal `0x01` (`UnsupportedNetwork`) |
| 4 | `height` | `u64 LE` | Block height |
| 5 | `block_id` | `[u8; 40]` (`5 × u64 LE`) | Every belt `< GOLDILOCKS_P` via `Digest::from_belts` |
| 6 | `parent` | `[u8; 40]` (`5 × u64 LE`) | Every belt `< GOLDILOCKS_P`; MUST differ from `block_id` unconditionally for all heights including `0` (`SelfParentCycle`) |
| 7 | `timestamp` | `u64 LE` | Raw header timestamp (`@da`) |
| 8 | `epoch_counter` | `u64 LE` | Raw header `epoch_counter` |
| 9 | `target` | `u16 LE` len + `[u8; len]` | Canonical trimmed LE `BigNum` (`1..=64` bytes), strictly non-zero (`ZeroTarget`), and `<= MAX_TIP5_ATOM` (`TargetAboveMax`, max 40 bytes) |
| 10 | `accumulated_work` | `u16 LE` len + `[u8; len]` | Canonical trimmed LE `BigNum` (`1..=64` bytes), strictly non-zero (`ZeroAccumulatedWork`) |
| 11 | `filter_anchor` | `u8` tag + optional body | `0x00`: absent; `0x01`: `first_height (u64 LE)` + `filter_header ([u8; 32])` with `first_height % 2048 == 0`, `first_height <= height`, and `filter_header != [0u8; 32]` (`ZeroFilterHeader`); any other tag fails closed |
| 12 | `proof` | `u8` tag + optional body | `0x01` (`Pinned`): 0 bytes; `0x02` (`StarkV1`): `proof_len (u32 LE)` (`1..=MAX_STARK_V1_PROOF_BYTES`) + `[u8; proof_len]`; any other tag fails closed |
| EOF | — | exact end | `offset == bytes.len()` (`TrailingBytes`) |

### 2.1 Decoder Validation
- Decoders MUST reject `bytes.len() > MAX_CHECKPOINT_BYTES` in O(1) before reading or allocating.
- For `StarkV1`, decoders MUST check `proof_len == 0` (`EmptyProofPayload`), `proof_len > MAX_STARK_V1_PROOF_BYTES` (`ProofTooLarge`), remaining slice length (`Truncated`), and exact EOF (`TrailingBytes`) **before** allocating the proof buffer.
- `target` is bounded by `MAX_TIP5_ATOM` (`P^5 - 1`, 40 bytes) rather than AiPow's `2^232 - 1` bound because checkpoints may anchor `ZkPow` blocks.
- `height`, `timestamp`, and `epoch_counter` are unconstrained wire `u64`s at the `NKC1` layer (extension uses `checked_add(1)` to prevent `u64::MAX` overflow); full PoW header verification in `nocket-pow` enforces `< GOLDILOCKS_P` on live headers.

### 2.2 `checkpoint_id` & `StarkV1` Digest Domain Separation
- **`checkpoint_id`:** `BLAKE3(b"nocket.checkpoint.v1\0" || canonical_anchor_body)`, where `canonical_anchor_body` is wire items `2..=11` (`schema_version` through the end of `filter_anchor`, excluding `NKC1_MAGIC` and `proof`). Because every field in `2..=11` is fixed-width or self-delimited (`u16` length prefix or `u8` tag), the preimage is strictly prefix-free and injective.
- **`StarkV1Proof::digest`:** `BLAKE3(b"nocket.checkpoint.stark-v1\0" || proof_bytes)`.
- Both trailing-NUL domain tags are prefix-disjoint from each other and from all other `BLAKE3` hashes in `nocket-core` and `nocket-pow` (`nocket.gcs.v1`, `nocket.filter-hash.v1`, `nocket.filter-header.v1`, setup table digests, jammed cells).

---

## 3. JSON Representation

`Checkpoint::to_json()` emits single-line canonical JSON with fixed ASCII key order. Every `u64` value (`height`, `timestamp`, `epoch_counter`, `filter_anchor.first_height`) is serialized as a base-10 decimal string so JavaScript `JSON.parse` / `BigInt` loses zero precision even for Hoon `@da` timestamps (`~9.22e18 > 2^53`) or arbitrary `u64` values. `target_hex` and `accumulated_work_hex` use trimmed big-endian lowercase `"0x..."` hex (`format_bignum_be_hex`).

```json
{"schema_version":1,"network":"mainnet","checkpoint_id":"<64-lower-hex>","height":"206292","block_id":"<base58>","parent":"<base58>","timestamp":"<u64-dec>","epoch_counter":"<u64-dec>","target_hex":"0x<be-hex>","accumulated_work_hex":"0x<be-hex>","filter_anchor":{"first_height":"204800","filter_header":"<64-lower-hex>"},"proof":{"tag":"pinned"}}
```

- When `filter_anchor` is absent: `"filter_anchor":null`.
- When `proof` is `StarkV1`: `"proof":{"tag":"stark_v1","byte_len":<usize>,"digest":"<64-lower-hex>"}`, where `digest` is lowercase hex of `StarkV1Proof::digest()`.

---

## 4. Continuity & Verification Rules

Every verification function executes `checkpoint.verify_proof()?` **first**, failing closed with `UnsupportedProofKind` on `StarkV1` before inspecting pack, header, or filter bytes.

### 4.1 Header & `NPK1` Pack Binding
A contiguous non-empty window `[first_h ..= last_h]` (`1 <= len <= MAX_HEADERS_PER_PACK`, consecutive heights, `cur.parent == prev.block_id`, and `cur.accumulated_work == prev.accumulated_work.checked_add(block_work(cur))`) binds to `checkpoint` in exactly one of two ways:

1. **Inclusion (`first_h <= anchor.height <= last_h`):**
   - The header at `anchor.height` MUST match all six consensus fields of `anchor` exactly: `block_id`, `parent`, `timestamp`, `epoch_counter`, `target`, and `accumulated_work`.
   - Headers below `anchor.height` are authenticated backward by Tip5 `parent` linkage; headers above `anchor.height` are authenticated forward by PoW + `parent` + exact `block_work`.
2. **Immediate Extension (`anchor.height.checked_add(1) == Some(first_h)`):**
   - The first header MUST satisfy `first.parent == anchor.block_id` and `first.accumulated_work == anchor.accumulated_work.checked_add(block_work(first.height, first.pow_kind, first.target))`.
3. **Any other range** (gap above `anchor.height + 1`, or window ending before `anchor.height`): fails closed with `DiscontinuousRange`.

For untrusted `NPK1` packs (`verify_pack_against_checkpoint`):
1. Enforces `pack_bytes.len() <= MAX_PROOF_PACK_BYTES` and an O(1) pre-parse `NPK1` 8-byte header count check (`1 <= count <= MAX_HEADERS_PER_PACK`) before calling `nocket_pow::split_header_pack`.
2. Runs the exact same range classification and header and accumulated work checks against `SplitPackEntry`s **before** invoking `nocket_pow::verify_header_pack` (rejects invalid packs before verifying STARK proofs).
3. Runs full `verify_header_pack` and then `verify_headers_against_checkpoint` (which also verifies `timestamp` and `epoch_counter` on `Included`).

### 4.2 `FILT-02` Filter-Chain Binding & Trust Boundary
`verify_filter_header_against_checkpoint(checkpoint, prev_filter_header, filters)`:
1. Requires `checkpoint.verify_proof()?` and `Some(fa) = checkpoint.anchor().filter_anchor()`.
2. Validates `!filters.is_empty()`, `filters.len() <= MAX_FILTERS_PER_BATCH`, and strict height contiguity across `filters` **before** branching on `[first_h ..= last_h]`.
3. Single canonical `prev_filter_header` representation:
   - **Immediate Extension (`anchor.height + 1 == first_h`):** `prev_filter_header` MUST be `None` (else `UnexpectedPrevFilterHeader`); chains forward from `fa.filter_header()`.
   - **Inclusion (`first_h <= anchor.height <= last_h`):**
     - Requires `first_h >= fa.first_height()`.
     - When `first_h == fa.first_height()`: `prev_filter_header` MUST be `None` (mapped once to `FilterHeader::GENESIS_PREV`; any `Some(_)` including `Some(GENESIS_PREV)` fails with `InvalidFilterGenesisPrev`).
     - When `first_h > fa.first_height()`: `prev_filter_header` MUST be `Some(p)` (else `MissingPrevFilterHeader`).
     - Verifies `filters[idx].block_id() == anchor.block_id()`, computes `at_anchor = compute_filter_header_chain(prev, &filters[..=idx])`, asserts `at_anchor == fa.filter_header()`, and if `idx + 1 < filters.len()` chains forward through the suffix.

**Post-checkpoint filter trust boundary:** Filters at heights `<= anchor.height` are cryptographically authenticated against `fa.filter_header()` via `BLAKE3` second-preimage resistance. Filters at heights `> anchor.height` (the `Extended` case and the `filters[idx + 1..]` suffix of `Included`) only chain forward from `fa.filter_header()` and do **not** prove post-checkpoint block inclusion or prevent filter withholding; callers MUST still cross-check post-checkpoint filters against PoW-verified headers and/or independent mirrors.

---

## 5. `NKS1` Persistence & Anti-Downgrade Rules

When a `KernelState` has a pinned `Checkpoint`, `NKS1` persists the checkpoint inside anchor tag `0x03` (`ANCHOR_TAG_CHECKPOINT`) while keeping the `NKS1` magic header unchanged for backwards compatibility with unpinned saves (`0x00`, `0x01`, `0x02`):

1. `anchor_tag = 0x03`
2. `nkc1_len` (`u32 LE`, `1..=MAX_CHECKPOINT_BYTES`) + canonical `NKC1` bytes
3. `inner_anchor_tag` (`0x00` = none, `0x01` = raw tip page, `0x02` = raw `NPK1` pack; nested `0x03` is rejected) + optional inner proof bytes
4. Exact end of file (trailing bytes are not permitted)

**Re-verification & anti-downgrade guarantees:**
- Every saved inner page or `NPK1` pack MUST cryptographically bind (`Included` or `Extended`) to the saved checkpoint during `KernelState::on_load`.
- Callers that require a specific pinned checkpoint MUST restore state with `KernelState::on_load_with_checkpoint(bytes, expected_checkpoint)`, which rejects unpinned saves (`CheckpointDowngrade`) and mismatched checkpoints (`CheckpointMismatch`) before running any STARK verification.
- **Persistence horizon:** Because `NKS1` re-verifies an unbroken proof chain from the checkpoint to the saved tip inside a single `<= MAX_PROOF_PACK_BYTES` (4 MiB, roughly 30 mainnet blocks) `NPK1` pack, a long-running session that advances past the 4 MiB horizon continues verifying blocks in memory while `on_save()` returns `SaveError::AnchorTooLarge` rather than saving a shorter, stale tip.
- **Browser storage isolation:** Browser clients scope persisted state per checkpoint (`state-<checkpoint_id>.nks1`) and isolate leader locks and `BroadcastChannel` traffic by checkpoint so pinned and unpinned tabs cannot interfere with one another.
