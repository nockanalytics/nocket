//! End-to-end hermetic subprocess integration tests for `NKC1` CLI checkpoint commands & pinning
//! (T1, T2, T3) using real mainnet PoW fixtures (`#147,499`, `#205,500`–`#205,501`, `#206,291`–`#206,293`).
//!
//! - T1: `build-checkpoint` (`--pack` and `--page` byte-identical determinism), `verify-checkpoint`
//!   (`--expected-checkpoint-id`, `--pack`, `--filters`, `--prev-filter-header`), and offline
//!   `verify-pack --checkpoint` (preserving exact 4-line unpinned human output + decimal-string JSON).
//! - T2: Fail-closed security & tamper matrix — forged post-checkpoint filter cross-checked against
//!   `--pack` (`SEC-01`), wrong/redacted `--expected-checkpoint-id`, `StarkV1` proof refusal BEFORE
//!   ID pin check across all three commands, bit-flip/trailing-byte/oversized/symlinked `.nkc1`,
//!   discontinuous pack, missing/unexpected `--prev-filter-header`, and out-of-range `--height`.
//! - T3: `nocket scan --checkpoint` consuming the real `build-checkpoint` subprocess artifact with
//!   `PRIV-01` wire silence, exact mainnet balance, `pack_binding`, and fail-closed refusals on
//!   tampered mirror filter, stale mirror tip, header-only checkpoint preceding `mirror.first_height`,
//!   discontinuous `--proof-pack`, and tampered hit-block consensus `timestamp` (`SEC-03`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use nocket_core::checkpoint::{
    format_bignum_be_hex, Checkpoint, CheckpointProof, FilterAnchor, Network, StarkV1Proof,
    MAX_CHECKPOINT_BYTES,
};
use nocket_core::filter::{
    compute_filter_header_chain, encode_filter_batch, BlockFilter, FilterHeader,
};
use nocket_core::rpc::Identity;
use nocket_core::Digest;
use nocket_proto::common::v1 as pb_v1;
use nocket_proto::public::v2 as pb_pub;
use nocket_proto::public::v2::nockchain_block_service_server::{
    NockchainBlockService, NockchainBlockServiceServer,
};
use nocket_proto::public::v2::nockchain_service_server::{
    NockchainService, NockchainServiceServer,
};
use nocket_proxy::filter_mirror::Sha256Hex;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::Server;
use tonic::{Request, Response, Status};

const MAINNET_147499_ZKPOW: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_zkpow_147499.jam");
const MAINNET_205500_AIPOW: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_aipow_205500.jam");
const MAINNET_205501_AIPOW: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_aipow_205501.jam");
const MAINNET_206291_AIPOW: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_aipow_206291.jam");
const MAINNET_206292_ZKPOW: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_zkpow_206292.jam");
const MAINNET_206293_AIPOW: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_aipow_206293.jam");

const FUND_FIRST_NAME_B58: &str = "8TvVfU7sbFoY8qV53ffUdBag7Kcqw8LXjsnYgY71nQ1biWE6giRYzkn";
const PROTOCOL_FUND_PKH_B58: &str = "9EhcJiGhAPcWLYrR9DL4ZPjU2Z9XT6FT2ZFkEEwmSQv7ES2TMC7p6Up";
const MINER_PKH_B58: &str = "8VcYwRR5uzvBpYSDYqmek2jTLUhHckjVQ1vZ5EbWjPg7d8gNavecgoF";

fn must<T, E: std::fmt::Debug>(res: Result<T, E>, ctx: &str) -> T {
    match res {
        Ok(v) => v,
        Err(e) => panic!("{ctx}: {e:?}"),
    }
}

fn d(seed: u64) -> Digest {
    must(
        Digest::from_belts([seed, seed + 1, seed + 2, seed + 3, seed + 4]),
        "valid digest",
    )
}

fn unique_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|dur| dur.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "nocket_ckpt_cli_{label}_{}_{nanos}",
        std::process::id()
    ));
    must(fs::create_dir(&dir), "create temp dir");
    dir
}

fn nocket_bin() -> &'static str {
    env!("CARGO_BIN_EXE_nocket")
}

fn run_nocket_sync(args: &[&str]) -> Output {
    must(Command::new(nocket_bin()).args(args).output(), "run nocket")
}

async fn run_nocket_async(args: &[&str]) -> Output {
    let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    must(
        tokio::task::spawn_blocking(move || {
            must(
                Command::new(nocket_bin()).args(&owned).output(),
                "run nocket async",
            )
        })
        .await,
        "join nocket subprocess",
    )
}

fn parse_stdout_json(out: &Output, ctx: &str) -> serde_json::Value {
    let text = String::from_utf8_lossy(&out.stdout);
    must(serde_json::from_str(text.trim()), ctx)
}

fn write_fixture(dir: &Path, name: &str, bytes: &[u8]) -> String {
    let p = dir.join(name);
    must(fs::write(&p, bytes), name);
    p.to_string_lossy().into_owned()
}

fn pack_pages_via_cli(dir: &Path, out_name: &str, page_paths: &[&str]) -> String {
    let out_path = dir.join(out_name);
    let out_str = out_path.to_string_lossy().into_owned();
    let mut args = vec!["pack", "--out", &out_str];
    args.extend_from_slice(page_paths);
    let out = run_nocket_sync(&args);
    assert_eq!(
        out.status.code(),
        Some(0),
        "nocket pack {out_name} failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    out_str
}

// =========================================================================
// T1: build-checkpoint (--pack & --page), verify-checkpoint, verify-pack
// =========================================================================

#[test]
fn t1_build_verify_checkpoint_and_verify_pack_offline_mainnet_fixtures() {
    let dir = unique_dir("t1");
    let p291 = write_fixture(&dir, "206291.jam", MAINNET_206291_AIPOW);
    let p292 = write_fixture(&dir, "206292.jam", MAINNET_206292_ZKPOW);
    let p293 = write_fixture(&dir, "206293.jam", MAINNET_206293_AIPOW);

    let pack_291_293 = pack_pages_via_cli(&dir, "pack_291_293.npk1", &[&p291, &p292, &p293]);
    let pack_293 = pack_pages_via_cli(&dir, "pack_293.npk1", &[&p293]);

    // Ground-truth verified headers from real mainnet fixtures.
    let h291 = must(nocket_pow::verify_page(MAINNET_206291_AIPOW), "verify 291");
    let h292 = must(nocket_pow::verify_page(MAINNET_206292_ZKPOW), "verify 292");
    let h293 = must(nocket_pow::verify_page(MAINNET_206293_AIPOW), "verify 293");

    // Build a real canonical NGF1 batch for #206,291..=#206,292 chained from non-zero prev header.
    let prev_290 = FilterHeader([0x5a; 32]);
    let f291 = must(BlockFilter::encode(206_291, h291.block_id(), &[]), "f291");
    let f292 = must(BlockFilter::encode(206_292, h292.block_id(), &[]), "f292");
    let filters_291_292 = vec![f291, f292];
    let fh_292 = must(
        compute_filter_header_chain(prev_290, &filters_291_292),
        "fh_292",
    );
    let ngf_291_292_bytes = must(encode_filter_batch(&filters_291_292), "encode ngf");
    let ngf_291_292_path = write_fixture(&dir, "filters_291_292.ngf1", &ngf_291_292_bytes);

    let ckpt_pack_path = dir.join("ckpt_292_pack.nkc1");
    let ckpt_pack_arg = ckpt_pack_path.to_string_lossy().into_owned();
    let fh_292_hex = fh_292.to_hex();
    let prev_290_hex = prev_290.to_hex();

    // 1. Build checkpoint at --height 206292 from 3-block pack (kills mutant ignoring --height or filter flags).
    let out_build_pack = run_nocket_sync(&[
        "build-checkpoint",
        "--pack",
        &pack_291_293,
        "--height",
        "206292",
        "--filter-first-height",
        "204800",
        "--filter-header",
        &fh_292_hex,
        "--out",
        &ckpt_pack_arg,
        "--json",
    ]);
    assert_eq!(
        out_build_pack.status.code(),
        Some(0),
        "build-checkpoint --pack failed: stderr={}",
        String::from_utf8_lossy(&out_build_pack.stderr)
    );
    let j_build = parse_stdout_json(&out_build_pack, "parse build-checkpoint json");
    let ckpt_pack_bytes = must(fs::read(&ckpt_pack_path), "read built nkc1");
    let decoded = must(Checkpoint::decode_nkc1(&ckpt_pack_bytes), "decode nkc1");

    // Exact ground-truth decoded fixture assertions (kills vacuous shape-only tests).
    let anchor = decoded.anchor();
    assert_eq!(anchor.network(), Network::Mainnet);
    assert_eq!(anchor.height(), 206_292);
    assert_eq!(anchor.block_id(), h292.block_id());
    assert_eq!(anchor.parent(), h292.parent());
    assert_eq!(anchor.timestamp(), h292.timestamp());
    assert_eq!(anchor.epoch_counter(), h292.epoch_counter());
    assert_eq!(anchor.target(), h292.target());
    assert_eq!(anchor.accumulated_work(), h292.accumulated_work());
    assert_eq!(
        anchor.filter_anchor(),
        Some(must(FilterAnchor::new(204_800, fh_292), "expected fa"))
    );
    assert_eq!(decoded.proof(), &CheckpointProof::Pinned);

    let expected_ckpt_id = decoded.checkpoint_id().to_hex();
    let expected_sha256 = Sha256Hex::of_bytes(&ckpt_pack_bytes).to_hex();
    assert_eq!(j_build["schema_version"], 1);
    assert_eq!(j_build["byte_len"], ckpt_pack_bytes.len());
    assert_eq!(j_build["sha256"], expected_sha256);
    assert_eq!(j_build["checkpoint"]["checkpoint_id"], expected_ckpt_id);
    assert_eq!(j_build["checkpoint"]["height"], "206292");
    assert_eq!(
        j_build["checkpoint"]["filter_anchor"]["first_height"],
        "204800"
    );
    assert_eq!(
        j_build["checkpoint"]["filter_anchor"]["filter_header"],
        fh_292_hex
    );

    // 2. Build checkpoint from raw --page (single-pass PoW) and verify exact byte-for-byte identity
    //    plus honest SEC-07 caller-asserted --filter-header warning in human output.
    let ckpt_page_path = dir.join("ckpt_292_page.nkc1");
    let ckpt_page_arg = ckpt_page_path.to_string_lossy().into_owned();
    let out_build_page = run_nocket_sync(&[
        "build-checkpoint",
        "--page",
        &p292,
        "--filter-first-height",
        "204800",
        "--filter-header",
        &fh_292_hex,
        "--out",
        &ckpt_page_arg,
    ]);
    assert_eq!(
        out_build_page.status.code(),
        Some(0),
        "build-checkpoint --page failed: stderr={}",
        String::from_utf8_lossy(&out_build_page.stderr)
    );
    let page_stdout = String::from_utf8_lossy(&out_build_page.stdout);
    assert!(
        page_stdout.contains("--filter-header is caller-asserted"),
        "expected SEC-07 caller-asserted warning in human output: {page_stdout}"
    );
    let ckpt_page_bytes = must(fs::read(&ckpt_page_path), "read page nkc1");
    assert_eq!(
        ckpt_pack_bytes, ckpt_page_bytes,
        "--pack and --page must emit byte-identical NKC1 checkpoints"
    );

    // 3. `verify-checkpoint` with --expected-checkpoint-id, --pack (Included), and --filters.
    let out_vc = run_nocket_sync(&[
        "verify-checkpoint",
        &ckpt_pack_arg,
        "--expected-checkpoint-id",
        &expected_ckpt_id,
        "--pack",
        &pack_291_293,
        "--filters",
        &ngf_291_292_path,
        "--prev-filter-header",
        &prev_290_hex,
        "--json",
    ]);
    assert_eq!(
        out_vc.status.code(),
        Some(0),
        "verify-checkpoint failed: stderr={}",
        String::from_utf8_lossy(&out_vc.stderr)
    );
    let j_vc = parse_stdout_json(&out_vc, "parse verify-checkpoint json");
    assert_eq!(j_vc["schema_version"], 1);
    assert_eq!(j_vc["checkpoint"]["checkpoint_id"], expected_ckpt_id);
    assert_eq!(j_vc["pack_binding"]["kind"], "included");
    assert_eq!(j_vc["pack_binding"]["first_height"], "206291");
    assert_eq!(j_vc["pack_binding"]["last_height"], "206293");
    assert_eq!(
        j_vc["pack_binding"]["tip_block_id"],
        h293.block_id().to_base58()
    );
    assert_eq!(
        j_vc["pack_binding"]["tip_accumulated_work_hex"],
        format_bignum_be_hex(h293.accumulated_work().as_bignum())
    );
    assert_eq!(j_vc["filter_binding"]["first_height"], "206291");
    assert_eq!(j_vc["filter_binding"]["last_height"], "206292");
    assert_eq!(j_vc["filter_binding"]["end_filter_header"], fh_292_hex);

    // 4. `verify-pack --checkpoint` (Extended on #206,293) JSON + human output parity check.
    let out_vp_json = run_nocket_sync(&[
        "verify-pack",
        &pack_293,
        "--checkpoint",
        &ckpt_pack_arg,
        "--expected-checkpoint-id",
        &expected_ckpt_id,
        "--json",
    ]);
    assert_eq!(
        out_vp_json.status.code(),
        Some(0),
        "verify-pack --checkpoint --json failed: stderr={}",
        String::from_utf8_lossy(&out_vp_json.stderr)
    );
    let j_vp = parse_stdout_json(&out_vp_json, "parse verify-pack json");
    assert_eq!(j_vp["schema_version"], 1);
    assert_eq!(j_vp["first_height"], "206293");
    assert_eq!(j_vp["last_height"], "206293");
    assert_eq!(j_vp["tip_height"], "206293");
    assert_eq!(j_vp["tip_block_id"], h293.block_id().to_base58());
    assert_eq!(j_vp["checkpoint_id"], expected_ckpt_id);
    assert_eq!(j_vp["checkpoint_height"], "206292");
    assert_eq!(j_vp["pack_binding"]["kind"], "extended");
    assert_eq!(j_vp["pack_binding"]["first_height"], "206293");
    assert_eq!(j_vp["pack_binding"]["last_height"], "206293");

    // Unpinned `verify-pack` preserves exact 4 existing human lines (100% offline).
    let out_vp_unpinned = run_nocket_sync(&["verify-pack", &pack_293]);
    assert_eq!(out_vp_unpinned.status.code(), Some(0));
    let unpinned_stdout = String::from_utf8_lossy(&out_vp_unpinned.stdout);
    let unpinned_lines: Vec<&str> = unpinned_stdout.lines().collect();
    assert_eq!(unpinned_lines.len(), 4);
    assert_eq!(unpinned_lines[0], "Proof pack: Verified (native CPU)");
    assert_eq!(unpinned_lines[1], "Range: #206293..=#206293");
    assert_eq!(unpinned_lines[2], "Tip height: 206293");
    assert_eq!(
        unpinned_lines[3],
        format!("Tip block ID: {}", h293.block_id().to_base58())
    );

    // Pinned `verify-pack` appends the 5th Checkpoint line.
    let out_vp_pinned =
        run_nocket_sync(&["verify-pack", &pack_293, "--checkpoint", &ckpt_pack_arg]);
    assert_eq!(out_vp_pinned.status.code(), Some(0));
    let pinned_stdout = String::from_utf8_lossy(&out_vp_pinned.stdout);
    let pinned_lines: Vec<&str> = pinned_stdout.lines().collect();
    assert_eq!(pinned_lines.len(), 5);
    assert_eq!(
        pinned_lines[4],
        format!("Checkpoint: extended (#206292, id={expected_ckpt_id})")
    );

    let _ = fs::remove_dir_all(&dir);
}

// =========================================================================
// T2: Fail-closed security & tamper matrix
// =========================================================================

#[test]
fn t2_checkpoint_fail_closed_security_and_tamper_matrix() {
    let dir = unique_dir("t2");
    let p500 = write_fixture(&dir, "205500.jam", MAINNET_205500_AIPOW);
    let p501 = write_fixture(&dir, "205501.jam", MAINNET_205501_AIPOW);
    let p291 = write_fixture(&dir, "206291.jam", MAINNET_206291_AIPOW);
    let p292 = write_fixture(&dir, "206292.jam", MAINNET_206292_ZKPOW);
    let p293 = write_fixture(&dir, "206293.jam", MAINNET_206293_AIPOW);

    let pack_500_501 = pack_pages_via_cli(&dir, "pack_500_501.npk1", &[&p500, &p501]);
    let pack_291_293 = pack_pages_via_cli(&dir, "pack_291_293.npk1", &[&p291, &p292, &p293]);
    let pack_293 = pack_pages_via_cli(&dir, "pack_293.npk1", &[&p293]);

    let h291 = must(nocket_pow::verify_page(MAINNET_206291_AIPOW), "h291");
    let h292 = must(nocket_pow::verify_page(MAINNET_206292_ZKPOW), "h292");

    // Build honest NGF1 #206,291..=#206,292 AND a forged post-checkpoint batch #206,291..=#206,293
    // whose #206,291..=#206,292 chain matches the checkpoint filter_anchor, while #206,293 carries
    // a FORGED block_id (valid FILT-02 extension, fails SEC-01 header cross-check!).
    let prev_290 = FilterHeader([0x33; 32]);
    let f291 = must(BlockFilter::encode(206_291, h291.block_id(), &[]), "f291");
    let f292 = must(BlockFilter::encode(206_292, h292.block_id(), &[]), "f292");
    let f293_forged = must(BlockFilter::encode(206_293, d(999_293), &[]), "f293_forged");
    let fh_292 = must(
        compute_filter_header_chain(prev_290, &[f291.clone(), f292.clone()]),
        "fh_292",
    );
    let forged_batch_bytes = must(
        encode_filter_batch(&[f291.clone(), f292.clone(), f293_forged]),
        "encode forged batch",
    );
    let forged_batch_path = write_fixture(&dir, "forged_291_293.ngf1", &forged_batch_bytes);

    let honest_291_292_bytes = must(encode_filter_batch(&[f291, f292]), "encode honest batch");
    let honest_291_292_path = write_fixture(&dir, "honest_291_292.ngf1", &honest_291_292_bytes);

    // Build a valid checkpoint at #206,292 anchored to fh_292.
    let ckpt_path = dir.join("ckpt_292.nkc1");
    let ckpt_arg = ckpt_path.to_string_lossy().into_owned();
    let fh_292_hex = fh_292.to_hex();
    let prev_290_hex = prev_290.to_hex();
    let out_build = run_nocket_sync(&[
        "build-checkpoint",
        "--pack",
        &pack_291_293,
        "--height",
        "206292",
        "--filter-first-height",
        "204800",
        "--filter-header",
        &fh_292_hex,
        "--out",
        &ckpt_arg,
    ]);
    assert_eq!(out_build.status.code(), Some(0));
    let ckpt_bytes = must(fs::read(&ckpt_path), "read ckpt");
    let ckpt = must(Checkpoint::decode_nkc1(&ckpt_bytes), "decode ckpt");

    // 1. Forged post-checkpoint filter at #206,293 cross-checked against --pack -> exit 4 (`SEC-01`).
    let out_forged_ext = run_nocket_sync(&[
        "verify-checkpoint",
        &ckpt_arg,
        "--pack",
        &pack_293,
        "--filters",
        &forged_batch_path,
        "--prev-filter-header",
        &prev_290_hex,
    ]);
    assert_eq!(
        out_forged_ext.status.code(),
        Some(4),
        "forged post-checkpoint filter at #206293 must fail SEC-01 cross-check with exit 4: stderr={}",
        String::from_utf8_lossy(&out_forged_ext.stderr)
    );

    // 2. Wrong --expected-checkpoint-id -> exit 4, stderr must NOT echo raw hex (`SEC-08`).
    let wrong_id_hex = "ee".repeat(32);
    let out_wrong_pin = run_nocket_sync(&[
        "verify-checkpoint",
        &ckpt_arg,
        "--expected-checkpoint-id",
        &wrong_id_hex,
    ]);
    assert_eq!(out_wrong_pin.status.code(), Some(4));
    let wrong_pin_stderr = String::from_utf8_lossy(&out_wrong_pin.stderr);
    assert!(!wrong_pin_stderr.contains(&wrong_id_hex));
    assert!(!wrong_pin_stderr.contains(&ckpt.checkpoint_id().to_hex()));

    // 3. Reserved `StarkV1` checkpoint with a MISMATCHED --expected-checkpoint-id MUST fail with
    //    exit 4 AND report `unsupported checkpoint proof kind` (proving verify_proof runs BEFORE pin
    //    check) on `verify-checkpoint`, `verify-pack --checkpoint`, AND `scan --checkpoint`.
    let stark_ckpt = Checkpoint::new(
        ckpt.anchor().clone(),
        CheckpointProof::StarkV1(must(StarkV1Proof::new(vec![0xca, 0xfe]), "stark")),
    );
    let stark_path = write_fixture(&dir, "stark_v1.nkc1", &stark_ckpt.encode_nkc1());
    for (label, args) in [
        (
            "verify-checkpoint",
            vec![
                "verify-checkpoint",
                stark_path.as_str(),
                "--expected-checkpoint-id",
                wrong_id_hex.as_str(),
            ],
        ),
        (
            "verify-pack",
            vec![
                "verify-pack",
                pack_293.as_str(),
                "--checkpoint",
                stark_path.as_str(),
                "--expected-checkpoint-id",
                wrong_id_hex.as_str(),
            ],
        ),
        (
            "scan",
            vec![
                "scan",
                "--first-name",
                FUND_FIRST_NAME_B58,
                "--filter-mirror",
                "http://127.0.0.1:9",
                "--checkpoint",
                stark_path.as_str(),
                "--expected-checkpoint-id",
                wrong_id_hex.as_str(),
                "--no-cache",
            ],
        ),
    ] {
        let out = run_nocket_sync(&args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(4),
            "StarkV1 on {label} must fail closed with exit 4: stderr={stderr}"
        );
        assert!(
            stderr.to_lowercase().contains("unsupported"),
            "StarkV1 on {label} must fail on UnsupportedProofKind BEFORE pin check: stderr={stderr}"
        );
    }

    // 4. Bit-flipped NKC1 and trailing byte -> exit 4.
    let mut flipped = ckpt_bytes.clone();
    if let Some(last) = flipped.last_mut() {
        *last ^= 0x01;
    }
    let flipped_path = write_fixture(&dir, "flipped.nkc1", &flipped);
    assert_eq!(
        run_nocket_sync(&["verify-checkpoint", &flipped_path])
            .status
            .code(),
        Some(4)
    );
    let mut trailing = ckpt_bytes.clone();
    trailing.push(0x00);
    let trailing_path = write_fixture(&dir, "trailing.nkc1", &trailing);
    assert_eq!(
        run_nocket_sync(&["verify-checkpoint", &trailing_path])
            .status
            .code(),
        Some(4)
    );

    // 5. Oversized (MAX_CHECKPOINT_BYTES + 1) and symlinked .nkc1 -> exit 2.
    let oversized = vec![0u8; MAX_CHECKPOINT_BYTES + 1];
    let oversized_path = write_fixture(&dir, "oversized.nkc1", &oversized);
    assert_eq!(
        run_nocket_sync(&["verify-checkpoint", &oversized_path])
            .status
            .code(),
        Some(2)
    );
    #[cfg(unix)]
    {
        let symlink_path = dir.join("symlink.nkc1");
        must(
            std::os::unix::fs::symlink(&ckpt_path, &symlink_path),
            "create symlink",
        );
        let sym_arg = symlink_path.to_string_lossy().into_owned();
        assert_eq!(
            run_nocket_sync(&["verify-checkpoint", &sym_arg])
                .status
                .code(),
            Some(2),
            "symlinked checkpoint file must be refused with exit 2"
        );
    }

    // 6. Discontinuous pack (#205,500..=#205,501) against #206,292 checkpoint -> exit 4.
    assert_eq!(
        run_nocket_sync(&["verify-checkpoint", &ckpt_arg, "--pack", &pack_500_501])
            .status
            .code(),
        Some(4)
    );
    assert_eq!(
        run_nocket_sync(&["verify-pack", &pack_500_501, "--checkpoint", &ckpt_arg])
            .status
            .code(),
        Some(4)
    );

    // 7. Missing --prev-filter-header when batch starts at #206,291 > first_height #204,800 -> exit 4.
    assert_eq!(
        run_nocket_sync(&[
            "verify-checkpoint",
            &ckpt_arg,
            "--filters",
            &honest_291_292_path,
        ])
        .status
        .code(),
        Some(4)
    );

    // Unexpected --prev-filter-header when batch starts at filter_anchor.first_height -> exit 4.
    let mut full_epoch_filters = Vec::with_capacity(1_493);
    for h in 204_800u64..=206_292 {
        let bid = if h == 206_292 {
            h292.block_id()
        } else {
            d(700_000 + h)
        };
        full_epoch_filters.push(must(BlockFilter::encode(h, bid, &[]), "fe"));
    }
    let fh_from_start = must(
        compute_filter_header_chain(FilterHeader::GENESIS_PREV, &full_epoch_filters),
        "fh_from_start",
    );
    let batch_from_start_path = write_fixture(
        &dir,
        "from_204800.ngf1",
        &must(encode_filter_batch(&full_epoch_filters), "enc from start"),
    );
    let ckpt_start_path = dir.join("ckpt_from_start.nkc1");
    let ckpt_start_arg = ckpt_start_path.to_string_lossy().into_owned();
    let fh_start_hex = fh_from_start.to_hex();
    assert_eq!(
        run_nocket_sync(&[
            "build-checkpoint",
            "--page",
            &p292,
            "--filter-first-height",
            "204800",
            "--filter-header",
            &fh_start_hex,
            "--out",
            &ckpt_start_arg,
        ])
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_nocket_sync(&[
            "verify-checkpoint",
            &ckpt_start_arg,
            "--filters",
            &batch_from_start_path,
            "--prev-filter-header",
            &prev_290_hex,
        ])
        .status
        .code(),
        Some(4),
        "unexpected --prev-filter-header when batch starts at filter_anchor.first_height must exit 4"
    );

    // 8. --height outside pack range -> exit 2 AND --out file must NOT be created.
    let uncreated_out = dir.join("must_not_exist.nkc1");
    let uncreated_arg = uncreated_out.to_string_lossy().into_owned();
    assert_eq!(
        run_nocket_sync(&[
            "build-checkpoint",
            "--pack",
            &pack_291_293,
            "--height",
            "206299",
            "--out",
            &uncreated_arg,
        ])
        .status
        .code(),
        Some(2)
    );
    assert!(
        !uncreated_out.exists(),
        "--out file must not be created when --height lies outside input range"
    );

    let _ = fs::remove_dir_all(&dir);
}

// =========================================================================
// T3: Hermetic loopback mirror + 2 recording gRPC upstreams for `scan --checkpoint`
// =========================================================================

fn pb_hash(x: Digest) -> pb_v1::Hash {
    let b = x.belts();
    pb_v1::Hash {
        belt_1: Some(pb_v1::Belt { value: b[0] }),
        belt_2: Some(pb_v1::Belt { value: b[1] }),
        belt_3: Some(pb_v1::Belt { value: b[2] }),
        belt_4: Some(pb_v1::Belt { value: b[3] }),
        belt_5: Some(pb_v1::Belt { value: b[4] }),
    }
}

fn pb_bignum_le(raw: &[u8]) -> pb_pub::BigNum {
    pb_pub::BigNum {
        display: String::from("0"),
        raw_bytes: raw.to_vec(),
        hex: String::from("0"),
    }
}

fn pb_v1_coinbase(entries: Vec<(Digest, u64)>) -> pb_pub::coinbase_split::Version {
    pb_pub::coinbase_split::Version::V1(pb_pub::CoinbaseSplitV1 {
        entries: entries
            .into_iter()
            .map(|(h, amt)| pb_pub::CoinbaseSplitV1Entry {
                lock_hash: Some(pb_v1::Base58Hash {
                    hash: h.to_base58(),
                }),
                amount: Some(pb_v1::Nicks { value: amt }),
            })
            .collect(),
    })
}

#[derive(Clone, Debug)]
struct RecordedHttpReq {
    target: String,
    raw_head: String,
}

#[derive(Clone, Debug)]
enum RecordedGrpcCall {
    GetBlockDetails { height: Option<u64> },
    GetTransactionDetails { tx_id_b58: String },
    WalletGetBalance,
}

#[derive(Clone)]
struct RecordingMirrorState {
    files: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    log: Arc<Mutex<Vec<RecordedHttpReq>>>,
}

impl RecordingMirrorState {
    fn new(files: BTreeMap<String, Vec<u8>>) -> Self {
        Self {
            files: Arc::new(Mutex::new(files)),
            log: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn take_log(&self) -> Vec<RecordedHttpReq> {
        match self.log.lock() {
            Ok(g) => g.clone(),
            Err(_) => Vec::new(),
        }
    }

    fn set_file(&self, path: &str, bytes: Vec<u8>) {
        if let Ok(mut g) = self.files.lock() {
            g.insert(path.to_owned(), bytes);
        }
    }
}

async fn start_recording_mirror(
    state: RecordingMirrorState,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = must(TcpListener::bind("127.0.0.1:0").await, "bind mirror");
    let addr = must(listener.local_addr(), "mirror addr");
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let st = state.clone();
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            raw.extend_from_slice(&tmp[..n]);
                            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos;
                            }
                            if raw.len() > 32 * 1024 {
                                return;
                            }
                        }
                    }
                };
                let head_str = String::from_utf8_lossy(&raw[..header_end]).into_owned();
                let target = head_str
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("")
                    .to_owned();
                if let Ok(mut g) = st.log.lock() {
                    g.push(RecordedHttpReq {
                        target: target.clone(),
                        raw_head: head_str,
                    });
                }
                let key = target.trim_start_matches('/').to_owned();
                let payload = st.files.lock().ok().and_then(|m| m.get(&key).cloned());
                let resp = match payload {
                    Some(bytes) => {
                        let mut out = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            bytes.len()
                        )
                        .into_bytes();
                        out.extend_from_slice(&bytes);
                        out
                    }
                    None => {
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_vec()
                    }
                };
                let _ = sock.write_all(&resp).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    (format!("http://{addr}"), handle)
}

#[derive(Clone)]
struct RecordingRpcServer {
    blocks: Arc<Mutex<BTreeMap<u64, pb_pub::BlockDetails>>>,
    calls: Arc<Mutex<Vec<RecordedGrpcCall>>>,
}

impl RecordingRpcServer {
    fn new(blocks: BTreeMap<u64, pb_pub::BlockDetails>) -> Self {
        Self {
            blocks: Arc::new(Mutex::new(blocks)),
            calls: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn take_calls(&self) -> Vec<RecordedGrpcCall> {
        match self.calls.lock() {
            Ok(g) => g.clone(),
            Err(_) => Vec::new(),
        }
    }
}

#[tonic::async_trait]
impl NockchainBlockService for RecordingRpcServer {
    async fn get_blocks(
        &self,
        _request: Request<pb_pub::GetBlocksRequest>,
    ) -> Result<Response<pb_pub::GetBlocksResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn get_block_details(
        &self,
        request: Request<pb_pub::GetBlockDetailsRequest>,
    ) -> Result<Response<pb_pub::GetBlockDetailsResponse>, Status> {
        let height = match request.into_inner().selector {
            Some(pb_pub::get_block_details_request::Selector::Height(h)) => Some(h),
            _ => None,
        };
        if let Ok(mut g) = self.calls.lock() {
            g.push(RecordedGrpcCall::GetBlockDetails { height });
        }
        let Some(h) = height else {
            return Err(Status::invalid_argument("expected height"));
        };
        let found = self.blocks.lock().ok().and_then(|m| m.get(&h).cloned());
        let result = match found {
            Some(b) => pb_pub::get_block_details_response::Result::Details(b),
            None => pb_pub::get_block_details_response::Result::Error(pb_v1::ErrorStatus {
                code: pb_v1::ErrorCode::NotFound as i32,
                message: String::from("not found"),
                details: None,
            }),
        };
        Ok(Response::new(pb_pub::GetBlockDetailsResponse {
            result: Some(result),
        }))
    }

    async fn get_transaction_block(
        &self,
        _request: Request<pb_pub::GetTransactionBlockRequest>,
    ) -> Result<Response<pb_pub::GetTransactionBlockResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn get_transaction_details(
        &self,
        request: Request<pb_pub::GetTransactionDetailsRequest>,
    ) -> Result<Response<pb_pub::GetTransactionDetailsResponse>, Status> {
        let tx_id_b58 = request
            .into_inner()
            .tx_id
            .map(|h| h.hash)
            .unwrap_or_default();
        if let Ok(mut g) = self.calls.lock() {
            g.push(RecordedGrpcCall::GetTransactionDetails { tx_id_b58 });
        }
        Ok(Response::new(pb_pub::GetTransactionDetailsResponse {
            result: Some(pb_pub::get_transaction_details_response::Result::Error(
                pb_v1::ErrorStatus {
                    code: pb_v1::ErrorCode::NotFound as i32,
                    message: String::from("not found"),
                    details: None,
                },
            )),
        }))
    }
}

#[tonic::async_trait]
impl NockchainService for RecordingRpcServer {
    async fn wallet_get_balance(
        &self,
        _request: Request<pb_pub::WalletGetBalanceRequest>,
    ) -> Result<Response<pb_pub::WalletGetBalanceResponse>, Status> {
        if let Ok(mut g) = self.calls.lock() {
            g.push(RecordedGrpcCall::WalletGetBalance);
        }
        Err(Status::permission_denied("PRIV-01 violation"))
    }

    async fn wallet_send_transaction(
        &self,
        _request: Request<pb_pub::WalletSendTransactionRequest>,
    ) -> Result<Response<pb_pub::WalletSendTransactionResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn transaction_accepted(
        &self,
        _request: Request<pb_pub::TransactionAcceptedRequest>,
    ) -> Result<Response<pb_pub::TransactionAcceptedResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
}

async fn start_recording_rpc(server: RecordingRpcServer) -> (String, tokio::task::JoinHandle<()>) {
    let listener = must(TcpListener::bind("127.0.0.1:0").await, "bind rpc");
    let addr = must(listener.local_addr(), "rpc addr");
    let incoming = TcpListenerStream::new(listener);
    let block_svc = NockchainBlockServiceServer::new(server.clone());
    let wallet_svc = NockchainServiceServer::new(server);
    let handle = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(block_svc)
            .add_service(wallet_svc)
            .serve_with_incoming(incoming)
            .await;
    });
    (format!("http://{addr}"), handle)
}

fn build_tail_mirror_files(
    first_height: u64,
    filters: &[BlockFilter],
    tip_block_id: Digest,
) -> (BTreeMap<String, Vec<u8>>, FilterHeader) {
    let bytes = must(encode_filter_batch(filters), "encode tail");
    let end = must(
        compute_filter_header_chain(FilterHeader::GENESIS_PREV, filters),
        "tail chain",
    );
    let last_height = match filters.last() {
        Some(f) => f.height(),
        None => panic!("non-empty filters"),
    };
    let sha = Sha256Hex::of_bytes(&bytes).to_hex();
    let tail_path = format!(
        "filters/v1/tails/{first_height}-{last_height}-{}.ngf1",
        &sha[..16]
    );
    let head = format!(
        "{{\"schema_version\":1,\"network\":\"mainnet\",\"epoch_size\":2048,\"first_height\":{first_height},\"updated_at_unix_s\":1798300000,\"tip_height\":{last_height},\"tip_block_id\":\"{}\",\"tip_filter_header\":\"{}\",\"index\":null,\"tail\":{{\"path\":\"{tail_path}\",\"first_height\":{first_height},\"last_height\":{last_height},\"prev_filter_header\":\"{}\",\"end_filter_header\":\"{}\",\"byte_len\":{},\"sha256\":\"{sha}\"}}}}",
        tip_block_id.to_base58(),
        end.to_hex(),
        FilterHeader::GENESIS_PREV.to_hex(),
        end.to_hex(),
        bytes.len(),
    )
    .into_bytes();
    let mut files = BTreeMap::new();
    files.insert(String::from("filters/v1/head.json"), head);
    files.insert(tail_path, bytes);
    (files, end)
}

#[tokio::test]
async fn t3_scan_with_checkpoint_end_to_end_and_tamper_matrix() {
    let dir = unique_dir("t3");
    let p147499 = write_fixture(&dir, "147499.jam", MAINNET_147499_ZKPOW);
    let p500 = write_fixture(&dir, "205500.jam", MAINNET_205500_AIPOW);
    let p501 = write_fixture(&dir, "205501.jam", MAINNET_205501_AIPOW);
    let p291 = write_fixture(&dir, "206291.jam", MAINNET_206291_AIPOW);
    let p292 = write_fixture(&dir, "206292.jam", MAINNET_206292_ZKPOW);

    let pack_500_501 = pack_pages_via_cli(&dir, "pack_500_501.npk1", &[&p500, &p501]);
    let pack_291_292 = pack_pages_via_cli(&dir, "pack_291_292.npk1", &[&p291, &p292]);

    let h291 = must(nocket_pow::verify_page(MAINNET_206291_AIPOW), "h291");
    let h292 = must(nocket_pow::verify_page(MAINNET_206292_ZKPOW), "h292");
    let fund_pkh = must(Digest::from_base58(PROTOCOL_FUND_PKH_B58), "fund pkh");
    let miner_pkh = must(Digest::from_base58(MINER_PKH_B58), "miner pkh");
    let fund_fn = must(Digest::from_base58(FUND_FIRST_NAME_B58), "fund fn");

    // Honest aligned tail `204_800..=206_292` with real parent at #206,290 and real mainnet coinbase hit at #206,292.
    let mut tail_filters = Vec::with_capacity(1_493);
    for h in 204_800u64..=206_292 {
        let (bid, ids) = if h == 206_290 {
            (h291.parent(), vec![])
        } else if h == 206_291 {
            (h291.block_id(), vec![])
        } else if h == 206_292 {
            (h292.block_id(), vec![Identity::FirstName(fund_fn)])
        } else {
            (d(600_000 + h), vec![])
        };
        tail_filters.push(must(BlockFilter::encode(h, bid, &ids), "encode filter"));
    }
    let fh_291 = must(
        compute_filter_header_chain(
            FilterHeader::GENESIS_PREV,
            &tail_filters[..tail_filters.len() - 1],
        ),
        "fh_291",
    );
    let fh_292 = must(
        compute_filter_header_chain(FilterHeader::GENESIS_PREV, &tail_filters),
        "fh_292",
    );
    let (honest_files, _) = build_tail_mirror_files(204_800, &tail_filters, h292.block_id());

    // Mint `ckpt_291.nkc1` via the ACTUAL `nocket build-checkpoint` subprocess (`TC-07`).
    let ckpt_291_path = dir.join("ckpt_291.nkc1");
    let ckpt_291_arg = ckpt_291_path.to_string_lossy().into_owned();
    let fh_291_hex = fh_291.to_hex();
    let out_build_291 = run_nocket_async(&[
        "build-checkpoint",
        "--pack",
        &pack_291_292,
        "--height",
        "206291",
        "--filter-first-height",
        "204800",
        "--filter-header",
        &fh_291_hex,
        "--out",
        &ckpt_291_arg,
        "--json",
    ])
    .await;
    assert_eq!(
        out_build_291.status.code(),
        Some(0),
        "build-checkpoint 291 failed: stderr={}",
        String::from_utf8_lossy(&out_build_291.stderr)
    );
    let j_b291 = parse_stdout_json(&out_build_291, "parse b291 json");
    let id_291 = match j_b291["checkpoint"]["checkpoint_id"].as_str() {
        Some(s) => s.to_owned(),
        None => panic!("checkpoint_id missing"),
    };

    // Start loopback mirror + 2 independent recording mock gRPC upstreams (2-of-2 quorum).
    let mirror_state = RecordingMirrorState::new(honest_files);
    let (mirror_url, mirror_task) = start_recording_mirror(mirror_state.clone()).await;

    let make_292_block = |timestamp: u64| pb_pub::BlockDetails {
        block_id: Some(pb_hash(h292.block_id())),
        height: 206_292,
        parent: Some(pb_hash(h292.parent())),
        pow: Some(pb_pub::ProofOfWork {
            present: true,
            raw_proof: None,
        }),
        timestamp,
        epoch_counter: h292.epoch_counter(),
        target: Some(pb_bignum_le(h292.target().as_bignum().as_le_bytes())),
        accumulated_work: Some(pb_bignum_le(
            h292.accumulated_work().as_bignum().as_le_bytes(),
        )),
        tx_ids: vec![],
        coinbase: Some(pb_pub::CoinbaseSplit {
            version: Some(pb_v1_coinbase(vec![
                (fund_pkh, 20_132_659),
                (miner_pkh, 80_530_637),
            ])),
        }),
        msg: Some(pb_pub::PageMsg {
            raw: h292.msg().to_vec(),
            decoded: String::new(),
        }),
        tx_count: 0,
        has_pow: true,
        version: h292.version(),
        raw_page_bytes: None,
    };

    let honest_blocks = BTreeMap::from([(206_292, make_292_block(h292.timestamp()))]);
    let rpc_a = RecordingRpcServer::new(honest_blocks.clone());
    let rpc_b = RecordingRpcServer::new(honest_blocks);
    let (rpc_a_url, rpc_a_task) = start_recording_rpc(rpc_a.clone()).await;
    let (rpc_b_url, rpc_b_task) = start_recording_rpc(rpc_b.clone()).await;

    // 1. Happy path: `scan --checkpoint ckpt_291.nkc1 --expected-checkpoint-id <id_291> --proof-pack <pack_291_292> --json`.
    let out_scan = run_nocket_async(&[
        "--endpoint",
        &rpc_a_url,
        "--endpoint",
        &rpc_b_url,
        "--quorum",
        "2",
        "scan",
        "--first-name",
        FUND_FIRST_NAME_B58,
        "--filter-mirror",
        &mirror_url,
        "--checkpoint",
        &ckpt_291_arg,
        "--expected-checkpoint-id",
        &id_291,
        "--proof-pack",
        &pack_291_292,
        "--no-cache",
        "--json",
    ])
    .await;
    assert_eq!(
        out_scan.status.code(),
        Some(0),
        "scan --checkpoint failed: stderr={}",
        String::from_utf8_lossy(&out_scan.stderr)
    );
    let j_scan = parse_stdout_json(&out_scan, "parse scan json");
    assert_eq!(j_scan["schema_version"], 1);
    assert_eq!(j_scan["first_height_pinned"], true);
    assert_eq!(j_scan["header_bound_hits"], 1);
    assert_eq!(
        j_scan["balances"][0]["balance"]["status"]["balance_nicks"],
        "20132659"
    );
    assert_eq!(j_scan["checkpoint"]["checkpoint_id"], id_291);
    assert_eq!(j_scan["checkpoint"]["height"], "206291");
    assert_eq!(j_scan["checkpoint"]["filter_anchored"], true);
    assert_eq!(j_scan["checkpoint"]["pack_binding"]["kind"], "included");
    assert_eq!(
        j_scan["checkpoint"]["pack_binding"]["first_height"],
        "206291"
    );
    assert_eq!(
        j_scan["checkpoint"]["pack_binding"]["last_height"],
        "206292"
    );

    // PRIV-01 wire-silence check across HTTP mirror and both gRPC upstreams.
    for req in mirror_state.take_log() {
        assert!(!req.target.contains(FUND_FIRST_NAME_B58));
        assert!(!req.raw_head.contains(FUND_FIRST_NAME_B58));
    }
    for calls in [rpc_a.take_calls(), rpc_b.take_calls()] {
        assert!(!calls.is_empty());
        for c in calls {
            match c {
                RecordedGrpcCall::GetBlockDetails { height } => {
                    assert_eq!(height, Some(206_292));
                }
                RecordedGrpcCall::GetTransactionDetails { tx_id_b58 } => {
                    assert_ne!(tx_id_b58, FUND_FIRST_NAME_B58);
                }
                RecordedGrpcCall::WalletGetBalance => {
                    panic!("PRIV-01 violation: WalletGetBalance must never be called");
                }
            }
        }
    }

    // Human output prints Checkpoint summary + SEC-07 post-checkpoint notice (`tip 206292 > cp 206291`).
    let out_human = run_nocket_async(&[
        "--endpoint",
        &rpc_a_url,
        "--endpoint",
        &rpc_b_url,
        "--quorum",
        "2",
        "scan",
        "--first-name",
        FUND_FIRST_NAME_B58,
        "--filter-mirror",
        &mirror_url,
        "--checkpoint",
        &ckpt_291_arg,
        "--no-cache",
    ])
    .await;
    assert_eq!(out_human.status.code(), Some(0));
    let human_stdout = String::from_utf8_lossy(&out_human.stdout);
    assert!(human_stdout.contains("Checkpoint: #206291"));
    assert!(human_stdout.contains("filters above #206291"));

    // 2. Discontinuous --proof-pack (#205,500..=#205,501) + ckpt_291 -> exit 4 BEFORE network.
    let out_discont = run_nocket_async(&[
        "--endpoint",
        &rpc_a_url,
        "--quorum",
        "1",
        "scan",
        "--first-name",
        FUND_FIRST_NAME_B58,
        "--filter-mirror",
        &mirror_url,
        "--checkpoint",
        &ckpt_291_arg,
        "--proof-pack",
        &pack_500_501,
        "--no-cache",
    ])
    .await;
    assert_eq!(
        out_discont.status.code(),
        Some(4),
        "discontinuous --proof-pack against checkpoint must fail closed with exit 4"
    );

    // 3. Header-only checkpoint at #147,499 (< mirror first_height #204,800) -> exit 4 (`CheckpointBeforeMirrorRange`).
    let ckpt_147_path = dir.join("ckpt_147499.nkc1");
    let ckpt_147_arg = ckpt_147_path.to_string_lossy().into_owned();
    assert_eq!(
        run_nocket_async(&[
            "build-checkpoint",
            "--page",
            &p147499,
            "--out",
            &ckpt_147_arg,
        ])
        .await
        .status
        .code(),
        Some(0)
    );
    let out_before_mirror = run_nocket_async(&[
        "--endpoint",
        &rpc_a_url,
        "--quorum",
        "1",
        "scan",
        "--first-name",
        FUND_FIRST_NAME_B58,
        "--filter-mirror",
        &mirror_url,
        "--checkpoint",
        &ckpt_147_arg,
        "--no-cache",
    ])
    .await;
    assert_eq!(
        out_before_mirror.status.code(),
        Some(4),
        "header-only checkpoint before mirror first_height must exit 4"
    );

    // 4. Tampered hit-block consensus field (`timestamp + 1`) on checkpoint height #206,292
    //    WITHOUT `--proof-pack` -> exit 4 (`HitBlockCheckpointMismatch`, kills SEC-03 mutant!).
    let ckpt_292_path = dir.join("ckpt_292.nkc1");
    let ckpt_292_arg = ckpt_292_path.to_string_lossy().into_owned();
    let fh_292_hex = fh_292.to_hex();
    assert_eq!(
        run_nocket_async(&[
            "build-checkpoint",
            "--page",
            &p292,
            "--filter-first-height",
            "204800",
            "--filter-header",
            &fh_292_hex,
            "--out",
            &ckpt_292_arg,
        ])
        .await
        .status
        .code(),
        Some(0)
    );
    let bad_ts_blocks = BTreeMap::from([(206_292, make_292_block(h292.timestamp() + 1))]);
    let rpc_bad_ts = RecordingRpcServer::new(bad_ts_blocks);
    let (rpc_bad_ts_url, rpc_bad_ts_task) = start_recording_rpc(rpc_bad_ts).await;
    let out_bad_ts = run_nocket_async(&[
        "--endpoint",
        &rpc_bad_ts_url,
        "--quorum",
        "1",
        "scan",
        "--first-name",
        FUND_FIRST_NAME_B58,
        "--filter-mirror",
        &mirror_url,
        "--checkpoint",
        &ckpt_292_arg,
        "--no-cache",
    ])
    .await;
    assert_eq!(
        out_bad_ts.status.code(),
        Some(4),
        "tampered hit-block timestamp at checkpoint height must exit 4 (SEC-03): stderr={}",
        String::from_utf8_lossy(&out_bad_ts.stderr)
    );

    // 5. Tampered mirror filter at #206,291 (internally valid mirror head.json + filter chain,
    //    disagrees with ckpt_291.nkc1 filter_anchor) -> exit 4 (`FilterHeaderMismatch`).
    let mut tampered_filters = tail_filters.clone();
    tampered_filters[1_491] = must(
        BlockFilter::encode(206_291, h291.block_id(), &[Identity::FirstName(d(9_999))]),
        "tampered 291 filter",
    );
    let (tampered_files, _) = build_tail_mirror_files(204_800, &tampered_filters, h292.block_id());
    for (k, v) in tampered_files {
        mirror_state.set_file(&k, v);
    }
    let out_tampered_mirror = run_nocket_async(&[
        "--endpoint",
        &rpc_a_url,
        "--quorum",
        "1",
        "scan",
        "--first-name",
        FUND_FIRST_NAME_B58,
        "--filter-mirror",
        &mirror_url,
        "--checkpoint",
        &ckpt_291_arg,
        "--no-cache",
    ])
    .await;
    assert_eq!(
        out_tampered_mirror.status.code(),
        Some(4),
        "tampered mirror filter disagreeing with checkpoint filter_anchor must exit 4"
    );

    // 6. Stale mirror tip (`206_290 < ckpt_291 height 206_291`) -> exit 4 (`MirrorBehindCheckpoint`).
    let stale_filters = &tail_filters[..tail_filters.len() - 2];
    let stale_tip_bid = match stale_filters.last() {
        Some(f) => f.block_id(),
        None => panic!("stale non-empty"),
    };
    let (stale_files, _) = build_tail_mirror_files(204_800, stale_filters, stale_tip_bid);
    for (k, v) in stale_files {
        mirror_state.set_file(&k, v);
    }
    let out_stale = run_nocket_async(&[
        "--endpoint",
        &rpc_a_url,
        "--quorum",
        "1",
        "scan",
        "--first-name",
        FUND_FIRST_NAME_B58,
        "--filter-mirror",
        &mirror_url,
        "--checkpoint",
        &ckpt_291_arg,
        "--no-cache",
    ])
    .await;
    assert_eq!(
        out_stale.status.code(),
        Some(4),
        "stale mirror tip behind checkpoint height must exit 4"
    );

    mirror_task.abort();
    rpc_a_task.abort();
    rpc_b_task.abort();
    rpc_bad_ts_task.abort();
    let _ = fs::remove_dir_all(&dir);
}
