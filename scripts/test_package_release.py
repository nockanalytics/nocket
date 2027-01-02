#!/usr/bin/env python3
"""Non-vacuous unit tests for `scripts/package_release.py` and `.github/workflows/release.yml`."""

from __future__ import annotations

import hashlib
import json
import os
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import package_release as pr

REPO_ROOT = Path(__file__).resolve().parent.parent
RELEASE_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "release.yml"
CI_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "ci.yml"


def _load_yaml(path: Path) -> dict:
    try:
        import yaml  # type: ignore[import-untyped]
    except ModuleNotFoundError:
        out = subprocess.check_output(
            [
                "/usr/bin/ruby",
                "-ryaml",
                "-rjson",
                "-e",
                "puts JSON.generate(YAML.safe_load(File.read(ARGV[0])))",
                str(path),
            ],
            text=True,
        )
        return json.loads(out)
    with path.open("r", encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def _make_fake_binary(target: str) -> bytes:
    spec = pr.TARGET_SPECS[target]
    if spec.kind == "macho64_le":
        return spec.magic + struct.pack("<I", spec.arch_code) + b"\x00" * 56
    if spec.kind == "elf64_le":
        hdr = bytearray(64)
        hdr[0:4] = spec.magic
        hdr[4] = 2  # ELFCLASS64
        hdr[5] = 1  # ELFDATA2LSB
        struct.pack_into("<H", hdr, 18, spec.arch_code)
        return bytes(hdr)
    raise AssertionError(f"unexpected kind: {spec.kind}")


def _write_fake_repo(root: Path, version: str = "0.1.0") -> None:
    (root / "Cargo.toml").write_text(
        f'[workspace]\nmembers = []\n\n[workspace.package]\nversion = "{version}"\n',
        encoding="utf-8",
    )
    (root / "README.md").write_text("# Nocket test\n", encoding="utf-8")
    (root / "LICENSE-MIT").write_text("MIT\n", encoding="utf-8")
    (root / "LICENSE-APACHE").write_text("Apache-2.0\n", encoding="utf-8")


class PackageReleaseTests(unittest.TestCase):
    def test_release_workflow_matrix_matches_single_targets_owner(self) -> None:
        doc = _load_yaml(RELEASE_WORKFLOW)
        matrix_entries = doc["jobs"]["build"]["strategy"]["matrix"]["include"]
        workflow_targets = [entry["target"] for entry in matrix_entries]
        self.assertEqual(workflow_targets, list(pr.TARGETS))

        allowed_runners = {"macos-15", "macos-15-intel", "ubuntu-24.04"}
        workflow_os = [entry["os"] for entry in matrix_entries]
        self.assertTrue(set(workflow_os).issubset(allowed_runners))
        self.assertIn("macos-15", workflow_os)
        self.assertNotIn("macos-14", workflow_os)

    def test_resolve_tag_validates_cargo_toml_and_rejects_mismatch_or_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_fake_repo(root, version="0.1.0")

            self.assertEqual(pr.resolve_and_validate_tag(root / "Cargo.toml", None), "v0.1.0")
            self.assertEqual(pr.resolve_and_validate_tag(root / "Cargo.toml", "v0.1.0"), "v0.1.0")

            with self.assertRaises(ValueError):
                pr.resolve_and_validate_tag(root / "Cargo.toml", "v0.2.0")

            _write_fake_repo(root, version="0.1.0-..bad")
            with self.assertRaises(ValueError):
                pr.resolve_and_validate_tag(root / "Cargo.toml", "v0.1.0-..bad")

            _write_fake_repo(root, version="0.1.0/escape")
            with self.assertRaises(ValueError):
                pr.resolve_and_validate_tag(root / "Cargo.toml", None)

    def test_binary_header_accepts_matching_and_rejects_wrong_arch_or_fat(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            for target in pr.TARGETS:
                good = d / f"good-{target}"
                good.write_bytes(_make_fake_binary(target))
                pr.verify_binary_header(good, target)

            # Cross-architecture mismatches
            arm64_bin = d / "arm64"
            arm64_bin.write_bytes(_make_fake_binary("aarch64-apple-darwin"))
            x64_mac_bin = d / "x64_mac"
            x64_mac_bin.write_bytes(_make_fake_binary("x86_64-apple-darwin"))
            elf_bin = d / "elf_x64"
            elf_bin.write_bytes(_make_fake_binary("x86_64-unknown-linux-gnu"))
            fat_bin = d / "universal_fat"
            fat_bin.write_bytes(b"\xca\xfe\xba\xbe" + b"\x00" * 60)

            with self.assertRaises(ValueError):
                pr.verify_binary_header(elf_bin, "aarch64-apple-darwin")
            with self.assertRaises(ValueError):
                pr.verify_binary_header(arm64_bin, "x86_64-apple-darwin")
            with self.assertRaises(ValueError):
                pr.verify_binary_header(x64_mac_bin, "aarch64-apple-darwin")
            with self.assertRaises(ValueError):
                pr.verify_binary_header(arm64_bin, "x86_64-unknown-linux-gnu")
            with self.assertRaises(ValueError):
                pr.verify_binary_header(fat_bin, "aarch64-apple-darwin")
            with self.assertRaises(ValueError):
                pr.verify_binary_header(fat_bin, "x86_64-apple-darwin")

    def test_package_normalizes_gzip_and_tar_headers_and_is_bit_reproducible(self) -> None:
        epoch = 1_700_000_000
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo"
            root.mkdir()
            _write_fake_repo(root, version="0.1.0")

            bin_path = Path(td) / "nocket"
            bin_path.write_bytes(_make_fake_binary("aarch64-apple-darwin"))

            # Deliberately assign distinct, non-epoch mtimes to input files (TC-03).
            os.utime(root / "README.md", (1_600_000_001, 1_600_000_001))
            os.utime(root / "LICENSE-MIT", (1_600_000_002, 1_600_000_002))
            os.utime(root / "LICENSE-APACHE", (1_600_000_003, 1_600_000_003))
            os.utime(bin_path, (1_600_000_004, 1_600_000_004))

            out1 = Path(td) / "out1"
            out2 = Path(td) / "out2"
            tar1 = pr.package_release(
                tag="v0.1.0",
                target="aarch64-apple-darwin",
                binary_path=bin_path,
                out_dir=out1,
                source_date_epoch=epoch,
                repo_root=root,
            )

            # Mutate input mtimes again before second packaging run.
            os.utime(root / "README.md", (1_650_000_010, 1_650_000_010))
            os.utime(bin_path, (1_650_000_020, 1_650_000_020))

            tar2 = pr.package_release(
                tag="v0.1.0",
                target="aarch64-apple-darwin",
                binary_path=bin_path,
                out_dir=out2,
                source_date_epoch=epoch,
                repo_root=root,
            )

            bytes1 = tar1.read_bytes()
            bytes2 = tar2.read_bytes()
            self.assertEqual(bytes1, bytes2)
            self.assertEqual(
                hashlib.sha256(bytes1).hexdigest(),
                hashlib.sha256(bytes2).hexdigest(),
            )

            # Raw gzip header checks: magic 1f 8b, FNAME bit (0x08) unset, mtime == 0.
            self.assertEqual(bytes1[0:2], b"\x1f\x8b")
            self.assertEqual(bytes1[3] & 0x08, 0)
            self.assertEqual(bytes1[4:8], b"\x00\x00\x00\x00")

            # Unpack tar and verify every normalized member header.
            expected_root = "nocket-v0.1.0-aarch64-apple-darwin"
            expected_members = [
                (expected_root, True, 0o755),
                (f"{expected_root}/LICENSE-APACHE", False, 0o644),
                (f"{expected_root}/LICENSE-MIT", False, 0o644),
                (f"{expected_root}/README.md", False, 0o644),
                (f"{expected_root}/nocket", False, 0o755),
            ]
            with tarfile.open(tar1, mode="r:gz") as tf:
                members = tf.getmembers()
                self.assertEqual(len(members), len(expected_members))
                for member, (exp_name, exp_dir, exp_mode) in zip(members, expected_members):
                    self.assertEqual(member.name, exp_name)
                    self.assertEqual(member.isdir(), exp_dir)
                    self.assertEqual(member.mode, exp_mode)
                    self.assertEqual(member.uid, 0)
                    self.assertEqual(member.gid, 0)
                    self.assertEqual(member.uname, "")
                    self.assertEqual(member.gname, "")
                    self.assertEqual(member.mtime, epoch)
                    self.assertEqual(member.devmajor, 0)
                    self.assertEqual(member.devminor, 0)
                    self.assertEqual(member.pax_headers, {})

    def test_package_refuses_symlinks_and_ustar_mtime_overflow(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo"
            root.mkdir()
            _write_fake_repo(root, version="0.1.0")

            real_bin = Path(td) / "real_nocket"
            real_bin.write_bytes(_make_fake_binary("x86_64-unknown-linux-gnu"))
            link_bin = Path(td) / "link_nocket"
            os.symlink(real_bin, link_bin)

            with self.assertRaises(ValueError):
                pr.package_release(
                    tag="v0.1.0",
                    target="x86_64-unknown-linux-gnu",
                    binary_path=link_bin,
                    out_dir=Path(td) / "out",
                    source_date_epoch=1_700_000_000,
                    repo_root=root,
                )

            # Symlinked README.md refused
            real_readme = Path(td) / "outside_readme.md"
            real_readme.write_text("outside\n", encoding="utf-8")
            (root / "README.md").unlink()
            os.symlink(real_readme, root / "README.md")
            with self.assertRaises(ValueError):
                pr.package_release(
                    tag="v0.1.0",
                    target="x86_64-unknown-linux-gnu",
                    binary_path=real_bin,
                    out_dir=Path(td) / "out2",
                    source_date_epoch=1_700_000_000,
                    repo_root=root,
                )

            # Restore regular README and check USTAR mtime ceiling overflow
            (root / "README.md").unlink()
            (root / "README.md").write_text("# ok\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                pr.package_release(
                    tag="v0.1.0",
                    target="x86_64-unknown-linux-gnu",
                    binary_path=real_bin,
                    out_dir=Path(td) / "out3",
                    source_date_epoch=pr.USTAR_MAX_MTIME + 1,
                    repo_root=root,
                )

    def test_checksums_exact_bytes_and_fail_closed_on_missing_extra_or_stray_entries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo"
            root.mkdir()
            _write_fake_repo(root, version="0.1.0")

            dist = Path(td) / "dist"
            dist.mkdir()

            expected_hashes: dict[str, str] = {}
            for idx, target in enumerate(pr.TARGETS):
                bin_path = Path(td) / f"bin-{target}"
                bin_path.write_bytes(_make_fake_binary(target) + bytes([idx + 1]))
                out = pr.package_release(
                    tag="v0.1.0",
                    target=target,
                    binary_path=bin_path,
                    out_dir=dist,
                    source_date_epoch=1_700_000_000,
                    repo_root=root,
                )
                expected_hashes[out.name] = hashlib.sha256(out.read_bytes()).hexdigest()

            # Exact sorted `<64-hex>  <filename>\n` byte assertion (TC-06)
            sums_path = pr.generate_checksums(
                tag="v0.1.0",
                dist_dir=dist,
                cargo_toml=root / "Cargo.toml",
            )
            expected_bytes = "".join(
                f"{expected_hashes[name]}  {name}\n" for name in sorted(expected_hashes)
            ).encode("utf-8")
            self.assertEqual(sums_path.read_bytes(), expected_bytes)

            # Remove SHA256SUMS.txt, add stray non-tarball file -> must fail closed
            sums_path.unlink()
            stray = dist / "notes.txt"
            stray.write_text("stray\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                pr.generate_checksums(
                    tag="v0.1.0",
                    dist_dir=dist,
                    cargo_toml=root / "Cargo.toml",
                )
            stray.unlink()

            # Extra unexpected .tar.gz -> must fail closed
            extra = dist / "nocket-v0.1.0-evil-target.tar.gz"
            extra.write_bytes(b"extra")
            with self.assertRaises(ValueError):
                pr.generate_checksums(
                    tag="v0.1.0",
                    dist_dir=dist,
                    cargo_toml=root / "Cargo.toml",
                )
            extra.unlink()

            # Missing one target tarball -> must fail closed
            first_tar = dist / pr.archive_name("v0.1.0", pr.TARGETS[0])
            saved_bytes = first_tar.read_bytes()
            first_tar.unlink()
            with self.assertRaises(ValueError):
                pr.generate_checksums(
                    tag="v0.1.0",
                    dist_dir=dist,
                    cargo_toml=root / "Cargo.toml",
                )

            # Symlinked tarball -> must fail closed
            outside = Path(td) / "outside.tar.gz"
            outside.write_bytes(saved_bytes)
            os.symlink(outside, first_tar)
            with self.assertRaises(ValueError):
                pr.generate_checksums(
                    tag="v0.1.0",
                    dist_dir=dist,
                    cargo_toml=root / "Cargo.toml",
                )

    def test_package_refuses_host_paths_in_binary_and_symlinked_dirs_while_preserving_existing_tarballs(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo"
            root.mkdir()
            _write_fake_repo(root, version="0.1.0")

            # 1. Native binary containing unremapped host paths fails closed, while serde/src/private is allowed.
            for forbidden in (
                b"/" + b"Users" + b"/alice/src/main.rs",
                b"/private/var/folders/xx/bin",
                b"/private/tmp/build/out",
            ):
                tainted = Path(td) / "tainted_bin"
                tainted.write_bytes(_make_fake_binary("x86_64-unknown-linux-gnu") + forbidden)
                with self.assertRaisesRegex(ValueError, "unremapped host path prefix"):
                    pr.package_release(
                        tag="v0.1.0",
                        target="x86_64-unknown-linux-gnu",
                        binary_path=tainted,
                        out_dir=Path(td) / "out_bad",
                        source_date_epoch=1_700_000_000,
                        repo_root=root,
                    )

            clean_with_serde = Path(td) / "clean_serde_bin"
            clean_with_serde.write_bytes(
                _make_fake_binary("x86_64-unknown-linux-gnu")
                + b"/cargo/registry/src/serde-1.0.230/src/private/de.rs"
            )
            dist = Path(td) / "dist"
            dist.mkdir()
            sentinel = dist / "existing-other-target.tar.gz"
            sentinel.write_bytes(b"keep-me")

            out = pr.package_release(
                tag="v0.1.0",
                target="x86_64-unknown-linux-gnu",
                binary_path=clean_with_serde,
                out_dir=dist,
                source_date_epoch=1_700_000_000,
                repo_root=root,
            )
            self.assertTrue(out.is_file())
            self.assertEqual(sentinel.read_bytes(), b"keep-me")

            # 2. Symlinked out_dir, repo_root, and out_path all refused.
            link_out_dir = Path(td) / "link_dist"
            os.symlink(dist, link_out_dir)
            with self.assertRaisesRegex(ValueError, "out_dir"):
                pr.package_release(
                    tag="v0.1.0",
                    target="x86_64-unknown-linux-gnu",
                    binary_path=clean_with_serde,
                    out_dir=link_out_dir,
                    source_date_epoch=1_700_000_000,
                    repo_root=root,
                )

            link_repo = Path(td) / "link_repo"
            os.symlink(root, link_repo)
            with self.assertRaisesRegex(ValueError, "repo_root"):
                pr.package_release(
                    tag="v0.1.0",
                    target="x86_64-unknown-linux-gnu",
                    binary_path=clean_with_serde,
                    out_dir=dist,
                    source_date_epoch=1_700_000_000,
                    repo_root=link_repo,
                )

            out.unlink()
            outside_tar = Path(td) / "outside.tar.gz"
            outside_tar.write_bytes(b"orig")
            os.symlink(outside_tar, out)
            with self.assertRaisesRegex(ValueError, "symlink or non-regular"):
                pr.package_release(
                    tag="v0.1.0",
                    target="x86_64-unknown-linux-gnu",
                    binary_path=clean_with_serde,
                    out_dir=dist,
                    source_date_epoch=1_700_000_000,
                    repo_root=root,
                )
            self.assertEqual(outside_tar.read_bytes(), b"orig")

    def test_release_remap_order_and_ci_base_ref_env_hygiene(self) -> None:
        release_doc = _load_yaml(RELEASE_WORKFLOW)
        build_steps = release_doc["jobs"]["build"]["steps"]
        build_run = next(
            step["run"] for step in build_steps if step.get("name") == "Build deterministic release binary"
        )
        home_idx = build_run.find("--remap-path-prefix=${HOME}=/home_redacted")
        cargo_idx = build_run.find("--remap-path-prefix=${CARGO_HOME_EFF}=/cargo")
        rustup_idx = build_run.find("--remap-path-prefix=${RUSTUP_HOME_EFF}=/rustup")
        ws_idx = build_run.find("--remap-path-prefix=${GITHUB_WORKSPACE}=/build")
        self.assertGreaterEqual(home_idx, 0)
        self.assertLess(home_idx, cargo_idx, "${HOME} remap must appear strictly first (last-match-wins)")
        self.assertLess(home_idx, rustup_idx)
        self.assertLess(home_idx, ws_idx)

        ci_doc = _load_yaml(CI_WORKFLOW)
        utc_step = next(
            step
            for step in ci_doc["jobs"]["lint-and-build"]["steps"]
            if "UTC" in step.get("name", "")
        )
        self.assertEqual(utc_step.get("env", {}).get("BASE_REF"), "${{ github.base_ref }}")
        self.assertNotIn("${{ github.base_ref }}", utc_step["run"])
        self.assertIn("origin/${BASE_REF}..HEAD^2", utc_step["run"])


if __name__ == "__main__":
    unittest.main()
