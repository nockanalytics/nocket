#!/usr/bin/env python3
"""Deterministic web-bundle packager and verifier for `packages/nocket-web` + `nocket-wasm`.

Single-owner facts:
- Reads the exact `wasm-bindgen` pin from workspace `Cargo.toml` via stdlib `tomllib`.
- Validates input `.wasm` magic (`\\x00asm\\x01\\x00\\x00\\x00`) and rejects symlinks/path traversal.
- Emits deterministic `bundle-manifest.json` (sorted keys, zero timestamps) and verifies exact
  file-set + byte_len + SHA-256 parity.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib

REPO_ROOT = Path(__file__).resolve().parent.parent
MANIFEST_FILENAME = "bundle-manifest.json"
WASM_MAGIC = b"\x00asm\x01\x00\x00\x00"
FORBIDDEN_HOST_PATH_PATTERNS = (
    b"/" + b"Users" + b"/",
    b"/" + b"home" + b"/",
    b"\\" + b"Users" + b"\\",
    b"/root/",
    b"/tmp/",
    b"/private/var/",
    b"/private/tmp/",
    b"/var/folders/",
    b"/.cargo/",
    b"\\.cargo\\",
    b"/.rustup/",
    b"\\.rustup\\",
)
WEB_SOURCE_FILES = (
    "broadcast_mold.js",
    "client.js",
    "filters.js",
    "index.js",
    "opfs.js",
    "packs.js",
    "sync.js",
    "wallet_rpc.js",
    "worker.js",
)
GENERATED_WASM_FILES = (
    "nocket_wasm.js",
    "nocket_wasm_bg.wasm",
)


def read_wasm_bindgen_pin(repo_root: Path = REPO_ROOT) -> str:
    cargo_toml = repo_root / "Cargo.toml"
    with cargo_toml.open("rb") as fh:
        doc = tomllib.load(fh)
    deps = doc.get("workspace", {}).get("dependencies", {})
    raw = deps.get("wasm-bindgen")
    if isinstance(raw, dict):
        raw = raw.get("version")
    if not isinstance(raw, str) or not raw.startswith("="):
        raise ValueError("Cargo.toml [workspace.dependencies].wasm-bindgen must be exact-pinned (=x.y.z)")
    version = raw[1:].strip()
    if not version:
        raise ValueError("Cargo.toml wasm-bindgen version pin is empty")
    return version


def sha256_file(path: Path) -> tuple[int, str]:
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"refusing non-regular file: {path}")
    h = hashlib.sha256()
    total = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            total += len(chunk)
            h.update(chunk)
    return total, h.hexdigest()


def check_wasm_magic(wasm_path: Path) -> None:
    st = os.lstat(wasm_path)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"input wasm must be a regular file: {wasm_path}")
    with wasm_path.open("rb") as fh:
        head = fh.read(len(WASM_MAGIC))
    if head != WASM_MAGIC:
        raise ValueError(f"input wasm lacks valid WebAssembly v1 magic header: {wasm_path}")


def check_no_host_paths(path: Path, *, label: str = "artifact") -> None:
    """Fail closed if a compiled or generated release artifact embeds unremapped host paths."""
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"{label} must be a regular file: {path}")
    data = path.read_bytes()
    lower = data.lower()
    for pattern in FORBIDDEN_HOST_PATH_PATTERNS:
        if pattern.lower() in lower:
            raise ValueError(
                f"refusing {label} containing unremapped host path prefix {pattern.decode('ascii')!r}: "
                f"{path} (rebuild with RUSTFLAGS='--remap-path-prefix=$HOME=/home_redacted "
                "--remap-path-prefix=$HOME/.cargo=/cargo --remap-path-prefix=$HOME/.rustup=/rustup "
                "--remap-path-prefix=$PWD=/build')"
            )


def check_wasm_bindgen_version(wasm_bindgen_bin: str, expected_version: str) -> None:
    proc = subprocess.run(
        [wasm_bindgen_bin, "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise ValueError(f"wasm-bindgen --version failed: {proc.stderr.strip()}")
    actual = proc.stdout.strip()
    expected = f"wasm-bindgen {expected_version}"
    if actual != expected:
        raise ValueError(f"wasm-bindgen version mismatch: got {actual!r}, expected {expected!r}")


def validate_manifest_relpath(relpath: str) -> None:
    if (
        not isinstance(relpath, str)
        or not relpath
        or "/" in relpath
        or "\\" in relpath
        or ".." in relpath
        or relpath in (".", MANIFEST_FILENAME)
    ):
        raise ValueError(f"invalid bundle manifest path: {relpath!r}")


def build_bundle(
    wasm_path: Path,
    wasm_bindgen_bin: str,
    out_dir: Path,
    repo_root: Path = REPO_ROOT,
) -> dict:
    pinned_version = read_wasm_bindgen_pin(repo_root)
    check_wasm_magic(wasm_path)
    check_no_host_paths(wasm_path, label="input wasm")
    check_wasm_bindgen_version(wasm_bindgen_bin, pinned_version)

    web_src_dir = repo_root / "packages" / "nocket-web" / "src"
    for name in WEB_SOURCE_FILES:
        src = web_src_dir / name
        st = os.lstat(src)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"missing web source file: {src}")

    if out_dir.exists() or out_dir.is_symlink():
        st = os.lstat(out_dir)
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"refusing symlink output directory: {out_dir}")
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="nocket-web-bindgen-") as tmp_str:
        tmp_dir = Path(tmp_str)
        proc = subprocess.run(
            [
                wasm_bindgen_bin,
                "--target",
                "web",
                "--out-dir",
                str(tmp_dir),
                str(wasm_path),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise ValueError(f"wasm-bindgen failed: {proc.stderr.strip()}")

        for name in GENERATED_WASM_FILES:
            src = tmp_dir / name
            if not src.is_file():
                raise ValueError(f"wasm-bindgen did not emit expected artifact: {name}")
            if name.endswith(".wasm"):
                check_wasm_magic(src)
            check_no_host_paths(src, label=f"generated bundle artifact ({name})")
            shutil.copyfile(src, out_dir / name)

    for name in WEB_SOURCE_FILES:
        shutil.copyfile(web_src_dir / name, out_dir / name)

    all_files = sorted((*WEB_SOURCE_FILES, *GENERATED_WASM_FILES))
    entries = []
    for name in all_files:
        byte_len, digest = sha256_file(out_dir / name)
        entries.append({"byte_len": byte_len, "path": name, "sha256": digest})

    manifest = {
        "files": entries,
        "schema_version": 1,
        "wasm_bindgen_version": pinned_version,
    }
    manifest_text = json.dumps(manifest, sort_keys=True, indent=2) + "\n"
    (out_dir / MANIFEST_FILENAME).write_text(manifest_text, encoding="utf-8")
    return manifest


def verify_bundle(bundle_dir: Path, repo_root: Path = REPO_ROOT) -> dict:
    pinned_version = read_wasm_bindgen_pin(repo_root)
    dir_st = os.lstat(bundle_dir)
    if not stat.S_ISDIR(dir_st.st_mode):
        raise ValueError(f"bundle directory must be a real directory (no symlinks): {bundle_dir}")

    manifest_path = bundle_dir / MANIFEST_FILENAME
    manifest_st = os.lstat(manifest_path)
    if not stat.S_ISREG(manifest_st.st_mode):
        raise ValueError(f"missing or non-regular {MANIFEST_FILENAME}")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict):
        raise ValueError("bundle-manifest.json must be a JSON object")
    if set(manifest.keys()) != {"files", "schema_version", "wasm_bindgen_version"}:
        raise ValueError("bundle-manifest.json has unexpected top-level keys")
    if manifest["schema_version"] != 1:
        raise ValueError(f"unsupported bundle manifest schema_version: {manifest['schema_version']!r}")
    if manifest["wasm_bindgen_version"] != pinned_version:
        raise ValueError(
            f"manifest wasm_bindgen_version {manifest['wasm_bindgen_version']!r} != pinned {pinned_version!r}"
        )

    files = manifest["files"]
    if not isinstance(files, list) or not files:
        raise ValueError("bundle-manifest.json files must be a non-empty list")

    expected_by_path: dict[str, tuple[int, str]] = {}
    for entry in files:
        if not isinstance(entry, dict) or set(entry.keys()) != {"byte_len", "path", "sha256"}:
            raise ValueError(f"invalid manifest file entry: {entry!r}")
        rel = entry["path"]
        validate_manifest_relpath(rel)
        if rel in expected_by_path:
            raise ValueError(f"duplicate path in manifest: {rel!r}")
        byte_len = entry["byte_len"]
        digest = entry["sha256"]
        if not isinstance(byte_len, int) or isinstance(byte_len, bool) or byte_len <= 0:
            raise ValueError(f"invalid byte_len for {rel}: {byte_len!r}")
        if not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ValueError(f"invalid sha256 for {rel}: {digest!r}")
        expected_by_path[rel] = (byte_len, digest)

    actual_names: set[str] = set()
    for child in sorted(bundle_dir.iterdir(), key=lambda p: p.name):
        st = os.lstat(child)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"refusing non-regular entry in bundle directory: {child.name}")
        if child.name == MANIFEST_FILENAME:
            continue
        actual_names.add(child.name)

    expected_names = set(expected_by_path.keys())
    required_bundle_names = set((*WEB_SOURCE_FILES, *GENERATED_WASM_FILES))
    if expected_names != required_bundle_names:
        extra = sorted(expected_names - required_bundle_names)
        missing = sorted(required_bundle_names - expected_names)
        raise ValueError(
            f"manifest file set does not match required bundle files (missing={missing}, extra={extra})"
        )
    if actual_names != expected_names:
        extra = sorted(actual_names - expected_names)
        missing = sorted(expected_names - actual_names)
        raise ValueError(f"bundle file set mismatch (missing={missing}, extra={extra})")

    for rel in sorted(expected_names):
        expected_len, expected_sha = expected_by_path[rel]
        target = bundle_dir / rel
        actual_len, actual_sha = sha256_file(target)
        if actual_len != expected_len or actual_sha != expected_sha:
            raise ValueError(
                f"bundle integrity mismatch for {rel}: got ({actual_len}, {actual_sha}), "
                f"expected ({expected_len}, {expected_sha})"
            )
        if rel.endswith(".wasm"):
            check_wasm_magic(target)
        if rel in GENERATED_WASM_FILES:
            check_no_host_paths(target, label=f"bundle artifact ({rel})")

    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build or verify deterministic nocket-web bundle.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_build = sub.add_parser("build", help="Build deterministic static web bundle.")
    p_build.add_argument("--wasm", required=True, type=Path, help="Path to compiled nocket_wasm.wasm")
    p_build.add_argument("--wasm-bindgen", required=True, help="Path to wasm-bindgen CLI binary")
    p_build.add_argument("--out", required=True, type=Path, help="Output bundle directory")

    p_verify = sub.add_parser("verify", help="Verify an existing web bundle against bundle-manifest.json.")
    p_verify.add_argument("--bundle-dir", required=True, type=Path, help="Bundle directory to verify")

    args = parser.parse_args(argv)
    try:
        if args.command == "build":
            manifest = build_bundle(args.wasm, args.wasm_bindgen, args.out)
            print(
                f"nocket-web bundle built: {len(manifest['files'])} files "
                f"(wasm-bindgen {manifest['wasm_bindgen_version']}) -> {args.out}"
            )
            return 0
        if args.command == "verify":
            manifest = verify_bundle(args.bundle_dir)
            print(
                f"nocket-web bundle verified: {len(manifest['files'])} files "
                f"(wasm-bindgen {manifest['wasm_bindgen_version']})"
            )
            return 0
    except Exception as exc:  # noqa: BLE001
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
