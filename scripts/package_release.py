#!/usr/bin/env python3
"""Deterministic release packager and SHA-256 checksum verifier for Nocket.

Single source of truth for:
- Supported release targets and expected native binary headers (`TARGET_SPECS` / `TARGETS`)
- Release tag <-> `Cargo.toml` `[workspace.package].version` equality mold
- Bit-for-bit reproducible USTAR `.tar.gz` packaging (zero BSD vs GNU `tar` divergence)
- Exact-set `SHA256SUMS.txt` generation and verification
"""

from __future__ import annotations

import argparse
import dataclasses
import gzip
import hashlib
import io
import os
import stat
import struct
import sys
import tarfile
import tomllib
from pathlib import Path

try:
    from package_web_bundle import check_no_host_paths
except ModuleNotFoundError:
    from scripts.package_web_bundle import check_no_host_paths


@dataclasses.dataclass(frozen=True)
class TargetBinarySpec:
    kind: str  # "macho64_le" | "elf64_le"
    magic: bytes
    arch_code: int


TARGET_SPECS: dict[str, TargetBinarySpec] = {
    "aarch64-apple-darwin": TargetBinarySpec(
        kind="macho64_le",
        magic=b"\xcf\xfa\xed\xfe",
        arch_code=0x0100000C,  # CPU_TYPE_ARM64
    ),
    "x86_64-apple-darwin": TargetBinarySpec(
        kind="macho64_le",
        magic=b"\xcf\xfa\xed\xfe",
        arch_code=0x01000007,  # CPU_TYPE_X86_64
    ),
    "x86_64-unknown-linux-gnu": TargetBinarySpec(
        kind="elf64_le",
        magic=b"\x7fELF",
        arch_code=62,  # EM_X86_64
    ),
}

TARGETS: tuple[str, ...] = tuple(TARGET_SPECS.keys())

USTAR_MAX_MTIME: int = 0o77777777777
DOC_FILES: tuple[str, ...] = ("LICENSE-APACHE", "LICENSE-MIT", "README.md")
BINARY_ARCHIVE_NAME: str = "nocket"
CHECKSUMS_FILENAME: str = "SHA256SUMS.txt"


def archive_name(tag: str, target: str) -> str:
    return f"nocket-{tag}-{target}.tar.gz"


def _require_regular_file(path: Path, label: str, *, allow_empty: bool = False) -> os.stat_result:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise ValueError(f"{label} not found: {path}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"{label} must be a regular file (symlinks/special files refused): {path}")
    if not allow_empty and st.st_size == 0:
        raise ValueError(f"{label} must be non-empty: {path}")
    return st


def resolve_and_validate_tag(cargo_toml: Path, tag: str | None = None) -> str:
    """Single version mold: load `[workspace.package].version` via `tomllib` and require `tag == f'v{version}'`."""
    _require_regular_file(cargo_toml, "Cargo.toml")
    with cargo_toml.open("rb") as fh:
        data = tomllib.load(fh)
    try:
        version = data["workspace"]["package"]["version"]
    except (KeyError, TypeError) as exc:
        raise ValueError("Cargo.toml missing [workspace.package].version") from exc
    if not isinstance(version, str) or not version:
        raise ValueError("[workspace.package].version must be a non-empty string")
    if (
        "/" in version
        or "\\" in version
        or ".." in version
        or any(ord(c) < 0x20 or ord(c) == 0x7F or c.isspace() for c in version)
    ):
        raise ValueError(f"unsafe characters in workspace version: {version!r}")

    expected = f"v{version}"
    if tag is not None and tag != expected:
        raise ValueError(f"tag {tag!r} does not match Cargo.toml version ({expected!r})")
    return expected


def verify_binary_header(binary_path: Path, target: str) -> None:
    """Verify the raw binary header matches `TARGET_SPECS[target]` (no `file(1)` prose)."""
    if target not in TARGET_SPECS:
        raise ValueError(f"unsupported release target: {target!r}")
    spec = TARGET_SPECS[target]
    _require_regular_file(binary_path, "binary")

    with binary_path.open("rb") as fh:
        header = fh.read(20)

    if spec.kind == "macho64_le":
        if len(header) < 8:
            raise ValueError(f"binary too short for Mach-O 64 header: {binary_path}")
        if header[0:4] != spec.magic:
            raise ValueError(
                f"binary magic {header[0:4].hex()} does not match expected Mach-O 64 LE "
                f"{spec.magic.hex()} for {target}"
            )
        (cputype,) = struct.unpack("<I", header[4:8])
        if cputype != spec.arch_code:
            raise ValueError(
                f"Mach-O cputype 0x{cputype:08x} does not match expected "
                f"0x{spec.arch_code:08x} for {target}"
            )
    elif spec.kind == "elf64_le":
        if len(header) < 20:
            raise ValueError(f"binary too short for ELF64 header: {binary_path}")
        if header[0:4] != spec.magic:
            raise ValueError(
                f"binary magic {header[0:4].hex()} does not match expected ELF "
                f"{spec.magic.hex()} for {target}"
            )
        ei_class = header[4]
        ei_data = header[5]
        if ei_class != 2 or ei_data != 1:
            raise ValueError(
                f"ELF header class/data ({ei_class}/{ei_data}) is not ELF64 little-endian for {target}"
            )
        (e_machine,) = struct.unpack("<H", header[18:20])
        if e_machine != spec.arch_code:
            raise ValueError(
                f"ELF e_machine {e_machine} does not match expected {spec.arch_code} for {target}"
            )
    else:
        raise ValueError(f"unknown TargetBinarySpec kind: {spec.kind!r}")


def _normalized_tarinfo(
    name: str,
    *,
    is_dir: bool,
    size: int,
    mode: int,
    mtime: int,
) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name=name)
    info.type = tarfile.DIRTYPE if is_dir else tarfile.REGTYPE
    info.size = 0 if is_dir else size
    info.mode = mode
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    info.mtime = mtime
    info.devmajor = 0
    info.devminor = 0
    info.pax_headers = {}
    return info


def _require_real_dir(path: Path, label: str) -> os.stat_result:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise ValueError(f"{label} not found: {path}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"{label} must be a real directory (symlinks/non-dirs refused): {path}")
    return st


def package_release(
    *,
    tag: str,
    target: str,
    binary_path: Path,
    out_dir: Path,
    source_date_epoch: int,
    repo_root: Path,
) -> Path:
    if not (0 <= source_date_epoch <= USTAR_MAX_MTIME):
        raise ValueError(
            f"source_date_epoch {source_date_epoch} out of USTAR range 0..={USTAR_MAX_MTIME}"
        )
    _require_real_dir(repo_root, "repo_root")
    validated_tag = resolve_and_validate_tag(repo_root / "Cargo.toml", tag)
    verify_binary_header(binary_path, target)
    check_no_host_paths(binary_path, label="release binary")

    entries: list[tuple[str, Path, int]] = []
    for doc in DOC_FILES:
        doc_path = repo_root / doc
        _require_regular_file(doc_path, doc)
        entries.append((doc, doc_path, 0o644))
    entries.append((BINARY_ARCHIVE_NAME, binary_path, 0o755))
    entries.sort(key=lambda item: item[0])

    if out_dir.exists() or out_dir.is_symlink():
        _require_real_dir(out_dir, "out_dir")
    else:
        out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / archive_name(validated_tag, target)
    if out_path.exists() or out_path.is_symlink():
        out_st = os.lstat(out_path)
        if stat.S_ISLNK(out_st.st_mode) or not stat.S_ISREG(out_st.st_mode):
            raise ValueError(f"refusing symlink or non-regular output archive path: {out_path}")
    root_name = f"nocket-{validated_tag}-{target}"

    with out_path.open("wb") as raw_fh:
        with gzip.GzipFile(
            filename="",
            mode="wb",
            fileobj=raw_fh,
            mtime=0,
            compresslevel=9,
        ) as gz_fh:
            with tarfile.open(
                fileobj=gz_fh,
                mode="w",
                format=tarfile.USTAR_FORMAT,
            ) as tar:
                root_info = _normalized_tarinfo(
                    root_name,
                    is_dir=True,
                    size=0,
                    mode=0o755,
                    mtime=source_date_epoch,
                )
                tar.addfile(root_info)
                for rel_name, src_path, mode in entries:
                    payload = src_path.read_bytes()
                    info = _normalized_tarinfo(
                        f"{root_name}/{rel_name}",
                        is_dir=False,
                        size=len(payload),
                        mode=mode,
                        mtime=source_date_epoch,
                    )
                    tar.addfile(info, io.BytesIO(payload))

    return out_path


def generate_checksums(*, tag: str, dist_dir: Path, cargo_toml: Path) -> Path:
    validated_tag = resolve_and_validate_tag(cargo_toml, tag)
    _require_real_dir(dist_dir, "dist_dir")

    expected = sorted(archive_name(validated_tag, t) for t in TARGETS)
    actual = sorted(entry.name for entry in os.scandir(dist_dir))
    if actual != expected:
        missing = sorted(set(expected) - set(actual))
        unexpected = sorted(set(actual) - set(expected))
        raise ValueError(
            f"dist_dir entries mismatch for {validated_tag}: "
            f"missing={missing}, unexpected={unexpected}"
        )

    lines: list[str] = []
    for filename in expected:
        path = dist_dir / filename
        _require_regular_file(path, filename)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        lines.append(f"{digest}  {filename}\n")

    out_path = dist_dir / CHECKSUMS_FILENAME
    out_path.write_text("".join(lines), encoding="utf-8")
    return out_path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Deterministic Nocket release packager")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_tag = sub.add_parser("resolve-tag", help="Resolve and validate release tag against Cargo.toml")
    p_tag.add_argument("--cargo-toml", type=Path, default=Path("Cargo.toml"))
    p_tag.add_argument("--tag", type=str, default=None)

    p_pkg = sub.add_parser("package", help="Package one reproducible target tarball")
    p_pkg.add_argument("--tag", type=str, required=True)
    p_pkg.add_argument("--target", type=str, required=True)
    p_pkg.add_argument("--binary", type=Path, required=True)
    p_pkg.add_argument("--out-dir", type=Path, required=True)
    p_pkg.add_argument("--source-date-epoch", type=int, required=True)
    p_pkg.add_argument("--repo-root", type=Path, default=Path("."))

    p_sum = sub.add_parser("checksums", help="Generate exact-set SHA256SUMS.txt")
    p_sum.add_argument("--tag", type=str, required=True)
    p_sum.add_argument("--dist-dir", type=Path, required=True)
    p_sum.add_argument("--cargo-toml", type=Path, default=Path("Cargo.toml"))

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.cmd == "resolve-tag":
            resolved = resolve_and_validate_tag(args.cargo_toml, args.tag)
            print(resolved)
        elif args.cmd == "package":
            out_path = package_release(
                tag=args.tag,
                target=args.target,
                binary_path=args.binary,
                out_dir=args.out_dir,
                source_date_epoch=args.source_date_epoch,
                repo_root=args.repo_root,
            )
            print(out_path)
        elif args.cmd == "checksums":
            out_path = generate_checksums(
                tag=args.tag,
                dist_dir=args.dist_dir,
                cargo_toml=args.cargo_toml,
            )
            print(out_path)
        else:
            raise ValueError(f"unknown subcommand: {args.cmd}")
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
