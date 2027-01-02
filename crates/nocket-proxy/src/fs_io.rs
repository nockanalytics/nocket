//! Single-owner bounded regular-file reader, atomic writer, and symlink-safe directory builder.
//!
//! Security invariants:
//! - [`read_bounded_regular_file`] is the sole file-read policy for packs, proof packs, filters,
//!   and immutable disk cache entries: it refuses symlinks and non-regular files via `lstat` +
//!   `open` + `fstat` (with `(dev, ino)` equality on Unix, zero `unsafe`) and bounds reads to
//!   `max_bytes + 1` before allocation.
//! - [`atomic_write_file`] writes to a unique `create_new(true)` (`O_EXCL`) temp file (with mode
//!   `0o600` on Unix for [`WriteMode::Private0600`]), calls `sync_all`, re-checks destination
//!   `symlink_metadata`, and atomically renames into place.
//! - [`ensure_private_dir_no_symlink`] rejects empty paths and `..` traversal, never calls
//!   `create_dir_all`, and creates owned directory segments one component at a time (`0o700` on
//!   Unix) while refusing symlinks at every checked component.

use std::fmt;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest as _, Sha256};

use nocket_core::reducer::MAX_PROOF_PACK_BYTES;

use crate::filters::encode_lower_hex;

/// Shared cumulative raw input ceiling for multi-file pack/proof-pack commands (`64 MiB`).
pub const MAX_PACK_TOTAL_INPUT_BYTES: usize = 16 * MAX_PROOF_PACK_BYTES;

const MAX_TEMP_CREATE_ATTEMPTS: u32 = 16;

static TEMP_NONCE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// File permission policy for [`atomic_write_file`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WriteMode {
    /// Default process umask (for user-specified CLI `--out` artifacts).
    Standard,
    /// Owner read/write only (`0o600` on Unix; for local cache entries).
    Private0600,
}

/// Closed error enum for [`read_bounded_regular_file`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileReadError {
    NotFound,
    OpenFailed,
    SymlinkOrNonRegular,
    TooLarge { max_bytes: usize },
    ReadFailed,
}

impl fmt::Display for FileReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => write!(f, "input file not found"),
            Self::OpenFailed => write!(f, "failed to open input file"),
            Self::SymlinkOrNonRegular => {
                write!(f, "input path must be a regular non-symlink file")
            }
            Self::TooLarge { max_bytes } => {
                write!(f, "input file exceeds size limit ({max_bytes} bytes)")
            }
            Self::ReadFailed => write!(f, "failed reading input file"),
        }
    }
}

impl std::error::Error for FileReadError {}

#[cfg(unix)]
fn is_nofollow_symlink_errno(errno: Option<i32>) -> bool {
    match errno {
        Some(libc::ELOOP) => true,
        #[cfg(target_os = "freebsd")]
        Some(libc::EMLINK) => true,
        #[cfg(target_os = "netbsd")]
        Some(libc::EFTYPE) => true,
        _ => false,
    }
}

/// Strictly bounded regular-file reader that refuses symlinks and non-regular files.
pub fn read_bounded_regular_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>, FileReadError> {
    let lstat_meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Err(FileReadError::NotFound),
        Err(_) => return Err(FileReadError::OpenFailed),
    };
    if lstat_meta.file_type().is_symlink() || !lstat_meta.is_file() {
        return Err(FileReadError::SymlinkOrNonRegular);
    }

    let mut open_opts = OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        open_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = match open_opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Err(FileReadError::NotFound),
        #[cfg(unix)]
        Err(err) if is_nofollow_symlink_errno(err.raw_os_error()) => {
            return Err(FileReadError::SymlinkOrNonRegular);
        }
        Err(_) => return Err(FileReadError::OpenFailed),
    };
    let open_meta = file.metadata().map_err(|_| FileReadError::OpenFailed)?;
    if !open_meta.is_file() {
        return Err(FileReadError::SymlinkOrNonRegular);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if (open_meta.dev(), open_meta.ino()) != (lstat_meta.dev(), lstat_meta.ino()) {
            return Err(FileReadError::SymlinkOrNonRegular);
        }
    }

    let cap = (max_bytes as u64).saturating_add(1);
    let mut buf = Vec::new();
    file.take(cap)
        .read_to_end(&mut buf)
        .map_err(|_| FileReadError::ReadFailed)?;
    if buf.len() > max_bytes {
        return Err(FileReadError::TooLarge { max_bytes });
    }
    Ok(buf)
}

/// Closed error enum for [`read_bounded_input_files`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MultiFileReadError {
    EmptyInput,
    TooManyInputs { max_count: usize },
    InputRead { index: usize, err: FileReadError },
    CumulativeTooLarge { max_total_bytes: usize },
}

/// Read a bounded batch of regular non-symlink files with per-file and cumulative ceilings.
pub fn read_bounded_input_files(
    paths: &[PathBuf],
    allow_empty: bool,
    max_count: usize,
    max_each_bytes: usize,
    max_total_bytes: usize,
) -> Result<Vec<Vec<u8>>, MultiFileReadError> {
    if paths.is_empty() {
        return if allow_empty {
            Ok(Vec::new())
        } else {
            Err(MultiFileReadError::EmptyInput)
        };
    }
    if paths.len() > max_count {
        return Err(MultiFileReadError::TooManyInputs { max_count });
    }
    let mut cumulative = 0usize;
    let mut inputs = Vec::with_capacity(paths.len());
    for (idx, path) in paths.iter().enumerate() {
        let bytes = read_bounded_regular_file(path, max_each_bytes).map_err(|err| {
            MultiFileReadError::InputRead {
                index: idx + 1,
                err,
            }
        })?;
        cumulative = cumulative
            .checked_add(bytes.len())
            .ok_or(MultiFileReadError::CumulativeTooLarge { max_total_bytes })?;
        if cumulative > max_total_bytes {
            return Err(MultiFileReadError::CumulativeTooLarge { max_total_bytes });
        }
        inputs.push(bytes);
    }
    Ok(inputs)
}

/// Closed error enum for [`validate_out_path`] and [`atomic_write_file`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AtomicWriteError {
    InvalidOutPath,
    OutParentNotDir,
    OutTargetForbidden,
    TempCreateFailed,
    WriteFailed,
    SyncFailed,
    RenameFailed,
}

impl fmt::Display for AtomicWriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidOutPath => {
                write!(
                    f,
                    "output path must specify a regular file path with a filename"
                )
            }
            Self::OutParentNotDir => write!(f, "output parent directory does not exist"),
            Self::OutTargetForbidden => write!(
                f,
                "output path must not point to an existing symlink, directory, or non-regular file"
            ),
            Self::TempCreateFailed => {
                write!(f, "failed to create temporary file in output directory")
            }
            Self::WriteFailed => write!(f, "failed writing output file"),
            Self::SyncFailed => write!(f, "failed syncing output file to disk"),
            Self::RenameFailed => write!(f, "failed atomically renaming output file"),
        }
    }
}

impl std::error::Error for AtomicWriteError {}

/// Validate an output file path before doing expensive work and return its parent directory.
pub fn validate_out_path(out: &Path) -> Result<PathBuf, AtomicWriteError> {
    if out.file_name().is_none() {
        return Err(AtomicWriteError::InvalidOutPath);
    }
    let parent = match out.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let parent_meta = fs::metadata(&parent).map_err(|_| AtomicWriteError::OutParentNotDir)?;
    if !parent_meta.is_dir() {
        return Err(AtomicWriteError::OutParentNotDir);
    }
    match fs::symlink_metadata(out) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(AtomicWriteError::OutTargetForbidden);
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return Err(AtomicWriteError::OutTargetForbidden),
    }
    Ok(parent)
}

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn unique_temp_name(attempt: u32) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = TEMP_NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut h = Sha256::new();
    h.update(std::process::id().to_le_bytes());
    h.update(attempt.to_le_bytes());
    h.update(seq.to_le_bytes());
    h.update(nanos.to_le_bytes());
    let digest = h.finalize();
    let suffix = encode_lower_hex(&digest[..8]);
    format!(".nocket-tmp-{suffix}")
}

/// Atomically write `bytes` into `out` via a unique `O_EXCL` temporary file in `parent`.
pub fn atomic_write_file(
    parent: &Path,
    out: &Path,
    bytes: &[u8],
    mode: WriteMode,
) -> Result<(), AtomicWriteError> {
    let mut opened = None;
    for attempt in 0..MAX_TEMP_CREATE_ATTEMPTS {
        let tmp_path = parent.join(unique_temp_name(attempt));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        if mode == WriteMode::Private0600 {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        #[cfg(not(unix))]
        let _ = mode;

        match opts.open(&tmp_path) {
            Ok(file) => {
                opened = Some((tmp_path, file));
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err(AtomicWriteError::TempCreateFailed),
        }
    }
    let Some((tmp_path, mut file)) = opened else {
        return Err(AtomicWriteError::TempCreateFailed);
    };
    let mut guard = TempFileGuard::new(tmp_path.clone());
    file.write_all(bytes)
        .map_err(|_| AtomicWriteError::WriteFailed)?;
    file.sync_all().map_err(|_| AtomicWriteError::SyncFailed)?;
    drop(file);
    // Re-check destination symlink immediately before rename (tightens TOCTOU window;
    // fail closed on any non-NotFound error, matching validate_out_path).
    match fs::symlink_metadata(out) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(AtomicWriteError::OutTargetForbidden);
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return Err(AtomicWriteError::OutTargetForbidden),
    }
    match fs::rename(&tmp_path, out) {
        Ok(()) => {
            guard.disarm();
            Ok(())
        }
        Err(_) => Err(AtomicWriteError::RenameFailed),
    }
}

/// Closed error enum for [`ensure_private_dir_no_symlink`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CacheDirError {
    EmptyPath,
    RelativePath,
    ParentTraversal,
    SymlinkOrNonDir,
    BaseMissing,
    CreateFailed,
}

impl fmt::Display for CacheDirError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyPath => write!(f, "cache directory path must not be empty"),
            Self::RelativePath => write!(f, "cache directory path must be absolute"),
            Self::ParentTraversal => {
                write!(f, "cache directory path must not contain '..' segments")
            }
            Self::SymlinkOrNonDir => {
                write!(
                    f,
                    "cache directory path must not be a symlink or non-directory"
                )
            }
            Self::BaseMissing => write!(f, "cache base directory does not exist"),
            Self::CreateFailed => write!(f, "failed to create private cache directory"),
        }
    }
}

impl std::error::Error for CacheDirError {}

/// Reject empty paths and `..` traversal components.
pub fn validate_no_parent_traversal(path: &Path) -> Result<(), CacheDirError> {
    if path.as_os_str().is_empty() {
        return Err(CacheDirError::EmptyPath);
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(CacheDirError::ParentTraversal);
        }
    }
    Ok(())
}

/// Verify `dir` exists as a non-symlink directory.
pub fn verify_dir_no_symlink(dir: &Path) -> Result<(), CacheDirError> {
    let meta = fs::symlink_metadata(dir).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            CacheDirError::BaseMissing
        } else {
            CacheDirError::SymlinkOrNonDir
        }
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(CacheDirError::SymlinkOrNonDir);
    }
    Ok(())
}

fn ensure_single_private_dir(path: &Path) -> Result<(), CacheDirError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(CacheDirError::SymlinkOrNonDir);
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let mut builder = DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                builder.mode(0o700);
            }
            match builder.create(path) {
                Ok(()) => {}
                Err(create_err) if create_err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(_) => return Err(CacheDirError::CreateFailed),
            }
            verify_dir_no_symlink(path)
        }
        Err(_) => Err(CacheDirError::SymlinkOrNonDir),
    }
}

/// Ensure `base` (existing non-symlink dir, or created if `create_base` is true) plus each
/// `owned_segments` component exists as a non-symlink private directory (`0o700` on Unix).
/// Never uses `fs::create_dir_all`.
pub fn ensure_private_dir_no_symlink(
    base: &Path,
    create_base: bool,
    owned_segments: &[&str],
) -> Result<PathBuf, CacheDirError> {
    validate_no_parent_traversal(base)?;
    if create_base {
        ensure_single_private_dir(base)?;
    } else {
        verify_dir_no_symlink(base)?;
    }

    let mut cur = base.to_path_buf();
    for seg in owned_segments {
        if seg.is_empty() || *seg == "." || *seg == ".." || seg.contains('/') || seg.contains('\\')
        {
            return Err(CacheDirError::ParentTraversal);
        }
        cur.push(seg);
        ensure_single_private_dir(&cur)?;
    }
    Ok(cur)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = TEMP_NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "nocket_fs_io_{label}_{}_{nanos}_{seq}",
            std::process::id()
        ));
        if let Err(e) = fs::create_dir(&dir) {
            panic!("create temp dir: {e}");
        }
        dir
    }

    #[test]
    fn read_bounded_regular_file_enforces_size_and_refuses_symlinks_and_dirs() {
        let dir = unique_temp_dir("read");
        assert_eq!(
            read_bounded_regular_file(&dir, 64),
            Err(FileReadError::SymlinkOrNonRegular)
        );
        assert_eq!(
            read_bounded_regular_file(&dir.join("missing.bin"), 64),
            Err(FileReadError::NotFound)
        );

        let file_path = dir.join("ok.bin");
        assert_eq!(
            atomic_write_file(&dir, &file_path, b"12345", WriteMode::Private0600),
            Ok(())
        );
        assert_eq!(
            read_bounded_regular_file(&file_path, 5),
            Ok(b"12345".to_vec())
        );
        assert_eq!(
            read_bounded_regular_file(&file_path, 4),
            Err(FileReadError::TooLarge { max_bytes: 4 })
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, PermissionsExt as _};
            let mode = match fs::metadata(&file_path) {
                Ok(m) => m.permissions().mode() & 0o777,
                Err(e) => panic!("metadata: {e}"),
            };
            assert_eq!(mode, 0o600);

            let link_path = dir.join("link.bin");
            if let Err(e) = symlink(&file_path, &link_path) {
                panic!("symlink: {e}");
            }
            assert_eq!(
                read_bounded_regular_file(&link_path, 64),
                Err(FileReadError::SymlinkOrNonRegular)
            );

            let fifo_path = dir.join("pipe.fifo");
            let status = match std::process::Command::new("mkfifo")
                .arg(&fifo_path)
                .status()
            {
                Ok(s) => s,
                Err(e) => panic!("mkfifo: {e}"),
            };
            assert!(status.success(), "mkfifo must succeed");
            assert_eq!(
                read_bounded_regular_file(&fifo_path, 64),
                Err(FileReadError::SymlinkOrNonRegular)
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ensure_private_dir_no_symlink_rejects_traversal_and_symlinks_and_sets_0700() {
        assert_eq!(
            ensure_private_dir_no_symlink(Path::new(""), false, &["v1"]),
            Err(CacheDirError::EmptyPath)
        );
        assert_eq!(
            ensure_private_dir_no_symlink(Path::new("/tmp/a/../b"), false, &["v1"]),
            Err(CacheDirError::ParentTraversal)
        );

        let dir = unique_temp_dir("dir");
        let created = match ensure_private_dir_no_symlink(&dir, false, &["nocket", "filters", "v1"])
        {
            Ok(p) => p,
            Err(e) => panic!("ensure dir: {e}"),
        };
        assert_eq!(created, dir.join("nocket").join("filters").join("v1"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, PermissionsExt as _};
            let mode = match fs::metadata(&created) {
                Ok(m) => m.permissions().mode() & 0o777,
                Err(e) => panic!("metadata: {e}"),
            };
            assert_eq!(mode, 0o700);

            let target = unique_temp_dir("symlink_target");
            let evil_link = dir.join("evil");
            if let Err(e) = symlink(&target, &evil_link) {
                panic!("symlink: {e}");
            }
            assert_eq!(
                ensure_private_dir_no_symlink(&evil_link, false, &["v1"]),
                Err(CacheDirError::SymlinkOrNonDir)
            );
            assert_eq!(
                ensure_private_dir_no_symlink(&dir, false, &["evil", "v1"]),
                Err(CacheDirError::SymlinkOrNonDir)
            );
            let _ = fs::remove_dir_all(&target);
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
