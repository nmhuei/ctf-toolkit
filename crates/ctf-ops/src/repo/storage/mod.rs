mod archive;
mod clean;
mod export;
mod redactor;
#[cfg(test)]
mod tests;
mod usage;

pub use archive::archive_workspace;
pub use clean::{
    WorkspacePruneReport, prune_workspace_ephemera, soft_delete_via_staging, soft_delete_workspace,
};
pub use export::export_workspace;
pub use redactor::{FlagRedactor, is_stripped_secret_path, redact_json_value};
pub use usage::{scan_usage, scan_workspace_usage};

use ctf_core::error::{CtfError, CtfResult};
use ctf_download::extract_archive::is_extracted_metadata_or_staging;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

pub const REDACTED_MARKER: &str = "[REDACTED]";
pub const ARCHIVE_DIR_NAME: &str = "_archives";
const STREAM_CHUNK_BYTES: usize = 256 * 1024;
const JSON_AST_MAX_BYTES: u64 = 16 * 1024 * 1024;

const ARCHIVE_EXCLUDE_DIRS: [&str; 11] = [
    "__pycache__",
    ".pytest_cache",
    ".git",
    ".ctf-bot",
    ".agents",
    ".venv",
    "venv",
    "gdown_venv",
    "forensic_venv",
    ".venv311",
    "node_modules",
];
const ARCHIVE_EXCLUDE_EXTS: [&str; 3] = ["pyc", "part", "tmp"];

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UsageBreakdown {
    pub attachments: u64,
    pub writeups: u64,
    pub solvers: u64,
    pub misc: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceUsage {
    pub name: String,
    pub path: PathBuf,
    pub total_bytes: u64,
    pub breakdown: UsageBreakdown,
    pub largest_files: Vec<(String, u64)>,
    pub challenge_count: usize,
    pub file_count: u64,
    pub ended_unix: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArchiveOutcome {
    pub archive_path: PathBuf,
    pub original_bytes: u64,
    pub archived_bytes: u64,
    pub files_count: u64,
    pub ratio: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportOptions {
    pub strip_secrets: bool,
    pub smart_redaction: bool,
    pub flag_format: Option<String>,
    pub extra_flags: Vec<String>,
}

impl Default for ExportOptions {
    fn default() -> Self {
        Self {
            strip_secrets: true,
            smart_redaction: true,
            flag_format: None,
            extra_flags: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportOutcome {
    pub zip_path: PathBuf,
    pub files_count: u64,
    pub stripped_count: usize,
}

pub fn resolve_workspace_under_base(base_dir: &Path, name: &str) -> CtfResult<PathBuf> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
        || name.contains("..")
    {
        return Err(CtfError::validation(
            "workspace_name",
            format!("invalid workspace name rejected: '{name}'"),
        ));
    }

    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => {}
        _ => {
            return Err(CtfError::validation(
                "workspace_name",
                format!("workspace name must be a single path segment: '{name}'"),
            ));
        }
    }

    let base_meta = fs::symlink_metadata(base_dir).map_err(|err| {
        CtfError::io(
            format!("inspecting base directory {}", base_dir.display()),
            err,
        )
    })?;
    if !base_meta.is_dir() && !base_meta.file_type().is_symlink() {
        return Err(CtfError::validation(
            "base_dir",
            format!("base path is not a directory: {}", base_dir.display()),
        ));
    }
    let canon_base = fs::canonicalize(base_dir).map_err(|err| {
        CtfError::io(
            format!("canonicalizing base directory {}", base_dir.display()),
            err,
        )
    })?;
    if !canon_base.is_dir() {
        return Err(CtfError::validation(
            "base_dir",
            format!("base path is not a directory: {}", base_dir.display()),
        ));
    }

    let candidate = canon_base.join(name);
    let cand_meta = fs::symlink_metadata(&candidate).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            CtfError::not_found("workspace", name)
        } else {
            CtfError::io(format!("inspecting workspace {}", candidate.display()), err)
        }
    })?;
    if cand_meta.file_type().is_symlink() {
        return Err(CtfError::validation(
            "workspace_name",
            format!("refusing symlink workspace: {}", candidate.display()),
        ));
    }
    if !cand_meta.is_dir() {
        return Err(CtfError::validation(
            "workspace_name",
            format!("target is not a directory: {}", candidate.display()),
        ));
    }

    let canon_target = fs::canonicalize(&candidate).map_err(|err| {
        CtfError::io(
            format!("canonicalizing workspace {}", candidate.display()),
            err,
        )
    })?;
    if !canon_target.starts_with(&canon_base) || canon_target == canon_base {
        return Err(CtfError::validation(
            "workspace_name",
            format!("workspace '{}' escapes base directory", name),
        ));
    }

    Ok(canon_target)
}

fn open_verified_regular_file_checked(
    src_root: &Path,
    path: &Path,
) -> CtfResult<(File, fs::Metadata)> {
    let before = fs::symlink_metadata(path)
        .map_err(|err| CtfError::io(format!("lstat {}", path.display()), err))?;
    if before.file_type().is_symlink() || !before.is_file() {
        return Err(CtfError::validation(
            "path",
            format!("non-regular or symlink file: {}", path.display()),
        ));
    }
    let canonical = fs::canonicalize(path)
        .map_err(|err| CtfError::io(format!("canonicalizing {}", path.display()), err))?;
    if !canonical.starts_with(src_root) {
        return Err(CtfError::validation(
            "path",
            format!("path escapes root: {}", path.display()),
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts
        .open(path)
        .map_err(|err| CtfError::io(format!("opening {}", path.display()), err))?;
    let after = file
        .metadata()
        .map_err(|err| CtfError::io(format!("fstat {}", path.display()), err))?;
    if !after.is_file() {
        return Err(CtfError::validation(
            "path",
            format!("not a regular file after open: {}", path.display()),
        ));
    }
    #[cfg(unix)]
    {
        if (before.dev(), before.ino()) != (after.dev(), after.ino()) {
            return Err(CtfError::storage(format!(
                "file replaced concurrently during copy: {}",
                path.display()
            )));
        }
    }
    Ok((file, after))
}

fn open_verified_regular_file(src_root: &Path, path: &Path) -> Option<(File, fs::Metadata)> {
    open_verified_regular_file_checked(src_root, path).ok()
}

fn has_ctf_internal_subpath(rel_posix: &str, targets: &[&str]) -> bool {
    let segs: Vec<String> = rel_posix
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect();
    for pair in segs.windows(2) {
        if let (Some(first), Some(second)) = (pair.first(), pair.get(1))
            && first == ".ctf"
            && (targets.contains(&second.as_str()) || second.starts_with("workspace.db"))
        {
            return true;
        }
    }
    false
}

fn has_dir_segment(rel_posix: &str, wanted: &str) -> bool {
    rel_posix
        .split('/')
        .any(|seg| seg.eq_ignore_ascii_case(wanted))
}

fn validate_dest_outside_src(
    src: &Path,
    dest_dir: &Path,
    field: &'static str,
    msg: &'static str,
) -> CtfResult<()> {
    let abs_dest = if dest_dir.is_absolute() {
        dest_dir.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|err| CtfError::io("reading current directory", err))?
            .join(dest_dir)
    };
    let comps: Vec<Component<'_>> = abs_dest.components().collect();
    let mut existing_len = 0usize;
    let mut existing_prefix = PathBuf::new();
    for len in (1..=comps.len()).rev() {
        let mut candidate = PathBuf::new();
        if let Some(slice) = comps.get(..len) {
            for c in slice {
                candidate.push(c.as_os_str());
            }
        }
        if candidate.exists() {
            existing_len = len;
            existing_prefix = candidate;
            break;
        }
    }
    let mut resolved = if existing_len > 0 {
        fs::canonicalize(&existing_prefix).map_err(|err| {
            CtfError::storage(format!(
                "cannot resolve ancestor {}: {err}",
                existing_prefix.display()
            ))
        })?
    } else {
        PathBuf::new()
    };

    if existing_len == comps.len() {
        if resolved == src || resolved.starts_with(src) {
            return Err(CtfError::validation(field, msg));
        }
        return Ok(());
    }

    if let Some(tail) = comps.get(existing_len..) {
        for comp in tail {
            match comp {
                Component::CurDir => {}
                Component::ParentDir => {
                    resolved.pop();
                }
                Component::Normal(seg) => {
                    if resolved == src || resolved.starts_with(src) {
                        return Err(CtfError::validation(field, msg));
                    }
                    resolved.push(seg);
                    if resolved == src || resolved.starts_with(src) {
                        return Err(CtfError::validation(field, msg));
                    }
                }
                Component::RootDir | Component::Prefix(_) => {
                    resolved.push(comp.as_os_str());
                }
            }
        }
    }
    if resolved == src || resolved.starts_with(src) {
        return Err(CtfError::validation(field, msg));
    }
    Ok(())
}

fn is_archive_default_excluded(rel_posix: &str) -> bool {
    if rel_posix.split('/').any(is_extracted_metadata_or_staging)
        || has_dir_segment(rel_posix, ".ctf-bot")
        || has_dir_segment(rel_posix, ".agents")
        || has_ctf_internal_subpath(
            rel_posix,
            &[
                "watch_state.json",
                "watch.lock",
                "locks",
                "gates",
                "solver",
                "logs",
                "cache",
            ],
        )
    {
        return true;
    }
    let ext = Path::new(rel_posix)
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    ARCHIVE_EXCLUDE_EXTS.contains(&ext.as_str())
}

fn path_to_posix(path: &Path) -> String {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(os) => Some(os.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn read_bounded_utf8_file(path: &Path, max_bytes: u64) -> Option<String> {
    let lmeta = fs::symlink_metadata(path).ok()?;
    if !lmeta.file_type().is_file() || lmeta.len() > max_bytes {
        return None;
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    let cap = usize::try_from(meta.len().min(max_bytes)).unwrap_or(0);
    let mut buf = Vec::with_capacity(cap);
    Read::by_ref(&mut file)
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if (buf.len() as u64) > max_bytes {
        return None;
    }
    String::from_utf8(buf).ok()
}
