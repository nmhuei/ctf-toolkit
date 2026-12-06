use super::{
    ARCHIVE_DIR_NAME, STREAM_CHUNK_BYTES, open_verified_regular_file_checked,
    validate_dest_outside_src,
};
use chrono::Utc;
use ctf_core::error::{CtfError, CtfResult};
use ctf_storage::analysis_cache::{
    AnalysisCacheStore, DEFAULT_CACHE_TTL_SECS, DEFAULT_MAX_CACHE_ENTRIES,
    DEFAULT_MAX_CACHE_TOTAL_BYTES,
};
use ctf_storage::atomic::{MODE_DIR_PRIVATE, ensure_dir_mode};
use ctf_storage::db::{WalCheckpointMode, WorkspaceDb};
use ctf_storage::locks::{LockKind, ProcessLockManager};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

pub(super) const MAX_COPY_TREE_DEPTH: usize = 64;
const MAX_PID_FILE_BYTES: u64 = 64;
const MAX_PRUNE_SCAN_DEPTH: usize = 12;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspacePruneReport {
    pub removed_staging_entries: usize,
    pub reclaimed_staging_bytes: u64,
    pub cache_removed_expired: usize,
    pub cache_removed_corrupt: usize,
    pub cache_removed_evicted: usize,
    pub cache_remaining_entries: usize,
    pub cache_remaining_bytes: u64,
    pub wal_checkpointed: bool,
    pub wal_checkpointed_frames: i64,
}

fn read_pid_file(path: &Path) -> Option<u32> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_PID_FILE_BYTES {
        return None;
    }
    let raw = fs::read_to_string(path).ok()?;
    let first_line = raw.lines().next()?.trim();
    let pid = first_line.parse::<u32>().ok()?;
    if pid == 0 || pid > i32::MAX as u32 {
        return None;
    }
    Some(pid)
}

#[cfg(target_os = "linux")]
fn is_linux_zombie(pid: u32) -> bool {
    let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    let Some(close_idx) = stat.rfind(')') else {
        return false;
    };
    stat.get(close_idx.saturating_add(1)..)
        .and_then(|rest| rest.split_whitespace().next())
        == Some("Z")
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn is_pid_alive(pid: u32) -> bool {
    let Ok(pid_t) = libc::pid_t::try_from(pid) else {
        return false;
    };
    let rc = unsafe { libc::kill(pid_t, 0) };
    let exists = if rc == 0 {
        true
    } else {
        io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    };
    if !exists {
        return false;
    }
    #[cfg(target_os = "linux")]
    if is_linux_zombie(pid) {
        return false;
    }
    true
}

#[cfg(not(unix))]
fn is_pid_alive(_pid: u32) -> bool {
    false
}

fn find_live_bot_pid(ws_root: &Path) -> Option<u32> {
    let bot_root = ws_root.join(".ctf-bot");
    if !fs::symlink_metadata(&bot_root).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir()) {
        return None;
    }
    for name in ["bot.pid", "orchestrator.pid"] {
        if let Some(pid) = read_pid_file(&bot_root.join(name))
            && is_pid_alive(pid)
        {
            return Some(pid);
        }
    }
    let orch_dir = bot_root.join("orchestrators");
    if fs::symlink_metadata(&orch_dir).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
        && let Ok(entries) = fs::read_dir(&orch_dir)
    {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("pid")
                && let Some(pid) = read_pid_file(&path)
                && is_pid_alive(pid)
            {
                return Some(pid);
            }
        }
    }
    None
}

fn dir_or_file_bytes(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.is_file() {
        return meta.len();
    }
    if !meta.is_dir() {
        return 0;
    }
    let mut total = 0u64;
    let mut stack = vec![(path.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_COPY_TREE_DEPTH {
            continue;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            let Ok(m) = fs::symlink_metadata(&p) else {
                continue;
            };
            if m.file_type().is_symlink() {
                continue;
            }
            if m.is_file() {
                total = total.saturating_add(m.len());
            } else if m.is_dir() {
                stack.push((p, depth.saturating_add(1)));
            }
        }
    }
    total
}

fn is_ephemeral_staging_name(name: &str, is_dir: bool) -> bool {
    if name.starts_with(".ctf_tmp_extract_") || name.starts_with(".ctf_tmp_") {
        return true;
    }
    !is_dir && name.starts_with('.') && name.ends_with(".part")
}

fn remove_ephemeral_entry(path: &Path, is_dir: bool) -> Option<u64> {
    let bytes = dir_or_file_bytes(path);
    let res = if is_dir {
        #[cfg(unix)]
        relax_tree_write_perms_best_effort(path);
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    };
    res.ok().map(|()| bytes)
}

fn checkpoint_workspace_wal_truncate(ws_root: &Path) -> Option<(bool, i64)> {
    let db_path = ws_root.join(".ctf").join("workspace.db");
    if !fs::symlink_metadata(&db_path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file()) {
        return None;
    }
    let db = WorkspaceDb::open_path(&db_path).ok()?;
    let report = db.checkpoint_wal_mode(WalCheckpointMode::Truncate).ok()?;
    drop(db);
    Some((!report.busy, report.checkpointed_frames))
}

pub fn prune_workspace_ephemera(ws_path: &Path) -> CtfResult<WorkspacePruneReport> {
    let raw_meta = fs::symlink_metadata(ws_path)
        .map_err(|err| CtfError::io(format!("stat {}", ws_path.display()), err))?;
    if raw_meta.file_type().is_symlink() {
        return Err(CtfError::validation(
            "workspace",
            format!("refusing to prune symlink workspace: {}", ws_path.display()),
        ));
    }
    let src = fs::canonicalize(ws_path)
        .map_err(|err| CtfError::io(format!("canonicalizing {}", ws_path.display()), err))?;
    if !src.is_dir() {
        return Err(CtfError::not_found("workspace", src.display().to_string()));
    }

    let mut report = WorkspacePruneReport::default();

    let cache_report = AnalysisCacheStore::for_workspace(&src).prune(
        DEFAULT_MAX_CACHE_ENTRIES,
        DEFAULT_MAX_CACHE_TOTAL_BYTES,
        DEFAULT_CACHE_TTL_SECS,
    )?;
    report.cache_removed_expired = cache_report.removed_expired;
    report.cache_removed_corrupt = cache_report.removed_corrupt;
    report.cache_removed_evicted = cache_report.removed_evicted;
    report.cache_remaining_entries = cache_report.remaining_entries;
    report.cache_remaining_bytes = cache_report.remaining_bytes;

    let bot_running = find_live_bot_pid(&src).is_some();
    if !bot_running {
        let lock_mgr = ProcessLockManager::for_workspace(&src);
        if let Ok(Some(_op_lock)) = lock_mgr.try_acquire(&LockKind::GitOrPackOp, "storage_prune") {
            let bot_tmp = src.join(".ctf-bot").join("tmp");
            if fs::symlink_metadata(&bot_tmp)
                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
                && let Ok(entries) = fs::read_dir(&bot_tmp)
            {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if let Ok(m) = fs::symlink_metadata(&p)
                        && !m.file_type().is_symlink()
                        && let Some(bytes) = remove_ephemeral_entry(&p, m.is_dir())
                    {
                        report.removed_staging_entries =
                            report.removed_staging_entries.saturating_add(1);
                        report.reclaimed_staging_bytes =
                            report.reclaimed_staging_bytes.saturating_add(bytes);
                    }
                }
            }

            let mut stack = vec![(src.clone(), 0usize)];
            while let Some((dir, depth)) = stack.pop() {
                if depth > MAX_PRUNE_SCAN_DEPTH {
                    continue;
                }
                let Ok(entries) = fs::read_dir(&dir) else {
                    continue;
                };
                for entry in entries.flatten() {
                    let p = entry.path();
                    let Ok(m) = fs::symlink_metadata(&p) else {
                        continue;
                    };
                    if m.file_type().is_symlink() {
                        continue;
                    }
                    let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                        continue;
                    };
                    let is_dir = m.is_dir();
                    if is_ephemeral_staging_name(name, is_dir) {
                        if let Some(bytes) = remove_ephemeral_entry(&p, is_dir) {
                            report.removed_staging_entries =
                                report.removed_staging_entries.saturating_add(1);
                            report.reclaimed_staging_bytes =
                                report.reclaimed_staging_bytes.saturating_add(bytes);
                        }
                        continue;
                    }
                    if is_dir
                        && !matches!(
                            name,
                            ".git"
                                | ".ctf"
                                | ".ctf-bot"
                                | ".agents"
                                | ".venv"
                                | "venv"
                                | "node_modules"
                                | "__pycache__"
                        )
                    {
                        stack.push((p, depth.saturating_add(1)));
                    }
                }
            }
        }
    }

    if let Some((clean, frames)) = checkpoint_workspace_wal_truncate(&src) {
        report.wal_checkpointed = clean;
        report.wal_checkpointed_frames = frames;
    }

    Ok(report)
}

fn is_exdev(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::CrossesDevices {
        return true;
    }
    #[cfg(unix)]
    {
        if err.raw_os_error() == Some(libc::EXDEV) {
            return true;
        }
    }
    false
}

fn sync_dir_best_effort(dir: &Path) -> CtfResult<()> {
    let dir_file = File::open(dir)
        .map_err(|err| CtfError::io(format!("opening dir for fsync {}", dir.display()), err))?;
    match dir_file.sync_all() {
        Ok(()) => Ok(()),
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
            ) =>
        {
            Ok(())
        }
        Err(err) => Err(CtfError::io(
            format!("fsync dir {}", dir.display()),
            err,
        )),
    }
}

pub(super) fn copy_regular_tree_synced(src_root: &Path, src_dir: &Path, dst_dir: &Path) -> CtfResult<()> {
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    copy_regular_tree_synced_inner(src_root, src_dir, dst_dir, 0, &mut buf)
}

fn copy_regular_tree_synced_inner(
    src_root: &Path,
    src_dir: &Path,
    dst_dir: &Path,
    depth: usize,
    buf: &mut [u8],
) -> CtfResult<()> {
    if depth > MAX_COPY_TREE_DEPTH {
        return Err(CtfError::validation(
            "path_depth",
            format!(
                "directory nesting exceeds maximum copy depth ({MAX_COPY_TREE_DEPTH}): {}",
                src_dir.display()
            ),
        ));
    }
    #[cfg(unix)]
    let src_dir_mode = fs::symlink_metadata(src_dir)
        .map(|m| m.mode() & 0o777)
        .unwrap_or(MODE_DIR_PRIVATE);
    #[cfg(not(unix))]
    let src_dir_mode = MODE_DIR_PRIVATE;
    let create_mode = if src_dir
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == ".ctf" || n == ".ctf-bot")
    {
        MODE_DIR_PRIVATE
    } else {
        src_dir_mode | 0o700
    };
    ensure_dir_mode(dst_dir, create_mode)?;

    let rd = fs::read_dir(src_dir)
        .map_err(|err| CtfError::io(format!("reading {}", src_dir.display()), err))?;
    for entry_res in rd {
        let entry = entry_res
            .map_err(|err| CtfError::io(format!("iterating {}", src_dir.display()), err))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|err| CtfError::io(format!("lstat {}", path.display()), err))?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            continue;
        }
        let target_path = dst_dir.join(entry.file_name());
        if ft.is_dir() {
            copy_regular_tree_synced_inner(
                src_root,
                &path,
                &target_path,
                depth.saturating_add(1),
                buf,
            )?;
        } else if ft.is_file() {
            let (mut src_file, src_meta) = open_verified_regular_file_checked(src_root, &path)?;
            let mut out_opts = OpenOptions::new();
            out_opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                out_opts.mode(src_meta.mode() & 0o777);
                out_opts.custom_flags(libc::O_NOFOLLOW);
            }
            let mut dst_file = out_opts.open(&target_path).map_err(|err| {
                CtfError::io(format!("creating staged file {}", target_path.display()), err)
            })?;
            loop {
                let n = src_file.read(buf).map_err(|err| {
                    CtfError::io(format!("reading {}", path.display()), err)
                })?;
                if n == 0 {
                    break;
                }
                if let Some(chunk) = buf.get(..n) {
                    dst_file.write_all(chunk).map_err(|err| {
                        CtfError::io(format!("writing {}", target_path.display()), err)
                    })?;
                }
            }
            dst_file.sync_data().map_err(|err| {
                CtfError::io(format!("syncing {}", target_path.display()), err)
            })?;
            #[cfg(unix)]
            {
                let _ = dst_file.set_permissions(fs::Permissions::from_mode(src_meta.mode() & 0o777));
            }
        }
    }
    sync_dir_best_effort(dst_dir)?;
    #[cfg(unix)]
    if create_mode != src_dir_mode && (src_dir_mode & 0o700) != 0o700 {
        let _ = fs::set_permissions(dst_dir, fs::Permissions::from_mode(src_dir_mode));
    }
    Ok(())
}

#[cfg(unix)]
fn relax_tree_write_perms_best_effort(root: &Path) {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if let Ok(meta) = fs::symlink_metadata(&dir)
            && !meta.file_type().is_symlink()
            && meta.is_dir()
        {
            let cur = meta.mode() & 0o777;
            if (cur & 0o700) != 0o700 {
                let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(cur | 0o700));
            }
            if let Ok(rd) = fs::read_dir(&dir) {
                for ent in rd.flatten() {
                    let p = ent.path();
                    if fs::symlink_metadata(&p).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir()) {
                        stack.push(p);
                    }
                }
            }
        }
    }
}

pub fn soft_delete_via_staging(src: &Path, trash_dir: &Path, target: &Path) -> CtfResult<PathBuf> {
    let target_name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| String::from("deleted"));
    let staging = trash_dir.join(format!(".{target_name}.staging"));
    if let Err(err) = copy_regular_tree_synced(src, src, &staging) {
        #[cfg(unix)]
        relax_tree_write_perms_best_effort(&staging);
        let _ = fs::remove_dir_all(&staging);
        return Err(err);
    }
    if let Err(err) = fs::rename(&staging, target) {
        #[cfg(unix)]
        relax_tree_write_perms_best_effort(&staging);
        let _ = fs::remove_dir_all(&staging);
        return Err(CtfError::io(
            format!("renaming staged delete to {}", target.display()),
            err,
        ));
    }
    sync_dir_best_effort(trash_dir)?;
    if let Err(err) = fs::remove_dir_all(src) {
        #[cfg(unix)]
        relax_tree_write_perms_best_effort(src);
        fs::remove_dir_all(src).map_err(|retry_err| {
            let _ = err;
            CtfError::io(
                format!("removing source after staged copy {}", src.display()),
                retry_err,
            )
        })?;
    }
    Ok(target.to_path_buf())
}

pub fn soft_delete_workspace(ws_path: &Path, trash_dir: Option<&Path>) -> CtfResult<PathBuf> {
    let raw_meta = fs::symlink_metadata(ws_path)
        .map_err(|err| CtfError::io(format!("stat {}", ws_path.display()), err))?;
    if raw_meta.file_type().is_symlink() {
        return Err(CtfError::validation(
            "workspace",
            format!("refusing to delete symlink workspace: {}", ws_path.display()),
        ));
    }
    let src = fs::canonicalize(ws_path)
        .map_err(|err| CtfError::io(format!("canonicalizing {}", ws_path.display()), err))?;
    if !src.is_dir() {
        return Err(CtfError::not_found("workspace", src.display().to_string()));
    }

    let dest_raw = match trash_dir {
        Some(dir) => dir.to_path_buf(),
        None => src
            .parent()
            .ok_or_else(|| CtfError::storage("workspace has no parent directory"))?
            .join(ARCHIVE_DIR_NAME),
    };
    validate_dest_outside_src(
        &src,
        &dest_raw,
        "trash_dir",
        "trash directory must lie outside the source workspace",
    )?;
    ensure_dir_mode(&dest_raw, MODE_DIR_PRIVATE)?;
    let dest_root = fs::canonicalize(&dest_raw)
        .map_err(|err| CtfError::storage(format!("cannot resolve trash dir: {err}")))?;
    if dest_root == src || dest_root.starts_with(&src) {
        return Err(CtfError::validation(
            "trash_dir",
            "trash directory must lie outside the source workspace",
        ));
    }

    let lock_mgr = ProcessLockManager::for_workspace(&src);
    let _op_lock = lock_mgr
        .try_acquire(&LockKind::GitOrPackOp, "storage_clean")?
        .ok_or_else(|| {
            CtfError::storage_retryable(
                "cannot clean workspace: active git/pack operation holds lock",
            )
        })?;
    let _watch_lock = lock_mgr
        .try_acquire(&LockKind::WatchLease, "storage_clean")?
        .ok_or_else(|| {
            CtfError::storage_retryable(
                "cannot clean workspace: active watch process holds lease",
            )
        })?;

    if let Some(pid) = find_live_bot_pid(&src) {
        return Err(CtfError::storage_retryable(format!(
            "cannot clean workspace: active bot process (pid {pid}) is running"
        )));
    }

    let _ = checkpoint_workspace_wal_truncate(&src);

    let ws_name = src
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| String::from("workspace"));
    let ts = Utc::now().format("%Y%m%d_%H%M%S");
    let rand4: u16 = rand::random();
    let target = dest_root.join(format!("{ws_name}_DELETED_{ts}_{rand4:04x}"));

    match fs::rename(&src, &target) {
        Ok(()) => {
            let _ = sync_dir_best_effort(&dest_root);
            Ok(target)
        }
        Err(err) if is_exdev(&err) => soft_delete_via_staging(&src, &dest_root, &target),
        Err(err) => Err(CtfError::storage(format!(
            "cannot move '{}' to '{}': {}",
            src.display(),
            target.display(),
            err
        ))),
    }
}
