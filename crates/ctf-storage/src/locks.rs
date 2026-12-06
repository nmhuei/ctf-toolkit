use crate::atomic::{MODE_DIR_PRIVATE, MODE_PRIVATE, ensure_dir_mode};
use chrono::Utc;
use ctf_core::error::{CtfError, CtfResult};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

const MAX_META_READ_BYTES: u64 = 4096;
const BASE_BACKOFF_MS: u64 = 10;
const MAX_BACKOFF_MS: u64 = 200;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockKind {
    WatchLease,
    GitOrPackOp,
    OriginGate(String),
}

fn normalize_origin(origin: &str) -> String {
    origin.trim().to_ascii_lowercase()
}

impl LockKind {
    pub fn filename(&self) -> String {
        match self {
            Self::WatchLease => String::from("watch.lease.lock"),
            Self::GitOrPackOp => String::from("git_pack.op.lock"),
            Self::OriginGate(origin) => {
                let normalized = normalize_origin(origin);
                let digest = blake3::hash(normalized.as_bytes()).to_hex();
                let short: String = digest.as_str().chars().take(16).collect();
                format!("origin_{short}.lock")
            }
        }
    }

    pub fn label(&self) -> String {
        match self {
            Self::WatchLease => String::from("watch_lease"),
            Self::GitOrPackOp => String::from("git_or_pack_op"),
            Self::OriginGate(origin) => format!("origin_gate:{}", normalize_origin(origin)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockLeaseMeta {
    pub pid: u32,
    pub op: String,
    pub acquired_ms: i64,
}

#[derive(Debug)]
pub struct ProcessLockGuard {
    file: Option<File>,
    path: PathBuf,
    kind: LockKind,
    meta: Option<LockLeaseMeta>,
    shared: bool,
}

pub type ProcessLock = ProcessLockGuard;

impl ProcessLockGuard {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn kind(&self) -> &LockKind {
        &self.kind
    }

    pub fn meta(&self) -> Option<&LockLeaseMeta> {
        self.meta.as_ref()
    }

    pub const fn is_shared(&self) -> bool {
        self.shared
    }

    pub fn release(mut self) -> CtfResult<()> {
        if let Some(file) = self.file.take() {
            file.unlock().map_err(|err| {
                CtfError::io(format!("unlocking lockfile {}", self.path.display()), err)
            })?;
        }
        Ok(())
    }
}

impl Drop for ProcessLockGuard {
    fn drop(&mut self) {
        if let Some(file) = self.file.take() {
            let _ = file.unlock();
        }
    }
}

#[derive(Debug)]
pub struct LockHandle {
    file: Option<File>,
    path: PathBuf,
    kind: LockKind,
    locked: bool,
    meta: Option<LockLeaseMeta>,
}

impl LockHandle {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn kind(&self) -> &LockKind {
        &self.kind
    }

    pub fn meta(&self) -> Option<&LockLeaseMeta> {
        self.meta.as_ref()
    }

    pub const fn is_locked(&self) -> bool {
        self.locked
    }

    pub fn unlock(&mut self) -> CtfResult<()> {
        if self.locked {
            if let Some(ref file) = self.file {
                file.unlock().map_err(|err| {
                    CtfError::io(format!("unlocking lockfile {}", self.path.display()), err)
                })?;
            }
            self.locked = false;
            self.meta = None;
        }
        Ok(())
    }

    pub fn release(mut self) -> CtfResult<()> {
        self.unlock()
    }

    pub fn into_guard(mut self) -> Option<ProcessLockGuard> {
        if !self.locked {
            return None;
        }
        let file = self.file.take()?;
        self.locked = false;
        Some(ProcessLockGuard {
            file: Some(file),
            path: self.path.clone(),
            kind: self.kind.clone(),
            meta: self.meta.take(),
            shared: false,
        })
    }
}

impl Drop for LockHandle {
    fn drop(&mut self) {
        if self.locked
            && let Some(ref file) = self.file
        {
            let _ = file.unlock();
        }
        self.locked = false;
    }
}

#[derive(Debug, Clone)]
pub struct ProcessLockManager {
    workspace_locks_dir: PathBuf,
    gates_dir: PathBuf,
}

impl ProcessLockManager {
    pub fn new(workspace_dir: &Path, cache_dir: &Path) -> Self {
        Self {
            workspace_locks_dir: workspace_dir.join(".ctf").join("locks"),
            gates_dir: cache_dir.join("gates"),
        }
    }

    pub fn from_dirs(workspace_locks_dir: PathBuf, gates_dir: PathBuf) -> Self {
        Self {
            workspace_locks_dir,
            gates_dir,
        }
    }

    pub fn for_workspace(workspace_dir: &Path) -> Self {
        let cache_base = std::env::var_os("XDG_CACHE_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .map(|p| p.join("ctf_toolkit"))
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
                    .map(|p| p.join(".cache").join("ctf_toolkit"))
            })
            .unwrap_or_else(|| workspace_dir.join(".ctf").join("cache"));
        Self::new(workspace_dir, &cache_base)
    }

    pub fn workspace_locks_dir(&self) -> &Path {
        &self.workspace_locks_dir
    }

    pub fn gates_dir(&self) -> &Path {
        &self.gates_dir
    }

    pub fn lock_path(&self, kind: &LockKind) -> PathBuf {
        let dir = match kind {
            LockKind::WatchLease | LockKind::GitOrPackOp => &self.workspace_locks_dir,
            LockKind::OriginGate(_) => &self.gates_dir,
        };
        dir.join(kind.filename())
    }

    fn ensure_lock_dir(&self, kind: &LockKind) -> CtfResult<PathBuf> {
        let path = self.lock_path(kind);
        if let Some(parent) = path.parent() {
            ensure_dir_mode(parent, MODE_DIR_PRIVATE)?;
        }
        Ok(path)
    }

    fn open_lockfile_at(path: &Path) -> CtfResult<File> {
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            opts.mode(MODE_PRIVATE);
            opts.custom_flags(libc::O_NOFOLLOW);
        }

        let file = opts.open(path).map_err(|err| {
            CtfError::io(format!("opening persistent lockfile {}", path.display()), err)
        })?;
        let meta = file.metadata().map_err(|err| {
            CtfError::io(format!("stat persistent lockfile {}", path.display()), err)
        })?;
        if !meta.is_file() {
            return Err(CtfError::validation(
                "lockfile",
                format!("lock path is not a regular file: {}", path.display()),
            ));
        }
        #[cfg(unix)]
        {
            if (meta.permissions().mode() & 0o7777) != MODE_PRIVATE {
                file.set_permissions(std::fs::Permissions::from_mode(MODE_PRIVATE))
                    .map_err(|err| {
                        CtfError::io(
                            format!("tightening permissions to 0600 on {}", path.display()),
                            err,
                        )
                    })?;
            }
        }
        Ok(file)
    }

    fn open_lockfile(&self, kind: &LockKind) -> CtfResult<(PathBuf, File)> {
        let path = self.ensure_lock_dir(kind)?;
        let file = Self::open_lockfile_at(&path)?;
        Ok((path, file))
    }

    pub fn open_handle(&self, kind: &LockKind) -> CtfResult<LockHandle> {
        let (path, file) = self.open_lockfile(kind)?;
        Ok(LockHandle {
            file: Some(file),
            path,
            kind: kind.clone(),
            locked: false,
            meta: None,
        })
    }

    pub fn try_lock_handle(&self, handle: &mut LockHandle, op: &str) -> CtfResult<bool> {
        if handle.locked {
            return Ok(true);
        }
        let Some(file) = handle.file.as_mut() else {
            return Err(CtfError::storage("lock handle already consumed"));
        };
        match file.try_lock() {
            Ok(()) => {
                let meta = LockLeaseMeta {
                    pid: std::process::id(),
                    op: op.to_owned(),
                    acquired_ms: Utc::now().timestamp_millis(),
                };
                if let Err(err) = write_lease_meta(file, &meta) {
                    let _ = file.unlock();
                    return Err(err);
                }
                handle.locked = true;
                handle.meta = Some(meta);
                Ok(true)
            }
            Err(TryLockError::WouldBlock) => Ok(false),
            Err(TryLockError::Error(err)) => Err(CtfError::io(
                format!("locking exclusive lockfile {}", handle.path.display()),
                err,
            )),
        }
    }

    pub fn is_locked(&self, kind: &LockKind) -> bool {
        let path = self.lock_path(kind);
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let Ok(file) = opts.open(&path) else {
            return false;
        };
        let Ok(meta) = file.metadata() else {
            return false;
        };
        if !meta.is_file() {
            return false;
        }
        match file.try_lock() {
            Ok(()) => {
                let _ = file.unlock();
                false
            }
            Err(TryLockError::WouldBlock) => true,
            Err(TryLockError::Error(_)) => false,
        }
    }

    pub fn try_acquire(&self, kind: &LockKind, op: &str) -> CtfResult<Option<ProcessLockGuard>> {
        let (path, mut file) = self.open_lockfile(kind)?;
        match file.try_lock() {
            Ok(()) => {
                let meta = LockLeaseMeta {
                    pid: std::process::id(),
                    op: op.to_owned(),
                    acquired_ms: Utc::now().timestamp_millis(),
                };
                if let Err(err) = write_lease_meta(&mut file, &meta) {
                    let _ = file.unlock();
                    return Err(err);
                }
                Ok(Some(ProcessLockGuard {
                    file: Some(file),
                    path,
                    kind: kind.clone(),
                    meta: Some(meta),
                    shared: false,
                }))
            }
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(err)) => Err(CtfError::io(
                format!("locking exclusive lockfile {}", path.display()),
                err,
            )),
        }
    }

    pub fn try_acquire_shared(&self, kind: &LockKind) -> CtfResult<Option<ProcessLockGuard>> {
        let (path, file) = self.open_lockfile(kind)?;
        match file.try_lock_shared() {
            Ok(()) => Ok(Some(ProcessLockGuard {
                file: Some(file),
                path,
                kind: kind.clone(),
                meta: None,
                shared: true,
            })),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(err)) => Err(CtfError::io(
                format!("locking shared lockfile {}", path.display()),
                err,
            )),
        }
    }

    pub fn acquire_with_timeout(
        &self,
        kind: &LockKind,
        op: &str,
        timeout: Duration,
    ) -> CtfResult<ProcessLockGuard> {
        let path = self.ensure_lock_dir(kind)?;
        let mut file = Self::open_lockfile_at(&path)?;
        let deadline = Instant::now().checked_add(timeout);
        let mut backoff_ms = BASE_BACKOFF_MS;
        let mut rng = rand::rng();

        loop {
            match file.try_lock() {
                Ok(()) => {
                    let meta = LockLeaseMeta {
                        pid: std::process::id(),
                        op: op.to_owned(),
                        acquired_ms: Utc::now().timestamp_millis(),
                    };
                    if let Err(err) = write_lease_meta(&mut file, &meta) {
                        let _ = file.unlock();
                        return Err(err);
                    }
                    return Ok(ProcessLockGuard {
                        file: Some(file),
                        path,
                        kind: kind.clone(),
                        meta: Some(meta),
                        shared: false,
                    });
                }
                Err(TryLockError::WouldBlock) => {}
                Err(TryLockError::Error(err)) => {
                    return Err(CtfError::io(
                        format!("locking exclusive lockfile {}", path.display()),
                        err,
                    ));
                }
            }
            let now = Instant::now();
            if deadline.is_some_and(|d| now >= d) {
                let holder = self.inspect_holder(kind).ok().flatten();
                let detail = match holder {
                    Some(meta) => format!(
                        "held by pid {} (op='{}', acquired_ms={})",
                        meta.pid, meta.op, meta.acquired_ms
                    ),
                    None => String::from("held by another active process"),
                };
                return Err(CtfError::storage_retryable(format!(
                    "timed out waiting for exclusive lock '{}' after {}ms: {}",
                    kind.label(),
                    timeout.as_millis(),
                    detail
                )));
            }
            let jitter_upper = (backoff_ms / 2).saturating_add(5);
            let jitter = rng.random_range(0..=jitter_upper);
            let sleep_ms = backoff_ms.saturating_add(jitter).min(MAX_BACKOFF_MS);
            let sleep_dur = match deadline {
                Some(d) => Duration::from_millis(sleep_ms).min(d.saturating_duration_since(now)),
                None => Duration::from_millis(sleep_ms),
            };
            std::thread::sleep(sleep_dur);
            backoff_ms = backoff_ms.saturating_mul(2).min(MAX_BACKOFF_MS);
        }
    }

    pub fn acquire_shared_with_timeout(
        &self,
        kind: &LockKind,
        timeout: Duration,
    ) -> CtfResult<ProcessLockGuard> {
        let path = self.ensure_lock_dir(kind)?;
        let file = Self::open_lockfile_at(&path)?;
        let deadline = Instant::now().checked_add(timeout);
        let mut backoff_ms = BASE_BACKOFF_MS;
        let mut rng = rand::rng();

        loop {
            match file.try_lock_shared() {
                Ok(()) => {
                    return Ok(ProcessLockGuard {
                        file: Some(file),
                        path,
                        kind: kind.clone(),
                        meta: None,
                        shared: true,
                    });
                }
                Err(TryLockError::WouldBlock) => {}
                Err(TryLockError::Error(err)) => {
                    return Err(CtfError::io(
                        format!("locking shared lockfile {}", path.display()),
                        err,
                    ));
                }
            }
            let now = Instant::now();
            if deadline.is_some_and(|d| now >= d) {
                let holder = self.inspect_holder(kind).ok().flatten();
                let detail = match holder {
                    Some(meta) => format!("held by pid {} (op='{}')", meta.pid, meta.op),
                    None => String::from("held exclusively by another active process"),
                };
                return Err(CtfError::storage_retryable(format!(
                    "timed out waiting for shared lock '{}' after {}ms: {}",
                    kind.label(),
                    timeout.as_millis(),
                    detail
                )));
            }
            let jitter_upper = (backoff_ms / 2).saturating_add(5);
            let jitter = rng.random_range(0..=jitter_upper);
            let sleep_ms = backoff_ms.saturating_add(jitter).min(MAX_BACKOFF_MS);
            let sleep_dur = match deadline {
                Some(d) => Duration::from_millis(sleep_ms).min(d.saturating_duration_since(now)),
                None => Duration::from_millis(sleep_ms),
            };
            std::thread::sleep(sleep_dur);
            backoff_ms = backoff_ms.saturating_mul(2).min(MAX_BACKOFF_MS);
        }
    }

    pub fn inspect_holder(&self, kind: &LockKind) -> CtfResult<Option<LockLeaseMeta>> {
        let path = self.lock_path(kind);
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let file = match opts.open(&path) {
            Ok(f) => f,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(CtfError::io(
                    format!("reading lock metadata {}", path.display()),
                    err,
                ));
            }
        };
        let meta = file.metadata().map_err(|err| {
            CtfError::io(format!("stat lockfile {}", path.display()), err)
        })?;
        if !meta.is_file() {
            return Err(CtfError::validation(
                "lockfile",
                format!("lock path is not a regular file: {}", path.display()),
            ));
        }
        let mut buf = Vec::new();
        file.take(MAX_META_READ_BYTES)
            .read_to_end(&mut buf)
            .map_err(|err| CtfError::io(format!("reading lockfile {}", path.display()), err))?;
        let text = String::from_utf8_lossy(&buf);
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        Ok(serde_json::from_str::<LockLeaseMeta>(trimmed).ok())
    }
}

fn write_lease_meta(file: &mut File, meta: &LockLeaseMeta) -> CtfResult<()> {
    let mut payload = serde_json::to_vec(meta)
        .map_err(|err| CtfError::storage(format!("encoding lock lease metadata: {err}")))?;
    payload.push(b'\n');
    file.seek(SeekFrom::Start(0))
        .map_err(|err| CtfError::io("seeking lockfile to offset 0", err))?;
    file.set_len(0)
        .map_err(|err| CtfError::io("truncating lockfile metadata", err))?;
    file.write_all(&payload)
        .map_err(|err| CtfError::io("writing lockfile metadata", err))?;
    file.flush()
        .map_err(|err| CtfError::io("flushing lockfile metadata", err))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;
    use tempfile::tempdir;

    #[test]
    fn exclusive_lock_contention_timeout_and_never_unlinked() -> CtfResult<()> {
        let ws = tempdir()?;
        let cache = tempdir()?;
        let mgr = ProcessLockManager::new(ws.path(), cache.path());
        let kind = LockKind::WatchLease;

        let guard = mgr.try_acquire(&kind, "watch-loop")?;
        let Some(guard) = guard else {
            return Err(CtfError::internal("expected initial lock acquisition"));
        };
        let lock_path = guard.path().to_path_buf();
        assert!(lock_path.exists());

        let second = mgr.try_acquire(&kind, "second-watcher")?;
        assert!(second.is_none());

        let holder = mgr.inspect_holder(&kind)?;
        assert_eq!(holder.as_ref().map(|m| m.pid), Some(std::process::id()));
        assert_eq!(
            holder.as_ref().map(|m| m.op.as_str()),
            Some("watch-loop")
        );

        let timed_out = mgr.acquire_with_timeout(&kind, "third", Duration::from_millis(60));
        assert!(timed_out.is_err());

        guard.release()?;
        assert!(lock_path.exists());

        let reacquired = mgr.try_acquire(&kind, "next-watcher")?;
        assert!(reacquired.is_some());
        Ok(())
    }

    #[test]
    fn shared_locks_allow_concurrent_readers_and_block_writers() -> CtfResult<()> {
        let ws = tempdir()?;
        let cache = tempdir()?;
        let mgr = ProcessLockManager::new(ws.path(), cache.path());
        let kind = LockKind::GitOrPackOp;

        let r1 = mgr.try_acquire_shared(&kind)?;
        let r2 = mgr.try_acquire_shared(&kind)?;
        assert!(r1.is_some());
        assert!(r2.is_some());
        assert!(mgr.try_acquire(&kind, "pack")?.is_none());

        drop(r1);
        assert!(mgr.try_acquire(&kind, "pack")?.is_none());
        drop(r2);

        let w = mgr.try_acquire(&kind, "pack")?;
        assert!(w.is_some());
        assert!(mgr.try_acquire_shared(&kind)?.is_none());
        Ok(())
    }

    #[test]
    fn concurrent_thread_waits_and_acquires_origin_gate() -> CtfResult<()> {
        let ws = tempdir()?;
        let cache = tempdir()?;
        let mgr = Arc::new(ProcessLockManager::new(ws.path(), cache.path()));
        let kind = LockKind::OriginGate(String::from("ctf.example:443"));

        let guard = mgr
            .try_acquire(&kind, "holder-1")?
            .ok_or_else(|| CtfError::internal("expected holder-1 lock"))?;

        let mgr_bg = Arc::clone(&mgr);
        let kind_bg = kind.clone();
        let handle = thread::spawn(move || {
            mgr_bg.acquire_with_timeout(&kind_bg, "holder-2", Duration::from_secs(2))
        });

        thread::sleep(Duration::from_millis(70));
        guard.release()?;

        let acquired = handle
            .join()
            .map_err(|_| CtfError::internal("worker thread panicked"))??;
        assert_eq!(
            acquired.meta().map(|m| m.op.as_str()),
            Some("holder-2")
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn lockfile_inode_persists_and_symlink_lockfile_rejected() -> CtfResult<()> {
        use std::os::unix::fs::{MetadataExt, symlink};

        let ws = tempdir()?;
        let cache = tempdir()?;
        let mgr = ProcessLockManager::new(ws.path(), cache.path());
        let kind = LockKind::WatchLease;

        let g1 = mgr
            .try_acquire(&kind, "op1")?
            .ok_or_else(|| CtfError::internal("expected op1 lock"))?;
        let ino1 = std::fs::metadata(g1.path())?.ino();
        g1.release()?;

        let g2 = mgr
            .try_acquire(&kind, "op2")?
            .ok_or_else(|| CtfError::internal("expected op2 lock"))?;
        let ino2 = std::fs::metadata(g2.path())?.ino();
        assert_eq!(ino1, ino2);
        g2.release()?;

        let decoy = tempdir()?;
        let decoy_target = decoy.path().join("target.txt");
        std::fs::write(&decoy_target, b"keep")?;
        let evil_kind = LockKind::OriginGate(String::from("evil.example:443"));
        let evil_path = mgr.lock_path(&evil_kind);
        if let Some(parent) = evil_path.parent() {
            ensure_dir_mode(parent, MODE_DIR_PRIVATE)?;
        }
        symlink(&decoy_target, &evil_path)?;
        assert!(mgr.try_acquire(&evil_kind, "should-fail").is_err());
        assert!(mgr.inspect_holder(&evil_kind).is_err());
        assert_eq!(std::fs::read(&decoy_target)?, b"keep");
        Ok(())
    }

    #[test]
    fn origin_gate_normalizes_and_is_locked_probes_non_destructively() -> CtfResult<()> {
        let ws = tempdir()?;
        let cache = tempdir()?;
        let mgr = ProcessLockManager::new(ws.path(), cache.path());

        let k1 = LockKind::OriginGate(String::from("  CTF.Example:443 "));
        let k2 = LockKind::OriginGate(String::from("ctf.example:443"));
        assert_eq!(k1.filename(), k2.filename());
        assert_eq!(k1.label(), "origin_gate:ctf.example:443");
        assert_eq!(k1.label(), k2.label());

        assert!(!mgr.is_locked(&LockKind::WatchLease));
        assert!(!mgr.lock_path(&LockKind::WatchLease).exists());

        let guard = mgr
            .try_acquire(&LockKind::WatchLease, "watch")?
            .ok_or_else(|| CtfError::internal("expected watch lock"))?;
        assert!(mgr.is_locked(&LockKind::WatchLease));
        guard.release()?;
        assert!(mgr.lock_path(&LockKind::WatchLease).exists());
        assert!(!mgr.is_locked(&LockKind::WatchLease));
        Ok(())
    }

    #[test]
    fn acquire_with_duration_max_does_not_panic() -> CtfResult<()> {
        let ws = tempdir()?;
        let cache = tempdir()?;
        let mgr = Arc::new(ProcessLockManager::new(ws.path(), cache.path()));
        let kind = LockKind::WatchLease;

        let initial = mgr.acquire_with_timeout(&kind, "max-excl", Duration::MAX)?;
        let mgr_bg = Arc::clone(&mgr);
        let kind_bg = kind.clone();
        let waiter = thread::spawn(move || {
            mgr_bg.acquire_shared_with_timeout(&kind_bg, Duration::MAX)
        });
        thread::sleep(Duration::from_millis(40));
        initial.release()?;

        let shared_guard = waiter
            .join()
            .map_err(|_| CtfError::internal("shared Duration::MAX waiter panicked"))??;
        shared_guard.release()?;

        let excl_again = mgr.acquire_with_timeout(&kind, "max-excl-2", Duration::MAX)?;
        excl_again.release()?;
        Ok(())
    }

    #[test]
    fn reusable_lock_handle_retries_without_reopen_and_unlocks_on_drop() -> CtfResult<()> {
        let ws = tempdir()?;
        let cache = tempdir()?;
        let mgr = ProcessLockManager::new(ws.path(), cache.path());
        let kind = LockKind::OriginGate(String::from("gate.example:443"));

        let initial = mgr
            .try_acquire(&kind, "first")?
            .ok_or_else(|| CtfError::internal("expected initial lock"))?;
        let mut handle = mgr.open_handle(&kind)?;
        assert!(!mgr.try_lock_handle(&mut handle, "retry-1")?);
        assert!(!handle.is_locked());

        initial.release()?;
        assert!(mgr.try_lock_handle(&mut handle, "retry-2")?);
        assert!(handle.is_locked());
        assert_eq!(handle.meta().map(|m| m.op.as_str()), Some("retry-2"));
        assert!(mgr.try_acquire(&kind, "contender")?.is_none());

        drop(handle);
        assert!(mgr.try_acquire(&kind, "after-drop")?.is_some());
        Ok(())
    }
}
