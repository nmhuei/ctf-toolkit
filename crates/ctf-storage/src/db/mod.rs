mod challenges;
mod schema;
mod search_queries;
mod solver_records;
mod watch_state;

#[cfg(test)]
mod tests;

use crate::atomic::{MODE_DIR_PRIVATE, MODE_PRIVATE, ensure_dir_mode};
use ctf_core::error::{CtfError, CtfResult};
use rand::RngExt;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use schema::{READ_ONLY_PRAGMAS_SQL, is_busy_or_locked, map_db_err};

pub use schema::{DB_SCHEMA_VERSION, DEFAULT_BUSY_TIMEOUT_MS};
pub use search_queries::{FtsMatch, FtsSearchHit, SearchableChallengeMeta};
pub use solver_records::{
    EscalateStageWitnessRow, HoardedFlagRecord, HoardedFlagWithMeta, NewSolverFinding,
    NewSolverHypothesis, SharedArtifactFinding, SolverFindingRecord, SolverHypothesisRecord,
    SolverPlaybookRecord, SolverRunRecord, SolverSessionRecord, SubmitHistoryRecord,
    VerificationReceiptRecord, digest_flag, preview_flag, stage_slot_scope,
};
pub use watch_state::{
    KeepaliveRecord, PackEntry, SolverArtifactRecord, WatchStateRecord, WriteupCacheEntry,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalCheckpointMode {
    Passive,
    Restart,
    Truncate,
}

impl WalCheckpointMode {
    const fn pragma_sql(self) -> &'static str {
        match self {
            Self::Passive => "PRAGMA wal_checkpoint(PASSIVE)",
            Self::Restart => "PRAGMA wal_checkpoint(RESTART)",
            Self::Truncate => "PRAGMA wal_checkpoint(TRUNCATE)",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalCheckpointReport {
    pub busy: bool,
    pub log_frames: i64,
    pub checkpointed_frames: i64,
}

pub struct WorkspaceDb {
    conn: Connection,
    path: Option<PathBuf>,
    busy_timeout: Duration,
}

impl std::fmt::Debug for WorkspaceDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkspaceDb")
            .field("path", &self.path)
            .finish()
    }
}

impl WorkspaceDb {
    pub fn open(workspace_dir: &Path) -> CtfResult<Self> {
        Self::open_with_timeout(workspace_dir, DEFAULT_BUSY_TIMEOUT_MS)
    }

    pub fn open_with_timeout(workspace_dir: &Path, timeout_ms: u64) -> CtfResult<Self> {
        let ctf_dir = workspace_dir.join(".ctf");
        ensure_dir_mode(&ctf_dir, MODE_DIR_PRIVATE)?;
        let db_path = ctf_dir.join("workspace.db");
        Self::open_path_with_timeout(&db_path, timeout_ms)
    }

    pub fn open_path(db_path: &Path) -> CtfResult<Self> {
        Self::open_path_with_timeout(db_path, DEFAULT_BUSY_TIMEOUT_MS)
    }

    pub fn open_path_with_timeout(db_path: &Path, timeout_ms: u64) -> CtfResult<Self> {
        if let Some(parent) = db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            match std::fs::symlink_metadata(parent) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err(CtfError::validation(
                            "db_path",
                            format!(
                                "sqlite parent path is a symlink or non-directory: {}",
                                parent.display()
                            ),
                        ));
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    ensure_dir_mode(parent, MODE_DIR_PRIVATE)?;
                }
                Err(err) => {
                    return Err(CtfError::io(
                        format!("inspecting sqlite parent directory {}", parent.display()),
                        err,
                    ));
                }
            }
        }
        precreate_private_db_file(db_path)?;
        let conn = Connection::open(db_path).map_err(|err| {
            CtfError::storage(format!("opening sqlite db {}: {err}", db_path.display()))
        })?;
        let clamped_timeout_ms = timeout_ms.min(i32::MAX as u64);
        let timeout_dur = Duration::from_millis(clamped_timeout_ms);
        let mut db = Self {
            conn,
            path: Some(db_path.to_path_buf()),
            busy_timeout: timeout_dur,
        };
        db.configure_and_migrate(timeout_ms)?;
        enforce_private_db_file(db_path)?;
        Ok(db)
    }

    pub fn open_read_only(db_path: &Path) -> CtfResult<Self> {
        Self::open_read_only_with_timeout(db_path, DEFAULT_BUSY_TIMEOUT_MS)
    }

    pub fn open_read_only_with_timeout(db_path: &Path, timeout_ms: u64) -> CtfResult<Self> {
        let meta = std::fs::symlink_metadata(db_path).map_err(|err| {
            CtfError::io(
                format!("inspecting read-only sqlite db {}", db_path.display()),
                err,
            )
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(CtfError::validation(
                "db_path",
                format!(
                    "read-only sqlite path is a symlink or non-regular file: {}",
                    db_path.display()
                ),
            ));
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(db_path, flags).map_err(|err| {
            CtfError::storage(format!(
                "opening read-only sqlite db {}: {err}",
                db_path.display()
            ))
        })?;
        let clamped_timeout_ms = timeout_ms.min(i32::MAX as u64);
        let timeout_dur = Duration::from_millis(clamped_timeout_ms);
        conn.busy_timeout(timeout_dur)
            .map_err(map_db_err("configuring read-only sqlite busy_timeout"))?;
        let db = Self {
            conn,
            path: Some(db_path.to_path_buf()),
            busy_timeout: timeout_dur,
        };
        db.retry_busy(timeout_dur, "applying read-only sqlite pragmas", |c| {
            c.execute_batch(READ_ONLY_PRAGMAS_SQL)
        })?;
        Ok(db)
    }

    pub fn open_in_memory() -> CtfResult<Self> {
        let conn = Connection::open_in_memory()
            .map_err(|err| CtfError::storage(format!("opening in-memory sqlite db: {err}")))?;
        let mut db = Self {
            conn,
            path: None,
            busy_timeout: Duration::from_millis(DEFAULT_BUSY_TIMEOUT_MS),
        };
        db.configure_and_migrate(DEFAULT_BUSY_TIMEOUT_MS)?;
        Ok(db)
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    pub fn connection_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }

    pub fn schema_version(&self) -> CtfResult<i64> {
        self.conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .map_err(map_db_err("reading schema version"))
    }

    pub fn checkpoint_wal(&self) -> CtfResult<()> {
        let _ = self.checkpoint_wal_mode(WalCheckpointMode::Truncate)?;
        Ok(())
    }

    pub fn checkpoint_wal_mode(&self, mode: WalCheckpointMode) -> CtfResult<WalCheckpointReport> {
        self.conn
            .query_row(mode.pragma_sql(), [], |row| {
                Ok(WalCheckpointReport {
                    busy: row.get::<_, i64>(0)? != 0,
                    log_frames: row.get::<_, i64>(1)?,
                    checkpointed_frames: row.get::<_, i64>(2)?,
                })
            })
            .map_err(map_db_err("checkpointing WAL"))
    }

    pub(super) fn retry_busy<T>(
        &self,
        timeout_dur: Duration,
        ctx: &'static str,
        op: impl FnMut(&Connection) -> rusqlite::Result<T>,
    ) -> CtfResult<T> {
        retry_busy_conn(&self.conn, timeout_dur, ctx, op)
    }

    pub fn transaction<T>(&self, op: impl FnOnce(&Self) -> CtfResult<T>) -> CtfResult<T> {
        let guard = ImmediateTxGuard::begin(&self.conn, self.busy_timeout, "ctf_tx")?;
        let out = op(self)?;
        guard.commit()?;
        Ok(out)
    }

    fn with_immediate_tx<T>(
        &self,
        savepoint: &'static str,
        op: impl FnOnce(&Connection) -> CtfResult<T>,
    ) -> CtfResult<T> {
        let guard = ImmediateTxGuard::begin(&self.conn, self.busy_timeout, savepoint)?;
        let out = op(&self.conn)?;
        guard.commit()?;
        Ok(out)
    }
}

pub(super) fn retry_busy_conn<T>(
    conn: &Connection,
    timeout_dur: Duration,
    ctx: &'static str,
    mut op: impl FnMut(&Connection) -> rusqlite::Result<T>,
) -> CtfResult<T> {
    let deadline = Instant::now().checked_add(timeout_dur);
    let mut retry_ms = 5u64;
    let mut rng = rand::rng();
    loop {
        match op(conn) {
            Ok(val) => return Ok(val),
            Err(err) if is_busy_or_locked(&err) => {
                let now = Instant::now();
                if deadline.is_some_and(|d| now >= d) {
                    return Err(map_db_err(ctx)(err));
                }
                let jitter_upper = (retry_ms / 2).saturating_add(5);
                let jitter = rng.random_range(0..=jitter_upper);
                let sleep_ms = retry_ms.saturating_add(jitter).min(50);
                let sleep_dur = match deadline {
                    Some(d) => {
                        Duration::from_millis(sleep_ms).min(d.saturating_duration_since(now))
                    }
                    None => Duration::from_millis(sleep_ms),
                };
                std::thread::sleep(sleep_dur);
                retry_ms = retry_ms.saturating_mul(2).min(50);
            }
            Err(err) => return Err(map_db_err(ctx)(err)),
        }
    }
}

pub(super) struct ImmediateTxGuard<'a> {
    conn: &'a Connection,
    savepoint: Option<&'static str>,
    committed: bool,
}

impl<'a> ImmediateTxGuard<'a> {
    pub(super) fn begin(
        conn: &'a Connection,
        busy_timeout: Duration,
        savepoint: &'static str,
    ) -> CtfResult<Self> {
        if conn.is_autocommit() {
            retry_busy_conn(conn, busy_timeout, "starting immediate transaction", |c| {
                c.execute_batch("BEGIN IMMEDIATE;")
            })?;
            Ok(Self {
                conn,
                savepoint: None,
                committed: false,
            })
        } else {
            let sql = format!("SAVEPOINT {savepoint};");
            retry_busy_conn(conn, busy_timeout, "creating savepoint", |c| {
                c.execute_batch(&sql)
            })?;
            Ok(Self {
                conn,
                savepoint: Some(savepoint),
                committed: false,
            })
        }
    }

    pub(super) fn commit(mut self) -> CtfResult<()> {
        match self.savepoint {
            Some(sp) => {
                self.conn
                    .execute_batch(&format!("RELEASE SAVEPOINT {sp};"))
                    .map_err(map_db_err("releasing savepoint"))?;
            }
            None => {
                self.conn
                    .execute_batch("COMMIT;")
                    .map_err(map_db_err("committing immediate transaction"))?;
            }
        }
        self.committed = true;
        Ok(())
    }
}

impl Drop for ImmediateTxGuard<'_> {
    fn drop(&mut self) {
        if !self.committed {
            match self.savepoint {
                Some(sp) => {
                    let _ = self.conn.execute_batch(&format!(
                        "ROLLBACK TO SAVEPOINT {sp}; RELEASE SAVEPOINT {sp};"
                    ));
                }
                None => {
                    let _ = self.conn.execute_batch("ROLLBACK;");
                }
            }
        }
    }
}

fn precreate_private_db_file(db_path: &Path) -> CtfResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        match std::fs::symlink_metadata(db_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(CtfError::validation(
                        "db_path",
                        format!(
                            "refusing to open symlink or non-regular sqlite db: {}",
                            db_path.display()
                        ),
                    ));
                }
                if (meta.permissions().mode() & 0o7777) != MODE_PRIVATE {
                    std::fs::set_permissions(
                        db_path,
                        std::fs::Permissions::from_mode(MODE_PRIVATE),
                    )
                    .map_err(|err| {
                        CtfError::io(
                            format!("setting mode 0600 on sqlite db {}", db_path.display()),
                            err,
                        )
                    })?;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                match std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .mode(MODE_PRIVATE)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(db_path)
                {
                    Ok(file) => {
                        let meta = file.metadata().map_err(|meta_err| {
                            CtfError::io(
                                format!("stat sqlite db {}", db_path.display()),
                                meta_err,
                            )
                        })?;
                        if !meta.is_file() {
                            return Err(CtfError::validation(
                                "db_path",
                                format!(
                                    "sqlite path is not a regular file: {}",
                                    db_path.display()
                                ),
                            ));
                        }
                        if (meta.permissions().mode() & 0o7777) != MODE_PRIVATE {
                            file.set_permissions(std::fs::Permissions::from_mode(MODE_PRIVATE))
                                .map_err(|perm_err| {
                                    CtfError::io(
                                        format!(
                                            "setting mode 0600 on sqlite db {}",
                                            db_path.display()
                                        ),
                                        perm_err,
                                    )
                                })?;
                        }
                    }
                    Err(open_err) if open_err.kind() == std::io::ErrorKind::AlreadyExists => {
                        let meta = std::fs::symlink_metadata(db_path).map_err(|meta_err| {
                            CtfError::io(
                                format!("inspecting existing sqlite db {}", db_path.display()),
                                meta_err,
                            )
                        })?;
                        if meta.file_type().is_symlink() || !meta.is_file() {
                            return Err(CtfError::validation(
                                "db_path",
                                format!(
                                    "refusing to open symlink or non-regular sqlite db: {}",
                                    db_path.display()
                                ),
                            ));
                        }
                    }
                    Err(open_err) if open_err.raw_os_error() == Some(libc::ELOOP) => {
                        return Err(CtfError::validation(
                            "db_path",
                            format!("refusing to open symlink sqlite db: {}", db_path.display()),
                        ));
                    }
                    Err(open_err) => {
                        return Err(CtfError::io(
                            format!("opening sqlite db {}", db_path.display()),
                            open_err,
                        ));
                    }
                }
            }
            Err(err) => {
                return Err(CtfError::io(
                    format!("inspecting sqlite db {}", db_path.display()),
                    err,
                ));
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = db_path;
    }
    Ok(())
}

fn enforce_private_db_file(db_path: &Path) -> CtfResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::symlink_metadata(db_path).map_err(|err| {
            CtfError::io(format!("stat sqlite db file {}", db_path.display()), err)
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(CtfError::validation(
                "db_path",
                format!(
                    "refusing to chmod symlink or non-regular sqlite db: {}",
                    db_path.display()
                ),
            ));
        }
        if (meta.permissions().mode() & 0o7777) != MODE_PRIVATE {
            std::fs::set_permissions(db_path, std::fs::Permissions::from_mode(MODE_PRIVATE))
                .map_err(|err| {
                    CtfError::io(
                        format!("setting mode 0600 on sqlite db {}", db_path.display()),
                        err,
                    )
                })?;
        }
        for suffix in ["-wal", "-shm"] {
            let mut sidecar = db_path.as_os_str().to_os_string();
            sidecar.push(suffix);
            let sidecar_path = PathBuf::from(sidecar);
            if let Ok(smeta) = std::fs::symlink_metadata(&sidecar_path)
                && !smeta.file_type().is_symlink()
                && smeta.is_file()
                && (smeta.permissions().mode() & 0o7777) != MODE_PRIVATE
            {
                let _ = std::fs::set_permissions(
                    &sidecar_path,
                    std::fs::Permissions::from_mode(MODE_PRIVATE),
                );
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (db_path, MODE_PRIVATE);
    }
    Ok(())
}
