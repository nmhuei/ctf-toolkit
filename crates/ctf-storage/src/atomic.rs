use ctf_core::error::{CtfError, CtfResult};
use rand::RngExt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

pub const MODE_PRIVATE: u32 = 0o600;
pub const MODE_PUBLIC: u32 = 0o644;
pub const MODE_EXEC: u32 = 0o755;
pub const MODE_DIR_PRIVATE: u32 = 0o700;
pub const MODE_DIR_PUBLIC: u32 = 0o755;

const MAX_TEMP_ATTEMPTS: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncPolicy {
    Durable,
    AtomicNoSync,
}

pub fn ensure_dir_mode(path: &Path, mode: u32) -> CtfResult<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CtfError::validation(
                    "path",
                    format!("refusing to use symlink as directory: {}", path.display()),
                ));
            }
            if !meta.is_dir() {
                return Err(CtfError::validation(
                    "path",
                    format!("expected directory but found file: {}", path.display()),
                ));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                builder.mode(mode & 0o7777);
            }
            builder.create(path).map_err(|e| {
                CtfError::io(format!("creating directory {}", path.display()), e)
            })?;
            let meta = fs::symlink_metadata(path).map_err(|e| {
                CtfError::io(format!("stat directory {}", path.display()), e)
            })?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(CtfError::validation(
                    "path",
                    format!("created path is not a regular directory: {}", path.display()),
                ));
            }
        }
        Err(err) => {
            return Err(CtfError::io(
                format!("inspecting directory {}", path.display()),
                err,
            ));
        }
    }

    #[cfg(unix)]
    {
        let target_mode = mode & 0o7777;
        let dir_file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path)
            .map_err(|e| {
                if e.raw_os_error() == Some(libc::ELOOP) {
                    CtfError::validation(
                        "path",
                        format!("refusing to use symlink as directory: {}", path.display()),
                    )
                } else if e.raw_os_error() == Some(libc::ENOTDIR) {
                    CtfError::validation(
                        "path",
                        format!("expected directory but found file: {}", path.display()),
                    )
                } else {
                    CtfError::io(format!("opening directory {}", path.display()), e)
                }
            })?;
        let meta = dir_file
            .metadata()
            .map_err(|e| CtfError::io(format!("stat directory {}", path.display()), e))?;
        let current_mode = meta.permissions().mode() & 0o7777;
        if current_mode != target_mode {
            let perms = fs::Permissions::from_mode(target_mode);
            dir_file.set_permissions(perms).map_err(|e| {
                CtfError::io(format!("setting directory permissions on {}", path.display()), e)
            })?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
    }

    Ok(())
}

pub fn resolve_contained_target(
    root: &Path,
    rel: &Path,
    create_parents: bool,
) -> CtfResult<PathBuf> {
    let root_meta = fs::symlink_metadata(root).map_err(|e| {
        CtfError::io(format!("inspecting containment root {}", root.display()), e)
    })?;
    if !root_meta.is_dir() && !root_meta.file_type().is_symlink() {
        return Err(CtfError::validation(
            "path",
            format!("containment root is not a directory: {}", root.display()),
        ));
    }
    let canonical_root = fs::canonicalize(root).map_err(|e| {
        CtfError::io(format!("canonicalizing root {}", root.display()), e)
    })?;
    if !canonical_root.is_dir() {
        return Err(CtfError::validation(
            "path",
            format!("containment root is not a directory: {}", root.display()),
        ));
    }
    resolve_contained_target_canonical_root(&canonical_root, rel, create_parents)
}

pub fn resolve_contained_target_canonical_root(
    canonical_root: &Path,
    rel: &Path,
    create_parents: bool,
) -> CtfResult<PathBuf> {
    if rel.as_os_str().is_empty() {
        return Err(CtfError::validation("path", "relative path must not be empty"));
    }

    let rel_lossy = rel.to_string_lossy();
    if rel_lossy.contains('\0') {
        return Err(CtfError::validation(
            "path",
            "relative path must not contain NUL bytes",
        ));
    }

    let mut segments: Vec<&std::ffi::OsStr> = Vec::new();
    for component in rel.components() {
        match component {
            Component::Normal(seg) => {
                if seg.is_empty() {
                    return Err(CtfError::validation("path", "empty path segment"));
                }
                segments.push(seg);
            }
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(CtfError::validation(
                    "path",
                    format!("path traversal rejected: {}", rel.display()),
                ));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(CtfError::validation(
                    "path",
                    format!("absolute path rejected for contained write: {}", rel.display()),
                ));
            }
        }
    }

    let Some((file_segment, dir_segments)) = segments.split_last() else {
        return Err(CtfError::validation(
            "path",
            format!("path has no target filename: {}", rel.display()),
        ));
    };

    let mut current = canonical_root.to_path_buf();
    for seg in dir_segments {
        current.push(seg);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(CtfError::validation(
                        "path",
                        format!("symlink component rejected: {}", current.display()),
                    ));
                }
                if !meta.is_dir() {
                    return Err(CtfError::validation(
                        "path",
                        format!("non-directory parent component: {}", current.display()),
                    ));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if !create_parents {
                    return Err(CtfError::io(
                        format!("missing parent directory {}", current.display()),
                        err,
                    ));
                }
                match fs::create_dir(&current) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(e) => {
                        return Err(CtfError::io(
                            format!("creating parent directory {}", current.display()),
                            e,
                        ));
                    }
                }
                let meta = fs::symlink_metadata(&current).map_err(|e| {
                    CtfError::io(format!("verifying created directory {}", current.display()), e)
                })?;
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(CtfError::validation(
                        "path",
                        format!("created parent is not a safe directory: {}", current.display()),
                    ));
                }
            }
            Err(err) => {
                return Err(CtfError::io(
                    format!("inspecting component {}", current.display()),
                    err,
                ));
            }
        }
    }

    let canonical_parent = if dir_segments.is_empty() {
        canonical_root.to_path_buf()
    } else {
        let cp = fs::canonicalize(&current).map_err(|e| {
            CtfError::io(format!("canonicalizing parent {}", current.display()), e)
        })?;
        if !cp.starts_with(canonical_root) {
            return Err(CtfError::validation(
                "path",
                format!("parent escapes root containment: {}", rel.display()),
            ));
        }
        cp
    };

    let target = canonical_parent.join(file_segment);
    match fs::symlink_metadata(&target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CtfError::validation(
                    "path",
                    format!("refusing to write through or over symlink: {}", target.display()),
                ));
            }
            if meta.is_dir() {
                return Err(CtfError::validation(
                    "path",
                    format!("refusing to overwrite directory with file: {}", target.display()),
                ));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(CtfError::io(
                format!("inspecting target {}", target.display()),
                err,
            ));
        }
    }

    Ok(target)
}

pub fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> CtfResult<()> {
    AtomicFile::write_atomic(path, bytes, mode)
}

pub fn write_atomic_with_policy(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    policy: SyncPolicy,
) -> CtfResult<()> {
    AtomicFile::write_atomic_with_policy(path, bytes, mode, policy)
}

pub fn write_atomic_contained(root: &Path, rel: &Path, bytes: &[u8], mode: u32) -> CtfResult<()> {
    AtomicFile::write_atomic_contained(root, rel, bytes, mode)
}

pub fn write_atomic_contained_with_policy(
    root: &Path,
    rel: &Path,
    bytes: &[u8],
    mode: u32,
    policy: SyncPolicy,
) -> CtfResult<()> {
    AtomicFile::write_atomic_contained_with_policy(root, rel, bytes, mode, policy)
}

pub fn write_contained_if_absent(
    root: &Path,
    rel: &Path,
    bytes: &[u8],
    mode: u32,
) -> CtfResult<bool> {
    let target = resolve_contained_target(root, rel, true)?;
    write_new_regular_file(&target, bytes, mode)
}

pub fn write_contained_if_absent_canonical_root(
    canonical_root: &Path,
    rel: &Path,
    bytes: &[u8],
    mode: u32,
) -> CtfResult<bool> {
    let target = resolve_contained_target_canonical_root(canonical_root, rel, true)?;
    write_new_regular_file(&target, bytes, mode)
}

fn write_new_regular_file(target: &Path, bytes: &[u8], mode: u32) -> CtfResult<bool> {
    let clean_mode = mode & 0o7777;
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(clean_mode).custom_flags(libc::O_NOFOLLOW);
    }
    match opts.open(target) {
        Ok(mut file) => {
            #[cfg(unix)]
            {
                let perms = fs::Permissions::from_mode(clean_mode);
                if let Err(err) = file.set_permissions(perms) {
                    drop(file);
                    let _ = fs::remove_file(target);
                    return Err(CtfError::io(
                        format!("setting permissions on {}", target.display()),
                        err,
                    ));
                }
            }
            if let Err(err) = file.write_all(bytes).and_then(|()| file.flush()) {
                drop(file);
                let _ = fs::remove_file(target);
                return Err(CtfError::io(
                    format!("writing {}", target.display()),
                    err,
                ));
            }
            Ok(true)
        }
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(err) => {
            #[cfg(unix)]
            if err.raw_os_error() == Some(libc::ELOOP) {
                return Err(CtfError::validation(
                    "path",
                    format!("refusing to create over symlink: {}", target.display()),
                ));
            }
            Err(CtfError::io(format!("creating {}", target.display()), err))
        }
    }
}

#[derive(Debug)]
pub struct AtomicFile {
    target_path: PathBuf,
    temp_path: Option<PathBuf>,
    file: Option<File>,
    mode: u32,
}

impl AtomicFile {
    pub fn create(path: &Path, mode: u32) -> CtfResult<Self> {
        if path.file_name().filter(|n| !n.is_empty()).is_none() {
            return Err(CtfError::validation(
                "path",
                format!("target path must have a valid filename: {}", path.display()),
            ));
        }

        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => PathBuf::from("."),
        };

        let clean_mode = mode & 0o7777;
        if !parent.exists() {
            let dir_mode = if (clean_mode & 0o077) == 0 {
                MODE_DIR_PRIVATE
            } else {
                MODE_DIR_PUBLIC
            };
            ensure_dir_mode(&parent, dir_mode)?;
        }

        let pid = std::process::id();
        let mut rng = rand::rng();

        for _ in 0..MAX_TEMP_ATTEMPTS {
            let suffix: u64 = rng.random();
            let temp_name = format!(".ctf.{pid}.{suffix:016x}.tmp");
            let candidate = parent.join(temp_name);

            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                opts.mode(clean_mode);
                opts.custom_flags(libc::O_NOFOLLOW);
            }

            match opts.open(&candidate) {
                Ok(file) => {
                    #[cfg(unix)]
                    {
                        let perms = fs::Permissions::from_mode(clean_mode);
                        if let Err(err) = file.set_permissions(perms) {
                            drop(file);
                            let _ = fs::remove_file(&candidate);
                            return Err(CtfError::io(
                                format!("setting permissions on temp file {}", candidate.display()),
                                err,
                            ));
                        }
                    }
                    return Ok(Self {
                        target_path: path.to_path_buf(),
                        temp_path: Some(candidate),
                        file: Some(file),
                        mode: clean_mode,
                    });
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    return Err(CtfError::io(
                        format!("creating atomic temp file in {}", parent.display()),
                        err,
                    ));
                }
            }
        }

        Err(CtfError::storage(format!(
            "failed to allocate unique temp file for {} after {MAX_TEMP_ATTEMPTS} attempts",
            path.display()
        )))
    }

    pub fn write_atomic_with_policy(
        path: &Path,
        bytes: &[u8],
        mode: u32,
        policy: SyncPolicy,
    ) -> CtfResult<()> {
        let mut atomic = Self::create(path, mode)?;
        atomic.write_all(bytes)?;
        atomic.commit_with_policy(policy)
    }

    pub fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> CtfResult<()> {
        Self::write_atomic_with_policy(path, bytes, mode, SyncPolicy::Durable)
    }

    pub fn write_atomic_contained_with_policy(
        root: &Path,
        rel: &Path,
        bytes: &[u8],
        mode: u32,
        policy: SyncPolicy,
    ) -> CtfResult<()> {
        let target = resolve_contained_target(root, rel, true)?;
        Self::write_atomic_with_policy(&target, bytes, mode, policy)
    }

    pub fn write_atomic_contained_canonical_root(
        canonical_root: &Path,
        rel: &Path,
        bytes: &[u8],
        mode: u32,
        policy: SyncPolicy,
    ) -> CtfResult<()> {
        let target = resolve_contained_target_canonical_root(canonical_root, rel, true)?;
        Self::write_atomic_with_policy(&target, bytes, mode, policy)
    }

    pub fn write_atomic_contained(
        root: &Path,
        rel: &Path,
        bytes: &[u8],
        mode: u32,
    ) -> CtfResult<()> {
        Self::write_atomic_contained_with_policy(root, rel, bytes, mode, SyncPolicy::Durable)
    }

    pub fn write_contained_if_absent(
        root: &Path,
        rel: &Path,
        bytes: &[u8],
        mode: u32,
    ) -> CtfResult<bool> {
        write_contained_if_absent(root, rel, bytes, mode)
    }

    pub fn write_all(&mut self, bytes: &[u8]) -> CtfResult<()> {
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| CtfError::storage("atomic file handle already closed"))?;
        file.write_all(bytes).map_err(|e| {
            CtfError::io(
                format!("writing atomic temp data for {}", self.target_path.display()),
                e,
            )
        })
    }

    pub fn as_file_mut(&mut self) -> CtfResult<&mut File> {
        self.file
            .as_mut()
            .ok_or_else(|| CtfError::storage("atomic file handle already closed"))
    }

    pub fn target_path(&self) -> &Path {
        &self.target_path
    }

    pub fn temp_path(&self) -> Option<&Path> {
        self.temp_path.as_deref()
    }

    pub const fn mode(&self) -> u32 {
        self.mode
    }

    pub fn commit(self) -> CtfResult<()> {
        self.commit_with_policy(SyncPolicy::Durable)
    }

    pub fn commit_with_policy(mut self, policy: SyncPolicy) -> CtfResult<()> {
        let mut file = self
            .file
            .take()
            .ok_or_else(|| CtfError::storage("atomic file already committed"))?;
        file.flush().map_err(|e| {
            CtfError::io(
                format!("flushing temp file for {}", self.target_path.display()),
                e,
            )
        })?;
        if policy == SyncPolicy::Durable {
            file.sync_all().map_err(|e| {
                CtfError::io(
                    format!("syncing temp file for {}", self.target_path.display()),
                    e,
                )
            })?;
        }
        drop(file);

        let temp_path = self
            .temp_path
            .take()
            .ok_or_else(|| CtfError::storage("atomic temp path missing"))?;

        if let Err(err) = fs::rename(&temp_path, &self.target_path) {
            self.temp_path = Some(temp_path);
            return Err(CtfError::io(
                format!("renaming temp file to {}", self.target_path.display()),
                err,
            ));
        }

        if policy == SyncPolicy::Durable {
            let parent = match self.target_path.parent() {
                Some(p) if !p.as_os_str().is_empty() => p,
                _ => Path::new("."),
            };
            sync_parent_dir(parent)?;
        }

        Ok(())
    }
}

impl Drop for AtomicFile {
    fn drop(&mut self) {
        let _ = self.file.take();
        if let Some(temp) = self.temp_path.take() {
            let _ = fs::remove_file(temp);
        }
    }
}

fn is_ignorable_dir_sync_error(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::InvalidInput
            | io::ErrorKind::Unsupported
            | io::ErrorKind::PermissionDenied
    ) {
        return true;
    }
    #[cfg(unix)]
    {
        matches!(
            err.raw_os_error(),
            Some(libc::EBADF | libc::EINVAL | libc::EPERM | libc::EACCES)
        )
    }
    #[cfg(not(unix))]
    {
        false
    }
}

fn sync_parent_dir(parent: &Path) -> CtfResult<()> {
    let dir_file = match File::open(parent) {
        Ok(f) => f,
        Err(err) if is_ignorable_dir_sync_error(&err) => return Ok(()),
        Err(err) => {
            return Err(CtfError::io(
                format!("opening parent directory for fsync {}", parent.display()),
                err,
            ));
        }
    };
    match dir_file.sync_all() {
        Ok(()) => Ok(()),
        Err(err) if is_ignorable_dir_sync_error(&err) => Ok(()),
        Err(err) => Err(CtfError::io(
            format!("syncing parent directory {}", parent.display()),
            err,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn write_atomic_sets_exact_mode_0600_and_0644_and_0755() -> CtfResult<()> {
        let dir = tempdir()?;

        let priv_path = dir.path().join("secret.txt");
        AtomicFile::write_atomic(&priv_path, b"classified", MODE_PRIVATE)?;
        assert_eq!(fs::read(&priv_path)?, b"classified");

        let pub_path = dir.path().join("readme.md");
        AtomicFile::write_atomic(&pub_path, b"hello", MODE_PUBLIC)?;
        assert_eq!(fs::read(&pub_path)?, b"hello");

        let exec_path = dir.path().join("solve.py");
        AtomicFile::write_atomic(&exec_path, b"print(1)\n", MODE_EXEC)?;
        assert_eq!(fs::read(&exec_path)?, b"print(1)\n");

        #[cfg(unix)]
        {
            assert_eq!(fs::metadata(&priv_path)?.permissions().mode() & 0o777, 0o600);
            assert_eq!(fs::metadata(&pub_path)?.permissions().mode() & 0o777, 0o644);
            assert_eq!(fs::metadata(&exec_path)?.permissions().mode() & 0o777, 0o755);
        }

        AtomicFile::write_atomic(&priv_path, b"updated", MODE_PRIVATE)?;
        assert_eq!(fs::read(&priv_path)?, b"updated");
        Ok(())
    }

    #[test]
    fn drop_uncommitted_cleans_up_temp_file() -> CtfResult<()> {
        let dir = tempdir()?;
        let target = dir.path().join("aborted.bin");
        let temp_path_copy;
        {
            let mut f = AtomicFile::create(&target, MODE_PRIVATE)?;
            f.write_all(b"partial")?;
            temp_path_copy = f.temp_path().map(Path::to_path_buf);
            assert!(temp_path_copy.as_ref().is_some_and(|p| p.exists()));
        }
        assert!(!target.exists());
        assert!(temp_path_copy.as_ref().is_some_and(|p| !p.exists()));
        Ok(())
    }

    #[test]
    fn write_atomic_contained_rejects_traversal_and_absolute() -> CtfResult<()> {
        let dir = tempdir()?;
        assert!(
            AtomicFile::write_atomic_contained(
                dir.path(),
                Path::new("../escape.txt"),
                b"bad",
                MODE_PRIVATE
            )
            .is_err()
        );
        assert!(
            AtomicFile::write_atomic_contained(
                dir.path(),
                Path::new("sub/../../escape.txt"),
                b"bad",
                MODE_PRIVATE
            )
            .is_err()
        );
        assert!(
            AtomicFile::write_atomic_contained(
                dir.path(),
                Path::new("/tmp/abs_escape.txt"),
                b"bad",
                MODE_PRIVATE
            )
            .is_err()
        );
        assert!(
            AtomicFile::write_atomic_contained(dir.path(), Path::new(""), b"bad", MODE_PRIVATE)
                .is_err()
        );

        AtomicFile::write_atomic_contained(
            dir.path(),
            Path::new("nested/dir/ok.txt"),
            b"good",
            MODE_PRIVATE,
        )?;
        assert_eq!(fs::read(dir.path().join("nested/dir/ok.txt"))?, b"good");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn write_atomic_contained_rejects_symlink_dir_and_target() -> CtfResult<()> {
        use std::os::unix::fs::symlink;

        let root = tempdir()?;
        let outside = tempdir()?;

        let link_dir = root.path().join("linked_dir");
        symlink(outside.path(), &link_dir)?;
        assert!(
            AtomicFile::write_atomic_contained(
                root.path(),
                Path::new("linked_dir/pwn.txt"),
                b"nope",
                MODE_PRIVATE
            )
            .is_err()
        );
        assert!(!outside.path().join("pwn.txt").exists());

        let outside_file = outside.path().join("real.txt");
        fs::write(&outside_file, b"original")?;
        let link_file = root.path().join("linked_file.txt");
        symlink(&outside_file, &link_file)?;
        assert!(
            AtomicFile::write_atomic_contained(
                root.path(),
                Path::new("linked_file.txt"),
                b"overwrite",
                MODE_PRIVATE
            )
            .is_err()
        );
        assert_eq!(fs::read(&outside_file)?, b"original");
        Ok(())
    }

    #[test]
    fn atomic_file_handles_long_filename_and_concurrent_contained_dirs() -> CtfResult<()> {
        let root = tempdir()?;
        let long_name = format!("{}.bin", "a".repeat(235));
        let target = root.path().join(&long_name);
        AtomicFile::write_atomic(&target, b"payload", MODE_PRIVATE)?;
        assert_eq!(fs::read(&target)?, b"payload");

        let root_path = root.path().to_path_buf();
        let mut handles = Vec::new();
        for idx in 0..8usize {
            let rp = root_path.clone();
            handles.push(std::thread::spawn(move || {
                let rel = PathBuf::from(format!("shared/deep/dir/file_{idx}.txt"));
                AtomicFile::write_atomic_contained(&rp, &rel, b"ok", MODE_PUBLIC)
            }));
        }
        for h in handles {
            h.join()
                .map_err(|_| CtfError::internal("worker thread panicked"))??;
        }
        for idx in 0..8usize {
            let p = root.path().join(format!("shared/deep/dir/file_{idx}.txt"));
            assert_eq!(fs::read(&p)?, b"ok");
        }
        Ok(())
    }

    #[test]
    fn sync_policy_nosync_and_write_contained_if_absent_and_private_dir_creation() -> CtfResult<()> {
        let dir = tempdir()?;
        let nested_priv = dir.path().join("priv_parent").join("secret.json");
        AtomicFile::write_atomic_with_policy(
            &nested_priv,
            b"{\"k\":1}",
            MODE_PRIVATE,
            SyncPolicy::AtomicNoSync,
        )?;
        assert_eq!(fs::read(&nested_priv)?, b"{\"k\":1}");
        #[cfg(unix)]
        {
            assert_eq!(
                fs::metadata(dir.path().join("priv_parent"))?.permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(fs::metadata(&nested_priv)?.permissions().mode() & 0o777, 0o600);
        }

        let canonical_root = fs::canonicalize(dir.path())?;
        AtomicFile::write_atomic_contained_canonical_root(
            &canonical_root,
            Path::new("sub/fast.md"),
            b"fast",
            MODE_PUBLIC,
            SyncPolicy::AtomicNoSync,
        )?;
        assert_eq!(fs::read(dir.path().join("sub/fast.md"))?, b"fast");

        let created = write_contained_if_absent(
            dir.path(),
            Path::new("solver/solve.py"),
            b"print('template')\n",
            MODE_EXEC,
        )?;
        assert!(created);
        assert_eq!(
            fs::read(dir.path().join("solver/solve.py"))?,
            b"print('template')\n"
        );
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(dir.path().join("solver/solve.py"))?
                .permissions()
                .mode()
                & 0o777,
            0o755
        );

        let second = write_contained_if_absent(
            dir.path(),
            Path::new("solver/solve.py"),
            b"print('clobber')\n",
            MODE_EXEC,
        )?;
        assert!(!second);
        assert_eq!(
            fs::read(dir.path().join("solver/solve.py"))?,
            b"print('template')\n"
        );

        #[cfg(unix)]
        {
            let outside = tempdir()?;
            let outside_file = outside.path().join("out.py");
            fs::write(&outside_file, b"keep")?;
            std::os::unix::fs::symlink(&outside_file, dir.path().join("sym.py"))?;
            assert!(
                write_contained_if_absent(dir.path(), Path::new("sym.py"), b"bad", MODE_EXEC)
                    .is_err()
            );
            assert_eq!(fs::read(&outside_file)?, b"keep");
        }
        Ok(())
    }
}
