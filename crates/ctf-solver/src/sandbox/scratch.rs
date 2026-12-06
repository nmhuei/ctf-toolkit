use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
fn has_ramfs_path_prefix(path: &Path) -> bool {
    path.starts_with("/tmp") || path.starts_with("/dev/shm") || path.starts_with("/run")
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub fn is_ramfs_or_tmpfs(path: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    const LINUX_RAMFS_MAGIC: u128 = 0x8584_58f6;

    let mut probe = path;
    while !probe.exists() {
        match probe.parent() {
            Some(parent) if !parent.as_os_str().is_empty() && parent != probe => {
                probe = parent;
            }
            _ => {
                if path.is_relative() {
                    probe = Path::new(".");
                }
                break;
            }
        }
    }
    let Ok(c_path) = CString::new(probe.as_os_str().as_bytes()) else {
        return has_ramfs_path_prefix(path);
    };
    let mut buf: libc::statfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statfs(c_path.as_ptr(), &mut buf) };
    if rc != 0 {
        return has_ramfs_path_prefix(path);
    }
    let f_type = (buf.f_type as u128) & 0xffff_ffff;
    let tmpfs_magic = (libc::TMPFS_MAGIC as u128) & 0xffff_ffff;
    f_type == tmpfs_magic || f_type == LINUX_RAMFS_MAGIC
}

#[cfg(not(target_os = "linux"))]
pub fn is_ramfs_or_tmpfs(_path: &Path) -> bool {
    false
}

fn ensure_private_dir(dir: &Path, chmod_existing: bool) -> bool {
    let existed = dir.is_dir();
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    if builder.create(dir).is_err() {
        return false;
    }
    if !dir.is_dir() {
        return false;
    }
    #[cfg(unix)]
    if chmod_existing || !existed {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    let _ = (chmod_existing, existed);
    tempfile::Builder::new()
        .prefix(".ctf-probe-")
        .tempfile_in(dir)
        .is_ok()
}

fn non_empty_env_path(key: &str) -> Option<PathBuf> {
    let raw = std::env::var_os(key)?;
    if raw.is_empty() {
        return None;
    }
    if raw.to_str().is_some_and(|s| s.trim().is_empty()) {
        return None;
    }
    Some(PathBuf::from(raw))
}

fn try_ssd_candidate(dir: &Path, chmod_existing: bool) -> bool {
    if is_ramfs_or_tmpfs(dir) {
        return false;
    }
    if !ensure_private_dir(dir, chmod_existing) {
        return false;
    }
    !is_ramfs_or_tmpfs(dir)
}

pub(super) fn resolve_ssd_scratch_root_with_env(
    hint_dir: Option<&Path>,
    ctf_ssd_tmpdir: Option<&Path>,
    tmpdir: Option<&Path>,
    home: Option<&Path>,
    xdg_cache_home: Option<&Path>,
) -> PathBuf {
    if let Some(dir) = ctf_ssd_tmpdir
        && try_ssd_candidate(dir, false)
    {
        return dir.to_path_buf();
    }

    if let Some(dir) = tmpdir
        && try_ssd_candidate(dir, false)
    {
        return dir.to_path_buf();
    }

    if let Some(home_dir) = home {
        let downloads = home_dir.join("Downloads");
        if downloads.is_dir() && !is_ramfs_or_tmpfs(&downloads) {
            let cand = downloads.join(".ctf-tmp");
            if try_ssd_candidate(&cand, true) {
                return cand;
            }
        }
    }

    if let Some(xdg) = xdg_cache_home {
        let cand = xdg.join("ctf-toolkit").join("tmp");
        if try_ssd_candidate(&cand, true) {
            return cand;
        }
    }

    if let Some(home_dir) = home {
        let cand = home_dir.join(".cache").join("ctf-toolkit").join("tmp");
        if try_ssd_candidate(&cand, true) {
            return cand;
        }
    }

    if let Some(hint) = hint_dir
        && hint.is_dir()
        && !is_ramfs_or_tmpfs(hint)
    {
        let cand = hint.join(".ctf-scratch");
        if try_ssd_candidate(&cand, true) {
            return cand;
        }
    }

    let fallback = std::env::temp_dir().join("ctf-toolkit-tmp");
    let _ = ensure_private_dir(&fallback, true);
    fallback
}

pub fn resolve_ssd_scratch_root(hint_dir: Option<&Path>) -> PathBuf {
    let ctf_ssd_tmpdir = non_empty_env_path("CTF_SSD_TMPDIR");
    let tmpdir = non_empty_env_path("TMPDIR");
    let home = non_empty_env_path("HOME");
    let xdg_cache_home = non_empty_env_path("XDG_CACHE_HOME");
    resolve_ssd_scratch_root_with_env(
        hint_dir,
        ctf_ssd_tmpdir.as_deref(),
        tmpdir.as_deref(),
        home.as_deref(),
        xdg_cache_home.as_deref(),
    )
}

pub fn create_ssd_tempdir(
    prefix: &str,
    hint_dir: Option<&Path>,
) -> std::io::Result<tempfile::TempDir> {
    let root = resolve_ssd_scratch_root(hint_dir);
    match tempfile::Builder::new().prefix(prefix).tempdir_in(&root) {
        Ok(dir) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(
                    dir.path(),
                    std::fs::Permissions::from_mode(0o700),
                );
            }
            Ok(dir)
        }
        Err(_) => tempfile::Builder::new().prefix(prefix).tempdir(),
    }
}

fn is_safe_non_ramfs_env_path(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let p = Path::new(trimmed);
    !p.starts_with("/tmp")
        && !p.starts_with("/dev/shm")
        && !p.starts_with("/run")
        && !is_ramfs_or_tmpfs(p)
}

fn is_temp_or_cache_env_key(key: &str) -> bool {
    matches!(
        key,
        "TMPDIR"
            | "TEMP"
            | "TMP"
            | "GOTMPDIR"
            | "SQLITE_TMPDIR"
            | "MAGICK_TEMPORARY_PATH"
            | "MPLCONFIGDIR"
            | "DOT_SAGE"
            | "XDG_CACHE_HOME"
            | "XDG_CONFIG_HOME"
            | "XDG_DATA_HOME"
            | "XDG_STATE_HOME"
    )
}

pub fn resolve_worker_ssd_tmp_dir(preferred_dir: &Path) -> PathBuf {
    if try_ssd_candidate(preferred_dir, true) {
        return preferred_dir.to_path_buf();
    }
    resolve_ssd_scratch_root(preferred_dir.parent())
}

pub fn apply_ssd_temp_env(env: &mut BTreeMap<String, String>, ssd_tmp_dir: &Path) {
    let tmp_str = ssd_tmp_dir.to_string_lossy().into_owned();
    for key in [
        "TMPDIR",
        "TEMP",
        "TMP",
        "GOTMPDIR",
        "SQLITE_TMPDIR",
        "MAGICK_TEMPORARY_PATH",
    ] {
        env.insert(String::from(key), tmp_str.clone());
    }

    for (key, subdir) in [
        ("DOT_SAGE", ".sage"),
        ("XDG_CACHE_HOME", ".cache"),
        ("XDG_CONFIG_HOME", ".config"),
        ("MPLCONFIGDIR", ".mplconfig"),
    ] {
        let keep_existing = env
            .get(key)
            .is_some_and(|existing| is_safe_non_ramfs_env_path(existing));
        if !keep_existing {
            let sub = ssd_tmp_dir.join(subdir);
            if ssd_tmp_dir.is_dir() {
                let _ = std::fs::create_dir_all(&sub);
            }
            env.insert(String::from(key), sub.to_string_lossy().into_owned());
        }
    }
}

pub fn apply_worker_ssd_temp_env(
    env: &mut BTreeMap<String, String>,
    ssd_tmp: &Path,
    explicit_overrides: &BTreeMap<String, String>,
) {
    let effective_tmp = if is_safe_non_ramfs_env_path(&ssd_tmp.to_string_lossy()) {
        ssd_tmp.to_path_buf()
    } else {
        resolve_worker_ssd_tmp_dir(ssd_tmp)
    };
    let tmp_str = effective_tmp.to_string_lossy().into_owned();
    for key in [
        "TMPDIR",
        "TEMP",
        "TMP",
        "GOTMPDIR",
        "SQLITE_TMPDIR",
        "MAGICK_TEMPORARY_PATH",
    ] {
        env.insert(String::from(key), tmp_str.clone());
    }

    for (key, subdir) in [
        ("DOT_SAGE", ".sage"),
        ("XDG_CACHE_HOME", ".cache"),
        ("MPLCONFIGDIR", ".mplconfig"),
    ] {
        let keep_existing = env
            .get(key)
            .is_some_and(|existing| is_safe_non_ramfs_env_path(existing));
        if !keep_existing {
            let sub = effective_tmp.join(subdir);
            if effective_tmp.is_dir() {
                let _ = std::fs::create_dir_all(&sub);
            }
            env.insert(String::from(key), sub.to_string_lossy().into_owned());
        }
    }

    for (key, subdir) in [
        ("XDG_CONFIG_HOME", ".config"),
        ("XDG_DATA_HOME", ".local/share"),
    ] {
        if let Some(existing) = env.get(key)
            && !is_safe_non_ramfs_env_path(existing)
        {
            let sub = effective_tmp.join(subdir);
            if effective_tmp.is_dir() {
                let _ = std::fs::create_dir_all(&sub);
            }
            env.insert(String::from(key), sub.to_string_lossy().into_owned());
        }
    }

    for (key, val) in explicit_overrides {
        if is_temp_or_cache_env_key(key) {
            if is_safe_non_ramfs_env_path(val) {
                env.insert(key.clone(), val.trim().to_owned());
            }
        } else {
            env.insert(key.clone(), val.clone());
        }
    }
}
