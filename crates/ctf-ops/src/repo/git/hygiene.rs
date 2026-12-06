use super::{
    BRANCH_PREFIX, DEFAULT_GITIGNORE, DEFAULT_LOCAL_TIMEOUT, GitCliRunner, GitStatusSummary,
};
use crate::repo::storage::is_stripped_secret_path;
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::sanitize::contains_high_confidence_secret;
use ctf_download::extract_archive::is_extracted_metadata_or_staging;
use ctf_storage::atomic::AtomicFile;
use ignore::WalkBuilder;
use regex::Regex;
use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use url::Url;

const MAX_GITIGNORE_BYTES: u64 = 1024 * 1024;

const CRITICAL_SECRET_GITIGNORE_LINES: [&str; 28] = [
    "**/.ctf/workspace.db*",
    "**/.ctf/config.toml",
    "**/.ctf/watch_state.json",
    "**/.ctf/locks/",
    "**/.ctf/gates/",
    "**/.ctf/watch.lock",
    "**/.ctf/solver/",
    "**/.ctf/logs/",
    "**/.ctf/cache/",
    "**/.ctf-bot/",
    "**/.agents/",
    "cookie.txt",
    "cookies.txt",
    "cookies.json",
    "submit_history.json",
    "bridge.token",
    "secrets.vault",
    "vault.key",
    "vault.lock",
    "flag.txt",
    "*.pem",
    "*.key",
    "id_rsa",
    "id_ed25519",
    ".env",
    ".env.local",
    ".env.*",
    "!.env.example",
];

static USERINFO_RE: LazyLock<Result<Regex, regex::Error>> =
    LazyLock::new(|| Regex::new(r"(?i)\b(https?|ssh|git)://([^/\s'\x22]+)@"));

pub fn redact_git_url_credentials(text: &str) -> String {
    match USERINFO_RE.as_ref() {
        Ok(re) => re.replace_all(text, "$1://[REDACTED]@").into_owned(),
        Err(_) => text.to_string(),
    }
}

pub fn validate_remote_name(name: &str) -> CtfResult<()> {
    if name.is_empty() {
        return Err(CtfError::validation("remote", "remote name cannot be empty"));
    }
    if name.starts_with('-') {
        return Err(CtfError::validation(
            "remote",
            "remote name must not start with '-'",
        ));
    }
    if name == "." || name.contains("..") || name.contains(':') || name.contains('/') {
        return Err(CtfError::validation(
            "remote",
            "remote name must not contain '..', ':', '/' or be '.'",
        ));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(CtfError::validation(
            "remote",
            "remote name must only contain ASCII [A-Za-z0-9._-]",
        ));
    }
    Ok(())
}

pub fn validate_branch_name(name: &str) -> CtfResult<()> {
    if name.is_empty() {
        return Err(CtfError::validation("branch", "branch name cannot be empty"));
    }
    if name.starts_with('-') {
        return Err(CtfError::validation(
            "branch",
            "branch name must not start with '-'",
        ));
    }
    if name == "@" {
        return Err(CtfError::validation("branch", "branch name cannot be '@'"));
    }
    if name.starts_with('/') || name.ends_with('/') || name.ends_with(".lock") {
        return Err(CtfError::validation(
            "branch",
            "branch name must not start or end with '/' or end with '.lock'",
        ));
    }
    if name.starts_with('.') || name.ends_with('.') {
        return Err(CtfError::validation(
            "branch",
            "branch name must not start or end with '.'",
        ));
    }
    if name.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(CtfError::validation(
            "branch",
            "branch name must not contain whitespace or control characters",
        ));
    }
    if name.contains("..") || name.contains("@{") || name.contains("//") {
        return Err(CtfError::validation(
            "branch",
            "branch name must not contain '..', '@{', or '//'",
        ));
    }
    if name
        .bytes()
        .any(|b| matches!(b, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\'))
    {
        return Err(CtfError::validation(
            "branch",
            "branch name contains forbidden git ref characters",
        ));
    }
    for seg in name.split('/') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.starts_with('.')
            || seg.ends_with(".lock")
        {
            return Err(CtfError::validation(
                "branch",
                "branch name contains an invalid path segment",
            ));
        }
    }
    Ok(())
}

fn validate_url_hostport(hostport: &str) -> CtfResult<()> {
    if hostport.is_empty() {
        return Err(CtfError::validation("remote_url", "remote URL is missing a host"));
    }
    if hostport.starts_with('-') {
        return Err(CtfError::validation(
            "remote_url",
            "remote URL host must not start with '-'",
        ));
    }
    if let Some(after_open) = hostport.strip_prefix('[') {
        let Some((ipv6, after_close)) = after_open.split_once(']') else {
            return Err(CtfError::validation(
                "remote_url",
                "remote URL has unterminated IPv6 bracket",
            ));
        };
        if ipv6.is_empty()
            || ipv6.starts_with('-')
            || !ipv6
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.'))
        {
            return Err(CtfError::validation(
                "remote_url",
                "remote URL contains an invalid IPv6 host",
            ));
        }
        if !after_close.is_empty() {
            let Some(port) = after_close.strip_prefix(':') else {
                return Err(CtfError::validation(
                    "remote_url",
                    "remote URL has malformed port suffix",
                ));
            };
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return Err(CtfError::validation(
                    "remote_url",
                    "remote URL port must be numeric",
                ));
            }
        }
        return Ok(());
    }
    let (host, port_opt) = match hostport.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (hostport, None),
    };
    if host.is_empty() || host.starts_with('-') {
        return Err(CtfError::validation(
            "remote_url",
            "remote URL host is empty or starts with '-'",
        ));
    }
    if let Some(port) = port_opt
        && (port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(CtfError::validation(
            "remote_url",
            "remote URL port must be numeric",
        ));
    }
    Ok(())
}

pub fn validate_remote_url(url: &str) -> CtfResult<()> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err(CtfError::validation("remote_url", "remote URL cannot be empty"));
    }
    if trimmed.starts_with('-') {
        return Err(CtfError::validation(
            "remote_url",
            "remote URL must not start with '-'",
        ));
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(CtfError::validation(
            "remote_url",
            "remote URL must not contain whitespace or control characters",
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("ext::") || lower.contains("fd::") {
        return Err(CtfError::validation(
            "remote_url",
            "git remote helper schemes ext:: and fd:: are forbidden",
        ));
    }

    let allowed_schemes = ["https://", "http://", "ssh://", "git://"];
    for scheme in allowed_schemes {
        if lower.starts_with(scheme) {
            let rest = trimmed.get(scheme.len()..).unwrap_or("");
            if rest.is_empty() || rest.starts_with('/') {
                return Err(CtfError::validation(
                    "remote_url",
                    "remote URL is missing a host",
                ));
            }
            let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
            if authority.is_empty() {
                return Err(CtfError::validation(
                    "remote_url",
                    "remote URL is missing an authority",
                ));
            }
            if let Some((userinfo, hostport)) = authority.rsplit_once('@') {
                if userinfo.is_empty() || userinfo.starts_with('-') || userinfo.contains('@') {
                    return Err(CtfError::validation(
                        "remote_url",
                        "remote URL userinfo is invalid or starts with '-'",
                    ));
                }
                let user = userinfo.split_once(':').map(|(u, _)| u).unwrap_or(userinfo);
                if user.starts_with('-') {
                    return Err(CtfError::validation(
                        "remote_url",
                        "remote URL user must not start with '-'",
                    ));
                }
                validate_url_hostport(hostport)?;
            } else {
                validate_url_hostport(authority)?;
            }
            let parsed = Url::parse(trimmed).map_err(|err| {
                CtfError::validation("remote_url", format!("invalid remote URL: {err}"))
            })?;
            if parsed.username().starts_with('-') {
                return Err(CtfError::validation(
                    "remote_url",
                    "remote URL user must not start with '-'",
                ));
            }
            match parsed.host_str() {
                Some(host) if !host.is_empty() && !host.starts_with('-') => {}
                _ => {
                    return Err(CtfError::validation(
                        "remote_url",
                        "remote URL host is empty or starts with '-'",
                    ));
                }
            }
            return Ok(());
        }
    }

    if let Some((user, after_at)) = trimmed.split_once('@')
        && !user.is_empty()
        && !user.starts_with('-')
        && user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        let scp_parts = if let Some(after_open) = after_at.strip_prefix('[') {
            after_open
                .split_once("]:")
                .map(|(ipv6, path)| (format!("[{ipv6}]"), path))
        } else {
            after_at
                .split_once(':')
                .map(|(host, path)| (host.to_string(), path))
        };
        if let Some((host, path)) = scp_parts
            && !host.is_empty()
            && !host.starts_with('-')
            && !path.is_empty()
            && !path.starts_with(':')
            && !path.starts_with('-')
            && !host.contains('/')
            && is_valid_scp_host(&host)
        {
            return Ok(());
        }
    }

    Err(CtfError::validation(
        "remote_url",
        "unsupported git remote URL scheme (allowed: https, http, ssh, git, or user@host:path)",
    ))
}

fn is_valid_scp_host(host: &str) -> bool {
    if host.is_empty() || host.starts_with('-') {
        return false;
    }
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return !inner.is_empty()
            && !inner.starts_with('-')
            && inner
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.'));
    }
    host.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub fn branch_name(title: &str) -> String {
    let mut slug = String::new();
    let mut prev_dash = false;
    for ch in title.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() || matches!(lower, '.' | '_' | '-')
        {
            if lower == '-' {
                if !prev_dash && !slug.is_empty() {
                    slug.push('-');
                    prev_dash = true;
                }
            } else {
                slug.push(lower);
                prev_dash = false;
            }
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
    }
    while slug.contains("..") {
        slug = slug.replace("..", ".");
    }
    let trimmed = slug.trim_matches(['-', '.', '/']);
    let mut base = if trimmed.is_empty() {
        String::from("ctf")
    } else {
        trimmed.chars().take(96).collect::<String>()
    };
    while base.ends_with(".lock") {
        if let Some(stripped) = base.strip_suffix(".lock") {
            base = stripped.to_string();
        } else {
            break;
        }
    }
    let cleaned = base.trim_end_matches(['-', '.']);
    let final_slug = if cleaned.is_empty() { "ctf" } else { cleaned };
    format!("{BRANCH_PREFIX}{final_slug}")
}

pub fn parse_porcelain_v2_z(raw: &[u8]) -> GitStatusSummary {
    let mut summary = GitStatusSummary::default();
    let mut iter = raw.split(|&b| b == 0);

    while let Some(rec) = iter.next() {
        if rec.is_empty() {
            continue;
        }
        let line = String::from_utf8_lossy(rec);
        if let Some(val) = line.strip_prefix("# branch.oid ") {
            if val != "(initial)" && !val.is_empty() {
                summary.head_oid = Some(val.to_string());
            }
        } else if let Some(val) = line.strip_prefix("# branch.head ") {
            if val == "(detached)" {
                summary.detached = true;
                summary.branch = None;
            } else if !val.is_empty() {
                summary.detached = false;
                summary.branch = Some(val.to_string());
            }
        } else if let Some(val) = line.strip_prefix("# branch.upstream ") {
            if !val.is_empty() {
                summary.upstream = Some(val.to_string());
            }
        } else if let Some(val) = line.strip_prefix("# branch.ab ") {
            let mut parts = val.split_whitespace();
            if let Some(a) = parts.next().and_then(|s| s.strip_prefix('+'))
                && let Ok(parsed) = a.parse::<u32>()
            {
                summary.ahead = parsed;
            }
            if let Some(b) = parts.next().and_then(|s| s.strip_prefix('-'))
                && let Ok(parsed) = b.parse::<u32>()
            {
                summary.behind = parsed;
            }
        } else if line.starts_with("1 ") {
            let mut parts = line.splitn(9, ' ');
            let _tag = parts.next();
            let xy = parts.next().unwrap_or("..");
            for _ in 0..6 {
                let _ = parts.next();
            }
            if let Some(path) = parts.next() {
                let xy_bytes = xy.as_bytes();
                if xy_bytes.first().copied().unwrap_or(b'.') != b'.' {
                    summary.staged.push(path.to_string());
                }
                if xy_bytes.get(1).copied().unwrap_or(b'.') != b'.' {
                    summary.modified.push(path.to_string());
                }
                summary.dirty_files = summary.dirty_files.saturating_add(1);
            }
        } else if line.starts_with("2 ") {
            let _orig_path = iter.next();
            let mut parts = line.splitn(10, ' ');
            let _tag = parts.next();
            let xy = parts.next().unwrap_or("..");
            for _ in 0..7 {
                let _ = parts.next();
            }
            if let Some(path) = parts.next() {
                let xy_bytes = xy.as_bytes();
                if xy_bytes.first().copied().unwrap_or(b'.') != b'.' {
                    summary.staged.push(path.to_string());
                }
                if xy_bytes.get(1).copied().unwrap_or(b'.') != b'.' {
                    summary.modified.push(path.to_string());
                }
                summary.dirty_files = summary.dirty_files.saturating_add(1);
            }
        } else if line.starts_with("u ") {
            let mut parts = line.splitn(11, ' ');
            for _ in 0..10 {
                let _ = parts.next();
            }
            if let Some(path) = parts.next() {
                summary.conflicts.push(path.to_string());
                summary.dirty_files = summary.dirty_files.saturating_add(1);
            }
        } else if let Some(path) = line.strip_prefix("? ") {
            summary.untracked.push(path.to_string());
            summary.dirty_files = summary.dirty_files.saturating_add(1);
        }
    }

    summary.is_clean = summary.dirty_files == 0;
    summary
}

pub fn scan_large_files(workspace: &Path, threshold_bytes: u64) -> CtfResult<Vec<(PathBuf, u64)>> {
    if !workspace.exists() {
        return Ok(Vec::new());
    }
    let mut large = Vec::new();
    let walker = WalkBuilder::new(workspace)
        .standard_filters(false)
        .git_ignore(false)
        .git_global(false)
        .git_exclude(false)
        .ignore(false)
        .hidden(false)
        .follow_links(false)
        .filter_entry(|entry| {
            let name = entry.file_name().to_string_lossy();
            !is_extracted_metadata_or_staging(name.as_ref())
                && !matches!(
                    name.as_ref(),
                    ".git"
                        | ".ctf-bot"
                        | ".agents"
                        | "__pycache__"
                        | ".venv"
                        | "venv"
                        | "node_modules"
                )
        })
        .build();

    for entry in walker.flatten() {
        let ft = match entry.file_type() {
            Some(ft) => ft,
            None => continue,
        };
        if !ft.is_file() || ft.is_symlink() {
            continue;
        }
        if let Ok(meta) = entry.metadata()
            && meta.len() >= threshold_bytes
        {
            large.push((entry.into_path(), meta.len()));
        }
    }
    large.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    Ok(large)
}

impl GitCliRunner {
    pub(super) async fn reject_staged_secrets(&self, repo: &Path, pathspec: Option<&str>) -> CtfResult<()> {
        let mut args = vec![
            "diff",
            "--cached",
            "--name-only",
            "-z",
            "--diff-filter=ACMR",
        ];
        if let Some(ps) = pathspec {
            args.push("--");
            args.push(ps);
        }
        let out = self
            .run_checked(repo, &args, DEFAULT_LOCAL_TIMEOUT)
            .await?;
        let mut offending: Vec<String> = Vec::new();
        for rec in out.stdout.split(|&b| b == 0) {
            if rec.is_empty() {
                continue;
            }
            let rel_posix = String::from_utf8_lossy(rec).into_owned();
            if is_forbidden_git_secret_path(&rel_posix) && !offending.contains(&rel_posix) {
                offending.push(rel_posix);
            }
        }

        let mut diff_args = vec![
            "-c",
            "core.quotePath=false",
            "diff",
            "--cached",
            "-U0",
            "--no-color",
            "--no-ext-diff",
        ];
        if let Some(ps) = pathspec {
            diff_args.push("--");
            diff_args.push(ps);
        }
        let diff_out = self
            .run_checked(repo, &diff_args, DEFAULT_LOCAL_TIMEOUT)
            .await?;
        let mut current_file = String::new();
        for line in String::from_utf8_lossy(&diff_out.stdout).lines() {
            if let Some(path) = line.strip_prefix("+++ b/") {
                current_file = path.trim_matches('"').to_owned();
            } else if line == "+++ /dev/null" {
                current_file.clear();
            } else if let Some(added) = line.strip_prefix('+')
                && !added.starts_with("++")
                && contains_high_confidence_secret(added)
                && !current_file.is_empty()
                && !offending.contains(&current_file)
            {
                offending.push(current_file.clone());
            }
        }

        if offending.is_empty() {
            return Ok(());
        }
        let refs: Vec<&str> = offending.iter().map(String::as_str).collect();
        let _ = self.unstage_paths(repo, &refs).await;

        let preview: Vec<&str> = offending.iter().take(5).map(String::as_str).collect();
        Err(CtfError::git(format!(
            "refusing to commit {} secret file(s): {} (set force=true to override)",
            offending.len(),
            preview.join(", ")
        )))
    }

    pub(super) fn ensure_default_gitignore(repo: &Path) -> CtfResult<()> {
        let ignore_path = repo.join(".gitignore");
        let Some(existing) =
            read_regular_utf8_nofollow(&ignore_path, MAX_GITIGNORE_BYTES, ".gitignore")?
        else {
            AtomicFile::write_atomic(&ignore_path, DEFAULT_GITIGNORE.as_bytes(), 0o644)?;
            return Ok(());
        };
        let existing_lines: HashSet<&str> = existing
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        let mut missing = Vec::new();
        for line in CRITICAL_SECRET_GITIGNORE_LINES {
            if !existing_lines.contains(line) {
                missing.push(line);
            }
        }
        if missing.is_empty() {
            return Ok(());
        }
        let mut updated = existing;
        if !updated.is_empty() && !updated.ends_with('\n') {
            updated.push('\n');
        }
        for line in missing {
            updated.push_str(line);
            updated.push('\n');
        }
        AtomicFile::write_atomic(&ignore_path, updated.as_bytes(), 0o644)
    }
}

pub(super) fn read_regular_utf8_nofollow(
    path: &Path,
    max_bytes: u64,
    label: &str,
) -> CtfResult<Option<String>> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            #[cfg(unix)]
            if err.raw_os_error() == Some(libc::ELOOP) {
                return Err(CtfError::validation(
                    "path",
                    format!("refusing symlink for {label}: {}", path.display()),
                ));
            }
            return Err(CtfError::io(
                format!("opening {label} {}", path.display()),
                err,
            ));
        }
    };
    let meta = file
        .metadata()
        .map_err(|err| CtfError::io(format!("stat {label} {}", path.display()), err))?;
    if !meta.is_file() || meta.len() > max_bytes {
        return Err(CtfError::validation(
            "path",
            format!("{label} is not a bounded regular file: {}", path.display()),
        ));
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| CtfError::io(format!("reading {label} {}", path.display()), err))?;
    if (buf.len() as u64) > max_bytes {
        return Err(CtfError::validation(
            "path",
            format!("{label} exceeds size limit ({max_bytes} bytes)"),
        ));
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| CtfError::validation("path", format!("{label} is not valid UTF-8")))
}

pub(super) fn ensure_git_info_excludes_locks(repo: &Path) {
    let git_dir = repo.join(".git");
    if !git_dir.is_dir() {
        return;
    }
    let info_dir = git_dir.join("info");
    if !info_dir.is_dir() {
        return;
    }
    let exclude_path = info_dir.join("exclude");
    let existing = match read_regular_utf8_nofollow(
        &exclude_path,
        MAX_GITIGNORE_BYTES,
        ".git/info/exclude",
    ) {
        Ok(Some(text)) => text,
        Ok(None) => String::new(),
        Err(_) => return,
    };
    if existing.lines().any(|l| l.trim() == "**/.ctf/locks/") {
        return;
    }
    let mut updated = existing;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str("**/.ctf/locks/\n");
    let _ = AtomicFile::write_atomic(&exclude_path, updated.as_bytes(), 0o644);
}

fn is_forbidden_git_secret_path(rel_posix: &str) -> bool {
    if is_stripped_secret_path(rel_posix) {
        return true;
    }
    rel_posix
        .split('/')
        .any(|seg| seg.eq_ignore_ascii_case(".agents") || seg.eq_ignore_ascii_case(".ctf-bot"))
}

pub(super) fn path_to_posix(path: &Path) -> String {
    path.components()
        .filter_map(|c| match c {
            std::path::Component::Normal(os) => Some(os.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}
