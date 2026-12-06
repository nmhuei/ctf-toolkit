use super::{
    ARCHIVE_DIR_NAME, JSON_AST_MAX_BYTES, UsageBreakdown, WorkspaceUsage, path_to_posix,
    read_bounded_utf8_file,
};
use chrono::DateTime;
use ctf_core::error::{CtfError, CtfResult};
use ctf_storage::db::WorkspaceDb;
use ignore::{ParallelVisitor, ParallelVisitorBuilder, WalkBuilder, WalkState};
use serde_json::Value;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

const TOP_LARGEST_LIMIT: usize = 10;
const SCAN_SKIP_DIRS: [&str; 3] = ["__pycache__", ".git", ".pytest_cache"];
pub(super) const CHALLENGE_MARKER_DIRS: [&str; 3] = ["challenge", "solver", "writeup"];

#[derive(Default)]
struct SharedScanState {
    total_bytes: u64,
    breakdown: UsageBreakdown,
    file_count: u64,
    top_files: BinaryHeap<Reverse<(u64, String)>>,
    challenge_dirs: HashSet<PathBuf>,
    seen_hardlinks: HashSet<(u64, u64)>,
}

struct UsageVisitorBuilder {
    ws_root: PathBuf,
    shared: Arc<Mutex<SharedScanState>>,
}

struct UsageVisitor {
    ws_root: PathBuf,
    shared: Arc<Mutex<SharedScanState>>,
    local_total: u64,
    local_breakdown: UsageBreakdown,
    local_files: u64,
    local_top: BinaryHeap<Reverse<(u64, String)>>,
    local_challenges: HashSet<PathBuf>,
}

impl<'s> ParallelVisitorBuilder<'s> for UsageVisitorBuilder {
    fn build(&mut self) -> Box<dyn ParallelVisitor + 's> {
        Box::new(UsageVisitor {
            ws_root: self.ws_root.clone(),
            shared: Arc::clone(&self.shared),
            local_total: 0,
            local_breakdown: UsageBreakdown::default(),
            local_files: 0,
            local_top: BinaryHeap::with_capacity(TOP_LARGEST_LIMIT.saturating_add(1)),
            local_challenges: HashSet::new(),
        })
    }
}

impl ParallelVisitor for UsageVisitor {
    fn visit(&mut self, entry: Result<ignore::DirEntry, ignore::Error>) -> WalkState {
        let Ok(dent) = entry else {
            return WalkState::Continue;
        };
        let Some(ft) = dent.file_type() else {
            return WalkState::Continue;
        };
        if ft.is_symlink() {
            return WalkState::Continue;
        }
        let path = dent.path();
        let Ok(rel) = path.strip_prefix(&self.ws_root) else {
            return WalkState::Continue;
        };

        if ft.is_dir() {
            let depth = rel.components().count();
            if depth >= 3
                && let Some(name) = dent.file_name().to_str()
                && CHALLENGE_MARKER_DIRS.contains(&name)
                && let Some(parent) = rel.parent()
            {
                self.local_challenges.insert(parent.to_path_buf());
            }
            return WalkState::Continue;
        }

        if !ft.is_file() {
            return WalkState::Continue;
        }

        let Ok(meta) = dent.metadata() else {
            return WalkState::Continue;
        };

        #[cfg(unix)]
        {
            if meta.nlink() > 1 {
                let key = (meta.dev(), meta.ino());
                if let Ok(mut guard) = self.shared.lock()
                    && !guard.seen_hardlinks.insert(key)
                {
                    return WalkState::Continue;
                }
            }
        }

        let size = meta.len();
        self.local_total = self.local_total.saturating_add(size);
        self.local_files = self.local_files.saturating_add(1);

        let bucket = classify_rel_path(rel);
        match bucket {
            UsageBucket::Attachments => {
                self.local_breakdown.attachments =
                    self.local_breakdown.attachments.saturating_add(size);
            }
            UsageBucket::Writeups => {
                self.local_breakdown.writeups = self.local_breakdown.writeups.saturating_add(size);
            }
            UsageBucket::Solvers => {
                self.local_breakdown.solvers = self.local_breakdown.solvers.saturating_add(size);
            }
            UsageBucket::Misc => {
                self.local_breakdown.misc = self.local_breakdown.misc.saturating_add(size);
            }
        }

        push_top_k(&mut self.local_top, size, path_to_posix(rel), TOP_LARGEST_LIMIT);
        WalkState::Continue
    }
}

impl Drop for UsageVisitor {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.shared.lock() {
            guard.total_bytes = guard.total_bytes.saturating_add(self.local_total);
            guard.file_count = guard.file_count.saturating_add(self.local_files);
            guard.breakdown.attachments = guard
                .breakdown
                .attachments
                .saturating_add(self.local_breakdown.attachments);
            guard.breakdown.writeups = guard
                .breakdown
                .writeups
                .saturating_add(self.local_breakdown.writeups);
            guard.breakdown.solvers = guard
                .breakdown
                .solvers
                .saturating_add(self.local_breakdown.solvers);
            guard.breakdown.misc = guard
                .breakdown
                .misc
                .saturating_add(self.local_breakdown.misc);
            for Reverse((sz, p)) in self.local_top.drain() {
                push_top_k(&mut guard.top_files, sz, p, TOP_LARGEST_LIMIT);
            }
            guard.challenge_dirs.extend(self.local_challenges.drain());
        }
    }
}

fn push_top_k(heap: &mut BinaryHeap<Reverse<(u64, String)>>, size: u64, rel: String, k: usize) {
    if k == 0 {
        return;
    }
    if heap.len() < k {
        heap.push(Reverse((size, rel)));
    } else if let Some(Reverse((min_size, _))) = heap.peek()
        && size > *min_size
    {
        heap.pop();
        heap.push(Reverse((size, rel)));
    }
}

#[derive(Clone, Copy)]
enum UsageBucket {
    Attachments,
    Writeups,
    Solvers,
    Misc,
}

fn classify_rel_path(rel: &Path) -> UsageBucket {
    for comp in rel.components() {
        if let Component::Normal(seg) = comp {
            match seg.to_str() {
                Some("challenge") => return UsageBucket::Attachments,
                Some("writeup") => return UsageBucket::Writeups,
                Some("solver") => return UsageBucket::Solvers,
                _ => {}
            }
        }
    }
    UsageBucket::Misc
}

pub fn scan_workspace_usage(ws_path: &Path) -> CtfResult<WorkspaceUsage> {
    let meta = fs::symlink_metadata(ws_path)
        .map_err(|err| CtfError::io(format!("stat {}", ws_path.display()), err))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(CtfError::validation(
            "workspace",
            format!("workspace is not a regular directory: {}", ws_path.display()),
        ));
    }
    let ws = fs::canonicalize(ws_path).unwrap_or_else(|_| ws_path.to_path_buf());
    let shared = Arc::new(Mutex::new(SharedScanState::default()));

    let mut builder = UsageVisitorBuilder {
        ws_root: ws.clone(),
        shared: Arc::clone(&shared),
    };

    WalkBuilder::new(&ws)
        .standard_filters(false)
        .git_ignore(false)
        .git_global(false)
        .git_exclude(false)
        .ignore(false)
        .hidden(false)
        .follow_links(false)
        .filter_entry(|entry| {
            let name = entry.file_name().to_string_lossy();
            !SCAN_SKIP_DIRS.contains(&name.as_ref())
        })
        .build_parallel()
        .visit(&mut builder);

    let state = shared
        .lock()
        .map_err(|_| CtfError::internal("usage scanner mutex poisoned"))?;

    let mut largest: Vec<(String, u64)> = state
        .top_files
        .iter()
        .map(|Reverse((sz, p))| (p.clone(), *sz))
        .collect();
    largest.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let name = ws
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| ws.display().to_string());

    Ok(WorkspaceUsage {
        name,
        path: ws.clone(),
        total_bytes: state.total_bytes,
        breakdown: state.breakdown.clone(),
        largest_files: largest,
        challenge_count: state.challenge_dirs.len(),
        file_count: state.file_count,
        ended_unix: read_workspace_ended_unix(&ws),
    })
}

pub fn scan_usage(base_dir: &Path) -> CtfResult<Vec<WorkspaceUsage>> {
    if !base_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut entries: Vec<PathBuf> = Vec::new();
    let rd = fs::read_dir(base_dir)
        .map_err(|err| CtfError::io(format!("reading {}", base_dir.display()), err))?;
    for entry in rd.flatten() {
        let fname = entry.file_name();
        let name = fname.to_string_lossy();
        if name == ARCHIVE_DIR_NAME || name.starts_with('.') {
            continue;
        }
        let path = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&path)
            && meta.is_dir()
            && !meta.file_type().is_symlink()
        {
            entries.push(path);
        }
    }
    entries.sort();

    let mut usages = Vec::with_capacity(entries.len());
    for ws in entries {
        if let Ok(usage) = scan_workspace_usage(&ws) {
            usages.push(usage);
        }
    }
    Ok(usages)
}

fn read_workspace_ended_unix(ws: &Path) -> Option<i64> {
    let db_path = ws.join(".ctf").join("workspace.db");
    if db_path.is_file()
        && let Ok(db) = WorkspaceDb::open_read_only(&db_path)
        && let Ok(Some(val)) = db.get_meta("event_end_utc")
        && let Ok(ts) = parse_epoch_or_iso(&val)
    {
        return Some(ts);
    }

    let challenges_json = ws.join("challenges.json");
    if let Some(raw) = read_bounded_utf8_file(&challenges_json, JSON_AST_MAX_BYTES)
        && let Ok(val) = serde_json::from_str::<Value>(&raw)
        && let Some(end_val) = val
            .get("ctf_info")
            .and_then(|c| c.get("event_window"))
            .and_then(|w| w.get("end"))
    {
        if let Some(n) = end_val.as_i64() {
            return normalize_epoch_secs(n);
        }
        if let Some(s) = end_val.as_str() {
            return parse_epoch_or_iso(s).ok();
        }
    }
    None
}

fn normalize_epoch_secs(raw: i64) -> Option<i64> {
    if raw <= 0 {
        return None;
    }
    let secs = if raw > 10_000_000_000 {
        raw / 1000
    } else {
        raw
    };
    if secs < 946_684_800 {
        return None;
    }
    Some(secs)
}

fn parse_epoch_or_iso(raw: &str) -> Result<i64, ()> {
    let trimmed = raw.trim();
    if let Ok(n) = trimmed.parse::<i64>() {
        return normalize_epoch_secs(n).ok_or(());
    }
    DateTime::parse_from_rfc3339(trimmed)
        .map(|dt| dt.timestamp())
        .map_err(|_| ())
}
