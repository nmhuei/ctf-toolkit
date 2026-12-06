use crate::bot::{
    StopPidResult,
    helpers::collect_literal_urls,
    read_pid_file, stop_verified_worker_pid,
    stop::{collect_worker_pid_candidates, worker_binary_allowlist_for_workspace},
};
use chrono::Utc;
use ctf_bot::bus::BusMessageKind;
use ctf_bot::models::{BotConfig, BotWorkspaceLayout, sanitize_path_segment};
use ctf_bot::orchestrator::{
    BotStateSnapshot, ChallengeBotState, ChallengeWorkItem, TARGET_ENDPOINT_HASH_ENV_KEY,
    extract_target_env, has_authoritative_live_target,
};
use ctf_bot::stages::is_pure_math_or_artifact_verifier;
use ctf_core::binary_cache::{BinaryAnalysisCacheEntry, BinaryCacheMergeOutcome};
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::{Challenge, ChallengeId, TriageReport};
use ctf_core::sanitize::{
    extract_flag_format, sanitize_worker_key, scrub_json_value, scrub_sensitive_text,
    validate_contained_rel_path,
};
use ctf_download::extract_archive::{EXTRACT_STAGING_PREFIX, EXTRACTED_MARKER_FILE};
use ctf_ops::live::hoard::HoardService;
use ctf_solver::escalate::{StagePlan, StageWitnessRecord};
use ctf_solver::mcp::{
    BotBusEvent, BotBusState, BotVetoNotice, BusCursor, BusFileLock, BusHints, LiveVerifyRequest,
    LiveVerifyResponse, McpBackend, ProposeTechniqueParams, ResolvedSolverFile, RespondVetoParams,
    ScoutVerdictResult, SubmitScoutVerdictParams, TechniqueProposalResult, VetoResponseResult,
    append_bus_lines_under_lock, read_bounded_utf8_lossy_line,
};
use ctf_solver::prompt::{DisprovedHypothesis, DisprovedKind, SharedFinding};
use ctf_solver::scheduler::{CancelReason, SchedulerSnapshot, TriageScoreInputs};
use ctf_solver::verifier::{
    MAX_SOLVER_FILE_BYTES, VerificationMode, VerificationVerdict, VerifierDiagnosis,
    VerifierDiagnosisKind, VerifierGate, VerifierGateConfig, is_generic_flag_regex,
};
use ctf_storage::analysis_cache::AnalysisCacheStore;
use ctf_storage::atomic::{
    AtomicFile, MODE_DIR_PRIVATE, MODE_PRIVATE, SyncPolicy, ensure_dir_mode,
};
use ctf_storage::db::{NewSolverFinding, NewSolverHypothesis, WorkspaceDb, stage_slot_scope};
use regex::Regex;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::SystemTime;

const MAX_BUS_LINE_BYTES: usize = 256 * 1024;
const MAX_BUS_TOTAL_LINES: usize = 50_000;
const MAX_BUS_TOTAL_BYTES: usize = 32 * 1024 * 1024;
const MAX_STAGE_PLAN_DISK_BYTES: u64 = 2 * 1024 * 1024;
const MAX_WITNESS_EXPORTS_PREVIEW_CHARS: usize = 400;
const MAX_BINARY_DISCOVERY_DEPTH: usize = 4;
const MAX_BINARY_DISCOVERY_FILES: usize = 256;
const DEFAULT_ISOLATED_LIVE_VERIFY_TIMEOUT_SECS: u64 = 30;
const DEFAULT_FULL_LIVE_VERIFY_TIMEOUT_SECS: u64 = 60;
const MAX_LIVE_VERIFY_TIMEOUT_SECS: u64 = 180;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceLiveVerifyRequest {
    pub challenge_id: ChallengeId,
    pub solver_path: PathBuf,
    pub challenge_dir: PathBuf,
    pub mode: String,
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceLiveVerifyResponse {
    pub passed: bool,
    pub mode: String,
    pub flag_detected: bool,
    pub diagnosis: Option<VerifierDiagnosis>,
    pub summary: String,
}

struct StageWitnessEnvelopeMeta {
    instance_epoch_hash: Option<String>,
    instance_bound: bool,
    exports_preview: Option<String>,
    harness_relpath: Option<String>,
}

fn extract_witness_exports_preview(record: &StageWitnessRecord) -> Option<String> {
    if let Some(explicit) = record
        .metrics
        .get("exports_preview")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        return Some(explicit.to_owned());
    }
    let from_observed = record
        .metrics
        .get("observed_json")
        .or_else(|| record.metrics.get("observed_json_truncated"))
        .and_then(|raw| {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return None;
            }
            if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
                let target = parsed
                    .get("exports")
                    .filter(|v| !v.is_null())
                    .or_else(|| parsed.get("candidate").filter(|v| !v.is_null()))
                    .unwrap_or(&parsed);
                serde_json::to_string(target).ok()
            } else {
                Some(trimmed.to_owned())
            }
        });
    let from_witness = {
        let target = record
            .witness
            .get("exports")
            .filter(|v| !v.is_null())
            .unwrap_or(&record.witness);
        let non_empty = match target {
            Value::Null => false,
            Value::Object(m) => !m.is_empty(),
            Value::Array(a) => !a.is_empty(),
            Value::String(s) => !s.trim().is_empty(),
            _ => true,
        };
        non_empty
            .then(|| serde_json::to_string(target).ok())
            .flatten()
    };
    let raw_preview = from_observed.or(from_witness).or_else(|| {
        record
            .exec_receipt
            .as_ref()
            .and_then(|er| er.observed_summary.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    })?;
    let scrubbed = scrub_sensitive_text(&raw_preview, None, None);
    let compact = scrubbed.split_whitespace().collect::<Vec<_>>().join(" ");
    if compact.is_empty() {
        return None;
    }
    if compact.chars().count() <= MAX_WITNESS_EXPORTS_PREVIEW_CHARS {
        Some(compact)
    } else {
        let mut capped: String = compact
            .chars()
            .take(MAX_WITNESS_EXPORTS_PREVIEW_CHARS.saturating_sub(3))
            .collect();
        capped.push_str("...");
        Some(capped)
    }
}

pub(crate) fn hypothesis_status_for_kind(kind: DisprovedKind) -> &'static str {
    match kind {
        DisprovedKind::TriedMiss => "tried_miss",
        DisprovedKind::DisprovedConditional | DisprovedKind::DisprovedMathematical => "disproved",
    }
}

pub(crate) fn parse_hypothesis_kind(status: &str, detail_json: &str) -> Option<DisprovedKind> {
    if let Ok(val) = serde_json::from_str::<Value>(detail_json)
        && let Some(raw_kind) = val.get("kind").and_then(Value::as_str)
        && let Some(kind) = DisprovedKind::parse_str(raw_kind)
    {
        return Some(kind);
    }
    match status.trim().to_ascii_lowercase().as_str() {
        "tried_miss" | "tried-miss" => Some(DisprovedKind::TriedMiss),
        "disproved" => Some(DisprovedKind::DisprovedConditional),
        _ => None,
    }
}

fn has_binary_magic(path: &Path) -> bool {
    let Ok(Some(mut file)) = open_regular_nofollow(path, "binary candidate") else {
        return false;
    };
    let Ok(meta) = file.metadata() else {
        return false;
    };
    if meta.len() < 4 {
        return false;
    }
    let mut magic = [0u8; 4];
    if file.read_exact(&mut magic).is_err() {
        return false;
    }
    if magic == *b"\x7fELF"
        || magic == *b"\x00asm"
        || magic == [0xfe, 0xed, 0xfa, 0xce]
        || magic == [0xfe, 0xed, 0xfa, 0xcf]
        || magic == [0xce, 0xfa, 0xed, 0xfe]
        || magic == [0xcf, 0xfa, 0xed, 0xfe]
        || magic == [0xca, 0xfe, 0xba, 0xbe]
    {
        return true;
    }
    if magic.get(..2) == Some(b"MZ".as_slice()) && meta.len() >= 64 {
        return true;
    }
    false
}

fn is_shared_library_name(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    low.ends_with(".so")
        || low.contains(".so.")
        || low.ends_with(".dll")
        || low.ends_with(".dylib")
        || low.starts_with("ld-linux")
        || low.starts_with("ld-")
        || low.starts_with("libc.")
}

fn discover_primary_binary_in_dir(root: &Path) -> Option<(PathBuf, String)> {
    if !root.is_dir() {
        return None;
    }
    let scan_root = {
        let files_sub = root.join("files");
        if std::fs::symlink_metadata(&files_sub)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
        {
            files_sub
        } else {
            root.to_path_buf()
        }
    };
    let mut candidates: Vec<(bool, String, PathBuf, String)> = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(scan_root, 0)];
    let mut visited = 0usize;

    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_BINARY_DISCOVERY_DEPTH || visited >= MAX_BINARY_DISCOVERY_FILES {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry_res in entries {
            if visited >= MAX_BINARY_DISCOVERY_FILES {
                break;
            }
            let Ok(entry) = entry_res else {
                continue;
            };
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let fname = entry.file_name().to_string_lossy().into_owned();
            if fname == EXTRACTED_MARKER_FILE || fname.starts_with(EXTRACT_STAGING_PREFIX) {
                continue;
            }
            if meta.is_dir() {
                if matches!(
                    fname.as_str(),
                    "solver" | "writeup" | ".ctf" | ".ctf-bot" | ".git" | "__pycache__"
                ) {
                    continue;
                }
                stack.push((path, depth.saturating_add(1)));
            } else if meta.is_file() {
                visited = visited.saturating_add(1);
                if matches!(
                    fname.as_str(),
                    "flag.txt" | "metadata.json" | "triage.json" | "workspace.db"
                ) {
                    continue;
                }
                if has_binary_magic(&path) {
                    let rel_key = path
                        .strip_prefix(root)
                        .map(|p| p.to_string_lossy().replace('\\', "/"))
                        .unwrap_or_else(|_| fname.clone());
                    candidates.push((is_shared_library_name(&fname), rel_key, path, fname));
                }
            }
        }
    }

    candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    candidates.into_iter().next().map(|(_, _, path, name)| (path, name))
}

#[derive(Debug, Default)]
struct BusCacheEntry {
    ino: u64,
    len: u64,
    mtime: Option<SystemTime>,
    cursor: BusCursor,
    line_count: usize,
    state: BotBusState,
}

fn file_meta_sig(meta: &std::fs::Metadata) -> (u64, u64, Option<SystemTime>) {
    #[cfg(unix)]
    let ino = {
        use std::os::unix::fs::MetadataExt;
        meta.ino()
    };
    #[cfg(not(unix))]
    let ino = 0u64;
    (ino, meta.len(), meta.modified().ok())
}

fn open_regular_nofollow(path: &Path, label: &str) -> CtfResult<Option<File>> {
    let mut opts = OpenOptions::new();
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
                    format!("{label} {} is a symlink", path.display()),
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
        .map_err(|e| CtfError::io(format!("stat {label} {}", path.display()), e))?;
    if !meta.is_file() {
        return Err(CtfError::validation(
            "path",
            format!("{label} {} is not a regular file", path.display()),
        ));
    }
    Ok(Some(file))
}

fn sync_bus_entry_unlocked(path: &Path, entry: &mut BusCacheEntry) -> CtfResult<()> {
    let Some(mut file) = open_regular_nofollow(path, "bus file")? else {
        *entry = BusCacheEntry::default();
        return Ok(());
    };
    let meta = file
        .metadata()
        .map_err(|e| CtfError::io(format!("stat bus file {}", path.display()), e))?;
    let (ino, len, mtime) = file_meta_sig(&meta);

    if entry.ino == ino
        && entry.len == len
        && entry.mtime == mtime
        && entry.cursor.offset == len
        && (len == 0 || entry.cursor.inode == ino)
    {
        return Ok(());
    }

    let inode_changed = ino != 0 && entry.cursor.inode != 0 && entry.cursor.inode != ino;
    let truncated_or_compacted = len < entry.cursor.offset;
    let uninitialized = entry.cursor.offset == 0 && entry.line_count == 0;
    if inode_changed || truncated_or_compacted || uninitialized {
        entry.state = BotBusState::default();
        entry.cursor = BusCursor {
            inode: ino,
            offset: 0,
        };
        entry.line_count = 0;
    }

    if entry.cursor.offset > 0 {
        file.seek(SeekFrom::Start(entry.cursor.offset))
            .map_err(|e| CtfError::io(format!("seeking bus file {}", path.display()), e))?;
    }

    let mut reader = BufReader::new(file);
    let mut lines_read = 0usize;
    let mut bytes_read = 0usize;

    loop {
        if lines_read >= MAX_BUS_TOTAL_LINES || bytes_read >= MAX_BUS_TOTAL_BYTES {
            break;
        }
        let Some((line, truncated)) =
            read_bounded_utf8_lossy_line(&mut reader, MAX_BUS_LINE_BYTES)
                .map_err(|e| CtfError::io(format!("reading bus file {}", path.display()), e))?
        else {
            break;
        };
        lines_read = lines_read.saturating_add(1);
        bytes_read = bytes_read.saturating_add(line.len().saturating_add(1));
        if truncated {
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(event) = serde_json::from_str::<BotBusEvent>(trimmed) {
            entry.state.apply_event(event);
            entry.line_count = entry.line_count.saturating_add(1);
        }
    }

    if let Ok(pos) = reader.stream_position() {
        entry.cursor.offset = pos;
    }
    entry.cursor.inode = ino;
    entry.ino = ino;
    entry.len = len;
    entry.mtime = mtime;
    Ok(())
}

fn scrub_bus_event(event: &BotBusEvent) -> BotBusEvent {
    let mut clean = event.clone();
    clean.actor = scrub_sensitive_text(&clean.actor, None, None);
    scrub_json_value(&mut clean.payload, None, None);
    clean
}

fn scrub_and_serialize_events(
    events: &[BotBusEvent],
) -> CtfResult<(Vec<BotBusEvent>, Vec<String>)> {
    let mut scrubbed_events = Vec::with_capacity(events.len());
    let mut lines = Vec::with_capacity(events.len());
    for ev in events {
        let scrubbed = scrub_bus_event(ev);
        let line = serde_json::to_string(&scrubbed)
            .map_err(|e| CtfError::internal(format!("serializing bus event: {e}")))?;
        scrubbed_events.push(scrubbed);
        lines.push(line);
    }
    Ok((scrubbed_events, lines))
}

fn encode_scrubbed_json<T: serde::Serialize>(value: &T, label: &str) -> CtfResult<String> {
    let mut json_val = serde_json::to_value(value)
        .map_err(|e| CtfError::storage(format!("encoding {label}: {e}")))?;
    scrub_json_value(&mut json_val, None, None);
    serde_json::to_string(&json_val)
        .map_err(|e| CtfError::storage(format!("serializing {label}: {e}")))
}

fn bus_message_kind_str(kind: BusMessageKind) -> &'static str {
    match kind {
        BusMessageKind::StagePlanned => "stage_planned",
        BusMessageKind::StageWitnessVerified => "stage_witness_verified",
        BusMessageKind::VerifiedFact => "verified_fact",
        BusMessageKind::DeadEnd => "dead_end",
        _ => "orchestrator_note",
    }
}

fn validate_solver_rel_path(rel_path: &Path, slot_index: Option<usize>) -> CtfResult<()> {
    if rel_path.as_os_str().is_empty() {
        return Err(CtfError::validation(
            "solver_path",
            "solver_path must not be empty",
        ));
    }
    if rel_path.is_absolute() {
        return Err(CtfError::validation(
            "solver_path",
            format!("solver_path '{}' must be relative", rel_path.display()),
        ));
    }
    let mut first_normal: Option<String> = None;
    let mut normal_count = 0usize;
    for comp in rel_path.components() {
        match comp {
            Component::Normal(part) => {
                let s = part.to_string_lossy();
                if s.contains('\0') {
                    return Err(CtfError::validation(
                        "solver_path",
                        "solver_path contains NUL byte",
                    ));
                }
                if s.starts_with('.') {
                    return Err(CtfError::validation(
                        "solver_path",
                        format!("dot-segment '{}' is forbidden in solver_path", s),
                    ));
                }
                if first_normal.is_none() {
                    first_normal = Some(s.into_owned());
                }
                normal_count = normal_count.saturating_add(1);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(CtfError::validation(
                    "solver_path",
                    format!("solver_path '{}' escapes containment root", rel_path.display()),
                ));
            }
        }
    }
    if normal_count == 0 {
        return Err(CtfError::validation(
            "solver_path",
            "solver_path must reference a file inside the worker directory",
        ));
    }
    if slot_index.is_some()
        && let Some(ref first) = first_normal
        && let Some(rest) = first.strip_prefix("slot_")
        && !rest.is_empty()
        && rest.chars().all(|c| c.is_ascii_digit())
    {
        return Err(CtfError::validation(
            "solver_path",
            format!(
                "cross-slot solver_path '{}' is forbidden inside a slotted worker session",
                rel_path.display()
            ),
        ));
    }
    Ok(())
}

fn extract_literal_prefix_from_regex(pat: &str) -> Option<String> {
    let raw = pat.trim();
    if raw.is_empty() || is_generic_flag_regex(Some(raw)) {
        return None;
    }
    let mut s = raw;
    while let Some(rest) = s.strip_prefix("(?") {
        let close = rest.find(')')?;
        s = rest.get(close.saturating_add(1)..)?;
    }
    for anchor in ["^", r"\A", r"\b"] {
        if let Some(rest) = s.strip_prefix(anchor) {
            s = rest;
        }
    }
    let brace_pos = s.find(r"\{").or_else(|| s.find('{'))?;
    let head = s.get(..brace_pos)?.trim();
    if (2..=32).contains(&head.len())
        && head
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        Some(head.to_ascii_lowercase())
    } else {
        None
    }
}

fn collect_wrapper_prefixes_from_text(text: &str, out: &mut HashSet<String>) {
    static PREFIX_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if let Some(re) = PREFIX_RE
        .get_or_init(|| Regex::new(r"\b([A-Za-z][A-Za-z0-9_-]{1,31})\{").ok())
        .as_ref()
    {
        for caps in re.captures_iter(text) {
            if let Some(m) = caps.get(1) {
                let lower = m.as_str().to_ascii_lowercase();
                if lower.len() >= 2 {
                    out.insert(lower);
                }
            }
        }
    }
}

fn read_bounded_utf8_file_nofollow(path: &Path, max_bytes: u64) -> CtfResult<Option<String>> {
    let Some(file) = open_regular_nofollow(path, "solver file")? else {
        return Ok(None);
    };
    let meta = file
        .metadata()
        .map_err(|e| CtfError::io(format!("stat solver file {}", path.display()), e))?;
    if meta.len() > max_bytes {
        return Err(CtfError::validation(
            "solver_path",
            format!(
                "solver file {} exceeds maximum size of {} bytes",
                path.display(),
                max_bytes
            ),
        ));
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| CtfError::io(format!("reading solver file {}", path.display()), e))?;
    if (buf.len() as u64) > max_bytes {
        return Err(CtfError::validation(
            "solver_path",
            format!("solver file {} exceeds size limit", path.display()),
        ));
    }
    let text = String::from_utf8(buf).map_err(|_| {
        CtfError::validation(
            "solver_path",
            format!("solver file {} is not valid UTF-8", path.display()),
        )
    })?;
    Ok(Some(text))
}

pub struct WorkspaceMcpBackend {
    workspace_dir: PathBuf,
    db: Mutex<Option<WorkspaceDb>>,
    cancelled: Mutex<HashMap<String, CancelReason>>,
    bus_cache: Mutex<HashMap<PathBuf, BusCacheEntry>>,
}

impl WorkspaceMcpBackend {
    pub fn open(workspace_dir: &Path) -> CtfResult<Self> {
        Ok(Self {
            workspace_dir: workspace_dir.to_path_buf(),
            db: Mutex::new(None),
            cancelled: Mutex::new(HashMap::new()),
            bus_cache: Mutex::new(HashMap::new()),
        })
    }

    fn with_db<T>(&self, op: impl FnOnce(&WorkspaceDb) -> CtfResult<T>) -> CtfResult<T> {
        let mut guard = self.db.lock().unwrap_or_else(|p| p.into_inner());
        if guard.is_none() {
            let opened = WorkspaceDb::open(&self.workspace_dir)?;
            let _ = opened
                .connection()
                .execute_batch("PRAGMA cache_size = -1024; PRAGMA mmap_size = 0;");
            *guard = Some(opened);
        }
        let Some(db) = guard.as_ref() else {
            return Err(CtfError::storage("failed to initialize workspace db handle"));
        };
        op(db)
    }

    fn bus_path_for(&self, challenge_id: &ChallengeId) -> CtfResult<PathBuf> {
        let sanitized = sanitize_worker_key(challenge_id.as_str());
        let workers_root = self.workspace_dir.join(".ctf-bot").join("workers");
        let rel = PathBuf::from(sanitized).join("bus.jsonl");
        validate_contained_rel_path(&workers_root, &rel)
    }

    fn with_bus_state_read<T>(
        &self,
        challenge_id: &ChallengeId,
        op: impl FnOnce(&BotBusState) -> T,
    ) -> CtfResult<T> {
        let path = self.bus_path_for(challenge_id)?;
        let meta_opt = match std::fs::symlink_metadata(&path) {
            Ok(m) => {
                if m.file_type().is_symlink() || !m.is_file() {
                    return Err(CtfError::validation(
                        "bus_path",
                        format!("bus file {} is not a regular file", path.display()),
                    ));
                }
                Some(m)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => {
                return Err(CtfError::io(
                    format!("stating bus file {}", path.display()),
                    err,
                ));
            }
        };

        let mut cache = self.bus_cache.lock().unwrap_or_else(|p| p.into_inner());
        let Some(meta) = meta_opt else {
            cache.remove(&path);
            return Ok(op(&BotBusState::default()));
        };

        let (ino, len, mtime) = file_meta_sig(&meta);
        if let Some(entry) = cache.get(&path)
            && entry.ino == ino
            && entry.len == len
            && entry.mtime == mtime
            && entry.cursor.offset == len
            && (len == 0 || entry.cursor.inode == ino)
        {
            return Ok(op(&entry.state));
        }

        let _file_lock = if path.parent().is_some_and(Path::is_dir) {
            Some(BusFileLock::lock_shared(&path)?)
        } else {
            None
        };
        let entry = cache.entry(path.clone()).or_default();
        sync_bus_entry_unlocked(&path, entry)?;
        Ok(op(&entry.state))
    }

    fn mutate_bus<T>(
        &self,
        challenge_id: &ChallengeId,
        op: impl FnOnce(&mut BotBusState) -> CtfResult<(T, Vec<BotBusEvent>)>,
    ) -> CtfResult<T> {
        let path = self.bus_path_for(challenge_id)?;
        let mut cache = self.bus_cache.lock().unwrap_or_else(|p| p.into_inner());
        let file_lock = BusFileLock::lock_exclusive(&path)?;
        let entry = cache.entry(path.clone()).or_default();
        sync_bus_entry_unlocked(&path, entry)?;
        let mut staged = entry.state.clone();
        let (out, emitted) = op(&mut staged)?;
        if !emitted.is_empty() {
            let (scrubbed_events, lines) = scrub_and_serialize_events(&emitted)?;
            append_bus_lines_under_lock(&path, &file_lock, &lines, None, Some(entry.len))?;
            for ev in scrubbed_events {
                entry.state.apply_event(ev);
            }
            if let Ok(meta) = std::fs::symlink_metadata(&path)
                && meta.is_file()
            {
                let (new_ino, new_len, new_mtime) = file_meta_sig(&meta);
                if new_ino != entry.ino || new_len < entry.len {
                    sync_bus_entry_unlocked(&path, entry)?;
                } else {
                    entry.ino = new_ino;
                    entry.len = new_len;
                    entry.mtime = new_mtime;
                    entry.cursor.inode = new_ino;
                    entry.cursor.offset = new_len;
                    entry.line_count = entry.line_count.saturating_add(lines.len());
                }
            }
        }
        Ok(out)
    }

    fn mirror_bus_event(&self, challenge_id: &ChallengeId, kind: &str, payload: Value) {
        let _ = self.mutate_bus(challenge_id, |state| {
            let seq = state.last_seq.saturating_add(1);
            let event = BotBusEvent {
                seq,
                timestamp_unix: Utc::now().timestamp(),
                challenge_id: challenge_id.clone(),
                epoch: state.current_epoch,
                actor: String::from("mcp"),
                kind: kind.to_owned(),
                payload,
            };
            Ok(((), vec![event]))
        });
    }

    fn read_instance_epoch_from_ledger_file(path: &Path) -> Option<String> {
        let raw = read_bounded_utf8_file_nofollow(path, MAX_STAGE_PLAN_DISK_BYTES)
            .ok()
            .flatten()?;
        let val: Value = serde_json::from_str(&raw).ok()?;
        val.get("instance_epoch_hash")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    }

    fn read_stage_ledger_instance_epoch_hash(
        &self,
        challenge_id: &ChallengeId,
        slot_index: Option<usize>,
    ) -> Option<String> {
        let workers_root = self.workspace_dir.join(".ctf-bot").join("workers");
        let sanitized = sanitize_worker_key(challenge_id.as_str());
        let worker_dir = validate_contained_rel_path(&workers_root, Path::new(&sanitized)).ok()?;

        if let Some(slot) = slot_index {
            let slot_rel = format!("slot_{slot}");
            if let Ok(slot_dir) = validate_contained_rel_path(&worker_dir, Path::new(&slot_rel))
                && let Ok(ledger_path) =
                    validate_contained_rel_path(&slot_dir, Path::new("stage_ledger.json"))
                && let Some(hash) = Self::read_instance_epoch_from_ledger_file(&ledger_path)
            {
                return Some(hash);
            }
        }
        if let Ok(ledger_path) =
            validate_contained_rel_path(&worker_dir, Path::new("stage_ledger.json"))
            && let Some(hash) = Self::read_instance_epoch_from_ledger_file(&ledger_path)
        {
            return Some(hash);
        }
        if slot_index != Some(0)
            && let Ok(slot0_dir) = validate_contained_rel_path(&worker_dir, Path::new("slot_0"))
            && let Ok(ledger_path) =
                validate_contained_rel_path(&slot0_dir, Path::new("stage_ledger.json"))
            && let Some(hash) = Self::read_instance_epoch_from_ledger_file(&ledger_path)
        {
            return Some(hash);
        }
        None
    }

    fn compute_challenge_instance_epoch_hash(&self, challenge_id: &ChallengeId) -> Option<String> {
        let ch = self.get_challenge(challenge_id)?;
        let literal_urls = collect_literal_urls(&ch);
        let work_item = ChallengeWorkItem {
            challenge: ch,
            challenge_dir: self.workspace_dir.clone(),
            triage: None,
            literal_files: Vec::new(),
            literal_urls,
            shared_findings: Vec::new(),
            disproved_hypotheses: Vec::new(),
            playbook_md: None,
            flag_format: None,
            flag_regex: None,
            solver_relpath: String::from("solve.py"),
            score_inputs: TriageScoreInputs::default(),
            mcp_token: String::new(),
            mcp_secret: None,
            initial_stage_plan: None,
            initial_stage_witnesses: Vec::new(),
        };
        let env = extract_target_env(&work_item);
        env.get(TARGET_ENDPOINT_HASH_ENV_KEY)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    }

    fn resolve_stage_witness_meta(
        &self,
        challenge_id: &ChallengeId,
        slot_index: Option<usize>,
        record: &StageWitnessRecord,
    ) -> StageWitnessEnvelopeMeta {
        let instance_bound = !is_pure_math_or_artifact_verifier(record.kind)
            || record
                .metrics
                .get("instance_bound")
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
        let instance_epoch_hash = record
            .metrics
            .get("instance_epoch_hash")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                record
                    .witness
                    .get("instance_epoch_hash")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
            })
            .or_else(|| {
                std::env::var(TARGET_ENDPOINT_HASH_ENV_KEY)
                    .ok()
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
            })
            .or_else(|| self.read_stage_ledger_instance_epoch_hash(challenge_id, slot_index))
            .or_else(|| self.compute_challenge_instance_epoch_hash(challenge_id));
        let exports_preview = extract_witness_exports_preview(record);
        let harness_relpath = record
            .metrics
            .get("harness_relpath")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                record
                    .exec_receipt
                    .as_ref()
                    .map(|er| er.harness_relpath.trim().to_owned())
                    .filter(|s| !s.is_empty())
            })
            .or_else(|| {
                record
                    .witness
                    .get("harness_relpath")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
            })
            .or_else(|| {
                let plan = self
                    .get_stage_plan_for_slot(challenge_id, slot_index)
                    .ok()
                    .flatten()?;
                let stage = plan.stages.iter().find(|s| s.stage_id == record.stage_id)?;
                stage
                    .task
                    .spec
                    .get("harness_relpath")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        stage
                            .exec_witness
                            .as_ref()
                            .and_then(|ew| ew.harness_relpath.as_deref())
                            .map(|s| s.trim().to_owned())
                            .filter(|s| !s.is_empty())
                    })
            });
        StageWitnessEnvelopeMeta {
            instance_epoch_hash,
            instance_bound,
            exports_preview,
            harness_relpath,
        }
    }

    fn persist_slot_stage_witness_file(
        &self,
        challenge_id: &ChallengeId,
        slot_index: usize,
        record: &StageWitnessRecord,
        meta: &StageWitnessEnvelopeMeta,
    ) -> CtfResult<String> {
        let workers_root = self.workspace_dir.join(".ctf-bot").join("workers");
        let sanitized_key = sanitize_worker_key(challenge_id.as_str());
        let safe_id = sanitize_path_segment(&record.stage_id, "stage");
        let witness_relpath = format!("stages/{safe_id}/witness.json");
        let rel = PathBuf::from(&sanitized_key)
            .join(format!("slot_{slot_index}"))
            .join("stages")
            .join(&safe_id)
            .join("witness.json");
        let witness_path = validate_contained_rel_path(&workers_root, &rel)?;
        if let Some(parent) = witness_path.parent() {
            ensure_dir_mode(parent, MODE_DIR_PRIVATE)?;
        }
        let spec_blake3 = record
            .metrics
            .get("spec_blake3")
            .cloned()
            .unwrap_or_default();
        let summary = format!(
            "{} [{}] ({} checks): {}",
            record.stage_id,
            record.kind.as_str(),
            record.checked_constraints,
            record.reason
        );
        let mut disk_payload = json!({
            "stage_id": record.stage_id,
            "plan_id": record.plan_id,
            "task_id": record.task_id,
            "verifier_kind": record.kind,
            "spec_blake3": spec_blake3,
            "candidate_blake3": record.witness_blake3,
            "witness_blake3": record.witness_blake3,
            "checked_constraints": record.checked_constraints,
            "verdict_reason": record.reason,
            "metrics": record.metrics,
            "witness_relpath": witness_relpath,
            "summary": summary,
            "verified_at_unix": record.verified_at_unix,
            "source_slot": slot_index,
            "instance_epoch_hash": meta.instance_epoch_hash,
            "instance_bound": meta.instance_bound,
            "exports_preview": meta.exports_preview,
            "harness_relpath": meta.harness_relpath,
            "candidate": record.witness,
            "witness": record.witness,
            "exec_receipt": record.exec_receipt,
        });
        scrub_json_value(&mut disk_payload, None, None);
        let encoded = serde_json::to_vec_pretty(&disk_payload)
            .map_err(|e| CtfError::storage(format!("encoding stage witness file: {e}")))?;
        AtomicFile::write_atomic_with_policy(
            &witness_path,
            &encoded,
            MODE_PRIVATE,
            SyncPolicy::AtomicNoSync,
        )?;
        Ok(witness_relpath)
    }

    fn read_stage_plan_from_ledger_file(path: &Path) -> Option<StagePlan> {
        let raw = read_bounded_utf8_file_nofollow(path, MAX_STAGE_PLAN_DISK_BYTES)
            .ok()
            .flatten()?;
        let val: Value = serde_json::from_str(&raw).ok()?;
        let plan_val = val.get("plan").filter(|v| !v.is_null())?;
        StagePlan::from_value_compat(plan_val).ok()
    }

    fn read_stage_plan_from_plan_file(path: &Path) -> Option<StagePlan> {
        let raw = read_bounded_utf8_file_nofollow(path, MAX_STAGE_PLAN_DISK_BYTES)
            .ok()
            .flatten()?;
        let val: Value = serde_json::from_str(&raw).ok()?;
        StagePlan::from_value_compat(&val).ok()
    }

    fn read_stage_plan_from_disk(
        &self,
        challenge_id: &ChallengeId,
        slot_index: Option<usize>,
    ) -> Option<StagePlan> {
        let workers_root = self.workspace_dir.join(".ctf-bot").join("workers");
        let sanitized = sanitize_worker_key(challenge_id.as_str());
        let worker_dir = validate_contained_rel_path(&workers_root, Path::new(&sanitized)).ok()?;

        if let Some(slot) = slot_index {
            let slot_rel = format!("slot_{slot}");
            if let Ok(slot_dir) = validate_contained_rel_path(&worker_dir, Path::new(&slot_rel)) {
                if let Ok(ledger_path) =
                    validate_contained_rel_path(&slot_dir, Path::new("stage_ledger.json"))
                    && let Some(plan) = Self::read_stage_plan_from_ledger_file(&ledger_path)
                {
                    return Some(plan);
                }
                if let Ok(plan_path) =
                    validate_contained_rel_path(&slot_dir, Path::new("stage_plan.json"))
                    && let Some(plan) = Self::read_stage_plan_from_plan_file(&plan_path)
                {
                    return Some(plan);
                }
            }
            if let Ok(plan_path) =
                validate_contained_rel_path(&worker_dir, Path::new("stage_plan.json"))
                && let Some(plan) = Self::read_stage_plan_from_plan_file(&plan_path)
            {
                return Some(plan);
            }
            if let Ok(ledger_path) =
                validate_contained_rel_path(&worker_dir, Path::new("stage_ledger.json"))
                && let Some(plan) = Self::read_stage_plan_from_ledger_file(&ledger_path)
            {
                return Some(plan);
            }
            return None;
        }

        if let Ok(ledger_path) =
            validate_contained_rel_path(&worker_dir, Path::new("stage_ledger.json"))
            && let Some(plan) = Self::read_stage_plan_from_ledger_file(&ledger_path)
        {
            return Some(plan);
        }
        if let Ok(plan_path) =
            validate_contained_rel_path(&worker_dir, Path::new("stage_plan.json"))
            && let Some(plan) = Self::read_stage_plan_from_plan_file(&plan_path)
        {
            return Some(plan);
        }
        if let Ok(slot0_dir) = validate_contained_rel_path(&worker_dir, Path::new("slot_0")) {
            if let Ok(ledger_path) =
                validate_contained_rel_path(&slot0_dir, Path::new("stage_ledger.json"))
                && let Some(plan) = Self::read_stage_plan_from_ledger_file(&ledger_path)
            {
                return Some(plan);
            }
            if let Ok(plan_path) =
                validate_contained_rel_path(&slot0_dir, Path::new("stage_plan.json"))
                && let Some(plan) = Self::read_stage_plan_from_plan_file(&plan_path)
            {
                return Some(plan);
            }
        }
        None
    }

    pub fn list_hypotheses_with_kind(
        &self,
        challenge_id: &ChallengeId,
    ) -> Vec<(DisprovedHypothesis, DisprovedKind)> {
        self.with_db(|db| {
            let items = db
                .list_hypotheses(challenge_id)
                .unwrap_or_default()
                .into_iter()
                .filter_map(|rec| {
                    let kind = parse_hypothesis_kind(&rec.status, &rec.detail_json)?;
                    Some((
                        DisprovedHypothesis {
                            hypothesis: rec.title,
                            evidence: rec.evidence,
                        },
                        kind,
                    ))
                })
                .collect();
            Ok(items)
        })
        .unwrap_or_default()
    }

    fn build_live_verify_gate(
        &self,
        req: &WorkspaceLiveVerifyRequest,
    ) -> CtfResult<(VerifierGate, VerificationMode, String)> {
        let normalized = req.mode.trim().to_ascii_lowercase();
        let verify_mode = match normalized.as_str() {
            "isolated" => VerificationMode::IsolatedOnly,
            "full" => VerificationMode::Full,
            _ => {
                return Err(CtfError::validation(
                    "mode",
                    format!(
                        "unsupported live verification mode `{}` (expected \"isolated\" or \"full\")",
                        req.mode
                    ),
                ));
            }
        };
        if !req.solver_path.is_file() {
            return Err(CtfError::not_found(
                "solver_path",
                req.solver_path.display().to_string(),
            ));
        }
        if !req.challenge_dir.is_dir() {
            return Err(CtfError::not_found(
                "challenge_dir",
                req.challenge_dir.display().to_string(),
            ));
        }

        let is_full = verify_mode == VerificationMode::Full;
        let default_timeout = if is_full {
            DEFAULT_FULL_LIVE_VERIFY_TIMEOUT_SECS
        } else {
            DEFAULT_ISOLATED_LIVE_VERIFY_TIMEOUT_SECS
        };
        let timeout_secs = req
            .timeout_secs
            .unwrap_or(default_timeout)
            .clamp(1, MAX_LIVE_VERIFY_TIMEOUT_SECS);
        let flag_regex = self.workspace_flag_regex(&req.challenge_id);
        let allowed_wrapper_prefixes = self.allowed_wrapper_prefixes(&req.challenge_id);

        let (target_env, has_live) = if let Some(ch) = self.get_challenge(&req.challenge_id) {
            let literal_urls = collect_literal_urls(&ch);
            let work_item = ChallengeWorkItem {
                challenge: ch,
                challenge_dir: req.challenge_dir.clone(),
                triage: None,
                literal_files: Vec::new(),
                literal_urls,
                shared_findings: Vec::new(),
                disproved_hypotheses: Vec::new(),
                playbook_md: None,
                flag_format: None,
                flag_regex: flag_regex.clone(),
                solver_relpath: String::from("solve.py"),
                score_inputs: TriageScoreInputs::default(),
                mcp_token: String::new(),
                mcp_secret: None,
                initial_stage_plan: None,
                initial_stage_witnesses: Vec::new(),
            };
            let mut env = extract_target_env(&work_item);
            for key in [
                "CTF_PUBLIC_CALLBACK_URL",
                "CTF_CALLBACK_URL",
                "CTF_LOCAL_CALLBACK_URL",
                "CTF_CALLBACK_PORT",
                "CTF_CALLBACK_CONTROL_URL",
                "CTF_CALLBACK_CONTROL_TOKEN",
                "CTF_CALLBACK_REACHABILITY",
            ] {
                if let Ok(val) = std::env::var(key)
                    && !val.trim().is_empty()
                {
                    env.entry(String::from(key)).or_insert(val);
                }
            }
            let live = has_authoritative_live_target(&work_item)
                || env
                    .get("TARGET_URL")
                    .is_some_and(|v| !v.trim().is_empty())
                || (env.get("HOST").is_some_and(|v| !v.trim().is_empty())
                    && env.get("PORT").is_some_and(|v| !v.trim().is_empty()));
            (env, live)
        } else {
            (BTreeMap::new(), false)
        };

        let gate = VerifierGate::new(VerifierGateConfig {
            timeout_secs,
            flag_regex,
            allowed_wrapper_prefixes,
            allow_canary_compose: is_full,
            allow_network_execution: has_live,
            target_env,
            enable_counterfactual_check: is_full,
            isolated_dir_only: !is_full,
            authoritative_live_target: has_live,
            ..VerifierGateConfig::default()
        });
        Ok((gate, verify_mode, normalized))
    }

    pub async fn verify_solver_live(
        &self,
        req: &WorkspaceLiveVerifyRequest,
    ) -> CtfResult<WorkspaceLiveVerifyResponse> {
        let (gate, verify_mode, normalized_mode) = self.build_live_verify_gate(req)?;
        Ok(Self::execute_live_verify_gate(
            gate,
            req.challenge_id.clone(),
            req.challenge_dir.clone(),
            req.solver_path.clone(),
            verify_mode,
            normalized_mode,
        )
        .await)
    }

    pub fn verify_solver_live_blocking(
        &self,
        req: &WorkspaceLiveVerifyRequest,
    ) -> CtfResult<WorkspaceLiveVerifyResponse> {
        let (gate, verify_mode, normalized_mode) = self.build_live_verify_gate(req)?;
        let challenge_id = req.challenge_id.clone();
        let challenge_dir = req.challenge_dir.clone();
        let solver_path = req.solver_path.clone();
        let mode_fallback = normalized_mode.clone();
        let handle = std::thread::Builder::new()
            .name(String::from("workspace-live-verify"))
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(err) => {
                        let msg = format!("failed to create live verifier runtime: {err}");
                        return WorkspaceLiveVerifyResponse {
                            passed: false,
                            mode: normalized_mode,
                            flag_detected: false,
                            diagnosis: Some(VerifierDiagnosis {
                                kind: VerifierDiagnosisKind::InfrastructureError,
                                repairable_in_session: false,
                                headline: msg.clone(),
                                reject_reason: Some(msg.clone()),
                                stdout_excerpt: None,
                                stderr_excerpt: None,
                                action_hint: String::from(
                                    "Retry verification or inspect host runtime limits.",
                                ),
                            }),
                            summary: msg,
                        };
                    }
                };
                rt.block_on(Self::execute_live_verify_gate(
                    gate,
                    challenge_id,
                    challenge_dir,
                    solver_path,
                    verify_mode,
                    normalized_mode,
                ))
            })
            .map_err(|e| CtfError::io("spawn workspace live verify thread", e))?;

        match handle.join() {
            Ok(resp) => Ok(resp),
            Err(_) => {
                let msg = String::from("live verifier worker thread terminated unexpectedly");
                Ok(WorkspaceLiveVerifyResponse {
                    passed: false,
                    mode: mode_fallback,
                    flag_detected: false,
                    diagnosis: Some(VerifierDiagnosis {
                        kind: VerifierDiagnosisKind::InfrastructureError,
                        repairable_in_session: false,
                        headline: msg.clone(),
                        reject_reason: Some(msg.clone()),
                        stdout_excerpt: None,
                        stderr_excerpt: None,
                        action_hint: String::from(
                            "Retry verification or inspect solver runtime stability.",
                        ),
                    }),
                    summary: msg,
                })
            }
        }
    }

    async fn execute_live_verify_gate(
        gate: VerifierGate,
        challenge_id: ChallengeId,
        challenge_dir: PathBuf,
        solver_path: PathBuf,
        verify_mode: VerificationMode,
        normalized_mode: String,
    ) -> WorkspaceLiveVerifyResponse {
        match gate
            .verify_with_mode(challenge_id, &challenge_dir, &solver_path, None, verify_mode)
            .await
        {
            Ok(receipt) => {
                let passed = matches!(
                    receipt.verdict,
                    VerificationVerdict::Verified | VerificationVerdict::VerifiedCanary
                );
                let flag_detected = receipt.recovered_flag.is_some();
                let diagnosis = if passed {
                    None
                } else {
                    receipt
                        .diagnosis
                        .as_deref()
                        .cloned()
                        .or_else(|| Some(receipt.build_diagnosis()))
                };
                let summary = if passed {
                    format!(
                        "verification passed ({:?}; flag_detected={flag_detected})",
                        receipt.verdict
                    )
                } else {
                    let fb = receipt.format_repair_feedback(2_000);
                    let raw = if fb.is_empty() {
                        format!("verification failed ({:?})", receipt.verdict)
                    } else {
                        fb
                    };
                    scrub_sensitive_text(&raw, None, None)
                };
                WorkspaceLiveVerifyResponse {
                    passed,
                    mode: normalized_mode,
                    flag_detected,
                    diagnosis,
                    summary,
                }
            }
            Err(err) => {
                let msg = scrub_sensitive_text(&err.to_string(), None, None);
                let kind = if msg.to_ascii_lowercase().contains("timed out") {
                    VerifierDiagnosisKind::Timeout
                } else {
                    VerifierDiagnosisKind::InfrastructureError
                };
                WorkspaceLiveVerifyResponse {
                    passed: false,
                    mode: normalized_mode,
                    flag_detected: false,
                    diagnosis: Some(VerifierDiagnosis {
                        kind,
                        repairable_in_session: kind == VerifierDiagnosisKind::Timeout,
                        headline: format!("Live verifier execution error: {msg}"),
                        reject_reason: Some(msg.clone()),
                        stdout_excerpt: None,
                        stderr_excerpt: None,
                        action_hint: String::from(
                            "Verify solver_path and challenge_dir exist and Python runtime is available.",
                        ),
                    }),
                    summary: msg,
                }
            }
        }
    }
}

impl McpBackend for WorkspaceMcpBackend {
    fn workspace_summary(&self) -> Value {
        let summary = self.with_db(|db| {
            let (total, solved, hoarded) = db.challenge_counts()?;
            let platform_name = db
                .get_meta("platform_name")
                .ok()
                .flatten()
                .unwrap_or_else(|| String::from("unknown"));
            let platform_url = db
                .get_meta("platform_url")
                .ok()
                .flatten()
                .unwrap_or_default();
            Ok((total, solved, hoarded, platform_name, platform_url))
        });
        let (total, solved, hoarded, platform_name, platform_url) = summary.unwrap_or_else(|_| {
            (0, 0, 0, String::from("unknown"), String::new())
        });
        json!({
            "workspace": self.workspace_dir.to_string_lossy(),
            "platform_name": platform_name,
            "platform_url": platform_url,
            "total_challenges": total,
            "solved_challenges": solved,
            "hoarded_flags": hoarded,
        })
    }

    fn get_challenge(&self, challenge_id: &ChallengeId) -> Option<Challenge> {
        self.with_db(|db| {
            if let Ok(Some(ch)) = db.get_challenge(challenge_id) {
                return Ok(Some(ch));
            }
            Ok(db.find_challenge(challenge_id.as_str()).ok())
        })
        .ok()
        .flatten()
    }

    fn get_triage(&self, challenge_id: &ChallengeId) -> Option<TriageReport> {
        self.with_db(|db| db.get_triage(challenge_id))
            .ok()
            .flatten()
    }

    fn record_finding(&self, challenge_id: &ChallengeId, finding: SharedFinding) -> CtfResult<()> {
        let clean_summary = scrub_sensitive_text(&finding.summary, None, None);
        let clean_source = scrub_sensitive_text(&finding.source_challenge, None, None);
        let clean_blake3 = scrub_sensitive_text(finding.artifact_blake3.trim(), None, None);
        let record = NewSolverFinding {
            challenge_id: challenge_id.clone(),
            artifact_blake3: if clean_blake3.is_empty() {
                None
            } else {
                Some(clean_blake3.clone())
            },
            kind: String::from("worker_finding"),
            summary: clean_summary.clone(),
            detail_json: json!({ "source_challenge": clean_source }).to_string(),
            confidence: String::from("medium"),
        };
        self.with_db(|db| {
            db.record_finding(&record)?;
            Ok(())
        })?;
        self.mirror_bus_event(
            challenge_id,
            "verified_fact",
            json!({
                "fact": clean_summary,
                "artifact_blake3": clean_blake3,
            }),
        );
        Ok(())
    }

    fn record_hypothesis(
        &self,
        challenge_id: &ChallengeId,
        hypothesis: DisprovedHypothesis,
    ) -> CtfResult<()> {
        self.record_hypothesis_with_kind(challenge_id, hypothesis, DisprovedKind::default())
    }

    fn record_hypothesis_with_kind(
        &self,
        challenge_id: &ChallengeId,
        hypothesis: DisprovedHypothesis,
        kind: DisprovedKind,
    ) -> CtfResult<()> {
        let clean_title = scrub_sensitive_text(&hypothesis.hypothesis, None, None);
        let clean_evidence = scrub_sensitive_text(&hypothesis.evidence, None, None);
        let record = NewSolverHypothesis {
            challenge_id: challenge_id.clone(),
            title: clean_title.clone(),
            status: String::from(hypothesis_status_for_kind(kind)),
            evidence: clean_evidence.clone(),
            detail_json: json!({ "kind": kind.as_str() }).to_string(),
        };
        self.with_db(|db| {
            db.record_hypothesis(&record)?;
            Ok(())
        })?;
        self.mirror_bus_event(
            challenge_id,
            "dead_end",
            json!({
                "hypothesis": clean_title,
                "reason": clean_evidence,
                "kind": kind.as_str(),
            }),
        );
        Ok(())
    }

    fn list_findings(&self, challenge_id: &ChallengeId) -> Vec<SharedFinding> {
        self.with_db(|db| {
            let mut merged = Vec::new();
            let mut seen: HashSet<(String, String, String)> = HashSet::new();

            if let Ok(shared) = db.find_shared_artifact_findings(challenge_id) {
                for item in shared {
                    let src = item.source_challenge_id.as_str().to_owned();
                    let hash = item.artifact_blake3;
                    let summary = item.finding.summary;
                    let key = (src.clone(), hash.clone(), summary.clone());
                    if seen.insert(key) {
                        merged.push(SharedFinding {
                            source_challenge: src,
                            artifact_blake3: hash,
                            summary,
                        });
                    }
                }
            }

            if let Ok(local) = db.list_findings(challenge_id) {
                for rec in local {
                    let src = rec.challenge_id.as_str().to_owned();
                    let hash = rec.artifact_blake3.unwrap_or_default();
                    let summary = rec.summary;
                    let key = (src.clone(), hash.clone(), summary.clone());
                    if seen.insert(key) {
                        merged.push(SharedFinding {
                            source_challenge: src,
                            artifact_blake3: hash,
                            summary,
                        });
                    }
                }
            }
            Ok(merged)
        })
        .unwrap_or_default()
    }

    fn list_hypotheses(&self, challenge_id: &ChallengeId) -> Vec<DisprovedHypothesis> {
        self.list_hypotheses_with_kind(challenge_id)
            .into_iter()
            .filter(|(_, kind)| !matches!(kind, DisprovedKind::TriedMiss))
            .map(|(hyp, _)| hyp)
            .collect()
    }

    fn hoard_flag(&self, challenge_id: &ChallengeId, flag: &str) -> CtfResult<()> {
        let outcome = self.with_db(|db| {
            HoardService::stash(db, &self.workspace_dir, challenge_id.as_str(), flag, false)
        })?;
        match outcome {
            ctf_ops::live::hoard::HoardOutcome::Stashed { .. } => Ok(()),
            ctf_ops::live::hoard::HoardOutcome::RefusedAlreadyCorrect { challenge_name, .. } => {
                Err(CtfError::validation(
                    "challenge",
                    format!("challenge `{challenge_name}` is already solved"),
                ))
            }
            ctf_ops::live::hoard::HoardOutcome::Removed { .. } => Ok(()),
        }
    }

    fn instance_status(&self, challenge_id: &ChallengeId) -> Value {
        let container_val = self
            .with_db(|db| {
                let mut stmt = db
                    .connection()
                    .prepare_cached("SELECT container_json FROM challenges WHERE id = ?1")
                    .map_err(|e| CtfError::storage(format!("prepare instance_status: {e}")))?;
                let mut rows = stmt
                    .query([challenge_id.as_str()])
                    .map_err(|e| CtfError::storage(format!("query instance_status: {e}")))?;
                if let Some(row) = rows
                    .next()
                    .map_err(|e| CtfError::storage(format!("read instance_status: {e}")))?
                {
                    let raw: Option<String> = row.get(0).ok().flatten();
                    if let Some(text) = raw
                        && let Ok(parsed) = serde_json::from_str::<Value>(&text)
                    {
                        return Ok(parsed);
                    }
                }
                Ok(Value::Null)
            })
            .unwrap_or(Value::Null);
        json!({
            "challenge_id": challenge_id.as_str(),
            "container": container_val,
        })
    }

    fn scheduler_status(&self) -> SchedulerSnapshot {
        let bot_cfg = BotConfig::load_from_workspace(&self.workspace_dir).unwrap_or_default();
        let max_concurrency = bot_cfg.budgets.max_concurrent_challenges.max(1);
        let category_soft_cap = bot_cfg.category_soft_cap.max(1);
        let state_path = BotWorkspaceLayout::new(&self.workspace_dir).state_path();

        let snapshot_opt = read_bounded_utf8_file_nofollow(&state_path, 8 * 1024 * 1024)
            .ok()
            .flatten()
            .and_then(|raw| serde_json::from_str::<BotStateSnapshot>(&raw).ok());

        let Some(snapshot) = snapshot_opt else {
            let cancelled_count = self
                .cancelled
                .lock()
                .map(|g| g.len())
                .unwrap_or(0);
            return SchedulerSnapshot {
                max_concurrency,
                category_soft_cap,
                running_count: 0,
                queued_count: 0,
                cooldown_count: 0,
                completed_count: 0,
                cancelled_count,
                active_by_category: HashMap::new(),
            };
        };

        let mut running_count = 0usize;
        let mut queued_count = 0usize;
        let mut cooldown_count = 0usize;
        let mut completed_count = 0usize;
        let mut cancelled_count = 0usize;
        let mut active_by_category: HashMap<String, usize> = HashMap::new();

        for worker in snapshot.workers.values() {
            match worker.state {
                ChallengeBotState::Queued => {
                    queued_count = queued_count.saturating_add(1);
                }
                ChallengeBotState::CooldownWait { .. } => {
                    cooldown_count = cooldown_count.saturating_add(1);
                }
                ChallengeBotState::Planning { .. }
                | ChallengeBotState::SpeculativeRunning { .. }
                | ChallengeBotState::Verifying { .. }
                | ChallengeBotState::Auditing { .. }
                | ChallengeBotState::Distilling { .. }
                | ChallengeBotState::PoisonAndRecover { .. }
                | ChallengeBotState::ModelSwitch { .. } => {
                    running_count = running_count.saturating_add(1);
                    let cat = if worker.category.trim().is_empty() {
                        String::from("general")
                    } else {
                        worker.category.clone()
                    };
                    let entry = active_by_category.entry(cat).or_insert(0);
                    *entry = entry.saturating_add(1);
                }
                ChallengeBotState::Solved { .. }
                | ChallengeBotState::Exhausted { .. }
                | ChallengeBotState::QuarantinedRefused { .. } => {
                    completed_count = completed_count.saturating_add(1);
                }
                ChallengeBotState::Cancelled { .. } => {
                    cancelled_count = cancelled_count.saturating_add(1);
                }
            }
        }

        SchedulerSnapshot {
            max_concurrency,
            category_soft_cap,
            running_count,
            queued_count,
            cooldown_count,
            completed_count,
            cancelled_count,
            active_by_category,
        }
    }

    fn cancel_worker(&self, challenge_id: &ChallengeId, reason: CancelReason) -> CtfResult<bool> {
        let mut guard = self.cancelled.lock().unwrap_or_else(|p| p.into_inner());
        let inserted = guard
            .insert(challenge_id.as_str().to_owned(), reason)
            .is_none();
        drop(guard);

        let mut signaled_any = false;
        let workers_root = BotWorkspaceLayout::new(&self.workspace_dir).workers_dir();
        let worker_binaries_owned = worker_binary_allowlist_for_workspace(&self.workspace_dir);
        let worker_binaries: Vec<&str> = worker_binaries_owned.iter().map(String::as_str).collect();
        let key = sanitize_worker_key(challenge_id.as_str());
        if let Ok(worker_dir) = validate_contained_rel_path(&workers_root, Path::new(&key)) {
            let (pid_files, extra_pids) = collect_worker_pid_candidates(&worker_dir);
            let mut handled_pids: HashSet<u32> = HashSet::new();
            for pf in pid_files {
                match read_pid_file(&pf) {
                    Some(pid) => {
                        handled_pids.insert(pid);
                        match stop_verified_worker_pid(pid, &worker_binaries, &[]).0 {
                            StopPidResult::Signaled => {
                                signaled_any = true;
                                let _ = std::fs::remove_file(&pf);
                            }
                            StopPidResult::Stale => {
                                let _ = std::fs::remove_file(&pf);
                            }
                            StopPidResult::RefusedSelfOrSystem
                            | StopPidResult::RefusedMismatch
                            | StopPidResult::Unsupported => {}
                        }
                    }
                    None => {
                        let _ = std::fs::remove_file(&pf);
                    }
                }
            }
            for pid in extra_pids {
                if !handled_pids.insert(pid) {
                    continue;
                }
                if stop_verified_worker_pid(pid, &worker_binaries, &[]).0 == StopPidResult::Signaled {
                    signaled_any = true;
                }
            }
        }

        Ok(signaled_any || inserted)
    }

    fn propose_technique(
        &self,
        params: &ProposeTechniqueParams,
    ) -> CtfResult<TechniqueProposalResult> {
        self.mutate_bus(&params.challenge_id, |state| {
            let (result, event) = state.propose_technique(params, Utc::now().timestamp())?;
            Ok((result, vec![event]))
        })
    }

    fn submit_scout_verdict(
        &self,
        params: &SubmitScoutVerdictParams,
    ) -> CtfResult<ScoutVerdictResult> {
        let (result, disproved) = self.mutate_bus(&params.challenge_id, |state| {
            let (res, event, disp) = state.submit_scout_verdict(params, Utc::now().timestamp())?;
            let events = event.into_iter().collect();
            Ok(((res, disp), events))
        })?;
        if let Some(hyp) = disproved {
            let clean_title = scrub_sensitive_text(&hyp.hypothesis, None, None);
            let clean_evidence = scrub_sensitive_text(&hyp.evidence, None, None);
            let clean_pivot = params
                .suggested_pivot
                .as_deref()
                .map(|p| scrub_sensitive_text(p, None, None));
            let record = NewSolverHypothesis {
                challenge_id: params.challenge_id.clone(),
                title: clean_title,
                status: String::from("disproved"),
                evidence: clean_evidence,
                detail_json: json!({
                    "source": "scout_veto",
                    "kind": DisprovedKind::DisprovedConditional.as_str(),
                    "epoch": params.epoch,
                    "slot_index": params.slot_index,
                    "suggested_pivot": clean_pivot,
                })
                .to_string(),
            };
            self.with_db(|db| {
                db.record_hypothesis(&record)?;
                Ok(())
            })?;
        }
        Ok(result)
    }

    fn poll_bus(&self, challenge_id: &ChallengeId, since_seq: u64) -> CtfResult<Vec<BotBusEvent>> {
        self.with_bus_state_read(challenge_id, |state| state.poll_bus(since_seq))
    }

    fn poll_bus_with_veto(
        &self,
        challenge_id: &ChallengeId,
        since_seq: u64,
    ) -> CtfResult<(Vec<BotBusEvent>, Option<BotVetoNotice>)> {
        self.with_bus_state_read(challenge_id, |state| {
            (state.poll_bus(since_seq), state.pending_veto_for_slot(None))
        })
    }

    fn respond_veto(&self, params: &RespondVetoParams) -> CtfResult<VetoResponseResult> {
        let (result, accepted_veto) = self.mutate_bus(&params.challenge_id, |state| {
            let prior_veto = state.active_veto_for_slot(params.slot_index);
            let (res, emitted) = state.respond_veto(params, Utc::now().timestamp())?;
            let accepted = if params.accepted { prior_veto } else { None };
            Ok(((res, accepted), emitted))
        })?;
        if let Some(veto) = accepted_veto {
            let clean_summary = scrub_sensitive_text(&veto.technique_summary, None, None);
            if !clean_summary.trim().is_empty() {
                let clean_evidence = scrub_sensitive_text(
                    &format!("{}: {}", veto.reason, veto.evidence),
                    None,
                    None,
                );
                let clean_pivot = veto
                    .suggested_pivot
                    .as_deref()
                    .map(|p| scrub_sensitive_text(p, None, None));
                self.with_db(|db| {
                    let already_recorded =
                        db.has_disproved_hypothesis(&params.challenge_id, &clean_summary)?;
                    if !already_recorded {
                        let record = NewSolverHypothesis {
                            challenge_id: params.challenge_id.clone(),
                            title: clean_summary,
                            status: String::from("disproved"),
                            evidence: clean_evidence,
                            detail_json: json!({
                                "source": "veto_accepted",
                                "kind": DisprovedKind::DisprovedConditional.as_str(),
                                "epoch": veto.epoch,
                                "slot_index": params.slot_index,
                                "suggested_pivot": clean_pivot,
                            })
                            .to_string(),
                        };
                        db.record_hypothesis(&record)?;
                    }
                    Ok(())
                })?;
            }
        }
        Ok(result)
    }

    fn pending_veto(&self, challenge_id: &ChallengeId) -> Option<BotVetoNotice> {
        self.with_bus_state_read(challenge_id, |state| state.pending_veto_for_slot(None))
            .ok()
            .flatten()
    }

    fn pending_veto_for_slot(
        &self,
        challenge_id: &ChallengeId,
        slot_index: Option<usize>,
    ) -> Option<BotVetoNotice> {
        self.with_bus_state_read(challenge_id, |state| {
            state.pending_veto_for_slot(slot_index)
        })
        .ok()
        .flatten()
    }

    fn bus_hints(
        &self,
        challenge_id: &ChallengeId,
        since_seq: u64,
        exclude_actor: Option<&str>,
        slot_index: Option<usize>,
    ) -> BusHints {
        self.with_bus_state_read(challenge_id, |state| {
            state.collect_bus_hints(since_seq, exclude_actor, slot_index)
        })
        .unwrap_or_default()
    }

    fn read_worker_solver_file(
        &self,
        challenge_id: &ChallengeId,
        rel_path: &Path,
        slot_index: Option<usize>,
    ) -> CtfResult<Option<ResolvedSolverFile>> {
        validate_solver_rel_path(rel_path, slot_index)?;

        let mut roots = Vec::new();
        let workers_root = self.workspace_dir.join(".ctf-bot").join("workers");
        let sanitized_key = sanitize_worker_key(challenge_id.as_str());
        if let Some(idx) = slot_index {
            let worker_dir =
                validate_contained_rel_path(&workers_root, Path::new(&sanitized_key))?;
            let slot_rel = format!("slot_{idx}");
            let slot_dir = validate_contained_rel_path(&worker_dir, Path::new(&slot_rel))?;
            roots.push(slot_dir);
        } else {
            if let Ok(worker_dir) =
                validate_contained_rel_path(&workers_root, Path::new(&sanitized_key))
            {
                roots.push(worker_dir);
            }
            if let Some(ch) = self.get_challenge(challenge_id)
                && let Some(ref local_dir) = ch.local_dir
                && let Ok(chall_dir) =
                    validate_contained_rel_path(&self.workspace_dir, Path::new(local_dir))
            {
                roots.push(chall_dir.join("solver"));
                roots.push(chall_dir);
            }
        }

        for root in roots {
            let candidate = validate_contained_rel_path(&root, rel_path)?;
            if let Some(source) =
                read_bounded_utf8_file_nofollow(&candidate, MAX_SOLVER_FILE_BYTES)?
            {
                let resolved_path = candidate
                    .strip_prefix(&self.workspace_dir)
                    .map(|p| p.to_string_lossy().replace('\\', "/"))
                    .unwrap_or_else(|_| candidate.to_string_lossy().replace('\\', "/"));
                return Ok(Some(ResolvedSolverFile {
                    resolved_path,
                    source,
                }));
            }
        }
        Ok(None)
    }

    fn local_witness_context(
        &self,
        challenge_id: &ChallengeId,
        slot_index: Option<usize>,
    ) -> Option<(PathBuf, Option<PathBuf>)> {
        let workers_root = self.workspace_dir.join(".ctf-bot").join("workers");
        let sanitized_key = sanitize_worker_key(challenge_id.as_str());
        let base_worker_dir =
            validate_contained_rel_path(&workers_root, Path::new(&sanitized_key)).ok()?;
        let challenge_dir = self
            .get_challenge(challenge_id)
            .and_then(|ch| ch.local_dir)
            .and_then(|local_dir| {
                validate_contained_rel_path(&self.workspace_dir, Path::new(&local_dir)).ok()
            })
            .filter(|dir| dir.is_dir());
        let worker_dir = match slot_index {
            Some(idx) => {
                let slot_rel = format!("slot_{idx}");
                let slot_dir =
                    validate_contained_rel_path(&base_worker_dir, Path::new(&slot_rel)).ok()?;
                if !slot_dir.is_dir() {
                    return None;
                }
                slot_dir
            }
            None => {
                if base_worker_dir.is_dir() {
                    base_worker_dir
                } else {
                    challenge_dir.clone()?
                }
            }
        };
        Some((worker_dir, challenge_dir))
    }

    fn workspace_flag_regex(&self, challenge_id: &ChallengeId) -> Option<String> {
        let meta_fmt = self
            .with_db(|db| db.get_meta("flag_format"))
            .ok()
            .flatten()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        if meta_fmt.is_some() {
            return meta_fmt;
        }
        self.get_challenge(challenge_id).and_then(|ch| {
            extract_flag_format(&ch.description)
                .or_else(|| ch.hints.iter().find_map(|h| extract_flag_format(h)))
        })
    }

    fn allowed_wrapper_prefixes(&self, challenge_id: &ChallengeId) -> Vec<String> {
        let mut prefixes: HashSet<String> = HashSet::new();
        if let Some(pat) = self.workspace_flag_regex(challenge_id) {
            if let Some(pinned) = extract_literal_prefix_from_regex(&pat) {
                prefixes.insert(pinned);
            }
            collect_wrapper_prefixes_from_text(&pat, &mut prefixes);
        }
        if let Some(ch) = self.get_challenge(challenge_id) {
            collect_wrapper_prefixes_from_text(&ch.description, &mut prefixes);
            for hint in &ch.hints {
                collect_wrapper_prefixes_from_text(hint, &mut prefixes);
            }
        }
        let mut sorted: Vec<String> = prefixes.into_iter().collect();
        sorted.sort();
        sorted
    }

    fn save_stage_plan(&self, challenge_id: &ChallengeId, plan: &StagePlan) -> CtfResult<()> {
        self.save_stage_plan_for_slot(challenge_id, None, plan)
    }

    fn save_stage_plan_for_slot(
        &self,
        challenge_id: &ChallengeId,
        slot_index: Option<usize>,
        plan: &StagePlan,
    ) -> CtfResult<()> {
        let encoded = encode_scrubbed_json(plan, "stage plan")?;
        self.with_db(|db| db.save_stage_plan_for_slot(challenge_id, slot_index, &encoded))?;
        let stage_ids: Vec<&str> = plan.stages.iter().map(|s| s.stage_id.as_str()).collect();
        let mut payload = json!({
            "plan_id": plan.plan_id,
            "stages": stage_ids,
            "summary": format!("stage plan {} ({} stages)", plan.plan_id, plan.stages.len()),
        });
        if let Some(slot) = slot_index
            && let Some(obj) = payload.as_object_mut()
        {
            obj.insert(String::from("slot_index"), json!(slot));
        }
        self.mirror_bus_event(
            challenge_id,
            bus_message_kind_str(BusMessageKind::StagePlanned),
            payload,
        );
        Ok(())
    }

    fn get_stage_plan(&self, challenge_id: &ChallengeId) -> CtfResult<Option<StagePlan>> {
        self.get_stage_plan_for_slot(challenge_id, None)
    }

    fn get_stage_plan_for_slot(
        &self,
        challenge_id: &ChallengeId,
        slot_index: Option<usize>,
    ) -> CtfResult<Option<StagePlan>> {
        let raw_opt = self.with_db(|db| db.get_stage_plan_for_slot(challenge_id, slot_index))?;
        match raw_opt {
            Some(raw) => {
                let parsed: StagePlan = serde_json::from_str(&raw)
                    .map_err(|e| CtfError::storage(format!("decoding stage plan: {e}")))?;
                Ok(Some(parsed))
            }
            None => Ok(self.read_stage_plan_from_disk(challenge_id, slot_index)),
        }
    }

    fn record_stage_witness(
        &self,
        challenge_id: &ChallengeId,
        record: &StageWitnessRecord,
    ) -> CtfResult<()> {
        self.record_stage_witness_for_slot(challenge_id, None, record)
    }

    fn record_stage_witness_for_slot(
        &self,
        challenge_id: &ChallengeId,
        slot_index: Option<usize>,
        record: &StageWitnessRecord,
    ) -> CtfResult<()> {
        let encoded = encode_scrubbed_json(record, "stage witness")?;
        self.with_db(|db| {
            db.record_stage_witness_for_slot(
                challenge_id,
                slot_index,
                &record.stage_id,
                &encoded,
                record.verified,
            )
        })?;
        if record.verified {
            let meta = self.resolve_stage_witness_meta(challenge_id, slot_index, record);
            let witness_relpath = match slot_index {
                Some(slot) => Some(self.persist_slot_stage_witness_file(
                    challenge_id,
                    slot,
                    record,
                    &meta,
                )?),
                None => None,
            };
            let spec_blake3 = record
                .metrics
                .get("spec_blake3")
                .cloned()
                .unwrap_or_default();
            let verified_at_unix = u64::try_from(record.verified_at_unix.max(0)).unwrap_or(0);
            let safe_id = sanitize_path_segment(&record.stage_id, "stage");
            let relpath_value = witness_relpath
                .unwrap_or_else(|| format!("stages/{safe_id}/witness.json"));
            let summary = format!(
                "stage `{}` verified ({}, {} constraints, blake3={})",
                record.stage_id,
                record.kind.as_str(),
                record.checked_constraints,
                record.witness_blake3
            );
            let mut payload = json!({
                "fact": summary,
                "summary": summary,
                "stage_id": record.stage_id,
                "plan_id": record.plan_id,
                "task_id": record.task_id,
                "verifier_kind": record.kind,
                "spec_blake3": spec_blake3,
                "checked_constraints": record.checked_constraints,
                "verdict_reason": record.reason,
                "witness_blake3": record.witness_blake3,
                "candidate_blake3": record.witness_blake3,
                "witness_relpath": relpath_value,
                "metrics": record.metrics,
                "verified_at_unix": verified_at_unix,
                "instance_epoch_hash": meta.instance_epoch_hash,
                "instance_bound": meta.instance_bound,
                "exports_preview": meta.exports_preview,
                "harness_relpath": meta.harness_relpath,
                "exec_receipt": record.exec_receipt,
            });
            if let Some(slot) = slot_index
                && let Some(obj) = payload.as_object_mut()
            {
                obj.insert(String::from("slot_index"), json!(slot));
                obj.insert(String::from("source_slot"), json!(slot));
            }
            self.mirror_bus_event(
                challenge_id,
                bus_message_kind_str(BusMessageKind::StageWitnessVerified),
                payload,
            );
        }
        Ok(())
    }

    fn list_stage_witnesses(
        &self,
        challenge_id: &ChallengeId,
    ) -> CtfResult<Vec<StageWitnessRecord>> {
        self.list_stage_witnesses_for_slot(challenge_id, None)
    }

    fn list_stage_witnesses_for_slot(
        &self,
        challenge_id: &ChallengeId,
        slot_index: Option<usize>,
    ) -> CtfResult<Vec<StageWitnessRecord>> {
        let caller_scope = stage_slot_scope(slot_index);
        let raw_rows = self.with_db(|db| {
            let mut stmt = db
                .connection()
                .prepare_cached(
                    "SELECT record_json
                     FROM escalate_stage_witnesses
                     WHERE challenge_id = ?1 AND (slot_scope = ?2 OR verified != 0)
                     ORDER BY verified DESC,
                              CASE WHEN slot_scope = ?2 THEN 0 ELSE 1 END ASC,
                              updated_at DESC,
                              stage_id ASC,
                              slot_scope ASC",
                )
                .map_err(|e| CtfError::storage(format!("preparing list_stage_witnesses: {e}")))?;
            let iter = stmt
                .query_map([challenge_id.as_str(), caller_scope.as_str()], |row| {
                    row.get::<_, String>(0)
                })
                .map_err(|e| CtfError::storage(format!("querying escalate_stage_witnesses: {e}")))?;
            let mut collected = Vec::new();
            for item in iter {
                collected.push(item.map_err(|e| {
                    CtfError::storage(format!("reading escalate_stage_witnesses: {e}"))
                })?);
            }
            Ok(collected)
        })?;
        let mut out = Vec::with_capacity(raw_rows.len());
        let mut seen: HashSet<(String, String, String)> = HashSet::new();
        for record_json in raw_rows {
            let parsed: StageWitnessRecord = serde_json::from_str(&record_json)
                .map_err(|e| CtfError::storage(format!("decoding stage witness: {e}")))?;
            let spec_blake3 = parsed
                .metrics
                .get("spec_blake3")
                .cloned()
                .unwrap_or_default();
            let key = (parsed.stage_id.clone(), parsed.plan_id.clone(), spec_blake3);
            if seen.insert(key) {
                out.push(parsed);
            }
        }
        out.sort_by(|a, b| {
            a.stage_id
                .cmp(&b.stage_id)
                .then_with(|| b.verified.cmp(&a.verified))
                .then_with(|| b.verified_at_unix.cmp(&a.verified_at_unix))
                .then_with(|| a.plan_id.cmp(&b.plan_id))
        });
        Ok(out)
    }

    fn get_playbook(&self, category: &str) -> CtfResult<Option<String>> {
        const MAX_MCP_PLAYBOOK_CHARS: usize = 4_000;
        let trimmed = category.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        self.with_db(|db| {
            if let Some(exact) = db.get_playbook(trimmed)? {
                let raw = format!("# {}\n\n{}", exact.title, exact.body);
                let capped: String = raw.chars().take(MAX_MCP_PLAYBOOK_CHARS).collect();
                return Ok(Some(capped));
            }
            let lower = trimmed.to_ascii_lowercase();
            let mut entries = db.list_playbooks(Some(&lower))?;
            if entries.is_empty() && lower != trimmed {
                entries = db.list_playbooks(Some(trimmed))?;
            }
            if entries.is_empty() {
                return Ok(None);
            }
            entries.sort_by(|a, b| {
                b.success_count
                    .cmp(&a.success_count)
                    .then_with(|| b.updated_at.cmp(&a.updated_at))
                    .then_with(|| a.key.cmp(&b.key))
            });
            let mut rendered = String::new();
            let mut rendered_chars = 0usize;
            for pb in entries {
                let sep = if rendered.is_empty() { "" } else { "\n\n---\n\n" };
                let block = format!("# {} ({})\n\n{}", pb.title, pb.key, pb.body);
                let sep_chars = sep.chars().count();
                let block_chars = block.chars().count();
                if rendered_chars.saturating_add(sep_chars).saturating_add(block_chars)
                    > MAX_MCP_PLAYBOOK_CHARS
                {
                    let remaining = MAX_MCP_PLAYBOOK_CHARS
                        .saturating_sub(rendered_chars)
                        .saturating_sub(sep_chars);
                    if rendered.is_empty() {
                        rendered.push_str(&block.chars().take(MAX_MCP_PLAYBOOK_CHARS).collect::<String>());
                    } else if remaining >= 80 {
                        rendered.push_str(sep);
                        rendered.push_str(&block.chars().take(remaining).collect::<String>());
                    }
                    break;
                }
                rendered.push_str(sep);
                rendered.push_str(&block);
                rendered_chars = rendered_chars
                    .saturating_add(sep_chars)
                    .saturating_add(block_chars);
            }
            Ok((!rendered.is_empty()).then_some(rendered))
        })
    }

    fn resolve_binary_blake3(
        &self,
        challenge_dir: &Path,
        binary_path: Option<&str>,
    ) -> CtfResult<Option<(String, String)>> {
        if challenge_dir.as_os_str().is_empty() {
            return Ok(None);
        }
        let effective_dir = if challenge_dir.is_relative() {
            validate_contained_rel_path(&self.workspace_dir, challenge_dir)?
        } else {
            challenge_dir.to_path_buf()
        };
        if !effective_dir.is_dir() {
            return Ok(None);
        }

        let clean_rel = binary_path.map(str::trim).filter(|s| !s.is_empty());
        if let Some(rel) = clean_rel {
            let primary = validate_contained_rel_path(&effective_dir, Path::new(rel))?;
            let target = if open_regular_nofollow(&primary, "binary file")?.is_some() {
                Some(primary)
            } else {
                let files_dir = effective_dir.join("files");
                if std::fs::symlink_metadata(&files_dir)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
                {
                    let nested = validate_contained_rel_path(&files_dir, Path::new(rel))?;
                    if open_regular_nofollow(&nested, "binary file")?.is_some() {
                        Some(nested)
                    } else {
                        None
                    }
                } else {
                    None
                }
            };
            let Some(resolved_path) = target else {
                return Ok(None);
            };
            let digest = AnalysisCacheStore::hash_file_blake3(&resolved_path)?;
            let name = resolved_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(rel)
                .to_owned();
            return Ok(Some((digest, name)));
        }

        let Some((discovered_path, name)) = discover_primary_binary_in_dir(&effective_dir) else {
            return Ok(None);
        };
        let digest = AnalysisCacheStore::hash_file_blake3(&discovered_path)?;
        Ok(Some((digest, name)))
    }

    fn get_binary_analysis(&self, blake3: &str) -> CtfResult<Option<BinaryAnalysisCacheEntry>> {
        AnalysisCacheStore::for_workspace(&self.workspace_dir).get(blake3)
    }

    fn put_binary_analysis(
        &self,
        mut entry: BinaryAnalysisCacheEntry,
    ) -> CtfResult<(BinaryAnalysisCacheEntry, BinaryCacheMergeOutcome)> {
        for note in &mut entry.notes {
            *note = scrub_sensitive_text(note, None, None);
        }
        for s in &mut entry.interesting_strings {
            *s = scrub_sensitive_text(s, None, None);
        }
        entry.sanitize();
        AnalysisCacheStore::for_workspace(&self.workspace_dir).put_merge(&entry)
    }

    fn verify_solver_live(
        &self,
        challenge_id: &ChallengeId,
        req: &LiveVerifyRequest,
    ) -> CtfResult<Option<LiveVerifyResponse>> {
        let resp = self.verify_solver_live_blocking(&WorkspaceLiveVerifyRequest {
            challenge_id: challenge_id.clone(),
            solver_path: req.solver_path.clone(),
            challenge_dir: req.challenge_dir.clone(),
            mode: req.mode.clone(),
            timeout_secs: req.timeout_secs,
        })?;
        Ok(Some(LiveVerifyResponse {
            passed: resp.passed,
            mode: resp.mode,
            flag_detected: resp.flag_detected,
            diagnosis: resp.diagnosis,
            summary: resp.summary,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_backend_persists_bus_jsonl_and_records_disproved_hypotheses() -> CtfResult<()> {
        let tmp = tempfile::tempdir()?;
        let backend_a = WorkspaceMcpBackend::open(tmp.path())?;
        let cid = ChallengeId::from("crypto/rsa 01");

        let prop = backend_a.propose_technique(&ProposeTechniqueParams {
            challenge_id: cid.clone(),
            technique_summary: String::from("Trial division up to 2^64"),
            expected_complexity: Some(String::from("O(2^64)")),
            estimated_seconds: Some(999_999),
            slot_index: Some(0),
            actor: Some(String::from("slot_0")),
        })?;
        assert_eq!(prop.epoch, 1);
        assert_eq!(prop.seq, 1);

        let expected_bus = tmp
            .path()
            .join(".ctf-bot")
            .join("workers")
            .join("crypto_rsa_01")
            .join("bus.jsonl");
        assert!(expected_bus.is_file());

        let backend_b = WorkspaceMcpBackend::open(tmp.path())?;
        let stale = backend_b.submit_scout_verdict(&SubmitScoutVerdictParams {
            challenge_id: cid.clone(),
            epoch: 9,
            feasible: false,
            estimated_seconds: None,
            reason: String::from("wrong epoch"),
            evidence: String::from("epoch mismatch"),
            suggested_pivot: None,
            slot_index: Some(0),
            actor: Some(String::from("scout_0_slot_0")),
        })?;
        assert!(stale.stale_epoch);
        assert!(!stale.veto_issued);

        let verdict = backend_b.submit_scout_verdict(&SubmitScoutVerdictParams {
            challenge_id: cid.clone(),
            epoch: 1,
            feasible: false,
            estimated_seconds: Some(999_999),
            reason: String::from("infeasible keyspace"),
            evidence: String::from("modulus is 2048-bit RSA"),
            suggested_pivot: Some(String::from("Wiener continued fractions")),
            slot_index: Some(0),
            actor: Some(String::from("scout_0_slot_0")),
        })?;
        assert!(!verdict.stale_epoch);
        assert!(verdict.veto_issued);

        let pending = backend_a.pending_veto_for_slot(&cid, Some(0));
        assert_eq!(pending.as_ref().map(|v| v.epoch), Some(1));
        assert!(backend_a.pending_veto_for_slot(&cid, Some(1)).is_none());
        assert_eq!(
            backend_a
                .list_hypotheses(&cid)
                .first()
                .map(|h| h.hypothesis.as_str()),
            Some("Trial division up to 2^64")
        );

        let (polled, veto) = backend_a.poll_bus_with_veto(&cid, 0)?;
        assert_eq!(polled.len(), 2);
        assert_eq!(veto.as_ref().map(|v| v.epoch), Some(1));

        let rebut = backend_a.respond_veto(&RespondVetoParams {
            challenge_id: cid.clone(),
            epoch: Some(1),
            accepted: false,
            proof: Some(String::from("small factor check")),
            next_technique: None,
            slot_index: Some(0),
            actor: Some(String::from("slot_0")),
        })?;
        assert_eq!(rebut.rebuttal_count, 1);
        assert!(!rebut.veto_cleared);
        assert!(backend_a.pending_veto_for_slot(&cid, Some(0)).is_none());

        let second_rebut = backend_b.respond_veto(&RespondVetoParams {
            challenge_id: cid.clone(),
            epoch: Some(1),
            accepted: false,
            proof: Some(String::from("second rebuttal must fail")),
            next_technique: None,
            slot_index: Some(0),
            actor: Some(String::from("slot_0")),
        });
        assert!(second_rebut.is_err());

        let accepted = backend_b.respond_veto(&RespondVetoParams {
            challenge_id: cid.clone(),
            epoch: None,
            accepted: true,
            proof: None,
            next_technique: Some(String::from("Wiener attack on small d")),
            slot_index: Some(0),
            actor: Some(String::from("slot_0")),
        })?;
        assert!(accepted.veto_cleared);
        assert_eq!(accepted.next_epoch, Some(2));
        assert!(backend_a.pending_veto(&cid).is_none());
        assert_eq!(backend_a.list_hypotheses(&cid).len(), 1);

        let events = backend_a.poll_bus(&cid, 0)?;
        assert_eq!(events.len(), 5);
        Ok(())
    }

    #[test]
    fn workspace_backend_handles_invalid_utf8_oversized_lines_and_lazy_db() -> CtfResult<()> {
        let tmp = tempfile::tempdir()?;
        let backend = WorkspaceMcpBackend::open(tmp.path())?;
        assert!(
            !tmp.path().join(".ctf").join("workspace.db").exists(),
            "WorkspaceMcpBackend::open must be lazy and not eagerly create workspace.db"
        );
        let cid = ChallengeId::from("pwn/huge");
        let bus_path = backend.bus_path_for(&cid)?;
        if let Some(parent) = bus_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| CtfError::io("create bus parent", e))?;
        }
        let mut raw = Vec::new();
        raw.extend_from_slice(b"not valid json ");
        raw.extend_from_slice(&[0xff, 0xfe, 0x80]);
        raw.push(b'\n');
        raw.extend(std::iter::repeat_n(
            b'A',
            MAX_BUS_LINE_BYTES.saturating_add(4096),
        ));
        raw.push(b'\n');
        std::fs::write(&bus_path, raw).map_err(|e| CtfError::io("write corrupt bus", e))?;

        let polled_before = backend.poll_bus(&cid, 0)?;
        assert!(polled_before.is_empty());

        let prop = backend.propose_technique(&ProposeTechniqueParams {
            challenge_id: cid.clone(),
            technique_summary: String::from("ROP chain leak"),
            expected_complexity: None,
            estimated_seconds: Some(30),
            slot_index: Some(0),
            actor: Some(String::from("slot_0")),
        })?;
        assert_eq!(prop.seq, 1);

        let polled_after = backend.poll_bus(&cid, 0)?;
        assert_eq!(polled_after.len(), 1);
        #[cfg(unix)]
        assert!(ctf_solver::mcp::bus_lock_path(&bus_path).is_file());
        Ok(())
    }

    #[test]
    fn workspace_backend_scrubs_secrets_and_reads_worker_solver_file() -> CtfResult<()> {
        let tmp = tempfile::tempdir()?;
        let backend = WorkspaceMcpBackend::open(tmp.path())?;
        let cid = ChallengeId::from("web/1");
        backend.record_finding(
            &cid,
            SharedFinding {
                source_challenge: String::from("web/1"),
                artifact_blake3: String::new(),
                summary: String::from(
                    "leaked UCS{never_persist_flag_in_sqlite} and Authorization: Bearer tok_secret_999",
                ),
            },
        )?;
        let findings = backend.list_findings(&cid);
        assert_eq!(findings.len(), 1);
        let summary = findings.first().map(|f| f.summary.as_str()).unwrap_or("");
        assert!(!summary.contains("never_persist_flag_in_sqlite"));
        assert!(!summary.contains("tok_secret_999"));

        backend.record_finding(
            &cid,
            SharedFinding {
                source_challenge: String::from("web/1"),
                artifact_blake3: String::from("UCS{secret_in_blake3_field}"),
                summary: String::from("clean summary"),
            },
        )?;
        let findings_after = backend.list_findings(&cid);
        assert!(
            findings_after
                .iter()
                .all(|f| !f.artifact_blake3.contains("secret_in_blake3_field"))
        );

        let worker_dir = tmp.path().join(".ctf-bot").join("workers").join("web_1");
        std::fs::create_dir_all(&worker_dir).map_err(|e| CtfError::io("mkdir", e))?;
        std::fs::write(worker_dir.join("solve.py"), "print('ok')\n")
            .map_err(|e| CtfError::io("write solve.py", e))?;
        let read_back = backend.read_worker_solver_file(&cid, Path::new("solve.py"), None)?;
        assert_eq!(
            read_back.as_ref().map(|r| r.source.as_str()),
            Some("print('ok')\n")
        );
        assert_eq!(
            read_back.as_ref().map(|r| r.resolved_path.as_str()),
            Some(".ctf-bot/workers/web_1/solve.py")
        );
        assert!(
            backend
                .read_worker_solver_file(&cid, Path::new("../../etc/passwd"), None)
                .is_err()
        );
        assert!(
            backend
                .read_worker_solver_file(&cid, Path::new(".agents/secret.py"), None)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn workspace_backend_enforces_strict_slot_containment_and_unslotted_fallbacks() -> CtfResult<()> {
        let tmp = tempfile::tempdir()?;
        let backend = WorkspaceMcpBackend::open(tmp.path())?;
        let cid = ChallengeId::from("crypto/slot-prio");

        let chall_rel = "challenges/crypto/slot-prio";
        let chall_dir = tmp.path().join(chall_rel);
        let chall_solver_dir = chall_dir.join("solver");
        std::fs::create_dir_all(&chall_solver_dir)
            .map_err(|e| CtfError::io("mkdir chall solver", e))?;
        std::fs::write(chall_dir.join("solve.py"), "print('chall_root')\n")
            .map_err(|e| CtfError::io("write chall root solve.py", e))?;
        std::fs::write(
            chall_solver_dir.join("solve.py"),
            "def solve():\n    raise NotImplementedError\n",
        )
        .map_err(|e| CtfError::io("write template solve.py", e))?;

        backend.with_db(|db| {
            db.upsert_challenge(&Challenge {
                id: cid.clone(),
                name: String::from("slot-prio"),
                category: String::from("crypto"),
                canonical_category: String::from("crypto"),
                local_dir: Some(String::from(chall_rel)),
                ..Challenge::default()
            })
        })?;

        let worker_dir = tmp
            .path()
            .join(".ctf-bot")
            .join("workers")
            .join("crypto_slot-prio");
        let slot_1_dir = worker_dir.join("slot_1");
        std::fs::create_dir_all(&slot_1_dir).map_err(|e| CtfError::io("mkdir slot_1", e))?;
        std::fs::write(worker_dir.join("solve.py"), "print('worker_root')\n")
            .map_err(|e| CtfError::io("write worker solve.py", e))?;
        std::fs::write(slot_1_dir.join("solve.py"), "print('slot_1_solver')\n")
            .map_err(|e| CtfError::io("write slot_1 solve.py", e))?;

        let slot1 = backend.read_worker_solver_file(&cid, Path::new("solve.py"), Some(1))?;
        assert_eq!(
            slot1.as_ref().map(|r| r.source.as_str()),
            Some("print('slot_1_solver')\n")
        );
        assert_eq!(
            slot1.as_ref().map(|r| r.resolved_path.as_str()),
            Some(".ctf-bot/workers/crypto_slot-prio/slot_1/solve.py")
        );

        let slot0_missing =
            backend.read_worker_solver_file(&cid, Path::new("solve.py"), Some(0))?;
        assert!(slot0_missing.is_none());

        assert!(
            backend
                .read_worker_solver_file(&cid, Path::new("slot_1/solve.py"), Some(0))
                .is_err()
        );
        assert!(
            backend
                .read_worker_solver_file(&cid, Path::new("../slot_1/solve.py"), Some(0))
                .is_err()
        );
        assert!(
            backend
                .read_worker_solver_file(&cid, Path::new(".agents/solve.py"), Some(1))
                .is_err()
        );

        let unslotted_worker =
            backend.read_worker_solver_file(&cid, Path::new("solve.py"), None)?;
        assert_eq!(
            unslotted_worker.as_ref().map(|r| r.source.as_str()),
            Some("print('worker_root')\n")
        );

        std::fs::remove_file(worker_dir.join("solve.py"))
            .map_err(|e| CtfError::io("remove worker solve.py", e))?;
        let template_fallback =
            backend.read_worker_solver_file(&cid, Path::new("solve.py"), None)?;
        assert_eq!(
            template_fallback.as_ref().map(|r| r.source.as_str()),
            Some("def solve():\n    raise NotImplementedError\n")
        );

        std::fs::remove_file(chall_solver_dir.join("solve.py"))
            .map_err(|e| CtfError::io("remove template solve.py", e))?;
        let chall_root_fallback =
            backend.read_worker_solver_file(&cid, Path::new("solve.py"), None)?;
        assert_eq!(
            chall_root_fallback.as_ref().map(|r| r.source.as_str()),
            Some("print('chall_root')\n")
        );
        Ok(())
    }

    #[test]
    fn workspace_backend_stage_plan_witness_playbook_scheduler_and_cancel() -> CtfResult<()> {
        use ctf_bot::bus::TechniqueState;
        use ctf_bot::orchestrator::WorkerStatusSnapshot;
        use ctf_bot::planner::SafeRephraseTier;
        use ctf_solver::escalate::{EscalateTask, PolicyMode, StageNode, VerifierKind};
        use ctf_storage::db::SolverPlaybookRecord;

        let tmp = tempfile::tempdir()?;
        let backend = WorkspaceMcpBackend::open(tmp.path())?;
        let cid = ChallengeId::from("crypto-stage-1");

        let plan = StagePlan {
            schema_version: 2,
            plan_id: String::from("plan-1"),
            policy: PolicyMode::TruthfulQuarantine,
            representation: None,
            reframe_mode: None,
            compose: None,
            stages: vec![StageNode {
                stage_id: String::from("s1"),
                label: String::from("Factor"),
                depends_on: Vec::new(),
                shared_vars: vec![String::from("p")],
                produces: Vec::new(),
                consumes: Vec::new(),
                artifact_blake3: None,
                exec_witness: None,
                isolated_dispatch: false,
                input_ports: Vec::new(),
                output_ports: Vec::new(),
                reduction: None,
                assumes: Vec::new(),
                task: EscalateTask {
                    id: String::from("t1"),
                    kind: VerifierKind::PartialFactor,
                    policy: PolicyMode::TruthfulQuarantine,
                    spec: json!({ "n": "143" }),
                    description: None,
                },
            }],
        };
        backend.save_stage_plan(&cid, &plan)?;
        assert_eq!(backend.get_stage_plan(&cid)?, Some(plan));

        let witness = StageWitnessRecord {
            stage_id: String::from("s1"),
            plan_id: String::from("plan-1"),
            task_id: String::from("t1"),
            kind: VerifierKind::PartialFactor,
            policy: PolicyMode::TruthfulQuarantine,
            verified: true,
            checked_constraints: 2,
            reason: String::from("ok"),
            witness_blake3: String::from("abcd"),
            witness: json!({ "factors": [11, 13] }),
            metrics: std::collections::BTreeMap::new(),
            verified_at_unix: 100,
            exec_receipt: None,
        };
        backend.record_stage_witness(&cid, &witness)?;
        let listed = backend.list_stage_witnesses(&cid)?;
        assert_eq!(listed.len(), 1);
        assert_eq!(listed.first().map(|w| w.stage_id.as_str()), Some("s1"));

        let bus_events = backend.poll_bus(&cid, 0)?;
        assert!(bus_events.iter().any(|e| e.kind == "stage_planned"));
        assert!(bus_events.iter().any(|e| e.kind == "stage_witness_verified"));

        backend.with_db(|db| {
            db.upsert_playbook(&SolverPlaybookRecord {
                key: String::from("crypto-coppersmith"),
                category: String::from("crypto"),
                title: String::from("Small Roots"),
                body: String::from("Build lattice basis with flatter."),
                tags: vec![String::from("rsa")],
                success_count: 5,
                updated_at: 100,
            })
        })?;
        let pb = backend.get_playbook("crypto")?;
        assert!(pb.as_deref().is_some_and(|s| s.contains("Small Roots")));
        assert!(backend.get_playbook("nonexistent")?.is_none());

        let layout = BotWorkspaceLayout::new(tmp.path());
        layout.ensure_base_dirs()?;
        let mut snap = BotStateSnapshot::default();
        snap.workers.insert(
            String::from("c1"),
            WorkerStatusSnapshot {
                challenge_id: ChallengeId::from("c1"),
                challenge_name: String::from("RSA"),
                category: String::from("crypto"),
                state: ChallengeBotState::SpeculativeRunning {
                    attempt: 1,
                    epoch: 1,
                    model: String::from("gemini-4-hydrogen-high"),
                },
                technique_state: TechniqueState::Idle,
                attempt: 1,
                epoch: 1,
                active_model: String::from("gemini-4-hydrogen-high"),
                tokens_used: 0,
                rephrase_tier: SafeRephraseTier::None,
                telemetry: None,
                updated_at_unix: 100,
                started_at_unix: 90,
                parallel_solvers: 1,
                scout_count: 1,
                active_pids: Vec::new(),
                last_failure_reason: None,
                pairs: Vec::new(),
                owner_pid: None,
                stage_progress: None,
                open_world_mode: false,
                raw_category_label: None,
            },
        );
        snap.workers.insert(
            String::from("c2"),
            WorkerStatusSnapshot {
                challenge_id: ChallengeId::from("c2"),
                challenge_name: String::from("Heap"),
                category: String::from("pwn"),
                state: ChallengeBotState::Queued,
                technique_state: TechniqueState::Idle,
                attempt: 0,
                epoch: 0,
                active_model: String::new(),
                tokens_used: 0,
                rephrase_tier: SafeRephraseTier::None,
                telemetry: None,
                updated_at_unix: 100,
                started_at_unix: 0,
                parallel_solvers: 1,
                scout_count: 1,
                active_pids: Vec::new(),
                last_failure_reason: None,
                pairs: Vec::new(),
                owner_pid: None,
                stage_progress: None,
                open_world_mode: false,
                raw_category_label: None,
            },
        );
        snap.save(&layout.state_path())?;

        let sched = backend.scheduler_status();
        assert_eq!(sched.running_count, 1);
        assert_eq!(sched.queued_count, 1);
        assert_eq!(sched.active_by_category.get("crypto").copied(), Some(1));

        assert!(backend.cancel_worker(&cid, CancelReason::UserRequested)?);
        assert!(!backend.cancel_worker(&cid, CancelReason::UserRequested)?);
        Ok(())
    }

    #[test]
    fn workspace_backend_isolates_slot_stage_plans_witnesses_and_persists_witness_file()
    -> CtfResult<()> {
        use ctf_solver::escalate::{EscalateTask, PolicyMode, StageNode, VerifierKind};

        let tmp = tempfile::tempdir()?;
        let backend = WorkspaceMcpBackend::open(tmp.path())?;
        let cid = ChallengeId::from("crypto/slot-iso");

        let shared_plan = StagePlan {
            schema_version: 2,
            plan_id: String::from("shared-plan"),
            policy: PolicyMode::TruthfulQuarantine,
            representation: None,
            reframe_mode: None,
            compose: None,
            stages: vec![StageNode {
                stage_id: String::from("s1"),
                label: String::from("Shared Factor"),
                depends_on: Vec::new(),
                shared_vars: Vec::new(),
                produces: Vec::new(),
                consumes: Vec::new(),
                artifact_blake3: None,
                exec_witness: None,
                isolated_dispatch: false,
                input_ports: Vec::new(),
                output_ports: Vec::new(),
                reduction: None,
                assumes: Vec::new(),
                task: EscalateTask {
                    id: String::from("t1"),
                    kind: VerifierKind::PartialFactor,
                    policy: PolicyMode::TruthfulQuarantine,
                    spec: json!({ "n": "143" }),
                    description: None,
                },
            }],
        };
        backend.save_stage_plan_for_slot(&cid, None, &shared_plan)?;
        assert_eq!(
            backend.get_stage_plan_for_slot(&cid, Some(0))?,
            Some(shared_plan.clone())
        );

        let mut slot0_plan = shared_plan.clone();
        slot0_plan.plan_id = String::from("slot0-plan");
        backend.save_stage_plan_for_slot(&cid, Some(0), &slot0_plan)?;
        assert_eq!(
            backend
                .get_stage_plan_for_slot(&cid, Some(0))?
                .map(|p| p.plan_id),
            Some(String::from("slot0-plan"))
        );
        assert_eq!(
            backend
                .get_stage_plan_for_slot(&cid, Some(1))?
                .map(|p| p.plan_id),
            Some(String::from("shared-plan"))
        );

        let ok_witness = StageWitnessRecord {
            stage_id: String::from("s1"),
            plan_id: String::from("slot0-plan"),
            task_id: String::from("t1"),
            kind: VerifierKind::PartialFactor,
            policy: PolicyMode::TruthfulQuarantine,
            verified: true,
            checked_constraints: 2,
            reason: String::from("ok"),
            witness_blake3: String::from("hash-good"),
            witness: json!({ "factors": [11, 13] }),
            metrics: std::collections::BTreeMap::new(),
            verified_at_unix: 100,
            exec_receipt: None,
        };
        backend.record_stage_witness_for_slot(&cid, Some(0), &ok_witness)?;

        let bad_witness = StageWitnessRecord {
            verified: false,
            witness_blake3: String::from("hash-bad"),
            reason: String::from("failed retry"),
            ..ok_witness.clone()
        };
        backend.record_stage_witness_for_slot(&cid, Some(0), &bad_witness)?;

        let slot0_witnesses = backend.list_stage_witnesses_for_slot(&cid, Some(0))?;
        assert_eq!(slot0_witnesses.len(), 1);
        assert_eq!(
            slot0_witnesses
                .first()
                .map(|w| (w.verified, w.witness_blake3.as_str())),
            Some((true, "hash-good"))
        );

        let unverified_s2 = StageWitnessRecord {
            stage_id: String::from("s2"),
            task_id: String::from("t2"),
            verified: false,
            witness_blake3: String::from("hash-unverified-s2"),
            reason: String::from("not yet solved"),
            ..ok_witness.clone()
        };
        backend.record_stage_witness_for_slot(&cid, Some(0), &unverified_s2)?;

        let slot0_after_s2 = backend.list_stage_witnesses_for_slot(&cid, Some(0))?;
        assert_eq!(slot0_after_s2.len(), 2);

        let slot1_witnesses = backend.list_stage_witnesses_for_slot(&cid, Some(1))?;
        assert_eq!(slot1_witnesses.len(), 1);
        assert_eq!(
            slot1_witnesses
                .first()
                .map(|w| (w.stage_id.as_str(), w.verified, w.witness_blake3.as_str())),
            Some(("s1", true, "hash-good"))
        );

        let witness_file = tmp
            .path()
            .join(".ctf-bot")
            .join("workers")
            .join("crypto_slot-iso")
            .join("slot_0")
            .join("stages")
            .join("s1")
            .join("witness.json");
        assert!(witness_file.is_file());
        let witness_json: Value = serde_json::from_str(
            &std::fs::read_to_string(&witness_file)
                .map_err(|e| CtfError::io("read witness.json", e))?,
        )
        .map_err(|e| CtfError::internal(e.to_string()))?;
        assert_eq!(
            witness_json.get("stage_id").and_then(Value::as_str),
            Some("s1")
        );
        assert_eq!(
            witness_json.get("source_slot").and_then(Value::as_u64),
            Some(0)
        );
        Ok(())
    }

    #[test]
    fn workspace_backend_migrates_legacy_v3_stage_tables_preserving_shared_rows() -> CtfResult<()> {
        let tmp = tempfile::tempdir()?;
        let db_path = tmp.path().join(".ctf").join("workspace.db");
        {
            let db = WorkspaceDb::open(tmp.path())?;
            db.connection()
                .execute_batch(
                    "DROP TABLE escalate_stage_plans;
                     DROP TABLE escalate_stage_witnesses;
                     CREATE TABLE escalate_stage_plans (
                         challenge_id TEXT PRIMARY KEY,
                         plan_json TEXT NOT NULL,
                         updated_at TEXT NOT NULL
                     );
                     CREATE TABLE escalate_stage_witnesses (
                         challenge_id TEXT NOT NULL,
                         stage_id TEXT NOT NULL,
                         record_json TEXT NOT NULL,
                         verified INTEGER NOT NULL,
                         updated_at TEXT NOT NULL,
                         PRIMARY KEY (challenge_id, stage_id)
                     );
                     INSERT INTO escalate_stage_plans (challenge_id, plan_json, updated_at)
                     VALUES ('c-legacy', '{\"plan_id\":\"legacy-p\",\"stages\":[]}', '2026-01-01T00:00:00Z');
                     INSERT INTO escalate_stage_witnesses (challenge_id, stage_id, record_json, verified, updated_at)
                     VALUES ('c-legacy', 's1', '{\"stage_id\":\"s1\"}', 1, '2026-01-01T00:00:00Z');
                     PRAGMA user_version = 3;",
                )
                .map_err(|e| CtfError::storage(format!("seed legacy v3: {e}")))?;
        }
        let migrated = WorkspaceDb::open_path(&db_path)?;
        assert_eq!(
            migrated.schema_version()?,
            ctf_storage::db::DB_SCHEMA_VERSION
        );
        let cid = ChallengeId::from("c-legacy");
        assert_eq!(
            migrated.get_stage_plan_for_slot(&cid, Some(0))?.as_deref(),
            Some(r#"{"plan_id":"legacy-p","stages":[]}"#)
        );
        migrated.save_stage_plan_for_slot(&cid, Some(0), r#"{"plan_id":"slot0-p","stages":[]}"#)?;
        assert_eq!(
            migrated.get_stage_plan_for_slot(&cid, Some(0))?.as_deref(),
            Some(r#"{"plan_id":"slot0-p","stages":[]}"#)
        );
        assert_eq!(
            migrated.get_stage_plan_for_slot(&cid, Some(1))?.as_deref(),
            Some(r#"{"plan_id":"legacy-p","stages":[]}"#)
        );
        let shared_w = migrated.list_stage_witnesses(&cid)?;
        assert_eq!(shared_w.len(), 1);
        assert_eq!(shared_w.first().map(|w| w.verified), Some(true));
        Ok(())
    }

    #[test]
    fn workspace_backend_falls_back_to_disk_stage_ledger_and_emits_deserializable_witness_bus()
    -> CtfResult<()> {
        use ctf_bot::stages::VerifiedStageWitness;
        use ctf_solver::escalate::{EscalateTask, PolicyMode, StageNode, VerifierKind};

        let tmp = tempfile::tempdir()?;
        let backend = WorkspaceMcpBackend::open(tmp.path())?;
        let cid = ChallengeId::from("crypto/disk-fallback");
        let slot0_dir = tmp
            .path()
            .join(".ctf-bot")
            .join("workers")
            .join("crypto_disk-fallback")
            .join("slot_0");
        std::fs::create_dir_all(&slot0_dir)
            .map_err(|e| CtfError::io("mkdir slot_0", e))?;

        let disk_plan = StagePlan {
            schema_version: 2,
            plan_id: String::from("decomp-plan"),
            policy: PolicyMode::TruthfulQuarantine,
            representation: None,
            reframe_mode: None,
            compose: None,
            stages: vec![StageNode {
                stage_id: String::from("s1"),
                label: String::from("Seeded Stage"),
                depends_on: Vec::new(),
                shared_vars: Vec::new(),
                produces: Vec::new(),
                consumes: Vec::new(),
                artifact_blake3: None,
                exec_witness: None,
                isolated_dispatch: false,
                input_ports: Vec::new(),
                output_ports: Vec::new(),
                reduction: None,
                assumes: Vec::new(),
                task: EscalateTask {
                    id: String::from("t1"),
                    kind: VerifierKind::PartialFactor,
                    policy: PolicyMode::TruthfulQuarantine,
                    spec: json!({ "n": "143" }),
                    description: None,
                },
            }],
        };
        let ledger_json = serde_json::to_string_pretty(&json!({ "plan": disk_plan }))
            .map_err(|e| CtfError::internal(e.to_string()))?;
        std::fs::write(slot0_dir.join("stage_ledger.json"), ledger_json)
            .map_err(|e| CtfError::io("write stage_ledger.json", e))?;

        assert_eq!(
            backend.get_stage_plan_for_slot(&cid, Some(0))?.map(|p| p.plan_id),
            Some(String::from("decomp-plan"))
        );

        let mut metrics = std::collections::BTreeMap::new();
        metrics.insert(String::from("spec_blake3"), String::from("spec-hash-123"));
        metrics.insert(String::from("elapsed_ms"), String::from("12"));
        let witness = StageWitnessRecord {
            stage_id: String::from("s1"),
            plan_id: String::from("decomp-plan"),
            task_id: String::from("t1"),
            kind: VerifierKind::PartialFactor,
            policy: PolicyMode::TruthfulQuarantine,
            verified: true,
            checked_constraints: 1,
            reason: String::from("verified"),
            witness_blake3: String::from("cand-hash-456"),
            witness: json!({ "factors": [11, 13] }),
            metrics,
            verified_at_unix: 1_700_000_000,
            exec_receipt: None,
        };
        backend.record_stage_witness_for_slot(&cid, Some(0), &witness)?;

        let events = backend.poll_bus(&cid, 0)?;
        let witness_ev = events
            .iter()
            .find(|e| e.kind == "stage_witness_verified")
            .ok_or_else(|| CtfError::internal("missing stage_witness_verified bus event"))?;
        let parsed: VerifiedStageWitness = serde_json::from_value(witness_ev.payload.clone())
            .map_err(|e| CtfError::internal(format!("VerifiedStageWitness decode failed: {e}")))?;
        assert_eq!(parsed.stage_id, "s1");
        assert_eq!(parsed.spec_blake3, "spec-hash-123");
        assert_eq!(parsed.verified_at_unix, 1_700_000_000);
        assert_eq!(parsed.witness_relpath, "stages/s1/witness.json");
        assert_eq!(
            parsed.metrics.get("elapsed_ms").map(String::as_str),
            Some("12")
        );
        assert_eq!(parsed.source_slot, Some(0));
        Ok(())
    }

    #[test]
    fn workspace_backend_binary_cache_roundtrip_is_lazy_and_blocks_traversal() -> CtfResult<()> {
        use ctf_core::binary_cache::BinarySymbolEntry;

        let tmp = tempfile::tempdir()?;
        let backend = WorkspaceMcpBackend::open(tmp.path())?;
        let chall_dir = tmp.path().join("pwn").join("vault");
        let files_dir = chall_dir.join("files");
        std::fs::create_dir_all(&files_dir).map_err(|e| CtfError::io("mkdir files", e))?;

        let bin_bytes = b"\x7fELF\x02\x01\x01\x00vault-primary-binary-payload";
        let bin_path = files_dir.join("vault");
        std::fs::write(&bin_path, bin_bytes).map_err(|e| CtfError::io("write bin", e))?;
        let libc_path = files_dir.join("libc.so.6");
        std::fs::write(&libc_path, b"\x7fELF\x02\x01\x01\x00libc-shared-library")
            .map_err(|e| CtfError::io("write libc", e))?;
        let expected_digest = blake3::hash(bin_bytes).to_hex().to_string();

        let auto_resolved = backend.resolve_binary_blake3(Path::new("pwn/vault"), None)?;
        assert_eq!(
            auto_resolved,
            Some((expected_digest.clone(), String::from("vault")))
        );

        let explicit_resolved = backend.resolve_binary_blake3(&chall_dir, Some("vault"))?;
        assert_eq!(
            explicit_resolved,
            Some((expected_digest.clone(), String::from("vault")))
        );

        assert!(
            backend
                .resolve_binary_blake3(&chall_dir, Some("../../etc/passwd"))
                .is_err()
        );

        assert!(backend.get_binary_analysis(&expected_digest)?.is_none());

        let mut entry = BinaryAnalysisCacheEntry::new(expected_digest.clone(), "vault");
        entry.arch = Some(String::from("x86_64"));
        entry.symbols.push(BinarySymbolEntry {
            name: String::from("win"),
            address: String::from("0x401337"),
            kind: String::from("func"),
        });
        entry.notes.push(String::from("uses gets() on 64-byte buffer"));

        let (stored, outcome) = backend.put_binary_analysis(entry)?;
        assert!(outcome.created);
        assert_eq!(outcome.symbols_added, 1);
        assert_eq!(stored.blake3, expected_digest);

        let fetched = backend
            .get_binary_analysis(&expected_digest)?
            .ok_or_else(|| CtfError::internal("expected cached binary entry"))?;
        assert_eq!(fetched.binary_name, "vault");
        assert_eq!(fetched.symbols.len(), 1);

        assert!(
            !tmp.path().join(".ctf").join("workspace.db").exists(),
            "binary cache operations must keep workspace.db lazy"
        );
        Ok(())
    }

    #[test]
    fn workspace_backend_persists_and_reads_typed_disproved_kinds_without_migration() -> CtfResult<()> {
        let tmp = tempfile::tempdir()?;
        let backend = WorkspaceMcpBackend::open(tmp.path())?;
        let cid = ChallengeId::from("crypto/typed-hyp");

        backend.record_hypothesis_with_kind(
            &cid,
            DisprovedHypothesis {
                hypothesis: String::from("Tried simple single-byte XOR"),
                evidence: String::from("Chi-squared score flat across 256 keys"),
            },
            DisprovedKind::TriedMiss,
        )?;
        backend.record_hypothesis_with_kind(
            &cid,
            DisprovedHypothesis {
                hypothesis: String::from("Small e=3 cube root"),
                evidence: String::from("Confirmed m^3 > N symbolically"),
            },
            DisprovedKind::DisprovedMathematical,
        )?;
        backend.record_hypothesis(
            &cid,
            DisprovedHypothesis {
                hypothesis: String::from("Padding oracle on /api"),
                evidence: String::from("Constant 400 error body observed"),
            },
        )?;

        let raw_rows = backend.with_db(|db| db.list_hypotheses(&cid))?;
        assert_eq!(raw_rows.len(), 3);
        let statuses: Vec<&str> = raw_rows.iter().map(|r| r.status.as_str()).collect();
        assert!(statuses.contains(&"tried_miss"));
        assert_eq!(statuses.iter().filter(|&&s| s == "disproved").count(), 2);

        let typed = backend.list_hypotheses_with_kind(&cid);
        assert_eq!(typed.len(), 3);
        assert!(typed.iter().any(|(h, k)| {
            h.hypothesis == "Tried simple single-byte XOR" && *k == DisprovedKind::TriedMiss
        }));
        assert!(typed.iter().any(|(h, k)| {
            h.hypothesis == "Small e=3 cube root" && *k == DisprovedKind::DisprovedMathematical
        }));
        assert!(typed.iter().any(|(h, k)| {
            h.hypothesis == "Padding oracle on /api" && *k == DisprovedKind::DisprovedConditional
        }));

        let hard_disproved = backend.list_hypotheses(&cid);
        assert_eq!(hard_disproved.len(), 2);
        assert!(
            hard_disproved
                .iter()
                .all(|h| h.hypothesis != "Tried simple single-byte XOR")
        );

        let bus_events = backend.poll_bus(&cid, 0)?;
        assert!(bus_events.iter().any(|ev| {
            ev.kind == "dead_end"
                && ev.payload.get("kind").and_then(Value::as_str) == Some("tried_miss")
        }));
        assert!(bus_events.iter().any(|ev| {
            ev.kind == "dead_end"
                && ev.payload.get("kind").and_then(Value::as_str) == Some("disproved_mathematical")
        }));
        Ok(())
    }

    #[test]
    fn get_playbook_caps_at_4000_chars_and_sorts_by_success_and_recency() -> CtfResult<()> {
        use ctf_storage::db::SolverPlaybookRecord;
        let tmp = tempfile::tempdir().map_err(|e| CtfError::io("tempdir", e))?;
        let backend = WorkspaceMcpBackend::open(tmp.path())?;
        backend.with_db(|db| {
            db.upsert_playbook(&SolverPlaybookRecord {
                key: String::from("p_low"),
                category: String::from("crypto"),
                title: String::from("Low Wins"),
                body: "x".repeat(2500),
                tags: vec![String::from("crypto")],
                success_count: 1,
                updated_at: 200,
            })?;
            db.upsert_playbook(&SolverPlaybookRecord {
                key: String::from("p_high_old"),
                category: String::from("crypto"),
                title: String::from("High Old"),
                body: "y".repeat(2200),
                tags: vec![String::from("crypto")],
                success_count: 5,
                updated_at: 100,
            })?;
            db.upsert_playbook(&SolverPlaybookRecord {
                key: String::from("p_high_new"),
                category: String::from("crypto"),
                title: String::from("High New"),
                body: "z".repeat(2200),
                tags: vec![String::from("crypto")],
                success_count: 5,
                updated_at: 500,
            })?;
            Ok(())
        })?;
        let rendered = backend
            .get_playbook("crypto")?
            .ok_or_else(|| CtfError::internal("expected crypto playbook"))?;
        assert!(rendered.chars().count() <= 4_000);
        let pos_new = rendered
            .find("High New")
            .ok_or_else(|| CtfError::internal("missing High New"))?;
        assert_eq!(pos_new, 2);
        assert!(!rendered.contains("Low Wins"));
        Ok(())
    }

    #[test]
    fn workspace_backend_preserves_full_live_witness_fields_and_shares_across_slots() -> CtfResult<()> {
        use ctf_bot::orchestrator::extract_target_endpoint_identity;
        use ctf_bot::stages::VerifiedStageWitness;
        use ctf_core::models::{Challenge, ContainerInfo, ContainerStatus, SolveState};
        use ctf_solver::escalate::{
            EscalateTask, ExecutionWitnessReceipt, LocalExecExpectation, PolicyMode, StageNode,
            VerifierKind,
        };

        let tmp = tempfile::tempdir()?;
        let backend = WorkspaceMcpBackend::open(tmp.path())?;
        let cid = ChallengeId::from("web/live-witness");

        let challenge = Challenge {
            id: cid.clone(),
            name: String::from("Live Witness"),
            category: String::from("web"),
            canonical_category: String::from("web"),
            points: 300,
            solve_state: SolveState::Unsolved,
            connection_info: Some(String::from("http://127.0.0.1:1337")),
            container: Some(ContainerInfo {
                status: ContainerStatus::Running,
                endpoint: Some(String::from("http://127.0.0.1:1337")),
                ..ContainerInfo::default()
            }),
            ..Challenge::default()
        };
        backend.with_db(|db| db.upsert_challenge(&challenge))?;

        let work_item = ChallengeWorkItem {
            challenge,
            challenge_dir: tmp.path().to_path_buf(),
            triage: None,
            literal_files: Vec::new(),
            literal_urls: Vec::new(),
            shared_findings: Vec::new(),
            disproved_hypotheses: Vec::new(),
            playbook_md: None,
            flag_format: None,
            flag_regex: None,
            solver_relpath: String::from("solve.py"),
            score_inputs: TriageScoreInputs::default(),
            mcp_token: String::new(),
            mcp_secret: None,
            initial_stage_plan: None,
            initial_stage_witnesses: Vec::new(),
        };
        let expected_epoch = extract_target_endpoint_identity(&work_item)
            .map(|id| id.endpoint_hash)
            .ok_or_else(|| CtfError::internal("expected live endpoint identity"))?;

        let plan = StagePlan {
            schema_version: 2,
            plan_id: String::from("live-plan"),
            policy: PolicyMode::TruthfulQuarantine,
            representation: None,
            reframe_mode: None,
            compose: None,
            stages: vec![StageNode {
                stage_id: String::from("s_live"),
                label: String::from("Live Session Leak"),
                depends_on: Vec::new(),
                shared_vars: Vec::new(),
                produces: vec![String::from("session_cookie")],
                consumes: Vec::new(),
                artifact_blake3: None,
                exec_witness: Some(LocalExecExpectation {
                    runner: Some(String::from("python3")),
                    harness_relpath: Some(String::from("probes/leak_cookie.py")),
                    required_artifacts: Vec::new(),
                    timeout_secs: Some(20),
                    expected_exit_code: Some(0),
                }),
                isolated_dispatch: false,
                input_ports: Vec::new(),
                output_ports: Vec::new(),
                reduction: None,
                assumes: Vec::new(),
                task: EscalateTask {
                    id: String::from("t_live"),
                    kind: VerifierKind::LocalCommandWitness,
                    policy: PolicyMode::TruthfulQuarantine,
                    spec: json!({
                        "runner": "python3",
                        "harness_relpath": "probes/leak_cookie.py"
                    }),
                    description: None,
                },
            }],
        };
        backend.save_stage_plan_for_slot(&cid, None, &plan)?;

        let mut metrics = std::collections::BTreeMap::new();
        metrics.insert(String::from("spec_blake3"), String::from("spec-live-1"));

        let failed_slot0 = StageWitnessRecord {
            stage_id: String::from("s_live"),
            plan_id: String::from("live-plan"),
            task_id: String::from("t_live"),
            kind: VerifierKind::LocalCommandWitness,
            policy: PolicyMode::TruthfulQuarantine,
            verified: false,
            checked_constraints: 0,
            reason: String::from("initial miss"),
            witness_blake3: String::from("cand-fail"),
            witness: json!({}),
            metrics: metrics.clone(),
            verified_at_unix: 1_700_000_010,
            exec_receipt: None,
        };
        backend.record_stage_witness_for_slot(&cid, Some(0), &failed_slot0)?;

        let receipt = ExecutionWitnessReceipt {
            runner: String::from("python3"),
            harness_relpath: String::from("probes/leak_cookie.py"),
            harness_blake3: String::from("harness-hash-abc"),
            stdout_blake3: String::from("stdout-hash-def"),
            sandbox_backend: String::from("local"),
            exit_code: 0,
            duration_ms: Some(150),
            artifact_digests: std::collections::BTreeMap::new(),
            observed_summary: Some(String::from("session cookie verified")),
            solver_blake3: None,
        };
        let ok_slot1 = StageWitnessRecord {
            stage_id: String::from("s_live"),
            plan_id: String::from("live-plan"),
            task_id: String::from("t_live"),
            kind: VerifierKind::LocalCommandWitness,
            policy: PolicyMode::TruthfulQuarantine,
            verified: true,
            checked_constraints: 3,
            reason: String::from("live harness verified"),
            witness_blake3: String::from("cand-ok"),
            witness: json!({
                "exports": {
                    "session_cookie": "sess_abc123",
                    "uid": 1
                }
            }),
            metrics,
            verified_at_unix: 1_700_000_050,
            exec_receipt: Some(receipt.clone()),
        };
        backend.record_stage_witness_for_slot(&cid, Some(1), &ok_slot1)?;

        let slot0_list = backend.list_stage_witnesses_for_slot(&cid, Some(0))?;
        assert_eq!(slot0_list.len(), 1);
        assert_eq!(
            slot0_list
                .first()
                .map(|w| (w.verified, w.witness_blake3.as_str())),
            Some((true, "cand-ok"))
        );
        assert_eq!(
            slot0_list.first().and_then(|w| w.exec_receipt.as_ref()),
            Some(&receipt)
        );

        let shared_list = backend.list_stage_witnesses_for_slot(&cid, None)?;
        assert_eq!(shared_list.len(), 1);
        assert_eq!(shared_list.first().map(|w| w.verified), Some(true));

        let witness_file = tmp
            .path()
            .join(".ctf-bot")
            .join("workers")
            .join("web_live-witness")
            .join("slot_1")
            .join("stages")
            .join("s_live")
            .join("witness.json");
        assert!(witness_file.is_file());
        let file_val: Value = serde_json::from_str(
            &std::fs::read_to_string(&witness_file)
                .map_err(|e| CtfError::io("read witness.json", e))?,
        )
        .map_err(|e| CtfError::internal(e.to_string()))?;
        assert_eq!(
            file_val.get("instance_epoch_hash").and_then(Value::as_str),
            Some(expected_epoch.as_str())
        );
        assert_eq!(
            file_val.get("instance_bound").and_then(Value::as_bool),
            Some(true)
        );
        assert!(
            file_val
                .get("exports_preview")
                .and_then(Value::as_str)
                .is_some_and(|s| s.contains("session_cookie"))
        );
        assert_eq!(
            file_val.get("harness_relpath").and_then(Value::as_str),
            Some("probes/leak_cookie.py")
        );
        assert_eq!(
            file_val
                .get("exec_receipt")
                .and_then(|v| v.get("harness_blake3"))
                .and_then(Value::as_str),
            Some("harness-hash-abc")
        );

        let events = backend.poll_bus(&cid, 0)?;
        let witness_ev = events
            .iter()
            .find(|e| e.kind == "stage_witness_verified")
            .ok_or_else(|| CtfError::internal("missing stage_witness_verified bus event"))?;
        let parsed: VerifiedStageWitness = serde_json::from_value(witness_ev.payload.clone())
            .map_err(|e| CtfError::internal(format!("VerifiedStageWitness decode failed: {e}")))?;
        assert_eq!(
            parsed.instance_epoch_hash.as_deref(),
            Some(expected_epoch.as_str())
        );
        assert!(parsed.instance_bound);
        assert!(
            parsed
                .exports_preview
                .as_deref()
                .is_some_and(|s| s.contains("session_cookie"))
        );
        assert_eq!(
            parsed.harness_relpath.as_deref(),
            Some("probes/leak_cookie.py")
        );
        assert_eq!(parsed.source_slot, Some(1));
        assert_eq!(
            witness_ev
                .payload
                .get("exec_receipt")
                .and_then(|v| v.get("stdout_blake3"))
                .and_then(Value::as_str),
            Some("stdout-hash-def")
        );
        Ok(())
    }

    #[test]
    fn workspace_backend_live_verify_isolated_full_and_mcp_diagnosis() -> CtfResult<()> {
        use ctf_core::models::{Challenge, SolveState};
        use ctf_solver::mcp::{JsonRpcRequest, McpServer, McpWorkerSubrole, ScopedMcpClaims};

        let tmp = tempfile::tempdir()?;
        let backend = WorkspaceMcpBackend::open(tmp.path())?;
        let cid = ChallengeId::from("crypto/live-verify");
        let chall_rel = Path::new("crypto").join("live-verify");
        let chall_dir = tmp.path().join(&chall_rel);
        std::fs::create_dir_all(&chall_dir).map_err(|e| CtfError::io("mkdir chall", e))?;

        let raw_flag = b"TESTCTF{live_verify_ok_777}";
        let xored: Vec<u8> = raw_flag.iter().map(|b| b ^ 0x55).collect();
        std::fs::write(chall_dir.join("cipher.bin"), &xored)
            .map_err(|e| CtfError::io("write cipher.bin", e))?;

        let ok_solver = chall_dir.join("solve_ok.py");
        std::fs::write(
            &ok_solver,
            "data = open('cipher.bin', 'rb').read()\nprint(bytes(b ^ 0x55 for b in data).decode('utf-8', errors='replace'))\n",
        )
        .map_err(|e| CtfError::io("write solve_ok.py", e))?;

        let broken_solver = chall_dir.join("solve_broken.py");
        std::fs::write(&broken_solver, "raise RuntimeError('boom_in_isolated_run')\n")
            .map_err(|e| CtfError::io("write solve_broken.py", e))?;

        backend.with_db(|db| {
            db.set_meta("flag_format", r"^TESTCTF\{[^}]+\}$")?;
            db.upsert_challenge(&Challenge {
                id: cid.clone(),
                name: String::from("Live Verify"),
                category: String::from("crypto"),
                canonical_category: String::from("crypto"),
                points: 100,
                description: String::from("Recover flag in TESTCTF{...} format"),
                solve_state: SolveState::Unsolved,
                local_dir: Some(chall_rel.to_string_lossy().replace('\\', "/")),
                ..Challenge::default()
            })
        })?;

        let iso_ok = backend.verify_solver_live_blocking(&WorkspaceLiveVerifyRequest {
            challenge_id: cid.clone(),
            solver_path: ok_solver.clone(),
            challenge_dir: chall_dir.clone(),
            mode: String::from("isolated"),
            timeout_secs: Some(20),
        })?;
        assert!(iso_ok.passed, "isolated verify failed: {}", iso_ok.summary);
        assert_eq!(iso_ok.mode, "isolated");
        assert!(iso_ok.flag_detected);
        assert!(iso_ok.diagnosis.is_none());
        assert!(!iso_ok.summary.contains("live_verify_ok_777"));

        let full_ok = backend.verify_solver_live_blocking(&WorkspaceLiveVerifyRequest {
            challenge_id: cid.clone(),
            solver_path: ok_solver,
            challenge_dir: chall_dir.clone(),
            mode: String::from("full"),
            timeout_secs: Some(30),
        })?;
        assert!(full_ok.passed, "full verify failed: {}", full_ok.summary);
        assert_eq!(full_ok.mode, "full");
        assert!(full_ok.flag_detected);
        assert!(full_ok.diagnosis.is_none());

        let iso_fail = backend.verify_solver_live_blocking(&WorkspaceLiveVerifyRequest {
            challenge_id: cid.clone(),
            solver_path: broken_solver,
            challenge_dir: chall_dir.clone(),
            mode: String::from("isolated"),
            timeout_secs: Some(20),
        })?;
        assert!(!iso_fail.passed);
        assert!(!iso_fail.flag_detected);
        assert_eq!(
            iso_fail.diagnosis.as_ref().map(|d| d.kind),
            Some(VerifierDiagnosisKind::IsolatedRuntimeError)
        );

        let bad_mode = backend.verify_solver_live_blocking(&WorkspaceLiveVerifyRequest {
            challenge_id: cid.clone(),
            solver_path: chall_dir.join("solve_ok.py"),
            challenge_dir: chall_dir,
            mode: String::from("invalid_mode"),
            timeout_secs: Some(10),
        });
        assert!(matches!(bad_mode, Err(CtfError::Validation { .. })));

        let server = McpServer::new(
            backend,
            ScopedMcpClaims::worker("ws-live", cid.as_str(), "run-live", 100, 3_600)
                .with_slot(None, McpWorkerSubrole::Solver),
        );
        let rpc_ok = server.handle_request(JsonRpcRequest {
            jsonrpc: String::from("2.0"),
            id: Some(json!(1)),
            method: String::from("tools/call"),
            params: Some(json!({
                "name": "ctf_verify_solver",
                "arguments": {
                    "solver_path": "solve_ok.py",
                    "mode": "isolated",
                    "timeout_secs": 20
                }
            })),
        });
        assert!(rpc_ok.error.is_none(), "rpc error: {:?}", rpc_ok.error);
        let sc_ok = rpc_ok
            .result
            .as_ref()
            .and_then(|v| v.get("structuredContent"))
            .ok_or_else(|| CtfError::internal("missing structuredContent"))?;
        assert_eq!(sc_ok.get("passed").and_then(Value::as_bool), Some(true));
        assert_eq!(sc_ok.get("mode").and_then(Value::as_str), Some("isolated"));
        assert_eq!(
            sc_ok.get("flag_detected").and_then(Value::as_bool),
            Some(true)
        );

        let rpc_fail = server.handle_request(JsonRpcRequest {
            jsonrpc: String::from("2.0"),
            id: Some(json!(2)),
            method: String::from("tools/call"),
            params: Some(json!({
                "name": "ctf_verify_solver",
                "arguments": {
                    "solver_path": "solve_broken.py",
                    "mode": "isolated",
                    "timeout_secs": 20
                }
            })),
        });
        assert!(rpc_fail.error.is_none());
        let sc_fail = rpc_fail
            .result
            .as_ref()
            .and_then(|v| v.get("structuredContent"))
            .ok_or_else(|| CtfError::internal("missing structuredContent"))?;
        assert_eq!(sc_fail.get("passed").and_then(Value::as_bool), Some(false));
        assert_eq!(
            sc_fail
                .pointer("/diagnosis/kind")
                .and_then(Value::as_str),
            Some("isolated_runtime_error")
        );
        Ok(())
    }
}
