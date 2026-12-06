use std::collections::{BTreeMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::process::Command as TokioCommand;

use super::run_probe_with_timeout;

const CONTAINER_CMD_TIMEOUT_SECS: u64 = 5;
const CONTAINER_RM_TIMEOUT_SECS: u64 = 10;
const MAX_INSPECT_CONTAINERS: usize = 256;
const MAX_CONTAINER_STDOUT_BYTES: usize = 4 * 1024 * 1024;
const CANARY_MAX_AGE_SECS: i64 = 3_600;

#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ContainerEngine {
    #[default]
    Podman,
    Docker,
}

impl ContainerEngine {
    pub const ALL: &'static [Self] = &[Self::Podman, Self::Docker];

    pub const fn program(self) -> &'static str {
        match self {
            Self::Podman => "podman",
            Self::Docker => "docker",
        }
    }

    pub const fn as_str(self) -> &'static str {
        self.program()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ContainerSnapshot {
    pub engine: ContainerEngine,
    pub id: String,
    pub name: String,
    pub labels: BTreeMap<String, String>,
    pub annotations: BTreeMap<String, String>,
    pub mount_sources: Vec<PathBuf>,
    pub image: Option<String>,
    pub created_unix: Option<i64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TurnContainerSignals {
    pub saw_container_tool: bool,
    pub saw_build: bool,
    pub container_names: Vec<String>,
    pub compose_projects: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContainerAttributionContext {
    pub workspace_root: PathBuf,
    pub owner_pid: u32,
    pub challenge_dir: Option<PathBuf>,
    pub worker_dir: Option<PathBuf>,
    pub signals: TurnContainerSignals,
    pub stopped_owner_pids: Vec<u32>,
}

fn toml_escape_basic(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

pub fn write_podman_containers_conf_override(ws_root: &Path, owner_pid: u32) -> Option<PathBuf> {
    let bot_dir = ws_root.join(".ctf-bot");
    std::fs::create_dir_all(&bot_dir).ok()?;
    let canon_ws = std::fs::canonicalize(ws_root).unwrap_or_else(|_| ws_root.to_path_buf());
    let ws_escaped = toml_escape_basic(&canon_ws.to_string_lossy());
    let conf_path = bot_dir.join("containers_override.conf");
    let content = format!(
        "[containers]\nannotations = [\n  \"ctf-toolkit.managed=true\",\n  \"ctf-toolkit.owner_pid={owner_pid}\",\n  \"ctf-toolkit.workspace={ws_escaped}\",\n]\npids_limit = 256\nshm_size = \"134217728\"\n"
    );
    std::fs::write(&conf_path, content).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&conf_path, std::fs::Permissions::from_mode(0o600));
    }
    Some(conf_path)
}

fn split_shell_segments(command: &str) -> Vec<Vec<String>> {
    let mut segments: Vec<Vec<String>> = Vec::new();
    let mut current_seg: Vec<String> = Vec::new();
    let mut current_tok = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut chars = command.chars().peekable();

    while let Some(ch) = chars.next() {
        if escaped {
            current_tok.push(ch);
            escaped = false;
            continue;
        }
        if !in_single && ch == '\\' {
            escaped = true;
            continue;
        }
        if !in_double && ch == '\'' {
            in_single = !in_single;
            continue;
        }
        if !in_single && ch == '"' {
            in_double = !in_double;
            continue;
        }
        if !in_single && !in_double {
            if ch == ';' || ch == '\n' {
                if !current_tok.is_empty() {
                    current_seg.push(std::mem::take(&mut current_tok));
                }
                if !current_seg.is_empty() {
                    segments.push(std::mem::take(&mut current_seg));
                }
                continue;
            }
            if ch == '&' || ch == '|' {
                if chars.peek().copied() == Some(ch) {
                    let _ = chars.next();
                }
                if !current_tok.is_empty() {
                    current_seg.push(std::mem::take(&mut current_tok));
                }
                if !current_seg.is_empty() {
                    segments.push(std::mem::take(&mut current_seg));
                }
                continue;
            }
            if ch.is_whitespace() {
                if !current_tok.is_empty() {
                    current_seg.push(std::mem::take(&mut current_tok));
                }
                continue;
            }
        }
        current_tok.push(ch);
    }

    if !current_tok.is_empty() {
        current_seg.push(current_tok);
    }
    if !current_seg.is_empty() {
        segments.push(current_seg);
    }
    segments
}

fn push_unique(dst: &mut Vec<String>, value: &str) {
    let trimmed = value.trim().trim_matches('"').trim_matches('\'');
    if !trimmed.is_empty() && !dst.iter().any(|existing| existing == trimmed) {
        dst.push(trimmed.to_owned());
    }
}

fn looks_like_port_mapping(val: &str) -> bool {
    let trimmed = val.trim();
    trimmed.contains(':') || trimmed.chars().all(|c| c.is_ascii_digit())
}

fn token_basename(tok: &str) -> &str {
    Path::new(tok)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(tok)
}

pub fn extract_container_signals_from_commands(commands: &[String]) -> TurnContainerSignals {
    let mut signals = TurnContainerSignals::default();

    for cmd in commands {
        for seg in split_shell_segments(cmd) {
            let mut in_container_cmd = false;
            let mut is_compose = false;
            let mut idx = 0usize;

            while idx < seg.len() {
                let Some(tok) = seg.get(idx) else {
                    break;
                };
                if let Some(proj) = tok.strip_prefix("COMPOSE_PROJECT_NAME=") {
                    push_unique(&mut signals.compose_projects, proj);
                    idx = idx.saturating_add(1);
                    continue;
                }

                let base = token_basename(tok);
                if !in_container_cmd {
                    match base {
                        "podman" | "docker" | "nerdctl" => {
                            signals.saw_container_tool = true;
                            in_container_cmd = true;
                        }
                        "podman-compose" | "docker-compose" => {
                            signals.saw_container_tool = true;
                            in_container_cmd = true;
                            is_compose = true;
                        }
                        "buildah" => {
                            signals.saw_container_tool = true;
                            signals.saw_build = true;
                            in_container_cmd = true;
                        }
                        "buildx" => {
                            signals.saw_container_tool = true;
                            signals.saw_build = true;
                            in_container_cmd = true;
                        }
                        _ => {}
                    }
                    idx = idx.saturating_add(1);
                    continue;
                }

                match tok.as_str() {
                    "compose" => {
                        is_compose = true;
                    }
                    "build" | "buildx" | "bud" | "--build" => {
                        signals.saw_build = true;
                    }
                    "--name" => {
                        if let Some(val) = seg.get(idx.saturating_add(1))
                            && !val.starts_with('-')
                        {
                            push_unique(&mut signals.container_names, val);
                            idx = idx.saturating_add(1);
                        }
                    }
                    "--project-name" => {
                        is_compose = true;
                        if let Some(val) = seg.get(idx.saturating_add(1))
                            && !val.starts_with('-')
                        {
                            push_unique(&mut signals.compose_projects, val);
                            idx = idx.saturating_add(1);
                        }
                    }
                    "-p" if is_compose => {
                        if let Some(val) = seg.get(idx.saturating_add(1))
                            && !val.starts_with('-')
                            && !looks_like_port_mapping(val)
                        {
                            push_unique(&mut signals.compose_projects, val);
                            idx = idx.saturating_add(1);
                        }
                    }
                    _ => {
                        if let Some(val) = tok.strip_prefix("--name=") {
                            push_unique(&mut signals.container_names, val);
                        } else if let Some(val) = tok.strip_prefix("--project-name=") {
                            is_compose = true;
                            push_unique(&mut signals.compose_projects, val);
                        } else if is_compose
                            && let Some(val) = tok.strip_prefix("-p=")
                            && !looks_like_port_mapping(val)
                        {
                            push_unique(&mut signals.compose_projects, val);
                        }
                    }
                }
                idx = idx.saturating_add(1);
            }
        }
    }

    signals
}

fn normalize_path(path: &Path) -> PathBuf {
    if path.as_os_str().is_empty() {
        return PathBuf::new();
    }
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn path_is_within(candidate: &Path, raw_root: &Path, canon_root: &Path) -> bool {
    if candidate.as_os_str().is_empty() || raw_root.as_os_str().is_empty() {
        return false;
    }
    let canon_cand = normalize_path(candidate);
    (!canon_root.as_os_str().is_empty() && canon_cand.starts_with(canon_root))
        || candidate.starts_with(raw_root)
}

fn extract_meta_value<'a>(snap: &'a ContainerSnapshot, key: &str) -> Option<&'a str> {
    snap.annotations
        .get(key)
        .or_else(|| snap.labels.get(key))
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn extract_compose_working_dirs(snap: &ContainerSnapshot) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for key in [
        "com.docker.compose.project.working_dir",
        "io.podman.compose.working_dir",
    ] {
        if let Some(val) = snap
            .labels
            .get(key)
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            dirs.push(PathBuf::from(val));
        }
    }
    if let Some(files) = snap
        .labels
        .get("com.docker.compose.project.config_files")
        .map(String::as_str)
    {
        for part in files.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty()
                && let Some(parent) = Path::new(trimmed).parent()
                && !parent.as_os_str().is_empty()
            {
                dirs.push(parent.to_path_buf());
            }
        }
    }
    dirs
}

pub fn select_containers_to_reap(
    baseline: &HashSet<(ContainerEngine, String)>,
    current: &[ContainerSnapshot],
    ctx: &ContainerAttributionContext,
) -> Vec<(ContainerEngine, String)> {
    let ws_raw = ctx.workspace_root.clone();
    let ws_canon = normalize_path(&ws_raw);

    let scoped_dirs: Vec<(PathBuf, PathBuf)> = [ctx.challenge_dir.as_ref(), ctx.worker_dir.as_ref()]
        .into_iter()
        .flatten()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| (p.clone(), normalize_path(p)))
        .collect();
    let has_narrow_scope = !scoped_dirs.is_empty();

    let effective_scopes: Vec<(PathBuf, PathBuf)> = if has_narrow_scope {
        scoped_dirs.clone()
    } else if !ws_raw.as_os_str().is_empty() {
        vec![(ws_raw.clone(), ws_canon.clone())]
    } else {
        Vec::new()
    };

    let mut selected: Vec<(ContainerEngine, String)> = Vec::new();
    let mut seen: HashSet<(ContainerEngine, String)> = HashSet::new();

    for snap in current {
        let id = snap.id.trim();
        if id.is_empty() {
            continue;
        }
        let key = (snap.engine, id.to_owned());
        if baseline.contains(&key) {
            continue;
        }

        let compose_dirs = extract_compose_working_dirs(snap);

        let rule2_mount = !effective_scopes.is_empty()
            && snap.mount_sources.iter().any(|src| {
                effective_scopes
                    .iter()
                    .any(|(raw, canon)| path_is_within(src, raw, canon))
            });

        let rule3_compose_dir = !effective_scopes.is_empty()
            && compose_dirs.iter().any(|dir| {
                effective_scopes
                    .iter()
                    .any(|(raw, canon)| path_is_within(dir, raw, canon))
            });

        let belongs_to_sibling_scope = has_narrow_scope
            && !ws_raw.as_os_str().is_empty()
            && !rule2_mount
            && !rule3_compose_dir
            && (snap
                .mount_sources
                .iter()
                .any(|src| path_is_within(src, &ws_raw, &ws_canon))
                || compose_dirs
                    .iter()
                    .any(|dir| path_is_within(dir, &ws_raw, &ws_canon)));

        let owner_pid_val =
            extract_meta_value(snap, "ctf-toolkit.owner_pid").and_then(|s| s.parse::<u32>().ok());
        let ws_val = extract_meta_value(snap, "ctf-toolkit.workspace");
        let pid_matches = owner_pid_val.is_some_and(|p| {
            (ctx.owner_pid > 0 && p == ctx.owner_pid) || ctx.stopped_owner_pids.contains(&p)
        });
        let ws_matches = ws_val.is_none_or(|w| {
            ws_raw.as_os_str().is_empty()
                || path_is_within(Path::new(w), &ws_raw, &ws_canon)
                || normalize_path(Path::new(w)) == ws_canon
        });
        let rule1_owner = pid_matches && ws_matches && !belongs_to_sibling_scope;

        let clean_name = snap.name.trim().trim_start_matches('/');
        let rule4_name = !clean_name.is_empty()
            && ctx
                .signals
                .container_names
                .iter()
                .any(|n| n == clean_name);

        let rule5_project = snap
            .labels
            .get("com.docker.compose.project")
            .map(String::as_str)
            .map(str::trim)
            .is_some_and(|proj| {
                !proj.is_empty()
                    && ctx
                        .signals
                        .compose_projects
                        .iter()
                        .any(|p| p == proj)
            });

        if (rule1_owner || rule2_mount || rule3_compose_dir || rule4_name || rule5_project)
            && seen.insert(key.clone())
        {
            selected.push(key);
        }
    }

    selected
}

fn parse_string_map(val: Option<&Value>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some(obj) = val.and_then(Value::as_object) else {
        return out;
    };
    for (k, v) in obj {
        if let Some(s) = v.as_str() {
            out.insert(k.clone(), s.to_owned());
        }
    }
    out
}

pub fn parse_inspect_snapshots(
    engine: ContainerEngine,
    json_text: &str,
) -> Vec<ContainerSnapshot> {
    let Ok(Value::Array(items)) = serde_json::from_str::<Value>(json_text) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(id) = item
            .get("Id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let name = item
            .get("Name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim()
            .trim_start_matches('/')
            .to_owned();
        let labels = parse_string_map(item.pointer("/Config/Labels"));
        let mut annotations = parse_string_map(item.pointer("/Config/Annotations"));
        if annotations.is_empty() {
            annotations = parse_string_map(item.get("Annotations"));
        }
        let mut mount_sources = Vec::new();
        if let Some(mounts) = item.get("Mounts").and_then(Value::as_array) {
            for mount in mounts {
                if let Some(src) = mount
                    .get("Source")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    mount_sources.push(PathBuf::from(src));
                }
            }
        }
        let image = item
            .get("ImageName")
            .or_else(|| item.pointer("/Config/Image"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let created_unix = item
            .get("Created")
            .and_then(Value::as_str)
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.timestamp());

        out.push(ContainerSnapshot {
            engine,
            id: id.to_owned(),
            name,
            labels,
            annotations,
            mount_sources,
            image,
            created_unix,
        });
    }
    out
}

fn read_bounded_reader<R: Read>(mut reader: R, max_bytes: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let remaining = max_bytes.saturating_sub(out.len());
                if remaining > 0 {
                    let take = n.min(remaining);
                    if let Some(chunk) = buf.get(..take) {
                        out.extend_from_slice(chunk);
                    }
                }
            }
        }
    }
    out
}

fn run_command_output_sync(program: &str, args: &[String], timeout: Duration) -> Option<String> {
    let mut child = StdCommand::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout_pipe = child.stdout.take();
    let reader_handle = std::thread::spawn(move || {
        stdout_pipe.map_or_else(Vec::new, |pipe| {
            read_bounded_reader(pipe, MAX_CONTAINER_STDOUT_BYTES)
        })
    });
    let deadline = Instant::now() + timeout;
    let poll_step = Duration::from_millis(20);
    let success = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.success(),
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break false;
                }
                std::thread::sleep(poll_step.min(deadline.saturating_duration_since(now)));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break false;
            }
        }
    };
    let bytes = reader_handle.join().unwrap_or_default();
    success.then(|| String::from_utf8_lossy(&bytes).into_owned())
}

async fn run_command_output_async(
    program: &str,
    args: &[String],
    timeout: Duration,
) -> Option<String> {
    let out = tokio::time::timeout(
        timeout,
        TokioCommand::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

fn list_container_ids_sync(engine: ContainerEngine) -> Vec<String> {
    let args = vec![String::from("ps"), String::from("-aq")];
    let Some(out) =
        run_command_output_sync(engine.program(), &args, Duration::from_secs(CONTAINER_CMD_TIMEOUT_SECS))
    else {
        return Vec::new();
    };
    out.split_whitespace()
        .filter(|s| !s.is_empty())
        .take(MAX_INSPECT_CONTAINERS)
        .map(str::to_owned)
        .collect()
}

async fn list_container_ids_async(engine: ContainerEngine) -> Vec<String> {
    let args = vec![String::from("ps"), String::from("-aq")];
    let Some(out) = run_command_output_async(
        engine.program(),
        &args,
        Duration::from_secs(CONTAINER_CMD_TIMEOUT_SECS),
    )
    .await
    else {
        return Vec::new();
    };
    out.split_whitespace()
        .filter(|s| !s.is_empty())
        .take(MAX_INSPECT_CONTAINERS)
        .map(str::to_owned)
        .collect()
}

fn inspect_all_snapshots_sync() -> Vec<ContainerSnapshot> {
    let mut snapshots = Vec::new();
    for &engine in ContainerEngine::ALL {
        let ids = list_container_ids_sync(engine);
        if ids.is_empty() {
            continue;
        }
        let mut args = Vec::with_capacity(ids.len().saturating_add(1));
        args.push(String::from("inspect"));
        args.extend(ids);
        if let Some(json_text) = run_command_output_sync(
            engine.program(),
            &args,
            Duration::from_secs(CONTAINER_CMD_TIMEOUT_SECS),
        ) {
            snapshots.extend(parse_inspect_snapshots(engine, &json_text));
        }
    }
    snapshots
}

async fn inspect_all_snapshots_async() -> Vec<ContainerSnapshot> {
    let mut snapshots = Vec::new();
    for &engine in ContainerEngine::ALL {
        let ids = list_container_ids_async(engine).await;
        if ids.is_empty() {
            continue;
        }
        let mut args = Vec::with_capacity(ids.len().saturating_add(1));
        args.push(String::from("inspect"));
        args.extend(ids);
        if let Some(json_text) = run_command_output_async(
            engine.program(),
            &args,
            Duration::from_secs(CONTAINER_CMD_TIMEOUT_SECS),
        )
        .await
        {
            snapshots.extend(parse_inspect_snapshots(engine, &json_text));
        }
    }
    snapshots
}

fn remove_containers_sync(targets: &[(ContainerEngine, String)]) -> Vec<String> {
    let mut by_engine: BTreeMap<ContainerEngine, Vec<String>> = BTreeMap::new();
    for (engine, id) in targets {
        by_engine.entry(*engine).or_default().push(id.clone());
    }
    let mut removed = Vec::new();
    for (engine, ids) in by_engine {
        if ids.is_empty() {
            continue;
        }
        let mut args = vec![String::from("rm"), String::from("-f"), String::from("-v")];
        args.extend(ids.iter().cloned());
        if run_probe_with_timeout(
            engine.program(),
            &args,
            Duration::from_secs(CONTAINER_RM_TIMEOUT_SECS),
        ) {
            removed.extend(ids);
        }
    }
    removed
}

async fn remove_containers_async(targets: &[(ContainerEngine, String)]) -> Vec<String> {
    let mut by_engine: BTreeMap<ContainerEngine, Vec<String>> = BTreeMap::new();
    for (engine, id) in targets {
        by_engine.entry(*engine).or_default().push(id.clone());
    }
    let mut removed = Vec::new();
    for (engine, ids) in by_engine {
        if ids.is_empty() {
            continue;
        }
        let mut args = vec![String::from("rm"), String::from("-f"), String::from("-v")];
        args.extend(ids.iter().cloned());
        let ok = tokio::time::timeout(
            Duration::from_secs(CONTAINER_RM_TIMEOUT_SECS),
            TokioCommand::new(engine.program())
                .args(&args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .status(),
        )
        .await
        .ok()
        .and_then(Result::ok)
        .is_some_and(|s| s.success());
        if ok {
            removed.extend(ids);
        }
    }
    removed
}

#[derive(Debug, Clone)]
pub struct SolverContainerTracker {
    workspace_root: PathBuf,
    owner_pid: u32,
    baseline: Arc<Mutex<HashSet<(ContainerEngine, String)>>>,
}

impl SolverContainerTracker {
    pub fn new(workspace_root: PathBuf, owner_pid: u32) -> Self {
        Self {
            workspace_root,
            owner_pid,
            baseline: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    pub fn owner_pid(&self) -> u32 {
        self.owner_pid
    }

    pub fn baseline_len(&self) -> usize {
        self.baseline
            .lock()
            .map(|guard| guard.len())
            .unwrap_or(0)
    }

    fn snapshot_baseline(&self) -> HashSet<(ContainerEngine, String)> {
        self.baseline
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    fn store_baseline(&self, entries: HashSet<(ContainerEngine, String)>) {
        if let Ok(mut guard) = self.baseline.lock() {
            *guard = entries;
        }
    }

    pub fn capture_baseline_sync(&self) {
        let mut base = HashSet::new();
        for &engine in ContainerEngine::ALL {
            for id in list_container_ids_sync(engine) {
                base.insert((engine, id));
            }
        }
        self.store_baseline(base);
    }

    pub async fn capture_baseline(&self) {
        let mut base = HashSet::new();
        for &engine in ContainerEngine::ALL {
            for id in list_container_ids_async(engine).await {
                base.insert((engine, id));
            }
        }
        self.store_baseline(base);
    }

    pub fn sweep_after_turn_sync(
        &self,
        commands: &[String],
        challenge_dir: &Path,
        worker_dir: &Path,
    ) -> Vec<String> {
        let signals = extract_container_signals_from_commands(commands);
        if !signals.saw_container_tool {
            return Vec::new();
        }
        let baseline = self.snapshot_baseline();
        let current = inspect_all_snapshots_sync();
        let ctx = ContainerAttributionContext {
            workspace_root: self.workspace_root.clone(),
            owner_pid: self.owner_pid,
            challenge_dir: Some(challenge_dir.to_path_buf()),
            worker_dir: Some(worker_dir.to_path_buf()),
            signals,
            stopped_owner_pids: Vec::new(),
        };
        let to_reap = select_containers_to_reap(&baseline, &current, &ctx);
        remove_containers_sync(&to_reap)
    }

    pub async fn sweep_after_turn(
        &self,
        commands: &[String],
        challenge_dir: &Path,
        worker_dir: &Path,
    ) -> Vec<String> {
        let signals = extract_container_signals_from_commands(commands);
        if !signals.saw_container_tool {
            return Vec::new();
        }
        let baseline = self.snapshot_baseline();
        let current = inspect_all_snapshots_async().await;
        let ctx = ContainerAttributionContext {
            workspace_root: self.workspace_root.clone(),
            owner_pid: self.owner_pid,
            challenge_dir: Some(challenge_dir.to_path_buf()),
            worker_dir: Some(worker_dir.to_path_buf()),
            signals,
            stopped_owner_pids: Vec::new(),
        };
        let to_reap = select_containers_to_reap(&baseline, &current, &ctx);
        remove_containers_async(&to_reap).await
    }

    pub fn sweep_for_challenge_sync(&self, challenge_dir: &Path, worker_dir: &Path) -> Vec<String> {
        let baseline = self.snapshot_baseline();
        let current = inspect_all_snapshots_sync();
        let ctx = ContainerAttributionContext {
            workspace_root: self.workspace_root.clone(),
            owner_pid: self.owner_pid,
            challenge_dir: Some(challenge_dir.to_path_buf()),
            worker_dir: Some(worker_dir.to_path_buf()),
            signals: TurnContainerSignals::default(),
            stopped_owner_pids: Vec::new(),
        };
        let to_reap = select_containers_to_reap(&baseline, &current, &ctx);
        remove_containers_sync(&to_reap)
    }

    pub async fn sweep_for_challenge(
        &self,
        challenge_dir: &Path,
        worker_dir: &Path,
    ) -> Vec<String> {
        let baseline = self.snapshot_baseline();
        let current = inspect_all_snapshots_async().await;
        let ctx = ContainerAttributionContext {
            workspace_root: self.workspace_root.clone(),
            owner_pid: self.owner_pid,
            challenge_dir: Some(challenge_dir.to_path_buf()),
            worker_dir: Some(worker_dir.to_path_buf()),
            signals: TurnContainerSignals::default(),
            stopped_owner_pids: Vec::new(),
        };
        let to_reap = select_containers_to_reap(&baseline, &current, &ctx);
        remove_containers_async(&to_reap).await
    }

    pub fn sweep_all_sync(&self) -> Vec<String> {
        let baseline = self.snapshot_baseline();
        let current = inspect_all_snapshots_sync();
        let ctx = ContainerAttributionContext {
            workspace_root: self.workspace_root.clone(),
            owner_pid: self.owner_pid,
            challenge_dir: None,
            worker_dir: None,
            signals: TurnContainerSignals::default(),
            stopped_owner_pids: Vec::new(),
        };
        let to_reap = select_containers_to_reap(&baseline, &current, &ctx);
        remove_containers_sync(&to_reap)
    }

    pub async fn sweep_all(&self) -> Vec<String> {
        let baseline = self.snapshot_baseline();
        let current = inspect_all_snapshots_async().await;
        let ctx = ContainerAttributionContext {
            workspace_root: self.workspace_root.clone(),
            owner_pid: self.owner_pid,
            challenge_dir: None,
            worker_dir: None,
            signals: TurnContainerSignals::default(),
            stopped_owner_pids: Vec::new(),
        };
        let to_reap = select_containers_to_reap(&baseline, &current, &ctx);
        remove_containers_async(&to_reap).await
    }
}

fn select_orphan_canary_ids(ps_output: &str, now_unix: i64) -> Vec<String> {
    let mut stale_ids = Vec::new();
    for line in ps_output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        let Some(&cid) = parts.first() else {
            continue;
        };
        let owner_pid = parts.get(1).and_then(|s| s.parse::<u32>().ok());
        let created_at = parts.get(2).and_then(|s| s.parse::<i64>().ok());
        let owner_dead = owner_pid.is_some_and(|p| {
            #[cfg(target_os = "linux")]
            {
                !Path::new(&format!("/proc/{p}")).exists()
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = p;
                false
            }
        });
        let expired = created_at.is_some_and(|ts| now_unix.saturating_sub(ts) > CANARY_MAX_AGE_SECS);
        if owner_dead || expired {
            stale_ids.push(cid.to_owned());
        }
    }
    stale_ids
}

fn canary_ps_args() -> Vec<String> {
    vec![
        String::from("ps"),
        String::from("-a"),
        String::from("--filter"),
        String::from("label=ctf-toolkit.canary=true"),
        String::from("--format"),
        String::from(
            "{{.ID}} {{.Label \"ctf-toolkit.owner_pid\"}} {{.Label \"ctf-toolkit.created_at\"}}",
        ),
    ]
}

pub fn reap_orphan_canaries_all_engines_sync() -> Vec<String> {
    let args = canary_ps_args();
    let now = Utc::now().timestamp();
    let mut targets: Vec<(ContainerEngine, String)> = Vec::new();
    for &engine in ContainerEngine::ALL {
        if let Some(out) = run_command_output_sync(
            engine.program(),
            &args,
            Duration::from_secs(CONTAINER_CMD_TIMEOUT_SECS),
        ) {
            for cid in select_orphan_canary_ids(&out, now) {
                targets.push((engine, cid));
            }
        }
    }
    remove_containers_sync(&targets)
}

pub async fn reap_orphan_canaries_all_engines() -> Vec<String> {
    let args = canary_ps_args();
    let now = Utc::now().timestamp();
    let mut targets: Vec<(ContainerEngine, String)> = Vec::new();
    for &engine in ContainerEngine::ALL {
        if let Some(out) = run_command_output_async(
            engine.program(),
            &args,
            Duration::from_secs(CONTAINER_CMD_TIMEOUT_SECS),
        )
        .await
        {
            for cid in select_orphan_canary_ids(&out, now) {
                targets.push((engine, cid));
            }
        }
    }
    remove_containers_async(&targets).await
}

pub fn reap_workspace_containers_sync(
    workspace_root: &Path,
    stopped_owner_pids: &[u32],
) -> Vec<String> {
    let current = inspect_all_snapshots_sync();
    if current.is_empty() {
        return Vec::new();
    }
    let ctx = ContainerAttributionContext {
        workspace_root: workspace_root.to_path_buf(),
        owner_pid: 0,
        challenge_dir: None,
        worker_dir: None,
        signals: TurnContainerSignals::default(),
        stopped_owner_pids: stopped_owner_pids.to_vec(),
    };
    let to_reap = select_containers_to_reap(&HashSet::new(), &current, &ctx);
    remove_containers_sync(&to_reap)
}

#[cfg(test)]
mod tests {
    use ctf_core::error::{CtfError, CtfResult};

    use super::*;
    use crate::sandbox::create_ssd_tempdir;

    #[test]
    fn podman_containers_conf_override_writes_annotations_limits_and_0600_mode() -> CtfResult<()> {
        let tmp = create_ssd_tempdir("ctf-test-podman-conf-", None)
            .map_err(|e| CtfError::io("create ssd tempdir", e))?;
        let conf_path = write_podman_containers_conf_override(tmp.path(), 4242)
            .ok_or_else(|| CtfError::internal("expected containers_override.conf path"))?;
        assert_eq!(
            conf_path,
            tmp.path().join(".ctf-bot").join("containers_override.conf")
        );
        let text = std::fs::read_to_string(&conf_path)
            .map_err(|e| CtfError::io("read containers_override.conf", e))?;
        assert!(text.contains("[containers]"));
        assert!(text.contains("ctf-toolkit.managed=true"));
        assert!(text.contains("ctf-toolkit.owner_pid=4242"));
        assert!(text.contains("ctf-toolkit.workspace="));
        assert!(text.contains("pids_limit = 256"));
        assert!(text.contains("shm_size = \"134217728\""));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&conf_path)
                .map_err(|e| CtfError::io("stat containers_override.conf", e))?
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        Ok(())
    }

    #[test]
    fn extract_container_signals_parses_tools_names_projects_and_ignores_port_flags() {
        let non_container = extract_container_signals_from_commands(&[
            String::from("python3 solve.py"),
            String::from("objdump -d chall | grep main"),
        ]);
        assert!(!non_container.saw_container_tool);
        assert!(!non_container.saw_build);
        assert!(non_container.container_names.is_empty());
        assert!(non_container.compose_projects.is_empty());

        let mixed = extract_container_signals_from_commands(&[
            String::from("docker run -d -p 8080:80 --name ctf_web_test nginx:alpine"),
            String::from("podman compose -p chall_proj up -d --build"),
            String::from(
                "COMPOSE_PROJECT_NAME=env_proj docker-compose --project-name=explicit_proj up -d",
            ),
            String::from("/usr/bin/podman run --name=pwn_box alpine sleep 30 && buildah bud ."),
        ]);
        assert!(mixed.saw_container_tool);
        assert!(mixed.saw_build);
        assert_eq!(
            mixed.container_names,
            vec![String::from("ctf_web_test"), String::from("pwn_box")]
        );
        assert_eq!(
            mixed.compose_projects,
            vec![
                String::from("chall_proj"),
                String::from("env_proj"),
                String::from("explicit_proj"),
            ]
        );
    }

    #[test]
    fn select_containers_to_reap_enforces_baseline_and_all_five_attribution_rules() -> CtfResult<()>
    {
        let tmp = create_ssd_tempdir("ctf-test-container-attr-", None)
            .map_err(|e| CtfError::io("create ssd tempdir", e))?;
        let ws = tmp.path().to_path_buf();
        let chall_a = ws.join("web").join("chall_a");
        let chall_b = ws.join("web").join("chall_b");
        let worker_a = ws.join(".ctf-bot").join("workers").join("chall_a");
        for d in [&chall_a, &chall_b, &worker_a] {
            std::fs::create_dir_all(d).map_err(|e| CtfError::io("mkdir test dir", e))?;
        }

        let mut baseline = HashSet::new();
        baseline.insert((ContainerEngine::Docker, String::from("baseline-1")));

        let mut r1_ann = BTreeMap::new();
        r1_ann.insert(String::from("ctf-toolkit.owner_pid"), String::from("777"));
        r1_ann.insert(
            String::from("ctf-toolkit.workspace"),
            ws.to_string_lossy().into_owned(),
        );

        let mut r3_labels = BTreeMap::new();
        r3_labels.insert(
            String::from("com.docker.compose.project.working_dir"),
            chall_a.to_string_lossy().into_owned(),
        );

        let mut r5_labels = BTreeMap::new();
        r5_labels.insert(
            String::from("com.docker.compose.project"),
            String::from("proj_a"),
        );

        let mut sibling_ann = r1_ann.clone();
        sibling_ann.insert(String::from("ctf-toolkit.managed"), String::from("true"));

        let current = vec![
            ContainerSnapshot {
                engine: ContainerEngine::Docker,
                id: String::from("baseline-1"),
                name: String::from("named_target"),
                annotations: r1_ann.clone(),
                mount_sources: vec![chall_a.clone()],
                ..ContainerSnapshot::default()
            },
            ContainerSnapshot {
                engine: ContainerEngine::Podman,
                id: String::from("rule1-owner"),
                name: String::from("pod_1"),
                annotations: r1_ann,
                ..ContainerSnapshot::default()
            },
            ContainerSnapshot {
                engine: ContainerEngine::Docker,
                id: String::from("rule2-mount"),
                name: String::from("mnt_1"),
                mount_sources: vec![worker_a.join("app")],
                ..ContainerSnapshot::default()
            },
            ContainerSnapshot {
                engine: ContainerEngine::Docker,
                id: String::from("rule3-compose-dir"),
                name: String::from("comp_dir_1"),
                labels: r3_labels,
                ..ContainerSnapshot::default()
            },
            ContainerSnapshot {
                engine: ContainerEngine::Podman,
                id: String::from("rule4-name"),
                name: String::from("/named_target"),
                ..ContainerSnapshot::default()
            },
            ContainerSnapshot {
                engine: ContainerEngine::Docker,
                id: String::from("rule5-project"),
                name: String::from("comp_proj_1"),
                labels: r5_labels,
                ..ContainerSnapshot::default()
            },
            ContainerSnapshot {
                engine: ContainerEngine::Podman,
                id: String::from("sibling-protected"),
                name: String::from("sibling_web"),
                annotations: sibling_ann,
                mount_sources: vec![chall_b],
                ..ContainerSnapshot::default()
            },
            ContainerSnapshot {
                engine: ContainerEngine::Docker,
                id: String::from("unrelated-user-db"),
                name: String::from("my_postgres"),
                mount_sources: vec![PathBuf::from("/var/lib/postgresql")],
                ..ContainerSnapshot::default()
            },
        ];

        let ctx = ContainerAttributionContext {
            workspace_root: ws,
            owner_pid: 777,
            challenge_dir: Some(chall_a),
            worker_dir: Some(worker_a),
            signals: TurnContainerSignals {
                saw_container_tool: true,
                saw_build: false,
                container_names: vec![String::from("named_target")],
                compose_projects: vec![String::from("proj_a")],
            },
            stopped_owner_pids: Vec::new(),
        };

        let reaped = select_containers_to_reap(&baseline, &current, &ctx);
        let reaped_ids: Vec<&str> = reaped.iter().map(|(_, id)| id.as_str()).collect();
        assert_eq!(
            reaped_ids,
            vec![
                "rule1-owner",
                "rule2-mount",
                "rule3-compose-dir",
                "rule4-name",
                "rule5-project",
            ]
        );
        Ok(())
    }

    #[test]
    fn parse_inspect_snapshots_and_fast_path_sweep_after_turn_skip_non_container_turns() {
        let json = r#"[
            {
                "Id": "abc123",
                "Name": "/web_chall",
                "Created": "2026-01-01T00:00:00Z",
                "Config": {
                    "Image": "nginx:alpine",
                    "Labels": { "com.docker.compose.project": "demo" },
                    "Annotations": { "ctf-toolkit.owner_pid": "99" }
                },
                "Mounts": [{ "Source": "/work/chall/app" }]
            }
        ]"#;
        let snaps = parse_inspect_snapshots(ContainerEngine::Podman, json);
        assert_eq!(snaps.len(), 1);
        let first = snaps.first();
        assert_eq!(first.map(|s| s.id.as_str()), Some("abc123"));
        assert_eq!(first.map(|s| s.name.as_str()), Some("web_chall"));
        assert_eq!(
            first.and_then(|s| s.annotations.get("ctf-toolkit.owner_pid").map(String::as_str)),
            Some("99")
        );
        assert_eq!(
            first.and_then(|s| s.mount_sources.first().map(PathBuf::as_path)),
            Some(Path::new("/work/chall/app"))
        );

        let tracker = SolverContainerTracker::new(PathBuf::from("/work"), 12345);
        let reaped = tracker.sweep_after_turn_sync(
            &[String::from("python3 solve.py"), String::from("rg flag .")],
            Path::new("/work/c1"),
            Path::new("/work/.ctf-bot/workers/c1"),
        );
        assert!(reaped.is_empty());

        let stale = select_orphan_canary_ids(
            "dead1 99999999 1000\nfresh1 1 9999999999\nexpired1 1 100",
            10_000,
        );
        assert!(stale.iter().any(|id| id == "expired1"));
        assert!(!stale.iter().any(|id| id == "fresh1"));
    }
}
