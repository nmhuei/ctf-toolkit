use crate::error::{CtfError, CtfResult};
use crate::theme::try_lookup_palette;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

pub const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
const DEFAULT_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct WorkspaceConfig {
    pub root_dir: PathBuf,
    pub default_workspace: Option<String>,
    pub active_workspace: Option<PathBuf>,
    pub flag_format: Option<String>,
    pub create_solve_template: bool,
    pub auto_summary: bool,
}

impl Default for WorkspaceConfig {
    fn default() -> Self {
        Self {
            root_dir: default_workspace_root_from_process_env(),
            default_workspace: None,
            active_workspace: None,
            flag_format: None,
            create_solve_template: true,
            auto_summary: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct NetworkConfig {
    pub timeout_secs: u64,
    pub connect_timeout_secs: u64,
    pub max_redirects: u8,
    pub max_retries: u32,
    pub user_agent: String,
    pub proxy: Option<String>,
    pub insecure: bool,
    pub allow_private_redirects: bool,
    pub max_concurrent_requests: usize,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            timeout_secs: 30,
            connect_timeout_secs: 10,
            max_redirects: 5,
            max_retries: 3,
            user_agent: String::from(DEFAULT_USER_AGENT),
            proxy: None,
            insecure: false,
            allow_private_redirects: false,
            max_concurrent_requests: 8,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct BridgeConfig {
    pub enabled: bool,
    pub socket_path: Option<PathBuf>,
    pub ws_bind: String,
    pub window_bytes: usize,
    pub heartbeat_secs: u64,
}

impl Default for BridgeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            socket_path: None,
            ws_bind: String::from("127.0.0.1:18765"),
            window_bytes: 4 * 1024 * 1024,
            heartbeat_secs: 15,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct BurpConfig {
    pub enabled: bool,
    pub mcp_url: String,
    pub timeout_secs: u64,
    pub auto_detect_wsl_gateway: bool,
}

impl Default for BurpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mcp_url: String::from("http://127.0.0.1:9876/mcp"),
            timeout_secs: 10,
            auto_detect_wsl_gateway: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct PlatformConfig {
    pub base_url: Option<String>,
    pub platform_key: Option<String>,
    pub team_name: Option<String>,
    pub user_name: Option<String>,
    pub game_id: Option<String>,
    pub auth_type: Option<String>,
    pub custom_headers: BTreeMap<String, String>,
    pub ctftime_enabled: bool,
    pub categories_include: Vec<String>,
    pub categories_exclude: Vec<String>,
}

impl Default for PlatformConfig {
    fn default() -> Self {
        Self {
            base_url: None,
            platform_key: None,
            team_name: None,
            user_name: None,
            game_id: None,
            auth_type: None,
            custom_headers: BTreeMap::new(),
            ctftime_enabled: true,
            categories_include: Vec::new(),
            categories_exclude: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct DownloadConfig {
    pub concurrency: usize,
    pub per_host_concurrency: usize,
    pub range_segments: usize,
    pub range_threshold_bytes: u64,
    pub size_limit_bytes: u64,
    pub download_third_party: bool,
    pub auto_extract: bool,
    pub verify_mode: String,
    pub force_redownload: bool,
    pub megatools_path: Option<PathBuf>,
}

impl Default for DownloadConfig {
    fn default() -> Self {
        Self {
            concurrency: 4,
            per_host_concurrency: 4,
            range_segments: 4,
            range_threshold_bytes: 2 * 1024 * 1024,
            size_limit_bytes: 1024 * 1024 * 1024,
            download_third_party: true,
            auto_extract: true,
            verify_mode: String::from("fast"),
            force_redownload: false,
            megatools_path: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct TriageConfig {
    pub enabled: bool,
    pub max_binary_bytes: u64,
    pub max_archive_peek_bytes: u64,
    pub max_archive_entries: usize,
    pub max_bomb_ratio: u32,
    pub max_strings_per_binary: usize,
}

impl Default for TriageConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_binary_bytes: 16 * 1024 * 1024,
            max_archive_peek_bytes: 32 * 1024 * 1024,
            max_archive_entries: 256,
            max_bomb_ratio: 100,
            max_strings_per_binary: 64,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct SubmitConfig {
    pub throttle_ms: u64,
    pub verify_format: bool,
    pub auto_hoard_on_fail: bool,
    pub deduplicate_wrong: bool,
    pub interactive_confirm: bool,
    pub max_sniper_transient_errors: u32,
}

impl Default for SubmitConfig {
    fn default() -> Self {
        Self {
            throttle_ms: 1500,
            verify_format: true,
            auto_hoard_on_fail: true,
            deduplicate_wrong: true,
            interactive_confirm: true,
            max_sniper_transient_errors: 20,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct WatchConfig {
    pub interval_secs: u64,
    pub auto_pull_new: bool,
    pub notify_first_blood: bool,
    pub notice_ring_capacity: usize,
    pub max_concurrent_polls: usize,
}

impl Default for WatchConfig {
    fn default() -> Self {
        Self {
            interval_secs: 30,
            auto_pull_new: false,
            notify_first_blood: true,
            notice_ring_capacity: 128,
            max_concurrent_polls: 4,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct KeepaliveConfig {
    pub enabled: bool,
    pub check_interval_secs: u64,
    pub renew_threshold_secs: u64,
    pub max_restarts: u32,
    pub restart_reset_alive_secs: u64,
}

impl Default for KeepaliveConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            check_interval_secs: 20,
            renew_threshold_secs: 120,
            max_restarts: 3,
            restart_reset_alive_secs: 600,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct SolverConfig {
    pub default_backend: String,
    pub max_workers: usize,
    pub stall_timeout_secs: u64,
    pub max_runtime_secs: u64,
    pub sandbox_enabled: bool,
    pub verify_offline: bool,
    pub auto_submit: bool,
    pub cancel_on_team_solve: bool,
}

impl Default for SolverConfig {
    fn default() -> Self {
        Self {
            default_backend: String::from("claude"),
            max_workers: 2,
            stall_timeout_secs: 300,
            max_runtime_secs: 1800,
            sandbox_enabled: true,
            verify_offline: true,
            auto_submit: false,
            cancel_on_team_solve: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct GitConfig {
    pub enabled: bool,
    pub base_branch: String,
    pub remote: String,
    pub auto_push: bool,
    pub command_timeout_secs: u64,
}

impl Default for GitConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            base_branch: String::from("main"),
            remote: String::from("origin"),
            auto_push: true,
            command_timeout_secs: 60,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct StorageConfig {
    pub zstd_level: i32,
    pub pack_max_memory_mib: u32,
    pub sqlite_busy_timeout_ms: u32,
    pub redact_flags_on_export: bool,
    pub soft_delete_dir: String,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            zstd_level: 9,
            pack_max_memory_mib: 64,
            sqlite_busy_timeout_ms: 5000,
            redact_flags_on_export: true,
            soft_delete_dir: String::from(".ctf/trash"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct UiConfig {
    pub theme: String,
    pub language: String,
    pub output_format: String,
    pub color_depth: String,
    pub unicode: bool,
    pub show_banner: bool,
    pub web_bind: String,
    pub web_allow_actions: bool,
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            theme: String::from("exodia"),
            language: String::from("en"),
            output_format: String::from("human"),
            color_depth: String::from("auto"),
            unicode: true,
            show_banner: true,
            web_bind: String::from("127.0.0.1:8787"),
            web_allow_actions: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct DiagnosticsConfig {
    pub log_level: String,
    pub log_json: bool,
    pub trace_http: bool,
    pub redact_secrets: bool,
}

impl Default for DiagnosticsConfig {
    fn default() -> Self {
        Self {
            log_level: String::from("info"),
            log_json: false,
            trace_http: false,
            redact_secrets: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct AppConfig {
    pub workspace: WorkspaceConfig,
    pub network: NetworkConfig,
    pub bridge: BridgeConfig,
    pub burp: BurpConfig,
    pub platform: PlatformConfig,
    pub download: DownloadConfig,
    pub triage: TriageConfig,
    pub submit: SubmitConfig,
    pub watch: WatchConfig,
    pub keepalive: KeepaliveConfig,
    pub solver: SolverConfig,
    pub git: GitConfig,
    pub storage: StorageConfig,
    pub ui: UiConfig,
    pub diagnostics: DiagnosticsConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CliConfigOverrides {
    pub workspace_root: Option<PathBuf>,
    pub url: Option<String>,
    pub platform: Option<String>,
    pub theme: Option<String>,
    pub language: Option<String>,
    pub output_format: Option<String>,
    pub proxy: Option<String>,
    pub insecure: Option<bool>,
    pub timeout_secs: Option<u64>,
    pub concurrency: Option<usize>,
    pub verify_downloads: Option<String>,
    pub allow_private_redirects: Option<bool>,
    pub log_level: Option<String>,
    pub no_color: bool,
    pub extra: BTreeMap<String, String>,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ConfigSource {
    CompiledDefaults,
    GlobalFile,
    WorkspaceFile,
    DotEnv,
    ProcessEnv,
    CliOverride,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConfigWarning {
    pub source: ConfigSource,
    pub key: Option<String>,
    pub message: String,
}

fn snapshot_process_env() -> BTreeMap<String, String> {
    std::env::vars().collect()
}

pub fn default_config_dir_from_env(env: &BTreeMap<String, String>) -> PathBuf {
    if let Some(xdg) = env.get("XDG_CONFIG_HOME")
        && !xdg.trim().is_empty()
    {
        return PathBuf::from(xdg.trim()).join("ctf_toolkit");
    }
    if let Some(home) = env.get("HOME")
        && !home.trim().is_empty()
    {
        return PathBuf::from(home.trim()).join(".config").join("ctf_toolkit");
    }
    PathBuf::from(".config").join("ctf_toolkit")
}

pub fn default_config_dir() -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
        && let Some(xdg_str) = xdg.to_str()
        && !xdg_str.trim().is_empty()
    {
        return PathBuf::from(xdg_str.trim()).join("ctf_toolkit");
    }
    if let Some(home) = std::env::var_os("HOME")
        && let Some(home_str) = home.to_str()
        && !home_str.trim().is_empty()
    {
        return PathBuf::from(home_str.trim())
            .join(".config")
            .join("ctf_toolkit");
    }
    PathBuf::from(".config").join("ctf_toolkit")
}

fn default_workspace_root_from_process_env() -> PathBuf {
    if let Some(home) = std::env::var_os("HOME")
        && let Some(home_str) = home.to_str()
        && !home_str.trim().is_empty()
    {
        return PathBuf::from(home_str.trim()).join("Workspace").join("CTF");
    }
    PathBuf::from("Workspace").join("CTF")
}

fn default_workspace_root_from_env(env: &BTreeMap<String, String>) -> PathBuf {
    if let Some(home) = env.get("HOME")
        && !home.trim().is_empty()
    {
        return PathBuf::from(home.trim()).join("Workspace").join("CTF");
    }
    PathBuf::from("Workspace").join("CTF")
}

pub fn parse_dotenv_text(text: &str) -> BTreeMap<String, String> {
    let mut vars = BTreeMap::new();
    let stripped_bom = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    for raw_line in stripped_bom.lines() {
        let mut line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("export")
            && rest.chars().next().is_some_and(char::is_whitespace)
        {
            line = rest.trim_start();
        }
        let Some((raw_key, raw_val)) = line.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        if key.is_empty() {
            continue;
        }
        let value = parse_dotenv_value(raw_val.trim());
        vars.insert(key.to_owned(), value);
    }
    vars
}

fn parse_dotenv_value(val_trimmed: &str) -> String {
    let mut chars = val_trimmed.chars();
    match chars.next() {
        Some('"') => {
            let mut out = String::new();
            while let Some(c) = chars.next() {
                if c == '"' {
                    break;
                }
                if c == '\\' {
                    if let Some(esc) = chars.next() {
                        match esc {
                            'n' => out.push('\n'),
                            'r' => out.push('\r'),
                            't' => out.push('\t'),
                            '"' => out.push('"'),
                            '\\' => out.push('\\'),
                            other => {
                                out.push('\\');
                                out.push(other);
                            }
                        }
                    } else {
                        out.push('\\');
                    }
                } else {
                    out.push(c);
                }
            }
            out
        }
        Some('\'') => {
            let mut out = String::new();
            for c in chars {
                if c == '\'' {
                    break;
                }
                out.push(c);
            }
            out
        }
        Some(_) => {
            let mut out = String::new();
            let mut prev_ws = true;
            for c in val_trimmed.chars() {
                if c == '#' && prev_ws {
                    break;
                }
                prev_ws = c.is_whitespace();
                out.push(c);
            }
            out.trim().to_owned()
        }
        None => String::new(),
    }
}

const KNOWN_TOP_LEVEL_DOMAINS: [&str; 15] = [
    "workspace",
    "network",
    "bridge",
    "burp",
    "platform",
    "download",
    "triage",
    "submit",
    "watch",
    "keepalive",
    "solver",
    "git",
    "storage",
    "ui",
    "diagnostics",
];

fn merge_toml_tables(base: &mut toml::map::Map<String, toml::Value>, overlay: toml::map::Map<String, toml::Value>) {
    for (key, value) in overlay {
        match (base.get_mut(&key), value) {
            (Some(toml::Value::Table(base_sub)), toml::Value::Table(overlay_sub)) => {
                merge_toml_tables(base_sub, overlay_sub);
            }
            (_, other) => {
                base.insert(key, other);
            }
        }
    }
}

fn read_bounded_config_file(path: &Path, label: &str) -> CtfResult<Option<String>> {
    let pre_meta = match std::fs::metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(CtfError::io(format!("stat {label} {}", path.display()), err)),
    };
    if !pre_meta.is_file() {
        return Err(CtfError::config(format!(
            "{label} {} is not a regular file",
            path.display()
        )));
    }
    if pre_meta.len() > MAX_CONFIG_BYTES {
        return Err(CtfError::config(format!(
            "{label} {} exceeds maximum size of {MAX_CONFIG_BYTES} bytes",
            path.display()
        )));
    }
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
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
        return Err(CtfError::config(format!(
            "{label} {} is not a regular file",
            path.display()
        )));
    }
    if meta.len() > MAX_CONFIG_BYTES {
        return Err(CtfError::config(format!(
            "{label} {} exceeds maximum size of {MAX_CONFIG_BYTES} bytes",
            path.display()
        )));
    }
    let mut raw = Vec::new();
    file.take(MAX_CONFIG_BYTES.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| CtfError::io(format!("reading {label} {}", path.display()), e))?;
    if (raw.len() as u64) > MAX_CONFIG_BYTES {
        return Err(CtfError::config(format!(
            "{label} {} exceeds maximum size of {MAX_CONFIG_BYTES} bytes",
            path.display()
        )));
    }
    let content = String::from_utf8(raw).map_err(|e| {
        CtfError::config(format!(
            "{label} {} is not valid UTF-8: {e}",
            path.display()
        ))
    })?;
    Ok(Some(content))
}

fn load_toml_overlay(
    path: &Path,
    source: ConfigSource,
    warnings: &mut Vec<ConfigWarning>,
) -> CtfResult<Option<toml::map::Map<String, toml::Value>>> {
    let Some(content) = read_bounded_config_file(path, "config")? else {
        return Ok(None);
    };
    let parsed: toml::Value = toml::from_str(&content).map_err(|e| {
        CtfError::config_with_hint(
            format!("invalid TOML in {}: {e}", path.display()),
            "Fix TOML syntax or remove the malformed setting.",
        )
    })?;
    let Some(table) = parsed.as_table().cloned() else {
        return Err(CtfError::config(format!(
            "config file {} must be a TOML table",
            path.display()
        )));
    };

    for key in table.keys() {
        if !KNOWN_TOP_LEVEL_DOMAINS.iter().any(|&known| known == key) {
            warnings.push(ConfigWarning {
                source,
                key: Some(key.clone()),
                message: format!("unknown top-level config section '{key}' in {}", path.display()),
            });
        }
    }

    Ok(Some(table))
}

fn find_dotenv_cascade(
    config_dir: &Path,
    cwd: Option<&Path>,
    workspace_dir: Option<&Path>,
) -> Vec<PathBuf> {
    let mut entries: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut push_promoted = |p: PathBuf| {
        if !p.is_file() {
            return;
        }
        let canon = std::fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
        entries.retain(|(existing_canon, _)| existing_canon != &canon);
        entries.push((canon, p));
    };

    push_promoted(config_dir.join(".env"));

    if let Some(start) = cwd {
        let mut cur = Some(start);
        while let Some(dir) = cur {
            if dir.join(".git").exists() {
                push_promoted(dir.join(".env"));
                break;
            }
            cur = dir.parent();
        }
        push_promoted(start.join(".env"));
    }

    if let Some(ws) = workspace_dir {
        push_promoted(ws.join(".env"));
    }

    entries.into_iter().map(|(_, path)| path).collect()
}

fn parse_bool_env(val: &str) -> Option<bool> {
    match val.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn first_non_empty_env<'a>(
    env_map: &'a BTreeMap<String, String>,
    keys: &[&'static str],
) -> Option<(&'static str, &'a str)> {
    for &key in keys {
        if let Some(raw) = env_map.get(key) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Some((key, trimmed));
            }
        }
    }
    None
}

fn replace_bind_port(current: &str, port: u16) -> String {
    let trimmed = current.trim();
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some((host, _)) = rest.split_once(']')
    {
        return format!("[{host}]:{port}");
    }
    if let Some((host, _)) = trimmed.rsplit_once(':')
        && !host.is_empty()
        && !host.contains(':')
    {
        return format!("{host}:{port}");
    }
    format!("127.0.0.1:{port}")
}

fn replace_url_port(current: &str, port: u16) -> String {
    if let Ok(mut parsed) = url::Url::parse(current.trim())
        && parsed.set_port(Some(port)).is_ok()
    {
        return parsed.to_string();
    }
    format!("http://127.0.0.1:{port}/mcp")
}

fn apply_env_map(
    cfg: &mut AppConfig,
    env_map: &BTreeMap<String, String>,
    source: ConfigSource,
    warnings: &mut Vec<ConfigWarning>,
) {
    if let Some((_, v)) = first_non_empty_env(env_map, &["CTF_WORKSPACE_ROOT"]) {
        cfg.workspace.root_dir = PathBuf::from(v);
    }
    if let Some((_, v)) = first_non_empty_env(env_map, &["CTF_FLAG_FORMAT"]) {
        cfg.workspace.flag_format = Some(v.to_owned());
    }
    if let Some((_, v)) = first_non_empty_env(env_map, &["CTF_URL", "CTF_BASE_URL"]) {
        cfg.platform.base_url = Some(v.to_owned());
    }
    if let Some((_, v)) = first_non_empty_env(env_map, &["CTF_PLATFORM"]) {
        cfg.platform.platform_key = Some(v.to_owned());
    }
    if let Some((_, v)) = first_non_empty_env(env_map, &["CTF_THEME"]) {
        cfg.ui.theme = v.to_ascii_lowercase();
    }
    if let Some((_, v)) = first_non_empty_env(env_map, &["CTF_LANG", "CTF_LANGUAGE"]) {
        cfg.ui.language = v.to_ascii_lowercase();
    }
    if let Some((_, v)) = first_non_empty_env(env_map, &["CTF_OUTPUT_FORMAT"]) {
        cfg.ui.output_format = v.to_ascii_lowercase();
    }
    if let Some((_, v)) = first_non_empty_env(env_map, &["CTF_COLOR_DEPTH"]) {
        cfg.ui.color_depth = v.to_ascii_lowercase();
    }
    if let Some(v) = env_map.get("NO_COLOR")
        && !v.is_empty()
    {
        cfg.ui.color_depth = String::from("none");
    }
    if let Some((key, v)) = first_non_empty_env(env_map, &["CTF_INSECURE"]) {
        match parse_bool_env(v) {
            Some(b) => cfg.network.insecure = b,
            None => warnings.push(ConfigWarning {
                source,
                key: Some(key.to_owned()),
                message: format!("invalid boolean value '{v}' for {key}"),
            }),
        }
    }
    if let Some((_, v)) = first_non_empty_env(env_map, &["CTF_PROXY"]) {
        cfg.network.proxy = Some(v.to_owned());
    }
    if let Some((key, v)) = first_non_empty_env(env_map, &["CTF_TIMEOUT"]) {
        match v.parse::<u64>() {
            Ok(secs) if secs > 0 => cfg.network.timeout_secs = secs,
            _ => warnings.push(ConfigWarning {
                source,
                key: Some(key.to_owned()),
                message: format!("invalid positive integer '{v}' for {key}"),
            }),
        }
    }
    if let Some((key, v)) = first_non_empty_env(env_map, &["CTF_ALLOW_PRIVATE_REDIRECTS"]) {
        match parse_bool_env(v) {
            Some(b) => cfg.network.allow_private_redirects = b,
            None => warnings.push(ConfigWarning {
                source,
                key: Some(key.to_owned()),
                message: format!("invalid boolean value '{v}' for {key}"),
            }),
        }
    }
    if let Some((key, v)) =
        first_non_empty_env(env_map, &["CTF_CONCURRENCY", "CTF_DOWNLOAD_THREADS"])
    {
        match v.parse::<usize>() {
            Ok(n) if n > 0 => cfg.download.concurrency = n,
            _ => warnings.push(ConfigWarning {
                source,
                key: Some(key.to_owned()),
                message: format!("invalid positive integer '{v}' for download concurrency"),
            }),
        }
    }
    if let Some((_, v)) = first_non_empty_env(env_map, &["CTF_VERIFY_DOWNLOADS"]) {
        cfg.download.verify_mode = v.to_ascii_lowercase();
    }
    if let Some((key, v)) =
        first_non_empty_env(env_map, &["CTF_SIZE_LIMIT_BYTES", "CTF_MAX_DOWNLOAD_SIZE"])
    {
        match v.parse::<u64>() {
            Ok(n) if n > 0 => cfg.download.size_limit_bytes = n,
            _ => warnings.push(ConfigWarning {
                source,
                key: Some(key.to_owned()),
                message: format!("invalid positive integer '{v}' for {key}"),
            }),
        }
    }
    if let Some((key, v)) = first_non_empty_env(env_map, &["BURP_MCP_PORT"]) {
        match v.parse::<u16>() {
            Ok(port) if port > 0 => {
                cfg.burp.mcp_url = replace_url_port(&cfg.burp.mcp_url, port);
            }
            _ => warnings.push(ConfigWarning {
                source,
                key: Some(key.to_owned()),
                message: format!("invalid port '{v}' for {key}"),
            }),
        }
    }
    if let Some((_, v)) = first_non_empty_env(env_map, &["CTF_BURP_MCP_URL"]) {
        cfg.burp.mcp_url = v.to_owned();
    }
    if let Some((key, v)) = first_non_empty_env(env_map, &["CTF_BURP_ENABLED"]) {
        match parse_bool_env(v) {
            Some(b) => cfg.burp.enabled = b,
            None => warnings.push(ConfigWarning {
                source,
                key: Some(key.to_owned()),
                message: format!("invalid boolean value '{v}' for {key}"),
            }),
        }
    }
    if let Some((key, v)) = first_non_empty_env(env_map, &["CTF_BRIDGE_ENABLED"]) {
        match parse_bool_env(v) {
            Some(b) => cfg.bridge.enabled = b,
            None => warnings.push(ConfigWarning {
                source,
                key: Some(key.to_owned()),
                message: format!("invalid boolean value '{v}' for {key}"),
            }),
        }
    }
    if let Some((key, v)) = first_non_empty_env(env_map, &["CTF_BRIDGE_PORT"]) {
        match v.parse::<u16>() {
            Ok(port) if port > 0 => {
                cfg.bridge.ws_bind = replace_bind_port(&cfg.bridge.ws_bind, port);
            }
            _ => warnings.push(ConfigWarning {
                source,
                key: Some(key.to_owned()),
                message: format!("invalid port '{v}' for {key}"),
            }),
        }
    }
    if let Some((_, v)) = first_non_empty_env(env_map, &["CTF_BRIDGE_WS_BIND"]) {
        cfg.bridge.ws_bind = v.to_owned();
    }
    if let Some((_, v)) = first_non_empty_env(env_map, &["CTF_SOLVER_BACKEND", "CTF_SOLVER_ENGINE"])
    {
        cfg.solver.default_backend = v.to_ascii_lowercase();
    }
    if let Some((key, v)) =
        first_non_empty_env(env_map, &["CTF_SOLVER_WORKERS", "CTF_SOLVER_MAX_WORKERS"])
    {
        match v.parse::<usize>() {
            Ok(n) if n > 0 => cfg.solver.max_workers = n,
            _ => warnings.push(ConfigWarning {
                source,
                key: Some(key.to_owned()),
                message: format!("invalid positive integer '{v}' for {key}"),
            }),
        }
    }
    if let Some((key, v)) = first_non_empty_env(env_map, &["CTF_GIT_WORKFLOW"]) {
        match parse_bool_env(v) {
            Some(b) => cfg.git.enabled = b,
            None => warnings.push(ConfigWarning {
                source,
                key: Some(key.to_owned()),
                message: format!("invalid boolean value '{v}' for {key}"),
            }),
        }
    }
    if let Some((_, v)) = first_non_empty_env(env_map, &["CTF_GIT_REMOTE"]) {
        cfg.git.remote = v.to_owned();
    }
    if let Some((_, v)) = first_non_empty_env(env_map, &["CTF_GIT_BASE_BRANCH"]) {
        cfg.git.base_branch = v.to_owned();
    }
    if let Some((key, v)) = first_non_empty_env(env_map, &["CTF_DEBUG"]) {
        match parse_bool_env(v) {
            Some(true) => cfg.diagnostics.log_level = String::from("debug"),
            Some(false) => {}
            None => warnings.push(ConfigWarning {
                source,
                key: Some(key.to_owned()),
                message: format!("invalid boolean value '{v}' for {key}"),
            }),
        }
    }
    if let Some((_, v)) = first_non_empty_env(env_map, &["CTF_LOG_LEVEL"]) {
        cfg.diagnostics.log_level = v.to_ascii_lowercase();
    }
    if let Some((key, v)) = first_non_empty_env(env_map, &["CTF_LOG_JSON"]) {
        match parse_bool_env(v) {
            Some(b) => cfg.diagnostics.log_json = b,
            None => warnings.push(ConfigWarning {
                source,
                key: Some(key.to_owned()),
                message: format!("invalid boolean value '{v}' for {key}"),
            }),
        }
    }
    if let Some((key, v)) = first_non_empty_env(env_map, &["CTF_DASHBOARD_PORT"]) {
        match v.parse::<u16>() {
            Ok(port) if port > 0 => {
                cfg.ui.web_bind = replace_bind_port(&cfg.ui.web_bind, port);
            }
            _ => warnings.push(ConfigWarning {
                source,
                key: Some(key.to_owned()),
                message: format!("invalid port '{v}' for {key}"),
            }),
        }
    }
    if let Some((_, v)) = first_non_empty_env(env_map, &["CTF_WEB_BIND"]) {
        cfg.ui.web_bind = v.to_owned();
    }
}

fn apply_cli_overrides(
    cfg: &mut AppConfig,
    overrides: &CliConfigOverrides,
    warnings: &mut Vec<ConfigWarning>,
) {
    if let Some(ref root) = overrides.workspace_root {
        cfg.workspace.root_dir = root.clone();
    }
    if let Some(ref url) = overrides.url {
        cfg.platform.base_url = Some(url.clone());
    }
    if let Some(ref plat) = overrides.platform {
        cfg.platform.platform_key = Some(plat.clone());
    }
    if let Some(ref theme) = overrides.theme {
        cfg.ui.theme = theme.trim().to_ascii_lowercase();
    }
    if let Some(ref lang) = overrides.language {
        cfg.ui.language = lang.trim().to_ascii_lowercase();
    }
    if let Some(ref fmt) = overrides.output_format {
        cfg.ui.output_format = fmt.trim().to_ascii_lowercase();
    }
    if let Some(ref proxy) = overrides.proxy {
        cfg.network.proxy = Some(proxy.clone());
    }
    if let Some(insecure) = overrides.insecure {
        cfg.network.insecure = insecure;
    }
    if let Some(timeout) = overrides.timeout_secs {
        cfg.network.timeout_secs = timeout.max(1);
    }
    if let Some(concurrency) = overrides.concurrency {
        cfg.download.concurrency = concurrency.max(1);
    }
    if let Some(ref verify) = overrides.verify_downloads {
        cfg.download.verify_mode = verify.trim().to_ascii_lowercase();
    }
    if let Some(allow_priv) = overrides.allow_private_redirects {
        cfg.network.allow_private_redirects = allow_priv;
    }
    if let Some(ref level) = overrides.log_level {
        cfg.diagnostics.log_level = level.trim().to_ascii_lowercase();
    }
    if overrides.no_color {
        cfg.ui.color_depth = String::from("none");
    }

    for (key, val) in &overrides.extra {
        match key.as_str() {
            "ui.theme" => cfg.ui.theme = val.trim().to_ascii_lowercase(),
            "ui.language" => cfg.ui.language = val.trim().to_ascii_lowercase(),
            "ui.output_format" => cfg.ui.output_format = val.trim().to_ascii_lowercase(),
            "ui.color_depth" => cfg.ui.color_depth = val.trim().to_ascii_lowercase(),
            "ui.web_bind" => cfg.ui.web_bind = val.trim().to_owned(),
            "network.timeout_secs" => match val.trim().parse::<u64>() {
                Ok(n) if n > 0 => cfg.network.timeout_secs = n,
                _ => warnings.push(ConfigWarning {
                    source: ConfigSource::CliOverride,
                    key: Some(key.clone()),
                    message: format!("invalid positive integer '{val}' for {key}"),
                }),
            },
            "download.concurrency" => match val.trim().parse::<usize>() {
                Ok(n) if n > 0 => cfg.download.concurrency = n,
                _ => warnings.push(ConfigWarning {
                    source: ConfigSource::CliOverride,
                    key: Some(key.clone()),
                    message: format!("invalid positive integer '{val}' for {key}"),
                }),
            },
            "solver.default_backend" => {
                cfg.solver.default_backend = val.trim().to_ascii_lowercase();
            }
            "diagnostics.log_level" => {
                cfg.diagnostics.log_level = val.trim().to_ascii_lowercase();
            }
            _ => warnings.push(ConfigWarning {
                source: ConfigSource::CliOverride,
                key: Some(key.clone()),
                message: format!("unrecognized CLI config override key '{key}'"),
            }),
        }
    }
}

fn normalize_and_warn(cfg: &mut AppConfig, warnings: &mut Vec<ConfigWarning>) {
    cfg.ui.theme = cfg.ui.theme.trim().to_ascii_lowercase();
    cfg.ui.language = cfg.ui.language.trim().to_ascii_lowercase();
    cfg.ui.output_format = cfg.ui.output_format.trim().to_ascii_lowercase();
    cfg.ui.color_depth = cfg.ui.color_depth.trim().to_ascii_lowercase();
    cfg.download.verify_mode = cfg.download.verify_mode.trim().to_ascii_lowercase();
    cfg.solver.default_backend = cfg.solver.default_backend.trim().to_ascii_lowercase();
    cfg.diagnostics.log_level = cfg.diagnostics.log_level.trim().to_ascii_lowercase();

    if try_lookup_palette(&cfg.ui.theme).is_none() {
        warnings.push(ConfigWarning {
            source: ConfigSource::CompiledDefaults,
            key: Some(String::from("ui.theme")),
            message: format!(
                "unknown theme '{}'; falling back to 'exodia'",
                cfg.ui.theme
            ),
        });
        cfg.ui.theme = String::from("exodia");
    }

    if !matches!(
        cfg.download.verify_mode.as_str(),
        "fast" | "normal" | "strict"
    ) {
        warnings.push(ConfigWarning {
            source: ConfigSource::CompiledDefaults,
            key: Some(String::from("download.verify_mode")),
            message: format!(
                "invalid verify_mode '{}'; falling back to 'fast'",
                cfg.download.verify_mode
            ),
        });
        cfg.download.verify_mode = String::from("fast");
    }

    if cfg.download.concurrency == 0 {
        cfg.download.concurrency = 1;
    }
    if cfg.download.per_host_concurrency == 0 {
        cfg.download.per_host_concurrency = 1;
    }
    if cfg.network.timeout_secs == 0 {
        cfg.network.timeout_secs = 30;
    }
    if cfg.watch.interval_secs == 0 {
        cfg.watch.interval_secs = 5;
    }
    if cfg.solver.max_workers == 0 {
        cfg.solver.max_workers = 1;
    }
}

pub struct ConfigLoader;

impl ConfigLoader {
    pub fn load(
        workspace_dir: Option<&Path>,
        cli_overrides: &CliConfigOverrides,
    ) -> CtfResult<(AppConfig, Vec<ConfigWarning>)> {
        let env_snapshot = snapshot_process_env();
        let config_dir = default_config_dir_from_env(&env_snapshot);
        let global_path = config_dir.join("config.toml");
        let cwd = std::env::current_dir().ok();
        Self::load_with_context(
            Some(&global_path),
            workspace_dir,
            cwd.as_deref(),
            &env_snapshot,
            cli_overrides,
        )
    }

    pub fn load_with_context(
        global_config_path: Option<&Path>,
        workspace_dir: Option<&Path>,
        cwd: Option<&Path>,
        process_env: &BTreeMap<String, String>,
        cli_overrides: &CliConfigOverrides,
    ) -> CtfResult<(AppConfig, Vec<ConfigWarning>)> {
        let mut warnings = Vec::new();

        let mut defaults = AppConfig::default();
        defaults.workspace.root_dir = default_workspace_root_from_env(process_env);

        let global_overlay = match global_config_path {
            Some(global_path) => {
                load_toml_overlay(global_path, ConfigSource::GlobalFile, &mut warnings)?
            }
            None => None,
        };
        let ws_overlay = match workspace_dir {
            Some(ws_dir) => {
                let ws_config_path = ws_dir.join(".ctf").join("config.toml");
                load_toml_overlay(&ws_config_path, ConfigSource::WorkspaceFile, &mut warnings)?
            }
            None => None,
        };

        let mut cfg: AppConfig = if global_overlay.is_none() && ws_overlay.is_none() {
            defaults
        } else {
            let base_val = toml::Value::try_from(&defaults)?;
            let mut merged_table = base_val.as_table().cloned().unwrap_or_default();

            if let Some(overlay) = global_overlay {
                merge_toml_tables(&mut merged_table, overlay);
            }
            if let Some(overlay) = ws_overlay {
                merge_toml_tables(&mut merged_table, overlay);
            }

            toml::Value::Table(merged_table)
                .try_into()
                .map_err(|e: toml::de::Error| {
                    CtfError::config_with_hint(
                        format!("failed to decode merged configuration: {e}"),
                        "Check field types across global and workspace config.toml files.",
                    )
                })?
        };

        if let Some(ws_dir) = workspace_dir {
            cfg.workspace.active_workspace = Some(ws_dir.to_path_buf());
        }

        let config_dir = global_config_path
            .and_then(Path::parent)
            .map(Path::to_path_buf)
            .unwrap_or_else(|| default_config_dir_from_env(process_env));

        let dotenv_files = find_dotenv_cascade(&config_dir, cwd, workspace_dir);
        let mut dotenv_vars = BTreeMap::new();
        for dotenv_path in dotenv_files {
            match read_bounded_config_file(&dotenv_path, ".env") {
                Ok(Some(text)) => {
                    for (k, v) in parse_dotenv_text(&text) {
                        dotenv_vars.insert(k, v);
                    }
                }
                Ok(None) => {}
                Err(err @ CtfError::Config { .. }) => return Err(err),
                Err(err) => warnings.push(ConfigWarning {
                    source: ConfigSource::DotEnv,
                    key: None,
                    message: format!("could not read {}: {err}", dotenv_path.display()),
                }),
            }
        }
        apply_env_map(&mut cfg, &dotenv_vars, ConfigSource::DotEnv, &mut warnings);

        apply_env_map(&mut cfg, process_env, ConfigSource::ProcessEnv, &mut warnings);

        apply_cli_overrides(&mut cfg, cli_overrides, &mut warnings);

        normalize_and_warn(&mut cfg, &mut warnings);

        Ok((cfg, warnings))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_dir_respects_xdg_and_home() {
        let mut env = BTreeMap::new();
        env.insert(String::from("HOME"), String::from("/home/tester"));
        assert_eq!(
            default_config_dir_from_env(&env),
            PathBuf::from("/home/tester/.config/ctf_toolkit")
        );

        env.insert(String::from("XDG_CONFIG_HOME"), String::from("/tmp/xdg_cfg"));
        assert_eq!(
            default_config_dir_from_env(&env),
            PathBuf::from("/tmp/xdg_cfg/ctf_toolkit")
        );
    }

    #[test]
    fn dotenv_parser_handles_quotes_exports_and_comments() {
        let raw = "\n# header comment\nexport CTF_THEME=dracula # inline comment\nCTF_URL=\"https://ctf.example:8443/path#frag\"\nCTF_FLAG_FORMAT='UCS{...}'\nEMPTY=\nINVALID_LINE\n";
        let parsed = parse_dotenv_text(raw);
        assert_eq!(parsed.get("CTF_THEME").map(String::as_str), Some("dracula"));
        assert_eq!(
            parsed.get("CTF_URL").map(String::as_str),
            Some("https://ctf.example:8443/path#frag")
        );
        assert_eq!(
            parsed.get("CTF_FLAG_FORMAT").map(String::as_str),
            Some("UCS{...}")
        );
        assert_eq!(parsed.get("EMPTY").map(String::as_str), Some(""));
        assert!(!parsed.contains_key("INVALID_LINE"));
    }

    #[test]
    fn six_layer_merge_precedence_works_deterministically() -> CtfResult<()> {
        let tmp = tempfile::tempdir()?;
        let global_dir = tmp.path().join("global");
        let ws_dir = tmp.path().join("ws");
        std::fs::create_dir_all(&global_dir)?;
        std::fs::create_dir_all(ws_dir.join(".ctf"))?;

        let global_cfg = global_dir.join("config.toml");
        std::fs::write(
            &global_cfg,
            "[ui]\ntheme = \"nord\"\nlanguage = \"vi\"\n[download]\nconcurrency = 6\n[network]\ntimeout_secs = 45\n",
        )?;

        std::fs::write(
            ws_dir.join(".ctf").join("config.toml"),
            "[ui]\ntheme = \"dracula\"\n[network]\ntimeout_secs = 60\n",
        )?;

        std::fs::write(
            ws_dir.join(".env"),
            "CTF_THEME=matrix\nCTF_CONCURRENCY=8\nCTF_SOLVER_BACKEND=codex\n",
        )?;

        let mut proc_env = BTreeMap::new();
        proc_env.insert(String::from("HOME"), tmp.path().display().to_string());
        proc_env.insert(String::from("CTF_THEME"), String::from("tokyo"));

        let overrides = CliConfigOverrides {
            timeout_secs: Some(90),
            ..CliConfigOverrides::default()
        };

        let (cfg, warnings) = ConfigLoader::load_with_context(
            Some(&global_cfg),
            Some(&ws_dir),
            Some(&ws_dir),
            &proc_env,
            &overrides,
        )?;

        assert!(warnings.is_empty());
        assert_eq!(cfg.ui.language, "vi");
        assert_eq!(cfg.download.concurrency, 8);
        assert_eq!(cfg.solver.default_backend, "codex");
        assert_eq!(cfg.ui.theme, "tokyo");
        assert_eq!(cfg.network.timeout_secs, 90);
        assert_eq!(cfg.workspace.active_workspace, Some(ws_dir));
        Ok(())
    }

    #[test]
    fn unknown_theme_and_bad_env_produce_warnings_without_crashing() -> CtfResult<()> {
        let mut proc_env = BTreeMap::new();
        proc_env.insert(String::from("CTF_THEME"), String::from("invalid_theme"));
        proc_env.insert(String::from("CTF_TIMEOUT"), String::from("not_a_number"));
        proc_env.insert(String::from("CTF_VERIFY_DOWNLOADS"), String::from("bogus"));

        let (cfg, warnings) = ConfigLoader::load_with_context(
            None,
            None,
            None,
            &proc_env,
            &CliConfigOverrides::default(),
        )?;

        assert_eq!(cfg.ui.theme, "exodia");
        assert_eq!(cfg.download.verify_mode, "fast");
        assert_eq!(cfg.network.timeout_secs, 30);
        assert_eq!(warnings.len(), 3);
        Ok(())
    }

    #[test]
    fn dotenv_cascade_and_malformed_toml_and_schema() -> CtfResult<()> {
        let tmp = tempfile::tempdir()?;
        let global_dir = tmp.path().join("cfg");
        let repo_dir = tmp.path().join("repo");
        let cwd_dir = repo_dir.join("sub");
        let ws_dir = tmp.path().join("ws");
        std::fs::create_dir_all(&global_dir)?;
        std::fs::create_dir_all(repo_dir.join(".git"))?;
        std::fs::create_dir_all(&cwd_dir)?;
        std::fs::create_dir_all(&ws_dir)?;

        std::fs::write(global_dir.join(".env"), "CTF_THEME=nord\nCTF_GIT_REMOTE=global\n")?;
        std::fs::write(repo_dir.join(".env"), "CTF_THEME=amber\nCTF_GIT_BASE_BRANCH=develop\n")?;
        std::fs::write(cwd_dir.join(".env"), "CTF_THEME=matrix\n")?;
        std::fs::write(ws_dir.join(".env"), "CTF_THEME=crimson\n")?;

        let global_toml = global_dir.join("config.toml");
        let mut overrides = CliConfigOverrides::default();
        overrides
            .extra
            .insert(String::from("diagnostics.log_level"), String::from("debug"));

        let (cfg, warnings) = ConfigLoader::load_with_context(
            Some(&global_toml),
            Some(&ws_dir),
            Some(&cwd_dir),
            &BTreeMap::new(),
            &overrides,
        )?;

        assert!(warnings.is_empty());
        assert_eq!(cfg.ui.theme, "crimson");
        assert_eq!(cfg.git.remote, "global");
        assert_eq!(cfg.git.base_branch, "develop");
        assert_eq!(cfg.diagnostics.log_level, "debug");

        std::fs::write(&global_toml, "[ui\nbroken = true")?;
        let bad = ConfigLoader::load_with_context(
            Some(&global_toml),
            None,
            None,
            &BTreeMap::new(),
            &CliConfigOverrides::default(),
        );
        assert!(bad.is_err());

        let schema = schemars::schema_for!(AppConfig);
        let serialized = serde_json::to_string(&schema)?;
        assert!(serialized.contains("AppConfig"));
        Ok(())
    }

    #[test]
    fn dotenv_bom_tabs_quoted_hashes_env_aliases_and_toml_normalization() -> CtfResult<()> {
        let bom_raw = "\u{FEFF}export\tCTF_THEME=nord\nCTF_URL=\"https://ctf.example/a # b\" # trailing\nCTF_FLAG_FORMAT='UCS{x # y}' # trailing\n";
        let parsed = parse_dotenv_text(bom_raw);
        assert_eq!(parsed.get("CTF_THEME").map(String::as_str), Some("nord"));
        assert_eq!(
            parsed.get("CTF_URL").map(String::as_str),
            Some("https://ctf.example/a # b")
        );
        assert_eq!(
            parsed.get("CTF_FLAG_FORMAT").map(String::as_str),
            Some("UCS{x # y}")
        );

        let tmp = tempfile::tempdir()?;
        let global_toml = tmp.path().join("config.toml");
        std::fs::write(
            &global_toml,
            "[ui]\ntheme = \" Tokyo-Night \"\n[download]\nverify_mode = \" STRICT \"\n",
        )?;

        let mut env = BTreeMap::new();
        env.insert(String::from("CTF_URL"), String::from("   "));
        env.insert(
            String::from("CTF_BASE_URL"),
            String::from("https://fallback.example"),
        );
        env.insert(String::from("CTF_INSECURE"), String::from(""));
        env.insert(String::from("CTF_TIMEOUT"), String::from("  "));
        env.insert(String::from("CTF_SOLVER_MAX_WORKERS"), String::from("5"));
        env.insert(String::from("CTF_SOLVER_ENGINE"), String::from("agy"));
        env.insert(String::from("CTF_DEBUG"), String::from("1"));
        env.insert(
            String::from("CTF_MAX_DOWNLOAD_SIZE"),
            String::from("2048000"),
        );
        env.insert(String::from("CTF_BRIDGE_PORT"), String::from("18888"));
        env.insert(String::from("CTF_DASHBOARD_PORT"), String::from("8689"));
        env.insert(String::from("BURP_MCP_PORT"), String::from("9999"));

        let (cfg, warnings) = ConfigLoader::load_with_context(
            Some(&global_toml),
            None,
            None,
            &env,
            &CliConfigOverrides::default(),
        )?;
        assert!(warnings.is_empty());
        assert_eq!(cfg.ui.theme, "tokyo-night");
        assert_eq!(cfg.download.verify_mode, "strict");
        assert_eq!(
            cfg.platform.base_url.as_deref(),
            Some("https://fallback.example")
        );
        assert_eq!(cfg.solver.max_workers, 5);
        assert_eq!(cfg.solver.default_backend, "agy");
        assert_eq!(cfg.diagnostics.log_level, "debug");
        assert_eq!(cfg.download.size_limit_bytes, 2_048_000);
        assert_eq!(cfg.bridge.ws_bind, "127.0.0.1:18888");
        assert_eq!(cfg.ui.web_bind, "127.0.0.1:8689");
        assert_eq!(cfg.burp.mcp_url, "http://127.0.0.1:9999/mcp");

        let repo_dir = tmp.path().join("repo");
        let sub_dir = repo_dir.join("sub");
        std::fs::create_dir_all(repo_dir.join(".git"))?;
        std::fs::create_dir_all(&sub_dir)?;
        std::fs::write(repo_dir.join(".env"), "CTF_THEME=amber\n")?;
        std::fs::write(sub_dir.join(".env"), "CTF_THEME=matrix\n")?;
        let (ws_wins, _) = ConfigLoader::load_with_context(
            None,
            Some(&repo_dir),
            Some(&sub_dir),
            &BTreeMap::new(),
            &CliConfigOverrides::default(),
        )?;
        assert_eq!(ws_wins.ui.theme, "amber");
        Ok(())
    }

    #[test]
    fn rejects_oversized_and_non_regular_config_and_dotenv_files() -> CtfResult<()> {
        let tmp = tempfile::tempdir()?;
        let cfg_path = tmp.path().join("config.toml");
        let max_len = usize::try_from(MAX_CONFIG_BYTES)
            .map_err(|_| CtfError::internal("MAX_CONFIG_BYTES conversion failed"))?;

        let exact_prefix = "[ui]\ntheme = \"nord\"\n";
        let mut exact_buf = String::with_capacity(max_len);
        exact_buf.push_str(exact_prefix);
        exact_buf.push_str(&" ".repeat(max_len.saturating_sub(exact_prefix.len())));
        assert_eq!(exact_buf.len(), max_len);
        std::fs::write(&cfg_path, &exact_buf)?;
        let (exact_cfg, _) = ConfigLoader::load_with_context(
            Some(&cfg_path),
            None,
            None,
            &BTreeMap::new(),
            &CliConfigOverrides::default(),
        )?;
        assert_eq!(exact_cfg.ui.theme, "nord");

        let mut oversized_toml = exact_buf;
        oversized_toml.push(' ');
        std::fs::write(&cfg_path, &oversized_toml)?;
        let toml_err = ConfigLoader::load_with_context(
            Some(&cfg_path),
            None,
            None,
            &BTreeMap::new(),
            &CliConfigOverrides::default(),
        );
        assert!(matches!(toml_err, Err(CtfError::Config { .. })));

        let dir_as_cfg = tmp.path().join("dir_config");
        std::fs::create_dir_all(&dir_as_cfg)?;
        let non_reg_err = ConfigLoader::load_with_context(
            Some(&dir_as_cfg),
            None,
            None,
            &BTreeMap::new(),
            &CliConfigOverrides::default(),
        );
        assert!(matches!(non_reg_err, Err(CtfError::Config { .. })));

        let ws_dir = tmp.path().join("ws_oversized_env");
        std::fs::create_dir_all(&ws_dir)?;
        let mut oversized_env = String::with_capacity(max_len + 16);
        oversized_env.push_str("CTF_THEME=");
        oversized_env.push_str(&"a".repeat(max_len));
        std::fs::write(ws_dir.join(".env"), &oversized_env)?;
        let env_err = ConfigLoader::load_with_context(
            None,
            Some(&ws_dir),
            None,
            &BTreeMap::new(),
            &CliConfigOverrides::default(),
        );
        assert!(matches!(env_err, Err(CtfError::Config { .. })));

        Ok(())
    }

    #[test]
    fn load_fast_path_without_toml_files_applies_env_and_cli() -> CtfResult<()> {
        let tmp = tempfile::tempdir()?;
        let missing_global = tmp.path().join("nonexistent_global.toml");
        let mut env = BTreeMap::new();
        env.insert(String::from("HOME"), tmp.path().display().to_string());
        env.insert(String::from("CTF_THEME"), String::from("nord"));
        let cli = CliConfigOverrides {
            timeout_secs: Some(45),
            ..CliConfigOverrides::default()
        };
        let (cfg, warnings) = ConfigLoader::load_with_context(
            Some(&missing_global),
            Some(tmp.path()),
            None,
            &env,
            &cli,
        )?;
        assert!(warnings.is_empty());
        assert_eq!(cfg.ui.theme, "nord");
        assert_eq!(cfg.network.timeout_secs, 45);
        assert_eq!(cfg.workspace.root_dir, tmp.path().join("Workspace").join("CTF"));
        assert_eq!(cfg.workspace.active_workspace, Some(tmp.path().to_path_buf()));
        Ok(())
    }
}
