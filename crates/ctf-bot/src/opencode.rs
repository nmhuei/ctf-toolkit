use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Child as StdChild, Command as StdCommand, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ctf_core::error::{CtfError, CtfResult};
use ctf_core::sanitize::{scrub_json_value, scrub_sensitive_text};
use ctf_solver::escalate::StagePlan;
use ctf_solver::sandbox::{
    EnvPolicy, PermissionProfile, WorkerBackend, WorkerSandbox, WorkerSandboxRole,
    detect_host_total_memory_bytes, resolve_worker_ssd_tmp_dir,
};
use ctf_solver::verifier::{
    compile_flag_search_regex, is_generic_flag_regex, normalize_flag_search_pattern,
    validate_candidate_flag,
};
use ctf_storage::atomic::{
    AtomicFile, MODE_DIR_PRIVATE, MODE_PRIVATE, SyncPolicy, ensure_dir_mode,
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::io::BufReader;
use tokio::process::{ChildStderr, ChildStdout};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::guard::{
    DEFAULT_SPILL_MAX_BYTES, DualLedgerTracker, LoopGuardConfig, LoopVerdict, StuckLoopGuard,
    reduce_or_spill_output,
};
use crate::launcher::{
    BoundedStreamLogWriter, DEFAULT_SOLVER_MAX_TOOL_CALLS_PER_TURN, MAX_STREAM_LINE_BYTES,
    MAX_STREAM_LOG_BYTES, StreamWatchdogConfig, kill_process_group_until_esrch, read_bounded_line,
};
pub use crate::models::{DEFAULT_OPENCODE_MODEL_LADDER, opencode_ladder_for_category};
use crate::models::{BotWorkspaceLayout, sanitize_path_segment};
use crate::stages::CapturedEscalateCall;
use crate::stream::{
    AgyInitEvent, AgyResultEvent, AgyResultStatus, AgyStderrError, AgyStepState, AgyStepType,
    AgyStepUpdateEvent, AgyStreamEvent, AgyToolError, AgyToolInfo, AgyTurnOutcome, AgyTurnTracker,
    AgyUsage, CapturedStageVerify, FilterBlockKind, GOAL_COMPLETE_MARKER,
    MAX_ACCUMULATED_DELTA_BYTES, MAX_SINGLE_TOOL_OUTPUT_BYTES, ToolReceipt, compact_head_tail_utf8,
    extract_tool_observation, parse_retry_after_secs,
};

pub const DEFAULT_OPENCODE_BINARY: &str = "opencode";
const DEFAULT_AGY_BINARY: &str = "agy";
pub const DEFAULT_OPENCODE_AGENT: &str = "build";
pub const DEFAULT_OPENCODE_SOLVER_MAX_TOOL_CALLS_PER_TURN: u32 = 80;
pub const DEFAULT_OPENCODE_MAX_READ_ONLY_TOOL_CALLS_PER_TURN: u32 = 120;
pub const OPENCODE_TOOL_OUTPUT_SPILL_BYTES: usize = 50 * 1024;
pub const OPENCODE_TOOL_OUTPUT_SPILL_LINES: usize = 2_000;
const MAX_SPILLED_TOOL_OUTPUT_PATHS: usize = 64;

const MIN_ROTATION_REMAINING_SECS: u64 = 15;
const MAX_ROTATION_REMAINING_FLOOR_SECS: u64 = 75;
const OPENCODE_MODEL_COOLDOWN_SECS: u64 = 180;
const OPENCODE_MAX_COOLDOWN_SECS: u64 = 900;
const OPENCODE_HEALTH_TTL_SECS: u64 = 900;
const OPENCODE_HEALTH_FILE_NAME: &str = "opencode_health.json";
const OPENCODE_TIMEOUT_COOLDOWN_SECS: u64 = 90;
const OPENCODE_FAILURE_COOLDOWN_BASE_SECS: u64 = 60;
const DEFAULT_OPENCODE_FIRST_EVENT_TIMEOUT_SECS: u64 = 90;
const DEFAULT_OPENCODE_IDLE_EVENT_TIMEOUT_SECS: u64 = 150;
const DECOMPOSER_OPENCODE_FIRST_EVENT_TIMEOUT_SECS: u64 = 12;
const DECOMPOSER_OPENCODE_IDLE_EVENT_TIMEOUT_SECS: u64 = 18;
const FREE_USAGE_LIMIT_COOLDOWN_MS: u64 = 900_000;
const OPENCODE_LAPTOP_MEMORY_THRESHOLD_BYTES: u64 = 20 * 1024 * 1024 * 1024;
const OPENCODE_LAPTOP_SOLVER_MEMORY_HIGH_BYTES: u64 = 1536 * 1024 * 1024;
const OPENCODE_LAPTOP_SOLVER_MEMORY_MAX_BYTES: u64 = 2048 * 1024 * 1024;
const OPENCODE_SERVER_SOLVER_MEMORY_HIGH_BYTES: u64 = 2560 * 1024 * 1024;
const OPENCODE_SERVER_SOLVER_MEMORY_MAX_BYTES: u64 = 3072 * 1024 * 1024;
const OPENCODE_TASKS_MAX: u32 = 256;
const OPENCODE_NODE_OPTIONS: &str = "--max-old-space-size=1024";
const OPENCODE_OMP_NUM_THREADS: &str = "2";
const OPENCODE_CHROMIUM_FLAGS: &str = "--disable-dev-shm-usage --no-sandbox --disable-gpu --renderer-process-limit=2 --js-flags=--max-old-space-size=512";
const OPENCODE_BUCKET_ACCOUNT_COOLDOWN_SECS: u64 = 900;
const OPENCODE_BUCKET_AUTH_COOLDOWN_SECS: u64 = 600;
const OPENCODE_MODELS_CACHE_TTL_SECS: u64 = 300;
const OPENCODE_MODELS_EMPTY_CACHE_TTL_SECS: u64 = 30;
const OPENCODE_MODELS_CACHE_MAX_ENTRIES: usize = 32;
const OPENCODE_MODELS_TIMEOUT_SECS: u64 = 5;
const OPENCODE_MODELS_MAX_OUTPUT_BYTES: usize = 256 * 1024;

const OPENCODE_EXTRA_ENV_ALLOWLIST: &[&str] = &[
    "OPENROUTER_API_KEY",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "GROQ_API_KEY",
    "DEEPSEEK_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "MISTRAL_API_KEY",
    "XAI_API_KEY",
    "OLLAMA_HOST",
    "OLLAMA_API_KEY",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "DBUS_SESSION_BUS_ADDRESS",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "RUSTUP_HOME",
    "NVM_DIR",
    "BUN_INSTALL",
    "PNPM_HOME",
    "DENO_INSTALL",
    "CONTAINERS_CONF_OVERRIDE",
];

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub fn opencode_quota_bucket(model: &str) -> String {
    let trimmed = model.trim();
    let base = trimmed
        .split_once('#')
        .map_or(trimmed, |(left, _)| left)
        .trim()
        .to_ascii_lowercase();
    if let Some((provider, rest)) = base.split_once('/') {
        if provider == "opencode" && (rest.ends_with("-free") || rest == "big-pickle") {
            return String::from("opencode:free");
        }
        if !provider.is_empty() {
            return format!("{provider}:account");
        }
    }
    String::from("default:account")
}

pub fn is_account_wide_quota_error(error_type: &str, message: &str, status: Option<u16>) -> bool {
    if status == Some(402) {
        return true;
    }
    let combined = format!("{error_type} {message}").to_ascii_lowercase();
    combined.contains("provider.free-limit")
        || combined.contains("free-limit")
        || combined.contains("freeusagelimit")
        || combined.contains("free usage limit")
        || combined.contains("insufficient_quota")
        || combined.contains("insufficient quota")
        || combined.contains("credit balance")
        || combined.contains("billing")
        || combined.contains("payment required")
}

pub fn is_auth_config_error(error_type: &str, message: &str, status: Option<u16>) -> bool {
    if matches!(status, Some(401 | 403)) {
        return true;
    }
    let combined = format!("{error_type} {message}").to_ascii_lowercase();
    combined.contains("invalid_api_key")
        || combined.contains("invalid api key")
        || combined.contains("unauthorized")
        || combined.contains("not configured")
        || combined.contains("missing api key")
        || combined.contains("authentication failed")
        || combined.contains("forbidden")
        || combined.contains("http 401")
        || combined.contains("status 401")
        || combined.contains("http 403")
        || combined.contains("status 403")
}

fn is_immediate_bucket_trip_error(error_type: &str, message: &str, status: Option<u16>) -> bool {
    if matches!(status, Some(401..=403)) || is_auth_config_error(error_type, message, status)
    {
        return true;
    }
    let combined = format!("{error_type} {message}").to_ascii_lowercase();
    combined.contains("insufficient_quota")
        || combined.contains("insufficient quota")
        || combined.contains("credit balance")
        || combined.contains("billing")
        || combined.contains("payment required")
}

fn is_transient_server_error(error_type: &str, message: &str, status: Option<u16>) -> bool {
    if matches!(status, Some(500 | 502 | 503 | 504 | 529)) {
        return true;
    }
    let combined = format!("{error_type} {message}").to_ascii_lowercase();
    combined.contains("overloaded")
        || combined.contains("service unavailable")
        || combined.contains("bad gateway")
        || combined.contains("gateway timeout")
        || combined.contains("internal server error")
        || combined.contains("http 500")
        || combined.contains("http 502")
        || combined.contains("http 503")
        || combined.contains("http 504")
        || combined.contains("http 529")
        || combined.contains("status 500")
        || combined.contains("status 502")
        || combined.contains("status 503")
        || combined.contains("status 504")
        || combined.contains("status 529")
        || combined.contains("econnreset")
        || combined.contains("transport:")
        || combined.contains("socket closed")
        || combined.contains("socket hang up")
        || combined.contains("connection reset")
}

fn build_opencode_child_env_from(
    source_env: &[(String, String)],
    policy: &EnvPolicy,
) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(source_env.len().min(64));
    for (k, v) in source_env {
        if policy.is_blocked(k) {
            continue;
        }
        let upper = k.to_ascii_uppercase();
        let allowed = policy
            .base_allowlist
            .iter()
            .any(|a| a.eq_ignore_ascii_case(k))
            || OPENCODE_EXTRA_ENV_ALLOWLIST
                .iter()
                .any(|a| a.eq_ignore_ascii_case(k))
            || upper.starts_with("OPENCODE_")
            || upper.starts_with("XDG_");
        if allowed {
            out.push((k.clone(), v.clone()));
        }
    }
    out
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct BucketHealthEntry {
    pub cooldown_until_unix: Option<u64>,
    pub consecutive_account_limit_models: HashSet<String>,
    pub reason: Option<String>,
    pub updated_at_unix: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
struct ModelHealthEntry {
    cooldown_until_unix: Option<u64>,
    consecutive_429s: u32,
    consecutive_failures: u32,
    successes: u32,
    ewma_ttfe_ms: Option<u64>,
    updated_at_unix: u64,
    #[serde(skip)]
    in_flight: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct PersistedOpenCodeHealth {
    saved_at_unix: u64,
    entries: HashMap<String, ModelHealthEntry>,
    #[serde(default)]
    buckets: HashMap<String, BucketHealthEntry>,
}

#[derive(Debug, Default)]
struct OpenCodeModelHealth {
    entries: HashMap<String, ModelHealthEntry>,
    buckets: HashMap<String, BucketHealthEntry>,
}

impl OpenCodeModelHealth {
    fn global() -> &'static StdMutex<Self> {
        static HEALTH: OnceLock<StdMutex<OpenCodeModelHealth>> = OnceLock::new();
        HEALTH.get_or_init(|| StdMutex::new(Self::default()))
    }

    fn increment_in_flight(&mut self, model: &str) {
        let key = model.trim();
        if key.is_empty() {
            return;
        }
        let entry = self.entries.entry(key.to_owned()).or_default();
        entry.in_flight = entry.in_flight.saturating_add(1);
    }

    fn decrement_in_flight(&mut self, model: &str) {
        let key = model.trim();
        if key.is_empty() {
            return;
        }
        if let Some(entry) = self.entries.get_mut(key) {
            entry.in_flight = entry.in_flight.saturating_sub(1);
        }
    }

    fn record_rate_limit_at(&mut self, model: &str, retry_after_ms: Option<u64>, now_unix: u64) {
        let key = model.trim();
        if key.is_empty() {
            return;
        }
        let entry = self.entries.entry(key.to_owned()).or_default();
        entry.consecutive_429s = entry.consecutive_429s.saturating_add(1);
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        entry.updated_at_unix = now_unix;
        let cooldown_secs = match retry_after_ms {
            Some(ms) => ms.div_ceil(1_000).clamp(30, OPENCODE_MAX_COOLDOWN_SECS),
            None => OPENCODE_MODEL_COOLDOWN_SECS
                .saturating_mul(u64::from(entry.consecutive_429s.min(3)))
                .min(OPENCODE_MAX_COOLDOWN_SECS),
        };
        let until = now_unix.saturating_add(cooldown_secs);
        entry.cooldown_until_unix = Some(match entry.cooldown_until_unix {
            Some(prev) if prev > until => prev,
            _ => until,
        });
    }

    fn record_failure_at(&mut self, model: &str, now_unix: u64) {
        let key = model.trim();
        if key.is_empty() {
            return;
        }
        let entry = self.entries.entry(key.to_owned()).or_default();
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        entry.updated_at_unix = now_unix;
        if entry.consecutive_failures >= 2 {
            let mult = u64::from(entry.consecutive_failures.saturating_sub(1).min(3));
            let until = now_unix.saturating_add(OPENCODE_FAILURE_COOLDOWN_BASE_SECS.saturating_mul(mult));
            entry.cooldown_until_unix = Some(match entry.cooldown_until_unix {
                Some(prev) if prev > until => prev,
                _ => until,
            });
        }
    }

    fn record_timeout_at(&mut self, model: &str, now_unix: u64) {
        let key = model.trim();
        if key.is_empty() {
            return;
        }
        let entry = self.entries.entry(key.to_owned()).or_default();
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        entry.updated_at_unix = now_unix;
        let until = now_unix.saturating_add(OPENCODE_TIMEOUT_COOLDOWN_SECS);
        entry.cooldown_until_unix = Some(match entry.cooldown_until_unix {
            Some(prev) if prev > until => prev,
            _ => until,
        });
    }

    fn record_liveness_at(&mut self, model: &str, now_unix: u64) {
        let key = model.trim();
        if key.is_empty() {
            return;
        }
        let entry = self.entries.entry(key.to_owned()).or_default();
        entry.cooldown_until_unix = None;
        entry.consecutive_429s = 0;
        entry.consecutive_failures = 0;
        entry.updated_at_unix = now_unix;
    }

    fn record_account_limit_at(
        &mut self,
        model: &str,
        error_type: &str,
        message: &str,
        status: Option<u16>,
        retry_after_ms: Option<u64>,
        now_unix: u64,
    ) -> bool {
        let key = model.trim();
        if key.is_empty() {
            return false;
        }
        let immediate = is_immediate_bucket_trip_error(error_type, message, status);
        let account_quota = is_account_wide_quota_error(error_type, message, status);
        if !immediate && !account_quota {
            return false;
        }
        let bucket_key = opencode_quota_bucket(key);
        let entry = self.buckets.entry(bucket_key).or_default();
        entry.updated_at_unix = now_unix;
        entry
            .consecutive_account_limit_models
            .insert(key.to_ascii_lowercase());
        let reason_text = if message.trim().is_empty() {
            error_type.trim().to_owned()
        } else {
            format!("{}: {}", error_type.trim(), message.trim())
        };
        if !reason_text.is_empty() {
            entry.reason = Some(collapse_single_line(&reason_text, 160));
        }
        let should_trip = immediate || entry.consecutive_account_limit_models.len() >= 2;
        if should_trip {
            let default_secs = if is_auth_config_error(error_type, message, status) {
                OPENCODE_BUCKET_AUTH_COOLDOWN_SECS
            } else {
                OPENCODE_BUCKET_ACCOUNT_COOLDOWN_SECS
            };
            let cooldown_secs = match retry_after_ms {
                Some(ms) => ms.div_ceil(1_000).clamp(30, OPENCODE_MAX_COOLDOWN_SECS),
                None => default_secs.min(OPENCODE_MAX_COOLDOWN_SECS),
            };
            let until = now_unix.saturating_add(cooldown_secs);
            entry.cooldown_until_unix = Some(match entry.cooldown_until_unix {
                Some(prev) if prev > until => prev,
                _ => until,
            });
        }
        should_trip
    }

    fn effective_cooldown_until(&self, model: &str, now_unix: u64) -> Option<u64> {
        let model_until = self
            .entries
            .get(model)
            .and_then(|entry| entry.cooldown_until_unix)
            .filter(|&u| u > now_unix);
        let bucket_key = opencode_quota_bucket(model);
        let bucket_until = self
            .buckets
            .get(&bucket_key)
            .and_then(|bucket| bucket.cooldown_until_unix)
            .filter(|&u| u > now_unix);
        match (model_until, bucket_until) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    fn bucket_cooldown_remaining_secs(&self, model: &str, now_unix: u64) -> Option<u64> {
        let bucket_key = opencode_quota_bucket(model);
        self.buckets
            .get(&bucket_key)
            .and_then(|bucket| bucket.cooldown_until_unix)
            .filter(|&u| u > now_unix)
            .map(|u| u.saturating_sub(now_unix))
    }

    fn record_success_at(&mut self, model: &str, ttfe_ms: Option<u64>, now_unix: u64) {
        let key = model.trim();
        if key.is_empty() {
            return;
        }
        let entry = self.entries.entry(key.to_owned()).or_default();
        entry.cooldown_until_unix = None;
        entry.consecutive_429s = 0;
        entry.consecutive_failures = 0;
        entry.successes = entry.successes.saturating_add(1);
        entry.updated_at_unix = now_unix;
        if let Some(sample) = ttfe_ms {
            entry.ewma_ttfe_ms = Some(match entry.ewma_ttfe_ms {
                Some(prev) => (prev.saturating_mul(3).saturating_add(sample)) / 4,
                None => sample,
            });
        }
        let bucket_key = opencode_quota_bucket(key);
        self.buckets.remove(&bucket_key);
    }

    fn prune_stale_at(&mut self, now_unix: u64) {
        for entry in self.entries.values_mut() {
            if entry.cooldown_until_unix.is_some_and(|until| until <= now_unix) {
                entry.cooldown_until_unix = None;
            }
        }
        self.entries.retain(|_, entry| {
            if entry.in_flight > 0 {
                return true;
            }
            if entry.cooldown_until_unix.is_some_and(|until| until > now_unix) {
                return true;
            }
            !(entry.updated_at_unix > 0
                && now_unix.saturating_sub(entry.updated_at_unix) > OPENCODE_HEALTH_TTL_SECS)
        });
        for bucket in self.buckets.values_mut() {
            if bucket.cooldown_until_unix.is_some_and(|until| until <= now_unix) {
                bucket.cooldown_until_unix = None;
                bucket.consecutive_account_limit_models.clear();
            }
        }
        self.buckets.retain(|_, bucket| {
            if bucket.cooldown_until_unix.is_some_and(|until| until > now_unix) {
                return true;
            }
            if bucket.consecutive_account_limit_models.is_empty() {
                return false;
            }
            !(bucket.updated_at_unix > 0
                && now_unix.saturating_sub(bucket.updated_at_unix) > OPENCODE_HEALTH_TTL_SECS)
        });
    }

    fn min_cooldown_remaining_secs_for(&self, models: &[&str], now_unix: u64) -> Option<u64> {
        if models.is_empty() {
            return None;
        }
        let mut min_rem: Option<u64> = None;
        for &model in models {
            let until = self.effective_cooldown_until(model, now_unix)?;
            let rem = until.saturating_sub(now_unix);
            min_rem = Some(match min_rem {
                Some(prev) => prev.min(rem),
                None => rem,
            });
        }
        min_rem
    }

    fn load_persisted_from_path(&mut self, path: &Path, now_unix: u64) {
        self.prune_stale_at(now_unix);
        let Ok(raw) = std::fs::read_to_string(path) else {
            return;
        };
        let Ok(persisted) = serde_json::from_str::<PersistedOpenCodeHealth>(&raw) else {
            return;
        };
        for (model, mut entry) in persisted.entries {
            let key = model.trim();
            if key.is_empty() {
                continue;
            }
            entry.in_flight = 0;
            if entry.updated_at_unix == 0 {
                entry.updated_at_unix = persisted.saved_at_unix;
            }
            if entry.cooldown_until_unix.is_some_and(|until| until <= now_unix) {
                entry.cooldown_until_unix = None;
            }
            let is_stale = entry.updated_at_unix > 0
                && now_unix.saturating_sub(entry.updated_at_unix) > OPENCODE_HEALTH_TTL_SECS
                && entry.cooldown_until_unix.is_none();
            if is_stale {
                continue;
            }
            if let Some(existing) = self.entries.get_mut(key) {
                let keep_in_flight = existing.in_flight;
                let merged_cooldown = match (existing.cooldown_until_unix, entry.cooldown_until_unix) {
                    (Some(a), Some(b)) => Some(a.max(b)),
                    (Some(a), None) => Some(a),
                    (None, Some(b)) => Some(b),
                    (None, None) => None,
                };
                if entry.updated_at_unix >= existing.updated_at_unix {
                    *existing = entry;
                }
                existing.cooldown_until_unix = merged_cooldown;
                existing.in_flight = keep_in_flight;
            } else {
                self.entries.insert(key.to_owned(), entry);
            }
        }
        for (bucket_name, mut bucket) in persisted.buckets {
            let key = bucket_name.trim();
            if key.is_empty() {
                continue;
            }
            if bucket.updated_at_unix == 0 {
                bucket.updated_at_unix = persisted.saved_at_unix;
            }
            if bucket.cooldown_until_unix.is_some_and(|until| until <= now_unix) {
                bucket.cooldown_until_unix = None;
                bucket.consecutive_account_limit_models.clear();
            }
            let is_stale = bucket.cooldown_until_unix.is_none()
                && (bucket.consecutive_account_limit_models.is_empty()
                    || (bucket.updated_at_unix > 0
                        && now_unix.saturating_sub(bucket.updated_at_unix)
                            > OPENCODE_HEALTH_TTL_SECS));
            if is_stale {
                continue;
            }
            if let Some(existing) = self.buckets.get_mut(key) {
                let merged_cooldown =
                    match (existing.cooldown_until_unix, bucket.cooldown_until_unix) {
                        (Some(a), Some(b)) => Some(a.max(b)),
                        (Some(a), None) => Some(a),
                        (None, Some(b)) => Some(b),
                        (None, None) => None,
                    };
                for m in bucket.consecutive_account_limit_models {
                    existing.consecutive_account_limit_models.insert(m);
                }
                if bucket.updated_at_unix >= existing.updated_at_unix {
                    existing.updated_at_unix = bucket.updated_at_unix;
                    if bucket.reason.is_some() {
                        existing.reason = bucket.reason;
                    }
                }
                existing.cooldown_until_unix = merged_cooldown;
            } else {
                self.buckets.insert(key.to_owned(), bucket);
            }
        }
    }

    fn save_persisted_to_path(&mut self, path: &Path, now_unix: u64) -> CtfResult<()> {
        self.prune_stale_at(now_unix);
        if let Some(parent) = path.parent() {
            ensure_dir_mode(parent, MODE_DIR_PRIVATE)?;
        }
        let payload = PersistedOpenCodeHealth {
            saved_at_unix: now_unix,
            entries: self.entries.clone(),
            buckets: self.buckets.clone(),
        };
        let rendered = serde_json::to_vec_pretty(&payload)?;
        AtomicFile::write_atomic_with_policy(path, &rendered, MODE_PRIVATE, SyncPolicy::AtomicNoSync)
    }

    fn rank_ladder(
        &mut self,
        preferred: Option<&str>,
        configured: &[String],
        exclude: &HashSet<String>,
        spread_seed: usize,
        now_unix: u64,
    ) -> Vec<String> {
        self.prune_stale_at(now_unix);

        let normalized_preferred = preferred
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.contains('/'));
        let candidates: Vec<String> = effective_opencode_ladder(preferred, configured)
            .into_iter()
            .filter(|m| !exclude.contains(m))
            .collect();
        let len = candidates.len();
        if len == 0 {
            return Vec::new();
        }

        type HealthyModelRankKey = (bool, bool, u32, Reverse<u32>, u64, usize);
        let mut healthy: Vec<(HealthyModelRankKey, String)> = Vec::with_capacity(len);
        let mut cooled: Vec<((u64, usize), String)> = Vec::new();

        for (idx, model) in candidates.into_iter().enumerate() {
            let snap = self.entries.get(&model).cloned().unwrap_or_default();
            let is_preferred = normalized_preferred.is_some_and(|p| p == model);
            if let Some(until) = self.effective_cooldown_until(&model, now_unix) {
                cooled.push(((until, idx), model));
            } else {
                let preferred_penalty = !(is_preferred && snap.consecutive_failures == 0);
                let key = (
                    preferred_penalty,
                    snap.in_flight > 0,
                    snap.consecutive_failures,
                    Reverse(snap.successes),
                    snap.ewma_ttfe_ms.unwrap_or(u64::MAX),
                    idx,
                );
                healthy.push((key, model));
            }
        }

        healthy.sort_by_key(|(k, _)| *k);
        let pinned_preferred = normalized_preferred.is_some()
            && healthy.first().is_some_and(|(k, _)| !k.0);
        if !pinned_preferred && spread_seed > 0 {
            let top_k = healthy.len().min(4);
            if top_k > 1 {
                let rot = spread_seed % top_k;
                if rot > 0
                    && let Some(top_slice) = healthy.get_mut(..top_k)
                {
                    top_slice.rotate_left(rot);
                }
            }
        }
        cooled.sort_by_key(|(k, _)| *k);

        let mut ranked = Vec::with_capacity(len);
        ranked.extend(healthy.into_iter().map(|(_, m)| m));
        ranked.extend(cooled.into_iter().map(|(_, m)| m));
        ranked
    }
}

struct ModelInFlightGuard {
    model: String,
}

impl ModelInFlightGuard {
    fn acquire(model: &str) -> Self {
        let key = model.trim().to_owned();
        if !key.is_empty()
            && let Ok(mut guard) = OpenCodeModelHealth::global().lock()
        {
            guard.increment_in_flight(&key);
        }
        Self { model: key }
    }
}

impl Drop for ModelInFlightGuard {
    fn drop(&mut self) {
        if !self.model.is_empty()
            && let Ok(mut guard) = OpenCodeModelHealth::global().lock()
        {
            guard.decrement_in_flight(&self.model);
        }
    }
}

pub fn rank_opencode_ladder(
    preferred: Option<&str>,
    configured: &[String],
    exclude: &HashSet<String>,
    spread_seed: usize,
) -> Vec<String> {
    let now_unix = current_unix_secs();
    match OpenCodeModelHealth::global().lock() {
        Ok(mut guard) => guard.rank_ladder(preferred, configured, exclude, spread_seed, now_unix),
        Err(_) => {
            let mut candidates: Vec<String> = effective_opencode_ladder(preferred, configured)
                .into_iter()
                .filter(|m| !exclude.contains(m))
                .collect();
            let top_k = candidates.len().min(4);
            if preferred.is_none() && top_k > 1 && spread_seed > 0 {
                let rot = spread_seed % top_k;
                if rot > 0
                    && let Some(top_slice) = candidates.get_mut(..top_k)
                {
                    top_slice.rotate_left(rot);
                }
            }
            candidates
        }
    }
}

pub fn rank_opencode_ladder_for_category_with_spread(
    category: Option<&str>,
    preferred: Option<&str>,
    now_unix: u64,
    spread_seed: usize,
) -> Vec<String> {
    let base: Vec<String> = opencode_ladder_for_category(category)
        .into_iter()
        .map(str::to_owned)
        .collect();
    let empty = HashSet::new();
    match OpenCodeModelHealth::global().lock() {
        Ok(mut guard) => guard.rank_ladder(preferred, &base, &empty, spread_seed, now_unix),
        Err(_) => {
            let mut candidates = effective_opencode_ladder(preferred, &base);
            let top_k = candidates.len().min(4);
            if preferred.is_none() && top_k > 1 && spread_seed > 0 {
                let rot = spread_seed % top_k;
                if rot > 0
                    && let Some(top_slice) = candidates.get_mut(..top_k)
                {
                    top_slice.rotate_left(rot);
                }
            }
            candidates
        }
    }
}

pub fn rank_opencode_ladder_for_category(
    category: Option<&str>,
    preferred: Option<&str>,
    now_unix: u64,
) -> Vec<String> {
    rank_opencode_ladder_for_category_with_spread(category, preferred, now_unix, 0)
}

pub fn opencode_health_path(workspace_root: &Path) -> PathBuf {
    BotWorkspaceLayout::new(workspace_root)
        .root_dir()
        .join(OPENCODE_HEALTH_FILE_NAME)
}

pub fn load_persisted_opencode_health(workspace_root: &Path) {
    let path = opencode_health_path(workspace_root);
    let now_unix = current_unix_secs();
    if let Ok(mut guard) = OpenCodeModelHealth::global().lock() {
        guard.load_persisted_from_path(&path, now_unix);
    }
}

pub fn save_persisted_opencode_health(workspace_root: &Path) {
    let path = opencode_health_path(workspace_root);
    let now_unix = current_unix_secs();
    if let Ok(mut guard) = OpenCodeModelHealth::global().lock() {
        let _ = guard.save_persisted_to_path(&path, now_unix);
    }
}

pub fn min_opencode_cooldown_remaining_secs_for(
    models: &[String],
    now_unix: u64,
) -> Option<u64> {
    let refs: Vec<&str> = models
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    OpenCodeModelHealth::global()
        .lock()
        .ok()
        .and_then(|guard| guard.min_cooldown_remaining_secs_for(&refs, now_unix))
}

pub fn min_opencode_cooldown_remaining_secs(now_unix: u64) -> Option<u64> {
    let models: Vec<String> = DEFAULT_OPENCODE_MODEL_LADDER
        .iter()
        .map(|m| (*m).to_owned())
        .collect();
    min_opencode_cooldown_remaining_secs_for(&models, now_unix)
}

pub fn record_opencode_liveness(model: &str) {
    if let Ok(mut guard) = OpenCodeModelHealth::global().lock() {
        guard.record_liveness_at(model, current_unix_secs());
    }
}

fn record_opencode_rate_limit(model: &str, retry_after_ms: Option<u64>) {
    if let Ok(mut guard) = OpenCodeModelHealth::global().lock() {
        guard.record_rate_limit_at(model, retry_after_ms, current_unix_secs());
    }
}

fn record_opencode_account_limit(
    model: &str,
    error_type: &str,
    message: &str,
    status: Option<u16>,
    retry_after_ms: Option<u64>,
) -> bool {
    if let Ok(mut guard) = OpenCodeModelHealth::global().lock() {
        guard.record_account_limit_at(
            model,
            error_type,
            message,
            status,
            retry_after_ms,
            current_unix_secs(),
        )
    } else {
        false
    }
}

fn record_opencode_failure(model: &str) {
    if let Ok(mut guard) = OpenCodeModelHealth::global().lock() {
        guard.record_failure_at(model, current_unix_secs());
    }
}

fn record_opencode_timeout(model: &str) {
    if let Ok(mut guard) = OpenCodeModelHealth::global().lock() {
        guard.record_timeout_at(model, current_unix_secs());
    }
}

fn record_opencode_success(model: &str, ttfe_ms: Option<u64>) {
    if let Ok(mut guard) = OpenCodeModelHealth::global().lock() {
        guard.record_success_at(model, ttfe_ms, current_unix_secs());
    }
}
const ERROR_DRAIN_GRACE_MS: u64 = 250;
const CHILD_EXIT_WAIT_SECS: u64 = 5;
const LOG_CHANNEL_CAPACITY: usize = 256;
const MAX_TOOL_OBSERVATIONS: usize = 64;
const MAX_TOOL_OBSERVATION_BYTES: usize = 4_096;
const MAX_INSPECTED_FILES: usize = 512;
const MAX_INPUT_SUMMARY_CHARS: usize = 240;
const MAX_COMMAND_SUMMARY_CHARS: usize = 300;
const MAX_STDERR_TAIL_LINES: usize = 8;
const MAX_STDERR_TAIL_LINE_BYTES: usize = 512;

#[derive(Debug, Clone, PartialEq)]
pub enum OpenCodeEvent {
    StepStart {
        session_id: Option<String>,
    },
    ToolUse {
        session_id: Option<String>,
        call_id: Option<String>,
        tool_name: String,
        status: String,
        input_summary: String,
        input_raw: Option<Value>,
        output_text: String,
        exit_code: Option<i32>,
    },
    Text {
        session_id: Option<String>,
        text: String,
    },
    StepFinish {
        session_id: Option<String>,
        reason: String,
        input_tokens: u64,
        output_tokens: u64,
        reasoning_tokens: u64,
        cache_read_tokens: u64,
        cache_write_tokens: u64,
    },
    Error {
        session_id: Option<String>,
        error_type: String,
        message: String,
        status: Option<u16>,
        retry_after_ms: Option<u64>,
        is_rate_limit: bool,
        is_filter_block: bool,
    },
}

#[derive(Debug, Clone)]
pub struct OpenCodeTurnConfig {
    pub opencode_binary: String,
    pub agent: String,
    pub model_ladder: Vec<String>,
    pub workdir: PathBuf,
    pub log_path: PathBuf,
    pub initial_session_id: Option<String>,
    pub prompt: String,
    pub continuation_prompt: String,
    pub timeout_secs: u64,
    pub max_model_rotations: usize,
    pub flag_regex: Option<Regex>,
    pub live_pid_slot: Option<Arc<AtomicU64>>,
    pub loop_guard_config: Option<LoopGuardConfig>,
    pub watchdog: Option<StreamWatchdogConfig>,
    pub shared_tokens: Option<Arc<AtomicU64>>,
    pub slot_tokens: Option<Arc<AtomicU64>>,
    pub live_last_tool: Option<Arc<StdMutex<Option<String>>>>,
    pub solver_path: Option<PathBuf>,
    pub abort_on_tool_use: bool,
    pub reset_session_on_rotate: bool,
    pub sandbox_role: WorkerSandboxRole,
    pub containers_conf_override: Option<PathBuf>,
    pub challenge_dir: Option<PathBuf>,
    pub extra_env: BTreeMap<String, String>,
    pub mcp_config_path: Option<PathBuf>,
    pub category: Option<String>,
}

impl Default for OpenCodeTurnConfig {
    fn default() -> Self {
        Self {
            opencode_binary: String::from(DEFAULT_OPENCODE_BINARY),
            agent: String::from(DEFAULT_OPENCODE_AGENT),
            model_ladder: Vec::new(),
            workdir: PathBuf::new(),
            log_path: PathBuf::new(),
            initial_session_id: None,
            prompt: String::new(),
            continuation_prompt: String::new(),
            timeout_secs: 60,
            max_model_rotations: 4,
            flag_regex: None,
            live_pid_slot: None,
            loop_guard_config: None,
            watchdog: None,
            shared_tokens: None,
            slot_tokens: None,
            live_last_tool: None,
            solver_path: None,
            abort_on_tool_use: false,
            reset_session_on_rotate: false,
            sandbox_role: WorkerSandboxRole::Solver,
            containers_conf_override: None,
            challenge_dir: None,
            extra_env: BTreeMap::new(),
            mcp_config_path: None,
            category: None,
        }
    }
}

impl OpenCodeTurnConfig {
    pub fn with_challenge_dir(mut self, path: Option<PathBuf>) -> Self {
        self.challenge_dir = path;
        self
    }

    pub fn with_extra_env(mut self, extra_env: BTreeMap<String, String>) -> Self {
        self.extra_env = extra_env;
        self
    }

    pub fn with_containers_conf_override(mut self, path: Option<PathBuf>) -> Self {
        self.containers_conf_override = path;
        self
    }

    pub fn with_mcp_config_path(mut self, path: Option<PathBuf>) -> Self {
        self.mcp_config_path = path;
        self
    }
}

#[derive(Debug, Clone)]
pub struct OpenCodeTurnOutput {
    pub outcome: AgyTurnOutcome,
    pub usage: AgyUsage,
    pub session_id: Option<String>,
    pub final_model: String,
    pub models_tried: Vec<String>,
    pub final_text: String,
    pub tool_calls_done: u32,
    pub tool_errors: u32,
    pub tool_observations: Vec<String>,
    pub exec_observations: Vec<String>,
    pub inspected_files: Vec<String>,
    pub last_command_summary: Option<String>,
    pub elapsed_ms: u64,
    pub loop_verdict: LoopVerdict,
    pub first_tool_ms: Option<u64>,
    pub tool_receipts: Vec<ToolReceipt>,
    pub successful_local_exec_hashes: Vec<String>,
    pub last_error_signature: Option<String>,
    pub has_non_echo_exec_receipt: bool,
    pub mcp_calls_done: u32,
    pub escalate_calls: Vec<CapturedEscalateCall>,
    pub stage_verify_candidates: Vec<CapturedStageVerify>,
    pub captured_stage_plans: Vec<StagePlan>,
    pub tokens_already_accounted: bool,
    pub spilled_tool_outputs: Vec<PathBuf>,
    pub passive_flag_candidate_count: usize,
    pub passive_flag_candidate_hashes: Vec<String>,
}

pub fn should_spill_opencode_tool_output(raw: &str) -> bool {
    raw.len() > OPENCODE_TOOL_OUTPUT_SPILL_BYTES
        || raw
            .lines()
            .take(OPENCODE_TOOL_OUTPUT_SPILL_LINES.saturating_add(1))
            .count()
            > OPENCODE_TOOL_OUTPUT_SPILL_LINES
}

pub fn spill_oversized_opencode_tool_output(
    raw: &str,
    workdir: &Path,
    tool_name: &str,
    step_index: u64,
) -> Option<(String, Option<PathBuf>)> {
    if !should_spill_opencode_tool_output(raw) {
        return None;
    }
    let spill_dir = workdir.join(".tool-output");
    let label = format!("opencode_{tool_name}_step_{step_index}");
    let preview_limit = DEFAULT_SPILL_MAX_BYTES.min(4_096);
    if let Ok(res) = reduce_or_spill_output(raw.as_bytes(), preview_limit, &spill_dir, &label)
        && res.spilled_path.is_some()
    {
        return Some((res.preview, res.spilled_path));
    }
    let safe_label = sanitize_path_segment(&label, "output");
    let digest = blake3::hash(raw.as_bytes()).to_hex();
    let short_hash = digest.as_str().get(..8).unwrap_or("00000000");
    let spill_path = spill_dir.join(format!("{safe_label}_{short_hash}.txt"));
    let written_path = ensure_dir_mode(&spill_dir, MODE_DIR_PRIVATE)
        .and_then(|()| {
            AtomicFile::write_atomic_with_policy(
                &spill_path,
                raw.as_bytes(),
                MODE_PRIVATE,
                SyncPolicy::AtomicNoSync,
            )
        })
        .ok()
        .map(|()| spill_path);
    let head_tail = compact_head_tail_utf8(raw, preview_limit);
    let preview = match &written_path {
        Some(path) => format!(
            "{head_tail}\n... [spilled {} bytes ({} lines) to {}]",
            raw.len(),
            raw.lines().count(),
            path.display()
        ),
        None => head_tail,
    };
    Some((preview, written_path))
}

fn opencode_tool_call_tracking_key(
    call_id: Option<&str>,
    canonical_name: &str,
    input_summary: &str,
) -> String {
    if let Some(cid) = call_id.map(str::trim).filter(|s| !s.is_empty()) {
        return format!("id:{cid}");
    }
    format!("tool:{canonical_name}:{input_summary}")
}

fn update_active_opencode_tool_calls(
    active_tool_calls: &mut HashSet<String>,
    call_id: Option<&str>,
    canonical_name: &str,
    input_summary: &str,
    is_in_progress: bool,
) {
    let key = opencode_tool_call_tracking_key(call_id, canonical_name, input_summary);
    if is_in_progress {
        active_tool_calls.insert(key);
        return;
    }
    if active_tool_calls.remove(&key) {
        return;
    }
    if call_id.is_none() {
        let prefix = format!("tool:{canonical_name}:");
        if let Some(fallback_key) = active_tool_calls
            .iter()
            .find(|existing| existing.starts_with(&prefix))
            .cloned()
        {
            active_tool_calls.remove(&fallback_key);
        }
    }
}

fn extract_flag_prefix_hint(flag_regex: Option<&Regex>) -> Vec<String> {
    let Some(re) = flag_regex else {
        return Vec::new();
    };
    let raw = re.as_str().trim().trim_start_matches('^');
    let raw = raw.strip_prefix("(?i)").unwrap_or(raw);
    let Some((prefix, _)) = raw.split_once(r"\{") else {
        return Vec::new();
    };
    let cleaned = prefix.trim();
    if !cleaned.is_empty()
        && cleaned.len() <= 32
        && cleaned
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        vec![cleaned.to_owned()]
    } else {
        Vec::new()
    }
}

fn build_opencode_turn_extra_env(
    cfg: &OpenCodeTurnConfig,
    policy: &EnvPolicy,
) -> Vec<(String, String)> {
    let mut merged: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in &cfg.extra_env {
        let key = k.trim();
        if !key.is_empty() && !policy.is_blocked(key) {
            merged.insert(key.to_owned(), v.clone());
        }
    }
    if let Some(ref chall_dir) = cfg.challenge_dir
        && !chall_dir.as_os_str().is_empty()
    {
        merged.insert(
            String::from("CTF_CHALLENGE_DIR"),
            chall_dir.to_string_lossy().into_owned(),
        );
    }
    if let Some(ref containers_conf) = cfg.containers_conf_override
        && !containers_conf.as_os_str().is_empty()
    {
        merged.insert(
            String::from("CONTAINERS_CONF_OVERRIDE"),
            containers_conf.to_string_lossy().into_owned(),
        );
    }
    if let Some(ref mcp_path) = cfg.mcp_config_path
        && !mcp_path.as_os_str().is_empty()
    {
        merged.insert(
            String::from("OPENCODE_CONFIG"),
            mcp_path.to_string_lossy().into_owned(),
        );
    }
    merged.into_iter().collect()
}

fn is_host_snoop_command(cmd: &str) -> bool {
    let low = cmd.to_ascii_lowercase();
    low.contains("find / ")
        || low.contains("find /home")
        || low.contains("ls -la /home")
        || low.contains("ls /home")
        || low.contains("ps aux")
        || low.contains("ps -ef")
        || low.contains(".secrets")
        || low.contains("harness.py")
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn resolve_opencode_binary_with_env(
    configured: &str,
    path_env: Option<&OsStr>,
    home_dir: Option<&Path>,
) -> String {
    let trimmed = configured.trim();
    let target = if trimmed.is_empty() {
        DEFAULT_OPENCODE_BINARY
    } else {
        trimmed
    };

    if Path::new(target).is_file() {
        return target.to_owned();
    }

    let is_bare_name = !target.contains('/') && !target.contains('\\');
    if is_bare_name {
        if let Some(raw_path) = path_env {
            for dir in std::env::split_paths(raw_path) {
                let candidate = dir.join(target);
                if is_executable_file(&candidate) {
                    return candidate.to_string_lossy().into_owned();
                }
            }
        }
        if let Some(home) = home_dir {
            let fallback = home.join(".opencode").join("bin").join(target);
            if fallback.is_file() {
                return fallback.to_string_lossy().into_owned();
            }
        }
    }

    target.to_owned()
}

pub fn resolve_opencode_binary(configured: &str) -> String {
    let path_env = std::env::var_os("PATH");
    let home_dir = std::env::var_os("HOME").map(PathBuf::from);
    resolve_opencode_binary_with_env(configured, path_env.as_deref(), home_dir.as_deref())
}

fn detect_binary_with_env(
    configured: &str,
    default_name: &str,
    path_env: Option<&OsStr>,
    home_fallback: Option<PathBuf>,
) -> Option<PathBuf> {
    let trimmed = configured.trim();
    let target = if trimmed.is_empty() {
        default_name
    } else {
        trimmed
    };

    if target.contains('/') || target.contains('\\') {
        let explicit = PathBuf::from(target);
        return is_executable_file(&explicit).then_some(explicit);
    }

    if let Some(raw_path) = path_env {
        for dir in std::env::split_paths(raw_path) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            let candidate = dir.join(target);
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
    }

    if let Some(fallback) = home_fallback
        && is_executable_file(&fallback)
    {
        return Some(fallback);
    }

    None
}

pub fn detect_opencode_binary(configured: &str) -> Option<PathBuf> {
    let path_env = std::env::var_os("PATH");
    let home_fallback = std::env::var_os("HOME").map(|h| {
        PathBuf::from(h)
            .join(".opencode")
            .join("bin")
            .join(DEFAULT_OPENCODE_BINARY)
    });
    detect_binary_with_env(
        configured,
        DEFAULT_OPENCODE_BINARY,
        path_env.as_deref(),
        home_fallback,
    )
}

pub fn detect_agy_binary(configured: &str) -> Option<PathBuf> {
    let path_env = std::env::var_os("PATH");
    let home_fallback = std::env::var_os("HOME").map(|h| {
        PathBuf::from(h)
            .join(".local")
            .join("bin")
            .join(DEFAULT_AGY_BINARY)
    });
    detect_binary_with_env(
        configured,
        DEFAULT_AGY_BINARY,
        path_env.as_deref(),
        home_fallback,
    )
}

pub fn effective_opencode_ladder(
    preferred_model: Option<&str>,
    configured_ladder: &[String],
) -> Vec<String> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut out: Vec<String> = Vec::new();

    if let Some(pref) = preferred_model.map(str::trim)
        && !pref.is_empty()
        && pref.contains('/')
        && seen.insert(pref.to_owned())
    {
        out.push(pref.to_owned());
    }

    let filtered_configured: Vec<&str> = configured_ladder
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();

    if filtered_configured.is_empty() {
        for &model in DEFAULT_OPENCODE_MODEL_LADDER {
            if seen.insert(model.to_owned()) {
                out.push(model.to_owned());
            }
        }
    } else {
        for model in filtered_configured {
            if seen.insert(model.to_owned()) {
                out.push(model.to_owned());
            }
        }
    }

    out
}

fn strip_ansi_escapes(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            if chars.peek() == Some(&'[') {
                let _ = chars.next();
                for esc_ch in chars.by_ref() {
                    if ('@'..='~').contains(&esc_ch) {
                        break;
                    }
                }
            }
            continue;
        }
        out.push(ch);
    }
    out
}

fn is_valid_opencode_model_slug(token: &str) -> bool {
    let trimmed = token.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.starts_with('.')
        || trimmed.starts_with('~')
        || trimmed.contains("://")
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.contains("//")
        || trimmed.ends_with('/')
        || trimmed.ends_with(':')
        || trimmed.ends_with(',')
        || trimmed.ends_with(';')
        || trimmed.eq_ignore_ascii_case("provider/model")
    {
        return false;
    }
    let Some((provider, rest)) = trimmed.split_once('/') else {
        return false;
    };
    if provider.is_empty()
        || rest.is_empty()
        || provider.eq_ignore_ascii_case("http")
        || provider.eq_ignore_ascii_case("https")
    {
        return false;
    }
    let prov_ok = provider
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric())
        && provider
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    let rest_ok = rest
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric())
        && rest.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '.' | '_' | '-' | ':' | '/' | '#' | '@' | '+')
        });
    prov_ok && rest_ok
}

pub fn parse_opencode_models_output(raw: &str) -> Vec<String> {
    let cleaned = strip_ansi_escapes(raw);
    let mut seen: HashSet<String> = HashSet::new();
    let mut out: Vec<String> = Vec::new();
    for line in cleaned.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let first = trimmed.split_whitespace().next().unwrap_or_default();
        if is_valid_opencode_model_slug(first) && seen.insert(first.to_owned()) {
            out.push(first.to_owned());
        }
    }
    out
}

struct DiscoveredModelsCacheEntry {
    fetched_at: Instant,
    ttl: Duration,
    models: Vec<String>,
}

fn opencode_models_cache()
-> &'static StdMutex<HashMap<(String, PathBuf), DiscoveredModelsCacheEntry>> {
    static CACHE: OnceLock<StdMutex<HashMap<(String, PathBuf), DiscoveredModelsCacheEntry>>> =
        OnceLock::new();
    CACHE.get_or_init(|| StdMutex::new(HashMap::new()))
}

fn discover_opencode_models_with_timeout(
    binary: &str,
    workdir: &Path,
    timeout: Duration,
) -> Vec<String> {
    let resolved = resolve_opencode_binary(binary);
    let cache_key = (resolved.clone(), workdir.to_path_buf());
    let now = Instant::now();
    if let Ok(guard) = opencode_models_cache().lock()
        && let Some(entry) = guard.get(&cache_key)
        && now.saturating_duration_since(entry.fetched_at) < entry.ttl
    {
        return entry.models.clone();
    }

    let source_env: Vec<(String, String)> = std::env::vars().collect();
    let sanitized_env = build_opencode_child_env_from(&source_env, &EnvPolicy::default());
    let mut cmd = StdCommand::new(&resolved);
    cmd.arg("models")
        .env_clear()
        .envs(sanitized_env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if workdir.is_dir() {
        cmd.current_dir(workdir);
    }

    #[cfg(unix)]
    let pdeathsig = libc::SIGTERM;
    #[cfg(not(unix))]
    let pdeathsig = 0;

    let mut child = match WorkerSandbox::spawn_std_on_immortal_thread(cmd, pdeathsig, true) {
        Ok(ch) => ch,
        Err(_) => return Vec::new(),
    };
    let pid = child.id();
    let Some(mut stdout_pipe) = child.stdout.take() else {
        kill_process_group_until_esrch(Some(pid), Some(child));
        return Vec::new();
    };

    let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
    let _reader_thread = std::thread::spawn(move || {
        use std::io::Read;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4_096];
        loop {
            match stdout_pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let remaining = OPENCODE_MODELS_MAX_OUTPUT_BYTES.saturating_sub(buf.len());
                    let take = n.min(remaining);
                    if let Some(slice) = chunk.get(..take) {
                        buf.extend_from_slice(slice);
                    }
                    if buf.len() >= OPENCODE_MODELS_MAX_OUTPUT_BYTES {
                        break;
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        let _ = tx.send(buf);
    });

    let models = match rx.recv_timeout(timeout) {
        Ok(raw_bytes) => {
            let mut still_running = Some(child);
            let exit_ok = match still_running.as_mut().and_then(|ch| ch.try_wait().ok()) {
                Some(Some(st)) => {
                    let _ = still_running.take();
                    st.success()
                }
                Some(None) => {
                    let wait_deadline = Instant::now() + Duration::from_millis(500);
                    let mut st_opt = None;
                    while Instant::now() < wait_deadline {
                        match still_running.as_mut().and_then(|ch| ch.try_wait().ok()) {
                            Some(Some(st)) => {
                                let _ = still_running.take();
                                st_opt = Some(st);
                                break;
                            }
                            Some(None) => std::thread::sleep(Duration::from_millis(10)),
                            None => break,
                        }
                    }
                    if let Some(ch) = still_running.take() {
                        kill_process_group_until_esrch(Some(pid), Some(ch));
                    }
                    st_opt.is_none_or(|st| st.success())
                }
                None => {
                    if let Some(ch) = still_running.take() {
                        kill_process_group_until_esrch(Some(pid), Some(ch));
                    }
                    false
                }
            };
            if exit_ok || raw_bytes.len() >= OPENCODE_MODELS_MAX_OUTPUT_BYTES {
                let text = String::from_utf8_lossy(&raw_bytes);
                parse_opencode_models_output(&text)
            } else {
                Vec::new()
            }
        }
        Err(_) => {
            kill_process_group_until_esrch(Some(pid), Some(child));
            Vec::new()
        }
    };

    let ttl = if models.is_empty() {
        Duration::from_secs(OPENCODE_MODELS_EMPTY_CACHE_TTL_SECS)
    } else {
        Duration::from_secs(OPENCODE_MODELS_CACHE_TTL_SECS)
    };
    if let Ok(mut guard) = opencode_models_cache().lock() {
        if guard.len() >= OPENCODE_MODELS_CACHE_MAX_ENTRIES
            && !guard.contains_key(&cache_key)
            && let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, entry)| entry.fetched_at)
                .map(|(k, _)| k.clone())
        {
            guard.remove(&oldest_key);
        }
        guard.insert(
            cache_key,
            DiscoveredModelsCacheEntry {
                fetched_at: Instant::now(),
                ttl,
                models: models.clone(),
            },
        );
    }
    models
}

pub fn discover_opencode_models(binary: &str, workdir: &Path) -> Vec<String> {
    discover_opencode_models_with_timeout(
        binary,
        workdir,
        Duration::from_secs(OPENCODE_MODELS_TIMEOUT_SECS),
    )
}

fn model_base_lower(slug: &str) -> String {
    let trimmed = slug.trim();
    trimmed
        .split_once('#')
        .map_or(trimmed, |(left, _)| left)
        .trim()
        .to_ascii_lowercase()
}

fn is_excluded_discovered_model(slug: &str) -> bool {
    let low = slug.to_ascii_lowercase();
    low.contains("tidepool") || low.contains("tinsel")
}

pub fn resolve_discovered_opencode_ladder(
    preferred: Option<&str>,
    configured: &[String],
    discovered: &[String],
    category: Option<&str>,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen_exact: HashSet<String> = HashSet::new();
    let mut seen_bases: HashSet<String> = HashSet::new();

    let push_explicit = |slug: &str,
                         out: &mut Vec<String>,
                         seen_exact: &mut HashSet<String>,
                         seen_bases: &mut HashSet<String>| {
        let trimmed = slug.trim();
        if trimmed.is_empty() || !trimmed.contains('/') {
            return;
        }
        if seen_exact.insert(trimmed.to_owned()) {
            seen_bases.insert(model_base_lower(trimmed));
            out.push(trimmed.to_owned());
        }
    };

    if let Some(pref) = preferred {
        push_explicit(pref, &mut out, &mut seen_exact, &mut seen_bases);
    }
    for item in configured {
        push_explicit(item, &mut out, &mut seen_exact, &mut seen_bases);
    }

    let clean_discovered: Vec<&str> = discovered
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.contains('/') && !is_excluded_discovered_model(s))
        .collect();
    let discovered_bases: HashSet<String> = clean_discovered
        .iter()
        .map(|s| model_base_lower(s))
        .collect();

    for &disc in &clean_discovered {
        let base = model_base_lower(disc);
        if !base.starts_with("opencode/")
            && !seen_bases.contains(&base)
            && seen_exact.insert(disc.to_owned())
        {
            seen_bases.insert(base);
            out.push(disc.to_owned());
        }
    }

    let curated = opencode_ladder_for_category(category);
    for &model in &curated {
        let base = model_base_lower(model);
        let include = discovered.is_empty() || discovered_bases.contains(&base);
        if include && !seen_bases.contains(&base) && seen_exact.insert(model.to_owned()) {
            seen_bases.insert(base);
            out.push(model.to_owned());
        }
    }

    for &disc in &clean_discovered {
        let base = model_base_lower(disc);
        if !seen_bases.contains(&base) && seen_exact.insert(disc.to_owned()) {
            seen_bases.insert(base);
            out.push(disc.to_owned());
        }
    }

    if out.is_empty() {
        for &model in &curated {
            let base = model_base_lower(model);
            if seen_exact.insert(model.to_owned()) {
                seen_bases.insert(base);
                out.push(model.to_owned());
            }
        }
    }

    out
}

fn truncate_utf8_prefix(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    input.get(..end).unwrap_or("")
}

fn collapse_single_line(raw: &str, max_chars: usize) -> String {
    let joined = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    joined.chars().take(max_chars).collect()
}

fn diagnostic_tail(raw: &str, max_lines: usize, max_chars: usize) -> String {
    let lines: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let keep = lines.len().min(max_lines);
    let start = lines.len().saturating_sub(keep);
    let joined = lines.get(start..).unwrap_or(&[]).join(" | ");
    collapse_single_line(&joined, max_chars)
}

fn append_bounded_text(dst: &mut String, addition: &str, max_bytes: usize) {
    if addition.is_empty() || max_bytes == 0 {
        return;
    }
    if !dst.is_empty() && !dst.ends_with('\n') && !addition.starts_with('\n') {
        dst.push('\n');
    }
    if addition.len() >= max_bytes {
        let mut start = addition.len().saturating_sub(max_bytes);
        while start < addition.len() && !addition.is_char_boundary(start) {
            start = start.saturating_add(1);
        }
        dst.clear();
        dst.push_str(addition.get(start..).unwrap_or(""));
        return;
    }
    let projected = dst.len().saturating_add(addition.len());
    if projected > max_bytes {
        let keep_existing = max_bytes.saturating_sub(addition.len());
        let mut drop_bytes = dst.len().saturating_sub(keep_existing);
        while drop_bytes < dst.len() && !dst.is_char_boundary(drop_bytes) {
            drop_bytes = drop_bytes.saturating_add(1);
        }
        dst.drain(..drop_bytes);
    }
    dst.push_str(addition);
}

fn is_rate_limit_text(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("free-limit")
        || lower.contains("freeusagelimit")
        || lower.contains("free usage limit")
        || lower.contains("rate limit")
        || lower.contains("rate_limit")
        || lower.contains("quota")
        || lower.contains("insufficient_quota")
        || lower.contains("credit balance")
        || lower.contains("too many requests")
        || lower.contains("http 429")
        || lower.contains("status 429")
}

fn is_filter_block_text(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("content safety")
        || lower.contains("safety filter")
        || lower.contains("policy violation")
        || lower.contains("content_filter")
        || lower.contains("content filter")
        || lower.contains("moderation")
        || lower.contains("blocked by safety")
        || lower.contains("prohibited_content")
        || lower.contains("harmful content")
        || lower.contains("usage policy")
}

fn extract_session_id(root: &Map<String, Value>) -> Option<String> {
    root.get("sessionID")
        .or_else(|| root.get("sessionId"))
        .or_else(|| root.get("session_id"))
        .or_else(|| {
            root.get("part").and_then(Value::as_object).and_then(|p| {
                p.get("sessionID")
                    .or_else(|| p.get("sessionId"))
                    .or_else(|| p.get("session_id"))
            })
        })
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn summarize_tool_input(input: Option<&Value>) -> String {
    let Some(val) = input else {
        return String::new();
    };
    match val {
        Value::Object(obj) => {
            for key in [
                "command",
                "CommandLine",
                "cmd",
                "filePath",
                "file_path",
                "path",
                "Path",
                "pattern",
                "query",
                "url",
            ] {
                if let Some(s) = obj
                    .get(key)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    return collapse_single_line(s, MAX_INPUT_SUMMARY_CHARS);
                }
            }
            if obj.is_empty() {
                return String::new();
            }
            let rendered = serde_json::to_string(val).unwrap_or_default();
            collapse_single_line(&rendered, MAX_INPUT_SUMMARY_CHARS)
        }
        Value::String(s) => collapse_single_line(s, MAX_INPUT_SUMMARY_CHARS),
        Value::Null => String::new(),
        other => collapse_single_line(&other.to_string(), MAX_INPUT_SUMMARY_CHARS),
    }
}

pub fn parse_opencode_ndjson_line(line: &str) -> Option<OpenCodeEvent> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let val = serde_json::from_str::<Value>(trimmed).ok()?;
    let root = val.as_object()?;
    let ev_type = root.get("type").and_then(Value::as_str)?;
    let session_id = extract_session_id(root);
    let part = root.get("part").and_then(Value::as_object);

    match ev_type {
        "step_start" => Some(OpenCodeEvent::StepStart { session_id }),
        "tool_use" => {
            let call_id = part
                .and_then(|p| {
                    p.get("callID")
                        .or_else(|| p.get("callId"))
                        .or_else(|| p.get("call_id"))
                        .or_else(|| p.get("toolCallId"))
                        .or_else(|| p.get("id"))
                })
                .or_else(|| root.get("callID").or_else(|| root.get("callId")))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let tool_name = part
                .and_then(|p| p.get("tool"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("unknown")
                .to_owned();
            let state = part
                .and_then(|p| p.get("state"))
                .and_then(Value::as_object);
            let status = state
                .and_then(|s| s.get("status"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("unknown")
                .to_owned();
            let input_raw = state
                .and_then(|s| s.get("input"))
                .filter(|v| !v.is_null())
                .cloned();
            let input_summary = summarize_tool_input(input_raw.as_ref());
            let output_text = state
                .and_then(|s| {
                    s.get("output")
                        .and_then(Value::as_str)
                        .filter(|v| !v.is_empty())
                        .or_else(|| s.get("error").and_then(Value::as_str))
                        .or_else(|| s.get("output").and_then(Value::as_str))
                })
                .unwrap_or_default()
                .to_owned();
            let exit_code = state
                .and_then(|s| s.get("metadata"))
                .and_then(|m| {
                    m.get("metadata")
                        .and_then(|inner| inner.get("exit").or_else(|| inner.get("exitCode")))
                        .or_else(|| m.get("exit").or_else(|| m.get("exitCode")))
                })
                .and_then(Value::as_i64)
                .and_then(|c| i32::try_from(c).ok());
            Some(OpenCodeEvent::ToolUse {
                session_id,
                call_id,
                tool_name,
                status,
                input_summary,
                input_raw,
                output_text,
                exit_code,
            })
        }
        "text" => {
            let text = part
                .and_then(|p| p.get("text"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            Some(OpenCodeEvent::Text { session_id, text })
        }
        "step_finish" => {
            let reason = part
                .and_then(|p| p.get("reason"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let tokens = part
                .and_then(|p| p.get("tokens"))
                .and_then(Value::as_object);
            let input_tokens = tokens
                .and_then(|t| t.get("input"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let output_tokens = tokens
                .and_then(|t| t.get("output"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let reasoning_tokens = tokens
                .and_then(|t| t.get("reasoning"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let cache_obj = tokens
                .and_then(|t| t.get("cache"))
                .and_then(Value::as_object);
            let cache_read_tokens = cache_obj
                .and_then(|c| c.get("read"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let cache_write_tokens = cache_obj
                .and_then(|c| c.get("write"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            Some(OpenCodeEvent::StepFinish {
                session_id,
                reason,
                input_tokens,
                output_tokens,
                reasoning_tokens,
                cache_read_tokens,
                cache_write_tokens,
            })
        }
        "error" => {
            let err_obj = root.get("error").and_then(Value::as_object);
            let err_data = err_obj
                .and_then(|e| e.get("data"))
                .and_then(Value::as_object);
            let error_type = err_obj
                .and_then(|e| e.get("type"))
                .or_else(|| err_obj.and_then(|e| e.get("name")))
                .or_else(|| err_obj.and_then(|e| e.get("code")))
                .or_else(|| err_data.and_then(|d| d.get("type")))
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_owned();
            let message = err_obj
                .and_then(|e| e.get("message"))
                .or_else(|| err_data.and_then(|d| d.get("message")))
                .or_else(|| root.get("error"))
                .or_else(|| root.get("message"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let status = err_obj
                .and_then(|e| e.get("status").or_else(|| e.get("statusCode")))
                .or_else(|| {
                    err_data.and_then(|d| d.get("status").or_else(|| d.get("statusCode")))
                })
                .and_then(Value::as_u64)
                .and_then(|n| u16::try_from(n).ok());
            let retry_after_ms = err_obj
                .and_then(|e| e.get("retryAfterMs").or_else(|| e.get("retry_after_ms")))
                .or_else(|| {
                    err_data
                        .and_then(|d| d.get("retryAfterMs").or_else(|| d.get("retry_after_ms")))
                })
                .and_then(Value::as_u64);
            let combined = format!("{error_type} {message}");
            let is_rate_limit = matches!(status, Some(429 | 402))
                || is_rate_limit_text(&combined)
                || is_account_wide_quota_error(&error_type, &message, status);
            let is_filter_block = is_filter_block_text(&combined);
            Some(OpenCodeEvent::Error {
                session_id,
                error_type,
                message,
                status,
                retry_after_ms,
                is_rate_limit,
                is_filter_block,
            })
        }
        _ => None,
    }
}

fn build_opencode_args(
    agent: &str,
    model: &str,
    session_id: Option<&str>,
    prompt: &str,
) -> Vec<String> {
    let effective_agent = {
        let trimmed = agent.trim();
        if trimmed.is_empty() {
            DEFAULT_OPENCODE_AGENT
        } else {
            trimmed
        }
    };
    let mut args = vec![
        String::from("run"),
        String::from("--standalone"),
        String::from("--auto"),
        String::from("--format"),
        String::from("json"),
        String::from("--agent"),
        effective_agent.to_owned(),
        String::from("-m"),
        model.to_owned(),
    ];
    if let Some(sid) = session_id.map(str::trim).filter(|s| !s.is_empty()) {
        args.push(String::from("-s"));
        args.push(sid.to_owned());
    }
    args.push(prompt.to_owned());
    args
}

fn canonical_agy_tool_name(opencode_tool: &str) -> String {
    match opencode_tool.trim().to_ascii_lowercase().as_str() {
        "bash" | "shell" | "exec" => String::from("run_command"),
        "read" => String::from("read_file"),
        "write" => String::from("write_file"),
        "edit" => String::from("edit_file"),
        "grep" => String::from("search_text"),
        "glob" => String::from("find_files"),
        other => other.to_owned(),
    }
}

fn is_shell_tool_name(tool_name: &str) -> bool {
    matches!(
        tool_name.trim().to_ascii_lowercase().as_str(),
        "bash" | "run_command" | "shell" | "exec"
    )
}

fn is_read_tool_name(tool_name: &str) -> bool {
    matches!(
        tool_name.trim().to_ascii_lowercase().as_str(),
        "read" | "read_file" | "view_file"
    )
}

fn is_read_only_inspection_tool(tool_name: &str) -> bool {
    matches!(
        tool_name.trim().to_ascii_lowercase().as_str(),
        "read"
            | "read_file"
            | "view_file"
            | "glob"
            | "find_files"
            | "grep"
            | "search_text"
            | "list_dir"
            | "ls"
    )
}

fn effective_opencode_max_tool_calls(
    watchdog: Option<StreamWatchdogConfig>,
    abort_on_tool_use: bool,
    sandbox_role: WorkerSandboxRole,
) -> u32 {
    let raw = watchdog.map(|w| w.max_tool_calls_per_turn).unwrap_or(0);
    if raw == 0 {
        return 0;
    }
    if !abort_on_tool_use
        && matches!(sandbox_role, WorkerSandboxRole::Solver)
        && raw == DEFAULT_SOLVER_MAX_TOOL_CALLS_PER_TURN
    {
        DEFAULT_OPENCODE_SOLVER_MAX_TOOL_CALLS_PER_TURN
    } else {
        raw
    }
}

fn compute_effective_opencode_timeouts(
    watchdog: Option<StreamWatchdogConfig>,
    abort_on_tool_use: bool,
) -> (u64, u64) {
    let raw_first = watchdog
        .map(|w| w.first_event_timeout_secs)
        .filter(|&s| s > 0)
        .unwrap_or(DEFAULT_OPENCODE_FIRST_EVENT_TIMEOUT_SECS);
    let raw_idle = watchdog
        .map(|w| w.idle_event_timeout_secs)
        .filter(|&s| s > 0)
        .unwrap_or(DEFAULT_OPENCODE_IDLE_EVENT_TIMEOUT_SECS);
    let first = if abort_on_tool_use {
        raw_first.min(DECOMPOSER_OPENCODE_FIRST_EVENT_TIMEOUT_SECS)
    } else if watchdog.is_some() {
        raw_first.clamp(15, 90)
    } else {
        raw_first
    };
    let idle = if abort_on_tool_use {
        raw_idle.min(DECOMPOSER_OPENCODE_IDLE_EVENT_TIMEOUT_SECS)
    } else if watchdog.is_some() {
        raw_idle.clamp(30, 150)
    } else {
        raw_idle
    };
    (first, idle)
}

fn build_opencode_sandbox_for_host(
    workdir: PathBuf,
    role: WorkerSandboxRole,
    remaining_scope_secs: u64,
    host_total_mem_bytes: Option<u64>,
) -> WorkerSandbox {
    let base = WorkerSandbox::for_role(workdir, PermissionProfile::UnrestrictedOptIn, role);
    if matches!(role, WorkerSandboxRole::Solver) {
        let is_laptop = host_total_mem_bytes
            .is_some_and(|total| total <= OPENCODE_LAPTOP_MEMORY_THRESHOLD_BYTES);
        let (mem_high, mem_max) = if is_laptop {
            (
                OPENCODE_LAPTOP_SOLVER_MEMORY_HIGH_BYTES,
                OPENCODE_LAPTOP_SOLVER_MEMORY_MAX_BYTES,
            )
        } else {
            (
                OPENCODE_SERVER_SOLVER_MEMORY_HIGH_BYTES,
                OPENCODE_SERVER_SOLVER_MEMORY_MAX_BYTES,
            )
        };
        base.with_memory_limits(mem_max, Some(mem_high), Some(0))
            .with_tasks_max(OPENCODE_TASKS_MAX)
            .with_runtime_max_secs(Some(remaining_scope_secs))
    } else {
        base.with_runtime_max_secs(Some(remaining_scope_secs))
    }
}

fn encode_agy_stream_event(ev: &AgyStreamEvent, flag_regex: Option<&Regex>) -> String {
    match ev {
        AgyStreamEvent::Init(init) => {
            let mut val = json!({
                "event": "init",
                "conversation_id": init.conversation_id,
                "init": {
                    "model": init.model,
                    "cwd": init.cwd,
                }
            });
            scrub_json_value(&mut val, flag_regex, None);
            serde_json::to_string(&val).unwrap_or_default()
        }
        AgyStreamEvent::StepUpdate(su) => {
            let state_wire = match &su.state {
                AgyStepState::Active => "ACTIVE",
                AgyStepState::Done => "DONE",
                AgyStepState::Error => "ERROR",
                AgyStepState::Other(s) => s.as_str(),
            };
            let step_type_wire = match &su.step_type {
                AgyStepType::UserInput => "user_input",
                AgyStepType::SystemMessage => "system_message",
                AgyStepType::AgentResponse => "agent_response",
                AgyStepType::Tool => "tool",
                AgyStepType::ErrorMessage => "error_message",
                AgyStepType::Checkpoint => "checkpoint",
                AgyStepType::Other(s) => s.as_str(),
            };
            let mut val = json!({
                "event": "step_update",
                "step_update": {
                    "conversation_id": su.conversation_id,
                    "step_index": su.step_index,
                    "state": state_wire,
                    "step_type": step_type_wire,
                    "text_delta": su.text_delta,
                    "tool_name": su.tool_name,
                    "tool_info": su.tool_info,
                    "duration_seconds": su.duration_seconds,
                    "usage": su.usage,
                }
            });
            scrub_json_value(&mut val, flag_regex, None);
            serde_json::to_string(&val).unwrap_or_default()
        }
        AgyStreamEvent::Result(res) => {
            let status_wire = match &res.status {
                AgyResultStatus::Success => "SUCCESS",
                AgyResultStatus::Error => "ERROR",
                AgyResultStatus::Canceled => "CANCELED",
                AgyResultStatus::Interrupted => "INTERRUPTED",
                AgyResultStatus::Invalid => "INVALID",
                AgyResultStatus::Waiting => "WAITING",
                AgyResultStatus::Running => "RUNNING",
                AgyResultStatus::Other(s) => s.as_str(),
            };
            let mut val = json!({
                "event": "result",
                "result": {
                    "conversation_id": res.conversation_id,
                    "status": status_wire,
                    "response": res.response,
                    "error": res.error,
                    "finished_reason": res.finished_reason,
                    "duration_seconds": res.duration_seconds,
                    "num_turns": res.num_turns,
                    "structured_output": res.structured_output,
                    "usage": res.usage,
                }
            });
            scrub_json_value(&mut val, flag_regex, None);
            serde_json::to_string(&val).unwrap_or_default()
        }
        AgyStreamEvent::StderrError(err) => {
            let mut val = serde_json::to_value(err).unwrap_or_else(|_| json!({}));
            scrub_json_value(&mut val, flag_regex, None);
            let body = serde_json::to_string(&val).unwrap_or_default();
            format!("AGY_ERROR:{body}")
        }
        AgyStreamEvent::Raw(raw) => scrub_sensitive_text(raw, flag_regex, None),
    }
}

async fn write_stream_event(
    log_tx: &Option<mpsc::Sender<String>>,
    ev: &AgyStreamEvent,
    flag_regex: Option<&Regex>,
) {
    if let Some(tx) = log_tx {
        let encoded = encode_agy_stream_event(ev, flag_regex);
        if !encoded.is_empty() {
            let _ = tx.send(encoded).await;
        }
    }
}

async fn ensure_init_emitted(
    emitted_init: &mut bool,
    current_session_id: &Option<String>,
    model: &str,
    workdir: &Path,
    tracker: &mut AgyTurnTracker,
    log_tx: &Option<mpsc::Sender<String>>,
    flag_regex: Option<&Regex>,
) {
    if *emitted_init {
        return;
    }
    *emitted_init = true;
    let init_ev = AgyStreamEvent::Init(AgyInitEvent {
        conversation_id: current_session_id.clone().unwrap_or_default(),
        model: Some(model.to_owned()),
        cwd: Some(workdir.to_string_lossy().into_owned()),
        tools: Vec::new(),
        permission_mode: None,
        expanded_commands: Vec::new(),
    });
    let _ = tracker.ingest_event(init_ev.clone());
    write_stream_event(log_tx, &init_ev, flag_regex).await;
}

fn build_opencode_tool_params(
    canonical_name: &str,
    input_summary: &str,
    input_raw: Option<Value>,
) -> Value {
    if let Some(raw) = input_raw {
        if canonical_name == "run_command" {
            let has_cmd = raw.as_object().is_some_and(|obj| {
                obj.get("CommandLine")
                    .or_else(|| obj.get("command"))
                    .or_else(|| obj.get("cmd"))
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.trim().is_empty())
            });
            if has_cmd {
                return raw;
            }
            return json!({ "command": input_summary });
        }
        if matches!(canonical_name, "read_file" | "write_file" | "edit_file") {
            if raw.is_object() {
                return raw;
            }
            return json!({ "path": input_summary });
        }
        return raw;
    }
    if canonical_name == "run_command" {
        json!({ "command": input_summary })
    } else if matches!(canonical_name, "read_file" | "write_file" | "edit_file") {
        json!({ "path": input_summary })
    } else if !input_summary.is_empty() {
        json!({ "input": input_summary })
    } else {
        json!({})
    }
}

fn sync_live_tokens(
    cur_total: u64,
    last_reported: &mut u64,
    shared_tokens: Option<&Arc<AtomicU64>>,
    slot_tokens: Option<&Arc<AtomicU64>>,
) {
    if cur_total > *last_reported {
        let delta = cur_total.saturating_sub(*last_reported);
        *last_reported = cur_total;
        if let Some(shared) = shared_tokens {
            shared.fetch_add(delta, Ordering::SeqCst);
        }
        if let Some(slot_tok) = slot_tokens {
            slot_tok.fetch_add(delta, Ordering::SeqCst);
        }
    }
}

fn solver_file_was_modified(solver_path: Option<&Path>, initial_digest: Option<&str>) -> bool {
    let Some(path) = solver_path else {
        return false;
    };
    if !path.is_file() {
        return false;
    }
    let current = DualLedgerTracker::compute_file_blake3(path);
    current.as_deref().is_some() && current.as_deref() != initial_digest
}

fn extract_validated_flag(output_text: &str, flag_re: &Regex, generic: bool) -> Option<String> {
    for mat in flag_re.find_iter(output_text) {
        let cand = mat.as_str();
        if validate_candidate_flag(cand, Some(flag_re), generic).is_ok() {
            return Some(cand.to_owned());
        }
    }
    None
}

fn make_short_circuit_completed(final_text: &mut String, cand_flag: &str) -> AgyTurnOutcome {
    if final_text.trim().is_empty() {
        *final_text = cand_flag.to_owned();
    }
    AgyTurnOutcome::Completed {
        response: final_text.clone(),
        goal_complete: true,
    }
}

enum AttemptDisposition {
    Done(AgyTurnOutcome),
    Rotate {
        reason_label: String,
        fallback_outcome: AgyTurnOutcome,
        force_reset_session: bool,
    },
}

struct OpenCodeChildGuard {
    pid: Option<u32>,
    child: Option<StdChild>,
    live_pid_slot: Option<Arc<AtomicU64>>,
    systemd_unit: Option<String>,
    cgroup_dir: Option<PathBuf>,
}

impl OpenCodeChildGuard {
    fn new(
        child: StdChild,
        live_pid_slot: Option<Arc<AtomicU64>>,
        systemd_unit: Option<String>,
        cgroup_dir: Option<PathBuf>,
    ) -> Self {
        let pid = child.id();
        if let Some(ref slot) = live_pid_slot {
            slot.store(u64::from(pid), Ordering::SeqCst);
        }
        Self {
            pid: Some(pid),
            child: Some(child),
            live_pid_slot,
            systemd_unit,
            cgroup_dir,
        }
    }

    async fn kill_and_reap(&mut self) {
        let pid = self.pid.take();
        let child = self.child.take();
        if pid.is_some() || child.is_some() {
            let _ = tokio::task::spawn_blocking(move || {
                kill_process_group_until_esrch(pid, child);
            })
            .await;
        }
        if let Some(unit_name) = self.systemd_unit.take() {
            let cg = self.cgroup_dir.take();
            let _ = tokio::task::spawn_blocking(move || {
                let _ = WorkerSandbox::stop_systemd_scope_fast(&unit_name, cg.as_deref());
            })
            .await;
        } else {
            let _ = self.cgroup_dir.take();
        }
        if let Some(ref slot) = self.live_pid_slot {
            slot.store(0, Ordering::SeqCst);
        }
    }

    async fn wait_exit_bounded(
        &mut self,
        deadline: tokio::time::Instant,
        cancel: &CancellationToken,
    ) -> Option<ExitStatus> {
        let pid = self.pid?;
        let mut peek =
            tokio::task::spawn_blocking(move || WorkerSandbox::wait_exit_without_reap(pid));
        let exited_in_time = tokio::select! {
            biased;
            _ = cancel.cancelled() => false,
            _ = tokio::time::sleep_until(deadline) => false,
            _ = &mut peek => true,
        };
        if !exited_in_time {
            self.kill_and_reap().await;
            return None;
        }
        let waited_pid = self.pid.take();
        let mut child = self.child.take()?;
        let unit = self.systemd_unit.take();
        let cg = self.cgroup_dir.take();
        let status = tokio::task::spawn_blocking(move || {
            #[cfg(unix)]
            if let Some(p) = waited_pid
                && let Ok(pgid) = i32::try_from(p)
            {
                let _ = WorkerSandbox::terminate_process_group(pgid, Duration::from_millis(150));
            }
            #[cfg(not(unix))]
            {
                let _ = waited_pid;
            }
            if let Some(unit_name) = unit {
                let _ = WorkerSandbox::stop_systemd_scope_fast(&unit_name, cg.as_deref());
            }
            child.wait().ok()
        })
        .await
        .ok()
        .flatten();
        if let Some(ref slot) = self.live_pid_slot {
            slot.store(0, Ordering::SeqCst);
        }
        status
    }
}

impl Drop for OpenCodeChildGuard {
    fn drop(&mut self) {
        if let Some(ref slot) = self.live_pid_slot {
            slot.store(0, Ordering::SeqCst);
        }
        let pid = self.pid.take();
        let cg = self.cgroup_dir.take();
        #[cfg(unix)]
        if let Some(p) = pid
            && let Ok(pgid) = i32::try_from(p)
        {
            let _ = WorkerSandbox::kill_process_group_now(pgid);
        }
        #[cfg(not(unix))]
        {
            let _ = pid;
        }
        if let Some(unit) = self.systemd_unit.take() {
            WorkerSandbox::stop_systemd_scope_nonblocking(cg.as_deref(), pid, &unit);
        }
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.try_wait();
        }
    }
}

fn build_final_result_event(
    outcome: &AgyTurnOutcome,
    session_id: Option<String>,
    usage: AgyUsage,
    num_turns: u64,
    elapsed_ms: u64,
) -> AgyStreamEvent {
    let duration_seconds = Some((elapsed_ms as f64) / 1_000.0);
    let (status, response, error, finished_reason) = match outcome {
        AgyTurnOutcome::Completed { response, .. } => (
            AgyResultStatus::Success,
            response.clone(),
            None,
            Some(String::from("stop")),
        ),
        AgyTurnOutcome::QuotaOrRateLimit { detail, .. } => (
            AgyResultStatus::Error,
            String::new(),
            Some(detail.clone()),
            Some(String::from("rate_limit")),
        ),
        AgyTurnOutcome::FilterBlocked { detail, .. } => (
            AgyResultStatus::Error,
            String::new(),
            Some(detail.clone()),
            Some(String::from("filter_blocked")),
        ),
        AgyTurnOutcome::Interrupted { detail } => (
            AgyResultStatus::Canceled,
            String::new(),
            Some(detail.clone()),
            Some(String::from("cancelled")),
        ),
        AgyTurnOutcome::TimedOut { detail } => (
            AgyResultStatus::Error,
            String::new(),
            Some(detail.clone()),
            Some(String::from("timeout")),
        ),
        AgyTurnOutcome::Failed { detail } | AgyTurnOutcome::TransientApiError { detail, .. } => (
            AgyResultStatus::Error,
            String::new(),
            Some(detail.clone()),
            Some(String::from("error")),
        ),
        AgyTurnOutcome::Incomplete => (
            AgyResultStatus::Error,
            String::new(),
            Some(String::from("opencode turn incomplete")),
            Some(String::from("incomplete")),
        ),
    };
    AgyStreamEvent::Result(AgyResultEvent {
        conversation_id: session_id,
        status,
        response,
        error,
        finished_reason,
        duration_seconds,
        num_turns,
        structured_output: None,
        usage: Some(usage),
    })
}

async fn flush_log_writer(
    log_tx: Option<mpsc::Sender<String>>,
    log_task: Option<tokio::task::JoinHandle<()>>,
) {
    drop(log_tx);
    if let Some(mut handle) = log_task
        && tokio::time::timeout(Duration::from_secs(2), &mut handle)
            .await
            .is_err()
    {
        handle.abort();
    }
}

pub async fn run_opencode_turn_with_rotation(
    cfg: &OpenCodeTurnConfig,
    cancel: CancellationToken,
) -> CtfResult<OpenCodeTurnOutput> {
    let turn_started = Instant::now();
    let base_timeout_secs = cfg.timeout_secs.max(1);
    let timeout_secs = cfg
        .watchdog
        .filter(|w| w.total_turn_timeout_secs > 0)
        .map_or(base_timeout_secs, |w| {
            base_timeout_secs.min(w.total_turn_timeout_secs)
        })
        .max(1);
    let wall_deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);

    let (first_event_timeout_secs, idle_event_timeout_secs) =
        compute_effective_opencode_timeouts(cfg.watchdog, cfg.abort_on_tool_use);
    let max_tool_calls_per_turn =
        effective_opencode_max_tool_calls(cfg.watchdog, cfg.abort_on_tool_use, cfg.sandbox_role);
    let max_read_only_tool_calls = if max_tool_calls_per_turn > 0 {
        DEFAULT_OPENCODE_MAX_READ_ONLY_TOOL_CALLS_PER_TURN.max(max_tool_calls_per_turn)
    } else {
        0
    };

    let configured_ladder: Vec<String> = if cfg.model_ladder.is_empty() {
        opencode_ladder_for_category(cfg.category.as_deref())
            .into_iter()
            .map(str::to_owned)
            .collect()
    } else {
        cfg.model_ladder.clone()
    };
    let preferred_model = configured_ladder
        .first()
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty() && s.contains('/'));
    let mut tried_set: HashSet<String> = HashSet::new();
    let initial_ladder = rank_opencode_ladder(preferred_model, &configured_ladder, &tried_set, 0);
    let initial_session_id = cfg
        .initial_session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    if cancel.is_cancelled() {
        return Ok(OpenCodeTurnOutput {
            outcome: AgyTurnOutcome::Interrupted {
                detail: String::from("opencode turn cancelled"),
            },
            usage: AgyUsage::default(),
            session_id: initial_session_id,
            final_model: initial_ladder.first().cloned().unwrap_or_default(),
            models_tried: Vec::new(),
            final_text: String::new(),
            tool_calls_done: 0,
            tool_errors: 0,
            tool_observations: Vec::new(),
            exec_observations: Vec::new(),
            inspected_files: Vec::new(),
            last_command_summary: None,
            elapsed_ms: u64::try_from(turn_started.elapsed().as_millis()).unwrap_or(u64::MAX),
            loop_verdict: LoopVerdict::Continue,
            first_tool_ms: None,
            tool_receipts: Vec::new(),
            successful_local_exec_hashes: Vec::new(),
            last_error_signature: None,
            has_non_echo_exec_receipt: false,
            mcp_calls_done: 0,
            escalate_calls: Vec::new(),
            stage_verify_candidates: Vec::new(),
            captured_stage_plans: Vec::new(),
            tokens_already_accounted: cfg.shared_tokens.is_some(),
            spilled_tool_outputs: Vec::new(),
            passive_flag_candidate_count: 0,
            passive_flag_candidate_hashes: Vec::new(),
        });
    }

    let preflight_now = current_unix_secs();
    if !initial_ladder.is_empty()
        && let Ok(guard) = OpenCodeModelHealth::global().lock()
    {
        let mut min_bucket_rem: Option<u64> = None;
        let mut all_bucket_cooled = true;
        let mut sample_reason: Option<String> = None;
        for candidate in &initial_ladder {
            if let Some(rem) = guard.bucket_cooldown_remaining_secs(candidate, preflight_now) {
                min_bucket_rem = Some(match min_bucket_rem {
                    Some(prev) => prev.min(rem),
                    None => rem,
                });
                if sample_reason.is_none() {
                    let bkey = opencode_quota_bucket(candidate);
                    sample_reason = guard
                        .buckets
                        .get(&bkey)
                        .and_then(|b| b.reason.clone())
                        .or(Some(bkey));
                }
            } else {
                all_bucket_cooled = false;
                break;
            }
        }
        if all_bucket_cooled
            && let Some(min_rem) = min_bucket_rem
        {
            let why = sample_reason.unwrap_or_else(|| String::from("provider bucket cooldown"));
            let detail = format!(
                "all {} opencode candidate(s) are in active provider-bucket cooldown ({min_rem}s remaining): {why}",
                initial_ladder.len()
            );
            return Ok(OpenCodeTurnOutput {
                outcome: AgyTurnOutcome::QuotaOrRateLimit {
                    detail,
                    retry_after_secs: Some(min_rem.clamp(1, OPENCODE_MAX_COOLDOWN_SECS)),
                },
                usage: AgyUsage::default(),
                session_id: initial_session_id,
                final_model: initial_ladder.first().cloned().unwrap_or_default(),
                models_tried: Vec::new(),
                final_text: String::new(),
                tool_calls_done: 0,
                tool_errors: 0,
                tool_observations: Vec::new(),
                exec_observations: Vec::new(),
                inspected_files: Vec::new(),
                last_command_summary: None,
                elapsed_ms: u64::try_from(turn_started.elapsed().as_millis()).unwrap_or(u64::MAX),
                loop_verdict: LoopVerdict::Continue,
                first_tool_ms: None,
                tool_receipts: Vec::new(),
                successful_local_exec_hashes: Vec::new(),
                last_error_signature: None,
                has_non_echo_exec_receipt: false,
                mcp_calls_done: 0,
                escalate_calls: Vec::new(),
                stage_verify_candidates: Vec::new(),
                captured_stage_plans: Vec::new(),
                tokens_already_accounted: cfg.shared_tokens.is_some(),
                spilled_tool_outputs: Vec::new(),
                passive_flag_candidate_count: 0,
                passive_flag_candidate_hashes: Vec::new(),
            });
        }
    }

    ensure_dir_mode(&cfg.workdir, MODE_DIR_PRIVATE)?;
    let tmp_dir = resolve_worker_ssd_tmp_dir(&cfg.workdir.join(".tmp"));
    ensure_dir_mode(&tmp_dir, MODE_DIR_PRIVATE)?;
    let dot_sage_dir = tmp_dir.join(".sage");
    let mpl_dir = tmp_dir.join(".mplconfig");
    let _ = ensure_dir_mode(&dot_sage_dir, MODE_DIR_PRIVATE);
    let _ = ensure_dir_mode(&mpl_dir, MODE_DIR_PRIVATE);
    let tmp_dir_str = tmp_dir.to_string_lossy().into_owned();
    let dot_sage_str = dot_sage_dir.to_string_lossy().into_owned();
    let mpl_dir_str = mpl_dir.to_string_lossy().into_owned();
    let binary = resolve_opencode_binary(&cfg.opencode_binary);

    let initial_solver_digest = cfg
        .solver_path
        .as_deref()
        .and_then(DualLedgerTracker::compute_file_blake3);
    let effective_flag_regex = cfg.flag_regex.as_ref().map(|re| {
        let raw = re.as_str();
        let normalized = normalize_flag_search_pattern(raw);
        if normalized == raw {
            re.clone()
        } else {
            compile_flag_search_regex(raw).unwrap_or_else(|_| re.clone())
        }
    });
    let flag_regex_generic = cfg
        .flag_regex
        .as_ref()
        .is_some_and(|re| is_generic_flag_regex(Some(re.as_str())));

    let (mut log_tx, mut log_task) = if !cfg.log_path.as_os_str().is_empty() {
        let log_path = cfg.log_path.clone();
        let flag_regex = cfg.flag_regex.clone();
        let (ltx, mut lrx) = mpsc::channel::<String>(LOG_CHANNEL_CAPACITY);
        let task = tokio::task::spawn_blocking(move || {
            let Some(mut writer) =
                BoundedStreamLogWriter::open(&log_path, MAX_STREAM_LOG_BYTES, flag_regex)
            else {
                return;
            };
            while let Some(line) = lrx.blocking_recv() {
                writer.write_line(&line);
            }
            writer.flush();
        });
        (Some(ltx), Some(task))
    } else {
        (None, None)
    };

    let mut tracker = AgyTurnTracker::new();
    let passive_prefixes = extract_flag_prefix_hint(cfg.flag_regex.as_ref());
    if !passive_prefixes.is_empty() {
        tracker.set_passive_flag_prefixes(passive_prefixes);
    }
    let mut loop_guard = cfg.loop_guard_config.clone().map(StuckLoopGuard::new);
    let mut loop_verdict = LoopVerdict::Continue;
    let mut last_reported_tokens: u64 = 0;

    let mut current_session_id = initial_session_id;
    let mut current_prompt = cfg.prompt.clone();
    let mut usage = AgyUsage::default();
    let mut models_tried: Vec<String> = Vec::new();
    let mut final_model = initial_ladder.first().cloned().unwrap_or_default();
    let mut final_text = String::new();
    let mut tool_calls_done: u32 = 0;
    let mut mutating_tool_calls_done: u32 = 0;
    let mut read_only_tool_calls_done: u32 = 0;
    let mut tool_errors: u32 = 0;
    let mut tool_observations: Vec<String> = Vec::new();
    let mut exec_observations: Vec<String> = Vec::new();
    let mut inspected_files: Vec<String> = Vec::new();
    let mut inspected_files_seen: HashSet<String> = HashSet::new();
    let mut spilled_tool_outputs: Vec<PathBuf> = Vec::new();
    let mut last_command_summary: Option<String> = None;
    let mut step_index: u64 = 0;
    let mut rotations_done: usize = 0;
    let mut candidate_flag_in_exec: Option<String> = None;
    let mut final_outcome: Option<AgyTurnOutcome> = None;

    let mut next_candidate = initial_ladder.first().cloned();
    while let Some(model) = next_candidate.take() {
        if cancel.is_cancelled() {
            final_outcome = Some(AgyTurnOutcome::Interrupted {
                detail: String::from("opencode turn cancelled"),
            });
            break;
        }
        if tokio::time::Instant::now() >= wall_deadline {
            final_outcome = Some(
                if let Some(ref cand_flag) = candidate_flag_in_exec
                    && solver_file_was_modified(
                        cfg.solver_path.as_deref(),
                        initial_solver_digest.as_deref(),
                    )
                {
                    make_short_circuit_completed(&mut final_text, cand_flag)
                } else {
                    AgyTurnOutcome::TimedOut {
                        detail: format!("opencode turn timed out after {timeout_secs}s"),
                    }
                },
            );
            break;
        }

        tried_set.insert(model.clone());
        final_model = model.clone();
        models_tried.push(model.clone());
        let in_flight_guard = ModelInFlightGuard::acquire(&model);

        let args = build_opencode_args(
            &cfg.agent,
            &model,
            current_session_id.as_deref(),
            &current_prompt,
        );
        let remaining_scope_secs = wall_deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .as_secs()
            .saturating_add(30);
        let sandbox = build_opencode_sandbox_for_host(
            cfg.workdir.clone(),
            cfg.sandbox_role,
            remaining_scope_secs,
            detect_host_total_memory_bytes(),
        );

        let source_env: Vec<(String, String)> = std::env::vars().collect();
        let env_policy = EnvPolicy::default();
        let mut sanitized_env = build_opencode_child_env_from(&source_env, &env_policy);
        if cfg.mcp_config_path.is_some()
            && !cfg
                .extra_env
                .keys()
                .any(|k| k.eq_ignore_ascii_case("OPENCODE_CONFIG_CONTENT"))
        {
            sanitized_env.retain(|(k, _)| {
                !k.eq_ignore_ascii_case("OPENCODE_CONFIG")
                    && !k.eq_ignore_ascii_case("OPENCODE_CONFIG_CONTENT")
            });
        }
        let turn_extra_env = build_opencode_turn_extra_env(cfg, &env_policy);
        let backend = if sanitized_env.iter().any(|(k, _)| k == "XDG_RUNTIME_DIR") {
            WorkerSandbox::detect_backend()
        } else {
            WorkerBackend::SubreaperProcessGroup
        };
        let cmd_spec = sandbox.build_command_spec("bot-opencode", &binary, &args, backend);
        let systemd_unit = cmd_spec.systemd_unit_name().map(str::to_owned);

        let mut std_cmd = StdCommand::new(&cmd_spec.program);
        std_cmd
            .args(&cmd_spec.args)
            .current_dir(&cfg.workdir)
            .env_clear()
            .envs(sanitized_env)
            .envs(&cmd_spec.extra_env)
            .envs(turn_extra_env)
            .env("TMPDIR", &tmp_dir_str)
            .env("TEMP", &tmp_dir_str)
            .env("TMP", &tmp_dir_str)
            .env("GOTMPDIR", &tmp_dir_str)
            .env("SQLITE_TMPDIR", &tmp_dir_str)
            .env("MAGICK_TEMPORARY_PATH", &tmp_dir_str)
            .env("DOT_SAGE", &dot_sage_str)
            .env("MPLCONFIGDIR", &mpl_dir_str)
            .env("NODE_OPTIONS", OPENCODE_NODE_OPTIONS)
            .env("OMP_NUM_THREADS", OPENCODE_OMP_NUM_THREADS)
            .env("OPENBLAS_NUM_THREADS", OPENCODE_OMP_NUM_THREADS)
            .env("MKL_NUM_THREADS", OPENCODE_OMP_NUM_THREADS)
            .env("BLIS_NUM_THREADS", OPENCODE_OMP_NUM_THREADS)
            .env("NUMEXPR_NUM_THREADS", OPENCODE_OMP_NUM_THREADS)
            .env("VECLIB_MAXIMUM_THREADS", OPENCODE_OMP_NUM_THREADS)
            .env("OPENBLAS_VERBOSE", "0")
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .env("PWNLIB_NOTERM", "1")
            .env("CHROMIUM_FLAGS", OPENCODE_CHROMIUM_FLAGS)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(unix)]
        let pdeathsig = libc::SIGTERM;
        #[cfg(not(unix))]
        let pdeathsig = 0;

        let mut std_child =
            match WorkerSandbox::spawn_std_on_immortal_thread(std_cmd, pdeathsig, true) {
                Ok(ch) => ch,
                Err(err) => {
                    drop(in_flight_guard);
                    flush_log_writer(log_tx.take(), log_task.take()).await;
                    return Err(CtfError::io(
                        format!("spawning opencode binary `{binary}`"),
                        err,
                    ));
                }
            };
        let spawned_pid = std_child.id();
        let cgroup_dir = systemd_unit
            .as_deref()
            .and_then(|unit| WorkerSandbox::resolve_cgroup_v2_dir(spawned_pid, unit));

        let stdout = match std_child.stdout.take().map(ChildStdout::from_std).transpose() {
            Ok(pipe) => pipe,
            Err(err) => {
                let mut guard = OpenCodeChildGuard::new(
                    std_child,
                    cfg.live_pid_slot.clone(),
                    systemd_unit,
                    cgroup_dir,
                );
                guard.kill_and_reap().await;
                drop(in_flight_guard);
                flush_log_writer(log_tx.take(), log_task.take()).await;
                return Err(CtfError::io("wrapping opencode stdout", err));
            }
        };
        let stderr = match std_child.stderr.take().map(ChildStderr::from_std).transpose() {
            Ok(pipe) => pipe,
            Err(err) => {
                let mut guard = OpenCodeChildGuard::new(
                    std_child,
                    cfg.live_pid_slot.clone(),
                    systemd_unit,
                    cgroup_dir,
                );
                guard.kill_and_reap().await;
                drop(in_flight_guard);
                flush_log_writer(log_tx.take(), log_task.take()).await;
                return Err(CtfError::io("wrapping opencode stderr", err));
            }
        };

        let mut child_guard = OpenCodeChildGuard::new(
            std_child,
            cfg.live_pid_slot.clone(),
            systemd_unit,
            cgroup_dir,
        );

        let mut stderr_task = stderr.map(|err_pipe| {
            tokio::spawn(async move {
                let mut reader = BufReader::new(err_pipe);
                let mut tail: Vec<String> = Vec::new();
                while let Ok(Some((line, _))) =
                    read_bounded_line(&mut reader, MAX_STREAM_LINE_BYTES).await
                {
                    let trimmed = line.trim();
                    if !trimmed.is_empty() {
                        if tail.len() >= MAX_STDERR_TAIL_LINES {
                            let _ = tail.remove(0);
                        }
                        tail.push(
                            truncate_utf8_prefix(trimmed, MAX_STDERR_TAIL_LINE_BYTES).to_owned(),
                        );
                    }
                }
                tail
            })
        });

        let attempt_started = tokio::time::Instant::now();
        let attempt_start_tool_calls = tool_calls_done;
        let attempt_start_tokens = usage.total_tokens;
        let mut attempt_had_nonempty_text = false;
        let mut saw_first_event = false;
        let mut first_event_ttfe_ms: Option<u64> = None;
        let mut last_event_at = attempt_started;
        let mut active_tool_calls: HashSet<String> = HashSet::new();

        let mut emitted_init = false;
        let mut saw_clean_stop = false;
        let mut hit_stdout_eof = false;
        type RateLimitErr = (String, String, String, Option<u16>, Option<u64>);
        let mut rate_limit_error: Option<RateLimitErr> = None;
        let mut auth_config_error: Option<(String, String, String, Option<u16>)> = None;
        let mut transient_api_error: Option<(String, Option<u64>)> = None;
        let mut filter_block_error: Option<String> = None;
        let mut other_error: Option<String> = None;
        let mut error_grace_deadline: Option<tokio::time::Instant> = None;
        let mut hang_timeout_reason: Option<String> = None;
        let mut hard_pivot_abort = false;
        let mut aborted_for_tool_use = false;
        let mut cancelled = false;
        let mut timed_out = false;

        if let Some(out_pipe) = stdout {
            let mut reader = BufReader::new(out_pipe);
            loop {
                let watchdog_deadline = if !saw_first_event {
                    Some((
                        attempt_started + Duration::from_secs(first_event_timeout_secs),
                        "first_event_timeout",
                    ))
                } else if active_tool_calls.is_empty() {
                    Some((
                        last_event_at + Duration::from_secs(idle_event_timeout_secs),
                        "idle_event_timeout",
                    ))
                } else {
                    None
                };

                let mut effective_deadline = wall_deadline;
                if let Some(grace) = error_grace_deadline {
                    effective_deadline = effective_deadline.min(grace);
                }
                if let Some((wd_at, _)) = watchdog_deadline {
                    effective_deadline = effective_deadline.min(wd_at);
                }

                let read_res = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => {
                        cancelled = true;
                        break;
                    }
                    _ = tokio::time::sleep_until(effective_deadline) => {
                        let now_tok = tokio::time::Instant::now();
                        if now_tok >= wall_deadline {
                            timed_out = true;
                        } else if error_grace_deadline.is_some_and(|g| now_tok >= g) {
                        } else if let Some((wd_at, reason)) = watchdog_deadline
                            && now_tok >= wd_at
                        {
                            hang_timeout_reason = Some(String::from(reason));
                        }
                        break;
                    }
                    line_res = read_bounded_line(&mut reader, MAX_STREAM_LINE_BYTES) => line_res,
                };

                match read_res {
                    Ok(Some((line, _))) => {
                        let Some(ev) = parse_opencode_ndjson_line(&line) else {
                            continue;
                        };
                        if !saw_first_event {
                            saw_first_event = true;
                            first_event_ttfe_ms = Some(
                                u64::try_from(attempt_started.elapsed().as_millis())
                                    .unwrap_or(u64::MAX),
                            );
                        }
                        last_event_at = tokio::time::Instant::now();

                        match ev {
                            OpenCodeEvent::StepStart { session_id } => {
                                if let Some(sid) = session_id {
                                    current_session_id = Some(sid);
                                }
                                ensure_init_emitted(
                                    &mut emitted_init,
                                    &current_session_id,
                                    &model,
                                    &cfg.workdir,
                                    &mut tracker,
                                    &log_tx,
                                    cfg.flag_regex.as_ref(),
                                )
                                .await;
                            }
                            OpenCodeEvent::ToolUse {
                                session_id,
                                call_id,
                                tool_name,
                                status,
                                input_summary,
                                input_raw,
                                output_text,
                                exit_code,
                            } => {
                                if cfg.abort_on_tool_use {
                                    aborted_for_tool_use = true;
                                    break;
                                }
                                if let Some(sid) = session_id {
                                    current_session_id = Some(sid);
                                }
                                ensure_init_emitted(
                                    &mut emitted_init,
                                    &current_session_id,
                                    &model,
                                    &cfg.workdir,
                                    &mut tracker,
                                    &log_tx,
                                    cfg.flag_regex.as_ref(),
                                )
                                .await;
                                let canonical_name = canonical_agy_tool_name(&tool_name);
                                if let Some(ref lt) = cfg.live_last_tool
                                    && let Ok(mut g) = lt.lock()
                                {
                                    *g = Some(canonical_name.clone());
                                }
                                let is_in_progress = status.eq_ignore_ascii_case("pending")
                                    || status.eq_ignore_ascii_case("running");
                                update_active_opencode_tool_calls(
                                    &mut active_tool_calls,
                                    call_id.as_deref(),
                                    &canonical_name,
                                    &input_summary,
                                    is_in_progress,
                                );
                                if is_in_progress {
                                    continue;
                                }

                                let _ = tracker.scan_raw_output_for_flag_candidates(
                                    &output_text,
                                    canonical_name == "run_command",
                                );

                                let is_status_error = status.eq_ignore_ascii_case("error")
                                    || status.eq_ignore_ascii_case("failed");
                                let is_exit_error = exit_code.is_some_and(|c| c != 0);
                                let failed = is_status_error || is_exit_error;

                                if !is_status_error {
                                    tool_calls_done = tool_calls_done.saturating_add(1);
                                    if is_read_only_inspection_tool(&tool_name)
                                        || is_read_only_inspection_tool(&canonical_name)
                                    {
                                        read_only_tool_calls_done =
                                            read_only_tool_calls_done.saturating_add(1);
                                    } else {
                                        mutating_tool_calls_done =
                                            mutating_tool_calls_done.saturating_add(1);
                                    }
                                }
                                if failed {
                                    tool_errors = tool_errors.saturating_add(1);
                                }

                                if is_read_tool_name(&tool_name)
                                    && !input_summary.is_empty()
                                    && !input_summary.starts_with('{')
                                    && inspected_files.len() < MAX_INSPECTED_FILES
                                    && inspected_files_seen.insert(input_summary.clone())
                                {
                                    inspected_files.push(input_summary.clone());
                                }

                                let next_step_index = step_index.saturating_add(1);
                                let (effective_output, spilled_path_opt): (
                                    Cow<'_, str>,
                                    Option<PathBuf>,
                                ) = match spill_oversized_opencode_tool_output(
                                    &output_text,
                                    &cfg.workdir,
                                    &canonical_name,
                                    next_step_index,
                                ) {
                                    Some((preview, path_opt)) => (Cow::Owned(preview), path_opt),
                                    None => (Cow::Borrowed(output_text.as_str()), None),
                                };

                                if is_shell_tool_name(&tool_name) {
                                    let cmd_part = collapse_single_line(&input_summary, 110);
                                    let out_part =
                                        diagnostic_tail(effective_output.as_ref(), 3, 175);
                                    let summary = match (cmd_part.is_empty(), out_part.is_empty()) {
                                        (false, false) => Some(collapse_single_line(
                                            &format!("{cmd_part} => {out_part}"),
                                            MAX_COMMAND_SUMMARY_CHARS,
                                        )),
                                        (false, true) => Some(collapse_single_line(
                                            &cmd_part,
                                            MAX_COMMAND_SUMMARY_CHARS,
                                        )),
                                        (true, false) => Some(collapse_single_line(
                                            &format!("run_command => {out_part}"),
                                            MAX_COMMAND_SUMMARY_CHARS,
                                        )),
                                        (true, true) => None,
                                    };
                                    if summary.is_some() {
                                        last_command_summary = summary;
                                    }
                                }

                                if canonical_name == "run_command"
                                    && !failed
                                    && exit_code.unwrap_or(0) == 0
                                    && !effective_output.trim().is_empty()
                                    && !is_host_snoop_command(&input_summary)
                                    && exec_observations.len() < MAX_TOOL_OBSERVATIONS
                                {
                                    exec_observations.push(compact_head_tail_utf8(
                                        effective_output.as_ref(),
                                        MAX_TOOL_OBSERVATION_BYTES,
                                    ));
                                }

                                if tool_observations.len() < MAX_TOOL_OBSERVATIONS {
                                    let obs = if effective_output.trim().is_empty() {
                                        format!("[{tool_name}] {input_summary}")
                                    } else {
                                        let body = compact_head_tail_utf8(
                                            effective_output.as_ref(),
                                            MAX_TOOL_OBSERVATION_BYTES,
                                        );
                                        if input_summary.is_empty() {
                                            format!("[{tool_name}] {body}")
                                        } else {
                                            format!("[{tool_name}] {input_summary} => {body}")
                                        }
                                    };
                                    tool_observations.push(obs);
                                }

                                step_index = next_step_index;
                                let params_val = build_opencode_tool_params(
                                    &canonical_name,
                                    &input_summary,
                                    input_raw,
                                );

                                let mut logged_output = compact_head_tail_utf8(
                                    effective_output.as_ref(),
                                    MAX_SINGLE_TOOL_OUTPUT_BYTES,
                                );
                                if canonical_name == "run_command"
                                    && let Some(code) = exit_code
                                    && code != 0
                                    && !logged_output
                                        .to_ascii_lowercase()
                                        .contains("exited with code")
                                {
                                    if !logged_output.is_empty() && !logged_output.ends_with('\n') {
                                        logged_output.push('\n');
                                    }
                                    logged_output
                                        .push_str(&format!("Command exited with code {code}"));
                                }

                                let tool_error = if is_status_error {
                                    Some(AgyToolError {
                                        error_type: Some(status),
                                        message: (!effective_output.trim().is_empty()).then(|| {
                                            compact_head_tail_utf8(effective_output.as_ref(), 512)
                                        }),
                                    })
                                } else {
                                    None
                                };
                                let step_ev = AgyStreamEvent::StepUpdate(AgyStepUpdateEvent {
                                    conversation_id: current_session_id.clone(),
                                    step_index,
                                    state: if is_status_error {
                                        AgyStepState::Error
                                    } else {
                                        AgyStepState::Done
                                    },
                                    step_type: AgyStepType::Tool,
                                    text_delta: None,
                                    tool_name: Some(canonical_name.clone()),
                                    tool_info: Some(AgyToolInfo {
                                        name: Some(canonical_name.clone()),
                                        parameters: Some(params_val),
                                        output: (!logged_output.is_empty()).then_some(logged_output),
                                        error: tool_error,
                                        exit_code,
                                    }),
                                    duration_seconds: None,
                                    usage: None,
                                });
                                let prev_receipt_seq = tracker.latest_receipt_seq();
                                let _ = tracker.ingest_event(step_ev.clone());
                                write_stream_event(&log_tx, &step_ev, cfg.flag_regex.as_ref())
                                    .await;

                                if let Some(spill_path) = spilled_path_opt {
                                    if spilled_tool_outputs.len() < MAX_SPILLED_TOOL_OUTPUT_PATHS {
                                        spilled_tool_outputs.push(spill_path.clone());
                                    }
                                    step_index = step_index.saturating_add(1);
                                    let spill_notice = format!(
                                        "opencode tool output spilled: tool=`{canonical_name}` bytes={} lines={} path={}",
                                        output_text.len(),
                                        output_text.lines().count(),
                                        spill_path.display()
                                    );
                                    let spill_ev = AgyStreamEvent::StepUpdate(AgyStepUpdateEvent {
                                        conversation_id: current_session_id.clone(),
                                        step_index,
                                        state: AgyStepState::Done,
                                        step_type: AgyStepType::SystemMessage,
                                        text_delta: Some(spill_notice),
                                        tool_name: None,
                                        tool_info: None,
                                        duration_seconds: None,
                                        usage: None,
                                    });
                                    write_stream_event(
                                        &log_tx,
                                        &spill_ev,
                                        cfg.flag_regex.as_ref(),
                                    )
                                    .await;
                                }

                                if !failed
                                    && exit_code.unwrap_or(0) == 0
                                    && canonical_name == "run_command"
                                    && tracker.latest_receipt_seq() > prev_receipt_seq
                                    && tracker.tool_receipts().last().is_some_and(|r| {
                                        r.tool_name == "run_command"
                                            && !r.is_echo_only
                                            && r.exit_code.unwrap_or(0) == 0
                                    })
                                    && let Some(ref flag_re) = effective_flag_regex
                                    && let Some(cand) = extract_validated_flag(
                                        &output_text,
                                        flag_re,
                                        flag_regex_generic,
                                    )
                                {
                                    candidate_flag_in_exec = Some(cand);
                                }

                                if let Some(ref mut lg) = loop_guard
                                    && let AgyStreamEvent::StepUpdate(ref su) = step_ev
                                    && let Some(obs) = extract_tool_observation(su)
                                {
                                    let verdict = lg.record_tool_call(&obs);
                                    match verdict {
                                        LoopVerdict::HardPivot { .. }
                                        | LoopVerdict::TurnCapReached { .. } => {
                                            loop_verdict = verdict;
                                            hard_pivot_abort = true;
                                            break;
                                        }
                                        LoopVerdict::NudgeWithEcho { .. } => {
                                            loop_verdict = verdict;
                                        }
                                        LoopVerdict::Continue => {}
                                    }
                                }

                                if max_tool_calls_per_turn > 0
                                    && mutating_tool_calls_done >= max_tool_calls_per_turn
                                {
                                    loop_verdict = LoopVerdict::TurnCapReached {
                                        calls_done: mutating_tool_calls_done,
                                        cap: max_tool_calls_per_turn,
                                    };
                                    hard_pivot_abort = true;
                                    break;
                                }
                                if max_read_only_tool_calls > 0
                                    && read_only_tool_calls_done >= max_read_only_tool_calls
                                {
                                    loop_verdict = LoopVerdict::TurnCapReached {
                                        calls_done: read_only_tool_calls_done,
                                        cap: max_read_only_tool_calls,
                                    };
                                    hard_pivot_abort = true;
                                    break;
                                }
                            }
                            OpenCodeEvent::Text { session_id, text } => {
                                if let Some(sid) = session_id {
                                    current_session_id = Some(sid);
                                }
                                ensure_init_emitted(
                                    &mut emitted_init,
                                    &current_session_id,
                                    &model,
                                    &cfg.workdir,
                                    &mut tracker,
                                    &log_tx,
                                    cfg.flag_regex.as_ref(),
                                )
                                .await;
                                if !text.trim().is_empty() {
                                    attempt_had_nonempty_text = true;
                                }
                                if !text.is_empty() {
                                    append_bounded_text(
                                        &mut final_text,
                                        &text,
                                        MAX_ACCUMULATED_DELTA_BYTES,
                                    );
                                    step_index = step_index.saturating_add(1);
                                    let step_ev = AgyStreamEvent::StepUpdate(AgyStepUpdateEvent {
                                        conversation_id: current_session_id.clone(),
                                        step_index,
                                        state: AgyStepState::Done,
                                        step_type: AgyStepType::AgentResponse,
                                        text_delta: Some(text),
                                        tool_name: None,
                                        tool_info: None,
                                        duration_seconds: None,
                                        usage: None,
                                    });
                                    let _ = tracker.ingest_event(step_ev.clone());
                                    write_stream_event(&log_tx, &step_ev, cfg.flag_regex.as_ref())
                                        .await;
                                    if tracker.is_chanting_detected() {
                                        loop_verdict = LoopVerdict::HardPivot {
                                            layer: 2,
                                            reason: String::from(
                                                "streaming content chanting degeneration detected",
                                            ),
                                            error_signature: None,
                                        };
                                        hard_pivot_abort = true;
                                        break;
                                    }
                                }
                            }
                            OpenCodeEvent::StepFinish {
                                session_id,
                                reason,
                                input_tokens,
                                output_tokens,
                                reasoning_tokens,
                                cache_read_tokens,
                                cache_write_tokens,
                            } => {
                                active_tool_calls.clear();
                                if let Some(sid) = session_id {
                                    current_session_id = Some(sid);
                                }
                                ensure_init_emitted(
                                    &mut emitted_init,
                                    &current_session_id,
                                    &model,
                                    &cfg.workdir,
                                    &mut tracker,
                                    &log_tx,
                                    cfg.flag_regex.as_ref(),
                                )
                                .await;
                                let step_usage = AgyUsage {
                                    input_tokens,
                                    output_tokens,
                                    thinking_tokens: reasoning_tokens,
                                    cache_read_tokens,
                                    cache_write_tokens,
                                    peak_step_prompt_tokens: input_tokens
                                        .saturating_add(cache_read_tokens)
                                        .saturating_add(cache_write_tokens),
                                    total_tokens: input_tokens
                                        .saturating_add(output_tokens)
                                        .saturating_add(reasoning_tokens)
                                        .saturating_add(cache_read_tokens)
                                        .saturating_add(cache_write_tokens),
                                };
                                usage.add_delta(&step_usage);
                                sync_live_tokens(
                                    usage.total_tokens,
                                    &mut last_reported_tokens,
                                    cfg.shared_tokens.as_ref(),
                                    cfg.slot_tokens.as_ref(),
                                );
                                if reason.eq_ignore_ascii_case("stop")
                                    || reason.eq_ignore_ascii_case("end_turn")
                                {
                                    saw_clean_stop = true;
                                }
                                step_index = step_index.saturating_add(1);
                                let step_ev = AgyStreamEvent::StepUpdate(AgyStepUpdateEvent {
                                    conversation_id: current_session_id.clone(),
                                    step_index,
                                    state: AgyStepState::Done,
                                    step_type: AgyStepType::Checkpoint,
                                    text_delta: (!reason.is_empty()).then_some(reason),
                                    tool_name: None,
                                    tool_info: None,
                                    duration_seconds: None,
                                    usage: Some(step_usage),
                                });
                                let _ = tracker.ingest_event(step_ev.clone());
                                write_stream_event(&log_tx, &step_ev, cfg.flag_regex.as_ref())
                                    .await;
                            }
                            OpenCodeEvent::Error {
                                session_id,
                                error_type,
                                message,
                                status,
                                retry_after_ms,
                                is_rate_limit,
                                is_filter_block,
                            } => {
                                active_tool_calls.clear();
                                if let Some(sid) = session_id {
                                    current_session_id = Some(sid);
                                }
                                ensure_init_emitted(
                                    &mut emitted_init,
                                    &current_session_id,
                                    &model,
                                    &cfg.workdir,
                                    &mut tracker,
                                    &log_tx,
                                    cfg.flag_regex.as_ref(),
                                )
                                .await;
                                let detail = if message.trim().is_empty() {
                                    error_type.clone()
                                } else {
                                    format!("{error_type}: {message}")
                                };
                                let is_auth_err =
                                    is_auth_config_error(&error_type, &message, status);
                                let is_transient_err =
                                    is_transient_server_error(&error_type, &message, status);
                                let stderr_ev = AgyStreamEvent::StderrError(AgyStderrError {
                                    short_error: detail.clone(),
                                    status: status.map(|s| s.to_string()),
                                    error_code: status.map(i64::from),
                                    code_kind: Some(error_type.clone()),
                                    retryable: is_rate_limit || is_transient_err,
                                    error_id: None,
                                    reason: is_rate_limit
                                        .then(|| String::from("rate_limit"))
                                        .or_else(|| {
                                            is_filter_block.then(|| String::from("filter_blocked"))
                                        })
                                        .or_else(|| {
                                            is_transient_err.then(|| String::from("transient_5xx"))
                                        }),
                                });
                                let _ = tracker.ingest_event(stderr_ev.clone());
                                write_stream_event(&log_tx, &stderr_ev, cfg.flag_regex.as_ref())
                                    .await;

                                if is_auth_err {
                                    auth_config_error = Some((detail, error_type, message, status));
                                } else if is_rate_limit {
                                    rate_limit_error =
                                        Some((detail, error_type, message, status, retry_after_ms));
                                } else if is_filter_block {
                                    filter_block_error = Some(detail);
                                } else if is_transient_err {
                                    let retry_secs = retry_after_ms
                                        .map(|ms| ms.div_ceil(1_000).clamp(1, 300))
                                        .or_else(|| parse_retry_after_secs(&detail));
                                    transient_api_error = Some((detail, retry_secs));
                                } else {
                                    other_error = Some(detail);
                                }
                                if candidate_flag_in_exec.is_some()
                                    && solver_file_was_modified(
                                        cfg.solver_path.as_deref(),
                                        initial_solver_digest.as_deref(),
                                    )
                                {
                                    break;
                                }
                                error_grace_deadline.get_or_insert_with(|| {
                                    tokio::time::Instant::now()
                                        + Duration::from_millis(ERROR_DRAIN_GRACE_MS)
                                });
                            }
                        }
                    }
                    Ok(None) => {
                        hit_stdout_eof = true;
                        break;
                    }
                    Err(_) => {
                        break;
                    }
                }
            }
        }

        sync_live_tokens(
            usage.total_tokens,
            &mut last_reported_tokens,
            cfg.shared_tokens.as_ref(),
            cfg.slot_tokens.as_ref(),
        );
        if tool_calls_done > attempt_start_tool_calls
            && rate_limit_error.is_none()
            && auth_config_error.is_none()
            && transient_api_error.is_none()
            && filter_block_error.is_none()
            && other_error.is_none()
            && hang_timeout_reason.is_none()
            && !timed_out
            && !cancelled
        {
            record_opencode_liveness(&model);
        }

        let disposition = if cancelled {
            child_guard.kill_and_reap().await;
            if let Some(handle) = stderr_task.take() {
                handle.abort();
            }
            AttemptDisposition::Done(AgyTurnOutcome::Interrupted {
                detail: String::from("opencode turn cancelled"),
            })
        } else if timed_out {
            child_guard.kill_and_reap().await;
            if let Some(handle) = stderr_task.take() {
                handle.abort();
            }
            if let Some(ref cand_flag) = candidate_flag_in_exec
                && solver_file_was_modified(
                    cfg.solver_path.as_deref(),
                    initial_solver_digest.as_deref(),
                )
            {
                AttemptDisposition::Done(make_short_circuit_completed(&mut final_text, cand_flag))
            } else {
                AttemptDisposition::Done(AgyTurnOutcome::TimedOut {
                    detail: format!("opencode turn timed out after {timeout_secs}s"),
                })
            }
        } else if hard_pivot_abort {
            child_guard.kill_and_reap().await;
            if let Some(handle) = stderr_task.take() {
                handle.abort();
            }
            AttemptDisposition::Done(AgyTurnOutcome::Incomplete)
        } else if aborted_for_tool_use {
            child_guard.kill_and_reap().await;
            if let Some(handle) = stderr_task.take() {
                handle.abort();
            }
            AttemptDisposition::Rotate {
                reason_label: String::from("disallowed tool use"),
                fallback_outcome: AgyTurnOutcome::Failed {
                    detail: format!("opencode model `{model}` attempted disallowed tool use"),
                },
                force_reset_session: true,
            }
        } else if let Some(hang_reason) = hang_timeout_reason {
            child_guard.kill_and_reap().await;
            if let Some(handle) = stderr_task.take() {
                handle.abort();
            }
            if !cfg.abort_on_tool_use {
                record_opencode_timeout(&model);
            }
            if let Some(ref cand_flag) = candidate_flag_in_exec
                && solver_file_was_modified(
                    cfg.solver_path.as_deref(),
                    initial_solver_digest.as_deref(),
                )
            {
                AttemptDisposition::Done(make_short_circuit_completed(&mut final_text, cand_flag))
            } else {
                AttemptDisposition::Rotate {
                    reason_label: hang_reason.clone(),
                    fallback_outcome: AgyTurnOutcome::TimedOut {
                        detail: format!(
                            "opencode `{model}` hit {hang_reason} after {} model(s)",
                            models_tried.len()
                        ),
                    },
                    force_reset_session: true,
                }
            }
        } else {
            let exit_status = if !hit_stdout_eof
                && (error_grace_deadline.is_some()
                    || rate_limit_error.is_some()
                    || auth_config_error.is_some()
                    || transient_api_error.is_some()
                    || filter_block_error.is_some()
                    || other_error.is_some())
            {
                child_guard.kill_and_reap().await;
                None
            } else {
                let exit_wait_deadline = (tokio::time::Instant::now()
                    + Duration::from_secs(CHILD_EXIT_WAIT_SECS))
                .min(wall_deadline);
                child_guard
                    .wait_exit_bounded(exit_wait_deadline, &cancel)
                    .await
            };

            let stderr_tail: Vec<String> = match stderr_task.take() {
                Some(mut handle) => {
                    match tokio::time::timeout(Duration::from_millis(200), &mut handle).await {
                        Ok(Ok(lines)) => lines,
                        Ok(Err(_)) => Vec::new(),
                        Err(_) => {
                            handle.abort();
                            Vec::new()
                        }
                    }
                }
                None => Vec::new(),
            };

            if rate_limit_error.is_none()
                && auth_config_error.is_none()
                && transient_api_error.is_none()
                && filter_block_error.is_none()
                && !saw_clean_stop
                && !exit_status.is_some_and(|st| st.success())
            {
                let stderr_joined = stderr_tail.join(" | ");
                if !stderr_joined.is_empty() {
                    if is_auth_config_error("", &stderr_joined, None) {
                        auth_config_error =
                            Some((stderr_joined.clone(), String::new(), stderr_joined, None));
                    } else if is_rate_limit_text(&stderr_joined)
                        || is_account_wide_quota_error("", &stderr_joined, None)
                    {
                        rate_limit_error = Some((
                            stderr_joined.clone(),
                            String::new(),
                            stderr_joined,
                            None,
                            None,
                        ));
                    } else if is_filter_block_text(&stderr_joined) {
                        filter_block_error = Some(stderr_joined);
                    } else if is_transient_server_error("", &stderr_joined, None) {
                        let retry_secs = parse_retry_after_secs(&stderr_joined);
                        transient_api_error = Some((stderr_joined, retry_secs));
                    }
                }
            }

            if cancel.is_cancelled() && !saw_clean_stop && rate_limit_error.is_none() {
                AttemptDisposition::Done(AgyTurnOutcome::Interrupted {
                    detail: String::from("opencode turn cancelled"),
                })
            } else if let Some((auth_detail, err_type, err_msg, status)) = auth_config_error {
                let _ = record_opencode_account_limit(&model, &err_type, &err_msg, status, None);
                record_opencode_rate_limit(&model, Some(OPENCODE_BUCKET_AUTH_COOLDOWN_SECS * 1_000));
                if let Some(ref cand_flag) = candidate_flag_in_exec
                    && solver_file_was_modified(
                        cfg.solver_path.as_deref(),
                        initial_solver_digest.as_deref(),
                    )
                {
                    AttemptDisposition::Done(make_short_circuit_completed(
                        &mut final_text,
                        cand_flag,
                    ))
                } else {
                    AttemptDisposition::Rotate {
                        reason_label: format!("auth/config error ({auth_detail})"),
                        fallback_outcome: AgyTurnOutcome::Failed {
                            detail: format!(
                                "opencode auth/config error on `{model}` after {} model(s): {auth_detail}",
                                models_tried.len()
                            ),
                        },
                        force_reset_session: true,
                    }
                }
            } else if let Some((rl_detail, err_type, err_msg, status, retry_after_ms)) =
                rate_limit_error
            {
                let rl_low = rl_detail.to_ascii_lowercase();
                let effective_retry_ms = if retry_after_ms.is_none()
                    && (rl_low.contains("free usage limit")
                        || rl_low.contains("free-limit")
                        || rl_low.contains("freeusagelimiterror"))
                {
                    Some(FREE_USAGE_LIMIT_COOLDOWN_MS)
                } else {
                    retry_after_ms
                };
                record_opencode_rate_limit(&model, effective_retry_ms);
                if is_account_wide_quota_error(&err_type, &err_msg, status) {
                    let _ = record_opencode_account_limit(
                        &model,
                        &err_type,
                        &err_msg,
                        status,
                        effective_retry_ms,
                    );
                }
                if let Some(ref cand_flag) = candidate_flag_in_exec
                    && solver_file_was_modified(
                        cfg.solver_path.as_deref(),
                        initial_solver_digest.as_deref(),
                    )
                {
                    AttemptDisposition::Done(make_short_circuit_completed(
                        &mut final_text,
                        cand_flag,
                    ))
                } else {
                    let retry_after_secs = retry_after_ms
                        .map(|ms| ms.div_ceil(1_000).clamp(1, 300))
                        .or_else(|| parse_retry_after_secs(&rl_detail));
                    AttemptDisposition::Rotate {
                        reason_label: format!("rate limit ({rl_detail})"),
                        fallback_outcome: AgyTurnOutcome::QuotaOrRateLimit {
                            detail: format!(
                                "opencode rate limit exhausted on `{model}` after {} model(s): {rl_detail}",
                                models_tried.len()
                            ),
                            retry_after_secs,
                        },
                        force_reset_session: false,
                    }
                }
            } else if let Some(fb_detail) = filter_block_error {
                if !cfg.abort_on_tool_use {
                    record_opencode_failure(&model);
                }
                if let Some(ref cand_flag) = candidate_flag_in_exec
                    && solver_file_was_modified(
                        cfg.solver_path.as_deref(),
                        initial_solver_digest.as_deref(),
                    )
                {
                    AttemptDisposition::Done(make_short_circuit_completed(
                        &mut final_text,
                        cand_flag,
                    ))
                } else {
                    AttemptDisposition::Rotate {
                        reason_label: format!("filter block ({fb_detail})"),
                        fallback_outcome: AgyTurnOutcome::FilterBlocked {
                            block_kind: FilterBlockKind::HardFilterError,
                            detail: fb_detail,
                        },
                        force_reset_session: exit_status.is_none(),
                    }
                }
            } else if let Some((transient_detail, retry_after_secs)) = transient_api_error {
                if !cfg.abort_on_tool_use {
                    record_opencode_failure(&model);
                }
                if let Some(ref cand_flag) = candidate_flag_in_exec
                    && solver_file_was_modified(
                        cfg.solver_path.as_deref(),
                        initial_solver_digest.as_deref(),
                    )
                {
                    AttemptDisposition::Done(make_short_circuit_completed(
                        &mut final_text,
                        cand_flag,
                    ))
                } else {
                    AttemptDisposition::Rotate {
                        reason_label: format!("transient api error ({transient_detail})"),
                        fallback_outcome: AgyTurnOutcome::TransientApiError {
                            detail: transient_detail,
                            retry_after_secs,
                        },
                        force_reset_session: exit_status.is_none(),
                    }
                }
            } else if let Some(err_detail) = other_error {
                if !cfg.abort_on_tool_use {
                    record_opencode_failure(&model);
                }
                if let Some(ref cand_flag) = candidate_flag_in_exec
                    && solver_file_was_modified(
                        cfg.solver_path.as_deref(),
                        initial_solver_digest.as_deref(),
                    )
                {
                    AttemptDisposition::Done(make_short_circuit_completed(
                        &mut final_text,
                        cand_flag,
                    ))
                } else {
                    AttemptDisposition::Rotate {
                        reason_label: format!("error ({err_detail})"),
                        fallback_outcome: AgyTurnOutcome::Failed { detail: err_detail },
                        force_reset_session: exit_status.is_none(),
                    }
                }
            } else if saw_clean_stop || exit_status.is_some_and(|st| st.success()) {
                let produced_nothing = !attempt_had_nonempty_text
                    && tool_calls_done == attempt_start_tool_calls
                    && usage.total_tokens == attempt_start_tokens;
                if produced_nothing {
                    record_opencode_rate_limit(&model, Some(600_000));
                    AttemptDisposition::Rotate {
                        reason_label: String::from("empty zero-token response"),
                        fallback_outcome: AgyTurnOutcome::Failed {
                            detail: format!(
                                "opencode model `{model}` returned empty zero-token response"
                            ),
                        },
                        force_reset_session: true,
                    }
                } else {
                    record_opencode_success(&model, first_event_ttfe_ms);
                    let goal_complete = final_text.contains(GOAL_COMPLETE_MARKER);
                    AttemptDisposition::Done(AgyTurnOutcome::Completed {
                        response: final_text.clone(),
                        goal_complete,
                    })
                }
            } else {
                if !cfg.abort_on_tool_use {
                    record_opencode_failure(&model);
                }
                let killed_by_signal = exit_status.is_none_or(|s| s.code().is_none());
                if let Some(ref cand_flag) = candidate_flag_in_exec
                    && solver_file_was_modified(
                        cfg.solver_path.as_deref(),
                        initial_solver_digest.as_deref(),
                    )
                {
                    AttemptDisposition::Done(make_short_circuit_completed(
                        &mut final_text,
                        cand_flag,
                    ))
                } else {
                    let code_desc = exit_status
                        .and_then(|s| s.code())
                        .map_or_else(|| String::from("signal"), |c| c.to_string());
                    let stderr_msg = stderr_tail.join(" | ");
                    let detail = if stderr_msg.is_empty() {
                        format!("opencode exited with status {code_desc} on model `{model}`")
                    } else {
                        format!(
                            "opencode exited with status {code_desc} on model `{model}`: {stderr_msg}"
                        )
                    };
                    AttemptDisposition::Rotate {
                        reason_label: format!("non-zero exit ({detail})"),
                        fallback_outcome: AgyTurnOutcome::Failed { detail },
                        force_reset_session: killed_by_signal,
                    }
                }
            }
        };

        drop(in_flight_guard);

        match disposition {
            AttemptDisposition::Done(outcome) => {
                final_outcome = Some(outcome);
                break;
            }
            AttemptDisposition::Rotate {
                reason_label,
                fallback_outcome,
                force_reset_session,
            } => {
                let remaining =
                    wall_deadline.saturating_duration_since(tokio::time::Instant::now());
                let rot_now = current_unix_secs();
                let next_ranked = rank_opencode_ladder(None, &configured_ladder, &tried_set, 0);
                let (next_healthy_opt, min_bucket_rem) = match OpenCodeModelHealth::global().lock() {
                    Ok(guard) => {
                        let mut picked: Option<String> = None;
                        let mut min_rem: Option<u64> = None;
                        for cand in &next_ranked {
                            if let Some(rem) = guard.bucket_cooldown_remaining_secs(cand, rot_now) {
                                min_rem = Some(match min_rem {
                                    Some(prev) => prev.min(rem),
                                    None => rem,
                                });
                            } else if picked.is_none() {
                                picked = Some(cand.clone());
                            }
                        }
                        (picked, min_rem)
                    }
                    Err(_) => (next_ranked.first().cloned(), None),
                };
                let min_rot_rem = (cfg.timeout_secs / 5)
                    .clamp(MIN_ROTATION_REMAINING_SECS, MAX_ROTATION_REMAINING_FLOOR_SECS);
                if let Some(ref next_model) = next_healthy_opt
                    && remaining >= Duration::from_secs(min_rot_rem)
                    && rotations_done < cfg.max_model_rotations
                {
                    step_index = step_index.saturating_add(1);
                    let notice = format!(
                        "opencode model rotation ({}/{}): `{model}` -> `{next_model}` after {reason_label}",
                        rotations_done.saturating_add(1),
                        cfg.max_model_rotations
                    );
                    let notice_ev = AgyStreamEvent::StepUpdate(AgyStepUpdateEvent {
                        conversation_id: current_session_id.clone(),
                        step_index,
                        state: AgyStepState::Done,
                        step_type: AgyStepType::SystemMessage,
                        text_delta: Some(notice),
                        tool_name: None,
                        tool_info: None,
                        duration_seconds: None,
                        usage: None,
                    });
                    write_stream_event(&log_tx, &notice_ev, cfg.flag_regex.as_ref()).await;

                    rotations_done = rotations_done.saturating_add(1);
                    let zero_work = tool_calls_done == 0 && final_text.trim().is_empty();
                    if force_reset_session || cfg.reset_session_on_rotate || zero_work {
                        current_session_id = None;
                        current_prompt = cfg.prompt.clone();
                        if force_reset_session || cfg.reset_session_on_rotate {
                            final_text.clear();
                        }
                    } else if current_session_id.is_some()
                        && !cfg.continuation_prompt.trim().is_empty()
                    {
                        current_prompt = cfg.continuation_prompt.clone();
                    }
                    next_candidate = Some(next_model.clone());
                    continue;
                }
                let adjusted_fallback = if next_healthy_opt.is_none()
                    && !next_ranked.is_empty()
                    && let Some(bucket_rem) = min_bucket_rem
                {
                    match fallback_outcome {
                        AgyTurnOutcome::QuotaOrRateLimit {
                            detail,
                            retry_after_secs,
                        } => AgyTurnOutcome::QuotaOrRateLimit {
                            detail: format!(
                                "{detail}; skipped {} bucket-cooled candidate(s) ({bucket_rem}s remaining)",
                                next_ranked.len()
                            ),
                            retry_after_secs: Some(
                                retry_after_secs.map_or(bucket_rem, |r| r.max(bucket_rem)),
                            ),
                        },
                        other => other,
                    }
                } else {
                    fallback_outcome
                };
                final_outcome = Some(adjusted_fallback);
                break;
            }
        }
    }

    sync_live_tokens(
        usage.total_tokens,
        &mut last_reported_tokens,
        cfg.shared_tokens.as_ref(),
        cfg.slot_tokens.as_ref(),
    );

    let outcome = final_outcome.unwrap_or_else(|| AgyTurnOutcome::Failed {
        detail: String::from("opencode model ladder exhausted without outcome"),
    });
    let elapsed_ms = u64::try_from(turn_started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let num_turns = u64::try_from(models_tried.len()).unwrap_or(1).max(1);
    let result_ev = build_final_result_event(
        &outcome,
        current_session_id.clone(),
        usage.clone(),
        num_turns,
        elapsed_ms,
    );
    write_stream_event(&log_tx, &result_ev, cfg.flag_regex.as_ref()).await;
    flush_log_writer(log_tx.take(), log_task.take()).await;

    for tracked_path in tracker.inspected_files() {
        if inspected_files.len() < MAX_INSPECTED_FILES
            && inspected_files_seen.insert(tracked_path.clone())
        {
            inspected_files.push(tracked_path.clone());
        }
    }

    Ok(OpenCodeTurnOutput {
        outcome,
        usage,
        session_id: current_session_id,
        final_model,
        models_tried,
        final_text,
        tool_calls_done,
        tool_errors,
        tool_observations,
        exec_observations,
        inspected_files,
        last_command_summary,
        elapsed_ms,
        loop_verdict,
        first_tool_ms: tracker.first_tool_ms,
        tool_receipts: tracker.tool_receipts().to_vec(),
        successful_local_exec_hashes: tracker.successful_local_exec_hashes(),
        last_error_signature: tracker.last_tool_error().map(str::to_owned),
        has_non_echo_exec_receipt: tracker.has_non_echo_exec_receipt(),
        mcp_calls_done: tracker.mcp_calls_done,
        escalate_calls: tracker.escalate_calls().to_vec(),
        stage_verify_candidates: tracker.stage_verify_candidates().to_vec(),
        captured_stage_plans: tracker.captured_stage_plans().to_vec(),
        tokens_already_accounted: cfg.shared_tokens.is_some(),
        spilled_tool_outputs,
        passive_flag_candidate_count: tracker.passive_flag_candidate_count(),
        passive_flag_candidate_hashes: tracker.passive_flag_candidate_hashes().to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_opencode_v225_events_covers_step_start_tool_use_text_step_finish_and_errors() {
        let start_line = r#"{"type":"step_start","timestamp":1775000001000,"sessionID":"ses_01abc","part":{"id":"prt_1","type":"step-start"}}"#;
        assert_eq!(
            parse_opencode_ndjson_line(start_line),
            Some(OpenCodeEvent::StepStart {
                session_id: Some(String::from("ses_01abc")),
            })
        );

        let tool_line = r#"{"type":"tool_use","timestamp":1775000002000,"sessionID":"ses_01abc","part":{"tool":"bash","state":{"status":"completed","input":{"command":"python3 solve.py","description":"run solver"},"output":"ok\n","metadata":{"metadata":{"exit":0}}}}}"#;
        assert_eq!(
            parse_opencode_ndjson_line(tool_line),
            Some(OpenCodeEvent::ToolUse {
                session_id: Some(String::from("ses_01abc")),
                call_id: None,
                tool_name: String::from("bash"),
                status: String::from("completed"),
                input_summary: String::from("python3 solve.py"),
                input_raw: Some(json!({
                    "command": "python3 solve.py",
                    "description": "run solver"
                })),
                output_text: String::from("ok\n"),
                exit_code: Some(0),
            })
        );

        let read_tool_line = r#"{"type":"tool_use","sessionID":"ses_01abc","part":{"tool":"read","state":{"status":"completed","input":{"filePath":"chall/chal.py"},"output":"print(1)"}}}"#;
        assert_eq!(
            parse_opencode_ndjson_line(read_tool_line),
            Some(OpenCodeEvent::ToolUse {
                session_id: Some(String::from("ses_01abc")),
                call_id: None,
                tool_name: String::from("read"),
                status: String::from("completed"),
                input_summary: String::from("chall/chal.py"),
                input_raw: Some(json!({
                    "filePath": "chall/chal.py"
                })),
                output_text: String::from("print(1)"),
                exit_code: None,
            })
        );

        let text_line = r#"{"type":"text","timestamp":1775000003000,"sessionID":"ses_01abc","part":{"type":"text","text":"Recovered key."}}"#;
        assert_eq!(
            parse_opencode_ndjson_line(text_line),
            Some(OpenCodeEvent::Text {
                session_id: Some(String::from("ses_01abc")),
                text: String::from("Recovered key."),
            })
        );

        let finish_line = r#"{"type":"step_finish","timestamp":1775000004000,"sessionID":"ses_01abc","part":{"reason":"stop","tokens":{"input":1200,"output":340,"reasoning":85,"cache":{"read":900,"write":0}}}}"#;
        assert_eq!(
            parse_opencode_ndjson_line(finish_line),
            Some(OpenCodeEvent::StepFinish {
                session_id: Some(String::from("ses_01abc")),
                reason: String::from("stop"),
                input_tokens: 1_200,
                output_tokens: 340,
                reasoning_tokens: 85,
                cache_read_tokens: 900,
                cache_write_tokens: 0,
            })
        );

        let rate_err_line = r#"{"type":"error","timestamp":1775000005000,"sessionID":"ses_01abc","error":{"type":"provider.free-limit","message":"FreeUsageLimitError: free usage limit reached","status":429,"retryAfterMs":45000}}"#;
        assert_eq!(
            parse_opencode_ndjson_line(rate_err_line),
            Some(OpenCodeEvent::Error {
                session_id: Some(String::from("ses_01abc")),
                error_type: String::from("provider.free-limit"),
                message: String::from("FreeUsageLimitError: free usage limit reached"),
                status: Some(429),
                retry_after_ms: Some(45_000),
                is_rate_limit: true,
                is_filter_block: false,
            })
        );

        let filter_err_line = r#"{"type":"error","sessionID":"ses_01abc","error":{"type":"safety","message":"Blocked by content safety policy violation","status":400}}"#;
        assert_eq!(
            parse_opencode_ndjson_line(filter_err_line),
            Some(OpenCodeEvent::Error {
                session_id: Some(String::from("ses_01abc")),
                error_type: String::from("safety"),
                message: String::from("Blocked by content safety policy violation"),
                status: Some(400),
                retry_after_ms: None,
                is_rate_limit: false,
                is_filter_block: true,
            })
        );

        assert!(parse_opencode_ndjson_line("not json").is_none());
        assert!(parse_opencode_ndjson_line(r#"{"type":"unknown_event"}"#).is_none());
        assert!(parse_opencode_ndjson_line("   ").is_none());
    }

    #[test]
    fn effective_opencode_ladder_deduplicates_and_orders_models() {
        let default_ladder = effective_opencode_ladder(None, &[]);
        assert_eq!(default_ladder.len(), DEFAULT_OPENCODE_MODEL_LADDER.len());
        assert_eq!(
            default_ladder.first().map(String::as_str),
            Some("opencode/subq-savant-1.4-free")
        );
        assert_eq!(
            default_ladder.get(1).map(String::as_str),
            Some("opencode/seaglass-alpha-free")
        );
        assert_eq!(
            default_ladder.last().map(String::as_str),
            Some("opencode/big-pickle")
        );
        assert!(!default_ladder.iter().any(|m| m.contains("tidepool") || m.contains("tinsel")));

        let preferred_existing = effective_opencode_ladder(Some("opencode/big-pickle"), &[]);
        assert_eq!(preferred_existing.len(), DEFAULT_OPENCODE_MODEL_LADDER.len());
        assert_eq!(
            preferred_existing.first().map(String::as_str),
            Some("opencode/big-pickle")
        );
        assert_eq!(
            preferred_existing.get(1).map(String::as_str),
            Some("opencode/subq-savant-1.4-free")
        );

        let preferred_non_oc = effective_opencode_ladder(Some("gemini-4-hydrogen-high"), &[]);
        assert_eq!(preferred_non_oc, default_ladder);

        let custom = vec![
            String::from(" opencode/mimo-v2.6-flash-free "),
            String::from(""),
            String::from("opencode/iceman-free"),
            String::from("opencode/mimo-v2.6-flash-free"),
        ];
        let merged = effective_opencode_ladder(Some("opencode/custom-alpha"), &custom);
        assert_eq!(
            merged,
            vec![
                String::from("opencode/custom-alpha"),
                String::from("opencode/mimo-v2.6-flash-free"),
                String::from("opencode/iceman-free"),
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn resolve_opencode_binary_checks_configured_path_then_path_then_home_fallback()
    -> CtfResult<()> {
        use std::os::unix::fs::PermissionsExt;
        use tempfile::tempdir;

        let dir = tempdir()?;
        let explicit = dir.path().join("explicit-opencode");
        std::fs::write(&explicit, "#!/bin/sh\nexit 0\n")?;
        let explicit_str = explicit.to_string_lossy().into_owned();
        assert_eq!(resolve_opencode_binary(&explicit_str), explicit_str);

        let bin_dir = dir.path().join("path_bin");
        std::fs::create_dir_all(&bin_dir)?;
        let path_bin = bin_dir.join("opencode");
        std::fs::write(&path_bin, "#!/bin/sh\nexit 0\n")?;
        let mut perms = std::fs::metadata(&path_bin)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&path_bin, perms)?;

        let fake_home = dir.path().join("home");
        let home_bin_dir = fake_home.join(".opencode").join("bin");
        std::fs::create_dir_all(&home_bin_dir)?;
        let home_bin = home_bin_dir.join("opencode");
        std::fs::write(&home_bin, "#!/bin/sh\nexit 0\n")?;

        let resolved_path = resolve_opencode_binary_with_env(
            "opencode",
            Some(bin_dir.as_os_str()),
            Some(&fake_home),
        );
        assert_eq!(resolved_path, path_bin.to_string_lossy().into_owned());

        let resolved_home = resolve_opencode_binary_with_env(
            "opencode",
            Some(OsStr::new("")),
            Some(&fake_home),
        );
        assert_eq!(resolved_home, home_bin.to_string_lossy().into_owned());

        let missing = resolve_opencode_binary_with_env("opencode", Some(OsStr::new("")), None);
        assert_eq!(missing, "opencode");
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn run_opencode_turn_with_rotation_rotates_on_429_preserves_session_and_uses_standalone()
    -> CtfResult<()> {
        use crate::stream::{StreamDigestCursor, digest_ndjson_file_incremental};
        use std::os::unix::fs::PermissionsExt;
        use tempfile::tempdir;

        let dir = tempdir()?;
        let workdir = dir.path().join("worker");
        std::fs::create_dir_all(&workdir)?;
        let log_path = workdir.join("logs").join("solver_stream.ndjson");
        let invocations_path = workdir.join("invocations.jsonl");

        let fake_bin = workdir.join("fake_opencode.py");
        let script = r#"#!/usr/bin/env python3
import json
import os
import sys

args = sys.argv[1:]
with open("invocations.jsonl", "a", encoding="utf-8") as fh:
    fh.write(json.dumps({
        "args": args,
        "tmpdir": os.environ.get("TMPDIR", ""),
        "temp": os.environ.get("TEMP", ""),
        "tmp": os.environ.get("TMP", ""),
    }) + "\n")

if "--standalone" not in args:
    sys.stderr.write("missing required --standalone flag\n")
    sys.exit(99)

model = ""
session = None
for idx, tok in enumerate(args):
    if tok == "-m" and idx + 1 < len(args):
        model = args[idx + 1]
    if tok == "-s" and idx + 1 < len(args):
        session = args[idx + 1]

if model == "opencode/deepseek-v4.1-flash-free#max":
    print(json.dumps({"type": "step_start", "sessionID": "ses_rot_42"}), flush=True)
    print(json.dumps({
        "type": "tool_use",
        "sessionID": "ses_rot_42",
        "part": {
            "tool": "read",
            "state": {
                "status": "completed",
                "input": {"filePath": "chall/chal.py"},
                "output": "FLAG_LEN = 32"
            }
        }
    }), flush=True)
    print(json.dumps({
        "type": "step_finish",
        "sessionID": "ses_rot_42",
        "part": {
            "reason": "tool-calls",
            "tokens": {"input": 500, "output": 40, "reasoning": 20, "cache": {"read": 100}}
        }
    }), flush=True)
    print(json.dumps({
        "type": "error",
        "sessionID": "ses_rot_42",
        "error": {
            "type": "provider.free-limit",
            "message": "FreeUsageLimitError: rate limit exceeded",
            "status": 429,
            "retryAfterMs": 12000
        }
    }), flush=True)
    sys.exit(1)

if model == "opencode/mimo-v2.6-flash-free":
    if session != "ses_rot_42":
        sys.stderr.write(f"expected -s ses_rot_42, got {session!r}\n")
        sys.exit(98)
    print(json.dumps({"type": "step_start", "sessionID": "ses_rot_42"}), flush=True)
    print(json.dumps({
        "type": "tool_use",
        "sessionID": "ses_rot_42",
        "part": {
            "tool": "bash",
            "state": {
                "status": "completed",
                "input": {"command": "python3 solve.py"},
                "output": "TESTCTF{opencode_rot_ok}\n",
                "metadata": {"metadata": {"exit": 0}}
            }
        }
    }), flush=True)
    print(json.dumps({
        "type": "text",
        "sessionID": "ses_rot_42",
        "part": {"text": "Solved TESTCTF{opencode_rot_ok}\n<!-- GOAL_COMPLETE -->"}
    }), flush=True)
    print(json.dumps({
        "type": "step_finish",
        "sessionID": "ses_rot_42",
        "part": {
            "reason": "stop",
            "tokens": {"input": 700, "output": 80, "reasoning": 30, "cache": {"read": 400}}
        }
    }), flush=True)
    sys.exit(0)

sys.stderr.write(f"unexpected model: {model}\n")
sys.exit(97)
"#;
        std::fs::write(&fake_bin, script)?;
        let mut perms = std::fs::metadata(&fake_bin)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&fake_bin, perms)?;

        let pid_slot = Arc::new(AtomicU64::new(0));
        let flag_regex =
            Regex::new(r"TESTCTF\{[^}]+\}").map_err(|e| CtfError::internal(e.to_string()))?;
        let shared_tokens = Arc::new(AtomicU64::new(0));
        let slot_tokens = Arc::new(AtomicU64::new(0));
        let live_last_tool = Arc::new(StdMutex::new(None));
        let cfg = OpenCodeTurnConfig {
            opencode_binary: fake_bin.to_string_lossy().into_owned(),
            agent: String::from(DEFAULT_OPENCODE_AGENT),
            model_ladder: vec![
                String::from("opencode/deepseek-v4.1-flash-free#max"),
                String::from("opencode/mimo-v2.6-flash-free"),
            ],
            workdir: workdir.clone(),
            log_path: log_path.clone(),
            initial_session_id: None,
            prompt: String::from("Solve the challenge in chall/"),
            continuation_prompt: String::from("Continue from previous progress and finish."),
            timeout_secs: 60,
            max_model_rotations: 4,
            flag_regex: Some(flag_regex),
            live_pid_slot: Some(Arc::clone(&pid_slot)),
            loop_guard_config: Some(LoopGuardConfig::default()),
            watchdog: None,
            shared_tokens: Some(Arc::clone(&shared_tokens)),
            slot_tokens: Some(Arc::clone(&slot_tokens)),
            live_last_tool: Some(Arc::clone(&live_last_tool)),
            solver_path: None,
            abort_on_tool_use: false,
            reset_session_on_rotate: false,
            sandbox_role: WorkerSandboxRole::Solver,
            containers_conf_override: None,
            category: None,
            ..OpenCodeTurnConfig::default()
        };

        let out = run_opencode_turn_with_rotation(&cfg, CancellationToken::new()).await?;
        assert!(matches!(
            out.outcome,
            AgyTurnOutcome::Completed {
                goal_complete: true,
                ..
            }
        ));
        assert_eq!(out.session_id.as_deref(), Some("ses_rot_42"));
        assert_eq!(out.final_model, "opencode/mimo-v2.6-flash-free");
        assert_eq!(
            out.models_tried,
            vec![
                String::from("opencode/deepseek-v4.1-flash-free#max"),
                String::from("opencode/mimo-v2.6-flash-free"),
            ]
        );
        assert_eq!(out.tool_calls_done, 2);
        assert_eq!(out.tool_errors, 0);
        assert_eq!(out.inspected_files, vec![String::from("chall/chal.py")]);
        assert!(
            out.last_command_summary
                .as_deref()
                .is_some_and(|s| s.contains("python3 solve.py"))
        );
        assert_eq!(out.usage.input_tokens, 1_200);
        assert_eq!(out.usage.output_tokens, 120);
        assert_eq!(out.usage.thinking_tokens, 50);
        assert_eq!(out.usage.cache_read_tokens, 500);
        assert_eq!(out.usage.peak_step_prompt_tokens, 1_100);
        assert_eq!(out.usage.total_tokens, 1_870);
        assert_eq!(shared_tokens.load(Ordering::SeqCst), 1_870);
        assert_eq!(slot_tokens.load(Ordering::SeqCst), 1_870);
        assert!(out.tokens_already_accounted);
        assert!(out.first_tool_ms.is_some());
        assert!(out.has_non_echo_exec_receipt);
        assert_eq!(out.tool_receipts.len(), 2);
        assert_eq!(
            live_last_tool.lock().ok().and_then(|g| g.clone()).as_deref(),
            Some("run_command")
        );
        assert_eq!(pid_slot.load(Ordering::SeqCst), 0);

        let inv_raw = std::fs::read_to_string(&invocations_path)?;
        let inv_lines: Vec<Value> = inv_raw
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .collect();
        assert_eq!(inv_lines.len(), 2);

        let expected_tmp = resolve_worker_ssd_tmp_dir(&workdir.join(".tmp"))
            .to_string_lossy()
            .into_owned();
        for inv in &inv_lines {
            assert_eq!(
                inv.get("tmpdir").and_then(Value::as_str),
                Some(expected_tmp.as_str())
            );
            assert_eq!(
                inv.get("temp").and_then(Value::as_str),
                Some(expected_tmp.as_str())
            );
            assert_eq!(
                inv.get("tmp").and_then(Value::as_str),
                Some(expected_tmp.as_str())
            );
            let args: Vec<&str> = inv
                .get("args")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            assert!(args.contains(&"--standalone"));
            assert!(args.contains(&"--auto"));
            assert!(args.contains(&"--format"));
            assert!(args.contains(&"json"));
        }

        let second_args: Vec<&str> = inv_lines
            .get(1)
            .and_then(|v| v.get("args"))
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        assert!(second_args.contains(&"-s"));
        assert!(second_args.contains(&"ses_rot_42"));
        assert_eq!(
            second_args.last().copied(),
            Some("Continue from previous progress and finish.")
        );

        let disk_log = std::fs::read_to_string(&log_path)?;
        assert!(!disk_log.contains("opencode_rot_ok"));
        assert!(disk_log.contains("opencode model rotation"));
        let mut cursor = StreamDigestCursor::default();
        let digest = digest_ndjson_file_incremental(&log_path, &mut cursor)?;
        assert!(!digest.entries.is_empty());
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn run_opencode_turn_with_rotation_exhausts_quota_across_models() -> CtfResult<()> {
        use std::os::unix::fs::PermissionsExt;
        use tempfile::tempdir;

        let dir = tempdir()?;
        let workdir = dir.path().join("worker");
        std::fs::create_dir_all(&workdir)?;
        let log_path = workdir.join("quota.ndjson");

        let fake_bin = workdir.join("always_429.py");
        let script = r#"#!/usr/bin/env python3
import json
import sys

print(json.dumps({"type": "step_start", "sessionID": "ses_q1"}), flush=True)
print(json.dumps({
    "type": "error",
    "sessionID": "ses_q1",
    "error": {
        "type": "provider.free-limit",
        "message": "FreeUsageLimitError: quota reached",
        "status": 429,
        "retryAfterMs": 30000
    }
}), flush=True)
sys.exit(1)
"#;
        std::fs::write(&fake_bin, script)?;
        let mut perms = std::fs::metadata(&fake_bin)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&fake_bin, perms)?;

        let cfg = OpenCodeTurnConfig {
            opencode_binary: fake_bin.to_string_lossy().into_owned(),
            agent: String::from(DEFAULT_OPENCODE_AGENT),
            model_ladder: vec![
                String::from("testquota/model-a"),
                String::from("testquota/model-b"),
            ],
            workdir,
            log_path,
            initial_session_id: None,
            prompt: String::from("Solve task"),
            continuation_prompt: String::from("Continue task"),
            timeout_secs: 60,
            max_model_rotations: 4,
            flag_regex: None,
            live_pid_slot: None,
            ..OpenCodeTurnConfig::default()
        };

        let out = run_opencode_turn_with_rotation(&cfg, CancellationToken::new()).await?;
        assert!(matches!(
            out.outcome,
            AgyTurnOutcome::QuotaOrRateLimit {
                retry_after_secs: Some(30),
                ..
            }
        ));
        assert_eq!(out.models_tried.len(), 2);
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn run_opencode_turn_with_rotation_cancels_cleanly_and_resets_pid_slot() -> CtfResult<()>
    {
        use std::os::unix::fs::PermissionsExt;
        use tempfile::tempdir;

        let dir = tempdir()?;
        let workdir = dir.path().join("worker");
        std::fs::create_dir_all(&workdir)?;
        let log_path = workdir.join("cancel.ndjson");

        let fake_bin = workdir.join("sleep_oc.py");
        let script = r#"#!/usr/bin/env python3
import json
import time

print(json.dumps({"type": "step_start", "sessionID": "ses_cancel"}), flush=True)
time.sleep(30)
"#;
        std::fs::write(&fake_bin, script)?;
        let mut perms = std::fs::metadata(&fake_bin)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&fake_bin, perms)?;

        let pid_slot = Arc::new(AtomicU64::new(0));
        let cancel = CancellationToken::new();
        let cancel_trigger = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            cancel_trigger.cancel();
        });

        let cfg = OpenCodeTurnConfig {
            opencode_binary: fake_bin.to_string_lossy().into_owned(),
            agent: String::from(DEFAULT_OPENCODE_AGENT),
            model_ladder: vec![String::from("opencode/test-cancel-only")],
            workdir,
            log_path,
            initial_session_id: None,
            prompt: String::from("Solve task"),
            continuation_prompt: String::from("Continue"),
            timeout_secs: 60,
            max_model_rotations: 2,
            flag_regex: None,
            live_pid_slot: Some(Arc::clone(&pid_slot)),
            ..OpenCodeTurnConfig::default()
        };

        let started = Instant::now();
        let out = run_opencode_turn_with_rotation(&cfg, cancel).await?;
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(matches!(out.outcome, AgyTurnOutcome::Interrupted { .. }));
        assert_eq!(pid_slot.load(Ordering::SeqCst), 0);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn detect_opencode_and_agy_binaries_require_regular_executable_files() -> CtfResult<()> {
        use std::os::unix::fs::PermissionsExt;
        use tempfile::tempdir;

        let dir = tempdir()?;
        let non_exec = dir.path().join("non_exec_opencode");
        std::fs::write(&non_exec, "#!/bin/sh\nexit 0\n")?;
        let mut ro_perms = std::fs::metadata(&non_exec)?.permissions();
        ro_perms.set_mode(0o644);
        std::fs::set_permissions(&non_exec, ro_perms)?;
        assert!(detect_opencode_binary(&non_exec.to_string_lossy()).is_none());

        let exec_bin = dir.path().join("exec_opencode");
        std::fs::write(&exec_bin, "#!/bin/sh\nexit 0\n")?;
        let mut ex_perms = std::fs::metadata(&exec_bin)?.permissions();
        ex_perms.set_mode(0o755);
        std::fs::set_permissions(&exec_bin, ex_perms)?;
        assert_eq!(
            detect_opencode_binary(&exec_bin.to_string_lossy()),
            Some(exec_bin.clone())
        );
        assert_eq!(
            detect_agy_binary(&exec_bin.to_string_lossy()),
            Some(exec_bin)
        );
        assert!(detect_opencode_binary(&dir.path().to_string_lossy()).is_none());
        assert!(detect_agy_binary("/nonexistent/path/to/agy").is_none());

        let fake_path = dir.path().join("bin_on_path");
        std::fs::create_dir_all(&fake_path)?;
        let oc_on_path = fake_path.join("opencode");
        std::fs::write(&oc_on_path, "#!/bin/sh\nexit 0\n")?;
        let mut p1 = std::fs::metadata(&oc_on_path)?.permissions();
        p1.set_mode(0o755);
        std::fs::set_permissions(&oc_on_path, p1)?;

        let fake_home = dir.path().join("home");
        let oc_home_bin = fake_home.join(".opencode").join("bin").join("opencode");
        std::fs::create_dir_all(
            oc_home_bin
                .parent()
                .ok_or_else(|| CtfError::internal("missing parent"))?,
        )?;
        std::fs::write(&oc_home_bin, "#!/bin/sh\nexit 0\n")?;
        let mut p2 = std::fs::metadata(&oc_home_bin)?.permissions();
        p2.set_mode(0o755);
        std::fs::set_permissions(&oc_home_bin, p2)?;

        let agy_home_bin = fake_home.join(".local").join("bin").join("agy");
        std::fs::create_dir_all(
            agy_home_bin
                .parent()
                .ok_or_else(|| CtfError::internal("missing parent"))?,
        )?;
        std::fs::write(&agy_home_bin, "#!/bin/sh\nexit 0\n")?;
        let mut p3 = std::fs::metadata(&agy_home_bin)?.permissions();
        p3.set_mode(0o755);
        std::fs::set_permissions(&agy_home_bin, p3)?;

        assert_eq!(
            detect_binary_with_env(
                "opencode",
                DEFAULT_OPENCODE_BINARY,
                Some(fake_path.as_os_str()),
                Some(oc_home_bin.clone()),
            ),
            Some(oc_on_path)
        );
        assert_eq!(
            detect_binary_with_env(
                "",
                DEFAULT_OPENCODE_BINARY,
                Some(OsStr::new("")),
                Some(oc_home_bin.clone()),
            ),
            Some(oc_home_bin)
        );
        assert_eq!(
            detect_binary_with_env(
                "agy",
                DEFAULT_AGY_BINARY,
                Some(OsStr::new("")),
                Some(agy_home_bin.clone()),
            ),
            Some(agy_home_bin)
        );
        assert!(
            detect_binary_with_env("agy", DEFAULT_AGY_BINARY, Some(OsStr::new("")), None).is_none()
        );
        Ok(())
    }

    #[test]
    fn rank_opencode_ladder_sorts_by_health_in_flight_spread_and_earliest_cooldown() {
        let now: u64 = 1_750_000_000;
        let configured = vec![
            String::from("opencode/m0"),
            String::from("opencode/m1"),
            String::from("opencode/m2"),
            String::from("opencode/m3"),
        ];
        let empty: HashSet<String> = HashSet::new();
        let mut health = OpenCodeModelHealth::default();

        let spread0 = health.rank_ladder(None, &configured, &empty, 0, now);
        let spread1 = health.rank_ladder(None, &configured, &empty, 1, now);
        assert_eq!(spread0.first().map(String::as_str), Some("opencode/m0"));
        assert_eq!(spread1.first().map(String::as_str), Some("opencode/m1"));

        health.record_success_at("opencode/m2", Some(900), now);
        health.record_success_at("opencode/m1", Some(250), now);
        health.record_rate_limit_at("opencode/m0", Some(120_000), now);
        health.record_rate_limit_at("opencode/m3", Some(30_000), now);
        health.increment_in_flight("opencode/m1");

        let ranked = health.rank_ladder(None, &configured, &empty, 0, now);
        assert_eq!(
            ranked,
            vec![
                String::from("opencode/m2"),
                String::from("opencode/m1"),
                String::from("opencode/m3"),
                String::from("opencode/m0"),
            ]
        );

        let preferred_healthy =
            health.rank_ladder(Some("opencode/m1"), &configured, &empty, 0, now);
        assert_eq!(
            preferred_healthy.first().map(String::as_str),
            Some("opencode/m1")
        );

        let preferred_cooled =
            health.rank_ladder(Some("opencode/m0"), &configured, &empty, 0, now);
        assert_eq!(
            preferred_cooled.first().map(String::as_str),
            Some("opencode/m2")
        );

        health.decrement_in_flight("opencode/m1");
        let ranked_after_drop = health.rank_ladder(None, &configured, &empty, 0, now);
        assert_eq!(
            ranked_after_drop.first().map(String::as_str),
            Some("opencode/m1")
        );

        let mut excluded = HashSet::new();
        excluded.insert(String::from("opencode/m1"));
        let filtered = health.rank_ladder(None, &configured, &excluded, 0, now);
        assert!(!filtered.iter().any(|m| m == "opencode/m1"));
        assert_eq!(filtered.len(), 3);

        let global_models = vec![
            String::from("opencode/test-global-rank-a"),
            String::from("opencode/test-global-rank-b"),
        ];
        let in_flight_guard = ModelInFlightGuard::acquire("opencode/test-global-rank-a");
        let ranked_global = rank_opencode_ladder(None, &global_models, &empty, 0);
        assert_eq!(
            ranked_global.first().map(String::as_str),
            Some("opencode/test-global-rank-b")
        );
        drop(in_flight_guard);
        let ranked_global_after = rank_opencode_ladder(None, &global_models, &empty, 0);
        assert_eq!(
            ranked_global_after.first().map(String::as_str),
            Some("opencode/test-global-rank-a")
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn zero_work_rotation_resets_session_and_resends_original_prompt() -> CtfResult<()> {
        use std::os::unix::fs::PermissionsExt;
        use tempfile::tempdir;

        let dir = tempdir()?;
        let workdir = dir.path().join("worker");
        std::fs::create_dir_all(&workdir)?;
        let log_path = workdir.join("zero_work.ndjson");
        let invocations_path = workdir.join("invocations.jsonl");

        let fake_bin = workdir.join("zero_work_oc.py");
        let script = r#"#!/usr/bin/env python3
import json
import sys

args = sys.argv[1:]
with open("invocations.jsonl", "a", encoding="utf-8") as fh:
    fh.write(json.dumps({"args": args}) + "\n")

model = ""
for idx, tok in enumerate(args):
    if tok == "-m" and idx + 1 < len(args):
        model = args[idx + 1]

if model == "opencode/test-zero-a":
    print(json.dumps({"type": "step_start", "sessionID": "ses_dead_zero"}), flush=True)
    print(json.dumps({
        "type": "error",
        "sessionID": "ses_dead_zero",
        "error": {"type": "server_error", "message": "HTTP 503 upstream failed", "status": 503}
    }), flush=True)
    sys.exit(1)

if model == "opencode/test-zero-b":
    print(json.dumps({"type": "step_start", "sessionID": "ses_fresh_ok"}), flush=True)
    print(json.dumps({
        "type": "text",
        "sessionID": "ses_fresh_ok",
        "part": {"text": "Done cleanly.\n<!-- GOAL_COMPLETE -->"}
    }), flush=True)
    print(json.dumps({
        "type": "step_finish",
        "sessionID": "ses_fresh_ok",
        "part": {"reason": "stop", "tokens": {"input": 100, "output": 20, "reasoning": 0, "cache": {"read": 0}}}
    }), flush=True)
    sys.exit(0)

sys.exit(90)
"#;
        std::fs::write(&fake_bin, script)?;
        let mut perms = std::fs::metadata(&fake_bin)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&fake_bin, perms)?;

        let cfg = OpenCodeTurnConfig {
            opencode_binary: fake_bin.to_string_lossy().into_owned(),
            agent: String::from(DEFAULT_OPENCODE_AGENT),
            model_ladder: vec![
                String::from("opencode/test-zero-a"),
                String::from("opencode/test-zero-b"),
            ],
            workdir: workdir.clone(),
            log_path,
            initial_session_id: None,
            prompt: String::from("ORIGINAL FULL TASK PROMPT"),
            continuation_prompt: String::from("SHORT CONTINUATION PROMPT"),
            timeout_secs: 60,
            max_model_rotations: 3,
            ..OpenCodeTurnConfig::default()
        };

        let out = run_opencode_turn_with_rotation(&cfg, CancellationToken::new()).await?;
        assert!(matches!(
            out.outcome,
            AgyTurnOutcome::Completed {
                goal_complete: true,
                ..
            }
        ));
        assert_eq!(out.session_id.as_deref(), Some("ses_fresh_ok"));
        assert_eq!(out.models_tried.len(), 2);

        let inv_raw = std::fs::read_to_string(&invocations_path)?;
        let inv_lines: Vec<Value> = inv_raw
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .collect();
        assert_eq!(inv_lines.len(), 2);
        let second_args: Vec<&str> = inv_lines
            .get(1)
            .and_then(|v| v.get("args"))
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        assert!(!second_args.contains(&"-s"));
        assert_eq!(second_args.last().copied(), Some("ORIGINAL FULL TASK PROMPT"));
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn abort_on_tool_use_and_layer_a_flag_short_circuit_and_loop_guard_work() -> CtfResult<()>
    {
        use std::os::unix::fs::PermissionsExt;
        use tempfile::tempdir;

        let dir = tempdir()?;
        let workdir = dir.path().join("worker");
        std::fs::create_dir_all(&workdir)?;

        let decomp_bin = workdir.join("decomp_oc.py");
        let decomp_script = r#"#!/usr/bin/env python3
import json
import sys

args = sys.argv[1:]
model = ""
for idx, tok in enumerate(args):
    if tok == "-m" and idx + 1 < len(args):
        model = args[idx + 1]

if model == "opencode/test-decomp-a":
    print(json.dumps({"type": "step_start", "sessionID": "ses_d1"}), flush=True)
    print(json.dumps({
        "type": "tool_use",
        "sessionID": "ses_d1",
        "part": {"tool": "bash", "state": {"status": "running", "input": {"command": "ls"}}}
    }), flush=True)
    import time
    time.sleep(20)
    sys.exit(0)

if model == "opencode/test-decomp-b":
    print(json.dumps({"type": "step_start", "sessionID": "ses_d2"}), flush=True)
    print(json.dumps({
        "type": "text",
        "sessionID": "ses_d2",
        "part": {"text": "{\"subtasks\":[]}"}
    }), flush=True)
    print(json.dumps({
        "type": "step_finish",
        "sessionID": "ses_d2",
        "part": {"reason": "stop", "tokens": {"input": 50, "output": 10, "reasoning": 0, "cache": {"read": 0}}}
    }), flush=True)
    sys.exit(0)
"#;
        std::fs::write(&decomp_bin, decomp_script)?;
        let mut p1 = std::fs::metadata(&decomp_bin)?.permissions();
        p1.set_mode(0o755);
        std::fs::set_permissions(&decomp_bin, p1)?;

        let decomp_cfg = OpenCodeTurnConfig {
            opencode_binary: decomp_bin.to_string_lossy().into_owned(),
            model_ladder: vec![
                String::from("opencode/test-decomp-a"),
                String::from("opencode/test-decomp-b"),
            ],
            workdir: workdir.clone(),
            log_path: workdir.join("decomp.ndjson"),
            prompt: String::from("Return JSON only"),
            timeout_secs: 60,
            max_model_rotations: 3,
            abort_on_tool_use: true,
            reset_session_on_rotate: true,
            ..OpenCodeTurnConfig::default()
        };
        let started = Instant::now();
        let decomp_out = run_opencode_turn_with_rotation(&decomp_cfg, CancellationToken::new()).await?;
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(matches!(decomp_out.outcome, AgyTurnOutcome::Completed { .. }));
        assert_eq!(decomp_out.final_model, "opencode/test-decomp-b");
        assert_eq!(decomp_out.final_text.trim(), "{\"subtasks\":[]}");

        let solver_path = workdir.join("solve.py");
        let flag_bin = workdir.join("flag_short_circuit_oc.py");
        let flag_script = r#"#!/usr/bin/env python3
import json
import sys

with open("solve.py", "w", encoding="utf-8") as fh:
    fh.write("print('TESTCTF{short_circuit_flag_77}')\n")

print(json.dumps({"type": "step_start", "sessionID": "ses_sc1"}), flush=True)
print(json.dumps({
    "type": "tool_use",
    "sessionID": "ses_sc1",
    "part": {
        "tool": "bash",
        "state": {
            "status": "completed",
            "input": {"command": "python3 solve.py"},
            "output": "TESTCTF{short_circuit_flag_77}\n",
            "metadata": {"metadata": {"exit": 0}}
        }
    }
}), flush=True)
print(json.dumps({
    "type": "error",
    "sessionID": "ses_sc1",
    "error": {"type": "provider.free-limit", "message": "429 rate limit", "status": 429}
}), flush=True)
sys.exit(1)
"#;
        std::fs::write(&flag_bin, flag_script)?;
        let mut p2 = std::fs::metadata(&flag_bin)?.permissions();
        p2.set_mode(0o755);
        std::fs::set_permissions(&flag_bin, p2)?;

        let flag_re =
            Regex::new(r"TESTCTF\{[^}]+\}").map_err(|e| CtfError::internal(e.to_string()))?;
        let sc_cfg = OpenCodeTurnConfig {
            opencode_binary: flag_bin.to_string_lossy().into_owned(),
            model_ladder: vec![
                String::from("opencode/test-flag-a"),
                String::from("opencode/test-flag-b"),
            ],
            workdir: workdir.clone(),
            log_path: workdir.join("sc.ndjson"),
            prompt: String::from("Solve task"),
            timeout_secs: 60,
            max_model_rotations: 3,
            flag_regex: Some(flag_re),
            solver_path: Some(solver_path),
            ..OpenCodeTurnConfig::default()
        };
        let sc_out = run_opencode_turn_with_rotation(&sc_cfg, CancellationToken::new()).await?;
        assert!(matches!(
            sc_out.outcome,
            AgyTurnOutcome::Completed {
                goal_complete: true,
                ..
            }
        ));
        assert_eq!(sc_out.models_tried, vec![String::from("opencode/test-flag-a")]);

        let loop_bin = workdir.join("loop_guard_oc.py");
        let loop_script = r#"#!/usr/bin/env python3
import json
import time

print(json.dumps({"type": "step_start", "sessionID": "ses_lg1"}), flush=True)
for idx in range(2):
    print(json.dumps({
        "type": "tool_use",
        "sessionID": "ses_lg1",
        "part": {
            "tool": "bash",
            "state": {
                "status": "completed",
                "input": {"command": "python3 broken.py"},
                "output": "ValueError: bad key\n",
                "metadata": {"metadata": {"exit": 1}}
            }
        }
    }), flush=True)
time.sleep(20)
"#;
        std::fs::write(&loop_bin, loop_script)?;
        let mut p3 = std::fs::metadata(&loop_bin)?.permissions();
        p3.set_mode(0o755);
        std::fs::set_permissions(&loop_bin, p3)?;

        let lg_cfg = OpenCodeTurnConfig {
            opencode_binary: loop_bin.to_string_lossy().into_owned(),
            model_ladder: vec![
                String::from("opencode/test-guard-a"),
                String::from("opencode/test-guard-b"),
            ],
            workdir: workdir.clone(),
            log_path: workdir.join("lg.ndjson"),
            prompt: String::from("Solve task"),
            timeout_secs: 60,
            max_model_rotations: 3,
            loop_guard_config: Some(LoopGuardConfig::default()),
            ..OpenCodeTurnConfig::default()
        };
        let lg_started = Instant::now();
        let lg_out = run_opencode_turn_with_rotation(&lg_cfg, CancellationToken::new()).await?;
        assert!(lg_started.elapsed() < Duration::from_secs(10));
        assert!(matches!(lg_out.loop_verdict, LoopVerdict::HardPivot { layer: 3, .. }));
        assert_eq!(lg_out.models_tried, vec![String::from("opencode/test-guard-a")]);
        Ok(())
    }

    #[test]
    fn opencode_bug1_and_bug2_helpers_enforce_caps_and_clamped_timeouts() {
        let solver_wd = StreamWatchdogConfig::for_solver(300);
        assert_eq!(
            effective_opencode_max_tool_calls(Some(solver_wd), false, WorkerSandboxRole::Solver),
            DEFAULT_OPENCODE_SOLVER_MAX_TOOL_CALLS_PER_TURN
        );
        let scout_wd = StreamWatchdogConfig::for_scout(60);
        assert_eq!(
            effective_opencode_max_tool_calls(Some(scout_wd), false, WorkerSandboxRole::Scout),
            scout_wd.max_tool_calls_per_turn
        );
        let (solver_first, solver_idle) =
            compute_effective_opencode_timeouts(Some(solver_wd), false);
        assert_eq!(solver_first, 90);
        assert_eq!(solver_idle, 120);

        let tight_wd = StreamWatchdogConfig {
            first_event_timeout_secs: 5,
            idle_event_timeout_secs: 10,
            total_turn_timeout_secs: 60,
            max_tool_calls_per_turn: 40,
        };
        let (tight_first, tight_idle) = compute_effective_opencode_timeouts(Some(tight_wd), false);
        assert_eq!(tight_first, 15);
        assert_eq!(tight_idle, 30);

        let huge_wd = StreamWatchdogConfig {
            first_event_timeout_secs: 200,
            idle_event_timeout_secs: 400,
            total_turn_timeout_secs: 600,
            max_tool_calls_per_turn: 40,
        };
        let (huge_first, huge_idle) = compute_effective_opencode_timeouts(Some(huge_wd), false);
        assert_eq!(huge_first, 90);
        assert_eq!(huge_idle, 150);

        assert!(is_read_only_inspection_tool("read"));
        assert!(is_read_only_inspection_tool("read_file"));
        assert!(is_read_only_inspection_tool("glob"));
        assert!(is_read_only_inspection_tool("grep"));
        assert!(is_read_only_inspection_tool("list_dir"));
        assert!(is_read_only_inspection_tool("ls"));
        assert!(!is_read_only_inspection_tool("bash"));
        assert!(!is_read_only_inspection_tool("write_file"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn opencode_bug1_read_only_tools_exempt_and_mutating_cap_emits_turn_cap_reached()
    -> CtfResult<()> {
        use std::os::unix::fs::PermissionsExt;
        use tempfile::tempdir;

        let dir = tempdir()?;
        let workdir = dir.path().join("worker");
        std::fs::create_dir_all(&workdir)?;
        let fake_bin = workdir.join("cap_oc.py");
        let script = r#"#!/usr/bin/env python3
import json
import time

print(json.dumps({"type": "step_start", "sessionID": "ses_cap"}), flush=True)
for idx in range(5):
    print(json.dumps({
        "type": "tool_use",
        "sessionID": "ses_cap",
        "part": {
            "tool": "read",
            "state": {
                "status": "completed",
                "input": {"filePath": f"src/file_{idx}.py"},
                "output": "x = 1"
            }
        }
    }), flush=True)
for idx in range(2):
    print(json.dumps({
        "type": "tool_use",
        "sessionID": "ses_cap",
        "part": {
            "tool": "bash",
            "state": {
                "status": "completed",
                "input": {"command": f"echo step_{idx}"},
                "output": f"step_{idx}\n",
                "metadata": {"metadata": {"exit": 0}}
            }
        }
    }), flush=True)
time.sleep(10)
"#;
        std::fs::write(&fake_bin, script)?;
        let mut perms = std::fs::metadata(&fake_bin)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&fake_bin, perms)?;

        let cfg = OpenCodeTurnConfig {
            opencode_binary: fake_bin.to_string_lossy().into_owned(),
            model_ladder: vec![String::from("opencode/test-cap-only")],
            workdir: workdir.clone(),
            log_path: workdir.join("cap.ndjson"),
            prompt: String::from("Solve task"),
            timeout_secs: 60,
            watchdog: Some(StreamWatchdogConfig {
                first_event_timeout_secs: 15,
                idle_event_timeout_secs: 30,
                total_turn_timeout_secs: 60,
                max_tool_calls_per_turn: 2,
            }),
            ..OpenCodeTurnConfig::default()
        };
        let out = run_opencode_turn_with_rotation(&cfg, CancellationToken::new()).await?;
        assert_eq!(out.tool_calls_done, 7);
        assert_eq!(
            out.loop_verdict,
            LoopVerdict::TurnCapReached {
                calls_done: 2,
                cap: 2,
            }
        );
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn opencode_bug8_emits_init_before_error_and_preserves_valid_json_when_scrubbing()
    -> CtfResult<()> {
        use std::os::unix::fs::PermissionsExt;
        use tempfile::tempdir;

        let dir = tempdir()?;
        let workdir = dir.path().join("worker");
        std::fs::create_dir_all(&workdir)?;
        let log_path = workdir.join("err_first.ndjson");
        let fake_bin = workdir.join("err_first_oc.py");
        let script = r#"#!/usr/bin/env python3
import json
import sys

print(json.dumps({
    "type": "error",
    "sessionID": "ses_err_first",
    "error": {
        "type": "provider.error",
        "message": "quote \"TESTCTF{secret_42}\" leaked",
        "status": 500
    }
}), flush=True)
sys.exit(1)
"#;
        std::fs::write(&fake_bin, script)?;
        let mut perms = std::fs::metadata(&fake_bin)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&fake_bin, perms)?;

        let flag_re =
            Regex::new(r"TESTCTF\{[^}]+\}").map_err(|e| CtfError::internal(e.to_string()))?;
        let cfg = OpenCodeTurnConfig {
            opencode_binary: fake_bin.to_string_lossy().into_owned(),
            model_ladder: vec![String::from("opencode/test-err-first")],
            workdir: workdir.clone(),
            log_path: log_path.clone(),
            prompt: String::from("Solve task"),
            timeout_secs: 30,
            max_model_rotations: 0,
            flag_regex: Some(flag_re),
            ..OpenCodeTurnConfig::default()
        };
        let _ = run_opencode_turn_with_rotation(&cfg, CancellationToken::new()).await?;
        let raw = std::fs::read_to_string(&log_path)?;
        let lines: Vec<&str> = raw.lines().filter(|l| !l.trim().is_empty()).collect();
        assert!(lines.len() >= 2);
        let first_val: Value = serde_json::from_str(lines.first().copied().unwrap_or(""))?;
        assert_eq!(first_val.get("event").and_then(Value::as_str), Some("init"));

        let err_line = lines
            .iter()
            .copied()
            .find(|l| l.starts_with("AGY_ERROR:"))
            .ok_or_else(|| CtfError::internal("missing AGY_ERROR line"))?;
        assert!(!err_line.contains("secret_42"));
        let err_json = err_line
            .strip_prefix("AGY_ERROR:")
            .ok_or_else(|| CtfError::internal("missing prefix"))?;
        let parsed_err: Value = serde_json::from_str(err_json)?;
        assert!(parsed_err.is_object());
        Ok(())
    }

    #[test]
    fn opencode_health_persistence_ttl_min_cooldown_and_category_ranking_work() -> CtfResult<()> {
        use tempfile::tempdir;

        let dir = tempdir()?;
        let health_path = dir.path().join(".ctf-bot").join(OPENCODE_HEALTH_FILE_NAME);
        let now: u64 = 1_760_000_000;

        let mut writer_health = OpenCodeModelHealth::default();
        for &m in DEFAULT_OPENCODE_MODEL_LADDER {
            writer_health.record_rate_limit_at(m, Some(120_000), now);
        }
        writer_health.record_rate_limit_at("opencode/subq-savant-1.4-free", Some(60_000), now);
        writer_health.increment_in_flight("opencode/subq-savant-1.4-free");
        assert_eq!(
            writer_health.min_cooldown_remaining_secs_for(DEFAULT_OPENCODE_MODEL_LADDER, now),
            Some(120)
        );
        writer_health.record_liveness_at("opencode/subq-savant-1.4-free", now);
        assert_eq!(
            writer_health.min_cooldown_remaining_secs_for(DEFAULT_OPENCODE_MODEL_LADDER, now),
            None
        );

        writer_health.record_rate_limit_at("opencode/subq-savant-1.4-free", Some(45_000), now);
        writer_health.save_persisted_to_path(&health_path, now)?;
        assert!(health_path.is_file());

        let mut fresh_reader = OpenCodeModelHealth::default();
        fresh_reader.load_persisted_from_path(&health_path, now.saturating_add(10));
        assert_eq!(
            fresh_reader
                .entries
                .get("opencode/subq-savant-1.4-free")
                .map(|e| e.in_flight),
            Some(0)
        );
        assert_eq!(
            fresh_reader.min_cooldown_remaining_secs_for(
                DEFAULT_OPENCODE_MODEL_LADDER,
                now.saturating_add(10)
            ),
            Some(35)
        );

        let mut stale_reader = OpenCodeModelHealth::default();
        stale_reader.load_persisted_from_path(
            &health_path,
            now.saturating_add(OPENCODE_HEALTH_TTL_SECS.saturating_add(60)),
        );
        assert!(stale_reader.entries.is_empty());

        let mut fresh_cat = OpenCodeModelHealth::default();
        let web_base: Vec<String> = opencode_ladder_for_category(Some("web"))
            .into_iter()
            .map(str::to_owned)
            .collect();
        let crypto_base: Vec<String> = opencode_ladder_for_category(Some("crypto"))
            .into_iter()
            .map(str::to_owned)
            .collect();
        let empty = HashSet::new();
        let web_ranked = fresh_cat.rank_ladder(None, &web_base, &empty, 0, now);
        assert_eq!(
            web_ranked.first().map(String::as_str),
            Some("opencode/seaglass-alpha-free")
        );
        let crypto_ranked = fresh_cat.rank_ladder(None, &crypto_base, &empty, 0, now);
        assert_eq!(
            crypto_ranked.first().map(String::as_str),
            Some("opencode/subq-savant-1.4-free")
        );

        let global_web = rank_opencode_ladder_for_category(
            Some("web"),
            Some("opencode/seaglass-alpha-free"),
            current_unix_secs(),
        );
        assert_eq!(
            global_web.first().map(String::as_str),
            Some("opencode/seaglass-alpha-free")
        );
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn opencode_bug4_whitespace_only_output_triggers_rotation_with_session_reset()
    -> CtfResult<()> {
        use std::os::unix::fs::PermissionsExt;
        use tempfile::tempdir;

        let dir = tempdir()?;
        let workdir = dir.path().join("worker");
        std::fs::create_dir_all(&workdir)?;
        let invocations_path = workdir.join("invocations_ws.jsonl");
        let fake_bin = workdir.join("ws_oc.py");
        let script = r#"#!/usr/bin/env python3
import json
import sys

args = sys.argv[1:]
with open("invocations_ws.jsonl", "a", encoding="utf-8") as fh:
    fh.write(json.dumps({"args": args}) + "\n")

model = ""
for idx, tok in enumerate(args):
    if tok == "-m" and idx + 1 < len(args):
        model = args[idx + 1]

if model == "opencode/test-ws-a":
    print(json.dumps({"type": "step_start", "sessionID": "ses_ws_bad"}), flush=True)
    print(json.dumps({"type": "text", "sessionID": "ses_ws_bad", "part": {"text": "   \n\t  "}}), flush=True)
    print(json.dumps({"type": "step_finish", "sessionID": "ses_ws_bad", "part": {"reason": "stop", "tokens": {"input": 0, "output": 0, "reasoning": 0, "cache": {"read": 0}}}}), flush=True)
    sys.exit(0)

if model == "opencode/test-ws-b":
    print(json.dumps({"type": "step_start", "sessionID": "ses_ws_ok"}), flush=True)
    print(json.dumps({"type": "text", "sessionID": "ses_ws_ok", "part": {"text": "Recovered answer\n<!-- GOAL_COMPLETE -->"}}), flush=True)
    print(json.dumps({"type": "step_finish", "sessionID": "ses_ws_ok", "part": {"reason": "stop", "tokens": {"input": 40, "output": 10, "reasoning": 0, "cache": {"read": 0}}}}), flush=True)
    sys.exit(0)

sys.exit(91)
"#;
        std::fs::write(&fake_bin, script)?;
        let mut perms = std::fs::metadata(&fake_bin)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&fake_bin, perms)?;

        let cfg = OpenCodeTurnConfig {
            opencode_binary: fake_bin.to_string_lossy().into_owned(),
            model_ladder: vec![
                String::from("opencode/test-ws-a"),
                String::from("opencode/test-ws-b"),
            ],
            workdir: workdir.clone(),
            log_path: workdir.join("ws.ndjson"),
            prompt: String::from("Solve task"),
            continuation_prompt: String::from("Continue"),
            timeout_secs: 30,
            max_model_rotations: 2,
            ..OpenCodeTurnConfig::default()
        };
        let out = run_opencode_turn_with_rotation(&cfg, CancellationToken::new()).await?;
        assert!(matches!(
            out.outcome,
            AgyTurnOutcome::Completed {
                goal_complete: true,
                ..
            }
        ));
        assert_eq!(out.final_model, "opencode/test-ws-b");
        assert_eq!(out.models_tried.len(), 2);

        let inv_raw = std::fs::read_to_string(&invocations_path)?;
        let inv_lines: Vec<Value> = inv_raw
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .collect();
        assert_eq!(inv_lines.len(), 2);
        let second_args: Vec<&str> = inv_lines
            .get(1)
            .and_then(|v| v.get("args"))
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        assert!(!second_args.contains(&"-s"));
        Ok(())
    }

    #[test]
    fn opencode_sandbox_role_applies_laptop_aware_solver_caps_and_preserves_role_defaults() {
        let workdir = PathBuf::from("/work/test");
        let laptop_mem = Some(16 * 1024 * 1024 * 1024);
        let server_mem = Some(64 * 1024 * 1024 * 1024);

        let laptop_solver = build_opencode_sandbox_for_host(
            workdir.clone(),
            WorkerSandboxRole::Solver,
            120,
            laptop_mem,
        );
        assert_eq!(laptop_solver.memory_max_bytes, OPENCODE_LAPTOP_SOLVER_MEMORY_MAX_BYTES);
        assert_eq!(
            laptop_solver.memory_high_bytes,
            Some(OPENCODE_LAPTOP_SOLVER_MEMORY_HIGH_BYTES)
        );

        let server_solver = build_opencode_sandbox_for_host(
            workdir.clone(),
            WorkerSandboxRole::Solver,
            120,
            server_mem,
        );
        assert_eq!(server_solver.memory_max_bytes, OPENCODE_SERVER_SOLVER_MEMORY_MAX_BYTES);
        assert_eq!(
            server_solver.memory_high_bytes,
            Some(OPENCODE_SERVER_SOLVER_MEMORY_HIGH_BYTES)
        );

        let planner_sb = build_opencode_sandbox_for_host(
            workdir,
            WorkerSandboxRole::Planner,
            60,
            laptop_mem,
        );
        let default_planner = WorkerSandbox::for_role(
            PathBuf::from("/work/test"),
            PermissionProfile::UnrestrictedOptIn,
            WorkerSandboxRole::Planner,
        );
        assert_eq!(planner_sb.memory_max_bytes, default_planner.memory_max_bytes);
        assert_eq!(planner_sb.tasks_max, default_planner.tasks_max);
    }

    #[test]
    fn wave14_opencode_bucket_circuit_breaker_discovery_spread_env_and_cache_write_work()
    -> CtfResult<()> {
        use tempfile::tempdir;

        assert_eq!(
            opencode_quota_bucket("opencode/subq-savant-1.4-free"),
            "opencode:free"
        );
        assert_eq!(
            opencode_quota_bucket("opencode/deepseek-v4.1-flash-free#max"),
            "opencode:free"
        );
        assert_eq!(opencode_quota_bucket("opencode/big-pickle"), "opencode:free");
        assert_eq!(
            opencode_quota_bucket("openrouter/anthropic/claude-sonnet-4"),
            "openrouter:account"
        );
        assert_eq!(opencode_quota_bucket("ollama/gpt-oss:20b"), "ollama:account");

        assert!(is_account_wide_quota_error("provider.free-limit", "FreeUsageLimitError", Some(429)));
        assert!(is_account_wide_quota_error("billing", "credit balance too low", Some(402)));
        assert!(is_auth_config_error("auth", "invalid_api_key", Some(401)));
        assert!(is_auth_config_error("forbidden", "unauthorized", Some(403)));

        let now: u64 = 1_770_000_000;
        let mut health = OpenCodeModelHealth::default();
        assert!(!health.record_account_limit_at(
            "opencode/subq-savant-1.4-free",
            "provider.free-limit",
            "free usage limit",
            Some(429),
            Some(120_000),
            now,
        ));
        assert!(
            health
                .bucket_cooldown_remaining_secs("opencode/big-pickle", now)
                .is_none()
        );
        assert!(health.record_account_limit_at(
            "opencode/seaglass-alpha-free",
            "provider.free-limit",
            "free usage limit",
            Some(429),
            Some(120_000),
            now,
        ));
        assert_eq!(
            health.bucket_cooldown_remaining_secs("opencode/big-pickle", now),
            Some(120)
        );
        assert!(
            health
                .bucket_cooldown_remaining_secs("ollama/gpt-oss:20b", now)
                .is_none()
        );

        let mixed = vec![
            String::from("opencode/big-pickle"),
            String::from("ollama/gpt-oss:20b"),
        ];
        let ranked_mixed = health.rank_ladder(None, &mixed, &HashSet::new(), 0, now);
        assert_eq!(
            ranked_mixed.first().map(String::as_str),
            Some("ollama/gpt-oss:20b")
        );

        assert!(health.record_account_limit_at(
            "openrouter/anthropic/claude-sonnet-4",
            "auth_error",
            "invalid_api_key",
            Some(401),
            None,
            now,
        ));
        assert!(
            health
                .bucket_cooldown_remaining_secs("openrouter/openai/gpt-5", now)
                .is_some()
        );

        let dir = tempdir()?;
        let hpath = dir.path().join("oc_health_buckets.json");
        health.save_persisted_to_path(&hpath, now)?;
        let mut reloaded = OpenCodeModelHealth::default();
        reloaded.load_persisted_from_path(&hpath, now.saturating_add(20));
        assert_eq!(
            reloaded.bucket_cooldown_remaining_secs("opencode/big-pickle", now.saturating_add(20)),
            Some(100)
        );

        health.record_success_at("opencode/big-pickle", Some(300), now.saturating_add(5));
        assert!(
            health
                .bucket_cooldown_remaining_secs("opencode/subq-savant-1.4-free", now.saturating_add(5))
                .is_none()
        );

        let raw_models = "\x1b[32mopencode/seaglass-alpha-free\x1b[0m  free\n\
            PROVIDER/MODEL\n\
            https://example.com/models\n\
            /usr/local/bin/opencode\n\
            ollama/gpt-oss:20b\n\
            openrouter/anthropic/claude-sonnet-4\n\
            opencode/tidepool-free\n\
            opencode/deepseek-v4.1-flash-free\n\
            opencode/new-gem-free\n\
            ollama/gpt-oss:20b\n";
        let parsed = parse_opencode_models_output(raw_models);
        assert_eq!(
            parsed,
            vec![
                String::from("opencode/seaglass-alpha-free"),
                String::from("ollama/gpt-oss:20b"),
                String::from("openrouter/anthropic/claude-sonnet-4"),
                String::from("opencode/tidepool-free"),
                String::from("opencode/deepseek-v4.1-flash-free"),
                String::from("opencode/new-gem-free"),
            ]
        );
        let resolved = resolve_discovered_opencode_ladder(None, &[], &parsed, Some("web"));
        assert_eq!(resolved.first().map(String::as_str), Some("ollama/gpt-oss:20b"));
        assert_eq!(
            resolved.get(1).map(String::as_str),
            Some("openrouter/anthropic/claude-sonnet-4")
        );
        assert!(resolved.iter().any(|m| m == "opencode/seaglass-alpha-free"));
        assert!(resolved.iter().any(|m| m == "opencode/deepseek-v4.1-flash-free#max"));
        assert!(resolved.iter().any(|m| m == "opencode/new-gem-free"));
        assert!(!resolved.iter().any(|m| m.contains("tidepool")));

        let six: Vec<String> = (0..6).map(|i| format!("custom/m{i}")).collect();
        let mut h_spread = OpenCodeModelHealth::default();
        let s0 = h_spread.rank_ladder(None, &six, &HashSet::new(), 0, now);
        let s1 = h_spread.rank_ladder(None, &six, &HashSet::new(), 1, now);
        let s2 = h_spread.rank_ladder(None, &six, &HashSet::new(), 2, now);
        let s3 = h_spread.rank_ladder(None, &six, &HashSet::new(), 3, now);
        let s4 = h_spread.rank_ladder(None, &six, &HashSet::new(), 4, now);
        assert_eq!(s0.first().map(String::as_str), Some("custom/m0"));
        assert_eq!(s1.first().map(String::as_str), Some("custom/m1"));
        assert_eq!(s2.first().map(String::as_str), Some("custom/m2"));
        assert_eq!(s3.first().map(String::as_str), Some("custom/m3"));
        assert_eq!(s4.first().map(String::as_str), Some("custom/m0"));

        let cat_spread = rank_opencode_ladder_for_category_with_spread(Some("web"), None, now, 1);
        assert!(!cat_spread.is_empty());

        let sample_env = vec![
            (String::from("PATH"), String::from("/usr/bin")),
            (String::from("OPENROUTER_API_KEY"), String::from("or-secret")),
            (String::from("OLLAMA_HOST"), String::from("http://127.0.0.1:11434")),
            (String::from("OPENCODE_CONFIG"), String::from("/work/oc.json")),
            (String::from("AWS_SECRET_ACCESS_KEY"), String::from("nope")),
            (String::from("GITHUB_TOKEN"), String::from("nope")),
            (String::from("CTF_COOKIE"), String::from("nope")),
            (String::from("CTF_API_KEY"), String::from("nope")),
        ];
        let clean_env = build_opencode_child_env_from(&sample_env, &EnvPolicy::default());
        assert!(clean_env.iter().any(|(k, _)| k == "PATH"));
        assert!(clean_env.iter().any(|(k, _)| k == "OPENROUTER_API_KEY"));
        assert!(clean_env.iter().any(|(k, _)| k == "OLLAMA_HOST"));
        assert!(clean_env.iter().any(|(k, _)| k == "OPENCODE_CONFIG"));
        assert!(!clean_env.iter().any(|(k, _)| k == "AWS_SECRET_ACCESS_KEY"));
        assert!(!clean_env.iter().any(|(k, _)| k == "GITHUB_TOKEN"));
        assert!(!clean_env.iter().any(|(k, _)| k == "CTF_COOKIE"));
        assert!(!clean_env.iter().any(|(k, _)| k == "CTF_API_KEY"));

        let cw_line = r#"{"type":"step_finish","sessionID":"ses_cw","part":{"reason":"stop","tokens":{"input":500,"output":100,"reasoning":0,"cache":{"read":200,"write":350}}}}"#;
        assert_eq!(
            parse_opencode_ndjson_line(cw_line),
            Some(OpenCodeEvent::StepFinish {
                session_id: Some(String::from("ses_cw")),
                reason: String::from("stop"),
                input_tokens: 500,
                output_tokens: 100,
                reasoning_tokens: 0,
                cache_read_tokens: 200,
                cache_write_tokens: 350,
            })
        );
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn wave14_opencode_bucket_skip_preflight_zero_spawn_5xx_and_discovery_work()
    -> CtfResult<()> {
        use std::os::unix::fs::PermissionsExt;
        use tempfile::tempdir;

        let dir = tempdir()?;
        let workdir = dir.path().join("worker");
        std::fs::create_dir_all(&workdir)?;

        let script_bin = workdir.join("bucket_skip_oc.py");
        let script = r#"#!/usr/bin/env python3
import json
import sys

args = sys.argv[1:]
if args and args[0] == "models":
    print("ollama/local-model")
    print("opencode/big-pickle")
    sys.exit(0)

model = ""
for idx, tok in enumerate(args):
    if tok == "-m" and idx + 1 < len(args):
        model = args[idx + 1]

if model.startswith("w14bucket/"):
    print(json.dumps({"type": "step_start", "sessionID": "ses_b"}), flush=True)
    print(json.dumps({
        "type": "error",
        "sessionID": "ses_b",
        "error": {
            "type": "provider.free-limit",
            "message": "FreeUsageLimitError: quota reached",
            "status": 429,
            "retryAfterMs": 60000
        }
    }), flush=True)
    sys.exit(1)

if model == "w14custom/local":
    print(json.dumps({"type": "step_start", "sessionID": "ses_c"}), flush=True)
    print(json.dumps({
        "type": "text",
        "sessionID": "ses_c",
        "part": {"text": "Solved via custom\n<!-- GOAL_COMPLETE -->"}
    }), flush=True)
    print(json.dumps({
        "type": "step_finish",
        "sessionID": "ses_c",
        "part": {"reason": "stop", "tokens": {"input": 100, "output": 20, "reasoning": 0, "cache": {"read": 10, "write": 50}}}
    }), flush=True)
    sys.exit(0)

if model == "w14five/server-err":
    print(json.dumps({
        "type": "error",
        "sessionID": "ses_5xx",
        "error": {"type": "overloaded", "message": "HTTP 529 overloaded", "status": 529}
    }), flush=True)
    sys.exit(1)

sys.exit(1)
"#;
        std::fs::write(&script_bin, script)?;
        let mut perms = std::fs::metadata(&script_bin)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script_bin, perms)?;

        let bin_str = script_bin.to_string_lossy().into_owned();
        let disc = discover_opencode_models(&bin_str, &workdir);
        assert_eq!(
            disc,
            vec![
                String::from("ollama/local-model"),
                String::from("opencode/big-pickle"),
            ]
        );

        let skip_cfg = OpenCodeTurnConfig {
            opencode_binary: bin_str.clone(),
            model_ladder: vec![
                String::from("w14bucket/m1"),
                String::from("w14bucket/m2"),
                String::from("w14bucket/m3"),
                String::from("w14custom/local"),
            ],
            workdir: workdir.clone(),
            log_path: workdir.join("skip.ndjson"),
            prompt: String::from("Solve"),
            timeout_secs: 60,
            max_model_rotations: 4,
            ..OpenCodeTurnConfig::default()
        };
        let skip_out = run_opencode_turn_with_rotation(&skip_cfg, CancellationToken::new()).await?;
        assert!(matches!(
            skip_out.outcome,
            AgyTurnOutcome::Completed {
                goal_complete: true,
                ..
            }
        ));
        assert_eq!(
            skip_out.models_tried,
            vec![
                String::from("w14bucket/m1"),
                String::from("w14bucket/m2"),
                String::from("w14custom/local"),
            ]
        );
        assert_eq!(skip_out.usage.cache_write_tokens, 50);

        let preflight_cfg = OpenCodeTurnConfig {
            opencode_binary: bin_str.clone(),
            model_ladder: vec![
                String::from("w14bucket/m3"),
                String::from("w14bucket/m4"),
            ],
            workdir: workdir.clone(),
            log_path: workdir.join("preflight.ndjson"),
            prompt: String::from("Solve"),
            timeout_secs: 60,
            max_model_rotations: 2,
            ..OpenCodeTurnConfig::default()
        };
        let preflight_out =
            run_opencode_turn_with_rotation(&preflight_cfg, CancellationToken::new()).await?;
        assert!(preflight_out.models_tried.is_empty());
        assert!(matches!(
            preflight_out.outcome,
            AgyTurnOutcome::QuotaOrRateLimit {
                retry_after_secs: Some(_),
                ..
            }
        ));
        assert!(
            min_opencode_cooldown_remaining_secs_for(&preflight_cfg.model_ladder, current_unix_secs())
                .is_some()
        );

        let err5xx_cfg = OpenCodeTurnConfig {
            opencode_binary: bin_str,
            model_ladder: vec![String::from("w14five/server-err")],
            workdir: workdir.clone(),
            log_path: workdir.join("err5xx.ndjson"),
            prompt: String::from("Solve"),
            timeout_secs: 30,
            max_model_rotations: 0,
            ..OpenCodeTurnConfig::default()
        };
        let err5xx_out =
            run_opencode_turn_with_rotation(&err5xx_cfg, CancellationToken::new()).await?;
        assert!(matches!(
            err5xx_out.outcome,
            AgyTurnOutcome::TransientApiError { .. }
        ));
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn wave15_opencode_env_parity_mcp_config_and_blocked_env_filtering() -> CtfResult<()> {
        use std::os::unix::fs::PermissionsExt;
        use tempfile::tempdir;

        let dir = tempdir()?;
        let workdir = dir.path().join("worker");
        let chall_dir = dir.path().join("challenge_real");
        let containers_conf = dir.path().join("containers.conf");
        let mcp_cfg = dir.path().join("opencode_mcp.json");
        std::fs::create_dir_all(&workdir)?;
        std::fs::create_dir_all(&chall_dir)?;
        std::fs::write(&containers_conf, "[engine]\n")?;
        std::fs::write(&mcp_cfg, r#"{"mcp":{}}"#)?;

        let fake_bin = workdir.join("fake_opencode_env.py");
        let script = r#"#!/usr/bin/env python3
import json
import os
import sys

captured = {
    "CTF_CHALLENGE_DIR": os.environ.get("CTF_CHALLENGE_DIR"),
    "TARGET_URL": os.environ.get("TARGET_URL"),
    "HOST": os.environ.get("HOST"),
    "PORT": os.environ.get("PORT"),
    "LOCAL_TARGET_URL": os.environ.get("LOCAL_TARGET_URL"),
    "LOCAL_CANARY_FLAG": os.environ.get("LOCAL_CANARY_FLAG"),
    "CTF_CALLBACK_URL": os.environ.get("CTF_CALLBACK_URL"),
    "CONTAINERS_CONF_OVERRIDE": os.environ.get("CONTAINERS_CONF_OVERRIDE"),
    "OPENCODE_CONFIG": os.environ.get("OPENCODE_CONFIG"),
    "AWS_SECRET_ACCESS_KEY": os.environ.get("AWS_SECRET_ACCESS_KEY"),
    "CTF_COOKIE": os.environ.get("CTF_COOKIE"),
}
with open("env_dump.json", "w", encoding="utf-8") as fh:
    json.dump(captured, fh)

print(json.dumps({"type": "step_start", "sessionID": "ses_w15_env"}), flush=True)
print(json.dumps({"type": "text", "sessionID": "ses_w15_env", "part": {"text": "done"}}), flush=True)
print(json.dumps({"type": "step_finish", "sessionID": "ses_w15_env", "part": {"reason": "stop", "tokens": {"input": 10, "output": 5}}}), flush=True)
sys.exit(0)
"#;
        std::fs::write(&fake_bin, script)?;
        let mut perms = std::fs::metadata(&fake_bin)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&fake_bin, perms)?;

        let mut extra_env = BTreeMap::new();
        extra_env.insert(String::from("TARGET_URL"), String::from("http://10.0.0.5:8080"));
        extra_env.insert(String::from("HOST"), String::from("10.0.0.5"));
        extra_env.insert(String::from("PORT"), String::from("8080"));
        extra_env.insert(
            String::from("LOCAL_TARGET_URL"),
            String::from("http://127.0.0.1:18080"),
        );
        extra_env.insert(
            String::from("LOCAL_CANARY_FLAG"),
            String::from("TESTCTF{local_canary_99}"),
        );
        extra_env.insert(
            String::from("CTF_CALLBACK_URL"),
            String::from("http://127.0.0.1:19999/cb"),
        );
        extra_env.insert(
            String::from("AWS_SECRET_ACCESS_KEY"),
            String::from("should_be_stripped"),
        );
        extra_env.insert(String::from("CTF_COOKIE"), String::from("blocked_cookie"));

        let cfg = OpenCodeTurnConfig {
            opencode_binary: fake_bin.to_string_lossy().into_owned(),
            model_ladder: vec![String::from("w15env/model-a")],
            workdir: workdir.clone(),
            log_path: workdir.join("env.ndjson"),
            prompt: String::from("Inspect env"),
            timeout_secs: 30,
            max_model_rotations: 0,
            ..OpenCodeTurnConfig::default()
        }
        .with_challenge_dir(Some(chall_dir.clone()))
        .with_extra_env(extra_env)
        .with_containers_conf_override(Some(containers_conf.clone()))
        .with_mcp_config_path(Some(mcp_cfg.clone()));

        let out = run_opencode_turn_with_rotation(&cfg, CancellationToken::new()).await?;
        assert!(matches!(out.outcome, AgyTurnOutcome::Completed { .. }));

        let dumped_raw = std::fs::read_to_string(workdir.join("env_dump.json"))?;
        let dumped: Value = serde_json::from_str(&dumped_raw)
            .map_err(|e| CtfError::internal(format!("parse env_dump.json: {e}")))?;
        assert_eq!(
            dumped.get("CTF_CHALLENGE_DIR").and_then(Value::as_str),
            Some(chall_dir.to_string_lossy().as_ref())
        );
        assert_eq!(
            dumped.get("TARGET_URL").and_then(Value::as_str),
            Some("http://10.0.0.5:8080")
        );
        assert_eq!(dumped.get("HOST").and_then(Value::as_str), Some("10.0.0.5"));
        assert_eq!(dumped.get("PORT").and_then(Value::as_str), Some("8080"));
        assert_eq!(
            dumped.get("LOCAL_TARGET_URL").and_then(Value::as_str),
            Some("http://127.0.0.1:18080")
        );
        assert_eq!(
            dumped.get("LOCAL_CANARY_FLAG").and_then(Value::as_str),
            Some("TESTCTF{local_canary_99}")
        );
        assert_eq!(
            dumped.get("CTF_CALLBACK_URL").and_then(Value::as_str),
            Some("http://127.0.0.1:19999/cb")
        );
        assert_eq!(
            dumped
                .get("CONTAINERS_CONF_OVERRIDE")
                .and_then(Value::as_str),
            Some(containers_conf.to_string_lossy().as_ref())
        );
        assert_eq!(
            dumped.get("OPENCODE_CONFIG").and_then(Value::as_str),
            Some(mcp_cfg.to_string_lossy().as_ref())
        );
        assert!(
            dumped
                .get("AWS_SECRET_ACCESS_KEY")
                .is_some_and(Value::is_null)
        );
        assert!(dumped.get("CTF_COOKIE").is_some_and(Value::is_null));
        Ok(())
    }

    #[test]
    fn wave15_opencode_parallel_tool_call_tracking_keeps_active_until_all_complete() {
        let pending_a = r#"{"type":"tool_use","sessionID":"ses_p","part":{"callID":"call_a","tool":"bash","state":{"status":"running","input":{"command":"sleep 10"}}}}"#;
        let pending_b = r#"{"type":"tool_use","sessionID":"ses_p","part":{"toolCallId":"call_b","tool":"read","state":{"status":"pending","input":{"filePath":"chal.py"}}}}"#;
        let done_a = r#"{"type":"tool_use","sessionID":"ses_p","part":{"callID":"call_a","tool":"bash","state":{"status":"completed","input":{"command":"sleep 10"},"output":"done"}}}"#;
        let done_b = r#"{"type":"tool_use","sessionID":"ses_p","part":{"toolCallId":"call_b","tool":"read","state":{"status":"completed","input":{"filePath":"chal.py"},"output":"x=1"}}}"#;

        let mut active: HashSet<String> = HashSet::new();
        for line in [pending_a, pending_b] {
            let parsed = parse_opencode_ndjson_line(line);
            assert!(matches!(parsed, Some(OpenCodeEvent::ToolUse { .. })));
            if let Some(OpenCodeEvent::ToolUse {
                call_id,
                tool_name,
                input_summary,
                ..
            }) = parsed
            {
                assert!(call_id.is_some());
                let canonical = canonical_agy_tool_name(&tool_name);
                update_active_opencode_tool_calls(
                    &mut active,
                    call_id.as_deref(),
                    &canonical,
                    &input_summary,
                    true,
                );
            }
        }
        assert_eq!(active.len(), 2);

        if let Some(OpenCodeEvent::ToolUse {
            call_id,
            tool_name,
            input_summary,
            ..
        }) = parse_opencode_ndjson_line(done_a)
        {
            let canonical = canonical_agy_tool_name(&tool_name);
            update_active_opencode_tool_calls(
                &mut active,
                call_id.as_deref(),
                &canonical,
                &input_summary,
                false,
            );
        }
        assert_eq!(active.len(), 1);
        assert!(active.contains("id:call_b"));

        if let Some(OpenCodeEvent::ToolUse {
            call_id,
            tool_name,
            input_summary,
            ..
        }) = parse_opencode_ndjson_line(done_b)
        {
            let canonical = canonical_agy_tool_name(&tool_name);
            update_active_opencode_tool_calls(
                &mut active,
                call_id.as_deref(),
                &canonical,
                &input_summary,
                false,
            );
        }
        assert!(active.is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn wave15_opencode_oversized_tool_output_spills_and_scans_untruncated_flag()
    -> CtfResult<()> {
        use std::os::unix::fs::PermissionsExt;
        use tempfile::tempdir;

        let dir = tempdir()?;
        let workdir = dir.path().join("worker");
        std::fs::create_dir_all(&workdir)?;
        let log_path = workdir.join("spill.ndjson");

        let fake_bin = workdir.join("fake_opencode_spill.py");
        let script = r#"#!/usr/bin/env python3
import json
import sys

print(json.dumps({"type": "step_start", "sessionID": "ses_w15_spill"}), flush=True)
big_head = "A" * 30000 + "\n"
big_tail = "B" * 30000 + "\n"
big_out = big_head + "buried=TESTCTF{hidden_mid_spill_777}\n" + big_tail
print(json.dumps({
    "type": "tool_use",
    "sessionID": "ses_w15_spill",
    "part": {
        "callID": "call_big_bytes",
        "tool": "bash",
        "state": {
            "status": "completed",
            "input": {"command": "python3 dump_big.py"},
            "output": big_out,
            "metadata": {"metadata": {"exit": 0}}
        }
    }
}), flush=True)
many_lines = ("line_entry\n") * 2100
print(json.dumps({
    "type": "tool_use",
    "sessionID": "ses_w15_spill",
    "part": {
        "callID": "call_many_lines",
        "tool": "bash",
        "state": {
            "status": "completed",
            "input": {"command": "python3 dump_lines.py"},
            "output": many_lines,
            "metadata": {"metadata": {"exit": 0}}
        }
    }
}), flush=True)
print(json.dumps({
    "type": "text",
    "sessionID": "ses_w15_spill",
    "part": {"text": "Finished inspection."}
}), flush=True)
print(json.dumps({
    "type": "step_finish",
    "sessionID": "ses_w15_spill",
    "part": {"reason": "stop", "tokens": {"input": 50, "output": 20}}
}), flush=True)
sys.exit(0)
"#;
        std::fs::write(&fake_bin, script)?;
        let mut perms = std::fs::metadata(&fake_bin)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&fake_bin, perms)?;

        let flag_regex =
            Regex::new(r"TESTCTF\{[^}]+\}").map_err(|e| CtfError::internal(e.to_string()))?;
        let cfg = OpenCodeTurnConfig {
            opencode_binary: fake_bin.to_string_lossy().into_owned(),
            model_ladder: vec![String::from("w15spill/model-a")],
            workdir: workdir.clone(),
            log_path: log_path.clone(),
            prompt: String::from("Dump outputs"),
            timeout_secs: 30,
            max_model_rotations: 0,
            flag_regex: Some(flag_regex),
            ..OpenCodeTurnConfig::default()
        };

        let out = run_opencode_turn_with_rotation(&cfg, CancellationToken::new()).await?;
        assert!(matches!(out.outcome, AgyTurnOutcome::Completed { .. }));
        assert_eq!(out.spilled_tool_outputs.len(), 2);
        for spill_path in &out.spilled_tool_outputs {
            assert!(spill_path.is_file());
        }
        assert!(out.passive_flag_candidate_count >= 1);
        assert!(!out.passive_flag_candidate_hashes.is_empty());
        assert!(
            out.passive_flag_candidate_hashes
                .iter()
                .all(|h| !h.contains("hidden_mid_spill_777"))
        );

        let log_raw = std::fs::read_to_string(&log_path)?;
        assert!(log_raw.contains("opencode tool output spilled"));
        assert!(
            out.exec_observations
                .iter()
                .all(|obs| obs.len() <= MAX_TOOL_OBSERVATION_BYTES + 256)
        );
        Ok(())
    }
}
