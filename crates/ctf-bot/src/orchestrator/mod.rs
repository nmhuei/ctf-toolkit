mod breaker;
pub mod flag_audit;
mod local_env;
mod runner;
mod scout;
mod slot;
mod slot_live;
mod slot_outcome;
mod slot_verify;
mod stage_coord;
mod status;
mod types;
mod verification;

#[cfg(test)]
mod tests;

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use ctf_core::binary_cache::{
    BinaryAnalysisCacheEntry, BinarySymbolEntry, normalize_blake3_hex,
};
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::{
    BinaryFormat, BinaryTriage, Challenge, ChallengeId, ContainerInfo, ContainerStatus, RelroLevel,
};
use ctf_core::sanitize::scrub_sensitive_text;
use ctf_solver::prompt::QuotaCircuitBreaker;
use ctf_solver::scheduler::{ChallengeKey, PriorityScheduler};
use ctf_solver::verifier::{VerifierGate, compile_flag_search_regex};
use ctf_storage::analysis_cache::AnalysisCacheStore;
use ctf_storage::atomic::{MODE_DIR_PRIVATE, MODE_PRIVATE, ensure_dir_mode};
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::binary_cache_harvest::harvest_tool_output_attributed;
use crate::bus::{BotMessageBus, BusMessageKind, TechniqueState};
use crate::models::{BotConfig, BotWorkspaceLayout, PlannerMode, WorkerPaths, resolve_model_alias};
use crate::pipeline::{
    inject_stage0_into_pre_analysis, persist_stage0_artifacts, run_stage0_pipeline,
};
use crate::planner::{
    SafeRephraseTier, TaskPlanner, format_binary_cache_markdown,
    partition_hypotheses_for_category,
};
use crate::strategy::{CategoryStrategyRegistry, PreAnalysisInput};
use crate::stream::{AgyUsage, ToolOutputEntry};

use breaker::{
    FinalizeChallengeInput, PlannerStageInput, finalize_challenge_outcome, take_recon_usage,
};
use local_env::{LocalEnvLease, LocalEnvStartOptions};
use scout::{
    SurplusReconParams, append_bus_blocking, drain_race_tasks, shutdown_recon_join_set,
};
use stage_coord::StageCoordinator;
use status::{LiveStatusWriter, append_scrubbed_live_log, record_outcome_into_snapshot};
use types::{SlotOutcome, SlotRunContext};

pub use breaker::{
    LiveQuotaMonitor, PacerReservation, QuotaFailureClass, SlidingWindowRatePacer,
    classify_quota_failure, parse_agy_usage_output,
};
pub use runner::{
    ACP_RAM_HARD_PCT, ACP_RAM_RESUME_PCT, ACP_RAM_SOFT_PCT, AgyBotRunner,
    DEFAULT_PSI_AVG10_THRESHOLD, DEFAULT_PSI_FULL_AVG10_THRESHOLD, DEFAULT_RAM_HARD_PCT,
    DEFAULT_RAM_RESUME_PCT, DEFAULT_RAM_SOFT_PCT, HostMemorySample, HostRamGovernor,
    RamDispatchDecision, compute_ram_pair_ceiling, compute_ram_pair_ceiling_for_mode,
    compute_ram_pair_ceiling_for_mode_with_total, detect_available_memory_bytes,
    parse_proc_meminfo_available_bytes, parse_proc_meminfo_sample, parse_proc_pressure_memory,
    parse_proc_pressure_memory_avg10, sample_host_memory,
};
pub use status::{BotStateSnapshot, RunLease, scrub_flags_from_log_line};
pub use types::{
    BotRunnerBackend, BoxFuture, CategoryTelemetrySummary, ChallengeBotOutcome, ChallengeBotState,
    ChallengeTelemetry, ChallengeWorkItem, LiveQuotaSnapshot, PairStatusSnapshot, PoolQuotaStatus,
    ScoutTurnRequest, ScoutTurnResult, SlotTelemetry, SolverTurnRequest, SolverTurnResult,
    StageProgressSnapshot, WorkerStatusSnapshot,
};
pub use verification::{
    TARGET_ENDPOINT_HASH_ENV_KEY, TargetEndpointIdentity, compute_target_endpoint_identity,
    default_verifier_gate, extract_allowed_wrapper_prefixes, extract_target_env,
    extract_target_endpoint_identity, has_authoritative_live_target, is_loopback_target_host,
    is_remote_non_loopback_env, load_manual_target_file_specs,
};

pub(super) const OUTER_SHUTDOWN_GRACE_MS: u64 = 5_000;
pub(super) const RACE_SHUTDOWN_GRACE_MS: u64 = 1_500;
pub(super) const SLOT_SHUTDOWN_GRACE_MS: u64 = 600;
pub(super) const POST_ABORT_DRAIN_MS: u64 = 250;
pub(super) const BUS_POLL_INTERVAL_MS: u64 = 200;
pub(super) const STATUS_HEARTBEAT_SECS: u64 = 3;
const RAM_THROTTLE_POLL_SECS: u64 = 3;
pub(super) const MIN_TURN_REMAINING_SECS: u64 = 5;
pub(super) const MAX_COOLDOWN_REQUEUES: u32 = 3;
pub(super) const MAX_TRANSIENT_SWITCHES_IN_ATTEMPT: u32 = 3;
pub(super) const MAX_TIMEOUT_RETRIES_PER_SLOT: u32 = 3;
pub(super) const MAX_THINKING_ONLY_TURNS: u32 = 3;
pub(super) const PHASE1_PAIRED_SCOUT_CAP_SECS: u64 = 90;
pub(super) const PHASE1_REUSE_ELAPSED_MAX_SECS: u64 = 25;
pub(super) const PHASE1_REUSE_GRACE_SECS: u64 = 10;
pub(super) const DOMINANCE_MIN_WARMUP_SECS: u64 = 90;
pub(super) const DOMINANCE_SCORE_DELTA: u32 = 55;
pub(super) const BREAKER_FAILURE_THRESHOLD: u32 = 2;
pub(super) const BREAKER_BASE_BACKOFF_SECS: u64 = 15;
pub(super) const BREAKER_MAX_BACKOFF_SECS: u64 = 300;
pub(super) const MAX_LIVE_SUBMIT_REJECTIONS: u32 = 2;
pub(super) const MAX_WALL_CAP_EXTENSIONS: u32 = 2;
pub(super) const WALL_CAP_EXTENSION_TRIGGER_REMAINING_SECS: u64 = 90;
const MAX_HARVEST_NDJSON_BYTES: u64 = 4 * 1024 * 1024;
const MAX_HARVEST_OUTPUTS: usize = 96;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionedInstance {
    pub connection_info: String,
    pub endpoint_url: Option<String>,
    pub renew_interval_secs: Option<u64>,
}

pub trait RemoteInstanceHook: Send + Sync {
    fn prepare_instance<'a>(
        &'a self,
        item: &'a ChallengeWorkItem,
        cancel: &'a CancellationToken,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = CtfResult<Option<ProvisionedInstance>>> + Send + 'a>,
    >;

    fn renew_instance<'a>(
        &'a self,
        challenge_id: &'a ChallengeId,
        cancel: &'a CancellationToken,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = CtfResult<()>> + Send + 'a>>;

    fn release_instance<'a>(
        &'a self,
        challenge_id: &'a ChallengeId,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiveSubmitVerdict {
    Accepted,
    AlreadySolved,
    RejectedIncorrect { detail: String },
    Deferred { reason: String },
}

pub trait ImmediateSubmitHook: Send + Sync {
    fn submit_verified_flag<'a>(
        &'a self,
        item: &'a ChallengeWorkItem,
        raw_flag: &'a str,
        cancel: &'a CancellationToken,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = LiveSubmitVerdict> + Send + 'a>>;
}

#[derive(Default)]
pub(super) struct LiveSubmitState {
    rejections: AtomicU32,
    rejected_digests: StdMutex<HashSet<String>>,
}

impl LiveSubmitState {
    pub(super) fn rejection_count(&self) -> u32 {
        self.rejections.load(Ordering::SeqCst)
    }

    pub(super) fn is_rejected_digest(&self, digest: &str) -> bool {
        let guard = status::lock_unpoisoned(&self.rejected_digests);
        guard.contains(digest)
    }

    pub(super) fn record_rejection(&self, digest: &str) -> u32 {
        {
            let mut guard = status::lock_unpoisoned(&self.rejected_digests);
            guard.insert(digest.to_owned());
        }
        self.rejections
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1)
    }
}

pub(super) struct WallExtensionGrant {
    pub(super) new_deadline: tokio::time::Instant,
    pub(super) bonus_secs: u64,
    pub(super) extensions_used: u32,
    pub(super) effective_cap_secs: u64,
}

struct WallDeadlineTrackerInner {
    started_at: tokio::time::Instant,
    effective_deadline: tokio::time::Instant,
    base_cap_secs: u64,
    extended_secs: u64,
    extensions_used: u32,
    last_extended_verified_stages: usize,
}

pub(super) struct WallDeadlineTracker {
    inner: StdMutex<WallDeadlineTrackerInner>,
}

impl WallDeadlineTracker {
    pub(super) fn new(
        started_at: tokio::time::Instant,
        initial_deadline: tokio::time::Instant,
        base_cap_secs: u64,
    ) -> Self {
        Self {
            inner: StdMutex::new(WallDeadlineTrackerInner {
                started_at,
                effective_deadline: initial_deadline,
                base_cap_secs: base_cap_secs.max(1),
                extended_secs: 0,
                extensions_used: 0,
                last_extended_verified_stages: 0,
            }),
        }
    }

    pub(super) fn current_deadline(&self) -> tokio::time::Instant {
        status::lock_unpoisoned(&self.inner).effective_deadline
    }

    pub(super) fn effective_cap_secs(&self) -> u64 {
        let guard = status::lock_unpoisoned(&self.inner);
        guard.base_cap_secs.saturating_add(guard.extended_secs)
    }

    pub(super) fn try_extend_for_stage_progress(
        &self,
        now: tokio::time::Instant,
        stages_verified: usize,
        stages_total: usize,
    ) -> Option<WallExtensionGrant> {
        if stages_verified == 0 || stages_verified >= stages_total {
            return None;
        }
        let mut guard = status::lock_unpoisoned(&self.inner);
        if guard.extensions_used >= MAX_WALL_CAP_EXTENSIONS {
            return None;
        }
        if stages_verified <= guard.last_extended_verified_stages {
            return None;
        }
        let remaining = guard.effective_deadline.saturating_duration_since(now);
        if remaining >= Duration::from_secs(WALL_CAP_EXTENSION_TRIGGER_REMAINING_SECS) {
            return None;
        }
        let max_total_secs = guard.base_cap_secs.saturating_mul(2);
        let max_deadline = guard.started_at + Duration::from_secs(max_total_secs);
        let raw_bonus = (guard.base_cap_secs / 2).max(1);
        let remaining_cap_secs = max_total_secs
            .saturating_sub(guard.base_cap_secs.saturating_add(guard.extended_secs));
        let bonus_secs = raw_bonus.min(remaining_cap_secs);
        if bonus_secs == 0 {
            return None;
        }
        let proposed = guard.effective_deadline + Duration::from_secs(bonus_secs);
        guard.effective_deadline = proposed.min(max_deadline);
        guard.extended_secs = guard.extended_secs.saturating_add(bonus_secs);
        guard.extensions_used = guard.extensions_used.saturating_add(1);
        guard.last_extended_verified_stages = stages_verified;
        Some(WallExtensionGrant {
            new_deadline: guard.effective_deadline,
            bonus_secs,
            extensions_used: guard.extensions_used,
            effective_cap_secs: guard.base_cap_secs.saturating_add(guard.extended_secs),
        })
    }
}

struct RenewCancelGuard {
    token: Option<CancellationToken>,
}

impl Drop for RenewCancelGuard {
    fn drop(&mut self) {
        if let Some(tok) = self.token.take() {
            tok.cancel();
        }
    }
}

fn challenge_has_dynamic_instance_hint(challenge: &Challenge) -> bool {
    if challenge.container.is_some() {
        return true;
    }
    let Some(raw) = challenge.raw_json.as_deref() else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<Value>(raw) else {
        return false;
    };
    if let Some(chall_type) = val.get("type").and_then(Value::as_str) {
        let low = chall_type.trim().to_ascii_lowercase();
        if matches!(
            low.as_str(),
            "dynamic_iac" | "dynamic_docker" | "whale" | "container" | "docker"
        ) {
            return true;
        }
    }
    if let Some(td) = val
        .get("type_data")
        .and_then(|v| serde_json::to_string(v).ok())
    {
        let low = td.to_ascii_lowercase();
        if low.contains("ctfd-chall-manager")
            || low.contains("ctfd_chall_manager")
            || low.contains("chall_manager")
            || low.contains("chall-manager")
            || low.contains("ctfd-whale")
            || low.contains("whale")
        {
            return true;
        }
    }
    false
}

fn extract_http_urls_from_connection_info(raw: &str) -> Vec<String> {
    let mut urls = Vec::new();
    for tok in raw.split_whitespace() {
        let clean = tok.trim_matches(|c: char| {
            matches!(
                c,
                ',' | ';' | '(' | ')' | '"' | '\'' | '<' | '>' | '`' | '[' | ']'
            )
        });
        let low = clean.to_ascii_lowercase();
        if (low.starts_with("http://") || low.starts_with("https://"))
            && clean.len() > 8
            && !urls.iter().any(|existing| existing == clean)
        {
            urls.push(clean.to_owned());
        }
    }
    urls
}

pub(super) fn resolve_binary_triage_path(challenge_dir: &Path, raw_path: &str) -> Option<PathBuf> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return None;
    }
    let direct = Path::new(trimmed);
    if direct.is_absolute() && direct.is_file() {
        return Some(direct.to_path_buf());
    }
    let rel = trimmed.trim_start_matches("./");
    [
        challenge_dir.join(rel),
        challenge_dir.join("challenge").join(rel),
        challenge_dir.join("chall").join(rel),
    ]
    .into_iter()
    .find(|candidate| candidate.is_file())
}

fn sniff_is_native_binary(path: &Path) -> bool {
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 4];
    let n = file.read(&mut magic).unwrap_or(0);
    if n < 2 {
        return false;
    }
    let sample = magic.get(..n).unwrap_or(&[]);
    sample.starts_with(b"\x7fELF")
        || sample.starts_with(b"\x00asm")
        || sample.starts_with(b"MZ")
        || sample.starts_with(&[0xcf, 0xfa, 0xed, 0xfe])
        || sample.starts_with(&[0xfe, 0xed, 0xfa, 0xcf])
}

fn binary_basename(raw_path: &str) -> String {
    Path::new(raw_path)
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(raw_path.trim())
        .to_owned()
}

pub(super) fn collect_challenge_binary_hashes(item: &ChallengeWorkItem) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();

    if let Some(ref triage) = item.triage {
        let mut ordered: Vec<&BinaryTriage> = Vec::with_capacity(triage.binaries.len());
        for bin in &triage.binaries {
            if bin.role.as_deref().is_some_and(|r| {
                r.eq_ignore_ascii_case("executable") || r.eq_ignore_ascii_case("target")
            }) {
                ordered.push(bin);
            }
        }
        for bin in &triage.binaries {
            if !bin.role.as_deref().is_some_and(|r| {
                r.eq_ignore_ascii_case("executable") || r.eq_ignore_ascii_case("target")
            }) {
                ordered.push(bin);
            }
        }
        for bin in ordered {
            if matches!(bin.format, BinaryFormat::Archive) {
                continue;
            }
            let hash_opt = bin
                .blake3
                .as_deref()
                .and_then(normalize_blake3_hex)
                .or_else(|| {
                    resolve_binary_triage_path(&item.challenge_dir, &bin.path)
                        .and_then(|p| AnalysisCacheStore::hash_file_blake3(&p).ok())
                });
            if let Some(hash) = hash_opt
                && seen.insert(hash.clone())
            {
                out.push((hash, binary_basename(&bin.path)));
            }
        }
    }

    if out.is_empty() {
        for rel in item.literal_files.iter().take(16) {
            let Some(full) = resolve_binary_triage_path(&item.challenge_dir, rel) else {
                continue;
            };
            if !sniff_is_native_binary(&full) {
                continue;
            }
            if let Ok(hash) = AnalysisCacheStore::hash_file_blake3(&full)
                && seen.insert(hash.clone())
            {
                out.push((hash, binary_basename(rel)));
            }
        }
    }

    out
}

fn parse_triage_symbol_entry(raw: &str, kind: &str) -> Option<BinarySymbolEntry> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("GLIBC_")
        || trimmed.starts_with("_ITM_")
        || trimmed == "__gmon_start__"
    {
        return None;
    }
    if let Some((name, addr)) = trimmed
        .split_once('@')
        .or_else(|| trimmed.split_once('='))
        .or_else(|| trimmed.split_once(':'))
    {
        let n = name.trim();
        let a = addr.trim();
        if n.starts_with("GLIBC_") || n.starts_with("_ITM_") {
            return None;
        }
        if !n.is_empty() {
            return Some(BinarySymbolEntry {
                name: n.to_owned(),
                address: a.to_owned(),
                kind: kind.to_owned(),
            });
        }
    }
    Some(BinarySymbolEntry {
        name: trimmed.to_owned(),
        address: String::new(),
        kind: kind.to_owned(),
    })
}

fn build_cache_entry_from_triage(
    blake3: &str,
    bin: &BinaryTriage,
) -> BinaryAnalysisCacheEntry {
    let mut entry = BinaryAnalysisCacheEntry::new(blake3, binary_basename(&bin.path));
    entry.format = match bin.format {
        BinaryFormat::Elf => Some(String::from("ELF")),
        BinaryFormat::Pe => Some(String::from("PE")),
        BinaryFormat::MachO => Some(String::from("Mach-O")),
        BinaryFormat::Wasm => Some(String::from("WASM")),
        BinaryFormat::Archive | BinaryFormat::Unknown => None,
    };
    let arch_trimmed = bin.arch.trim();
    if !arch_trimmed.is_empty() {
        let arch_label = if bin.bits > 0 && !bin.endian.trim().is_empty() {
            format!("{arch_trimmed}-{}-{}", bin.bits, bin.endian.trim())
        } else if bin.bits > 0 {
            format!("{arch_trimmed}-{}", bin.bits)
        } else {
            arch_trimmed.to_owned()
        };
        entry.arch = Some(arch_label);
    }
    if let Some(ep) = bin.entry_point {
        entry.entry_point = Some(format!("0x{ep:x}"));
    }
    if let Some(ref mit) = bin.mitigations {
        if let Some(nx) = mit.nx {
            entry
                .protections
                .insert(String::from("nx"), String::from(if nx { "yes" } else { "no" }));
        }
        if let Some(pie) = mit.pie {
            entry
                .protections
                .insert(String::from("pie"), String::from(if pie { "yes" } else { "no" }));
        }
        if let Some(canary) = mit.canary {
            entry.protections.insert(
                String::from("canary"),
                String::from(if canary { "yes" } else { "no" }),
            );
        }
        if let Some(stripped) = mit.stripped {
            entry.protections.insert(
                String::from("stripped"),
                String::from(if stripped { "yes" } else { "no" }),
            );
        }
        let relro_label = match mit.relro {
            RelroLevel::Full => Some("full"),
            RelroLevel::Partial => Some("partial"),
            RelroLevel::None => Some("none"),
            RelroLevel::Unknown => None,
        };
        if let Some(rl) = relro_label {
            entry
                .protections
                .insert(String::from("relro"), rl.to_owned());
        }
        let mut libc_parts: Vec<String> = Vec::new();
        if let Some(ref g) = mit.glibc_hint
            && !g.trim().is_empty()
        {
            libc_parts.push(format!("glibc={}", g.trim()));
        }
        if let Some(ref interp) = mit.interpreter
            && !interp.trim().is_empty()
        {
            libc_parts.push(format!("interp={}", interp.trim()));
        }
        if !bin.libc_offsets.is_empty() {
            libc_parts.push(format!("offsets={}", bin.libc_offsets.join(", ")));
        }
        if !libc_parts.is_empty() {
            entry.libc_info = Some(libc_parts.join(" | "));
        }
    }
    if let Some(fortify) = bin.fortify {
        entry.protections.insert(
            String::from("fortify"),
            String::from(if fortify { "yes" } else { "no" }),
        );
    }
    if bin.rwx_segments {
        entry
            .protections
            .insert(String::from("rwx"), String::from("yes"));
    }
    if bin.statically_linked {
        entry
            .protections
            .insert(String::from("static"), String::from("yes"));
    }
    for sym in &bin.user_symbols {
        if let Some(parsed) = parse_triage_symbol_entry(sym, "func") {
            entry.symbols.push(parsed);
        }
    }
    for sym in &bin.exports {
        if let Some(parsed) = parse_triage_symbol_entry(sym, "export") {
            entry.symbols.push(parsed);
        }
    }
    entry.interesting_strings = bin.interesting_strings.clone();
    if bin.seccomp_bpf_detected {
        entry
            .seccomp_rules
            .push(String::from("seccomp-bpf detected in binary triage"));
    }
    if let Some(ref lang) = bin.language
        && !lang.trim().is_empty()
    {
        entry.notes.push(format!("language={}", lang.trim()));
    }
    if !bin.needed_libs.is_empty() {
        entry
            .notes
            .push(format!("needed_libs={}", bin.needed_libs.join(", ")));
    }
    if !bin.detected_crates.is_empty() {
        entry
            .notes
            .push(format!("detected_crates={}", bin.detected_crates.join(", ")));
    }
    if !bin.embedded_tables.is_empty() {
        entry
            .notes
            .push(format!("embedded_tables={}", bin.embedded_tables.join(", ")));
    }
    entry.sources.push(String::from("triage"));
    entry
}

pub(super) fn seed_binary_analysis_cache(workspace_root: &Path, item: &ChallengeWorkItem) -> usize {
    let Some(ref triage) = item.triage else {
        return 0;
    };
    if triage.binaries.is_empty() {
        return 0;
    }
    let store = AnalysisCacheStore::for_workspace(workspace_root);
    let mut seeded = 0usize;
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for bin in &triage.binaries {
        if matches!(bin.format, BinaryFormat::Archive) {
            continue;
        }
        let hash_opt = bin
            .blake3
            .as_deref()
            .and_then(normalize_blake3_hex)
            .or_else(|| {
                resolve_binary_triage_path(&item.challenge_dir, &bin.path)
                    .and_then(|p| AnalysisCacheStore::hash_file_blake3(&p).ok())
            });
        let Some(hash) = hash_opt else {
            continue;
        };
        if !seen.insert(hash.clone()) {
            continue;
        }
        let entry = build_cache_entry_from_triage(&hash, bin);
        if store.put_merge(&entry).is_ok() {
            seeded = seeded.saturating_add(1);
        }
    }
    seeded
}

pub(super) fn load_binary_cache_entries_for_hashes(
    workspace_root: &Path,
    hashes: &[(String, String)],
) -> Vec<BinaryAnalysisCacheEntry> {
    if hashes.is_empty() {
        return Vec::new();
    }
    let store = AnalysisCacheStore::for_workspace(workspace_root);
    let mut out = Vec::with_capacity(hashes.len());
    for (hash, _) in hashes {
        if let Ok(Some(entry)) = store.get(hash) {
            out.push(entry);
        }
    }
    out
}

pub(super) fn load_challenge_binary_cache_entries(
    workspace_root: &Path,
    item: &ChallengeWorkItem,
) -> Vec<BinaryAnalysisCacheEntry> {
    let hashes = collect_challenge_binary_hashes(item);
    load_binary_cache_entries_for_hashes(workspace_root, &hashes)
}

fn cache_entry_richness(entry: &BinaryAnalysisCacheEntry) -> usize {
    entry
        .symbols
        .len()
        .saturating_add(entry.gadgets.len())
        .saturating_add(entry.seccomp_rules.len())
        .saturating_add(entry.protections.len())
        .saturating_add(entry.notes.len())
}

fn read_ndjson_tail_lossy(stream_path: &Path, max_tail_bytes: u64) -> Option<String> {
    let mut file = File::open(stream_path).ok()?;
    let file_len = file.metadata().ok()?.len();
    if file_len == 0 {
        return None;
    }
    let start_offset = file_len.saturating_sub(max_tail_bytes);
    if start_offset > 0 {
        file.seek(SeekFrom::Start(start_offset)).ok()?;
    }
    let to_read =
        usize::try_from(file_len.saturating_sub(start_offset).min(max_tail_bytes)).unwrap_or(0);
    let mut buf = Vec::with_capacity(to_read);
    file.take(max_tail_bytes).read_to_end(&mut buf).ok()?;
    let slice = if start_offset > 0 {
        let nl_pos = buf.iter().position(|&b| b == b'\n')?;
        buf.get(nl_pos.saturating_add(1)..)?
    } else {
        buf.as_slice()
    };
    if slice.is_empty() {
        return None;
    }
    Some(String::from_utf8_lossy(slice).into_owned())
}

fn extract_ndjson_tool_entry(val: &Value, seq: u64) -> Option<ToolOutputEntry> {
    if let Some(su) = val.get("step_update")
        && let Some(ti) = su.get("tool_info")
        && let Some(output) = ti.get("output").and_then(Value::as_str)
        && !output.trim().is_empty()
    {
        let tool_name = su
            .get("tool_name")
            .or_else(|| ti.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("run_command")
            .to_owned();
        let command = ti
            .get("parameters")
            .and_then(|p| {
                p.get("CommandLine")
                    .or_else(|| p.get("command"))
                    .or_else(|| p.get("cmd"))
                    .and_then(Value::as_str)
            })
            .map(str::to_owned);
        let exit_code = ti
            .get("exit_code")
            .and_then(Value::as_i64)
            .and_then(|n| i32::try_from(n).ok());
        let failed = ti.get("error").is_some_and(|v| !v.is_null())
            || exit_code.is_some_and(|c| c != 0);
        return Some(ToolOutputEntry {
            seq,
            tool_name,
            is_echo_only: false,
            command,
            exit_code,
            failed,
            output: output.to_owned(),
        });
    }
    if let Some(part) = val.get("part")
        && let Some(state) = part.get("state")
        && let Some(output) = state.get("output").and_then(Value::as_str)
        && !output.trim().is_empty()
    {
        let tool_name = part
            .get("tool")
            .and_then(Value::as_str)
            .unwrap_or("bash")
            .to_owned();
        let command = state
            .get("input")
            .and_then(|inp| {
                inp.get("command")
                    .or_else(|| inp.get("CommandLine"))
                    .or_else(|| inp.get("cmd"))
                    .and_then(Value::as_str)
            })
            .map(str::to_owned);
        let exit_code = state
            .get("metadata")
            .and_then(|m| {
                m.get("metadata")
                    .and_then(|inner| inner.get("exit"))
                    .or_else(|| m.get("exit"))
                    .and_then(Value::as_i64)
            })
            .and_then(|n| i32::try_from(n).ok());
        let status_err = state
            .get("status")
            .and_then(Value::as_str)
            .is_some_and(|s| s.eq_ignore_ascii_case("error"));
        let failed = status_err || exit_code.is_some_and(|c| c != 0);
        return Some(ToolOutputEntry {
            seq,
            tool_name,
            is_echo_only: false,
            command,
            exit_code,
            failed,
            output: output.to_owned(),
        });
    }
    if let Some(ti) = val.get("tool_info")
        && let Some(output) = ti.get("output").and_then(Value::as_str)
        && !output.trim().is_empty()
    {
        let tool_name = ti
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("run_command")
            .to_owned();
        let command = ti
            .get("parameters")
            .and_then(|p| {
                p.get("CommandLine")
                    .or_else(|| p.get("command"))
                    .or_else(|| p.get("cmd"))
                    .and_then(Value::as_str)
            })
            .map(str::to_owned);
        let exit_code = ti
            .get("exit_code")
            .and_then(Value::as_i64)
            .and_then(|n| i32::try_from(n).ok());
        let failed = ti.get("error").is_some_and(|v| !v.is_null())
            || exit_code.is_some_and(|c| c != 0);
        return Some(ToolOutputEntry {
            seq,
            tool_name,
            is_echo_only: false,
            command,
            exit_code,
            failed,
            output: output.to_owned(),
        });
    }
    None
}

pub(super) fn collect_tool_output_entries_from_ndjson(stream_path: &Path) -> Vec<ToolOutputEntry> {
    let Some(raw) = read_ndjson_tail_lossy(stream_path, MAX_HARVEST_NDJSON_BYTES) else {
        return Vec::new();
    };
    let mut entries: VecDeque<ToolOutputEntry> = VecDeque::with_capacity(MAX_HARVEST_OUTPUTS);
    let mut seq: u64 = 0;
    for line in raw.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let next_seq = seq.saturating_add(1);
        if let Some(entry) = extract_ndjson_tool_entry(&val, next_seq) {
            seq = next_seq;
            if entries.len() >= MAX_HARVEST_OUTPUTS {
                let _ = entries.pop_front();
            }
            entries.push_back(entry);
        }
    }
    Vec::from(entries)
}

pub(super) fn collect_attributed_tool_outputs_from_ndjson(
    stream_path: &Path,
) -> Vec<(Option<String>, String)> {
    collect_tool_output_entries_from_ndjson(stream_path)
        .into_iter()
        .map(|entry| (entry.command, entry.output))
        .collect()
}

pub(super) fn collect_shell_outputs_from_ndjson(stream_path: &Path) -> Vec<String> {
    collect_attributed_tool_outputs_from_ndjson(stream_path)
        .into_iter()
        .map(|(_, output)| output)
        .collect()
}

pub(super) fn harvest_and_merge_binary_cache_attributed(
    workspace_root: &Path,
    candidate_binaries: &[(String, String)],
    attributed_outputs: &[(Option<String>, String)],
) -> usize {
    if attributed_outputs.is_empty() || candidate_binaries.is_empty() {
        return 0;
    }
    let store = AnalysisCacheStore::for_workspace(workspace_root);
    let mut merged_hashes: HashSet<String> = HashSet::new();
    for (command, output) in attributed_outputs {
        if let Some((hash, entry)) =
            harvest_tool_output_attributed(command.as_deref(), output, candidate_binaries)
            && store.put_merge(&entry).is_ok()
        {
            merged_hashes.insert(hash);
        }
    }
    merged_hashes.len()
}

pub(super) fn harvest_ndjson_into_binary_cache(
    workspace_root: &Path,
    stream_path: &Path,
    candidate_binaries: &[(String, String)],
    extra_outputs: &[&str],
) -> usize {
    let mut attributed = collect_attributed_tool_outputs_from_ndjson(stream_path);
    for text in extra_outputs {
        let trimmed = text.trim();
        if !trimmed.is_empty() {
            attributed.push((None, trimmed.to_owned()));
        }
    }
    harvest_and_merge_binary_cache_attributed(workspace_root, candidate_binaries, &attributed)
}

pub(super) fn harvest_and_merge_binary_cache(
    workspace_root: &Path,
    item: &ChallengeWorkItem,
    outputs: &[String],
) -> usize {
    if outputs.is_empty() {
        return 0;
    }
    let targets = collect_challenge_binary_hashes(item);
    if targets.is_empty() {
        return 0;
    }
    let attributed: Vec<(Option<String>, String)> =
        outputs.iter().map(|out| (None, out.clone())).collect();
    harvest_and_merge_binary_cache_attributed(workspace_root, &targets, &attributed)
}

pub(super) struct WorkerFileLock {
    _file: File,
}

impl WorkerFileLock {
    pub(super) fn try_acquire(lock_path: &Path) -> CtfResult<Self> {
        if let Some(parent) = lock_path.parent() {
            ensure_dir_mode(parent, MODE_DIR_PRIVATE)?;
        }
        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(MODE_PRIVATE);
        }
        let file = opts.open(lock_path).map_err(|e| {
            CtfError::io(format!("opening worker lock {}", lock_path.display()), e)
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            #[allow(unsafe_code)]
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EWOULDBLOCK)
                    || err.raw_os_error() == Some(libc::EAGAIN)
                {
                    return Err(CtfError::io(
                        format!(
                            "worker lock busy (another orchestrator holds {}); retry later",
                            lock_path.display()
                        ),
                        err,
                    ));
                }
                return Err(CtfError::io(
                    format!("acquiring worker lock {}", lock_path.display()),
                    err,
                ));
            }
        }
        Ok(Self { _file: file })
    }
}

pub struct AgyBotOrchestrator<B: BotRunnerBackend> {
    pub(super) layout: BotWorkspaceLayout,
    pub(super) config: BotConfig,
    pub(super) planner: TaskPlanner,
    pub(super) backend: Arc<B>,
    pub(super) verifier: VerifierGate,
    pub(super) breakers: Arc<StdMutex<HashMap<String, QuotaCircuitBreaker>>>,
    pub(super) quota_monitor: Arc<LiveQuotaMonitor>,
    pub(super) rate_pacer: Arc<SlidingWindowRatePacer>,
    pub(super) instance_hook: Option<Arc<dyn RemoteInstanceHook>>,
    pub(super) submit_hook: Option<Arc<dyn ImmediateSubmitHook>>,
    pub(super) live_submit_state: Arc<LiveSubmitState>,
    pub(super) wall_deadline_tracker: Option<Arc<WallDeadlineTracker>>,
}

impl<B: BotRunnerBackend + 'static> AgyBotOrchestrator<B> {
    pub fn new(
        layout: BotWorkspaceLayout,
        config: BotConfig,
        planner: TaskPlanner,
        backend: Arc<B>,
        verifier: VerifierGate,
    ) -> Self {
        let quota_monitor = Arc::new(LiveQuotaMonitor::new(
            config.budgets.quota_low_threshold_pct,
            config.budgets.quota_cache_ttl_secs,
        ));
        let rate_pacer = Arc::new(SlidingWindowRatePacer::new(
            config.budgets.pacer_tpm_limit,
            config.budgets.pacer_rpm_limit,
            config.budgets.pacer_safety_margin_bps,
        ));
        Self {
            layout,
            config,
            planner,
            backend,
            verifier,
            breakers: Arc::new(StdMutex::new(HashMap::new())),
            quota_monitor,
            rate_pacer,
            instance_hook: None,
            submit_hook: None,
            live_submit_state: Arc::new(LiveSubmitState::default()),
            wall_deadline_tracker: None,
        }
    }

    pub fn with_instance_hook(mut self, hook: Arc<dyn RemoteInstanceHook>) -> Self {
        self.instance_hook = Some(hook);
        self
    }

    pub fn with_submit_hook(mut self, hook: Arc<dyn ImmediateSubmitHook>) -> Self {
        self.submit_hook = Some(hook);
        self
    }

    pub fn layout(&self) -> &BotWorkspaceLayout {
        &self.layout
    }

    pub fn config(&self) -> &BotConfig {
        &self.config
    }

    pub async fn run_all(
        &self,
        items: Vec<ChallengeWorkItem>,
        cancel: CancellationToken,
    ) -> CtfResult<BotStateSnapshot> {
        self.layout.ensure_base_dirs()?;
        let started_at = Utc::now().timestamp();
        let mut snapshot = BotStateSnapshot {
            started_at_unix: started_at,
            updated_at_unix: started_at,
            ..BotStateSnapshot::default()
        };

        let host_total_bytes = sample_host_memory().map(|s| s.total_bytes);
        let ram_pair_ceiling = compute_ram_pair_ceiling_for_mode_with_total(
            &self.config.budgets,
            self.config.launch_mode,
            detect_available_memory_bytes(),
            host_total_bytes,
        );
        let mut scheduler = PriorityScheduler::new(
            self.config.budgets.max_concurrent_challenges.max(1),
            self.config.category_soft_cap.max(1),
        )
        .with_max_weight(ram_pair_ceiling);

        let mut item_map: HashMap<ChallengeKey, ChallengeWorkItem> = HashMap::new();
        let mut cooldown_requeues: HashMap<ChallengeId, u32> = HashMap::new();
        let mut owned_keys: HashSet<String> = HashSet::new();
        let mut raw_hash_to_challenges: HashMap<String, Vec<ChallengeId>> = HashMap::new();
        let owner_pid = Some(std::process::id());

        for item in items {
            let raw_cat = if !item.challenge.canonical_category.trim().is_empty() {
                item.challenge.canonical_category.as_str()
            } else {
                item.challenge.category.as_str()
            };
            let profile = self.planner.profiles().resolve_for_category(raw_cat);
            let category = profile.category.clone();
            let topo = profile.resolve_topology(
                &self.config.topology_override,
                &self.config.default_solver_model,
                &self.config.escalation_ladder,
            );
            let mut weight = topo.parallel_solvers.clamp(1, 4);
            if self.config.topology_override.parallel_solvers.is_none() {
                weight = weight.min(ram_pair_ceiling).max(1);
            }

            let key = ChallengeKey::new(item.challenge.id.clone(), category.clone());
            owned_keys.insert(item.challenge.id.as_str().to_owned());
            for (bin_hash, _) in collect_challenge_binary_hashes(&item) {
                let entry = raw_hash_to_challenges.entry(bin_hash).or_default();
                if !entry.contains(&item.challenge.id) {
                    entry.push(item.challenge.id.clone());
                }
            }
            snapshot.workers.insert(
                item.challenge.id.as_str().to_owned(),
                WorkerStatusSnapshot {
                    challenge_id: item.challenge.id.clone(),
                    challenge_name: item.challenge.name.clone(),
                    category,
                    state: ChallengeBotState::Queued,
                    technique_state: TechniqueState::Idle,
                    attempt: 0,
                    epoch: 0,
                    active_model: self.config.default_solver_model.clone(),
                    tokens_used: 0,
                    rephrase_tier: SafeRephraseTier::None,
                    telemetry: None,
                    updated_at_unix: started_at,
                    started_at_unix: 0,
                    parallel_solvers: weight,
                    scout_count: topo.scout_count.clamp(0, 4),
                    active_pids: Vec::new(),
                    last_failure_reason: None,
                    pairs: Vec::new(),
                    owner_pid,
                    stage_progress: None,
                    open_world_mode: false,
                    raw_category_label: (!item.challenge.category.trim().is_empty())
                        .then(|| item.challenge.category.trim().to_owned()),
                },
            );
            scheduler.enqueue_weighted(
                key.clone(),
                item.score_inputs.clone(),
                weight,
                started_at,
            );
            item_map.insert(key, item);
        }

        let mut shared_hash_to_challenges: HashMap<String, Vec<ChallengeId>> = HashMap::new();
        let mut challenge_shared_hashes: HashMap<ChallengeId, Vec<String>> = HashMap::new();
        let mut shared_hash_richness: HashMap<String, usize> = HashMap::new();
        let mut solved_credited_hashes: HashSet<String> = HashSet::new();
        let shared_cache_store = AnalysisCacheStore::for_workspace(self.layout.workspace_root());
        for (hash, cids) in raw_hash_to_challenges {
            if cids.len() >= 2 {
                let init_rich = shared_cache_store
                    .get(&hash)
                    .ok()
                    .flatten()
                    .map_or(0, |e| cache_entry_richness(&e));
                shared_hash_richness.insert(hash.clone(), init_rich);
                for cid in &cids {
                    challenge_shared_hashes
                        .entry(cid.clone())
                        .or_default()
                        .push(hash.clone());
                }
                shared_hash_to_challenges.insert(hash, cids);
            }
        }

        snapshot.recompute_counts();
        snapshot.save_merged_async(self.layout.state_path(), owned_keys.clone()).await?;

        let mut join_set: JoinSet<(ChallengeKey, String, CtfResult<ChallengeBotOutcome>)> =
            JoinSet::new();
        let mut active_tasks: HashMap<tokio::task::Id, (ChallengeKey, String)> = HashMap::new();
        let ram_governor = HostRamGovernor::for_launch_mode(self.config.launch_mode);
        let mut ram_throttled_active = false;

        loop {
            while !cancel.is_cancelled() {
                let now = Utc::now().timestamp();
                let _ = scheduler.promote_ready_cooldowns(now);
                if scheduler.queued_count() == 0
                    || scheduler.available_slots() == 0
                    || (!join_set.is_empty() && scheduler.available_weight() == 0)
                {
                    ram_throttled_active = false;
                    break;
                }
                match ram_governor.check_live_dispatch(join_set.len()) {
                    RamDispatchDecision::AllowFull => {
                        ram_throttled_active = false;
                    }
                    RamDispatchDecision::Throttle { .. } => {
                        ram_throttled_active = true;
                        break;
                    }
                }
                let Some(job) = scheduler.next_dispatch(now) else {
                    break;
                };
                let Some(item) = item_map.get(&job.key).cloned() else {
                    scheduler.mark_finished(&job.key, &job.run_id);
                    continue;
                };

                let child_cancel = cancel.child_token();
                let layout = self.layout.clone();
                let config = self.config.clone();
                let planner = self.planner.clone();
                let backend = Arc::clone(&self.backend);
                let verifier = self.verifier.clone();
                let breakers = Arc::clone(&self.breakers);
                let quota_monitor = Arc::clone(&self.quota_monitor);
                let rate_pacer = Arc::clone(&self.rate_pacer);
                let instance_hook = self.instance_hook.clone();
                let submit_hook = self.submit_hook.clone();
                let key = job.key.clone();
                let run_id = job.run_id.clone();

                let abort_handle = join_set.spawn(async move {
                    let runner = AgyBotOrchestrator {
                        layout,
                        config,
                        planner,
                        backend,
                        verifier,
                        breakers,
                        quota_monitor,
                        rate_pacer,
                        instance_hook,
                        submit_hook,
                        live_submit_state: Arc::new(LiveSubmitState::default()),
                        wall_deadline_tracker: None,
                    };
                    let res = runner.run_single_challenge(&item, child_cancel).await;
                    (key, run_id, res)
                });
                active_tasks.insert(abort_handle.id(), (job.key, job.run_id));
            }

            let next_cooldown = if !cancel.is_cancelled()
                && scheduler.available_slots() > 0
                && scheduler.available_weight() > 0
            {
                scheduler.next_cooldown_deadline()
            } else {
                None
            };

            let ram_wait_pending =
                !cancel.is_cancelled() && ram_throttled_active && scheduler.queued_count() > 0;

            if join_set.is_empty() && next_cooldown.is_none() && !ram_wait_pending {
                break;
            }

            let cooldown_wait_dur = next_cooldown.map(|ready_unix| {
                let now = Utc::now().timestamp();
                let secs = u64::try_from(ready_unix.saturating_sub(now).max(0)).unwrap_or(0);
                if secs == 0 {
                    Duration::from_millis(25)
                } else {
                    Duration::from_secs(secs)
                }
            });
            let ram_wait_dur =
                ram_wait_pending.then_some(Duration::from_secs(RAM_THROTTLE_POLL_SECS));
            let wake_wait_dur = match (cooldown_wait_dur, ram_wait_dur) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };

            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    let grace_deadline = tokio::time::Instant::now()
                        + Duration::from_millis(OUTER_SHUTDOWN_GRACE_MS);
                    while !join_set.is_empty() {
                        let remaining =
                            grace_deadline.saturating_duration_since(tokio::time::Instant::now());
                        if remaining.is_zero() {
                            join_set.abort_all();
                            break;
                        }
                        match tokio::time::timeout(remaining, join_set.join_next_with_id()).await {
                            Ok(Some(Ok((tid, (key, run_id, Ok(outcome)))))) => {
                                active_tasks.remove(&tid);
                                scheduler.mark_finished(&key, &run_id);
                                self.backend.on_challenge_finished(&key.challenge_id).await;
                                record_outcome_into_snapshot(&mut snapshot, outcome);
                            }
                            Ok(Some(Ok((tid, (key, run_id, Err(_)))))) => {
                                active_tasks.remove(&tid);
                                scheduler.mark_finished(&key, &run_id);
                                self.backend.on_challenge_finished(&key.challenge_id).await;
                            }
                            Ok(Some(Err(join_err))) => {
                                if let Some((key, run_id)) = active_tasks.remove(&join_err.id()) {
                                    scheduler.mark_finished(&key, &run_id);
                                    self.backend.on_challenge_finished(&key.challenge_id).await;
                                }
                            }
                            Ok(None) => break,
                            Err(_) => {
                                join_set.abort_all();
                                break;
                            }
                        }
                    }
                    let post_abort = tokio::time::Instant::now()
                        + Duration::from_millis(POST_ABORT_DRAIN_MS);
                    while !join_set.is_empty() {
                        let rem = post_abort.saturating_duration_since(tokio::time::Instant::now());
                        if rem.is_zero() {
                            break;
                        }
                        match tokio::time::timeout(rem, join_set.join_next_with_id()).await {
                            Ok(Some(Ok((tid, (key, run_id, Ok(outcome)))))) => {
                                active_tasks.remove(&tid);
                                scheduler.mark_finished(&key, &run_id);
                                self.backend.on_challenge_finished(&key.challenge_id).await;
                                record_outcome_into_snapshot(&mut snapshot, outcome);
                            }
                            Ok(Some(Ok((tid, (key, run_id, Err(_)))))) => {
                                active_tasks.remove(&tid);
                                scheduler.mark_finished(&key, &run_id);
                                self.backend.on_challenge_finished(&key.challenge_id).await;
                            }
                            Ok(Some(Err(join_err))) => {
                                if let Some((key, run_id)) = active_tasks.remove(&join_err.id()) {
                                    scheduler.mark_finished(&key, &run_id);
                                    self.backend.on_challenge_finished(&key.challenge_id).await;
                                }
                            }
                            _ => break,
                        }
                    }
                    for (_, (key, run_id)) in active_tasks.drain() {
                        scheduler.mark_finished(&key, &run_id);
                        self.backend.on_challenge_finished(&key.challenge_id).await;
                    }
                    for worker in snapshot.workers.values_mut() {
                        if !matches!(
                            worker.state,
                            ChallengeBotState::Solved { .. }
                                | ChallengeBotState::Exhausted { .. }
                                | ChallengeBotState::QuarantinedRefused { .. }
                        ) {
                            let wp = self.layout.worker_paths_for_id(&worker.challenge_id);
                            if let Ok(disk_status) = WorkerStatusSnapshot::load(&wp.status_json)
                                && matches!(
                                    disk_status.state,
                                    ChallengeBotState::Solved { .. }
                                        | ChallengeBotState::Exhausted { .. }
                                        | ChallengeBotState::QuarantinedRefused { .. }
                                )
                            {
                                *worker = disk_status;
                                continue;
                            }
                            worker.state = ChallengeBotState::Cancelled {
                                reason: String::from("orchestrator cancelled"),
                            };
                            worker.active_pids.clear();
                            worker.updated_at_unix = Utc::now().timestamp();
                            let _ = worker.save(&wp.status_json);
                        }
                    }
                    break;
                }
                maybe_done = join_set.join_next_with_id(), if !join_set.is_empty() => {
                    match maybe_done {
                        Some(Ok((tid, (key, run_id, outcome)))) => {
                            active_tasks.remove(&tid);
                            match outcome {
                                Ok(mut bot_outcome) => {
                                    if let ChallengeBotState::CooldownWait { retry_after_unix } =
                                        bot_outcome.status.state
                                    {
                                        let count = cooldown_requeues
                                            .entry(key.challenge_id.clone())
                                            .or_insert(0);
                                        *count = count.saturating_add(1);
                                        if (self.config.budgets.until_solved
                                            || *count <= MAX_COOLDOWN_REQUEUES)
                                            && let Some(work_item) = item_map.get_mut(&key)
                                        {
                                            let old_verified =
                                                work_item.score_inputs.verified_witnesses;
                                            if let Some(ref sp) = bot_outcome.status.stage_progress {
                                                work_item.score_inputs.verified_witnesses =
                                                    u32::try_from(sp.stages_verified)
                                                        .unwrap_or(u32::MAX);
                                                work_item.score_inputs.stage_total =
                                                    u32::try_from(sp.stages_total)
                                                        .unwrap_or(u32::MAX);
                                            }
                                            if work_item.score_inputs.verified_witnesses
                                                > old_verified
                                            {
                                                work_item.score_inputs.wave_demotions = 0;
                                            } else {
                                                work_item.score_inputs.wave_demotions = work_item
                                                    .score_inputs
                                                    .wave_demotions
                                                    .saturating_add(1);
                                            }
                                            work_item.score_inputs.retries_used = *count;
                                            let inputs = work_item.score_inputs.clone();
                                            let _ = scheduler.requeue_with_cooldown(
                                                &key,
                                                &run_id,
                                                inputs,
                                                retry_after_unix,
                                            );
                                            let cid =
                                                bot_outcome.status.challenge_id.as_str().to_owned();
                                            snapshot.workers.insert(cid, bot_outcome.status);
                                            snapshot.recompute_counts();
                                            snapshot.save_merged_async(self.layout.state_path(), owned_keys.clone()).await?;
                                            self.backend
                                                .on_challenge_finished(&key.challenge_id)
                                                .await;
                                            if active_tasks.is_empty() {
                                                self.backend.release_idle_acp_server().await;
                                            }
                                            continue;
                                        }
                                        scheduler.mark_finished(&key, &run_id);
                                        bot_outcome.status.state = ChallengeBotState::Exhausted {
                                            attempts_used: bot_outcome.status.attempt,
                                            reason: format!(
                                                "exceeded max cooldown requeues ({MAX_COOLDOWN_REQUEUES})"
                                            ),
                                        };
                                        bot_outcome.status.updated_at_unix = Utc::now().timestamp();
                                        let wp = self
                                            .layout
                                            .worker_paths_for_id(&bot_outcome.status.challenge_id);
                                        let _ = bot_outcome.status.save(&wp.status_json);
                                        record_outcome_into_snapshot(&mut snapshot, bot_outcome);
                                    } else {
                                        scheduler.mark_finished(&key, &run_id);
                                        let was_solved = matches!(
                                            bot_outcome.status.state,
                                            ChallengeBotState::Solved { .. }
                                        );
                                        record_outcome_into_snapshot(&mut snapshot, bot_outcome);
                                        if let Some(shared_hashes) =
                                            challenge_shared_hashes.get(&key.challenge_id)
                                        {
                                            let mut boost_counts: HashMap<ChallengeId, u32> =
                                                HashMap::new();
                                            for hash in shared_hashes {
                                                let cur_rich = shared_cache_store
                                                    .get(hash)
                                                    .ok()
                                                    .flatten()
                                                    .map_or(0, |e| cache_entry_richness(&e));
                                                let prev_rich = shared_hash_richness
                                                    .get(hash)
                                                    .copied()
                                                    .unwrap_or(0);
                                                let newly_enriched = cur_rich > prev_rich;
                                                if newly_enriched {
                                                    shared_hash_richness
                                                        .insert(hash.clone(), cur_rich);
                                                }
                                                let solve_boost = was_solved
                                                    && solved_credited_hashes.insert(hash.clone());
                                                if (newly_enriched || solve_boost)
                                                    && let Some(peers) =
                                                        shared_hash_to_challenges.get(hash)
                                                {
                                                    for peer_cid in peers {
                                                        if peer_cid != &key.challenge_id {
                                                            let c = boost_counts
                                                                .entry(peer_cid.clone())
                                                                .or_insert(0);
                                                            *c = c.saturating_add(1);
                                                        }
                                                    }
                                                }
                                            }
                                            if !boost_counts.is_empty() {
                                                let _ = scheduler.rescore_pending(
                                                    |pending_key, inputs| {
                                                        if let Some(&delta) = boost_counts
                                                            .get(&pending_key.challenge_id)
                                                        {
                                                            inputs.shared_artifact_hits = inputs
                                                                .shared_artifact_hits
                                                                .saturating_add(delta);
                                                        }
                                                    },
                                                );
                                                for (cid, delta) in &boost_counts {
                                                    if let Some(work_item) = item_map
                                                        .values_mut()
                                                        .find(|w| &w.challenge.id == cid)
                                                    {
                                                        work_item
                                                            .score_inputs
                                                            .shared_artifact_hits = work_item
                                                            .score_inputs
                                                            .shared_artifact_hits
                                                            .saturating_add(*delta);
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                Err(err) => {
                                    scheduler.mark_finished(&key, &run_id);
                                    if let Some(entry) =
                                        snapshot.workers.get_mut(key.challenge_id.as_str())
                                    {
                                        let scrubbed =
                                            scrub_sensitive_text(&err.to_string(), None, None);
                                        entry.state = ChallengeBotState::Exhausted {
                                            attempts_used: entry.attempt,
                                            reason: scrubbed.clone(),
                                        };
                                        entry.last_failure_reason = Some(scrubbed);
                                        entry.active_pids.clear();
                                        entry.updated_at_unix = Utc::now().timestamp();
                                        let wp = self.layout.worker_paths_for_id(&entry.challenge_id);
                                        let _ = entry.save(&wp.status_json);
                                    }
                                }
                            }
                            self.backend
                                .on_challenge_finished(&key.challenge_id)
                                .await;
                            snapshot.recompute_counts();
                            snapshot.save_merged_async(self.layout.state_path(), owned_keys.clone()).await?;
                        }
                        Some(Err(join_err)) => {
                            if let Some((key, run_id)) = active_tasks.remove(&join_err.id()) {
                                scheduler.mark_finished(&key, &run_id);
                                self.backend
                                    .on_challenge_finished(&key.challenge_id)
                                    .await;
                                if let Some(entry) =
                                    snapshot.workers.get_mut(key.challenge_id.as_str())
                                {
                                    let reason = format!("worker task panicked: {join_err}");
                                    entry.state = ChallengeBotState::Exhausted {
                                        attempts_used: entry.attempt,
                                        reason: reason.clone(),
                                    };
                                    entry.last_failure_reason = Some(reason);
                                    entry.active_pids.clear();
                                    entry.updated_at_unix = Utc::now().timestamp();
                                    let wp = self.layout.worker_paths_for_id(&entry.challenge_id);
                                    let _ = entry.save(&wp.status_json);
                                }
                                snapshot.recompute_counts();
                                snapshot.save_merged_async(self.layout.state_path(), owned_keys.clone()).await?;
                            }
                        }
                        None => {}
                    }
                }
                _ = tokio::time::sleep(wake_wait_dur.unwrap_or(Duration::from_secs(3_600))), if wake_wait_dur.is_some() => {
                    let now = Utc::now().timestamp();
                    let _ = scheduler.promote_ready_cooldowns(now);
                }
            }
        }

        snapshot.recompute_counts();
        snapshot.save_merged_async(self.layout.state_path(), owned_keys.clone()).await?;
        Ok(snapshot)
    }

    pub async fn run_single_challenge(
        &self,
        item: &ChallengeWorkItem,
        cancel: CancellationToken,
    ) -> CtfResult<ChallengeBotOutcome> {
        self.layout.ensure_base_dirs()?;
        let worker_paths = self.layout.worker_paths_for_id(&item.challenge.id);
        worker_paths.ensure_dirs()?;
        let _worker_lock = WorkerFileLock::try_acquire(&worker_paths.worker_lock_path())?;

        let mut working_item = item.clone();
        let mut challenge_verifier = self.verifier.clone();
        let mut prepared_instance = false;
        let mut renew_guard = RenewCancelGuard { token: None };
        let mut renew_handle: Option<tokio::task::JoinHandle<()>> = None;

        let needs_instance = !cancel.is_cancelled()
            && challenge_has_dynamic_instance_hint(&working_item.challenge);

        if needs_instance && let Some(ref hook) = self.instance_hook {
            let live_log_path = self.layout.live_log_path(&working_item.challenge.id);
            let compiled_flag_regex = working_item
                .flag_regex
                .as_deref()
                .and_then(|pat| compile_flag_search_regex(pat).ok());
            let max_mana_retries: u32 = if self.config.budgets.until_solved { 30 } else { 3 };
            let mut prepare_attempt: u32 = 0;
            let prepare_res = loop {
                prepare_attempt = prepare_attempt.saturating_add(1);
                let res = hook.prepare_instance(&working_item, &cancel).await;
                match res {
                    Err(ref err) if !cancel.is_cancelled() && prepare_attempt <= max_mana_retries => {
                        let err_s = err.to_string();
                        let low = err_s.to_ascii_lowercase();
                        let is_capacity = matches!(err, CtfError::RateLimited { .. })
                            || low.contains("mana")
                            || low.contains("capacity reached")
                            || low.contains("too many instances");
                        if !is_capacity {
                            break res;
                        }
                        let wait_secs = match err {
                            CtfError::RateLimited {
                                retry_after_secs: Some(s),
                                ..
                            } => (*s).clamp(5, 60),
                            _ => 20,
                        };
                        append_scrubbed_live_log(
                            &live_log_path,
                            &format!(
                                "remote_instance_waiting_mana challenge={} attempt={}/{} retry_in={}s err={}",
                                working_item.challenge.id,
                                prepare_attempt,
                                max_mana_retries,
                                wait_secs,
                                scrub_sensitive_text(&err_s, compiled_flag_regex.as_ref(), None)
                            ),
                            compiled_flag_regex.as_ref(),
                            None,
                        );
                        tokio::select! {
                            biased;
                            _ = cancel.cancelled() => break Err(CtfError::cancelled("remote instance mana wait cancelled")),
                            _ = tokio::time::sleep(Duration::from_secs(wait_secs)) => {}
                        }
                    }
                    other => break other,
                }
            };
            match prepare_res {
                Ok(Some(inst)) => {
                    prepared_instance = true;
                    let conn_trimmed = inst.connection_info.trim();
                    let effective_conn = if !conn_trimmed.is_empty() {
                        conn_trimmed.to_owned()
                    } else {
                        inst.endpoint_url
                            .as_deref()
                            .map(str::trim)
                            .unwrap_or("")
                            .to_owned()
                    };
                    if !effective_conn.is_empty() {
                        working_item.challenge.connection_info = Some(effective_conn.clone());
                    }
                    let mut prev_stale_urls: Vec<String> = Vec::new();
                    if let Some(prev_ep) = working_item
                        .challenge
                        .container
                        .as_ref()
                        .and_then(|c| c.endpoint.as_deref())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        prev_stale_urls.push(prev_ep.to_owned());
                        for extracted in extract_http_urls_from_connection_info(prev_ep) {
                            if !prev_stale_urls
                                .iter()
                                .any(|u| u.eq_ignore_ascii_case(&extracted))
                            {
                                prev_stale_urls.push(extracted);
                            }
                        }
                    }
                    if !prev_stale_urls.is_empty() {
                        working_item.literal_urls.retain(|existing| {
                            let t = existing.trim();
                            !prev_stale_urls
                                .iter()
                                .any(|stale| stale.eq_ignore_ascii_case(t))
                        });
                    }
                    let mut live_urls: Vec<String> = Vec::new();
                    if let Some(ref url) = inst.endpoint_url {
                        let trimmed_url = url.trim();
                        if !trimmed_url.is_empty() {
                            live_urls.push(trimmed_url.to_owned());
                        }
                    } else {
                        for extracted_url in extract_http_urls_from_connection_info(&effective_conn) {
                            if !live_urls
                                .iter()
                                .any(|u| u.eq_ignore_ascii_case(&extracted_url))
                            {
                                live_urls.push(extracted_url);
                            }
                        }
                    }
                    for live_url in live_urls.into_iter().rev() {
                        working_item
                            .literal_urls
                            .retain(|u| !u.trim().eq_ignore_ascii_case(&live_url));
                        working_item.literal_urls.insert(0, live_url);
                    }
                    if let Some(ref mut container) = working_item.challenge.container {
                        container.status = ContainerStatus::Running;
                        if !effective_conn.is_empty() {
                            container.endpoint = Some(effective_conn.clone());
                        }
                    } else {
                        working_item.challenge.container = Some(ContainerInfo {
                            status: ContainerStatus::Running,
                            endpoint: (!effective_conn.is_empty())
                                .then_some(effective_conn.clone()),
                            ..ContainerInfo::default()
                        });
                    }
                    let target_env = extract_target_env(&working_item);
                    if let Some(host) = target_env.get("HOST").cloned() {
                        challenge_verifier
                            .config
                            .target_env
                            .insert(String::from("CTF_TARGET_HOST"), host);
                    }
                    if let Some(port) = target_env.get("PORT").cloned() {
                        challenge_verifier
                            .config
                            .target_env
                            .insert(String::from("CTF_TARGET_PORT"), port);
                    }
                    for (k, v) in target_env {
                        challenge_verifier.config.target_env.insert(k, v);
                    }
                    challenge_verifier.config.authoritative_live_target =
                        has_authoritative_live_target(&working_item);
                    append_scrubbed_live_log(
                        &live_log_path,
                        &format!(
                            "remote_instance_prepared challenge={} endpoint={} urls={}",
                            working_item.challenge.id,
                            effective_conn,
                            working_item.literal_urls.len()
                        ),
                        compiled_flag_regex.as_ref(),
                        None,
                    );
                    if let Some(interval_secs) = inst.renew_interval_secs
                        && interval_secs >= 30
                    {
                        let r_cancel = cancel.child_token();
                        let r_cancel_task = r_cancel.clone();
                        let r_hook = Arc::clone(hook);
                        let r_cid = working_item.challenge.id.clone();
                        let handle = tokio::spawn(async move {
                            let period = Duration::from_secs(interval_secs);
                            loop {
                                tokio::select! {
                                    biased;
                                    _ = r_cancel_task.cancelled() => break,
                                    _ = tokio::time::sleep(period) => {
                                        if r_cancel_task.is_cancelled() {
                                            break;
                                        }
                                        let _ = r_hook.renew_instance(&r_cid, &r_cancel_task).await;
                                    }
                                }
                            }
                        });
                        renew_guard.token = Some(r_cancel);
                        renew_handle = Some(handle);
                    }
                }
                Ok(None) => {}
                Err(err) => {
                    append_scrubbed_live_log(
                        &live_log_path,
                        &format!(
                            "remote_instance_prepare_failed challenge={} err={}",
                            working_item.challenge.id,
                            scrub_sensitive_text(
                                &err.to_string(),
                                compiled_flag_regex.as_ref(),
                                None
                            )
                        ),
                        compiled_flag_regex.as_ref(),
                        None,
                    );
                }
            }
        }

        let outcome_res = self
            .run_single_challenge_inner(&working_item, worker_paths, challenge_verifier, cancel)
            .await;

        if let Some(r_cancel) = renew_guard.token.take() {
            r_cancel.cancel();
        }
        if let Some(handle) = renew_handle {
            let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
        }
        if prepared_instance && let Some(ref hook) = self.instance_hook {
            hook.release_instance(&working_item.challenge.id).await;
        }

        outcome_res
    }

    async fn run_single_challenge_inner(
        &self,
        item: &ChallengeWorkItem,
        worker_paths: WorkerPaths,
        challenge_verifier: VerifierGate,
        cancel: CancellationToken,
    ) -> CtfResult<ChallengeBotOutcome> {
        let _ = fs::remove_file(&worker_paths.telemetry_path);
        let _ = fs::remove_file(worker_paths.handoff_report_path());
        let _ = seed_binary_analysis_cache(self.layout.workspace_root(), item);
        let cached_binary_hashes = Arc::new(collect_challenge_binary_hashes(item));
        let preseeded_bin_entries = load_binary_cache_entries_for_hashes(
            self.layout.workspace_root(),
            &cached_binary_hashes,
        );
        let binary_cache_summary_md = format_binary_cache_markdown(&preseeded_bin_entries, 1_600);
        let binary_cache_summary_opt = (!binary_cache_summary_md.trim().is_empty())
            .then_some(binary_cache_summary_md.as_str());

        let wall_timer = Instant::now();
        let wall_start_tokio = tokio::time::Instant::now();
        let wall_cap_secs = self.config.budgets.per_challenge_wall_cap_secs.max(1);
        let wall_deadline = wall_start_tokio + Duration::from_secs(wall_cap_secs);
        let challenge_wall_tracker = Arc::new(WallDeadlineTracker::new(
            wall_start_tokio,
            wall_deadline,
            wall_cap_secs,
        ));
        let challenge_submit_state = Arc::new(LiveSubmitState::default());
        let started_unix = Utc::now().timestamp();
        let live_log_path = self.layout.live_log_path(&item.challenge.id);
        let compiled_flag_regex = item
            .flag_regex
            .as_deref()
            .and_then(|pat| compile_flag_search_regex(pat).ok());

        let raw_cat = if !item.challenge.canonical_category.trim().is_empty() {
            item.challenge.canonical_category.as_str()
        } else {
            item.challenge.category.as_str()
        };
        let profile = self
            .planner
            .profiles()
            .resolve_for_category(raw_cat)
            .clone();
        let strategy_registry = CategoryStrategyRegistry::builtin();
        let category_policy = strategy_registry.policy_for(&profile.category);
        let effective_ladder =
            category_policy.effective_escalation_ladder(&self.config.escalation_ladder);
        let pre_input = PreAnalysisInput {
            challenge: &item.challenge,
            triage: item.triage.as_ref(),
            challenge_dir: &item.challenge_dir,
            literal_files: &item.literal_files,
            literal_urls: &item.literal_urls,
        };
        let pre_analyze_category = if !item.challenge.category.trim().is_empty() {
            item.challenge.category.as_str()
        } else {
            profile.category.as_str()
        };
        let mut category_pre_analysis = strategy_registry.pre_analyze(pre_analyze_category, &pre_input);
        let open_world_mode = category_pre_analysis.open_world_mode;
        let raw_category_label = (!category_pre_analysis.raw_category_label.trim().is_empty())
            .then(|| category_pre_analysis.raw_category_label.clone());
        let topology = profile.resolve_topology(
            &self.config.topology_override,
            &self.config.default_solver_model,
            &effective_ladder,
        );
        let host_total_bytes = sample_host_memory().map(|s| s.total_bytes);
        let ram_pair_ceiling = compute_ram_pair_ceiling_for_mode_with_total(
            &self.config.budgets,
            self.config.launch_mode,
            detect_available_memory_bytes(),
            host_total_bytes,
        );
        let mut effective_solvers = topology.parallel_solvers.clamp(1, 4);
        if self.config.topology_override.parallel_solvers.is_none() {
            effective_solvers = effective_solvers.min(ram_pair_ceiling).max(1);
        }
        let stage0_report = run_stage0_pipeline(
            &item.challenge_dir,
            &item.literal_files,
            &category_pre_analysis,
            crate::strategy::ToolchainInventory::detect_cached(),
        );
        if !stage0_report.is_empty() {
            inject_stage0_into_pre_analysis(&mut category_pre_analysis, &stage0_report);
            let slot_dirs: Vec<PathBuf> = (0..effective_solvers)
                .map(|idx| worker_paths.slot_dir(idx))
                .collect();
            persist_stage0_artifacts(&worker_paths.dir, &slot_dirs, &stage0_report);
            append_scrubbed_live_log(
                &live_log_path,
                &format!(
                    "stage0_pipeline challenge={} domains=[{}] findings={} elapsed_ms={}",
                    item.challenge.id,
                    stage0_report.domains_run.join(","),
                    stage0_report.findings.len(),
                    stage0_report.elapsed_ms
                ),
                compiled_flag_regex.as_ref(),
                None,
            );
        }
        let mut effective_scouts = topology.scout_count.clamp(0, 4);
        if self.config.topology_override.parallel_solvers.is_none()
            && self.config.topology_override.scout_count.is_none()
            && topology.scout_count == topology.parallel_solvers
        {
            effective_scouts = effective_solvers;
        }
        let pair_count = effective_solvers.min(effective_scouts);
        let recon_scout_count = effective_scouts.saturating_sub(effective_solvers);

        let effective_enable_ai_planner = match self.config.topology_override.enable_ai_planner {
            Some(false) => false,
            Some(true) => true,
            None => {
                if matches!(self.config.planner_mode, PlannerMode::AiStructured)
                    || (self.config.enable_task_decomposer
                        && (topology.enable_ai_planner || category_pre_analysis.open_world_mode))
                {
                    true
                } else if effective_solvers == 1 {
                    category_pre_analysis.open_world_mode
                } else {
                    topology.enable_ai_planner || category_pre_analysis.open_world_mode
                }
            }
        };

        let scout_model = self
            .config
            .topology_override
            .scout_model
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(resolve_model_alias)
            .unwrap_or_else(|| resolve_model_alias(&profile.default_scout_model));

        let initial_model = topology
            .solver_models
            .first()
            .cloned()
            .unwrap_or_else(|| resolve_model_alias(&self.config.default_solver_model));

        if cancel.is_cancelled() {
            let now_unix = Utc::now().timestamp();
            let telemetry = ChallengeTelemetry {
                challenge_id: item.challenge.id.clone(),
                category: profile.category.clone(),
                parallel_solvers: effective_solvers,
                scout_count: effective_scouts,
                enable_ai_planner: effective_enable_ai_planner,
                models_used: Vec::new(),
                solved: false,
                winning_slot: None,
                winning_model: None,
                attempts_used: 0,
                vetoes_issued: 0,
                vetoes_accepted: 0,
                filter_blocks: 0,
                filter_recoveries: 0,
                post_tool_recoveries: 0,
                total_tokens: 0,
                wall_ms: u64::try_from(wall_timer.elapsed().as_millis()).unwrap_or(u64::MAX),
                final_state: String::from("cancelled"),
                started_at_unix: started_unix,
                finished_at_unix: now_unix,
                pair_count,
                recon_scout_count,
                open_world_mode,
                raw_category_label: raw_category_label.clone(),
                launch_mode: Some(self.backend.launch_mode()),
                ..ChallengeTelemetry::default()
            };
            telemetry.save(&worker_paths.telemetry_path)?;
            let persisted_status = WorkerStatusSnapshot {
                challenge_id: item.challenge.id.clone(),
                challenge_name: item.challenge.name.clone(),
                category: profile.category.clone(),
                state: ChallengeBotState::Cancelled {
                    reason: String::from("cancelled before start"),
                },
                technique_state: TechniqueState::Idle,
                attempt: 0,
                epoch: 0,
                active_model: initial_model,
                tokens_used: 0,
                rephrase_tier: SafeRephraseTier::None,
                telemetry: Some(telemetry.clone()),
                updated_at_unix: now_unix,
                started_at_unix: started_unix,
                parallel_solvers: effective_solvers,
                scout_count: effective_scouts,
                active_pids: Vec::new(),
                last_failure_reason: Some(String::from("cancelled before start")),
                pairs: Vec::new(),
                owner_pid: Some(std::process::id()),
                stage_progress: None,
                open_world_mode,
                raw_category_label,
            };
            persisted_status.save(&worker_paths.status_json)?;
            append_scrubbed_live_log(
                &live_log_path,
                "cancelled before attempt",
                compiled_flag_regex.as_ref(),
                None,
            );
            self.backend.on_challenge_finished(&item.challenge.id).await;
            return Ok(ChallengeBotOutcome {
                status: persisted_status,
                telemetry,
                verified_flag: None,
                receipt: None,
                promoted_solver_path: None,
                auto_submit_held: false,
            });
        }

        append_scrubbed_live_log(
            &live_log_path,
            &format!(
                "start challenge={} category={} archetypes=[{}] solvers={} scouts={} pairs={} ai_planner={} models=[{}]",
                item.challenge.id,
                profile.category,
                category_pre_analysis.sub_archetypes.join(","),
                effective_solvers,
                effective_scouts,
                pair_count,
                effective_enable_ai_planner,
                topology.solver_models.join(",")
            ),
            compiled_flag_regex.as_ref(),
            None,
        );

        let shared_challenge_tokens = Arc::new(AtomicU64::new(0));
        let slot_live_pids: Arc<Vec<(Arc<AtomicU64>, Arc<AtomicU64>)>> = Arc::new(
            (0..effective_solvers)
                .map(|_| (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0))))
                .collect(),
        );
        let slot_live_tokens: Arc<Vec<Arc<AtomicU64>>> = Arc::new(
            (0..effective_solvers)
                .map(|_| Arc::new(AtomicU64::new(0)))
                .collect(),
        );
        let slot_live_tools: Arc<Vec<Arc<StdMutex<Option<String>>>>> = Arc::new(
            (0..effective_solvers)
                .map(|_| Arc::new(StdMutex::new(None)))
                .collect(),
        );
        let initial_pairs: Vec<PairStatusSnapshot> = (0..effective_solvers)
            .map(|idx| PairStatusSnapshot {
                slot_index: idx,
                solver_model: topology
                    .solver_models
                    .get(idx)
                    .cloned()
                    .unwrap_or_else(|| initial_model.clone()),
                scout_model: if idx < effective_scouts {
                    scout_model.clone()
                } else {
                    String::new()
                },
                hypothesis: String::new(),
                surface: Some(profile.category.clone()),
                solver_state: String::from("planning"),
                scout_verdict: if idx < effective_scouts {
                    String::from("idle")
                } else {
                    String::from("disabled")
                },
                ..PairStatusSnapshot::default()
            })
            .collect();

        let initial_status = WorkerStatusSnapshot {
            challenge_id: item.challenge.id.clone(),
            challenge_name: item.challenge.name.clone(),
            category: profile.category.clone(),
            state: ChallengeBotState::Planning { attempt: 1 },
            technique_state: TechniqueState::Idle,
            attempt: 1,
            epoch: 0,
            active_model: initial_model.clone(),
            tokens_used: 0,
            rephrase_tier: SafeRephraseTier::None,
            telemetry: None,
            updated_at_unix: started_unix,
            started_at_unix: started_unix,
            parallel_solvers: effective_solvers,
            scout_count: effective_scouts,
            active_pids: Vec::new(),
            last_failure_reason: None,
            pairs: initial_pairs,
            owner_pid: Some(std::process::id()),
            stage_progress: None,
            open_world_mode,
            raw_category_label: raw_category_label.clone(),
        };
        initial_status.save(&worker_paths.status_json)?;

        let status_writer = LiveStatusWriter {
            path: worker_paths.status_json.clone(),
            state: Arc::new(StdMutex::new(initial_status)),
            last_flushed: Arc::new(StdMutex::new(Some(Instant::now()))),
            shared_tokens: Arc::clone(&shared_challenge_tokens),
            started_instant: wall_timer,
            slot_live_pids: Arc::clone(&slot_live_pids),
            slot_live_tokens: Arc::clone(&slot_live_tokens),
            slot_live_tools: Arc::clone(&slot_live_tools),
            flag_regex: compiled_flag_regex.clone(),
            revision: Arc::new(AtomicU64::new(0)),
            last_written_revision: Arc::new(AtomicU64::new(0)),
            io_lock: Arc::new(StdMutex::new(())),
            finalized: Arc::new(AtomicBool::new(false)),
        };

        let opened_bus = BotMessageBus::open(worker_paths.bus_jsonl.clone())?;
        let initial_bus_epoch = opened_bus.latest_epoch().unwrap_or(0);
        let bus = Arc::new(StdMutex::new(opened_bus));
        let shared_epoch_counter = Arc::new(AtomicU64::new(initial_bus_epoch));
        let recon_report_path: Arc<StdMutex<Option<String>>> = Arc::new(StdMutex::new(None));
        let recon_tokens = Arc::new(AtomicU64::new(0));
        let recon_ms_atomic = Arc::new(AtomicU64::new(0));
        let recon_usage_accum: Arc<StdMutex<AgyUsage>> =
            Arc::new(StdMutex::new(AgyUsage::default()));
        let slot_progress_scores: Arc<Vec<AtomicU64>> = Arc::new(
            (0..effective_solvers)
                .map(|_| AtomicU64::new(0))
                .collect(),
        );
        let filter_blocked_models: Arc<StdMutex<HashSet<String>>> =
            Arc::new(StdMutex::new(HashSet::new()));
        let formalizer_semaphore = Arc::new(Semaphore::new(1));
        let auditor_semaphore = Arc::new(Semaphore::new(1));
        let flag_audit_state = Arc::new(flag_audit::FlagAuditState::new());
        let verify_lock = Arc::new(tokio::sync::Mutex::new(()));
        let lease = Arc::new(RunLease::new());
        let race_cancel = cancel.child_token();

        let enable_compose = challenge_verifier.config.allow_canary_compose
            || category_pre_analysis.verifier_hints.prefer_compose_canary;
        let enable_oob_callback = profile.category == "web"
            || self.config.enable_public_tunnel
            || self.config.public_callback_url.is_some()
            || category_pre_analysis.sub_archetypes.iter().any(|s| {
                let low = s.to_ascii_lowercase();
                low.contains("xss")
                    || low.contains("ssrf")
                    || low.contains("bot")
                    || low.contains("callback")
                    || low.contains("webhook")
                    || low.contains("dom")
            });
        let initial_target_env = extract_target_env(item);
        let remote_target_is_non_loopback = is_remote_non_loopback_env(&initial_target_env);
        let local_env_opts = LocalEnvStartOptions {
            enable_compose,
            enable_oob_callback,
            public_callback_url: self.config.public_callback_url.clone(),
            enable_public_tunnel: self.config.enable_public_tunnel,
            remote_target_is_non_loopback,
        };

        let mut recon_join_set = self.spawn_surplus_recon_scouts(SurplusReconParams {
            item,
            worker_paths: &worker_paths,
            profile: &profile,
            category_pre_analysis: &category_pre_analysis,
            ai_hints: None,
            effective_solvers,
            effective_scouts,
            recon_scout_count,
            scout_model: &scout_model,
            wall_deadline,
            live_log_path: &live_log_path,
            compiled_flag_regex: compiled_flag_regex.as_ref(),
            shared_challenge_tokens: &shared_challenge_tokens,
            recon_report_path: &recon_report_path,
            recon_tokens: &recon_tokens,
            recon_ms_atomic: &recon_ms_atomic,
            recon_usage_accum: &recon_usage_accum,
            lease: &lease,
            race_cancel: &race_cancel,
        })?;

        let challenge_nonce: u64 = rand::random::<u64>();
        let (planner_stage, local_env_opt) = tokio::join!(
            self.run_ai_planner_stage(PlannerStageInput {
                item,
                worker_paths: &worker_paths,
                category_pre_analysis: &category_pre_analysis,
                effective_solvers,
                effective_enable_ai_planner,
                wall_deadline,
                shared_challenge_tokens: &shared_challenge_tokens,
                challenge_nonce,
                binary_cache_summary: binary_cache_summary_opt,
                cancel: &cancel,
            }),
            async {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => None,
                    _ = tokio::time::sleep_until(wall_deadline) => None,
                    res = LocalEnvLease::start_for_challenge(
                        &item.challenge_dir,
                        local_env_opts,
                    ) => res,
                }
            },
        );
        let local_env = local_env_opt.map(Arc::new);
        if let Some(ref env_lease) = local_env {
            append_scrubbed_live_log(
                &live_log_path,
                &format!(
                    "local_env_ready target_url={} canary={} callback_url={} public_callback_url={}",
                    env_lease.local_target_url().unwrap_or("none"),
                    env_lease.has_local_canary(),
                    env_lease.callback_url().unwrap_or("none"),
                    env_lease.public_callback_url().unwrap_or("none"),
                ),
                compiled_flag_regex.as_ref(),
                None,
            );
        }

        let slot_hypotheses = partition_hypotheses_for_category(
            planner_stage.ai_hints.as_ref(),
            Some(&category_pre_analysis),
            effective_solvers,
        );
        let mut all_candidate_hypotheses: Vec<String> = planner_stage
            .ai_hints
            .as_ref()
            .map(|h| h.candidate_hypotheses.clone())
            .unwrap_or_default();
        for track in &category_pre_analysis.recommended_tracks {
            if !all_candidate_hypotheses.contains(track) {
                all_candidate_hypotheses.push(track.clone());
            }
        }

        status_writer.update_and_flush(true, |snap| {
            for (idx, hyp_opt) in slot_hypotheses.iter().enumerate() {
                if let Some(pair) = snap.pairs.iter_mut().find(|p| p.slot_index == idx)
                    && let Some(hyp) = hyp_opt
                {
                    pair.hypothesis = hyp.clone();
                }
            }
        });

        let workspace_snapshot = Arc::new(planner_stage.workspace_snapshot.clone());

        let decomposed_plan_arc = planner_stage.decomposed_plan.clone().map(Arc::new);
        let initial_decomposed_stage_plan = planner_stage.decomposed_stage_plan.clone();
        let stage_coordinator = Arc::new(StageCoordinator::new(
            initial_decomposed_stage_plan
                .clone()
                .or_else(|| item.initial_stage_plan.clone()),
        ));
        if let Some(ref dp) = decomposed_plan_arc {
            stage_coordinator.register_decomposed_plan(dp);
        }
        for w in &item.initial_stage_witnesses {
            stage_coordinator.mark_verified(&w.stage_id);
        }
        let shared_billable_tokens = Arc::new(AtomicU64::new(0));
        let slot_alive_flags: Arc<Vec<AtomicBool>> = Arc::new(
            (0..effective_solvers)
                .map(|_| AtomicBool::new(true))
                .collect(),
        );
        if let Some(ref sp) = initial_decomposed_stage_plan {
            let existing_slot0_ledger =
                crate::stages::StageLedger::load_or_default(&worker_paths.slot_dir(0));
            let superseded_by_persisted = existing_slot0_ledger.monolithic_fused
                || existing_slot0_ledger
                    .plan
                    .as_ref()
                    .is_some_and(|p| p.plan_id != sp.plan_id);
            if !superseded_by_persisted {
                let stage_ids: Vec<String> = sp.stages.iter().map(|s| s.stage_id.clone()).collect();
                let summary = format!(
                    "decomposer staged DAG {} ({} stages)",
                    sp.plan_id,
                    sp.stages.len()
                );
                let _ = append_bus_blocking(
                    Arc::clone(&bus),
                    item.challenge.id.clone(),
                    0,
                    String::from("decomposer"),
                    BusMessageKind::StagePlanned,
                    json!({
                        "plan_id": sp.plan_id,
                        "stages": stage_ids,
                        "mode": "staged_dag",
                        "summary": summary
                    }),
                )
                .await;
                append_scrubbed_live_log(
                    &live_log_path,
                    &format!(
                        "decomposer_staged_dag plan_id={} stages=[{}]",
                        sp.plan_id,
                        stage_ids.join(",")
                    ),
                    compiled_flag_regex.as_ref(),
                    None,
                );
            }
        }

        let mut slot_join_set: JoinSet<CtfResult<SlotOutcome>> = JoinSet::new();
        for slot_index in 0..effective_solvers {
            if cancel.is_cancelled() || !lease.try_acquire() {
                break;
            }
            let slot_model = topology
                .solver_models
                .get(slot_index)
                .cloned()
                .unwrap_or_else(|| initial_model.clone());
            let slot_hypothesis = slot_hypotheses.get(slot_index).cloned().flatten();
            let (solver_live_pid, scout_live_pid) = slot_live_pids
                .get(slot_index)
                .cloned()
                .unwrap_or_else(|| (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0))));
            let slot_tok = slot_live_tokens
                .get(slot_index)
                .cloned()
                .unwrap_or_else(|| Arc::new(AtomicU64::new(0)));
            let live_tool = slot_live_tools
                .get(slot_index)
                .cloned()
                .unwrap_or_else(|| Arc::new(StdMutex::new(None)));

            let ctx = SlotRunContext {
                slot_index,
                total_slots: effective_solvers,
                effective_scouts,
                initial_model: slot_model,
                scout_model: scout_model.clone(),
                assigned_hypothesis: slot_hypothesis,
                candidate_hypotheses: all_candidate_hypotheses.clone(),
                ai_hints: planner_stage.ai_hints.clone(),
                decomposed_plan: decomposed_plan_arc.clone(),
                initial_decomposed_stage_plan: initial_decomposed_stage_plan.clone(),
                profile: profile.clone(),
                category_policy: category_policy.clone(),
                category_pre_analysis: category_pre_analysis.clone(),
                effective_ladder: effective_ladder.clone(),
                shared_worker_paths: worker_paths.clone(),
                bus: Arc::clone(&bus),
                shared_epoch_counter: Arc::clone(&shared_epoch_counter),
                recon_report_path: Arc::clone(&recon_report_path),
                shared_challenge_tokens: Arc::clone(&shared_challenge_tokens),
                slot_tokens: slot_tok,
                solver_live_pid,
                scout_live_pid,
                live_last_tool: live_tool,
                status_writer: status_writer.clone(),
                slot_progress_scores: Arc::clone(&slot_progress_scores),
                filter_blocked_models: Arc::clone(&filter_blocked_models),
                formalizer_semaphore: Arc::clone(&formalizer_semaphore),
                verify_lock: Arc::clone(&verify_lock),
                workspace_snapshot: Arc::clone(&workspace_snapshot),
                lease: Arc::clone(&lease),
                live_log_path: live_log_path.clone(),
                compiled_flag_regex: compiled_flag_regex.clone(),
                started_instant: wall_timer,
                wall_deadline,
                wall_cap_secs,
                challenge_nonce,
                local_env: local_env.clone(),
                stage_coordinator: Arc::clone(&stage_coordinator),
                shared_billable_tokens: Arc::clone(&shared_billable_tokens),
                cached_binary_hashes: Arc::clone(&cached_binary_hashes),
                slot_alive_flags: Arc::clone(&slot_alive_flags),
                flag_audit_state: Arc::clone(&flag_audit_state),
                auditor_semaphore: Arc::clone(&auditor_semaphore),
            };

            let runner = AgyBotOrchestrator {
                layout: self.layout.clone(),
                config: self.config.clone(),
                planner: self.planner.clone(),
                backend: Arc::clone(&self.backend),
                verifier: challenge_verifier.clone(),
                breakers: Arc::clone(&self.breakers),
                quota_monitor: Arc::clone(&self.quota_monitor),
                rate_pacer: Arc::clone(&self.rate_pacer),
                instance_hook: self.instance_hook.clone(),
                submit_hook: self.submit_hook.clone(),
                live_submit_state: Arc::clone(&challenge_submit_state),
                wall_deadline_tracker: Some(Arc::clone(&challenge_wall_tracker)),
            };
            let item_clone = item.clone();
            let slot_cancel = race_cancel.child_token();
            let race_cancel_signal = race_cancel.clone();

            slot_join_set.spawn(async move {
                runner
                    .run_solver_slot(&item_clone, ctx, slot_cancel, race_cancel_signal)
                    .await
            });
        }

        let mut finished_outcomes: Vec<SlotOutcome> = Vec::with_capacity(effective_solvers);
        let mut winning_idx: Option<usize> = None;
        let mut heartbeat = tokio::time::interval(Duration::from_secs(STATUS_HEARTBEAT_SECS));
        heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            if slot_join_set.is_empty() {
                break;
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    lease.seal();
                    race_cancel.cancel();
                    drain_race_tasks(&mut slot_join_set, &mut recon_join_set, &mut finished_outcomes).await;
                    break;
                }
                maybe_joined = slot_join_set.join_next() => {
                    let Some(joined) = maybe_joined else {
                        break;
                    };
                    if let Ok(Ok(slot_out)) = joined {
                        let is_win = matches!(slot_out.state, ChallengeBotState::Solved { .. });
                        let slot_idx = slot_out.slot_index;
                        finished_outcomes.push(slot_out);
                        if is_win {
                            let is_claimed_winner = lease
                                .winner_slot()
                                .is_none_or(|claimed| claimed == slot_idx);
                            if winning_idx.is_none() || is_claimed_winner {
                                winning_idx = Some(finished_outcomes.len().saturating_sub(1));
                            }
                            lease.seal();
                            race_cancel.cancel();
                            drain_race_tasks(&mut slot_join_set, &mut recon_join_set, &mut finished_outcomes).await;
                            break;
                        }
                    }
                }
                _ = heartbeat.tick() => {
                    status_writer.heartbeat_flush();
                }
            }
        }

        if winning_idx.is_none() {
            let claimed = lease.winner_slot();
            winning_idx = claimed
                .and_then(|win_slot| {
                    finished_outcomes.iter().position(|o| {
                        o.slot_index == win_slot
                            && matches!(o.state, ChallengeBotState::Solved { .. })
                    })
                })
                .or_else(|| {
                    finished_outcomes
                        .iter()
                        .position(|o| matches!(o.state, ChallengeBotState::Solved { .. }))
                });
        }

        lease.seal();
        race_cancel.cancel();
        shutdown_recon_join_set(&mut recon_join_set).await;
        if !cached_binary_hashes.is_empty() {
            let ws_root = self.layout.workspace_root().to_path_buf();
            let hashes = Arc::clone(&cached_binary_hashes);
            let stream_paths: Vec<PathBuf> = (0..effective_solvers)
                .map(|idx| worker_paths.logs_dir.join(format!("slot_{idx}_solver.ndjson")))
                .chain(
                    (0..effective_scouts)
                        .map(|idx| worker_paths.logs_dir.join(format!("scout_{idx}_stream.ndjson"))),
                )
                .filter(|p| p.is_file())
                .collect();
            if !stream_paths.is_empty() {
                let _ = tokio::task::spawn_blocking(move || {
                    for sp in stream_paths {
                        let _ = harvest_ndjson_into_binary_cache(&ws_root, &sp, &hashes, &[]);
                    }
                })
                .await;
            }
        }
        if let Some(ref env_lease) = local_env {
            env_lease.teardown().await;
        }
        self.backend.on_challenge_finished(&item.challenge.id).await;

        finalize_challenge_outcome(FinalizeChallengeInput {
            workspace_root: self.layout.workspace_root(),
            item,
            worker_paths: &worker_paths,
            live_log_path: &live_log_path,
            compiled_flag_regex: compiled_flag_regex.as_ref(),
            category: &profile.category,
            open_world_mode,
            raw_category_label,
            initial_model,
            effective_solvers,
            effective_scouts,
            pair_count,
            recon_scout_count,
            effective_enable_ai_planner,
            started_unix,
            wall_timer,
            planner_stage,
            recon_tokens: recon_tokens.load(Ordering::SeqCst),
            recon_ms: recon_ms_atomic.load(Ordering::SeqCst),
            recon_usage: take_recon_usage(&recon_usage_accum),
            shared_tok_total: shared_challenge_tokens.load(Ordering::SeqCst),
            finished_outcomes,
            winning_idx,
            status_writer: &status_writer,
            launch_mode: self.backend.launch_mode(),
            cancelled: cancel.is_cancelled() && winning_idx.is_none(),
        })
    }
}
