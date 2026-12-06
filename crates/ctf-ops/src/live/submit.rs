use crate::live::hoard::{remove_contained_file_if_present, resolve_challenge_flag_rel_path};
use crate::live::watch::{
    BACKOFF_CAP_SECS, apply_positive_only_429_jitter, system_unix_ms, system_unix_secs,
};
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::{Challenge, ChallengeId, FlagState, SolveState, SubmitResult, Verdict};
use ctf_download::workspace::WorkspaceBuilder;
use ctf_net::origin::normalize_origin;
use ctf_platform::traits::CtfPlatform;
use ctf_storage::atomic::{AtomicFile, MODE_PRIVATE, SyncPolicy};
use ctf_storage::db::{WorkspaceDb, digest_flag, preview_flag};
use ctf_storage::locks::{LockKind, ProcessLockGuard, ProcessLockManager};
use rand::RngExt;
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;
use url::Url;

pub const DEFAULT_SUBMIT_GAP_MS: u64 = 5_000;
pub const MAX_THROTTLE_WAIT_MS: u64 = 600_000;
pub const DEFAULT_RATE_LIMIT_COOLDOWN_SECS: u64 = 15;
const BOOT_EPOCH_TOLERANCE_MS: u64 = 5_000;
const FLAG_REGEX_SIZE_LIMIT_BYTES: usize = 256 * 1024;
const CHALLENGE_LOCK_TIMEOUT_SECS: u64 = 30;
const CHALLENGE_LOCK_POLL_MS: u64 = 25;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptPolicy {
    Interactive,
    #[default]
    NonInteractive,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitOptions {
    pub force: bool,
    pub explicit_flag_format: Option<String>,
    pub prompt_policy: PromptPolicy,
    pub min_gap_ms: u64,
}

impl Default for SubmitOptions {
    fn default() -> Self {
        Self {
            force: false,
            explicit_flag_format: None,
            prompt_policy: PromptPolicy::NonInteractive,
            min_gap_ms: DEFAULT_SUBMIT_GAP_MS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SubmitOutcome {
    Accepted {
        challenge_id: ChallengeId,
        verdict: Verdict,
        message: String,
    },
    Rejected {
        challenge_id: ChallengeId,
        verdict: Verdict,
        message: String,
    },
    SkippedAlreadySolved {
        challenge_id: ChallengeId,
    },
    SkippedBlacklisted {
        challenge_id: ChallengeId,
        previous_verdict: Verdict,
    },
    BlockedByFormat {
        challenge_id: ChallengeId,
        expected_format: Option<String>,
        needs_interactive_prompt: bool,
        reason: String,
    },
    RateLimited {
        challenge_id: ChallengeId,
        retry_after_secs: Option<u64>,
        message: String,
    },
    Deferred {
        challenge_id: ChallengeId,
        verdict: Verdict,
        message: String,
    },
    Blocked {
        challenge_id: ChallengeId,
        verdict: Verdict,
        message: String,
    },
}

impl SubmitOutcome {
    pub const fn is_accepted(&self) -> bool {
        matches!(
            self,
            Self::Accepted { .. } | Self::SkippedAlreadySolved { .. }
        )
    }

    pub fn challenge_id(&self) -> &ChallengeId {
        match self {
            Self::Accepted { challenge_id, .. }
            | Self::Rejected { challenge_id, .. }
            | Self::SkippedAlreadySolved { challenge_id }
            | Self::SkippedBlacklisted { challenge_id, .. }
            | Self::BlockedByFormat { challenge_id, .. }
            | Self::RateLimited { challenge_id, .. }
            | Self::Deferred { challenge_id, .. }
            | Self::Blocked { challenge_id, .. } => challenge_id,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OriginThrottleState {
    pub origin_key: String,
    pub next_allowed_boottime_ms: Option<u64>,
    pub boot_epoch_ms: Option<i64>,
    pub next_allowed_unix_ms: i64,
    pub cooldown_until_boottime_ms: Option<u64>,
    pub cooldown_until_unix_ms: i64,
    pub min_gap_ms: u64,
    pub last_retry_after_secs: Option<u64>,
    pub updated_at_unix: i64,
}

impl Default for OriginThrottleState {
    fn default() -> Self {
        Self {
            origin_key: String::new(),
            next_allowed_boottime_ms: None,
            boot_epoch_ms: None,
            next_allowed_unix_ms: 0,
            cooldown_until_boottime_ms: None,
            cooldown_until_unix_ms: 0,
            min_gap_ms: DEFAULT_SUBMIT_GAP_MS,
            last_retry_after_secs: None,
            updated_at_unix: 0,
        }
    }
}

impl OriginThrottleState {
    pub fn new(origin_key: impl Into<String>, min_gap_ms: u64) -> Self {
        Self {
            origin_key: origin_key.into(),
            next_allowed_boottime_ms: None,
            boot_epoch_ms: None,
            next_allowed_unix_ms: 0,
            cooldown_until_boottime_ms: None,
            cooldown_until_unix_ms: 0,
            min_gap_ms,
            last_retry_after_secs: None,
            updated_at_unix: system_unix_secs(),
        }
    }

    #[cfg(target_os = "linux")]
    #[allow(unsafe_code)]
    pub fn clock_boottime_ms() -> Option<u64> {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let rc = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
        if rc != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0 {
            return None;
        }
        let secs_ms = u64::try_from(ts.tv_sec).ok()?.checked_mul(1000)?;
        let nsec_ms = u64::try_from(ts.tv_nsec).ok()? / 1_000_000;
        secs_ms.checked_add(nsec_ms)
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    #[allow(unsafe_code)]
    pub fn clock_boottime_ms() -> Option<u64> {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
        if rc != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0 {
            return None;
        }
        let secs_ms = u64::try_from(ts.tv_sec).ok()?.checked_mul(1000)?;
        let nsec_ms = u64::try_from(ts.tv_nsec).ok()? / 1_000_000;
        secs_ms.checked_add(nsec_ms)
    }

    #[cfg(not(unix))]
    pub fn clock_boottime_ms() -> Option<u64> {
        None
    }

    pub fn reserve_ticket(
        &mut self,
        now_boottime_ms: Option<u64>,
        now_unix_ms: i64,
        gap_ms: u64,
    ) -> Duration {
        let effective_gap = gap_ms.min(MAX_THROTTLE_WAIT_MS);
        self.min_gap_ms = effective_gap;
        self.updated_at_unix = now_unix_ms.div_euclid(1000);

        let current_boot_epoch =
            now_boottime_ms.and_then(|bt| compute_boot_epoch_ms(now_unix_ms, bt));
        let same_boot = is_same_boot(self.boot_epoch_ms, current_boot_epoch);

        let wait_ms = match (now_boottime_ms, self.next_allowed_boottime_ms) {
            (Some(now_bt), Some(next_bt)) if same_boot => {
                if next_bt <= now_bt {
                    0
                } else {
                    let delta = next_bt.saturating_sub(now_bt);
                    if delta > MAX_THROTTLE_WAIT_MS {
                        bounded_unix_wait_ms(self.next_allowed_unix_ms, now_unix_ms)
                    } else {
                        delta
                    }
                }
            }
            _ => bounded_unix_wait_ms(self.next_allowed_unix_ms, now_unix_ms),
        };

        let clamped_wait = wait_ms.min(MAX_THROTTLE_WAIT_MS);

        if let Some(now_bt) = now_boottime_ms {
            self.next_allowed_boottime_ms =
                Some(now_bt.saturating_add(clamped_wait).saturating_add(effective_gap));
            self.boot_epoch_ms = current_boot_epoch;
        } else {
            self.next_allowed_boottime_ms = None;
            self.boot_epoch_ms = None;
        }

        let next_unix_delta = i64::try_from(clamped_wait.saturating_add(effective_gap))
            .unwrap_or(i64::try_from(MAX_THROTTLE_WAIT_MS).unwrap_or(600_000));
        self.next_allowed_unix_ms = now_unix_ms.saturating_add(next_unix_delta);

        Duration::from_millis(clamped_wait)
    }

    pub fn active_cooldown_wait(
        &self,
        now_boottime_ms: Option<u64>,
        now_unix_ms: i64,
    ) -> Duration {
        let current_boot_epoch =
            now_boottime_ms.and_then(|bt| compute_boot_epoch_ms(now_unix_ms, bt));
        let same_boot = is_same_boot(self.boot_epoch_ms, current_boot_epoch);

        let wait_ms = match (now_boottime_ms, self.cooldown_until_boottime_ms) {
            (Some(now_bt), Some(cd_bt)) if same_boot => {
                if cd_bt <= now_bt {
                    0
                } else {
                    let delta = cd_bt.saturating_sub(now_bt);
                    if delta > MAX_THROTTLE_WAIT_MS {
                        bounded_unix_wait_ms(self.cooldown_until_unix_ms, now_unix_ms)
                    } else {
                        delta
                    }
                }
            }
            _ => bounded_unix_wait_ms(self.cooldown_until_unix_ms, now_unix_ms),
        };
        Duration::from_millis(wait_ms.min(MAX_THROTTLE_WAIT_MS))
    }

    pub fn apply_retry_after(
        &mut self,
        now_boottime_ms: Option<u64>,
        now_unix_ms: i64,
        retry_after_secs: u64,
    ) {
        let delay_ms = retry_after_secs
            .saturating_mul(1000)
            .clamp(1000, MAX_THROTTLE_WAIT_MS);
        self.apply_retry_after_ms(now_boottime_ms, now_unix_ms, delay_ms, Some(retry_after_secs));
    }

    pub fn apply_retry_after_duration(
        &mut self,
        now_boottime_ms: Option<u64>,
        now_unix_ms: i64,
        delay: Duration,
        raw_retry_after_secs: Option<u64>,
    ) {
        let delay_ms = u64::try_from(delay.as_millis())
            .unwrap_or(MAX_THROTTLE_WAIT_MS)
            .clamp(1000, MAX_THROTTLE_WAIT_MS);
        self.apply_retry_after_ms(now_boottime_ms, now_unix_ms, delay_ms, raw_retry_after_secs);
    }

    fn apply_retry_after_ms(
        &mut self,
        now_boottime_ms: Option<u64>,
        now_unix_ms: i64,
        delay_ms: u64,
        raw_retry_after_secs: Option<u64>,
    ) {
        let clamped_delay = delay_ms.clamp(1000, MAX_THROTTLE_WAIT_MS);
        self.last_retry_after_secs = raw_retry_after_secs;
        self.updated_at_unix = now_unix_ms.div_euclid(1000);

        let current_boot_epoch =
            now_boottime_ms.and_then(|bt| compute_boot_epoch_ms(now_unix_ms, bt));
        let same_boot = is_same_boot(self.boot_epoch_ms, current_boot_epoch);

        if let Some(now_bt) = now_boottime_ms {
            let target_bt = now_bt.saturating_add(clamped_delay);
            let current_bt = if same_boot {
                self.next_allowed_boottime_ms.unwrap_or(0)
            } else {
                0
            };
            let current_cd_bt = if same_boot {
                self.cooldown_until_boottime_ms.unwrap_or(0)
            } else {
                0
            };
            self.next_allowed_boottime_ms = Some(current_bt.max(target_bt));
            self.cooldown_until_boottime_ms = Some(current_cd_bt.max(target_bt));
            self.boot_epoch_ms = current_boot_epoch;
        } else {
            self.next_allowed_boottime_ms = None;
            self.cooldown_until_boottime_ms = None;
            self.boot_epoch_ms = None;
        }

        let target_unix =
            now_unix_ms.saturating_add(i64::try_from(clamped_delay).unwrap_or(600_000));
        if target_unix > self.next_allowed_unix_ms {
            self.next_allowed_unix_ms = target_unix;
        }
        if target_unix > self.cooldown_until_unix_ms {
            self.cooldown_until_unix_ms = target_unix;
        }
    }
}

pub(crate) fn compute_boot_epoch_ms(now_unix_ms: i64, now_boottime_ms: u64) -> Option<i64> {
    let bt_i64 = i64::try_from(now_boottime_ms).ok()?;
    now_unix_ms.checked_sub(bt_i64)
}

pub(crate) fn is_same_boot(saved_boot_epoch: Option<i64>, current_boot_epoch: Option<i64>) -> bool {
    match (current_boot_epoch, saved_boot_epoch) {
        (Some(cur), Some(saved)) => cur.abs_diff(saved) <= BOOT_EPOCH_TOLERANCE_MS,
        (Some(_), None) => true,
        _ => false,
    }
}

pub(crate) fn bounded_unix_wait_ms(next_allowed_unix_ms: i64, now_unix_ms: i64) -> u64 {
    let diff = next_allowed_unix_ms.saturating_sub(now_unix_ms);
    if diff <= 0 {
        0
    } else {
        u64::try_from(diff).unwrap_or(MAX_THROTTLE_WAIT_MS).min(MAX_THROTTLE_WAIT_MS)
    }
}

pub(crate) fn normalize_origin_key(platform_url: &str) -> String {
    match Url::parse(platform_url) {
        Ok(parsed) => normalize_origin(&parsed)
            .map(|o| o.to_string())
            .unwrap_or_else(|_| platform_url.trim().to_ascii_lowercase()),
        Err(_) => platform_url.trim().to_ascii_lowercase(),
    }
}

fn positive_jitter_cooldown_delay(retry_after_secs: Option<u64>, default_secs: u64) -> Duration {
    let base_secs = retry_after_secs
        .unwrap_or(default_secs)
        .clamp(1, BACKOFF_CAP_SECS);
    let mut rng = rand::rng();
    let unit = rng.random_range(0.0..=1.0);
    apply_positive_only_429_jitter(Duration::from_secs(base_secs), unit)
        .min(Duration::from_millis(MAX_THROTTLE_WAIT_MS))
}

#[derive(Debug, Clone)]
pub struct OriginCooldownGate {
    locks: ProcessLockManager,
    origin_key: String,
    state_path: PathBuf,
}

impl OriginCooldownGate {
    pub fn new(workspace_dir: &Path, origin_or_url: impl AsRef<str>) -> Self {
        let origin_key = normalize_origin_key(origin_or_url.as_ref());
        let locks = ProcessLockManager::for_workspace(workspace_dir);
        let digest = blake3::hash(origin_key.as_bytes()).to_hex();
        let short: String = digest.as_str().chars().take(16).collect();
        let state_path = locks
            .gates_dir()
            .join(format!("origin_cooldown_{short}.json"));
        Self {
            locks,
            origin_key,
            state_path,
        }
    }

    pub fn origin_key(&self) -> &str {
        &self.origin_key
    }

    pub fn state_path(&self) -> &Path {
        &self.state_path
    }

    pub fn remaining_wait(&self) -> Duration {
        let Some(state) = self.read_state() else {
            return Duration::ZERO;
        };
        state.active_cooldown_wait(OriginThrottleState::clock_boottime_ms(), system_unix_ms())
    }

    pub fn record_rate_limit(&self, retry_after_secs: Option<u64>, default_secs: u64) -> Duration {
        let delay = positive_jitter_cooldown_delay(retry_after_secs, default_secs);
        let _ = self.record_delay(delay, retry_after_secs);
        delay
    }

    pub async fn record_rate_limit_async(
        &self,
        retry_after_secs: Option<u64>,
        default_secs: u64,
    ) -> Duration {
        let delay = positive_jitter_cooldown_delay(retry_after_secs, default_secs);
        let _ = self.record_delay_async(delay, retry_after_secs).await;
        delay
    }

    pub fn record_delay(&self, delay: Duration, raw_retry_after_secs: Option<u64>) -> CtfResult<()> {
        let kind = LockKind::OriginGate(format!("cooldown:{}", self.origin_key));
        let _guard =
            self.locks
                .acquire_with_timeout(&kind, "origin_cooldown", Duration::from_secs(5))?;
        self.apply_and_write_delay(delay, raw_retry_after_secs)
    }

    pub async fn record_delay_async(
        &self,
        delay: Duration,
        raw_retry_after_secs: Option<u64>,
    ) -> CtfResult<()> {
        let kind = LockKind::OriginGate(format!("cooldown:{}", self.origin_key));
        let _guard = acquire_lock_handle_cancelable(
            &self.locks,
            &kind,
            LockWaitSpec {
                op: "origin_cooldown",
                timeout: Duration::from_secs(5),
                poll_interval: Duration::from_millis(CHALLENGE_LOCK_POLL_MS),
                cancel_msg: "origin cooldown lock cancelled",
                timeout_msg: format!(
                    "timed out waiting for origin cooldown lock '{}' after 5s",
                    self.origin_key
                ),
            },
            None,
        )
        .await?;
        self.apply_and_write_delay(delay, raw_retry_after_secs)
    }

    fn apply_and_write_delay(
        &self,
        delay: Duration,
        raw_retry_after_secs: Option<u64>,
    ) -> CtfResult<()> {
        let mut state = self
            .read_state()
            .unwrap_or_else(|| OriginThrottleState::new(self.origin_key.clone(), 0));
        state.apply_retry_after_duration(
            OriginThrottleState::clock_boottime_ms(),
            system_unix_ms(),
            delay,
            raw_retry_after_secs,
        );
        let bytes = serde_json::to_vec(&state)?;
        AtomicFile::write_atomic_with_policy(
            &self.state_path,
            &bytes,
            MODE_PRIVATE,
            SyncPolicy::AtomicNoSync,
        )
    }

    fn read_state(&self) -> Option<OriginThrottleState> {
        let raw = std::fs::read_to_string(&self.state_path).ok()?;
        serde_json::from_str::<OriginThrottleState>(&raw).ok()
    }
}

fn anchor_flag_regex(fmt: &str) -> String {
    let already_anchored = (fmt.starts_with('^') || fmt.starts_with(r"\A"))
        && (fmt.ends_with('$') || fmt.ends_with(r"\z"))
        && !fmt.contains('|');
    if already_anchored {
        fmt.to_owned()
    } else {
        format!("^(?:{fmt})$")
    }
}

fn scrub_echoed_flag(message: &str, flag: &str) -> String {
    if flag.is_empty() || message.is_empty() {
        return message.to_owned();
    }
    let mut scrubbed = message.replace(flag, "<redacted>");
    let form_encoded: String = url::form_urlencoded::byte_serialize(flag.as_bytes()).collect();
    if !form_encoded.is_empty() && form_encoded != flag {
        scrubbed = scrubbed.replace(&form_encoded, "<redacted>");
        let pct20 = form_encoded.replace('+', "%20");
        if pct20 != form_encoded {
            scrubbed = scrubbed.replace(&pct20, "<redacted>");
        }
    }
    scrubbed
}

pub struct SubmitService {
    workspace_dir: PathBuf,
    locks: ProcessLockManager,
    origin_key: String,
    throttle_state_path: PathBuf,
    cooldown_gate: OriginCooldownGate,
}

impl SubmitService {
    pub fn new(workspace_dir: &Path, platform_url: &str) -> CtfResult<Self> {
        let locks = ProcessLockManager::for_workspace(workspace_dir);
        let origin_key = normalize_origin_key(platform_url);
        let digest = blake3::hash(origin_key.as_bytes()).to_hex();
        let short: String = digest.as_str().chars().take(16).collect();
        let throttle_state_path = locks.gates_dir().join(format!("submit_gate_{short}.json"));
        let cooldown_gate = OriginCooldownGate::new(workspace_dir, &origin_key);
        Ok(Self {
            workspace_dir: workspace_dir.to_path_buf(),
            locks,
            origin_key,
            throttle_state_path,
            cooldown_gate,
        })
    }

    pub fn workspace_dir(&self) -> &Path {
        &self.workspace_dir
    }

    pub fn origin_key(&self) -> &str {
        &self.origin_key
    }

    pub fn active_cooldown_remaining(&self) -> Duration {
        let local = self
            .read_throttle_state()
            .map(|s| {
                s.active_cooldown_wait(OriginThrottleState::clock_boottime_ms(), system_unix_ms())
            })
            .unwrap_or(Duration::ZERO);
        local.max(self.cooldown_gate.remaining_wait())
    }

    pub fn validate_flag_against_format(
        flag: &str,
        expected_format: Option<&str>,
        prompt_policy: PromptPolicy,
        force: bool,
    ) -> CtfResult<Option<String>> {
        if force {
            return Ok(None);
        }

        let Some(fmt) = expected_format.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(Some(match prompt_policy {
                PromptPolicy::Interactive => {
                    String::from("flag format is unknown; provide --flag-format or enter interactively")
                }
                PromptPolicy::NonInteractive => {
                    String::from("flag format is unknown in non-interactive mode; pass --flag-format or --force")
                }
            }));
        };

        let anchored = anchor_flag_regex(fmt);
        let regex = RegexBuilder::new(&anchored)
            .size_limit(FLAG_REGEX_SIZE_LIMIT_BYTES)
            .dfa_size_limit(FLAG_REGEX_SIZE_LIMIT_BYTES)
            .build()
            .map_err(|err| {
                CtfError::validation("flag_format", format!("invalid flag format regex '{fmt}': {err}"))
            })?;
        if !regex.is_match(flag) {
            return Ok(Some(format!("flag does not match required format '{fmt}'")));
        }
        Ok(None)
    }

    pub async fn submit(
        &self,
        platform: &dyn CtfPlatform,
        db: &WorkspaceDb,
        challenge_ref: &str,
        flag: &str,
        options: &SubmitOptions,
    ) -> CtfResult<SubmitOutcome> {
        self.submit_with_cancel(platform, db, challenge_ref, flag, options, None)
            .await
    }

    pub async fn submit_with_cancel(
        &self,
        platform: &dyn CtfPlatform,
        db: &WorkspaceDb,
        challenge_ref: &str,
        flag: &str,
        options: &SubmitOptions,
        cancel: Option<&CancellationToken>,
    ) -> CtfResult<SubmitOutcome> {
        if cancel.is_some_and(CancellationToken::is_cancelled) {
            return Err(CtfError::cancelled("flag submission cancelled"));
        }

        let trimmed_flag = flag.trim();
        if trimmed_flag.is_empty() {
            return Err(CtfError::validation("flag", "flag must not be empty"));
        }

        let (challenge_id, flag_digest) = {
            let challenge = db.find_challenge(challenge_ref)?;
            if challenge.solve_state == SolveState::SolvedByMe && !options.force {
                return Ok(SubmitOutcome::SkippedAlreadySolved {
                    challenge_id: challenge.id,
                });
            }

            let resolved_format = match &options.explicit_flag_format {
                Some(explicit) if !explicit.trim().is_empty() => Some(explicit.trim().to_owned()),
                _ => db.get_meta("flag_format")?,
            };

            if let Some(reason) = Self::validate_flag_against_format(
                trimmed_flag,
                resolved_format.as_deref(),
                options.prompt_policy,
                options.force,
            )? {
                let needs_interactive_prompt = resolved_format.is_none()
                    && options.prompt_policy == PromptPolicy::Interactive;
                return Ok(SubmitOutcome::BlockedByFormat {
                    challenge_id: challenge.id,
                    expected_format: resolved_format,
                    needs_interactive_prompt,
                    reason,
                });
            }

            let digest = digest_flag(trimmed_flag);
            if !options.force
                && let Some(prev) = db.check_submit_history(&challenge.id, &digest)?
            {
                if prev.verdict.is_accepted() {
                    return Ok(SubmitOutcome::SkippedAlreadySolved {
                        challenge_id: challenge.id,
                    });
                }
                if prev.verdict == Verdict::Incorrect {
                    return Ok(SubmitOutcome::SkippedBlacklisted {
                        challenge_id: challenge.id,
                        previous_verdict: prev.verdict,
                    });
                }
            }

            (challenge.id, digest)
        };

        self.wait_for_origin_slot_cancelable(options.min_gap_ms, cancel)
            .await?;

        let _challenge_guard = self.acquire_challenge_lock(&challenge_id, cancel).await?;

        if cancel.is_some_and(CancellationToken::is_cancelled) {
            return Err(CtfError::cancelled("flag submission cancelled before transmit"));
        }

        if !options.force {
            if let Some(fresh_ch) = db.get_challenge(&challenge_id)?
                && fresh_ch.solve_state == SolveState::SolvedByMe
            {
                return Ok(SubmitOutcome::SkippedAlreadySolved { challenge_id });
            }
            if let Some(prev) = db.check_submit_history(&challenge_id, &flag_digest)? {
                if prev.verdict.is_accepted() {
                    return Ok(SubmitOutcome::SkippedAlreadySolved { challenge_id });
                }
                if prev.verdict == Verdict::Incorrect {
                    return Ok(SubmitOutcome::SkippedBlacklisted {
                        challenge_id,
                        previous_verdict: prev.verdict,
                    });
                }
            }
        }

        let result = match platform.submit_flag(&challenge_id, trimmed_flag).await {
            Ok(res) => res,
            Err(err @ CtfError::RateLimited {
                retry_after_secs, ..
            }) => {
                let cooldown = retry_after_secs.unwrap_or(DEFAULT_RATE_LIMIT_COOLDOWN_SECS);
                let _ = self.record_rate_limit_cooldown_async(cooldown).await;
                return Err(err);
            }
            Err(err) => return Err(err),
        };
        self.commit_verdict(db, &challenge_id, trimmed_flag, &flag_digest, &result)
            .await
    }

    async fn wait_for_origin_slot_cancelable(
        &self,
        min_gap_ms: u64,
        cancel: Option<&CancellationToken>,
    ) -> CtfResult<()> {
        let started = Instant::now();
        let max_total = Duration::from_millis(MAX_THROTTLE_WAIT_MS);
        loop {
            let pre_cd = self.active_cooldown_remaining();
            if !pre_cd.is_zero() {
                let budget_left = max_total.saturating_sub(started.elapsed());
                if budget_left.is_zero() {
                    return Err(CtfError::rate_limited(
                        Some(pre_cd.as_secs().max(1)),
                        "origin rate-limit cooldown exceeded maximum wait budget",
                    ));
                }
                sleep_cancelable(pre_cd.min(budget_left), cancel).await?;
                continue;
            }

            let wait_duration = self
                .reserve_origin_ticket_async(min_gap_ms, cancel)
                .await?;
            if !wait_duration.is_zero() {
                let budget_left = max_total.saturating_sub(started.elapsed());
                if budget_left.is_zero() {
                    return Err(CtfError::rate_limited(
                        Some(wait_duration.as_secs().max(1)),
                        "origin throttle wait exceeded maximum wait budget",
                    ));
                }
                sleep_cancelable(wait_duration.min(budget_left), cancel).await?;
            }

            let post_cd = self.active_cooldown_remaining();
            if post_cd.is_zero() {
                return Ok(());
            }
            let budget_left = max_total.saturating_sub(started.elapsed());
            if budget_left.is_zero() {
                return Err(CtfError::rate_limited(
                    Some(post_cd.as_secs().max(1)),
                    "origin rate-limit cooldown exceeded maximum wait budget",
                ));
            }
            sleep_cancelable(post_cd.min(budget_left), cancel).await?;
        }
    }

    async fn acquire_lock_cancelable(
        &self,
        kind: &LockKind,
        op: &str,
        timeout: Duration,
        cancel_msg: &str,
        timeout_msg: String,
        cancel: Option<&CancellationToken>,
    ) -> CtfResult<ProcessLockGuard> {
        acquire_lock_handle_cancelable(
            &self.locks,
            kind,
            LockWaitSpec {
                op,
                timeout,
                poll_interval: Duration::from_millis(CHALLENGE_LOCK_POLL_MS),
                cancel_msg,
                timeout_msg,
            },
            cancel,
        )
        .await
    }

    async fn acquire_challenge_lock(
        &self,
        challenge_id: &ChallengeId,
        cancel: Option<&CancellationToken>,
    ) -> CtfResult<ProcessLockGuard> {
        let lock_key = format!(
            "submit_challenge:{}:{}",
            self.workspace_dir.to_string_lossy(),
            challenge_id.as_str()
        );
        let kind = LockKind::OriginGate(lock_key);
        self.acquire_lock_cancelable(
            &kind,
            "submit_challenge",
            Duration::from_secs(CHALLENGE_LOCK_TIMEOUT_SECS),
            "flag submission cancelled while waiting for challenge lock",
            format!(
                "timed out waiting for per-challenge submit lock '{}' after {}s",
                challenge_id, CHALLENGE_LOCK_TIMEOUT_SECS
            ),
            cancel,
        )
        .await
    }

    pub fn reserve_origin_ticket(&self, min_gap_ms: u64) -> CtfResult<Duration> {
        let kind = LockKind::OriginGate(self.origin_key.clone());
        let _guard =
            self.locks
                .acquire_with_timeout(&kind, "submit_ticket", Duration::from_secs(10))?;

        let mut state = self.read_throttle_state().unwrap_or_else(|| {
            OriginThrottleState::new(self.origin_key.clone(), min_gap_ms)
        });
        let wait = state.reserve_ticket(
            OriginThrottleState::clock_boottime_ms(),
            system_unix_ms(),
            min_gap_ms,
        );
        self.write_throttle_state(&state)?;
        Ok(wait)
    }

    pub async fn reserve_origin_ticket_async(
        &self,
        min_gap_ms: u64,
        cancel: Option<&CancellationToken>,
    ) -> CtfResult<Duration> {
        let kind = LockKind::OriginGate(self.origin_key.clone());
        let _guard = self
            .acquire_lock_cancelable(
                &kind,
                "submit_ticket",
                Duration::from_secs(10),
                "flag submission cancelled while waiting for origin throttle lock",
                format!(
                    "timed out waiting for origin submit lock '{}' after 10s",
                    self.origin_key
                ),
                cancel,
            )
            .await?;

        let mut state = self.read_throttle_state().unwrap_or_else(|| {
            OriginThrottleState::new(self.origin_key.clone(), min_gap_ms)
        });
        let wait = state.reserve_ticket(
            OriginThrottleState::clock_boottime_ms(),
            system_unix_ms(),
            min_gap_ms,
        );
        self.write_throttle_state(&state)?;
        Ok(wait)
    }

    pub fn record_rate_limit_cooldown(&self, retry_after_secs: u64) -> CtfResult<()> {
        let delay = positive_jitter_cooldown_delay(Some(retry_after_secs), DEFAULT_RATE_LIMIT_COOLDOWN_SECS);
        let kind = LockKind::OriginGate(self.origin_key.clone());
        {
            let _guard =
                self.locks
                    .acquire_with_timeout(&kind, "submit_cooldown", Duration::from_secs(5))?;

            let mut state = self.read_throttle_state().unwrap_or_else(|| {
                OriginThrottleState::new(self.origin_key.clone(), DEFAULT_SUBMIT_GAP_MS)
            });
            state.apply_retry_after_duration(
                OriginThrottleState::clock_boottime_ms(),
                system_unix_ms(),
                delay,
                Some(retry_after_secs),
            );
            self.write_throttle_state(&state)?;
        }
        let _ = self.cooldown_gate.record_delay(delay, Some(retry_after_secs));
        Ok(())
    }

    pub async fn record_rate_limit_cooldown_async(&self, retry_after_secs: u64) -> CtfResult<()> {
        let delay = positive_jitter_cooldown_delay(Some(retry_after_secs), DEFAULT_RATE_LIMIT_COOLDOWN_SECS);
        let kind = LockKind::OriginGate(self.origin_key.clone());
        {
            let _guard = self
                .acquire_lock_cancelable(
                    &kind,
                    "submit_cooldown",
                    Duration::from_secs(5),
                    "rate limit cooldown recording cancelled",
                    format!(
                        "timed out waiting for origin cooldown lock '{}' after 5s",
                        self.origin_key
                    ),
                    None,
                )
                .await?;

            let mut state = self.read_throttle_state().unwrap_or_else(|| {
                OriginThrottleState::new(self.origin_key.clone(), DEFAULT_SUBMIT_GAP_MS)
            });
            state.apply_retry_after_duration(
                OriginThrottleState::clock_boottime_ms(),
                system_unix_ms(),
                delay,
                Some(retry_after_secs),
            );
            self.write_throttle_state(&state)?;
        }
        let _ = self
            .cooldown_gate
            .record_delay_async(delay, Some(retry_after_secs))
            .await;
        Ok(())
    }

    async fn commit_verdict(
        &self,
        db: &WorkspaceDb,
        challenge_id: &ChallengeId,
        flag: &str,
        flag_digest: &str,
        result: &SubmitResult,
    ) -> CtfResult<SubmitOutcome> {
        let preview = preview_flag(flag);
        let safe_message = scrub_echoed_flag(&result.message, flag);
        let verdict = result.verdict;

        let current_challenge = db.transaction(|tx_db| {
            tx_db.record_submit(
                challenge_id,
                flag_digest,
                &preview,
                verdict,
                &safe_message,
            )?;

            let ch = tx_db.get_challenge(challenge_id)?;
            let current_flag_state = ch
                .as_ref()
                .map(|c| c.flag_state)
                .unwrap_or(FlagState::None);
            let current_solve_state = ch
                .as_ref()
                .map(|c| c.solve_state)
                .unwrap_or(SolveState::Unsolved);

            match verdict {
                Verdict::Correct => {
                    tx_db.set_solve_state(challenge_id, SolveState::SolvedByMe)?;
                    tx_db.set_flag_state(challenge_id, FlagState::SubmittedCorrect)?;
                    Self::cleanup_post_accept_db(tx_db, challenge_id);
                }
                Verdict::AlreadySolved => {
                    if current_solve_state == SolveState::Unsolved {
                        tx_db.set_solve_state(challenge_id, SolveState::SolvedByMe)?;
                    }
                    tx_db.set_flag_state(challenge_id, FlagState::SubmittedCorrect)?;
                    Self::cleanup_post_accept_db(tx_db, challenge_id);
                }
                Verdict::Incorrect if current_flag_state != FlagState::SubmittedCorrect => {
                    tx_db.set_flag_state(challenge_id, FlagState::SubmittedWrong)?;
                }
                _ => {}
            }

            Ok(ch)
        })?;

        match verdict {
            Verdict::Correct => {
                self.cleanup_post_accept(db, current_challenge.as_ref());
                Ok(SubmitOutcome::Accepted {
                    challenge_id: challenge_id.clone(),
                    verdict: Verdict::Correct,
                    message: safe_message,
                })
            }
            Verdict::AlreadySolved => {
                self.cleanup_post_accept(db, current_challenge.as_ref());
                Ok(SubmitOutcome::Accepted {
                    challenge_id: challenge_id.clone(),
                    verdict: Verdict::AlreadySolved,
                    message: safe_message,
                })
            }
            Verdict::Incorrect => Ok(SubmitOutcome::Rejected {
                challenge_id: challenge_id.clone(),
                verdict: Verdict::Incorrect,
                message: safe_message,
            }),
            Verdict::RateLimited => {
                let cooldown = result
                    .retry_after_secs
                    .unwrap_or(DEFAULT_RATE_LIMIT_COOLDOWN_SECS);
                let _ = self.record_rate_limit_cooldown_async(cooldown).await;
                Ok(SubmitOutcome::RateLimited {
                    challenge_id: challenge_id.clone(),
                    retry_after_secs: result.retry_after_secs,
                    message: safe_message,
                })
            }
            Verdict::EventNotStarted | Verdict::EventPaused => Ok(SubmitOutcome::Deferred {
                challenge_id: challenge_id.clone(),
                verdict,
                message: safe_message,
            }),
            Verdict::EventClosed
            | Verdict::AuthFailed
            | Verdict::CheatDetected
            | Verdict::ChallengeNotFound => Ok(SubmitOutcome::Blocked {
                challenge_id: challenge_id.clone(),
                verdict,
                message: safe_message,
            }),
            Verdict::Unknown => Ok(SubmitOutcome::Rejected {
                challenge_id: challenge_id.clone(),
                verdict: Verdict::Unknown,
                message: safe_message,
            }),
        }
    }

    fn cleanup_post_accept_db(db: &WorkspaceDb, challenge_id: &ChallengeId) {
        let _ = db.remove_hoarded_flag(challenge_id);
        let _ = db.delete_keepalive(challenge_id);
    }

    fn cleanup_post_accept(
        &self,
        db: &WorkspaceDb,
        challenge: Option<&Challenge>,
    ) {
        if let Some(ch) = challenge {
            let rel_flag_path = resolve_challenge_flag_rel_path(ch);
            let _ = remove_contained_file_if_present(&self.workspace_dir, &rel_flag_path);
        }
        if self.workspace_dir.is_dir()
            && let Ok(all_challenges) = db.list_challenges()
        {
            let platform_name = db
                .get_meta("summary_title")
                .ok()
                .flatten()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| db.get_meta("platform_name").ok().flatten());
            let platform_url = db.get_meta("platform_url").ok().flatten();
            let _ = WorkspaceBuilder::refresh_summary_from_db(
                &self.workspace_dir,
                platform_name.as_deref(),
                platform_url.as_deref(),
                &all_challenges,
            );
        }
    }

    fn read_throttle_state(&self) -> Option<OriginThrottleState> {
        let raw = std::fs::read_to_string(&self.throttle_state_path).ok()?;
        serde_json::from_str::<OriginThrottleState>(&raw).ok()
    }

    fn write_throttle_state(&self, state: &OriginThrottleState) -> CtfResult<()> {
        let bytes = serde_json::to_vec(state)?;
        AtomicFile::write_atomic_with_policy(
            &self.throttle_state_path,
            &bytes,
            MODE_PRIVATE,
            SyncPolicy::AtomicNoSync,
        )
    }
}

pub(crate) struct LockWaitSpec<'a> {
    pub op: &'a str,
    pub timeout: Duration,
    pub poll_interval: Duration,
    pub cancel_msg: &'a str,
    pub timeout_msg: String,
}

pub(crate) async fn acquire_lock_handle_cancelable(
    locks: &ProcessLockManager,
    kind: &LockKind,
    spec: LockWaitSpec<'_>,
    cancel: Option<&CancellationToken>,
) -> CtfResult<ProcessLockGuard> {
    let deadline = Instant::now().checked_add(spec.timeout);
    let mut handle = locks.open_handle(kind)?;

    loop {
        if cancel.is_some_and(CancellationToken::is_cancelled) {
            return Err(CtfError::cancelled(spec.cancel_msg));
        }
        if locks.try_lock_handle(&mut handle, spec.op)? {
            return handle
                .into_guard()
                .ok_or_else(|| CtfError::storage("lock handle missing guard after lock"));
        }
        let now = Instant::now();
        if let Some(dl) = deadline {
            if now >= dl {
                return Err(CtfError::storage(spec.timeout_msg));
            }
            let step = spec.poll_interval.min(dl.saturating_duration_since(now));
            sleep_cancelable(step, cancel).await?;
        } else {
            sleep_cancelable(spec.poll_interval, cancel).await?;
        }
    }
}

pub(crate) async fn sleep_cancelable(
    duration: Duration,
    cancel: Option<&CancellationToken>,
) -> CtfResult<()> {
    if duration.is_zero() {
        return Ok(());
    }
    match cancel {
        Some(tok) => {
            tokio::select! {
                _ = tok.cancelled() => {
                    Err(CtfError::cancelled("flag submission cancelled during wait"))
                }
                _ = tokio::time::sleep(duration) => Ok(()),
            }
        }
        None => {
            tokio::time::sleep(duration).await;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_throttle_virtual_clock_and_retry_after_bounds() {
        let mut state = OriginThrottleState::new("https://ctf.example", 5_000);
        let t0_boot = Some(100_000u64);
        let t0_unix = 1_750_000_000_000i64;

        let w1 = state.reserve_ticket(t0_boot, t0_unix, 5_000);
        assert_eq!(w1, Duration::ZERO);
        assert_eq!(state.next_allowed_boottime_ms, Some(105_000));

        let w2 = state.reserve_ticket(Some(101_000), t0_unix + 1_000, 5_000);
        assert_eq!(w2, Duration::from_millis(4_000));
        assert_eq!(state.next_allowed_boottime_ms, Some(110_000));

        state.apply_retry_after(Some(102_000), t0_unix + 2_000, 30);
        assert_eq!(state.next_allowed_boottime_ms, Some(132_000));

        let w3 = state.reserve_ticket(Some(102_000), t0_unix + 2_000, 5_000);
        assert_eq!(w3, Duration::from_secs(30));

        state.next_allowed_boottime_ms = Some(9_999_999_999);
        state.next_allowed_unix_ms = t0_unix + 4_000;
        let reboot_wait = state.reserve_ticket(Some(1_000), t0_unix + 1_000, 5_000);
        assert_eq!(reboot_wait, Duration::from_secs(3));
    }

    #[test]
    fn prompt_policy_blocks_unknown_format_unless_forced() -> CtfResult<()> {
        let non_inter = SubmitService::validate_flag_against_format(
            "FLAG{abc}",
            None,
            PromptPolicy::NonInteractive,
            false,
        )?;
        assert!(non_inter.is_some());

        let forced = SubmitService::validate_flag_against_format(
            "FLAG{abc}",
            None,
            PromptPolicy::NonInteractive,
            true,
        )?;
        assert!(forced.is_none());

        let matched = SubmitService::validate_flag_against_format(
            "PTITCTF{hello_world}",
            Some("^PTITCTF\\{.+\\}$"),
            PromptPolicy::NonInteractive,
            false,
        )?;
        assert!(matched.is_none());

        let mismatch = SubmitService::validate_flag_against_format(
            "WRONG{hello}",
            Some("^PTITCTF\\{.+\\}$"),
            PromptPolicy::NonInteractive,
            false,
        )?;
        assert!(mismatch.is_some());
        Ok(())
    }

    struct MockSubmitPlatform {
        verdict: Verdict,
        retry_after: Option<u64>,
    }

    impl CtfPlatform for MockSubmitPlatform {
        fn info(&self) -> ctf_core::models::PlatformInfo {
            ctf_core::models::PlatformInfo {
                platform_key: String::from("mock"),
                display_name: String::from("Mock CTF"),
                base_url: String::from("https://mock.ctf.example"),
                ..ctf_core::models::PlatformInfo::default()
            }
        }

        fn authenticate(&self) -> ctf_platform::traits::BoxFuture<'_, CtfResult<bool>> {
            Box::pin(async { Ok(true) })
        }

        fn fetch_challenges(
            &self,
        ) -> ctf_platform::traits::BoxFuture<'_, CtfResult<Vec<ctf_core::models::Challenge>>> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn submit_flag<'a>(
            &'a self,
            _challenge_id: &'a ChallengeId,
            _flag: &'a str,
        ) -> ctf_platform::traits::BoxFuture<'a, CtfResult<SubmitResult>> {
            let verdict = self.verdict;
            let retry_after = self.retry_after;
            Box::pin(async move {
                Ok(SubmitResult {
                    verdict,
                    message: String::from("mock response"),
                    retry_after_secs: retry_after,
                    http_status: if verdict == Verdict::RateLimited { 429 } else { 200 },
                    csrf_expired: false,
                })
            })
        }
    }

    #[tokio::test]
    async fn two_phase_cas_submit_records_history_and_blocks_duplicate_wrong() -> CtfResult<()> {
        let ws = tempfile::tempdir()?;
        let db = WorkspaceDb::open(ws.path())?;
        db.set_meta("flag_format", r"^FLAG\{.+\}$")?;
        let ch = ctf_core::models::Challenge {
            id: ChallengeId::from("7"),
            name: String::from("Web Warmup"),
            category: String::from("Web"),
            canonical_category: String::from("web"),
            ..ctf_core::models::Challenge::default()
        };
        db.upsert_challenge(&ch)?;

        let unique_origin = format!("https://mock-{}.ctf.example", uuid::Uuid::new_v4());
        let service = SubmitService::new(ws.path(), &unique_origin)?;
        let opts = SubmitOptions {
            force: false,
            explicit_flag_format: None,
            prompt_policy: PromptPolicy::NonInteractive,
            min_gap_ms: 0,
        };

        let wrong_plat = MockSubmitPlatform {
            verdict: Verdict::Incorrect,
            retry_after: None,
        };
        let first = service
            .submit(&wrong_plat, &db, "Web Warmup", "FLAG{wrong_1}", &opts)
            .await?;
        assert!(matches!(
            first,
            SubmitOutcome::Rejected {
                verdict: Verdict::Incorrect,
                ..
            }
        ));

        let second = service
            .submit(&wrong_plat, &db, "7", "FLAG{wrong_1}", &opts)
            .await?;
        assert!(matches!(second, SubmitOutcome::SkippedBlacklisted { .. }));

        let ok_plat = MockSubmitPlatform {
            verdict: Verdict::Correct,
            retry_after: None,
        };
        let third = service
            .submit(&ok_plat, &db, "7", "FLAG{real_flag}", &opts)
            .await?;
        assert!(matches!(
            third,
            SubmitOutcome::Accepted {
                verdict: Verdict::Correct,
                ..
            }
        ));

        let fourth = service
            .submit(&ok_plat, &db, "7", "FLAG{another}", &opts)
            .await?;
        assert!(matches!(fourth, SubmitOutcome::SkippedAlreadySolved { .. }));
        Ok(())
    }

    #[test]
    fn short_uptime_reboot_detected_via_boot_epoch_ms() {
        let mut state = OriginThrottleState::new("https://ctf.example", 5_000);
        let t0_unix = 1_750_000_000_000i64;

        let w1 = state.reserve_ticket(Some(200_000), t0_unix, 5_000);
        assert_eq!(w1, Duration::ZERO);
        assert_eq!(state.next_allowed_boottime_ms, Some(205_000));
        assert_eq!(state.boot_epoch_ms, Some(t0_unix - 200_000));

        let reboot_wait = state.reserve_ticket(Some(30_000), t0_unix + 60_000, 5_000);
        assert_eq!(reboot_wait, Duration::ZERO);
        assert_eq!(state.boot_epoch_ms, Some(t0_unix + 30_000));
        assert_eq!(state.next_allowed_boottime_ms, Some(35_000));
    }

    #[test]
    fn anchored_flag_regex_blocks_partial_matches_and_force_skips_invalid_regex() -> CtfResult<()> {
        let partial = SubmitService::validate_flag_against_format(
            "prefix FLAG{ok} suffix",
            Some(r"FLAG\{.+\}"),
            PromptPolicy::NonInteractive,
            false,
        )?;
        assert!(partial.is_some());

        let exact = SubmitService::validate_flag_against_format(
            "FLAG{ok}",
            Some(r"FLAG\{.+\}"),
            PromptPolicy::NonInteractive,
            false,
        )?;
        assert!(exact.is_none());

        let alt_bypass = SubmitService::validate_flag_against_format(
            "garbage_bar",
            Some(r"^foo|bar$"),
            PromptPolicy::NonInteractive,
            false,
        )?;
        assert!(alt_bypass.is_some());

        let broken_no_force = SubmitService::validate_flag_against_format(
            "FLAG{ok}",
            Some("[unclosed("),
            PromptPolicy::NonInteractive,
            false,
        );
        assert!(broken_no_force.is_err());

        let broken_forced = SubmitService::validate_flag_against_format(
            "FLAG{ok}",
            Some("[unclosed("),
            PromptPolicy::NonInteractive,
            true,
        )?;
        assert!(broken_forced.is_none());
        Ok(())
    }

    struct EchoingPlatform {
        verdict: Verdict,
        calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl CtfPlatform for EchoingPlatform {
        fn info(&self) -> ctf_core::models::PlatformInfo {
            ctf_core::models::PlatformInfo {
                platform_key: String::from("mock"),
                display_name: String::from("Mock CTF"),
                base_url: String::from("https://mock.ctf.example"),
                ..ctf_core::models::PlatformInfo::default()
            }
        }

        fn authenticate(&self) -> ctf_platform::traits::BoxFuture<'_, CtfResult<bool>> {
            Box::pin(async { Ok(true) })
        }

        fn fetch_challenges(
            &self,
        ) -> ctf_platform::traits::BoxFuture<'_, CtfResult<Vec<Challenge>>> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn submit_flag<'a>(
            &'a self,
            _challenge_id: &'a ChallengeId,
            flag: &'a str,
        ) -> ctf_platform::traits::BoxFuture<'a, CtfResult<SubmitResult>> {
            let verdict = self.verdict;
            let calls = std::sync::Arc::clone(&self.calls);
            let echoed = format!("server rejected flag '{flag}'");
            Box::pin(async move {
                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(SubmitResult {
                    verdict,
                    message: echoed,
                    retry_after_secs: None,
                    http_status: 200,
                    csrf_expired: false,
                })
            })
        }
    }

    #[tokio::test]
    async fn post_accept_cleans_hoard_and_flag_txt_preserves_team_solve_and_refreshes_summary()
    -> CtfResult<()> {
        let ws = tempfile::tempdir()?;
        let db = WorkspaceDb::open(ws.path())?;
        db.set_meta("flag_format", r"^FLAG\{.+\}$")?;
        db.set_meta("platform_name", "Summary CTF")?;
        db.set_meta("platform_url", "https://mock.ctf.example")?;
        let ch = Challenge {
            id: ChallengeId::from("21"),
            name: String::from("Team Pwn"),
            category: String::from("Pwn"),
            canonical_category: String::from("pwn"),
            points: 400,
            solve_state: SolveState::SolvedByTeam,
            local_dir: Some(String::from("pwn/Team_Pwn")),
            ..Challenge::default()
        };
        db.upsert_challenge(&ch)?;

        crate::live::hoard::HoardService::stash(&db, ws.path(), "21", "FLAG{team_secret}", false)?;
        let flag_file = ws.path().join("pwn/Team_Pwn/flag.txt");
        assert!(flag_file.is_file());

        let unique_origin = format!("https://mock-{}.ctf.example", uuid::Uuid::new_v4());
        let service = SubmitService::new(ws.path(), &unique_origin)?;
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let plat = EchoingPlatform {
            verdict: Verdict::AlreadySolved,
            calls: std::sync::Arc::clone(&calls),
        };
        let opts = SubmitOptions {
            force: false,
            explicit_flag_format: None,
            prompt_policy: PromptPolicy::NonInteractive,
            min_gap_ms: 0,
        };

        let out = service
            .submit(&plat, &db, "21", "FLAG{team_secret}", &opts)
            .await?;
        assert!(matches!(
            out,
            SubmitOutcome::Accepted {
                verdict: Verdict::AlreadySolved,
                ..
            }
        ));
        assert!(!flag_file.exists());
        assert!(db.get_hoarded_flag(&ChallengeId::from("21"))?.is_none());

        let reloaded = db
            .get_challenge(&ChallengeId::from("21"))?
            .ok_or_else(|| CtfError::internal("challenge missing"))?;
        assert_eq!(reloaded.solve_state, SolveState::SolvedByTeam);
        assert_eq!(reloaded.flag_state, FlagState::SubmittedCorrect);

        let history = db.list_submit_history(Some(&ChallengeId::from("21")), 5)?;
        let rec = history
            .first()
            .ok_or_else(|| CtfError::internal("history missing"))?;
        assert!(!rec.message.contains("FLAG{team_secret}"));
        assert!(rec.message.contains("<redacted>"));

        let summary = std::fs::read_to_string(ws.path().join("SUMMARY.md"))?;
        assert!(summary.contains("Summary CTF"));
        assert!(summary.contains("solved_by_team"));

        let wrong_plat = EchoingPlatform {
            verdict: Verdict::Incorrect,
            calls: std::sync::Arc::clone(&calls),
        };
        let forced_opts = SubmitOptions {
            force: true,
            explicit_flag_format: None,
            prompt_policy: PromptPolicy::NonInteractive,
            min_gap_ms: 0,
        };
        let _ = service
            .submit(&wrong_plat, &db, "21", "FLAG{late_wrong}", &forced_opts)
            .await?;
        let after_wrong = db
            .get_challenge(&ChallengeId::from("21"))?
            .ok_or_else(|| CtfError::internal("challenge missing"))?;
        assert_eq!(after_wrong.flag_state, FlagState::SubmittedCorrect);

        Ok(())
    }

    #[tokio::test]
    async fn throttle_wait_is_cancelable() -> CtfResult<()> {
        let ws = tempfile::tempdir()?;
        let db = WorkspaceDb::open(ws.path())?;
        db.set_meta("flag_format", r"^FLAG\{.+\}$")?;
        let ch = Challenge {
            id: ChallengeId::from("31"),
            name: String::from("Cancel Me"),
            category: String::from("Misc"),
            canonical_category: String::from("misc"),
            ..Challenge::default()
        };
        db.upsert_challenge(&ch)?;

        let unique_origin = format!("https://cancel-{}.ctf.example", uuid::Uuid::new_v4());
        let service = SubmitService::new(ws.path(), &unique_origin)?;
        let _ = service.reserve_origin_ticket(10_000)?;

        let token = CancellationToken::new();
        let token_c = token.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            token_c.cancel();
        });

        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let plat = EchoingPlatform {
            verdict: Verdict::Correct,
            calls: std::sync::Arc::clone(&calls),
        };
        let opts = SubmitOptions {
            force: false,
            explicit_flag_format: None,
            prompt_policy: PromptPolicy::NonInteractive,
            min_gap_ms: 10_000,
        };

        let res = service
            .submit_with_cancel(&plat, &db, "31", "FLAG{cancel_test}", &opts, Some(&token))
            .await;
        let _ = std::fs::remove_file(&service.throttle_state_path);
        assert!(matches!(res, Err(CtfError::Cancelled { .. })));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        Ok(())
    }

    #[tokio::test]
    async fn recheck_after_throttle_skips_duplicate_network_submit() -> CtfResult<()> {
        let ws = tempfile::tempdir()?;
        let db = WorkspaceDb::open(ws.path())?;
        db.set_meta("flag_format", r"^FLAG\{.+\}$")?;
        let ch = Challenge {
            id: ChallengeId::from("41"),
            name: String::from("Race Chall"),
            category: String::from("Crypto"),
            canonical_category: String::from("crypto"),
            ..Challenge::default()
        };
        db.upsert_challenge(&ch)?;

        let unique_origin = format!("https://race-{}.ctf.example", uuid::Uuid::new_v4());
        let service = SubmitService::new(ws.path(), &unique_origin)?;
        let other_db = WorkspaceDb::open(ws.path())?;
        let _ = service.reserve_origin_ticket(1_500)?;

        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let _ = other_db.set_solve_state(&ChallengeId::from("41"), SolveState::SolvedByMe);
        });

        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let plat = EchoingPlatform {
            verdict: Verdict::Correct,
            calls: std::sync::Arc::clone(&calls),
        };
        let opts = SubmitOptions {
            force: false,
            explicit_flag_format: None,
            prompt_policy: PromptPolicy::NonInteractive,
            min_gap_ms: 1_500,
        };

        let out = service
            .submit(&plat, &db, "41", "FLAG{raced}", &opts)
            .await?;
        let _ = std::fs::remove_file(&service.throttle_state_path);
        assert!(
            matches!(out, SubmitOutcome::SkippedAlreadySolved { .. }),
            "expected SkippedAlreadySolved, got {out:?}"
        );
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        Ok(())
    }

    struct TransportRateLimitPlatform;

    impl CtfPlatform for TransportRateLimitPlatform {
        fn info(&self) -> ctf_core::models::PlatformInfo {
            ctf_core::models::PlatformInfo {
                platform_key: String::from("mock"),
                display_name: String::from("Mock RL"),
                base_url: String::from("https://mock-rl.ctf.example"),
                ..ctf_core::models::PlatformInfo::default()
            }
        }

        fn authenticate(&self) -> ctf_platform::traits::BoxFuture<'_, CtfResult<bool>> {
            Box::pin(async { Ok(true) })
        }

        fn fetch_challenges(
            &self,
        ) -> ctf_platform::traits::BoxFuture<'_, CtfResult<Vec<Challenge>>> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn submit_flag<'a>(
            &'a self,
            _challenge_id: &'a ChallengeId,
            _flag: &'a str,
        ) -> ctf_platform::traits::BoxFuture<'a, CtfResult<SubmitResult>> {
            Box::pin(async { Err(CtfError::rate_limited(Some(10), "http 429")) })
        }
    }

    #[tokio::test]
    async fn post_accept_deletes_keepalive_tracker_and_commits_atomically() -> CtfResult<()> {
        let ws = tempfile::tempdir()?;
        let db = WorkspaceDb::open(ws.path())?;
        db.set_meta("flag_format", r"^FLAG\{.+\}$")?;
        let cid = ChallengeId::from("55");
        db.upsert_challenge(&Challenge {
            id: cid.clone(),
            name: String::from("Keepalive Cleanup"),
            category: String::from("Pwn"),
            canonical_category: String::from("pwn"),
            ..Challenge::default()
        })?;
        db.save_keepalive(&cid, r#"{"challenge_id":"55","challenge_name":"Keepalive Cleanup"}"#)?;
        assert!(db.load_keepalive(&cid)?.is_some());

        let unique_origin = format!("https://ka-clean-{}.ctf.example", uuid::Uuid::new_v4());
        let service = SubmitService::new(ws.path(), &unique_origin)?;
        let plat = MockSubmitPlatform {
            verdict: Verdict::Correct,
            retry_after: None,
        };
        let opts = SubmitOptions {
            force: false,
            explicit_flag_format: None,
            prompt_policy: PromptPolicy::NonInteractive,
            min_gap_ms: 0,
        };

        let out = service.submit(&plat, &db, "55", "FLAG{done}", &opts).await?;
        let _ = std::fs::remove_file(&service.throttle_state_path);
        assert!(out.is_accepted());
        assert!(db.load_keepalive(&cid)?.is_none());
        let updated = db
            .get_challenge(&cid)?
            .ok_or_else(|| CtfError::internal("challenge missing"))?;
        assert_eq!(updated.solve_state, SolveState::SolvedByMe);
        assert_eq!(updated.flag_state, FlagState::SubmittedCorrect);
        Ok(())
    }

    #[tokio::test]
    async fn transport_rate_limited_records_cooldown_before_propagating() -> CtfResult<()> {
        let ws = tempfile::tempdir()?;
        let db = WorkspaceDb::open(ws.path())?;
        db.set_meta("flag_format", r"^FLAG\{.+\}$")?;
        db.upsert_challenge(&Challenge {
            id: ChallengeId::from("66"),
            name: String::from("RL Transport"),
            ..Challenge::default()
        })?;

        let unique_origin = format!("https://rl-tx-{}.ctf.example", uuid::Uuid::new_v4());
        let service = SubmitService::new(ws.path(), &unique_origin)?;
        let opts = SubmitOptions {
            force: false,
            explicit_flag_format: None,
            prompt_policy: PromptPolicy::NonInteractive,
            min_gap_ms: 0,
        };

        let res = service
            .submit(&TransportRateLimitPlatform, &db, "66", "FLAG{rl}", &opts)
            .await;
        assert!(matches!(res, Err(CtfError::RateLimited { .. })));
        assert!(service.active_cooldown_remaining() >= Duration::from_secs(9));
        let _ = std::fs::remove_file(&service.throttle_state_path);
        let _ = std::fs::remove_file(service.cooldown_gate.state_path());
        Ok(())
    }

    #[tokio::test]
    async fn concurrent_waiter_rechecks_active_429_cooldown_after_sleep() -> CtfResult<()> {
        let ws = tempfile::tempdir()?;
        let db = WorkspaceDb::open(ws.path())?;
        db.set_meta("flag_format", r"^FLAG\{.+\}$")?;
        db.upsert_challenge(&Challenge {
            id: ChallengeId::from("77"),
            name: String::from("Cooldown Recheck"),
            ..Challenge::default()
        })?;

        let unique_origin = format!("https://recheck-cd-{}.ctf.example", uuid::Uuid::new_v4());
        let service = SubmitService::new(ws.path(), &unique_origin)?;
        let bg_service = SubmitService::new(ws.path(), &unique_origin)?;
        let _ = service.reserve_origin_ticket(200)?;

        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let _ = bg_service.record_rate_limit_cooldown_async(1).await;
        });

        let plat = MockSubmitPlatform {
            verdict: Verdict::Correct,
            retry_after: None,
        };
        let opts = SubmitOptions {
            force: false,
            explicit_flag_format: None,
            prompt_policy: PromptPolicy::NonInteractive,
            min_gap_ms: 0,
        };

        let started = Instant::now();
        let out = service
            .submit(&plat, &db, "77", "FLAG{after_cd}", &opts)
            .await?;
        let elapsed = started.elapsed();
        let _ = std::fs::remove_file(&service.throttle_state_path);
        let _ = std::fs::remove_file(service.cooldown_gate.state_path());

        assert!(out.is_accepted());
        assert!(
            elapsed >= Duration::from_millis(900),
            "expected waiter to respect 1s 429 cooldown recorded mid-sleep, elapsed={elapsed:?}"
        );
        Ok(())
    }
}
