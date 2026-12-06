use super::{
    ALIVE_FLAP_RESET_SECS, BOOT_WAIT_SECS, DEFAULT_MAX_RESTARTS, ESCALATION_REPEAT_SECS,
    RENEW_LEAD_DENOMINATOR, RENEW_LEAD_NUMERATOR, RENEW_MAX_ATTEMPTS, RENEW_WINDOW_CAP_SECS,
    RESTART_BACKOFF_BASE_SECS, RESTART_BACKOFF_CAP_SECS, RESTART_COOLDOWN_SECS,
    SAFETY_MARGIN_SECS,
};
use ctf_core::models::{ChallengeId, ContainerInfo, ContainerStatus, FlagState};
use ctf_platform::traits::ContainerPolicy;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestartPhase {
    StopWait,
    Cooldown,
    BootWait,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum KeepaliveState {
    Alive {
        since_unix: i64,
        remaining_secs: Option<i64>,
    },
    DueSoon {
        remaining_secs: i64,
        threshold_secs: i64,
    },
    Renewing {
        started_unix: i64,
    },
    RenewBackoff {
        attempts: u32,
        retry_at_unix: i64,
        last_error: String,
    },
    DeadBlockedFlagRotate {
        detected_unix: i64,
        flag_state: FlagState,
        reason: String,
    },
    Restarting {
        phase: RestartPhase,
        phase_deadline_unix: i64,
        health_checks: u32,
        skip_delete: bool,
    },
    RestartBackoff {
        restart_count: u32,
        retry_at_unix: i64,
        last_error: String,
    },
    GiveUp {
        reason: String,
        since_unix: i64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscalationLevel {
    Info,
    Warning,
    Error,
    Critical,
}

impl EscalationLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeepaliveEscalation {
    pub challenge_id: ChallengeId,
    pub level: EscalationLevel,
    pub key: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct KeepaliveTracker {
    pub challenge_id: ChallengeId,
    pub challenge_name: String,
    pub state: KeepaliveState,
    pub endpoint: Option<String>,
    pub renew_count: u32,
    pub renew_attempts: u32,
    pub max_renews: Option<u32>,
    pub restart_count: u32,
    pub max_restarts: u32,
    pub rotates_flag: bool,
    pub min_op_gap_secs: u64,
    pub last_op_unix: Option<i64>,
    pub tcp_fail_count: u32,
    pub last_tcp_probe_unix: Option<i64>,
    pub est_lifetime_secs: Option<i64>,
    pub critical_muted: bool,
    pub last_escalations: BTreeMap<String, i64>,
}

impl Default for KeepaliveTracker {
    fn default() -> Self {
        Self {
            challenge_id: ChallengeId::default(),
            challenge_name: String::new(),
            state: KeepaliveState::Alive {
                since_unix: 0,
                remaining_secs: None,
            },
            endpoint: None,
            renew_count: 0,
            renew_attempts: 0,
            max_renews: None,
            restart_count: 0,
            max_restarts: DEFAULT_MAX_RESTARTS,
            rotates_flag: true,
            min_op_gap_secs: 0,
            last_op_unix: None,
            tcp_fail_count: 0,
            last_tcp_probe_unix: None,
            est_lifetime_secs: None,
            critical_muted: false,
            last_escalations: BTreeMap::new(),
        }
    }
}

impl KeepaliveTracker {
    pub fn new(
        challenge_id: ChallengeId,
        challenge_name: impl Into<String>,
        policy: ContainerPolicy,
        now_unix: i64,
    ) -> Self {
        Self {
            challenge_id,
            challenge_name: challenge_name.into(),
            state: KeepaliveState::Alive {
                since_unix: now_unix,
                remaining_secs: None,
            },
            endpoint: None,
            renew_count: 0,
            renew_attempts: 0,
            max_renews: policy.max_renews,
            restart_count: 0,
            max_restarts: DEFAULT_MAX_RESTARTS,
            rotates_flag: policy.restart_rotates_flag,
            min_op_gap_secs: policy.min_op_gap_secs,
            last_op_unix: None,
            tcp_fail_count: 0,
            last_tcp_probe_unix: None,
            est_lifetime_secs: None,
            critical_muted: false,
            last_escalations: BTreeMap::new(),
        }
    }

    pub fn renew_threshold_secs(&self) -> i64 {
        match self.est_lifetime_secs {
            Some(lifetime) if lifetime > 0 => {
                let lead = lifetime
                    .saturating_mul(RENEW_LEAD_NUMERATOR)
                    .div_euclid(RENEW_LEAD_DENOMINATOR);
                lead.clamp(1, RENEW_WINDOW_CAP_SECS)
            }
            _ => RENEW_WINDOW_CAP_SECS,
        }
    }

    pub const fn should_skip_delete(observed: ContainerStatus) -> bool {
        matches!(observed, ContainerStatus::Stopped | ContainerStatus::Expired)
    }

    pub fn can_perform_op(&self, now_unix: i64) -> bool {
        if self.min_op_gap_secs == 0 {
            return true;
        }
        let Some(last) = self.last_op_unix else {
            return true;
        };
        let elapsed = now_unix.saturating_sub(last);
        elapsed >= i64::try_from(self.min_op_gap_secs).unwrap_or(i64::MAX)
    }

    pub fn mark_op(&mut self, now_unix: i64) {
        self.last_op_unix = Some(now_unix);
    }

    pub fn maybe_reset_flap_counter(&mut self, now_unix: i64) -> bool {
        if let KeepaliveState::Alive { since_unix, .. } = self.state
            && self.restart_count > 0 && now_unix.saturating_sub(since_unix) >= ALIVE_FLAP_RESET_SECS
            {
                self.restart_count = 0;
                self.critical_muted = false;
                return true;
            }
        false
    }

    pub fn emit_escalation(
        &mut self,
        level: EscalationLevel,
        key: impl Into<String>,
        message: impl Into<String>,
        now_unix: i64,
    ) -> Option<KeepaliveEscalation> {
        if self.critical_muted && level != EscalationLevel::Critical {
            return None;
        }
        let key_str = key.into();
        if level != EscalationLevel::Critical
            && let Some(last) = self.last_escalations.get(&key_str)
                && now_unix.saturating_sub(*last) < ESCALATION_REPEAT_SECS {
                    return None;
                }
        self.last_escalations.insert(key_str.clone(), now_unix);
        if level == EscalationLevel::Critical {
            self.critical_muted = true;
        }
        Some(KeepaliveEscalation {
            challenge_id: self.challenge_id.clone(),
            level,
            key: key_str,
            message: message.into(),
        })
    }

    pub fn transition_on_running(
        &mut self,
        now_unix: i64,
        info: &ContainerInfo,
    ) -> Option<KeepaliveEscalation> {
        self.tcp_fail_count = 0;
        if let Some(ep) = &info.endpoint
            && !ep.is_empty() {
                self.endpoint = Some(ep.clone());
            }
        if info.renew_count > self.renew_count {
            self.renew_count = info.renew_count;
        }

        let remaining = resolve_remaining_secs(info, now_unix);
        if let Some(rem) = remaining
            && rem > 0
        {
            match self.est_lifetime_secs {
                Some(prev) if rem > prev => {
                    self.est_lifetime_secs = Some(rem);
                }
                None => {
                    self.est_lifetime_secs = Some(rem);
                }
                _ => {}
            }
        }

        if matches!(self.state, KeepaliveState::GiveUp { .. }) {
            return None;
        }

        if let KeepaliveState::RenewBackoff {
            attempts,
            retry_at_unix,
            ..
        } = &self.state
        {
            if now_unix < *retry_at_unix {
                return None;
            }
            self.renew_attempts = self.renew_attempts.max(*attempts);
        }

        let threshold = self.renew_threshold_secs();
        if let Some(rem) = remaining
            && rem <= threshold
        {
            if let Some(max_r) = self.max_renews
                && self.renew_count >= max_r
            {
                self.state = KeepaliveState::GiveUp {
                    reason: format!("renew limit reached ({max_r})"),
                    since_unix: now_unix,
                };
                return self.emit_escalation(
                    EscalationLevel::Critical,
                    format!("{}:renew-limit", self.challenge_id),
                    format!(
                        "{}: container cannot be extended further ({max_r} renews used)",
                        self.challenge_name
                    ),
                    now_unix,
                );
            }

            if self.renew_attempts > 0 {
                let attempts = self.renew_attempts;
                if attempts >= RENEW_MAX_ATTEMPTS {
                    self.state = KeepaliveState::GiveUp {
                        reason: format!("renew failed {attempts} times"),
                        since_unix: now_unix,
                    };
                    return self.emit_escalation(
                        EscalationLevel::Error,
                        format!("{}:renew-exhausted", self.challenge_id),
                        format!(
                            "{}: renew failed {attempts} consecutive attempts; giving up",
                            self.challenge_name
                        ),
                        now_unix,
                    );
                }
                if rem <= SAFETY_MARGIN_SECS {
                    self.state = KeepaliveState::GiveUp {
                        reason: format!("remaining {rem}s below safety margin"),
                        since_unix: now_unix,
                    };
                    return self.emit_escalation(
                        EscalationLevel::Error,
                        format!("{}:safety-margin", self.challenge_id),
                        format!(
                            "{}: only {rem}s remaining after renew failure; stopping retries",
                            self.challenge_name
                        ),
                        now_unix,
                    );
                }
            }

            self.state = KeepaliveState::DueSoon {
                remaining_secs: rem,
                threshold_secs: threshold,
            };
            return None;
        }

        self.renew_attempts = 0;
        let since = match self.state {
            KeepaliveState::Alive { since_unix, .. } => since_unix,
            _ => now_unix,
        };
        self.state = KeepaliveState::Alive {
            since_unix: since,
            remaining_secs: remaining,
        };
        self.maybe_reset_flap_counter(now_unix);
        None
    }

    pub fn begin_renew(&mut self, now_unix: i64) -> bool {
        if !matches!(self.state, KeepaliveState::DueSoon { .. }) {
            return false;
        }
        if !self.can_perform_op(now_unix) {
            return false;
        }
        self.state = KeepaliveState::Renewing {
            started_unix: now_unix,
        };
        self.mark_op(now_unix);
        true
    }

    pub fn transition_on_renew_result(
        &mut self,
        now_unix: i64,
        ok: bool,
        fatal: bool,
        retry_after_secs: Option<u64>,
        message: &str,
        fresh_remaining: Option<i64>,
    ) -> Option<KeepaliveEscalation> {
        self.mark_op(now_unix);
        if ok {
            self.tcp_fail_count = 0;
            self.renew_attempts = 0;
            self.renew_count = self.renew_count.saturating_add(1);
            if let Some(rem) = fresh_remaining
                && rem > 0
            {
                self.est_lifetime_secs = Some(rem);
            }
            self.state = KeepaliveState::Alive {
                since_unix: now_unix,
                remaining_secs: fresh_remaining,
            };
            return Some(KeepaliveEscalation {
                challenge_id: self.challenge_id.clone(),
                level: EscalationLevel::Info,
                key: format!("{}:renew-ok", self.challenge_id),
                message: format!("{}: extended container", self.challenge_name),
            });
        }

        if fatal {
            if let Some(max_r) = self.max_renews {
                self.renew_count = max_r;
            }
            self.state = KeepaliveState::GiveUp {
                reason: message.to_owned(),
                since_unix: now_unix,
            };
            return self.emit_escalation(
                EscalationLevel::Critical,
                format!("{}:renew-fatal", self.challenge_id),
                format!("{}: fatal renew rejection ({message})", self.challenge_name),
                now_unix,
            );
        }

        let base_attempts = match self.state {
            KeepaliveState::RenewBackoff { attempts, .. } => self.renew_attempts.max(attempts),
            _ => self.renew_attempts,
        };
        let attempts = base_attempts.saturating_add(1);
        self.renew_attempts = attempts;

        if attempts >= RENEW_MAX_ATTEMPTS {
            self.state = KeepaliveState::GiveUp {
                reason: format!("renew failed {attempts} times: {message}"),
                since_unix: now_unix,
            };
            return self.emit_escalation(
                EscalationLevel::Error,
                format!("{}:renew-exhausted", self.challenge_id),
                format!(
                    "{}: renew failed {attempts} consecutive attempts; giving up",
                    self.challenge_name
                ),
                now_unix,
            );
        }

        let delay_secs = retry_after_secs
            .map(|s| i64::try_from(s.clamp(2, 600)).unwrap_or(30))
            .unwrap_or_else(|| {
                let shift = attempts.saturating_sub(1).min(4);
                let step = 4i64.saturating_mul(1i64 << shift);
                step.clamp(2, 30)
            });

        self.state = KeepaliveState::RenewBackoff {
            attempts,
            retry_at_unix: now_unix.saturating_add(delay_secs),
            last_error: message.to_owned(),
        };
        self.emit_escalation(
            EscalationLevel::Warning,
            format!("{}:renew-fail", self.challenge_id),
            format!(
                "{}: renew failed ({attempts}/{RENEW_MAX_ATTEMPTS}), retry in {delay_secs}s",
                self.challenge_name
            ),
            now_unix,
        )
    }

    pub fn transition_on_dead(
        &mut self,
        now_unix: i64,
        observed_status: ContainerStatus,
        flag_state: FlagState,
    ) -> Option<KeepaliveEscalation> {
        if self.rotates_flag && !matches!(flag_state, FlagState::None) {
            self.state = KeepaliveState::DeadBlockedFlagRotate {
                detected_unix: now_unix,
                flag_state,
                reason: String::from("restart may rotate flag while local flag state is non-empty"),
            };
            return self.emit_escalation(
                EscalationLevel::Critical,
                format!("{}:flag-rotate-block", self.challenge_id),
                format!(
                    "{}: container died while flag state is {:?}; manual restart confirmation required",
                    self.challenge_name, flag_state
                ),
                now_unix,
            );
        }

        if self.restart_count >= self.max_restarts {
            self.state = KeepaliveState::GiveUp {
                reason: format!("max restarts ({}) exhausted", self.max_restarts),
                since_unix: now_unix,
            };
            return self.emit_escalation(
                EscalationLevel::Critical,
                format!("{}:max-restarts", self.challenge_id),
                format!(
                    "{}: container died and reached restart cap ({}/{})",
                    self.challenge_name, self.restart_count, self.max_restarts
                ),
                now_unix,
            );
        }

        let skip_delete = Self::should_skip_delete(observed_status);
        let initial_phase = if skip_delete {
            RestartPhase::Cooldown
        } else {
            RestartPhase::StopWait
        };
        self.state = KeepaliveState::Restarting {
            phase: initial_phase,
            phase_deadline_unix: now_unix,
            health_checks: 0,
            skip_delete,
        };
        self.emit_escalation(
            EscalationLevel::Warning,
            format!("{}:restarting", self.challenge_id),
            format!(
                "{}: scheduling restart (skip_delete={skip_delete})",
                self.challenge_name
            ),
            now_unix,
        )
    }

    pub fn advance_stop_completed(&mut self, now_unix: i64) {
        self.mark_op(now_unix);
        self.state = KeepaliveState::Restarting {
            phase: RestartPhase::Cooldown,
            phase_deadline_unix: now_unix.saturating_add(RESTART_COOLDOWN_SECS),
            health_checks: 0,
            skip_delete: false,
        };
    }

    pub fn advance_start_completed(&mut self, now_unix: i64, info: &ContainerInfo) {
        self.mark_op(now_unix);
        self.renew_attempts = 0;
        self.renew_count = info.renew_count;
        if let Some(rem) = resolve_remaining_secs(info, now_unix)
            && rem > 0
        {
            self.est_lifetime_secs = Some(rem);
        }
        if let Some(ep) = &info.endpoint
            && !ep.is_empty()
        {
            self.endpoint = Some(ep.clone());
        }
        self.state = KeepaliveState::Restarting {
            phase: RestartPhase::BootWait,
            phase_deadline_unix: now_unix.saturating_add(BOOT_WAIT_SECS),
            health_checks: 0,
            skip_delete: false,
        };
    }

    pub fn advance_boot_succeeded(
        &mut self,
        now_unix: i64,
        info: &ContainerInfo,
    ) -> Option<KeepaliveEscalation> {
        self.restart_count = self.restart_count.saturating_add(1);
        self.renew_attempts = 0;
        self.transition_on_running(now_unix, info)
    }

    pub fn transition_on_restart_failure(
        &mut self,
        now_unix: i64,
        reason: &str,
    ) -> Option<KeepaliveEscalation> {
        self.mark_op(now_unix);
        self.restart_count = self.restart_count.saturating_add(1);
        if self.restart_count >= self.max_restarts {
            self.state = KeepaliveState::GiveUp {
                reason: format!("restart failed at cap: {reason}"),
                since_unix: now_unix,
            };
            return self.emit_escalation(
                EscalationLevel::Critical,
                format!("{}:restart-giveup", self.challenge_id),
                format!(
                    "{}: restart failed ({}/{}) and reached cap: {reason}",
                    self.challenge_name, self.restart_count, self.max_restarts
                ),
                now_unix,
            );
        }

        let shift = self.restart_count.saturating_sub(1).min(5);
        let delay = RESTART_BACKOFF_BASE_SECS
            .saturating_mul(1i64 << shift)
            .min(RESTART_BACKOFF_CAP_SECS);
        self.state = KeepaliveState::RestartBackoff {
            restart_count: self.restart_count,
            retry_at_unix: now_unix.saturating_add(delay),
            last_error: reason.to_owned(),
        };
        self.emit_escalation(
            EscalationLevel::Error,
            format!("{}:restart-backoff", self.challenge_id),
            format!(
                "{}: restart attempt failed ({reason}); retry in {delay}s",
                self.challenge_name
            ),
            now_unix,
        )
    }

    pub fn approve_manual_restart(&mut self, now_unix: i64) -> bool {
        match self.state {
            KeepaliveState::DeadBlockedFlagRotate { .. } | KeepaliveState::GiveUp { .. } => {
                self.restart_count = 0;
                self.renew_attempts = 0;
                self.critical_muted = false;
                self.state = KeepaliveState::Restarting {
                    phase: RestartPhase::Cooldown,
                    phase_deadline_unix: now_unix,
                    health_checks: 0,
                    skip_delete: true,
                };
                true
            }
            _ => false,
        }
    }
}

pub fn resolve_remaining_secs(info: &ContainerInfo, now_unix: i64) -> Option<i64> {
    if let Some(rem) = info.remaining_secs {
        return Some(rem.max(0));
    }
    info.expires_at_unix
        .map(|exp| exp.saturating_sub(now_unix).max(0))
}
