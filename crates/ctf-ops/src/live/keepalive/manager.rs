use super::{
    BOOT_HEALTH_CHECKS, BOOT_HEALTH_RETRY_SECS, EscalationLevel, InstanceOpGate,
    KeepaliveEscalation, KeepaliveState, KeepaliveTracker, RestartPhase, TCP_PROBE_PERIOD_SECS,
    TCP_PROBE_THRESHOLD, TCP_PROBE_TIMEOUT_SECS, resolve_remaining_secs, tcp_probe,
};
use crate::live::submit::{DEFAULT_RATE_LIMIT_COOLDOWN_SECS, OriginCooldownGate};
use crate::live::watch::system_unix_secs;
use ctf_core::error::{CtfDiagnostic, CtfError, CtfResult};
use ctf_core::models::{
    Challenge, ChallengeId, ContainerInfo, ContainerStatus, FlagState, SolveState,
};
use ctf_platform::traits::CtfPlatform;
use ctf_storage::db::WorkspaceDb;
use std::path::Path;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

enum KeepaliveDb<'a> {
    Direct(&'a WorkspaceDb),
    Bg(Arc<StdMutex<WorkspaceDb>>),
}

impl KeepaliveDb<'_> {
    async fn get_challenge(&self, challenge_id: &ChallengeId) -> CtfResult<Option<Challenge>> {
        match self {
            Self::Direct(db) => db.get_challenge(challenge_id),
            Self::Bg(arc) => {
                let bg = Arc::clone(arc);
                let cid = challenge_id.clone();
                tokio::task::spawn_blocking(move || {
                    let guard = bg.lock().map_err(|_| {
                        CtfError::internal("background keepalive db mutex poisoned")
                    })?;
                    guard.get_challenge(&cid)
                })
                .await
                .map_err(|err| CtfError::internal(format!("keepalive db task failed: {err}")))?
            }
        }
    }

    async fn delete_keepalive(&self, challenge_id: &ChallengeId) {
        match self {
            Self::Direct(db) => {
                let _ = db.delete_keepalive(challenge_id);
            }
            Self::Bg(arc) => {
                let bg = Arc::clone(arc);
                let cid = challenge_id.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    if let Ok(guard) = bg.lock() {
                        let _ = guard.delete_keepalive(&cid);
                    }
                })
                .await;
            }
        }
    }

    async fn save_tracker(&self, tracker: &KeepaliveTracker) -> CtfResult<()> {
        let payload = serde_json::to_string(tracker)?;
        match self {
            Self::Direct(db) => db.save_keepalive(&tracker.challenge_id, &payload),
            Self::Bg(arc) => {
                let bg = Arc::clone(arc);
                let cid = tracker.challenge_id.clone();
                tokio::task::spawn_blocking(move || {
                    let guard = bg.lock().map_err(|_| {
                        CtfError::internal("background keepalive db mutex poisoned")
                    })?;
                    guard.save_keepalive(&cid, &payload)
                })
                .await
                .map_err(|err| CtfError::internal(format!("keepalive db task failed: {err}")))?
            }
        }
    }
}

pub struct KeepaliveManager {
    gate: InstanceOpGate,
    cooldown_gate: OriginCooldownGate,
    practice_mode: bool,
}

impl KeepaliveManager {
    pub fn new(workspace_dir: &Path, origin_key: impl Into<String>, practice_mode: bool) -> Self {
        let origin = origin_key.into();
        let cooldown_gate = OriginCooldownGate::new(workspace_dir, &origin);
        Self {
            gate: InstanceOpGate::new(workspace_dir, origin),
            cooldown_gate,
            practice_mode,
        }
    }

    pub fn load_tracker(db: &WorkspaceDb, challenge_id: &ChallengeId) -> CtfResult<Option<KeepaliveTracker>> {
        let Some(record) = db.load_keepalive(challenge_id)? else {
            return Ok(None);
        };
        let tracker = serde_json::from_str::<KeepaliveTracker>(&record.state_json)?;
        Ok(Some(tracker))
    }

    pub fn save_tracker(db: &WorkspaceDb, tracker: &KeepaliveTracker) -> CtfResult<()> {
        let payload = serde_json::to_string(tracker)?;
        db.save_keepalive(&tracker.challenge_id, &payload)
    }

    async fn fetch_instance_status(
        &self,
        platform: &dyn CtfPlatform,
        challenge_id: &ChallengeId,
    ) -> CtfResult<ContainerInfo> {
        match platform.instance_status(challenge_id).await {
            Ok(info) => Ok(info),
            Err(err @ CtfError::RateLimited {
                retry_after_secs, ..
            }) => {
                let _ = self
                    .cooldown_gate
                    .record_rate_limit_async(retry_after_secs, DEFAULT_RATE_LIMIT_COOLDOWN_SECS)
                    .await;
                Err(err)
            }
            Err(err) if err.retryable() => Err(err),
            Err(_) => Ok(ContainerInfo::default()),
        }
    }

    pub async fn tick_tracker(
        &self,
        platform: &dyn CtfPlatform,
        db: &WorkspaceDb,
        tracker: &mut KeepaliveTracker,
        window_active: bool,
    ) -> CtfResult<Vec<KeepaliveEscalation>> {
        self.tick_tracker_with_clock(platform, db, tracker, window_active, None, None)
            .await
    }

    pub async fn tick_tracker_with_clock(
        &self,
        platform: &dyn CtfPlatform,
        db: &WorkspaceDb,
        tracker: &mut KeepaliveTracker,
        window_active: bool,
        server_now_unix: Option<i64>,
        cancel: Option<&CancellationToken>,
    ) -> CtfResult<Vec<KeepaliveEscalation>> {
        self.tick_tracker_inner(
            platform,
            &KeepaliveDb::Direct(db),
            tracker,
            window_active,
            server_now_unix,
            cancel,
        )
        .await
    }

    pub(crate) async fn tick_tracker_with_bg_db(
        &self,
        platform: &dyn CtfPlatform,
        bg_db: Arc<StdMutex<WorkspaceDb>>,
        tracker: &mut KeepaliveTracker,
        window_active: bool,
        server_now_unix: Option<i64>,
        cancel: Option<&CancellationToken>,
    ) -> CtfResult<Vec<KeepaliveEscalation>> {
        self.tick_tracker_inner(
            platform,
            &KeepaliveDb::Bg(bg_db),
            tracker,
            window_active,
            server_now_unix,
            cancel,
        )
        .await
    }

    async fn tick_tracker_inner(
        &self,
        platform: &dyn CtfPlatform,
        db: &KeepaliveDb<'_>,
        tracker: &mut KeepaliveTracker,
        window_active: bool,
        server_now_unix: Option<i64>,
        cancel: Option<&CancellationToken>,
    ) -> CtfResult<Vec<KeepaliveEscalation>> {
        let mut events = Vec::new();
        if !window_active && !self.practice_mode {
            return Ok(events);
        }

        if let Some(ch) = db.get_challenge(&tracker.challenge_id).await?
            && ch.solve_state == SolveState::SolvedByMe
        {
            db.delete_keepalive(&tracker.challenge_id).await;
            return Ok(events);
        }

        let local_start = system_unix_secs();
        let now = server_now_unix.unwrap_or(local_start);
        let clock_offset_secs = now.saturating_sub(local_start);

        match tracker.state.clone() {
            KeepaliveState::Restarting {
                phase,
                phase_deadline_unix,
                health_checks,
                skip_delete,
            } => {
                if now < phase_deadline_unix {
                    return Ok(events);
                }
                match phase {
                    RestartPhase::StopWait => {
                        if !skip_delete {
                            self.gate
                                .wait_and_acquire_slot_with_cancel(tracker.min_op_gap_secs, cancel)
                                .await?;
                            let stop_res = platform.stop_instance(&tracker.challenge_id).await;
                            let _ = self.gate.record_op_now_async().await;
                            match stop_res {
                                Ok(_) => {}
                                Err(err @ CtfError::RateLimited {
                                    retry_after_secs, ..
                                }) => {
                                    let _ = self
                                        .cooldown_gate
                                        .record_rate_limit_async(
                                            retry_after_secs,
                                            DEFAULT_RATE_LIMIT_COOLDOWN_SECS,
                                        )
                                        .await;
                                    return Err(err);
                                }
                                Err(err) => {
                                    let now_after =
                                        system_unix_secs().saturating_add(clock_offset_secs);
                                    if let Some(ev) = tracker
                                        .transition_on_restart_failure(now_after, &err.to_string())
                                    {
                                        events.push(ev);
                                    }
                                    db.save_tracker(tracker).await?;
                                    return Ok(events);
                                }
                            }
                        }
                        let now_after = system_unix_secs().saturating_add(clock_offset_secs);
                        tracker.advance_stop_completed(now_after);
                    }
                    RestartPhase::Cooldown => {
                        self.gate
                            .wait_and_acquire_slot_with_cancel(tracker.min_op_gap_secs, cancel)
                            .await?;
                        let start_res = platform.start_instance(&tracker.challenge_id).await;
                        let _ = self.gate.record_op_now_async().await;
                        let now_after = system_unix_secs().saturating_add(clock_offset_secs);
                        match start_res {
                            Ok(info) => {
                                tracker.advance_start_completed(now_after, &info);
                            }
                            Err(err @ CtfError::RateLimited {
                                retry_after_secs, ..
                            }) => {
                                let _ = self
                                    .cooldown_gate
                                    .record_rate_limit_async(
                                        retry_after_secs,
                                        DEFAULT_RATE_LIMIT_COOLDOWN_SECS,
                                    )
                                    .await;
                                return Err(err);
                            }
                            Err(err) => {
                                if let Some(ev) = tracker
                                    .transition_on_restart_failure(now_after, &err.to_string())
                                {
                                    events.push(ev);
                                }
                            }
                        }
                    }
                    RestartPhase::BootWait => {
                        let status = self
                            .fetch_instance_status(platform, &tracker.challenge_id)
                            .await?;
                        if status.status == ContainerStatus::Running {
                            if let Some(ev) = tracker.advance_boot_succeeded(now, &status) {
                                events.push(ev);
                            }
                            events.push(KeepaliveEscalation {
                                challenge_id: tracker.challenge_id.clone(),
                                level: EscalationLevel::Info,
                                key: format!("{}:restarted", tracker.challenge_id),
                                message: format!("{}: restarted and running", tracker.challenge_name),
                            });
                        } else if health_checks.saturating_add(1) >= BOOT_HEALTH_CHECKS {
                            if let Some(ev) = tracker.transition_on_restart_failure(
                                now,
                                "container failed boot health checks",
                            ) {
                                events.push(ev);
                            }
                        } else {
                            tracker.state = KeepaliveState::Restarting {
                                phase: RestartPhase::BootWait,
                                phase_deadline_unix: now.saturating_add(BOOT_HEALTH_RETRY_SECS),
                                health_checks: health_checks.saturating_add(1),
                                skip_delete: false,
                            };
                        }
                    }
                }
                db.save_tracker(tracker).await?;
                return Ok(events);
            }
            KeepaliveState::RestartBackoff { retry_at_unix, .. } => {
                if now >= retry_at_unix {
                    let observed = self
                        .fetch_instance_status(platform, &tracker.challenge_id)
                        .await?;
                    if observed.status == ContainerStatus::Running {
                        if let Some(ev) = tracker.transition_on_running(now, &observed) {
                            events.push(ev);
                        }
                        events.push(KeepaliveEscalation {
                            challenge_id: tracker.challenge_id.clone(),
                            level: EscalationLevel::Info,
                            key: format!("{}:recovered", tracker.challenge_id),
                            message: format!(
                                "{}: container recovered during restart backoff",
                                tracker.challenge_name
                            ),
                        });
                        db.save_tracker(tracker).await?;
                        return Ok(events);
                    }
                    let flag_state = db
                        .get_challenge(&tracker.challenge_id)
                        .await?
                        .map(|c| c.flag_state)
                        .unwrap_or(FlagState::None);
                    if let Some(ev) = tracker.transition_on_dead(now, observed.status, flag_state) {
                        events.push(ev);
                    }
                    db.save_tracker(tracker).await?;
                }
                return Ok(events);
            }
            KeepaliveState::DeadBlockedFlagRotate { .. } | KeepaliveState::GiveUp { .. } => {
                return Ok(events);
            }
            _ => {}
        }

        let observed = self
            .fetch_instance_status(platform, &tracker.challenge_id)
            .await?;
        let remaining = resolve_remaining_secs(&observed, now);

        let is_dead = matches!(
            observed.status,
            ContainerStatus::Stopped | ContainerStatus::Expired
        ) || (remaining == Some(0) && observed.status != ContainerStatus::Running);

        if is_dead {
            let flag_state = db
                .get_challenge(&tracker.challenge_id)
                .await?
                .map(|c| c.flag_state)
                .unwrap_or(FlagState::None);
            if let Some(ev) = tracker.transition_on_dead(now, observed.status, flag_state) {
                events.push(ev);
            }
            db.save_tracker(tracker).await?;
            return Ok(events);
        }

        if observed.status != ContainerStatus::Running {
            let probe_due = tracker
                .last_tcp_probe_unix
                .map(|t| now.saturating_sub(t) >= TCP_PROBE_PERIOD_SECS)
                .unwrap_or(true);
            if probe_due {
                tracker.last_tcp_probe_unix = Some(now);
                if let Some(ep) = tracker.endpoint.clone().or(observed.endpoint.clone()) {
                    if tcp_probe(&ep, Duration::from_secs(TCP_PROBE_TIMEOUT_SECS)).await {
                        tracker.tcp_fail_count = 0;
                    } else {
                        tracker.tcp_fail_count = tracker.tcp_fail_count.saturating_add(1);
                    }
                }
            }

            if tracker.tcp_fail_count >= TCP_PROBE_THRESHOLD {
                let cross = self
                    .fetch_instance_status(platform, &tracker.challenge_id)
                    .await?;
                if cross.status != ContainerStatus::Running {
                    let flag_state = db
                        .get_challenge(&tracker.challenge_id)
                        .await?
                        .map(|c| c.flag_state)
                        .unwrap_or(FlagState::None);
                    if let Some(ev) = tracker.transition_on_dead(now, cross.status, flag_state) {
                        events.push(ev);
                    }
                    db.save_tracker(tracker).await?;
                    return Ok(events);
                }
            }

            db.save_tracker(tracker).await?;
            return Ok(events);
        }

        if let Some(ev) = tracker.transition_on_running(now, &observed) {
            events.push(ev);
        }

        if matches!(tracker.state, KeepaliveState::DueSoon { .. }) && tracker.begin_renew(now) {
            self.gate
                .wait_and_acquire_slot_with_cancel(tracker.min_op_gap_secs, cancel)
                .await?;
            let ext_res = platform.extend_instance(&tracker.challenge_id).await;
            let _ = self.gate.record_op_now_async().await;
            let now_after = system_unix_secs().saturating_add(clock_offset_secs);
            match ext_res {
                Ok(info) => {
                    let fresh_rem = resolve_remaining_secs(&info, now_after);
                    if let Some(ev) = tracker.transition_on_renew_result(
                        now_after,
                        true,
                        false,
                        None,
                        "ok",
                        fresh_rem,
                    ) {
                        events.push(ev);
                    }
                }
                Err(err @ CtfError::RateLimited {
                    retry_after_secs, ..
                }) => {
                    let _ = self
                        .cooldown_gate
                        .record_rate_limit_async(
                            retry_after_secs,
                            DEFAULT_RATE_LIMIT_COOLDOWN_SECS,
                        )
                        .await;
                    let msg = err.to_string();
                    let _ = tracker.transition_on_renew_result(
                        now_after,
                        false,
                        false,
                        retry_after_secs,
                        &msg,
                        None,
                    );
                    db.save_tracker(tracker).await?;
                    return Err(err);
                }
                Err(err) => {
                    let msg = err.to_string();
                    let fatal = is_fatal_renew_error(&err);
                    if let Some(ev) = tracker.transition_on_renew_result(
                        now_after,
                        false,
                        fatal,
                        None,
                        &msg,
                        None,
                    ) {
                        events.push(ev);
                    }
                }
            }
        }

        db.save_tracker(tracker).await?;
        Ok(events)
    }
}

pub fn is_fatal_renew_error(err: &CtfError) -> bool {
    match err {
        CtfError::Auth { .. } | CtfError::NotFound { .. } => true,
        CtfError::Network {
            status: Some(401 | 403),
            ..
        } => true,
        CtfError::Platform { message, .. } => {
            let lower = message.to_ascii_lowercase();
            lower.contains("http 403")
                || lower.contains("http 401")
                || lower.contains("forbidden")
                || lower.contains("not created")
                || lower.contains("notcreated")
                || lower.contains("not supported")
        }
        _ => false,
    }
}
