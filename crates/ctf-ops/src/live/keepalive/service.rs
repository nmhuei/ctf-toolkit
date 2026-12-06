use super::{InstanceOpGate, KeepaliveManager, KeepaliveState, KeepaliveTracker};
use crate::live::submit::{DEFAULT_RATE_LIMIT_COOLDOWN_SECS, OriginCooldownGate};
use crate::live::watch::system_unix_secs;
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::{ChallengeId, ContainerInfo, ContainerStatus};
use ctf_platform::traits::CtfPlatform;
use ctf_storage::db::WorkspaceDb;
use std::path::Path;

pub struct InstanceService {
    gate: InstanceOpGate,
    cooldown_gate: OriginCooldownGate,
}

impl InstanceService {
    pub fn new(workspace_dir: &Path, origin_key: impl Into<String>) -> Self {
        let origin = origin_key.into();
        let cooldown_gate = OriginCooldownGate::new(workspace_dir, &origin);
        Self {
            gate: InstanceOpGate::new(workspace_dir, origin),
            cooldown_gate,
        }
    }

    pub async fn start(
        &self,
        platform: &dyn CtfPlatform,
        db: Option<&WorkspaceDb>,
        challenge_id: &ChallengeId,
    ) -> CtfResult<ContainerInfo> {
        let policy = platform.container_policy();
        self.gate.wait_and_acquire_slot(policy.min_op_gap_secs).await?;
        let res = platform.start_instance(challenge_id).await;
        let _ = self.gate.record_op_now_async().await;
        let info = match res {
            Ok(info) => info,
            Err(err @ CtfError::RateLimited {
                retry_after_secs, ..
            }) => {
                let _ = self
                    .cooldown_gate
                    .record_rate_limit_async(retry_after_secs, DEFAULT_RATE_LIMIT_COOLDOWN_SECS)
                    .await;
                return Err(err);
            }
            Err(err) => return Err(err),
        };
        if let Some(database) = db {
            let now = system_unix_secs();
            let challenge_name = database
                .get_challenge(challenge_id)
                .ok()
                .flatten()
                .map(|c| c.name)
                .filter(|n| !n.trim().is_empty())
                .unwrap_or_else(|| challenge_id.as_str().to_owned());
            let mut tracker = match KeepaliveManager::load_tracker(database, challenge_id) {
                Ok(Some(mut existing)) => {
                    existing.challenge_name = challenge_name;
                    existing.max_renews = policy.max_renews;
                    existing.rotates_flag = policy.restart_rotates_flag;
                    existing.min_op_gap_secs = policy.min_op_gap_secs;
                    existing.restart_count = 0;
                    existing.renew_attempts = 0;
                    existing.tcp_fail_count = 0;
                    existing.critical_muted = false;
                    existing
                }
                _ => KeepaliveTracker::new(challenge_id.clone(), challenge_name, policy, now),
            };
            tracker.mark_op(now);
            if info.status == ContainerStatus::Running {
                tracker.state = KeepaliveState::Alive {
                    since_unix: now,
                    remaining_secs: None,
                };
                let _ = tracker.transition_on_running(now, &info);
            } else {
                tracker.advance_start_completed(now, &info);
            }
            let _ = database.set_container_info(challenge_id, Some(&info));
            let _ = KeepaliveManager::save_tracker(database, &tracker);
        }
        Ok(info)
    }

    pub async fn stop(
        &self,
        platform: &dyn CtfPlatform,
        db: Option<&WorkspaceDb>,
        challenge_id: &ChallengeId,
    ) -> CtfResult<String> {
        let policy = platform.container_policy();
        self.gate.wait_and_acquire_slot(policy.min_op_gap_secs).await?;
        let res = platform.stop_instance(challenge_id).await;
        let _ = self.gate.record_op_now_async().await;
        let msg = match res {
            Ok(msg) => msg,
            Err(err @ CtfError::RateLimited {
                retry_after_secs, ..
            }) => {
                let _ = self
                    .cooldown_gate
                    .record_rate_limit_async(retry_after_secs, DEFAULT_RATE_LIMIT_COOLDOWN_SECS)
                    .await;
                return Err(err);
            }
            Err(err) => return Err(err),
        };
        if let Some(database) = db {
            let stopped = ContainerInfo {
                status: ContainerStatus::Stopped,
                endpoint: None,
                expires_at_unix: None,
                remaining_secs: Some(0),
                renew_count: 0,
            };
            let _ = database.set_container_info(challenge_id, Some(&stopped));
            let _ = database.delete_keepalive(challenge_id);
        }
        Ok(msg)
    }

    pub async fn extend(
        &self,
        platform: &dyn CtfPlatform,
        db: Option<&WorkspaceDb>,
        challenge_id: &ChallengeId,
    ) -> CtfResult<ContainerInfo> {
        let policy = platform.container_policy();
        self.gate.wait_and_acquire_slot(policy.min_op_gap_secs).await?;
        let res = platform.extend_instance(challenge_id).await;
        let _ = self.gate.record_op_now_async().await;
        let info = match res {
            Ok(info) => info,
            Err(err @ CtfError::RateLimited {
                retry_after_secs, ..
            }) => {
                let _ = self
                    .cooldown_gate
                    .record_rate_limit_async(retry_after_secs, DEFAULT_RATE_LIMIT_COOLDOWN_SECS)
                    .await;
                return Err(err);
            }
            Err(err) => return Err(err),
        };
        if let Some(database) = db {
            let _ = database.set_container_info(challenge_id, Some(&info));
            if let Ok(Some(mut tracker)) = KeepaliveManager::load_tracker(database, challenge_id) {
                let now = system_unix_secs();
                tracker.mark_op(now);
                tracker.renew_attempts = 0;
                if info.status == ContainerStatus::Running {
                    let _ = tracker.transition_on_running(now, &info);
                }
                let _ = KeepaliveManager::save_tracker(database, &tracker);
            }
        }
        Ok(info)
    }

    pub async fn status(
        &self,
        platform: &dyn CtfPlatform,
        db: Option<&WorkspaceDb>,
        challenge_id: &ChallengeId,
    ) -> CtfResult<ContainerInfo> {
        let info = match platform.instance_status(challenge_id).await {
            Ok(info) => info,
            Err(err @ CtfError::RateLimited {
                retry_after_secs, ..
            }) => {
                let _ = self
                    .cooldown_gate
                    .record_rate_limit_async(retry_after_secs, DEFAULT_RATE_LIMIT_COOLDOWN_SECS)
                    .await;
                return Err(err);
            }
            Err(err) => return Err(err),
        };
        if let Some(database) = db {
            let _ = database.set_container_info(challenge_id, Some(&info));
        }
        Ok(info)
    }
}
