use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::{
    Challenge, ChallengeId, ContainerInfo, ContainerStatus, EventWindow, NoticeItem, PlatformInfo,
    ScoreboardEntry, SolveAttribution, SubmitResult,
};
use ctf_core::secret::SecretString;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ContainerPolicy {
    pub min_op_gap_secs: u64,
    pub max_renews: Option<u32>,
    pub restart_rotates_flag: bool,
    pub supports_extend: bool,
    pub supports_status: bool,
}

impl Default for ContainerPolicy {
    fn default() -> Self {
        Self {
            min_op_gap_secs: 0,
            max_renews: None,
            restart_rotates_flag: true,
            supports_extend: false,
            supports_status: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RegisterParams {
    pub username: String,
    pub email: String,
    pub password: SecretString,
}

#[derive(Debug, Clone, Default)]
pub struct RegisterOutcome {
    pub ok: bool,
    pub message: String,
    pub user_name: Option<String>,
    pub token: Option<SecretString>,
    pub team_token: Option<SecretString>,
    pub cookies: Vec<(String, SecretString)>,
    pub pending_email_verification: bool,
    pub pending_admin_confirmation: bool,
    pub email_verified: bool,
    pub register_status: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ScoreboardPage {
    pub title: Option<String>,
    pub entries: Vec<ScoreboardEntry>,
    pub total_teams: usize,
    pub etag: Option<String>,
    pub not_modified: bool,
    pub retry_after_secs: Option<u64>,
    pub http_status: u16,
}

pub trait CtfPlatform: Send + Sync {
    fn info(&self) -> PlatformInfo;

    fn authenticate(&self) -> BoxFuture<'_, CtfResult<bool>>;

    fn fetch_challenges(&self) -> BoxFuture<'_, CtfResult<Vec<Challenge>>>;

    fn fetch_challenge_detail<'a>(
        &'a self,
        challenge_id: &'a ChallengeId,
    ) -> BoxFuture<'a, CtfResult<Challenge>> {
        let key = self.info().platform_key;
        let id_str = challenge_id.as_str().to_owned();
        Box::pin(async move {
            Err(CtfError::not_found(
                format!("{key} challenge detail"),
                id_str,
            ))
        })
    }

    fn submit_flag<'a>(
        &'a self,
        challenge_id: &'a ChallengeId,
        flag: &'a str,
    ) -> BoxFuture<'a, CtfResult<SubmitResult>>;

    fn fetch_scoreboard<'a>(
        &'a self,
        _if_none_match: Option<&'a str>,
    ) -> BoxFuture<'a, CtfResult<ScoreboardPage>> {
        Box::pin(async { Ok(ScoreboardPage::default()) })
    }

    fn fetch_notices(&self) -> BoxFuture<'_, CtfResult<Vec<NoticeItem>>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn fetch_rules(&self) -> BoxFuture<'_, CtfResult<Option<String>>> {
        Box::pin(async { Ok(None) })
    }

    fn fetch_event_times(&self) -> BoxFuture<'_, CtfResult<Option<EventWindow>>> {
        Box::pin(async { Ok(None) })
    }

    fn fetch_solve_attribution<'a>(
        &'a self,
        _challenge_ids: &'a [ChallengeId],
    ) -> BoxFuture<'a, CtfResult<HashMap<ChallengeId, SolveAttribution>>> {
        Box::pin(async { Ok(HashMap::new()) })
    }

    fn container_policy(&self) -> ContainerPolicy {
        ContainerPolicy::default()
    }

    fn start_instance<'a>(
        &'a self,
        _challenge_id: &'a ChallengeId,
    ) -> BoxFuture<'a, CtfResult<ContainerInfo>> {
        let key = self.info().platform_key;
        Box::pin(async move {
            Err(CtfError::platform(
                key,
                "dynamic container start is not supported on this platform",
            ))
        })
    }

    fn stop_instance<'a>(
        &'a self,
        _challenge_id: &'a ChallengeId,
    ) -> BoxFuture<'a, CtfResult<String>> {
        let key = self.info().platform_key;
        Box::pin(async move {
            Err(CtfError::platform(
                key,
                "dynamic container stop is not supported on this platform",
            ))
        })
    }

    fn extend_instance<'a>(
        &'a self,
        _challenge_id: &'a ChallengeId,
    ) -> BoxFuture<'a, CtfResult<ContainerInfo>> {
        let key = self.info().platform_key;
        Box::pin(async move {
            Err(CtfError::platform(
                key,
                "dynamic container extend is not supported on this platform",
            ))
        })
    }

    fn instance_status<'a>(
        &'a self,
        _challenge_id: &'a ChallengeId,
    ) -> BoxFuture<'a, CtfResult<ContainerInfo>> {
        Box::pin(async {
            Ok(ContainerInfo {
                status: ContainerStatus::Unknown,
                endpoint: None,
                expires_at_unix: None,
                remaining_secs: None,
                renew_count: 0,
            })
        })
    }

    fn register<'a>(
        &'a self,
        _params: &'a RegisterParams,
    ) -> BoxFuture<'a, CtfResult<RegisterOutcome>> {
        let key = self.info().platform_key;
        Box::pin(async move {
            Err(CtfError::platform(
                key,
                "automated registration is not supported on this platform",
            ))
        })
    }
}
