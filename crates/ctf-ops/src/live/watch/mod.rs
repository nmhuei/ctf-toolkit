mod clock;
mod service;
mod state;
#[cfg(test)]
mod tests;

pub use clock::{ClockSample, ClockSampleOutcome, ServerClock};
pub(crate) use clock::{system_unix_ms, system_unix_secs};
pub use service::WatchService;
pub use state::{
    ChallengeDiff, NoticeRing, PollTaskState, WatchLease, apply_positive_only_429_jitter,
    diff_challenges, fingerprint_challenge, is_event_window_active,
};

use ctf_core::models::{ChallengeId, EventWindow, NoticeItem};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const DEFAULT_NOTICE_RING_CAPACITY: usize = 500;
pub const BACKOFF_CAP_SECS: u64 = 600;
pub const MAX_JITTERED_DELAY_SECS: f64 = 86_400.0;
pub const CHALLENGE_BURST_INTERVAL_SECS: u64 = 25;
pub const CHALLENGE_BURST_DURATION_SECS: u64 = 120;
pub const ADAPTIVE_SCOREBOARD_INTERVAL_SECS: u64 = 120;
pub const SCOREBOARD_IDLE_ROUNDS: u32 = 3;
pub const MAX_TRUSTED_SKEW_MS: i64 = 21_600_000;
pub const CLOCK_SKEW_WARN_MS: i64 = 120_000;
pub const DEFAULT_GRACE_SECS: u64 = 300;
pub const HTTP_DATE_QUANTIZATION_MIDPOINT_MS: i64 = 500;
pub const CLOCK_RECALIBRATE_INTERVAL_SECS: u64 = 900;
pub const POST_ABORT_DRAIN_MS: u64 = 250;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WatchCommand {
    Quit,
    TogglePauseSync,
    TogglePauseKeepalive,
    RefreshNow,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WatchEvent {
    Started {
        platform: String,
        event_window: EventWindow,
    },
    ClockSynced {
        offset_ms: i64,
        rtt_ms: Option<u64>,
    },
    NoticeReceived(NoticeItem),
    ChallengesChanged {
        diff: ChallengeDiff,
        total: usize,
    },
    ChallengeBurstActivated {
        duration_secs: u64,
    },
    ScoreboardUpdated {
        entries: usize,
        my_rank: Option<u32>,
        my_score: Option<u64>,
    },
    KeepaliveTick {
        challenge_id: ChallengeId,
        level: String,
        message: String,
    },
    RateLimited {
        task: String,
        delay_secs: u64,
    },
    TaskError {
        task: String,
        message: String,
    },
    SyncPaused(bool),
    KeepalivePaused(bool),
    WindowClosed {
        grace_elapsed: bool,
    },
    Stopped {
        reason: String,
    },
}

#[derive(Debug, Clone)]
pub struct WatchOptions {
    pub workspace_dir: PathBuf,
    pub notices_interval_secs: u64,
    pub scoreboard_interval_secs: u64,
    pub challenges_interval_secs: u64,
    pub keepalive_interval_secs: u64,
    pub grace_secs: u64,
    pub once: bool,
    pub enable_keepalive: bool,
    pub practice_mode: bool,
}

impl WatchOptions {
    pub fn new(workspace_dir: PathBuf) -> Self {
        Self {
            workspace_dir,
            notices_interval_secs: 15,
            scoreboard_interval_secs: 60,
            challenges_interval_secs: 120,
            keepalive_interval_secs: 60,
            grace_secs: DEFAULT_GRACE_SECS,
            once: false,
            enable_keepalive: false,
            practice_mode: false,
        }
    }
}
