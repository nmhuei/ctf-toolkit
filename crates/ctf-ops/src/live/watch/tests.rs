use super::state::apply_symmetric_jitter;
use super::*;
use crate::live::keepalive::{KeepaliveManager, KeepaliveTracker};
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::{Challenge, ChallengeId, NoticeItem, ScoreboardEntry};
use ctf_net::client::CtfHttpClient;
use ctf_platform::traits::{CtfPlatform, ScoreboardPage};
use ctf_storage::db::WorkspaceDb;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[test]
fn notice_ring_fifo_evicts_oldest_not_lexicographic() {
    let mut ring = NoticeRing::with_default_capacity();
    assert_eq!(ring.capacity(), 500);

    for id in 1u32..=1050 {
        assert!(ring.insert(id.to_string()));
    }

    assert_eq!(ring.len(), 500);
    assert!(!ring.contains("1"));
    assert!(!ring.contains("550"));
    assert!(ring.contains("551"));
    assert!(ring.contains("999"));
    assert!(ring.contains("1000"));
    assert!(ring.contains("1050"));
    assert!(!ring.insert(String::from("1000")));
    assert!(!ring.insert(String::from("999")));

    let ordered = ring.ordered_ids();
    assert_eq!(ordered.first().map(String::as_str), Some("551"));
    assert_eq!(ordered.last().map(String::as_str), Some("1050"));
}

#[test]
fn server_clock_monotonicity_and_cdn_age_guard() {
    let anchor_inst = Instant::now();
    let mut clock = ServerClock::from_anchor(anchor_inst, 1_750_000_000_000);
    let t1 = clock.now_utc_ms();
    std::thread::sleep(Duration::from_millis(5));
    let t2 = clock.now_utc_ms();
    assert!(t2 >= t1);

    let date_str = "Thu, 05 Jun 2025 12:00:00 GMT";
    let expected_date_ms = ServerClock::parse_http_date_ms(date_str).unwrap_or(0);
    assert!(expected_date_ms > 0);

    let skipped = clock.apply_http_date_sample_at(
        date_str,
        Some("42"),
        Duration::from_millis(40),
        expected_date_ms,
        Instant::now(),
    );
    assert_eq!(skipped, ClockSampleOutcome::SkippedCdnCached { age_secs: 42 });
    assert_eq!(clock.cdn_age_skipped(), 1);

    let applied = clock.apply_http_date_sample_at(
        date_str,
        Some("0"),
        Duration::from_millis(120),
        expected_date_ms - 500,
        Instant::now(),
    );
    assert_eq!(
        applied,
        ClockSampleOutcome::Applied {
            server_utc_ms: expected_date_ms + 60,
            offset_ms: 560,
            rtt_ms: 120,
        }
    );

    let rejected = clock.apply_http_date_sample_at(
        date_str,
        None,
        Duration::from_millis(20),
        expected_date_ms - 30_000_000,
        Instant::now(),
    );
    assert!(matches!(
        rejected,
        ClockSampleOutcome::RejectedExcessiveSkew { .. }
    ));
}

#[test]
fn poll_task_positive_only_429_jitter_never_shortens_retry_after() {
    let now = Instant::now();
    let mut state = PollTaskState::new("notices", Duration::from_secs(15), true, now);
    let d_min = state.on_rate_limited(Some(Duration::from_secs(30)), now, 0.0);
    let d_max = state.on_rate_limited(Some(Duration::from_secs(30)), now, 1.0);
    assert_eq!(d_min, Duration::from_secs(30));
    assert_eq!(d_max, Duration::from_secs(36));
}

#[test]
fn challenge_diff_detects_added_removed_and_updated() {
    let c1 = Challenge {
        id: ChallengeId::from(1u32),
        name: String::from("Alpha"),
        points: 100,
        ..Challenge::default()
    };
    let c2 = Challenge {
        id: ChallengeId::from(2u32),
        name: String::from("Beta"),
        points: 200,
        ..Challenge::default()
    };
    let (_, map1) = diff_challenges(&BTreeMap::new(), &[c1.clone(), c2]);

    let c1_mod = Challenge {
        points: 150,
        ..c1
    };
    let c3 = Challenge {
        id: ChallengeId::from(3u32),
        name: String::from("Gamma"),
        points: 300,
        ..Challenge::default()
    };
    let (diff, _) = diff_challenges(&map1, &[c1_mod, c3]);
    assert_eq!(diff.added, vec![ChallengeId::from(3u32)]);
    assert_eq!(diff.removed, vec![ChallengeId::from(2u32)]);
    assert_eq!(diff.updated, vec![ChallengeId::from(1u32)]);
    assert!(diff.has_structural_change());
}

#[test]
fn watch_lease_excludes_second_holder_until_dropped() -> CtfResult<()> {
    let dir = tempfile::tempdir()?;
    let lease1 = WatchLease::acquire(dir.path())?;
    assert!(lease1.path().ends_with(Path::new(".ctf").join("locks").join("watch.lease.lock")));
    assert!(WatchLease::acquire(dir.path()).is_err());
    drop(lease1);
    let lease2 = WatchLease::acquire(dir.path())?;
    assert!(lease2.path().exists());
    Ok(())
}

#[test]
fn server_clock_apply_best_samples_uses_per_sample_capture_timestamps() {
    let date_str = "Thu, 05 Jun 2025 12:00:00 GMT";
    let expected_date_ms = ServerClock::parse_http_date_ms(date_str).unwrap_or(0);
    let captured_instant = Instant::now();
    let captured_wall_ms = expected_date_ms - 250;

    let samples = vec![
        ClockSample {
            date_header: String::from(date_str),
            age_header: None,
            rtt: Duration::from_millis(20),
            captured_wall_ms,
            captured_instant,
        },
        ClockSample {
            date_header: String::from("Thu, 05 Jun 2025 12:00:05 GMT"),
            age_header: None,
            rtt: Duration::from_millis(800),
            captured_wall_ms: expected_date_ms + 5_000,
            captured_instant: Instant::now(),
        },
    ];

    std::thread::sleep(Duration::from_millis(25));
    let mut clock = ServerClock::new();
    let outcome = clock.apply_best_samples(&samples);
    assert_eq!(
        outcome,
        Some(ClockSampleOutcome::Applied {
            server_utc_ms: expected_date_ms + 10,
            offset_ms: 260,
            rtt_ms: 20,
        })
    );
}

#[test]
fn jitter_helpers_never_panic_on_huge_or_nan_inputs() {
    let d1 = apply_positive_only_429_jitter(Duration::MAX, 1.0);
    assert_eq!(d1, Duration::from_secs(86_400));
    let d2 = apply_positive_only_429_jitter(Duration::from_secs(30), f64::NAN);
    assert_eq!(d2, Duration::from_secs(30));
    let d3 = apply_symmetric_jitter(Duration::MAX, f64::INFINITY);
    assert_eq!(d3, Duration::from_secs(86_400));
}

struct MockWatchPlatform {
    extend_calls: Arc<std::sync::atomic::AtomicU32>,
}

impl CtfPlatform for MockWatchPlatform {
    fn info(&self) -> ctf_core::models::PlatformInfo {
        ctf_core::models::PlatformInfo {
            platform_key: String::from("mock"),
            display_name: String::from("Mock Watch CTF"),
            base_url: String::from("invalid-skip-head"),
            confidence: ctf_core::models::Confidence::High,
            capabilities: ctf_core::models::PlatformCapabilities {
                dynamic_container: true,
                scoreboard: true,
                rules_via_api: false,
                notices: true,
                register: false,
            },
        }
    }

    fn authenticate(&self) -> ctf_platform::traits::BoxFuture<'_, CtfResult<bool>> {
        Box::pin(async { Ok(true) })
    }

    fn fetch_challenges(
        &self,
    ) -> ctf_platform::traits::BoxFuture<'_, CtfResult<Vec<Challenge>>> {
        Box::pin(async {
            Ok(vec![Challenge {
                id: ChallengeId::from("ch1"),
                name: String::from("Wave 2 Reversing"),
                category: String::from("Reverse Engineering"),
                canonical_category: String::new(),
                points: 300,
                ..Challenge::default()
            }])
        })
    }

    fn submit_flag<'a>(
        &'a self,
        _challenge_id: &'a ChallengeId,
        _flag: &'a str,
    ) -> ctf_platform::traits::BoxFuture<'a, CtfResult<ctf_core::models::SubmitResult>> {
        Box::pin(async { Ok(ctf_core::models::SubmitResult::default()) })
    }

    fn fetch_notices(&self) -> ctf_platform::traits::BoxFuture<'_, CtfResult<Vec<NoticeItem>>> {
        Box::pin(async {
            Ok(vec![NoticeItem {
                id: String::from("n1"),
                title: String::from("Wave 2 Live"),
                content: String::from("New reversing challenges released"),
                created_at: Some(String::from("12:00")),
            }])
        })
    }

    fn fetch_scoreboard<'a>(
        &'a self,
        _if_none_match: Option<&'a str>,
    ) -> ctf_platform::traits::BoxFuture<'a, CtfResult<ScoreboardPage>> {
        Box::pin(async {
            Ok(ScoreboardPage {
                title: Some(String::from("Mock Watch CTF")),
                entries: vec![ScoreboardEntry {
                    rank: 1,
                    team_id: Some(String::from("1")),
                    team_name: String::from("UCS_ExOdia"),
                    score: 900,
                    solves: Some(3),
                    is_me: true,
                }],
                total_teams: 1,
                etag: Some(String::from("\"sb1\"")),
                not_modified: false,
                retry_after_secs: None,
                http_status: 200,
            })
        })
    }

    fn instance_status<'a>(
        &'a self,
        _challenge_id: &'a ChallengeId,
    ) -> ctf_platform::traits::BoxFuture<'a, CtfResult<ctf_core::models::ContainerInfo>> {
        Box::pin(async {
            Ok(ctf_core::models::ContainerInfo {
                status: ctf_core::models::ContainerStatus::Running,
                endpoint: Some(String::from("https://inst.mock.ctf")),
                expires_at_unix: None,
                remaining_secs: Some(120),
                renew_count: 0,
            })
        })
    }

    fn extend_instance<'a>(
        &'a self,
        _challenge_id: &'a ChallengeId,
    ) -> ctf_platform::traits::BoxFuture<'a, CtfResult<ctf_core::models::ContainerInfo>> {
        let counter = Arc::clone(&self.extend_calls);
        Box::pin(async move {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(ctf_core::models::ContainerInfo {
                status: ctf_core::models::ContainerStatus::Running,
                endpoint: Some(String::from("https://inst.mock.ctf")),
                expires_at_unix: None,
                remaining_secs: Some(1800),
                renew_count: 1,
            })
        })
    }
}

#[tokio::test]
async fn watch_service_delegates_keepalive_normalizes_categories_and_persists_state() -> CtfResult<()> {
    let ws = tempfile::tempdir()?;
    let db = WorkspaceDb::open(ws.path())?;
    let mut tracker = KeepaliveTracker::new(
        ChallengeId::from("ch1"),
        "Wave 2 Reversing",
        ctf_platform::traits::ContainerPolicy {
            min_op_gap_secs: 0,
            max_renews: Some(5),
            restart_rotates_flag: false,
            supports_extend: true,
            supports_status: true,
        },
        1_000,
    );
    tracker.est_lifetime_secs = Some(1800);
    KeepaliveManager::save_tracker(&db, &tracker)?;

    let extend_calls = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let platform: Arc<dyn CtfPlatform> = Arc::new(MockWatchPlatform {
        extend_calls: Arc::clone(&extend_calls),
    });
    let client = CtfHttpClient::new(ctf_net::client::ClientConfig::default())?;
    let mut opts = WatchOptions::new(ws.path().to_path_buf());
    opts.once = true;
    opts.enable_keepalive = true;
    let (_cmd_tx, cmd_rx) = mpsc::channel(8);
    let (event_tx, mut event_rx) = mpsc::channel(64);
    let cancel = CancellationToken::new();

    WatchService::run(platform, &client, Some(&db), opts, cmd_rx, event_tx, cancel).await?;

    assert_eq!(extend_calls.load(std::sync::atomic::Ordering::SeqCst), 1);

    let stored_ch = db
        .get_challenge(&ChallengeId::from("ch1"))?
        .ok_or_else(|| CtfError::internal("missing upserted challenge"))?;
    assert_eq!(stored_ch.canonical_category, "reverse");

    let notices_rec = db
        .load_watch_state("notices")?
        .ok_or_else(|| CtfError::internal("missing persisted notices"))?;
    let stored_notices: Vec<NoticeItem> = serde_json::from_str(&notices_rec.value_json)?;
    assert_eq!(stored_notices.len(), 1);
    assert_eq!(
        stored_notices.first().map(|n| n.title.as_str()),
        Some("Wave 2 Live")
    );

    let sb_rec = db
        .load_watch_state("scoreboard")?
        .ok_or_else(|| CtfError::internal("missing persisted scoreboard"))?;
    let stored_sb: Vec<ScoreboardEntry> = serde_json::from_str(&sb_rec.value_json)?;
    assert_eq!(stored_sb.len(), 1);
    assert_eq!(
        stored_sb.first().map(|e| e.team_name.as_str()),
        Some("UCS_ExOdia")
    );

    let mut saw_keepalive_tick = false;
    while let Ok(ev) = event_rx.try_recv() {
        if matches!(ev, WatchEvent::KeepaliveTick { .. }) {
            saw_keepalive_tick = true;
        }
    }
    assert!(saw_keepalive_tick);
    Ok(())
}

#[test]
fn poll_task_clears_one_shot_penalty_before_recovery_interval() {
    let now = Instant::now();
    let mut state = PollTaskState::new("notices", Duration::from_secs(10), true, now);
    let rl_delay = state.on_rate_limited(Some(Duration::from_secs(60)), now, 0.0);
    assert_eq!(rl_delay, Duration::from_secs(60));

    let ok_delay = state.on_success(now + rl_delay, 2_000, 0.5);
    assert_eq!(ok_delay, Duration::from_secs(10));

    let mut err_state = PollTaskState::new("challenges", Duration::from_secs(10), true, now);
    let _ = err_state.on_rate_limited(Some(Duration::from_secs(60)), now, 0.0);
    let err_delay = err_state.on_error(now + Duration::from_secs(60), "503", 0.5);
    assert_eq!(err_delay, Duration::from_secs(20));
}

#[test]
fn server_clock_midpoint_compensation_adds_500ms_to_http_date_floor() {
    let date_str = "Thu, 05 Jun 2025 12:00:00 GMT";
    let expected_date_ms = ServerClock::parse_http_date_ms(date_str).unwrap_or(0);
    let mut clock = ServerClock::new();
    let out = clock.apply_http_date_sample_with_midpoint_at(
        date_str,
        None,
        Duration::from_millis(80),
        expected_date_ms,
        Instant::now(),
        HTTP_DATE_QUANTIZATION_MIDPOINT_MS,
    );
    assert_eq!(
        out,
        ClockSampleOutcome::Applied {
            server_utc_ms: expected_date_ms + 540,
            offset_ms: 540,
            rtt_ms: 80,
        }
    );
}

struct PanicAndRateLimitWatchPlatform {
    panic_notices: bool,
    keepalive_429: bool,
    status_calls: Arc<std::sync::atomic::AtomicU32>,
}

impl CtfPlatform for PanicAndRateLimitWatchPlatform {
    fn info(&self) -> ctf_core::models::PlatformInfo {
        ctf_core::models::PlatformInfo {
            platform_key: String::from("mock"),
            display_name: String::from("Mock Panic Watch"),
            base_url: String::from("invalid-skip-head"),
            confidence: ctf_core::models::Confidence::High,
            capabilities: ctf_core::models::PlatformCapabilities {
                dynamic_container: true,
                scoreboard: false,
                rules_via_api: false,
                notices: true,
                register: false,
            },
        }
    }

    fn authenticate(&self) -> ctf_platform::traits::BoxFuture<'_, CtfResult<bool>> {
        Box::pin(async { Ok(true) })
    }

    fn fetch_challenges(
        &self,
    ) -> ctf_platform::traits::BoxFuture<'_, CtfResult<Vec<Challenge>>> {
        Box::pin(async {
            Ok(vec![Challenge {
                id: ChallengeId::from("ch-ok"),
                name: String::from("Still Synced"),
                category: String::from("Crypto"),
                canonical_category: String::from("crypto"),
                points: 200,
                ..Challenge::default()
            }])
        })
    }

    fn submit_flag<'a>(
        &'a self,
        _challenge_id: &'a ChallengeId,
        _flag: &'a str,
    ) -> ctf_platform::traits::BoxFuture<'a, CtfResult<ctf_core::models::SubmitResult>> {
        Box::pin(async { Ok(ctf_core::models::SubmitResult::default()) })
    }

    fn fetch_notices(&self) -> ctf_platform::traits::BoxFuture<'_, CtfResult<Vec<NoticeItem>>> {
        let should_panic = self.panic_notices;
        Box::pin(async move {
            if should_panic {
                std::panic::resume_unwind(Box::new("simulated poll task panic"));
            }
            Ok(Vec::new())
        })
    }

    fn instance_status<'a>(
        &'a self,
        _challenge_id: &'a ChallengeId,
    ) -> ctf_platform::traits::BoxFuture<'a, CtfResult<ctf_core::models::ContainerInfo>> {
        let counter = Arc::clone(&self.status_calls);
        let rl = self.keepalive_429;
        Box::pin(async move {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if rl {
                Err(CtfError::rate_limited(Some(10), "keepalive 429"))
            } else {
                Ok(ctf_core::models::ContainerInfo {
                    status: ctf_core::models::ContainerStatus::Running,
                    endpoint: Some(String::from("10.0.0.1:1337")),
                    expires_at_unix: None,
                    remaining_secs: Some(1800),
                    renew_count: 0,
                })
            }
        })
    }
}

#[tokio::test]
async fn watch_service_recovers_from_panicked_poll_task_and_short_circuits_keepalive_429()
-> CtfResult<()> {
    let ws = tempfile::tempdir()?;
    let db = WorkspaceDb::open(ws.path())?;
    let policy = ctf_platform::traits::ContainerPolicy {
        min_op_gap_secs: 0,
        max_renews: Some(5),
        restart_rotates_flag: false,
        supports_extend: true,
        supports_status: true,
    };
    let t1 = KeepaliveTracker::new(ChallengeId::from("ka-1"), "Box One", policy, 1_000);
    let t2 = KeepaliveTracker::new(ChallengeId::from("ka-2"), "Box Two", policy, 1_000);
    KeepaliveManager::save_tracker(&db, &t1)?;
    KeepaliveManager::save_tracker(&db, &t2)?;

    let status_calls = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let platform: Arc<dyn CtfPlatform> = Arc::new(PanicAndRateLimitWatchPlatform {
        panic_notices: true,
        keepalive_429: true,
        status_calls: Arc::clone(&status_calls),
    });
    let client = CtfHttpClient::new(ctf_net::client::ClientConfig::default())?;
    let mut opts = WatchOptions::new(ws.path().to_path_buf());
    opts.once = true;
    opts.enable_keepalive = true;
    let (_cmd_tx, cmd_rx) = mpsc::channel(8);
    let (event_tx, mut event_rx) = mpsc::channel(64);
    let cancel = CancellationToken::new();

    let res = tokio::time::timeout(
        Duration::from_secs(5),
        WatchService::run(platform, &client, Some(&db), opts, cmd_rx, event_tx, cancel),
    )
    .await;
    assert!(res.is_ok(), "watch --once must not wedge after poll panic");
    res.map_err(|_| CtfError::internal("timeout"))??;

    assert_eq!(status_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(db.get_challenge(&ChallengeId::from("ch-ok"))?.is_some());

    let mut saw_notice_error = false;
    let mut saw_keepalive_rl = false;
    while let Ok(ev) = event_rx.try_recv() {
        match ev {
            WatchEvent::TaskError { task, .. } if task == "notices" => {
                saw_notice_error = true;
            }
            WatchEvent::RateLimited { task, .. } if task == "keepalive" => {
                saw_keepalive_rl = true;
            }
            _ => {}
        }
    }
    assert!(saw_notice_error);
    assert!(saw_keepalive_rl);
    Ok(())
}

struct CtfdLikeStaticCapPlatform {
    extend_calls: Arc<std::sync::atomic::AtomicU32>,
}

impl CtfPlatform for CtfdLikeStaticCapPlatform {
    fn info(&self) -> ctf_core::models::PlatformInfo {
        ctf_core::models::PlatformInfo {
            platform_key: String::from("ctfd"),
            display_name: String::from("CTFd Whale Test"),
            base_url: String::from("invalid-skip-head"),
            confidence: ctf_core::models::Confidence::High,
            capabilities: ctf_core::models::PlatformCapabilities {
                dynamic_container: false,
                scoreboard: false,
                rules_via_api: false,
                notices: false,
                register: false,
            },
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
    ) -> ctf_platform::traits::BoxFuture<'a, CtfResult<ctf_core::models::SubmitResult>> {
        Box::pin(async { Ok(ctf_core::models::SubmitResult::default()) })
    }

    fn instance_status<'a>(
        &'a self,
        _challenge_id: &'a ChallengeId,
    ) -> ctf_platform::traits::BoxFuture<'a, CtfResult<ctf_core::models::ContainerInfo>> {
        Box::pin(async {
            Ok(ctf_core::models::ContainerInfo {
                status: ctf_core::models::ContainerStatus::Running,
                endpoint: Some(String::from("10.0.0.2:1337")),
                expires_at_unix: None,
                remaining_secs: Some(90),
                renew_count: 0,
            })
        })
    }

    fn extend_instance<'a>(
        &'a self,
        _challenge_id: &'a ChallengeId,
    ) -> ctf_platform::traits::BoxFuture<'a, CtfResult<ctf_core::models::ContainerInfo>> {
        let counter = Arc::clone(&self.extend_calls);
        Box::pin(async move {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(ctf_core::models::ContainerInfo {
                status: ctf_core::models::ContainerStatus::Running,
                endpoint: Some(String::from("10.0.0.2:1337")),
                expires_at_unix: None,
                remaining_secs: Some(1800),
                renew_count: 1,
            })
        })
    }
}

#[tokio::test]
async fn watch_service_runs_keepalive_for_tracked_instances_even_when_dynamic_container_cap_is_false()
-> CtfResult<()> {
    let ws = tempfile::tempdir()?;
    let db = WorkspaceDb::open(ws.path())?;
    let mut tracker = KeepaliveTracker::new(
        ChallengeId::from("whale-1"),
        "CTFd Whale Challenge",
        ctf_platform::traits::ContainerPolicy {
            min_op_gap_secs: 0,
            max_renews: Some(5),
            restart_rotates_flag: false,
            supports_extend: true,
            supports_status: true,
        },
        1_000,
    );
    tracker.est_lifetime_secs = Some(1800);
    KeepaliveManager::save_tracker(&db, &tracker)?;

    let extend_calls = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let platform: Arc<dyn CtfPlatform> = Arc::new(CtfdLikeStaticCapPlatform {
        extend_calls: Arc::clone(&extend_calls),
    });
    let client = CtfHttpClient::new(ctf_net::client::ClientConfig::default())?;
    let mut opts = WatchOptions::new(ws.path().to_path_buf());
    opts.once = true;
    opts.enable_keepalive = true;
    let (_cmd_tx, cmd_rx) = mpsc::channel(8);
    let (event_tx, _event_rx) = mpsc::channel(32);
    let cancel = CancellationToken::new();

    WatchService::run(platform, &client, Some(&db), opts, cmd_rx, event_tx, cancel).await?;
    assert_eq!(extend_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    Ok(())
}
