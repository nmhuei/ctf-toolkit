use super::*;
use crate::live::submit::OriginCooldownGate;
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::{ChallengeId, ContainerInfo, ContainerStatus, FlagState, SolveState};
use ctf_platform::traits::{ContainerPolicy, CtfPlatform};
use ctf_storage::db::WorkspaceDb;
use std::time::Duration;

fn whale_policy() -> ContainerPolicy {
    ContainerPolicy {
        min_op_gap_secs: WHALE_OP_GAP_SECS,
        max_renews: Some(5),
        restart_rotates_flag: true,
        supports_extend: true,
        supports_status: true,
    }
}

fn gzctf_policy() -> ContainerPolicy {
    ContainerPolicy {
        min_op_gap_secs: 0,
        max_renews: None,
        restart_rotates_flag: false,
        supports_extend: true,
        supports_status: true,
    }
}

#[test]
fn keepalive_eight_state_transitions_and_skip_delete_and_flap_reset() {
    let mut tracker = KeepaliveTracker::new(
        ChallengeId::from("42"),
        "Heap Box",
        whale_policy(),
        1_000,
    );
    assert!(matches!(tracker.state, KeepaliveState::Alive { .. }));

    let info_initial = ContainerInfo {
        status: ContainerStatus::Running,
        endpoint: Some(String::from("10.0.0.5:1337")),
        expires_at_unix: None,
        remaining_secs: Some(1800),
        renew_count: 0,
    };
    let _ = tracker.transition_on_running(1_005, &info_initial);
    assert!(matches!(tracker.state, KeepaliveState::Alive { .. }));

    let info_due = ContainerInfo {
        status: ContainerStatus::Running,
        endpoint: Some(String::from("10.0.0.5:1337")),
        expires_at_unix: None,
        remaining_secs: Some(300),
        renew_count: 0,
    };
    let _ = tracker.transition_on_running(1_010, &info_due);
    assert!(matches!(tracker.state, KeepaliveState::DueSoon { .. }));

    assert!(tracker.begin_renew(1_010));
    assert!(matches!(tracker.state, KeepaliveState::Renewing { .. }));

    let _ = tracker.transition_on_renew_result(
        1_011,
        false,
        false,
        Some(10),
        "503 temporary",
        None,
    );
    assert!(matches!(
        tracker.state,
        KeepaliveState::RenewBackoff { attempts: 1, .. }
    ));
    assert_eq!(tracker.renew_attempts, 1);

    let _ = tracker.transition_on_renew_result(
        1_100,
        true,
        false,
        None,
        "ok",
        Some(1800),
    );
    assert!(matches!(tracker.state, KeepaliveState::Alive { .. }));
    assert_eq!(tracker.renew_count, 1);
    assert_eq!(tracker.renew_attempts, 0);

    let block_ev = tracker.transition_on_dead(1_200, ContainerStatus::Stopped, FlagState::Hoarded);
    assert!(block_ev.is_some());
    assert!(matches!(
        tracker.state,
        KeepaliveState::DeadBlockedFlagRotate { .. }
    ));

    assert!(tracker.approve_manual_restart(1_210));
    assert!(matches!(
        tracker.state,
        KeepaliveState::Restarting {
            phase: RestartPhase::Cooldown,
            skip_delete: true,
            ..
        }
    ));

    let mut gz = KeepaliveTracker::new(
        ChallengeId::from("77"),
        "GZ Box",
        gzctf_policy(),
        2_000,
    );
    let _ = gz.transition_on_dead(2_010, ContainerStatus::Stopped, FlagState::Hoarded);
    assert!(matches!(
        gz.state,
        KeepaliveState::Restarting {
            phase: RestartPhase::Cooldown,
            skip_delete: true,
            ..
        }
    ));

    let _ = gz.transition_on_restart_failure(2_020, "timeout 1");
    assert!(matches!(
        gz.state,
        KeepaliveState::RestartBackoff {
            restart_count: 1,
            ..
        }
    ));

    let running = ContainerInfo {
        status: ContainerStatus::Running,
        endpoint: Some(String::from("10.0.0.8:9000")),
        expires_at_unix: None,
        remaining_secs: Some(3600),
        renew_count: 0,
    };
    let _ = gz.transition_on_running(2_100, &running);
    assert_eq!(gz.restart_count, 1);
    assert!(!gz.maybe_reset_flap_counter(2_699));
    assert_eq!(gz.restart_count, 1);
    assert!(gz.maybe_reset_flap_counter(2_700));
    assert_eq!(gz.restart_count, 0);

    let _ = gz.transition_on_restart_failure(3_000, "err 1");
    let _ = gz.transition_on_restart_failure(3_050, "err 2");
    let _ = gz.transition_on_restart_failure(3_100, "err 3");
    assert!(matches!(gz.state, KeepaliveState::GiveUp { .. }));
}

#[test]
fn parse_host_port_handles_valid_and_rejects_malformed() {
    assert_eq!(
        parse_host_port("pwn.ctf.local:1337"),
        Some((String::from("pwn.ctf.local"), 1337))
    );
    assert_eq!(
        parse_host_port("[::1]:8080"),
        Some((String::from("::1"), 8080))
    );
    assert_eq!(
        parse_host_port("https://web.ctf.local:8443/path"),
        Some((String::from("web.ctf.local"), 8443))
    );
    assert_eq!(
        parse_host_port("https://web.ctf.local/path"),
        Some((String::from("web.ctf.local"), 443))
    );
    assert_eq!(
        parse_host_port("http://web.ctf.local/path"),
        Some((String::from("web.ctf.local"), 80))
    );
    assert_eq!(
        parse_host_port("http://[::1]/path"),
        Some((String::from("::1"), 80))
    );
    assert_eq!(parse_host_port("user:pass@evil.host:80"), None);
    assert_eq!(parse_host_port("::1:8080"), None);
    assert_eq!(parse_host_port("host:0"), None);
    assert_eq!(parse_host_port("host:99999"), None);
}

#[test]
fn keepalive_short_lifetime_container_avoids_immediate_renew_on_tick_one() {
    let mut tracker = KeepaliveTracker::new(
        ChallengeId::from("short"),
        "Short Box",
        gzctf_policy(),
        1_000,
    );
    let tick1 = ContainerInfo {
        status: ContainerStatus::Running,
        endpoint: Some(String::from("https://short.ctf.local")),
        expires_at_unix: None,
        remaining_secs: Some(300),
        renew_count: 0,
    };
    let _ = tracker.transition_on_running(1_000, &tick1);
    assert_eq!(tracker.est_lifetime_secs, Some(300));
    assert_eq!(tracker.renew_threshold_secs(), 180);
    assert!(matches!(tracker.state, KeepaliveState::Alive { .. }));

    let tick2 = ContainerInfo {
        remaining_secs: Some(180),
        ..tick1
    };
    let _ = tracker.transition_on_running(1_120, &tick2);
    assert!(matches!(
        tracker.state,
        KeepaliveState::DueSoon {
            remaining_secs: 180,
            threshold_secs: 180
        }
    ));
}

#[test]
fn keepalive_whale_op_gap_preserves_renew_attempts_until_giveup() {
    let mut tracker = KeepaliveTracker::new(
        ChallengeId::from("whale"),
        "Whale Box",
        whale_policy(),
        1_000,
    );
    tracker.est_lifetime_secs = Some(1800);
    let due_info = ContainerInfo {
        status: ContainerStatus::Running,
        endpoint: Some(String::from("10.0.0.1:5000")),
        expires_at_unix: None,
        remaining_secs: Some(400),
        renew_count: 0,
    };

    let mut t = 1_000i64;
    for expected_attempt in 1..RENEW_MAX_ATTEMPTS {
        let _ = tracker.transition_on_running(t, &due_info);
        assert!(matches!(tracker.state, KeepaliveState::DueSoon { .. }));
        assert!(tracker.begin_renew(t));
        let _ = tracker.transition_on_renew_result(t + 1, false, false, None, "503", None);
        assert_eq!(tracker.renew_attempts, expected_attempt);
        assert!(matches!(
            tracker.state,
            KeepaliveState::RenewBackoff { attempts, .. } if attempts == expected_attempt
        ));

        let _ = tracker.transition_on_running(t + 35, &due_info);
        assert!(matches!(tracker.state, KeepaliveState::DueSoon { .. }));
        assert!(!tracker.begin_renew(t + 35));
        assert_eq!(tracker.renew_attempts, expected_attempt);
        t += 70;
    }

    let _ = tracker.transition_on_running(t, &due_info);
    assert!(tracker.begin_renew(t));
    let ev = tracker.transition_on_renew_result(t + 1, false, false, None, "503", None);
    assert!(ev.is_some());
    assert_eq!(tracker.renew_attempts, RENEW_MAX_ATTEMPTS);
    assert!(matches!(tracker.state, KeepaliveState::GiveUp { .. }));
}

#[test]
fn keepalive_fatal_renew_error_uses_structured_matching() {
    assert!(is_fatal_renew_error(&CtfError::auth("session expired")));
    assert!(is_fatal_renew_error(&CtfError::network(
        "forbidden",
        Some(403),
        false
    )));
    assert!(is_fatal_renew_error(&CtfError::platform(
        "ctfd",
        "container extend failed (HTTP 403)"
    )));
    assert!(!is_fatal_renew_error(&CtfError::network(
        "connection refused on 10.0.40.3:4030",
        None,
        true
    )));
    assert!(!is_fatal_renew_error(&CtfError::network(
        "upstream timeout for id 4031",
        Some(504),
        true
    )));
}

struct MockKeepalivePlatform {
    status: std::sync::Mutex<ContainerInfo>,
    start_ok: bool,
    start_calls: std::sync::atomic::AtomicU32,
    stop_calls: std::sync::atomic::AtomicU32,
}

impl CtfPlatform for MockKeepalivePlatform {
    fn info(&self) -> ctf_core::models::PlatformInfo {
        ctf_core::models::PlatformInfo {
            platform_key: String::from("mock"),
            display_name: String::from("Mock"),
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
    ) -> ctf_platform::traits::BoxFuture<'a, CtfResult<ctf_core::models::SubmitResult>> {
        Box::pin(async { Ok(ctf_core::models::SubmitResult::default()) })
    }

    fn instance_status<'a>(
        &'a self,
        _challenge_id: &'a ChallengeId,
    ) -> ctf_platform::traits::BoxFuture<'a, CtfResult<ContainerInfo>> {
        let info = self
            .status
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        Box::pin(async move { Ok(info) })
    }

    fn start_instance<'a>(
        &'a self,
        _challenge_id: &'a ChallengeId,
    ) -> ctf_platform::traits::BoxFuture<'a, CtfResult<ContainerInfo>> {
        self.start_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let ok = self.start_ok;
        Box::pin(async move {
            if ok {
                Ok(ContainerInfo {
                    status: ContainerStatus::Starting,
                    endpoint: Some(String::from("10.0.0.9:1337")),
                    expires_at_unix: None,
                    remaining_secs: Some(1800),
                    renew_count: 0,
                })
            } else {
                Err(CtfError::network("start failed", Some(503), true))
            }
        })
    }

    fn stop_instance<'a>(
        &'a self,
        _challenge_id: &'a ChallengeId,
    ) -> ctf_platform::traits::BoxFuture<'a, CtfResult<String>> {
        self.stop_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async { Ok(String::from("stopped")) })
    }
}

#[tokio::test]
async fn keepalive_boot_wait_failure_does_not_double_count_restart_count() -> CtfResult<()> {
    let ws = tempfile::tempdir()?;
    let db = WorkspaceDb::open_in_memory()?;
    let manager = KeepaliveManager::new(ws.path(), "https://mock.ctf.example", true);
    let plat = MockKeepalivePlatform {
        status: std::sync::Mutex::new(ContainerInfo {
            status: ContainerStatus::Starting,
            endpoint: None,
            expires_at_unix: None,
            remaining_secs: None,
            renew_count: 0,
        }),
        start_ok: true,
        start_calls: std::sync::atomic::AtomicU32::new(0),
        stop_calls: std::sync::atomic::AtomicU32::new(0),
    };
    let mut tracker = KeepaliveTracker::new(
        ChallengeId::from("boot1"),
        "Boot Box",
        gzctf_policy(),
        1_000,
    );
    tracker.state = KeepaliveState::Restarting {
        phase: RestartPhase::Cooldown,
        phase_deadline_unix: 0,
        health_checks: 0,
        skip_delete: true,
    };

    let _ = manager.tick_tracker(&plat, &db, &mut tracker, true).await?;
    assert_eq!(tracker.restart_count, 0);
    assert!(matches!(
        tracker.state,
        KeepaliveState::Restarting {
            phase: RestartPhase::BootWait,
            ..
        }
    ));

    for _ in 0..BOOT_HEALTH_CHECKS {
        if let KeepaliveState::Restarting {
            ref mut phase_deadline_unix,
            ..
        } = tracker.state
        {
            *phase_deadline_unix = 0;
        }
        let _ = manager.tick_tracker(&plat, &db, &mut tracker, true).await?;
    }

    assert_eq!(tracker.restart_count, 1);
    assert!(matches!(
        tracker.state,
        KeepaliveState::RestartBackoff {
            restart_count: 1,
            ..
        }
    ));
    Ok(())
}

#[tokio::test]
async fn keepalive_restart_backoff_expiry_recovers_running_container_without_killing() -> CtfResult<()> {
    let ws = tempfile::tempdir()?;
    let db = WorkspaceDb::open_in_memory()?;
    let manager = KeepaliveManager::new(ws.path(), "https://mock.ctf.example", true);
    let plat = MockKeepalivePlatform {
        status: std::sync::Mutex::new(ContainerInfo {
            status: ContainerStatus::Running,
            endpoint: Some(String::from("https://recovered.ctf.example")),
            expires_at_unix: None,
            remaining_secs: Some(1800),
            renew_count: 0,
        }),
        start_ok: true,
        start_calls: std::sync::atomic::AtomicU32::new(0),
        stop_calls: std::sync::atomic::AtomicU32::new(0),
    };
    let mut tracker = KeepaliveTracker::new(
        ChallengeId::from("rec1"),
        "Recovered Box",
        gzctf_policy(),
        1_000,
    );
    tracker.restart_count = 1;
    tracker.state = KeepaliveState::RestartBackoff {
        restart_count: 1,
        retry_at_unix: 0,
        last_error: String::from("temporary outage"),
    };

    let events = manager.tick_tracker(&plat, &db, &mut tracker, true).await?;
    assert!(matches!(tracker.state, KeepaliveState::Alive { .. }));
    assert_eq!(
        plat.stop_calls.load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    assert_eq!(
        plat.start_calls.load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    assert!(events.iter().any(|e| e.key.ends_with(":recovered")));
    Ok(())
}

#[test]
fn keepalive_tracker_persists_roundtrip_in_sqlite() -> CtfResult<()> {
    let db = WorkspaceDb::open_in_memory()?;
    let mut tracker = KeepaliveTracker::new(
        ChallengeId::from("99"),
        "Persist Box",
        whale_policy(),
        5_000,
    );
    let _ = tracker.transition_on_dead(5_050, ContainerStatus::Stopped, FlagState::Hoarded);
    KeepaliveManager::save_tracker(&db, &tracker)?;

    let loaded = KeepaliveManager::load_tracker(&db, &ChallengeId::from("99"))?
        .ok_or_else(|| CtfError::internal("missing persisted tracker"))?;
    assert_eq!(loaded, tracker);
    Ok(())
}

struct RateLimitedKeepalivePlatform {
    status_err_429: bool,
    extend_err_429: bool,
    start_running: bool,
    status_calls: std::sync::atomic::AtomicU32,
    extend_calls: std::sync::atomic::AtomicU32,
    remaining_secs: Option<i64>,
    expires_at_unix: Option<i64>,
}

impl CtfPlatform for RateLimitedKeepalivePlatform {
    fn info(&self) -> ctf_core::models::PlatformInfo {
        ctf_core::models::PlatformInfo {
            platform_key: String::from("mock"),
            display_name: String::from("Mock"),
            base_url: String::from("https://mock-rl.ctf.example"),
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
    ) -> ctf_platform::traits::BoxFuture<'a, CtfResult<ctf_core::models::SubmitResult>> {
        Box::pin(async { Ok(ctf_core::models::SubmitResult::default()) })
    }

    fn container_policy(&self) -> ContainerPolicy {
        ContainerPolicy {
            min_op_gap_secs: 0,
            max_renews: Some(5),
            restart_rotates_flag: true,
            supports_extend: true,
            supports_status: true,
        }
    }

    fn instance_status<'a>(
        &'a self,
        _challenge_id: &'a ChallengeId,
    ) -> ctf_platform::traits::BoxFuture<'a, CtfResult<ContainerInfo>> {
        self.status_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let rl = self.status_err_429;
        let rem = self.remaining_secs;
        let exp = self.expires_at_unix;
        Box::pin(async move {
            if rl {
                Err(CtfError::rate_limited(Some(12), "status 429"))
            } else {
                Ok(ContainerInfo {
                    status: ContainerStatus::Running,
                    endpoint: Some(String::from("10.0.0.10:1337")),
                    expires_at_unix: exp,
                    remaining_secs: rem,
                    renew_count: 0,
                })
            }
        })
    }

    fn start_instance<'a>(
        &'a self,
        _challenge_id: &'a ChallengeId,
    ) -> ctf_platform::traits::BoxFuture<'a, CtfResult<ContainerInfo>> {
        let running = self.start_running;
        Box::pin(async move {
            Ok(ContainerInfo {
                status: if running {
                    ContainerStatus::Running
                } else {
                    ContainerStatus::Starting
                },
                endpoint: Some(String::from("10.0.0.10:1337")),
                expires_at_unix: None,
                remaining_secs: Some(1800),
                renew_count: 0,
            })
        })
    }

    fn stop_instance<'a>(
        &'a self,
        _challenge_id: &'a ChallengeId,
    ) -> ctf_platform::traits::BoxFuture<'a, CtfResult<String>> {
        Box::pin(async { Ok(String::from("stopped")) })
    }

    fn extend_instance<'a>(
        &'a self,
        _challenge_id: &'a ChallengeId,
    ) -> ctf_platform::traits::BoxFuture<'a, CtfResult<ContainerInfo>> {
        self.extend_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let rl = self.extend_err_429;
        Box::pin(async move {
            if rl {
                Err(CtfError::rate_limited(Some(15), "extend 429"))
            } else {
                Ok(ContainerInfo {
                    status: ContainerStatus::Running,
                    endpoint: Some(String::from("10.0.0.10:1337")),
                    expires_at_unix: None,
                    remaining_secs: Some(1800),
                    renew_count: 1,
                })
            }
        })
    }
}

#[tokio::test]
async fn instance_service_start_enrolls_resets_approve_rotate_and_stop_unenrolls()
-> CtfResult<()> {
    let ws = tempfile::tempdir()?;
    let db = WorkspaceDb::open(ws.path())?;
    let cid = ChallengeId::from("inst1");
    db.upsert_challenge(&ctf_core::models::Challenge {
        id: cid.clone(),
        name: String::from("Container Pwn"),
        category: String::from("Pwn"),
        canonical_category: String::from("pwn"),
        ..ctf_core::models::Challenge::default()
    })?;
    let unique_origin = format!("https://inst-{}.ctf.example", uuid::Uuid::new_v4());
    let service = InstanceService::new(ws.path(), unique_origin);
    let plat = RateLimitedKeepalivePlatform {
        status_err_429: false,
        extend_err_429: false,
        start_running: true,
        status_calls: std::sync::atomic::AtomicU32::new(0),
        extend_calls: std::sync::atomic::AtomicU32::new(0),
        remaining_secs: Some(1800),
        expires_at_unix: None,
    };

    let _ = service.start(&plat, Some(&db), &cid).await?;
    let enrolled = KeepaliveManager::load_tracker(&db, &cid)?
        .ok_or_else(|| CtfError::internal("expected enrolled tracker"))?;
    assert_eq!(enrolled.challenge_name, "Container Pwn");
    assert!(matches!(enrolled.state, KeepaliveState::Alive { .. }));

    let mut blocked = enrolled;
    let _ = blocked.transition_on_dead(2_000, ContainerStatus::Stopped, FlagState::Hoarded);
    assert!(blocked.approve_manual_restart(2_010));
    KeepaliveManager::save_tracker(&db, &blocked)?;

    let _ = service.start(&plat, Some(&db), &cid).await?;
    let after_rotate = KeepaliveManager::load_tracker(&db, &cid)?
        .ok_or_else(|| CtfError::internal("expected tracker after approve-rotate start"))?;
    assert!(matches!(after_rotate.state, KeepaliveState::Alive { .. }));

    let _ = service.stop(&plat, Some(&db), &cid).await?;
    assert!(KeepaliveManager::load_tracker(&db, &cid)?.is_none());
    Ok(())
}

#[tokio::test]
async fn tick_tracker_skips_and_deletes_solved_by_me_challenge() -> CtfResult<()> {
    let ws = tempfile::tempdir()?;
    let db = WorkspaceDb::open_in_memory()?;
    let cid = ChallengeId::from("solved1");
    db.upsert_challenge(&ctf_core::models::Challenge {
        id: cid.clone(),
        name: String::from("Already Done"),
        solve_state: SolveState::SolvedByMe,
        ..ctf_core::models::Challenge::default()
    })?;
    let mut tracker = KeepaliveTracker::new(cid.clone(), "Already Done", gzctf_policy(), 1_000);
    KeepaliveManager::save_tracker(&db, &tracker)?;

    let unique_origin = format!("https://solved-{}.ctf.example", uuid::Uuid::new_v4());
    let manager = KeepaliveManager::new(ws.path(), unique_origin, true);
    let plat = RateLimitedKeepalivePlatform {
        status_err_429: false,
        extend_err_429: false,
        start_running: true,
        status_calls: std::sync::atomic::AtomicU32::new(0),
        extend_calls: std::sync::atomic::AtomicU32::new(0),
        remaining_secs: Some(100),
        expires_at_unix: None,
    };

    let events = manager.tick_tracker(&plat, &db, &mut tracker, true).await?;
    assert!(events.is_empty());
    assert_eq!(
        plat.status_calls.load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    assert!(KeepaliveManager::load_tracker(&db, &cid)?.is_none());
    Ok(())
}

#[tokio::test]
async fn tick_tracker_propagates_rate_limited_without_dead_transition() -> CtfResult<()> {
    let ws = tempfile::tempdir()?;
    let db = WorkspaceDb::open_in_memory()?;
    let unique_origin = format!("https://ka429-{}.ctf.example", uuid::Uuid::new_v4());
    let manager = KeepaliveManager::new(ws.path(), unique_origin.clone(), true);
    let mut tracker = KeepaliveTracker::new(
        ChallengeId::from("rl1"),
        "Rate Limited Box",
        gzctf_policy(),
        1_000,
    );
    tracker.endpoint = Some(String::from("127.0.0.1:1"));
    tracker.tcp_fail_count = TCP_PROBE_THRESHOLD;

    let plat = RateLimitedKeepalivePlatform {
        status_err_429: true,
        extend_err_429: false,
        start_running: true,
        status_calls: std::sync::atomic::AtomicU32::new(0),
        extend_calls: std::sync::atomic::AtomicU32::new(0),
        remaining_secs: None,
        expires_at_unix: None,
    };

    let res = manager.tick_tracker(&plat, &db, &mut tracker, true).await;
    assert!(matches!(res, Err(CtfError::RateLimited { .. })));
    assert!(matches!(tracker.state, KeepaliveState::Alive { .. }));

    let cd_gate = OriginCooldownGate::new(ws.path(), &unique_origin);
    assert!(cd_gate.remaining_wait() >= Duration::from_secs(10));
    let _ = std::fs::remove_file(cd_gate.state_path());

    let ext_origin = format!("https://kaext429-{}.ctf.example", uuid::Uuid::new_v4());
    let ext_mgr = KeepaliveManager::new(ws.path(), ext_origin.clone(), true);
    let mut ext_tracker = KeepaliveTracker::new(
        ChallengeId::from("rl2"),
        "Extend 429 Box",
        gzctf_policy(),
        1_000,
    );
    ext_tracker.est_lifetime_secs = Some(1800);
    let ext_plat = RateLimitedKeepalivePlatform {
        status_err_429: false,
        extend_err_429: true,
        start_running: true,
        status_calls: std::sync::atomic::AtomicU32::new(0),
        extend_calls: std::sync::atomic::AtomicU32::new(0),
        remaining_secs: Some(120),
        expires_at_unix: None,
    };
    let ext_res = ext_mgr
        .tick_tracker(&ext_plat, &db, &mut ext_tracker, true)
        .await;
    assert!(matches!(ext_res, Err(CtfError::RateLimited { .. })));
    assert!(matches!(
        ext_tracker.state,
        KeepaliveState::RenewBackoff { .. }
    ));
    let ext_cd = OriginCooldownGate::new(ws.path(), &ext_origin);
    let _ = std::fs::remove_file(ext_cd.state_path());
    Ok(())
}

#[tokio::test]
async fn tick_tracker_uses_server_clock_timestamp_for_expires_at_unix() -> CtfResult<()> {
    let ws = tempfile::tempdir()?;
    let db = WorkspaceDb::open_in_memory()?;
    let unique_origin = format!("https://kaclk-{}.ctf.example", uuid::Uuid::new_v4());
    let manager = KeepaliveManager::new(ws.path(), unique_origin, true);
    let mut tracker = KeepaliveTracker::new(
        ChallengeId::from("clk1"),
        "Clock Box",
        gzctf_policy(),
        10_000,
    );
    tracker.est_lifetime_secs = Some(1800);

    let plat = RateLimitedKeepalivePlatform {
        status_err_429: false,
        extend_err_429: false,
        start_running: true,
        status_calls: std::sync::atomic::AtomicU32::new(0),
        extend_calls: std::sync::atomic::AtomicU32::new(0),
        remaining_secs: None,
        expires_at_unix: Some(11_000),
    };

    let _ = manager
        .tick_tracker_with_clock(&plat, &db, &mut tracker, true, Some(10_800), None)
        .await?;
    assert_eq!(
        plat.extend_calls.load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    assert_eq!(tracker.renew_count, 1);
    Ok(())
}
