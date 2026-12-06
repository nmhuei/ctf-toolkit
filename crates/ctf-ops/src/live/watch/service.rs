use super::state::{compute_next_wake, hash_scoreboard, random_unit};
use super::{
    ADAPTIVE_SCOREBOARD_INTERVAL_SECS, CHALLENGE_BURST_DURATION_SECS,
    CHALLENGE_BURST_INTERVAL_SECS, CLOCK_RECALIBRATE_INTERVAL_SECS, ClockSample,
    ClockSampleOutcome, DEFAULT_NOTICE_RING_CAPACITY, NoticeRing, POST_ABORT_DRAIN_MS,
    PollTaskState, SCOREBOARD_IDLE_ROUNDS, ServerClock, WatchCommand, WatchEvent, WatchLease,
    WatchOptions, diff_challenges, fingerprint_challenge, is_event_window_active,
};
use crate::live::keepalive::{KeepaliveEscalation, KeepaliveManager, KeepaliveTracker};
use crate::live::rank::{CachedScoreboardSnapshot, persist_scoreboard_state};
use crate::live::submit::{DEFAULT_RATE_LIMIT_COOLDOWN_SECS, OriginCooldownGate};
use ctf_core::category::CategoryRegistry;
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::{Challenge, ChallengeId, NoticeItem};
use ctf_core::sanitize::sanitize_terminal_text;
use ctf_net::client::CtfHttpClient;
use ctf_net::origin::normalize_origin;
use ctf_platform::traits::{CtfPlatform, ScoreboardPage};
use ctf_storage::db::{WalCheckpointMode, WorkspaceDb};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use url::Url;

enum PollResult {
    Notices(CtfResult<Vec<NoticeItem>>),
    Challenges(CtfResult<Vec<Challenge>>),
    Scoreboard(CtfResult<ScoreboardPage>),
    ClockSamples(Vec<ClockSample>),
}

type KeepaliveBatchOutcome = Vec<(ChallengeId, CtfResult<Vec<KeepaliveEscalation>>)>;
type KeepaliveBatchFuture<'a> = Pin<Box<dyn Future<Output = KeepaliveBatchOutcome> + 'a>>;

async fn send_watch_event(
    event_tx: &mpsc::Sender<WatchEvent>,
    cancel: &CancellationToken,
    event: WatchEvent,
) -> bool {
    tokio::select! {
        biased;
        _ = cancel.cancelled() => false,
        res = event_tx.send(event) => res.is_ok(),
    }
}

async fn send_terminal_event(event_tx: &mpsc::Sender<WatchEvent>, event: WatchEvent) {
    let _ = tokio::time::timeout(Duration::from_millis(200), event_tx.send(event)).await;
}

async fn poll_keepalive_batch(
    slot: &mut Option<KeepaliveBatchFuture<'_>>,
) -> KeepaliveBatchOutcome {
    match slot.as_mut() {
        Some(fut) => fut.await,
        None => std::future::pending().await,
    }
}

pub struct WatchService;

impl WatchService {
    pub async fn run(
        platform: Arc<dyn CtfPlatform>,
        client: &CtfHttpClient,
        db: Option<&WorkspaceDb>,
        options: WatchOptions,
        mut cmd_rx: mpsc::Receiver<WatchCommand>,
        event_tx: mpsc::Sender<WatchEvent>,
        cancel: CancellationToken,
    ) -> CtfResult<()> {
        let _lease = WatchLease::acquire(&options.workspace_dir)?;
        let info = platform.info();
        let categories = CategoryRegistry::with_builtins();
        let origin_key = Url::parse(&info.base_url)
            .ok()
            .and_then(|u| normalize_origin(&u).ok())
            .map(|o| o.to_string())
            .unwrap_or_else(|| info.base_url.trim().to_ascii_lowercase());
        let keepalive_manager = KeepaliveManager::new(
            &options.workspace_dir,
            origin_key.clone(),
            options.practice_mode,
        );
        let cooldown_gate = OriginCooldownGate::new(&options.workspace_dir, &origin_key);
        let bg_db: Option<Arc<StdMutex<WorkspaceDb>>> = match db.and_then(WorkspaceDb::path) {
            Some(path) => {
                let db_path = path.to_path_buf();
                tokio::task::spawn_blocking(move || WorkspaceDb::open_path(&db_path).ok())
                    .await
                    .ok()
                    .flatten()
                    .map(|opened| Arc::new(StdMutex::new(opened)))
            }
            None => None,
        };
        let mut clock = ServerClock::new();
        let parsed_base_url = Url::parse(&info.base_url).ok();

        if let Some(ref base_url) = parsed_base_url {
            let cal_res = tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    send_terminal_event(
                        &event_tx,
                        WatchEvent::Stopped {
                            reason: String::from("cancelled"),
                        },
                    )
                    .await;
                    return Ok(());
                }
                res = clock.calibrate_from_head(client, base_url, 3) => res,
            };
            if let Ok(Some(ClockSampleOutcome::Applied {
                offset_ms, rtt_ms, ..
            })) = cal_res
                && !send_watch_event(
                    &event_tx,
                    &cancel,
                    WatchEvent::ClockSynced {
                        offset_ms,
                        rtt_ms: Some(rtt_ms),
                    },
                )
                .await
            {
                return Ok(());
            }
        }

        let event_window = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                send_terminal_event(
                    &event_tx,
                    WatchEvent::Stopped {
                        reason: String::from("cancelled"),
                    },
                )
                .await;
                return Ok(());
            }
            res = platform.fetch_event_times() => res.ok().flatten().unwrap_or_default(),
        };

        if !send_watch_event(
            &event_tx,
            &cancel,
            WatchEvent::Started {
                platform: info.display_name.clone(),
                event_window,
            },
        )
        .await
        {
            return Ok(());
        }

        let now = Instant::now();
        let (chall_init_delay, sb_init_delay, ka_init_delay) = if options.once {
            (Duration::ZERO, Duration::ZERO, Duration::ZERO)
        } else {
            (
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_secs(3),
            )
        };
        let mut notices_task = PollTaskState::with_initial_delay(
            "notices",
            Duration::from_secs(options.notices_interval_secs.max(1)),
            Duration::ZERO,
            now,
        );
        let mut challenges_task = PollTaskState::with_initial_delay(
            "challenges",
            Duration::from_secs(options.challenges_interval_secs.max(1)),
            chall_init_delay,
            now,
        );
        let mut scoreboard_task = PollTaskState::with_initial_delay(
            "scoreboard",
            Duration::from_secs(options.scoreboard_interval_secs.max(1)),
            sb_init_delay,
            now,
        );
        let mut keepalive_task = PollTaskState::with_initial_delay(
            "keepalive",
            Duration::from_secs(options.keepalive_interval_secs.max(1)),
            ka_init_delay,
            now,
        );

        let mut next_clock_recal_at = if !options.once && parsed_base_url.is_some() {
            now.checked_add(Duration::from_secs(CLOCK_RECALIBRATE_INTERVAL_SECS))
        } else {
            None
        };
        let mut clock_recal_in_flight = false;

        let mut notice_ring = db
            .and_then(|d| d.load_watch_state("notice_ring").ok().flatten())
            .and_then(|rec| serde_json::from_str::<Vec<String>>(&rec.value_json).ok())
            .map(|ids| NoticeRing::from_ordered_ids(ids, DEFAULT_NOTICE_RING_CAPACITY))
            .unwrap_or_else(NoticeRing::with_default_capacity);
        let mut recent_notices: VecDeque<NoticeItem> = db
            .and_then(|d| d.load_watch_state("notices").ok().flatten())
            .and_then(|rec| serde_json::from_str::<Vec<NoticeItem>>(&rec.value_json).ok())
            .map(|items| {
                let mut queue = VecDeque::with_capacity(DEFAULT_NOTICE_RING_CAPACITY);
                for item in items {
                    while queue.len() >= DEFAULT_NOTICE_RING_CAPACITY {
                        queue.pop_front();
                    }
                    queue.push_back(item);
                }
                queue
            })
            .unwrap_or_default();

        let mut known_challenges: BTreeMap<ChallengeId, u64> = BTreeMap::new();
        if let Some(database) = db
            && let Ok(existing) = database.list_challenges()
        {
            for ch in &existing {
                known_challenges.insert(ch.id.clone(), fingerprint_challenge(ch));
            }
        }

        let mut last_scoreboard_hash: Option<[u8; 32]> = None;
        let mut scoreboard_idle_rounds: u32 = 0;
        let mut burst_until: Option<Instant> = None;
        let mut sync_paused = false;
        let mut keepalive_paused = !options.enable_keepalive;
        let mut once_pending: u8 = 0;

        let poll_cancel = cancel.child_token();
        let mut poll_tasks: JoinSet<Option<PollResult>> = JoinSet::new();
        let mut poll_task_kinds: HashMap<tokio::task::Id, &'static str> = HashMap::new();
        let mut keepalive_fut: Option<KeepaliveBatchFuture<'_>> = None;
        let mut stop_reason: Option<String> = None;

        loop {
            let loop_now = Instant::now();
            let capabilities = platform.info().capabilities;

            if !options.once {
                let shared_cd = cooldown_gate.remaining_wait();
                if !shared_cd.is_zero() {
                    let until = loop_now.checked_add(shared_cd).unwrap_or(loop_now);
                    notices_task.defer_until(until);
                    challenges_task.defer_until(until);
                    scoreboard_task.defer_until(until);
                    keepalive_task.defer_until(until);
                }
            }

            if let Some(deadline) = burst_until
                && loop_now >= deadline
            {
                burst_until = None;
                challenges_task.set_base_interval(Duration::from_secs(
                    options.challenges_interval_secs.max(1),
                ));
            }

            if !options.practice_mode
                && let Some(end_utc) = event_window.end_utc
            {
                let grace_end =
                    end_utc.saturating_add(i64::try_from(options.grace_secs).unwrap_or(300));
                if clock.now_utc_secs() > grace_end && once_pending == 0 {
                    send_terminal_event(
                        &event_tx,
                        WatchEvent::WindowClosed {
                            grace_elapsed: true,
                        },
                    )
                    .await;
                    stop_reason = Some(String::from("event window closed"));
                    break;
                }
            }

            if !options.once
                && !clock_recal_in_flight
                && let Some(ref base_url) = parsed_base_url
                && next_clock_recal_at.is_some_and(|t| loop_now >= t)
                && cooldown_gate.remaining_wait().is_zero()
            {
                clock_recal_in_flight = true;
                next_clock_recal_at =
                    loop_now.checked_add(Duration::from_secs(CLOCK_RECALIBRATE_INTERVAL_SECS));
                let http_client = client.clone();
                let target_url = base_url.clone();
                let task_cancel = poll_cancel.child_token();
                let handle = poll_tasks.spawn(async move {
                    tokio::select! {
                        biased;
                        _ = task_cancel.cancelled() => None,
                        samples = ServerClock::sample_head_clock(
                            &http_client,
                            &target_url,
                            2,
                            Duration::from_secs(3),
                        ) => Some(PollResult::ClockSamples(samples)),
                    }
                });
                poll_task_kinds.insert(handle.id(), "clock");
            }

            if !sync_paused {
                if capabilities.notices && notices_task.is_due(loop_now) {
                    notices_task.set_in_flight(true);
                    once_pending = once_pending.saturating_add(1);
                    let plat = Arc::clone(&platform);
                    let task_cancel = poll_cancel.child_token();
                    let handle = poll_tasks.spawn(async move {
                        tokio::select! {
                            biased;
                            _ = task_cancel.cancelled() => None,
                            r = plat.fetch_notices() => Some(PollResult::Notices(r)),
                        }
                    });
                    poll_task_kinds.insert(handle.id(), "notices");
                }

                if challenges_task.is_due(loop_now) {
                    challenges_task.set_in_flight(true);
                    once_pending = once_pending.saturating_add(1);
                    let plat = Arc::clone(&platform);
                    let task_cancel = poll_cancel.child_token();
                    let handle = poll_tasks.spawn(async move {
                        tokio::select! {
                            biased;
                            _ = task_cancel.cancelled() => None,
                            r = plat.fetch_challenges() => Some(PollResult::Challenges(r)),
                        }
                    });
                    poll_task_kinds.insert(handle.id(), "challenges");
                }

                if capabilities.scoreboard && scoreboard_task.is_due(loop_now) {
                    scoreboard_task.set_in_flight(true);
                    once_pending = once_pending.saturating_add(1);
                    let plat = Arc::clone(&platform);
                    let etag = scoreboard_task.last_etag().map(str::to_owned);
                    let task_cancel = poll_cancel.child_token();
                    let handle = poll_tasks.spawn(async move {
                        tokio::select! {
                            biased;
                            _ = task_cancel.cancelled() => None,
                            r = plat.fetch_scoreboard(etag.as_deref()) => Some(PollResult::Scoreboard(r)),
                        }
                    });
                    poll_task_kinds.insert(handle.id(), "scoreboard");
                }
            }

            if options.enable_keepalive
                && !keepalive_paused
                && keepalive_task.is_due(loop_now)
                && keepalive_fut.is_none()
                && db.is_some()
            {
                let trackers: Vec<KeepaliveTracker> = if let Some(ref bg) = bg_db {
                    let bg_arc = Arc::clone(bg);
                    tokio::task::spawn_blocking(move || {
                        bg_arc
                            .lock()
                            .ok()
                            .and_then(|guard| guard.list_keepalives().ok())
                            .unwrap_or_default()
                            .into_iter()
                            .filter_map(|rec| {
                                serde_json::from_str::<KeepaliveTracker>(&rec.state_json).ok()
                            })
                            .collect()
                    })
                    .await
                    .unwrap_or_default()
                } else if let Some(database) = db {
                    database
                        .list_keepalives()
                        .unwrap_or_default()
                        .into_iter()
                        .filter_map(|rec| {
                            serde_json::from_str::<KeepaliveTracker>(&rec.state_json).ok()
                        })
                        .collect()
                } else {
                    Vec::new()
                };

                if (capabilities.dynamic_container || !trackers.is_empty()) && !trackers.is_empty()
                {
                    keepalive_task.set_in_flight(true);
                    once_pending = once_pending.saturating_add(1);
                    let plat = Arc::clone(&platform);
                    let server_now_unix = clock.now_utc_secs();
                    let window_active = is_event_window_active(&event_window, server_now_unix);
                    let km = &keepalive_manager;
                    let ka_cancel = poll_cancel.child_token();
                    let ka_bg_db = bg_db.clone();
                    let ka_direct_db = db;
                    keepalive_fut = Some(Box::pin(async move {
                        let mut outcomes = Vec::with_capacity(trackers.len());
                        for mut tracker in trackers {
                            if ka_cancel.is_cancelled() {
                                break;
                            }
                            let cid = tracker.challenge_id.clone();
                            let res = if let Some(ref bg) = ka_bg_db {
                                km.tick_tracker_with_bg_db(
                                    plat.as_ref(),
                                    Arc::clone(bg),
                                    &mut tracker,
                                    window_active,
                                    Some(server_now_unix),
                                    Some(&ka_cancel),
                                )
                                .await
                            } else if let Some(database) = ka_direct_db {
                                km.tick_tracker_with_clock(
                                    plat.as_ref(),
                                    database,
                                    &mut tracker,
                                    window_active,
                                    Some(server_now_unix),
                                    Some(&ka_cancel),
                                )
                                .await
                            } else {
                                Ok(Vec::new())
                            };
                            let is_rate_limited =
                                matches!(res, Err(CtfError::RateLimited { .. }));
                            outcomes.push((cid, res));
                            if is_rate_limited {
                                break;
                            }
                        }
                        outcomes
                    }));
                } else {
                    keepalive_task.on_success(loop_now, clock.now_utc_secs(), random_unit());
                }
            }

            if options.once && once_pending == 0 {
                stop_reason = Some(String::from("once pass completed"));
                break;
            }

            let next_wake = compute_next_wake(
                loop_now,
                &[
                    (&notices_task, !sync_paused && capabilities.notices),
                    (&challenges_task, !sync_paused),
                    (&scoreboard_task, !sync_paused && capabilities.scoreboard),
                    (
                        &keepalive_task,
                        options.enable_keepalive && !keepalive_paused && db.is_some(),
                    ),
                ],
                burst_until,
                next_clock_recal_at,
            );

            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    stop_reason = Some(String::from("cancelled"));
                    break;
                }
                maybe_cmd = cmd_rx.recv() => {
                    match maybe_cmd {
                        Some(WatchCommand::Quit) | None => {
                            stop_reason = Some(String::from("quit requested"));
                            break;
                        }
                        Some(WatchCommand::TogglePauseSync) => {
                            sync_paused = !sync_paused;
                            if !send_watch_event(&event_tx, &cancel, WatchEvent::SyncPaused(sync_paused)).await {
                                break;
                            }
                        }
                        Some(WatchCommand::TogglePauseKeepalive) => {
                            keepalive_paused = !keepalive_paused;
                            if !send_watch_event(&event_tx, &cancel, WatchEvent::KeepalivePaused(keepalive_paused)).await {
                                break;
                            }
                        }
                        Some(WatchCommand::RefreshNow) => {
                            let now_refresh = Instant::now();
                            notices_task.force_due_now(now_refresh);
                            challenges_task.force_due_now(now_refresh);
                            scoreboard_task.force_due_now(now_refresh);
                            keepalive_task.force_due_now(now_refresh);
                        }
                    }
                }
                outcomes = poll_keepalive_batch(&mut keepalive_fut), if keepalive_fut.is_some() => {
                    keepalive_fut = None;
                    once_pending = once_pending.saturating_sub(1);
                    keepalive_task.set_in_flight(false);
                    let finish_now = Instant::now();
                    let now_unix = clock.now_utc_secs();
                    let jitter_unit = random_unit();
                    let mut rate_limit_retry: Option<Option<u64>> = None;
                    let mut first_error: Option<String> = None;
                    let mut channel_closed = false;

                    for (_cid, res) in outcomes {
                        match res {
                            Ok(escalations) => {
                                for ev in escalations {
                                    if !send_watch_event(
                                        &event_tx,
                                        &cancel,
                                        WatchEvent::KeepaliveTick {
                                            challenge_id: ev.challenge_id,
                                            level: ev.level.as_str().to_owned(),
                                            message: ev.message,
                                        },
                                    )
                                    .await
                                    {
                                        channel_closed = true;
                                        break;
                                    }
                                }
                            }
                            Err(CtfError::RateLimited { retry_after_secs, .. }) => {
                                rate_limit_retry = Some(retry_after_secs);
                            }
                            Err(err) => {
                                let msg = err.to_string();
                                if first_error.is_none() {
                                    first_error = Some(msg.clone());
                                }
                                if !send_watch_event(
                                    &event_tx,
                                    &cancel,
                                    WatchEvent::TaskError {
                                        task: String::from("keepalive"),
                                        message: msg,
                                    },
                                )
                                .await
                                {
                                    channel_closed = true;
                                }
                            }
                        }
                        if channel_closed {
                            break;
                        }
                    }

                    if channel_closed {
                        break;
                    }

                    if let Some(retry_after) = rate_limit_retry {
                        let delay = keepalive_task.on_rate_limited(
                            retry_after.map(Duration::from_secs),
                            finish_now,
                            jitter_unit,
                        );
                        let _ = cooldown_gate
                            .record_rate_limit_async(
                                retry_after,
                                delay.as_secs().max(DEFAULT_RATE_LIMIT_COOLDOWN_SECS),
                            )
                            .await;
                        let until = finish_now.checked_add(delay).unwrap_or(finish_now);
                        notices_task.defer_until(until);
                        challenges_task.defer_until(until);
                        scoreboard_task.defer_until(until);
                        if !send_watch_event(
                            &event_tx,
                            &cancel,
                            WatchEvent::RateLimited {
                                task: String::from("keepalive"),
                                delay_secs: delay.as_secs(),
                            },
                        )
                        .await
                        {
                            break;
                        }
                    } else if let Some(err_msg) = first_error {
                        keepalive_task.on_error(finish_now, err_msg, jitter_unit);
                    } else {
                        keepalive_task.on_success(finish_now, now_unix, jitter_unit);
                    }

                    if options.once && once_pending == 0 {
                        stop_reason = Some(String::from("once pass completed"));
                        break;
                    }
                }
                Some(joined) = poll_tasks.join_next_with_id(), if !poll_tasks.is_empty() => {
                    let finish_now = Instant::now();
                    let now_unix = clock.now_utc_secs();
                    let jitter_unit = random_unit();
                    let mut channel_closed = false;

                    match joined {
                        Ok((task_id, Some(PollResult::ClockSamples(samples)))) => {
                            poll_task_kinds.remove(&task_id);
                            clock_recal_in_flight = false;
                            if let Some(ClockSampleOutcome::Applied {
                                offset_ms, rtt_ms, ..
                            }) = clock.apply_best_samples(&samples)
                                && !send_watch_event(
                                    &event_tx,
                                    &cancel,
                                    WatchEvent::ClockSynced {
                                        offset_ms,
                                        rtt_ms: Some(rtt_ms),
                                    },
                                )
                                .await
                            {
                                channel_closed = true;
                            }
                        }
                        Ok((task_id, Some(result))) => {
                            poll_task_kinds.remove(&task_id);
                            once_pending = once_pending.saturating_sub(1);
                            match result {
                                PollResult::ClockSamples(_) => {}
                                PollResult::Notices(res) => {
                                    notices_task.set_in_flight(false);
                                    match res {
                                        Ok(items) => {
                                            notices_task.on_success(finish_now, now_unix, jitter_unit);
                                            let mut ring_changed = false;
                                            for item in items {
                                                if notice_ring.insert(item.id.clone()) {
                                                    ring_changed = true;
                                                    while recent_notices.len() >= DEFAULT_NOTICE_RING_CAPACITY {
                                                        recent_notices.pop_front();
                                                    }
                                                    recent_notices.push_back(item.clone());
                                                    if !send_watch_event(
                                                        &event_tx,
                                                        &cancel,
                                                        WatchEvent::NoticeReceived(item),
                                                    )
                                                    .await
                                                    {
                                                        channel_closed = true;
                                                        break;
                                                    }
                                                }
                                            }
                                            if ring_changed && db.is_some() {
                                                let ring_json = serde_json::to_string(&notice_ring.ordered_ids()).ok();
                                                let notices_json = serde_json::to_string(
                                                    &recent_notices.iter().collect::<Vec<&NoticeItem>>(),
                                                )
                                                .ok();
                                                if let Some(ref bg) = bg_db {
                                                    let bg_arc = Arc::clone(bg);
                                                    let _ = tokio::task::spawn_blocking(move || {
                                                        if let Ok(guard) = bg_arc.lock() {
                                                            let _ = guard.transaction(|tx_db| {
                                                                if let Some(ref json) = ring_json {
                                                                    let _ = tx_db.save_watch_state("notice_ring", json);
                                                                }
                                                                if let Some(ref json) = notices_json {
                                                                    let _ = tx_db.save_watch_state("notices", json);
                                                                }
                                                                Ok(())
                                                            });
                                                        }
                                                    })
                                                    .await;
                                                } else if let Some(database) = db {
                                                    let _ = database.transaction(|tx_db| {
                                                        if let Some(ref json) = ring_json {
                                                            let _ = tx_db.save_watch_state("notice_ring", json);
                                                        }
                                                        if let Some(ref json) = notices_json {
                                                            let _ = tx_db.save_watch_state("notices", json);
                                                        }
                                                        Ok(())
                                                    });
                                                }
                                            }
                                        }
                                        Err(CtfError::RateLimited { retry_after_secs, .. }) => {
                                            let delay = notices_task.on_rate_limited(
                                                retry_after_secs.map(Duration::from_secs),
                                                finish_now,
                                                jitter_unit,
                                            );
                                            let _ = cooldown_gate
                                                .record_rate_limit_async(
                                                    retry_after_secs,
                                                    delay.as_secs().max(DEFAULT_RATE_LIMIT_COOLDOWN_SECS),
                                                )
                                                .await;
                                            let until = finish_now.checked_add(delay).unwrap_or(finish_now);
                                            challenges_task.defer_until(until);
                                            scoreboard_task.defer_until(until);
                                            keepalive_task.defer_until(until);
                                            if !send_watch_event(
                                                &event_tx,
                                                &cancel,
                                                WatchEvent::RateLimited {
                                                    task: String::from("notices"),
                                                    delay_secs: delay.as_secs(),
                                                },
                                            )
                                            .await
                                            {
                                                channel_closed = true;
                                            }
                                        }
                                        Err(err) => {
                                            notices_task.on_error(finish_now, err.to_string(), jitter_unit);
                                            if !send_watch_event(
                                                &event_tx,
                                                &cancel,
                                                WatchEvent::TaskError {
                                                    task: String::from("notices"),
                                                    message: err.to_string(),
                                                },
                                            )
                                            .await
                                            {
                                                channel_closed = true;
                                            }
                                        }
                                    }
                                }
                                PollResult::Challenges(res) => {
                                    challenges_task.set_in_flight(false);
                                    match res {
                                        Ok(mut challenges) => {
                                            for ch in &mut challenges {
                                                if ch.canonical_category.trim().is_empty() {
                                                    ch.canonical_category =
                                                        categories.normalize_key(&ch.category).to_owned();
                                                }
                                            }
                                            let total = challenges.len();
                                            let (diff, next_map) =
                                                diff_challenges(&known_challenges, &challenges);
                                            if !diff.is_empty() && db.is_some() {
                                                let changed_ids: HashSet<&ChallengeId> = diff
                                                    .added
                                                    .iter()
                                                    .chain(diff.updated.iter())
                                                    .collect();
                                                if !changed_ids.is_empty() {
                                                    if let Some(ref bg) = bg_db {
                                                        let changed_owned: Vec<Challenge> = challenges
                                                            .iter()
                                                            .filter(|ch| changed_ids.contains(&ch.id))
                                                            .cloned()
                                                            .collect();
                                                        let bg_arc = Arc::clone(bg);
                                                        let _ = tokio::task::spawn_blocking(move || {
                                                            if let Ok(guard) = bg_arc.lock() {
                                                                let refs: Vec<&Challenge> =
                                                                    changed_owned.iter().collect();
                                                                let _ = guard.upsert_challenges_batch_refs(&refs);
                                                            }
                                                        })
                                                        .await;
                                                    } else if let Some(database) = db {
                                                        let changed_refs: Vec<&Challenge> = challenges
                                                            .iter()
                                                            .filter(|ch| changed_ids.contains(&ch.id))
                                                            .collect();
                                                        let _ = database.upsert_challenges_batch_refs(&changed_refs);
                                                    }
                                                }
                                            }
                                            let had_prior = !known_challenges.is_empty();
                                            known_challenges = next_map;
                                            if !diff.is_empty() {
                                                let structural = diff.has_structural_change();
                                                if !send_watch_event(
                                                    &event_tx,
                                                    &cancel,
                                                    WatchEvent::ChallengesChanged { diff, total },
                                                )
                                                .await
                                                {
                                                    channel_closed = true;
                                                } else if had_prior && structural {
                                                    challenges_task.set_base_interval(Duration::from_secs(
                                                        CHALLENGE_BURST_INTERVAL_SECS,
                                                    ));
                                                    burst_until = finish_now.checked_add(Duration::from_secs(
                                                        CHALLENGE_BURST_DURATION_SECS,
                                                    ));
                                                    if !send_watch_event(
                                                        &event_tx,
                                                        &cancel,
                                                        WatchEvent::ChallengeBurstActivated {
                                                            duration_secs: CHALLENGE_BURST_DURATION_SECS,
                                                        },
                                                    )
                                                    .await
                                                    {
                                                        channel_closed = true;
                                                    }
                                                }
                                            }
                                            challenges_task.on_success(finish_now, now_unix, jitter_unit);
                                        }
                                        Err(CtfError::RateLimited { retry_after_secs, .. }) => {
                                            let delay = challenges_task.on_rate_limited(
                                                retry_after_secs.map(Duration::from_secs),
                                                finish_now,
                                                jitter_unit,
                                            );
                                            let _ = cooldown_gate
                                                .record_rate_limit_async(
                                                    retry_after_secs,
                                                    delay.as_secs().max(DEFAULT_RATE_LIMIT_COOLDOWN_SECS),
                                                )
                                                .await;
                                            let until = finish_now.checked_add(delay).unwrap_or(finish_now);
                                            notices_task.defer_until(until);
                                            scoreboard_task.defer_until(until);
                                            keepalive_task.defer_until(until);
                                            if !send_watch_event(
                                                &event_tx,
                                                &cancel,
                                                WatchEvent::RateLimited {
                                                    task: String::from("challenges"),
                                                    delay_secs: delay.as_secs(),
                                                },
                                            )
                                            .await
                                            {
                                                channel_closed = true;
                                            }
                                        }
                                        Err(err) => {
                                            challenges_task.on_error(finish_now, err.to_string(), jitter_unit);
                                            if !send_watch_event(
                                                &event_tx,
                                                &cancel,
                                                WatchEvent::TaskError {
                                                    task: String::from("challenges"),
                                                    message: err.to_string(),
                                                },
                                            )
                                            .await
                                            {
                                                channel_closed = true;
                                            }
                                        }
                                    }
                                }
                                PollResult::Scoreboard(res) => {
                                    scoreboard_task.set_in_flight(false);
                                    match res {
                                        Ok(page) => {
                                            if page.http_status == 429 {
                                                let delay = scoreboard_task.on_rate_limited(
                                                    page.retry_after_secs.map(Duration::from_secs),
                                                    finish_now,
                                                    jitter_unit,
                                                );
                                                let _ = cooldown_gate
                                                    .record_rate_limit_async(
                                                        page.retry_after_secs,
                                                        delay.as_secs().max(DEFAULT_RATE_LIMIT_COOLDOWN_SECS),
                                                    )
                                                    .await;
                                                let until = finish_now.checked_add(delay).unwrap_or(finish_now);
                                                notices_task.defer_until(until);
                                                challenges_task.defer_until(until);
                                                keepalive_task.defer_until(until);
                                                if !send_watch_event(
                                                    &event_tx,
                                                    &cancel,
                                                    WatchEvent::RateLimited {
                                                        task: String::from("scoreboard"),
                                                        delay_secs: delay.as_secs(),
                                                    },
                                                )
                                                .await
                                                {
                                                    channel_closed = true;
                                                }
                                            } else if page.http_status >= 400 {
                                                let err_msg = format!(
                                                    "scoreboard endpoint returned HTTP {}",
                                                    page.http_status
                                                );
                                                scoreboard_task.on_error(finish_now, err_msg.clone(), jitter_unit);
                                                if !send_watch_event(
                                                    &event_tx,
                                                    &cancel,
                                                    WatchEvent::TaskError {
                                                        task: String::from("scoreboard"),
                                                        message: err_msg,
                                                    },
                                                )
                                                .await
                                                {
                                                    channel_closed = true;
                                                }
                                            } else if page.not_modified {
                                                if let Some(etag) = page.etag {
                                                    scoreboard_task.set_last_etag(Some(etag));
                                                }
                                                scoreboard_idle_rounds = scoreboard_idle_rounds.saturating_add(1);
                                                if scoreboard_idle_rounds >= SCOREBOARD_IDLE_ROUNDS {
                                                    scoreboard_task.set_base_interval(Duration::from_secs(
                                                        ADAPTIVE_SCOREBOARD_INTERVAL_SECS
                                                            .max(options.scoreboard_interval_secs),
                                                    ));
                                                }
                                                scoreboard_task.on_success(finish_now, now_unix, jitter_unit);
                                            } else {
                                                let etag_ref = page.etag.clone();
                                                if let Some(etag) = page.etag {
                                                    scoreboard_task.set_last_etag(Some(etag));
                                                }
                                                if db.is_some() {
                                                    let clean_title = page
                                                        .title
                                                        .as_deref()
                                                        .map(sanitize_terminal_text)
                                                        .map(|s| s.trim().to_owned())
                                                        .filter(|s| !s.is_empty())
                                                        .unwrap_or_else(|| {
                                                            let fb = sanitize_terminal_text(&info.display_name);
                                                            if fb.trim().is_empty() {
                                                                String::from("CTF Competition")
                                                            } else {
                                                                fb
                                                            }
                                                        });
                                                    let total_teams = if page.total_teams > 0 {
                                                        page.total_teams
                                                    } else {
                                                        page.entries.len()
                                                    };
                                                    let snapshot = CachedScoreboardSnapshot {
                                                        title: clean_title,
                                                        total_teams,
                                                        standings: page.entries.clone(),
                                                    };
                                                    if let Some(ref bg) = bg_db {
                                                        let bg_arc = Arc::clone(bg);
                                                        let etag_owned = etag_ref.clone();
                                                        let _ = tokio::task::spawn_blocking(move || {
                                                            if let Ok(guard) = bg_arc.lock() {
                                                                let _ = guard.transaction(|tx_db| {
                                                                    persist_scoreboard_state(
                                                                        tx_db,
                                                                        &snapshot,
                                                                        etag_owned.as_deref(),
                                                                    );
                                                                    Ok(())
                                                                });
                                                            }
                                                        })
                                                        .await;
                                                    } else if let Some(database) = db {
                                                        let _ = database.transaction(|tx_db| {
                                                            persist_scoreboard_state(
                                                                tx_db,
                                                                &snapshot,
                                                                etag_ref.as_deref(),
                                                            );
                                                            Ok(())
                                                        });
                                                    }
                                                }
                                                let digest = hash_scoreboard(&page.entries);
                                                if last_scoreboard_hash == Some(digest) {
                                                    scoreboard_idle_rounds = scoreboard_idle_rounds.saturating_add(1);
                                                    if scoreboard_idle_rounds >= SCOREBOARD_IDLE_ROUNDS {
                                                        scoreboard_task.set_base_interval(Duration::from_secs(
                                                            ADAPTIVE_SCOREBOARD_INTERVAL_SECS
                                                                .max(options.scoreboard_interval_secs),
                                                        ));
                                                    }
                                                } else {
                                                    scoreboard_idle_rounds = 0;
                                                    last_scoreboard_hash = Some(digest);
                                                    scoreboard_task.set_base_interval(Duration::from_secs(
                                                        options.scoreboard_interval_secs.max(1),
                                                    ));
                                                }
                                                let me = page.entries.iter().find(|entry| entry.is_me);
                                                if !send_watch_event(
                                                    &event_tx,
                                                    &cancel,
                                                    WatchEvent::ScoreboardUpdated {
                                                        entries: page.entries.len(),
                                                        my_rank: me.map(|entry| entry.rank),
                                                        my_score: me.map(|entry| entry.score),
                                                    },
                                                )
                                                .await
                                                {
                                                    channel_closed = true;
                                                }
                                                scoreboard_task.on_success(finish_now, now_unix, jitter_unit);
                                            }
                                        }
                                        Err(CtfError::RateLimited { retry_after_secs, .. }) => {
                                            let delay = scoreboard_task.on_rate_limited(
                                                retry_after_secs.map(Duration::from_secs),
                                                finish_now,
                                                jitter_unit,
                                            );
                                            let _ = cooldown_gate
                                                .record_rate_limit_async(
                                                    retry_after_secs,
                                                    delay.as_secs().max(DEFAULT_RATE_LIMIT_COOLDOWN_SECS),
                                                )
                                                .await;
                                            let until = finish_now.checked_add(delay).unwrap_or(finish_now);
                                            notices_task.defer_until(until);
                                            challenges_task.defer_until(until);
                                            keepalive_task.defer_until(until);
                                            if !send_watch_event(
                                                &event_tx,
                                                &cancel,
                                                WatchEvent::RateLimited {
                                                    task: String::from("scoreboard"),
                                                    delay_secs: delay.as_secs(),
                                                },
                                            )
                                            .await
                                            {
                                                channel_closed = true;
                                            }
                                        }
                                        Err(err) => {
                                            scoreboard_task.on_error(finish_now, err.to_string(), jitter_unit);
                                            if !send_watch_event(
                                                &event_tx,
                                                &cancel,
                                                WatchEvent::TaskError {
                                                    task: String::from("scoreboard"),
                                                    message: err.to_string(),
                                                },
                                            )
                                            .await
                                            {
                                                channel_closed = true;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        Ok((task_id, None)) => {
                            let kind = poll_task_kinds.remove(&task_id).unwrap_or("unknown");
                            match kind {
                                "notices" => {
                                    notices_task.set_in_flight(false);
                                    once_pending = once_pending.saturating_sub(1);
                                }
                                "challenges" => {
                                    challenges_task.set_in_flight(false);
                                    once_pending = once_pending.saturating_sub(1);
                                }
                                "scoreboard" => {
                                    scoreboard_task.set_in_flight(false);
                                    once_pending = once_pending.saturating_sub(1);
                                }
                                "clock" => {
                                    clock_recal_in_flight = false;
                                }
                                _ => {}
                            }
                        }
                        Err(join_err) => {
                            let kind = poll_task_kinds.remove(&join_err.id()).unwrap_or("unknown");
                            let msg = format!("poll task '{kind}' aborted or panicked: {join_err}");
                            match kind {
                                "notices" => {
                                    notices_task.set_in_flight(false);
                                    notices_task.on_error(finish_now, msg.clone(), jitter_unit);
                                    once_pending = once_pending.saturating_sub(1);
                                }
                                "challenges" => {
                                    challenges_task.set_in_flight(false);
                                    challenges_task.on_error(finish_now, msg.clone(), jitter_unit);
                                    once_pending = once_pending.saturating_sub(1);
                                }
                                "scoreboard" => {
                                    scoreboard_task.set_in_flight(false);
                                    scoreboard_task.on_error(finish_now, msg.clone(), jitter_unit);
                                    once_pending = once_pending.saturating_sub(1);
                                }
                                "clock" => {
                                    clock_recal_in_flight = false;
                                }
                                _ => {}
                            }
                            if kind != "clock"
                                && !send_watch_event(
                                    &event_tx,
                                    &cancel,
                                    WatchEvent::TaskError {
                                        task: kind.to_owned(),
                                        message: msg,
                                    },
                                )
                                .await
                            {
                                channel_closed = true;
                            }
                        }
                    }

                    if channel_closed {
                        break;
                    }

                    if options.once && once_pending == 0 {
                        stop_reason = Some(String::from("once pass completed"));
                        break;
                    }
                }
                _ = tokio::time::sleep_until(tokio::time::Instant::from_std(next_wake)) => {}
            }
        }

        drop(keepalive_fut);
        poll_cancel.cancel();
        poll_tasks.abort_all();
        let abort_deadline =
            tokio::time::Instant::now() + Duration::from_millis(POST_ABORT_DRAIN_MS);
        while let Ok(Some(_)) =
            tokio::time::timeout_at(abort_deadline, poll_tasks.join_next()).await
        {}

        if let Some(ref bg) = bg_db {
            let bg_arc = Arc::clone(bg);
            let _ = tokio::task::spawn_blocking(move || {
                if let Ok(guard) = bg_arc.lock() {
                    let _ = guard.checkpoint_wal_mode(WalCheckpointMode::Passive);
                }
            })
            .await;
        } else if let Some(database) = db {
            let _ = database.checkpoint_wal_mode(WalCheckpointMode::Passive);
        }

        if let Some(reason) = stop_reason {
            send_terminal_event(&event_tx, WatchEvent::Stopped { reason }).await;
        }

        Ok(())
    }
}
