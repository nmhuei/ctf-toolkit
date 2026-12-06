use super::events::{
    AbortOnDrop, ReloadKind, ReloadOutcome, WorkspaceWatcher, spawn_single_flight_reload,
    spawn_termination_signal_listener,
};
use super::log_tail::{LogTailMsg, ScrubContext, spawn_log_tail_with_scrub};
use super::snapshot::{PersistentReadDb, load_workspace_snapshot_with_db};
use crate::app::{
    AppState, TuiEffect, TuiEvent, sanitize_clipboard_text, should_accept_key_event,
};
use crate::clipboard::copy_to_clipboard_async;
use crate::terminal::{TerminalGuard, suspend_and_exec_async};
use crate::theme::{ColorDepth, TuiTheme};
use crate::ui::render;
use crossterm::event::{Event, EventStream};
use ctf_core::config::AppConfig;
use ctf_core::error::CtfResult;
use futures_util::StreamExt;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

const SPINNER_TICK_INTERVAL: Duration = Duration::from_millis(100);
const FRAME_INTERVAL: Duration = Duration::from_millis(16);

fn detect_color_depth(config: &AppConfig) -> ColorDepth {
    let env_map: BTreeMap<String, String> = std::env::vars().collect();
    let core_depth =
        ctf_core::theme::ColorDepth::from_config_str(&config.ui.color_depth, true, &env_map);
    ColorDepth::from(core_depth)
}

pub async fn run_tui_with_cancel(
    workspace: PathBuf,
    config: AppConfig,
    cancel: CancellationToken,
) -> CtfResult<()> {
    let effective_cancel = cancel.child_token();
    if effective_cancel.is_cancelled() {
        return Ok(());
    }
    let workspace = std::fs::canonicalize(&workspace).unwrap_or(workspace);
    let mut signal_task =
        AbortOnDrop(spawn_termination_signal_listener(effective_cancel.clone()));

    let depth = detect_color_depth(&config);
    let mut app = AppState::new(workspace.clone(), &config.ui.theme);
    let db_holder = Arc::new(Mutex::new(PersistentReadDb::default()));

    let ws_init = workspace.clone();
    let db_init = Arc::clone(&db_holder);
    let initial_res = tokio::select! {
        () = effective_cancel.cancelled() => None,
        res = tokio::task::spawn_blocking(move || {
            let mut guard = db_init.lock().ok()?;
            Some(load_workspace_snapshot_with_db(&ws_init, &mut guard))
        }) => res.ok().flatten(),
    };
    let initial_scrub = if let Some((initial, scrub)) = initial_res {
        app.now = Instant::now();
        app.apply_snapshot(initial);
        scrub
    } else {
        ScrubContext::default()
    };

    if effective_cancel.is_cancelled() {
        signal_task.abort_now();
        return Ok(());
    }

    let (scrub_tx, scrub_rx) = watch::channel(Arc::new(initial_scrub));

    let mut guard = TerminalGuard::enter()?;
    if let Ok(size) = guard.terminal_mut().size() {
        app.viewport_cols = size.width;
        app.viewport_rows = size.height;
    }

    let mut watcher = WorkspaceWatcher::new(&workspace);
    let fs_notify = watcher.notify_handle();

    let (reload_tx, mut reload_rx) = mpsc::channel::<ReloadOutcome>(2);
    let mut reload_in_flight = false;
    let mut queued_reload: Option<ReloadKind> = None;

    let (log_tx, mut log_rx) = mpsc::channel::<LogTailMsg>(256);
    let mut log_generation: u64 = 0;
    let mut log_task = AbortOnDrop(None);
    let mut events = EventStream::new();

    let mut cached_palette_idx = app.active_palette_idx;
    let mut theme = TuiTheme::from_palette(app.active_palette(), depth);
    let mut dirty = true;
    let mut immediate_draw = true;
    let mut next_spinner_at = Instant::now() + SPINNER_TICK_INTERVAL;
    let mut last_draw_at = Instant::now()
        .checked_sub(FRAME_INTERVAL)
        .unwrap_or_else(Instant::now);

    loop {
        if effective_cancel.is_cancelled() {
            break;
        }
        let now = Instant::now();
        if app.tick_deadlines(now) {
            dirty = true;
        }
        if app.has_spinner_animation() && now >= next_spinner_at {
            app.spinner_frame = app.spinner_frame.wrapping_add(1);
            next_spinner_at = now + SPINNER_TICK_INTERVAL;
            dirty = true;
        }
        if cached_palette_idx != app.active_palette_idx {
            cached_palette_idx = app.active_palette_idx;
            theme = TuiTheme::from_palette(app.active_palette(), depth);
            dirty = true;
            immediate_draw = true;
        }

        if dirty && (immediate_draw || now >= last_draw_at + FRAME_INTERVAL) {
            if effective_cancel.is_cancelled() {
                break;
            }
            guard.draw(|frame| render(frame, &app, &theme))?;
            last_draw_at = Instant::now();
            dirty = false;
            immediate_draw = false;
        }

        if app.should_quit || effective_cancel.is_cancelled() {
            break;
        }

        let spinner_active = app.has_spinner_animation();
        if !spinner_active {
            next_spinner_at = Instant::now() + SPINNER_TICK_INTERVAL;
        }
        let next_wake = [
            spinner_active.then_some(next_spinner_at),
            app.earliest_deadline(),
            app.vault_reveal_deadline
                .map(|d| d.min(Instant::now() + Duration::from_secs(1))),
            dirty.then_some(last_draw_at + FRAME_INTERVAL),
        ]
        .into_iter()
        .flatten()
        .min();

        let timer_fut = async {
            match next_wake {
                Some(target) => {
                    tokio::time::sleep_until(tokio::time::Instant::from_std(target)).await;
                }
                None => std::future::pending::<()>().await,
            }
        };

        let effect = tokio::select! {
            () = effective_cancel.cancelled() => TuiEffect::Exit,
            maybe_ev = events.next() => {
                app.now = Instant::now();
                match maybe_ev {
                    Some(Ok(Event::Key(key)))
                        if should_accept_key_event(&key, app.is_text_input_active()) =>
                    {
                        dirty = true;
                        immediate_draw = true;
                        app.update(TuiEvent::Key(key))
                    }
                    Some(Ok(Event::Mouse(mouse))) if app.mouse_capture_enabled => {
                        dirty = true;
                        immediate_draw = true;
                        app.update(TuiEvent::Mouse(mouse))
                    }
                    Some(Ok(Event::Paste(text))) => {
                        dirty = true;
                        immediate_draw = true;
                        app.update(TuiEvent::Paste(text))
                    }
                    Some(Ok(Event::Resize(cols, rows))) => {
                        dirty = true;
                        immediate_draw = true;
                        app.update(TuiEvent::Resize(cols, rows))
                    }
                    Some(Ok(_)) => TuiEffect::None,
                    Some(Err(_)) | None => TuiEffect::Exit,
                }
            }
            () = fs_notify.notified() => {
                watcher.ensure_dirs_watched(&workspace);
                if let Some(req_kind) = watcher.take_pending_reload() {
                    if reload_in_flight {
                        queued_reload = Some(match queued_reload {
                            Some(prev) => prev.merge(req_kind),
                            None => req_kind,
                        });
                    } else {
                        reload_in_flight = true;
                        spawn_single_flight_reload(
                            req_kind,
                            workspace.clone(),
                            Arc::clone(&db_holder),
                            scrub_rx.clone(),
                            reload_tx.clone(),
                        );
                    }
                }
                TuiEffect::None
            }
            Some(outcome) = reload_rx.recv() => {
                reload_in_flight = false;
                if let Some(next_kind) = queued_reload.take() {
                    reload_in_flight = true;
                    spawn_single_flight_reload(
                        next_kind,
                        workspace.clone(),
                        Arc::clone(&db_holder),
                        scrub_rx.clone(),
                        reload_tx.clone(),
                    );
                }
                app.now = Instant::now();
                dirty = true;
                match outcome {
                    ReloadOutcome::Full(Ok((snap, next_scrub))) => {
                        let _ = scrub_tx.send_replace(Arc::new(next_scrub));
                        app.update(TuiEvent::WorkspaceReloaded(snap))
                    }
                    ReloadOutcome::Bot(Ok(bot)) => app.update(TuiEvent::BotReloaded(bot)),
                    ReloadOutcome::Full(Err(err)) | ReloadOutcome::Bot(Err(err)) => {
                        app.busy_spinner_active = false;
                        app.update(TuiEvent::StatusToast {
                            message: format!("Workspace reload failed: {err}"),
                            is_error: true,
                        })
                    }
                }
            }
            Some(msg) = log_rx.recv() => {
                app.now = Instant::now();
                let mut accepted = false;
                if msg.generation == log_generation {
                    let _ = app.update(TuiEvent::LogLine(msg.line));
                    accepted = true;
                }
                for _ in 0..63 {
                    match log_rx.try_recv() {
                        Ok(extra) => {
                            if extra.generation == log_generation {
                                let _ = app.update(TuiEvent::LogLine(extra.line));
                                accepted = true;
                            }
                        }
                        Err(_) => break,
                    }
                }
                if accepted {
                    dirty = true;
                }
                TuiEffect::None
            }
            () = timer_fut => {
                let tick_now = Instant::now();
                let _ = app.tick_deadlines(tick_now);
                if app.has_spinner_animation() && tick_now >= next_spinner_at {
                    app.spinner_frame = app.spinner_frame.wrapping_add(1);
                    next_spinner_at = tick_now + SPINNER_TICK_INTERVAL;
                }
                dirty = true;
                TuiEffect::None
            }
        };

        if effective_cancel.is_cancelled() {
            break;
        }

        match effect {
            TuiEffect::None => {}
            TuiEffect::Exit => break,
            TuiEffect::CopyClipboard(text) => {
                let clean = sanitize_clipboard_text(&text);
                let toast = match copy_to_clipboard_async(clean).await {
                    Ok(backend) => TuiEvent::StatusToast {
                        message: format!("Copied via {}", backend.label()),
                        is_error: false,
                    },
                    Err(err) => TuiEvent::StatusToast {
                        message: err.to_string(),
                        is_error: true,
                    },
                };
                app.now = Instant::now();
                let _ = app.update(toast);
                dirty = true;
                immediate_draw = true;
            }
            TuiEffect::ExecExternal(tool) => {
                drop(events);
                let exec_res = suspend_and_exec_async(&mut guard, &tool).await;
                if !guard.is_active() {
                    log_task.abort_now();
                    drop(guard);
                    signal_task.abort_now();
                    return exec_res.map(|_| ());
                }
                if effective_cancel.is_cancelled() {
                    break;
                }
                events = EventStream::new();
                if let Ok(size) = guard.terminal_mut().size() {
                    app.viewport_cols = size.width;
                    app.viewport_rows = size.height;
                }
                let toast = match exec_res {
                    Ok(code) => TuiEvent::StatusToast {
                        message: format!("External tool exited with code {code}"),
                        is_error: code != 0,
                    },
                    Err(err) => TuiEvent::StatusToast {
                        message: err.to_string(),
                        is_error: true,
                    },
                };
                app.now = Instant::now();
                let _ = app.update(toast);
                watcher.request_full_reload();
                dirty = true;
                immediate_draw = true;
            }
            TuiEffect::SetMouseCapture(enabled) => {
                if let Err(err) = guard.set_mouse_capture(enabled) {
                    app.mouse_capture_enabled = !enabled;
                    app.now = Instant::now();
                    let _ = app.update(TuiEvent::StatusToast {
                        message: format!("Mouse capture toggle failed: {err}"),
                        is_error: true,
                    });
                }
                dirty = true;
                immediate_draw = true;
            }
            TuiEffect::ReloadWorkspace => {
                if reload_in_flight {
                    queued_reload = Some(ReloadKind::FullWorkspace);
                } else {
                    reload_in_flight = true;
                    spawn_single_flight_reload(
                        ReloadKind::FullWorkspace,
                        workspace.clone(),
                        Arc::clone(&db_holder),
                        scrub_rx.clone(),
                        reload_tx.clone(),
                    );
                }
            }
            TuiEffect::StartLogTail(path) => {
                log_generation = log_generation.wrapping_add(1);
                app.clear_log_lines();
                log_task.replace(spawn_log_tail_with_scrub(
                    workspace.clone(),
                    path,
                    log_generation,
                    log_tx.clone(),
                    scrub_rx.clone(),
                ));
                dirty = true;
                immediate_draw = true;
            }
        }
    }

    log_task.abort_now();
    drop(guard);
    signal_task.abort_now();
    Ok(())
}

pub async fn run_tui(workspace: PathBuf, config: AppConfig) -> CtfResult<()> {
    run_tui_with_cancel(workspace, config, CancellationToken::new()).await
}
