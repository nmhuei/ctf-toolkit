use super::*;
use crate::ExternalTool;
use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ctf_core::models::{Challenge, ChallengeId, FlagState, ScoreboardEntry, SolveState, TriageReport};
use ctf_core::secret::SecretString;
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[test]
fn command_palette_fuzzy_matches_with_nucleo() {
    let mut app = AppState::new(PathBuf::from("/tmp/ws"), "exodia");
    app.challenges.push(Challenge {
        id: ChallengeId::from("42"),
        name: String::from("Baby Heap Exploitation"),
        canonical_category: String::from("pwn"),
        points: 500,
        ..Challenge::default()
    });
    let items = app.build_palette_items();
    app.palette.open_with(items);
    app.palette.set_query(String::from("cyberpunk"));
    let top = app.palette.selected_item();
    assert!(top.is_some());
    if let Some(item) = top {
        assert_eq!(item.action, PaletteAction::SelectTheme("cyberpunk"));
    }
}

#[test]
fn vault_reveal_auto_remasks_after_10_seconds_and_idle_animation_stops() {
    let mut app = AppState::new(PathBuf::from("/tmp/ws"), "exodia");
    assert!(!app.has_active_animation());

    let t0 = Instant::now();
    app.reveal_vault_flag(String::from("77"), t0);
    assert!(app.has_active_animation());
    assert_eq!(app.revealed_vault_id.as_deref(), Some("77"));
    assert_eq!(app.vault_remaining_secs(t0 + Duration::from_secs(3)), Some(7));

    let expired = app.check_vault_expiry(t0 + Duration::from_secs(10));
    assert!(expired);
    assert!(app.revealed_vault_id.is_none());
    assert!(!app.has_active_animation());
}

#[test]
fn log_tail_bounds_at_4096_lines() {
    let mut app = AppState::new(PathBuf::from("/tmp/ws"), "exodia");
    for i in 0..5000 {
        app.push_log_line(format!("line-{i}"));
    }
    assert_eq!(app.log_lines.len(), MAX_LOG_LINES);
    assert_eq!(
        app.log_lines.front().map(String::as_str),
        Some("line-904")
    );
    assert_eq!(
        app.log_lines.back().map(String::as_str),
        Some("line-4999")
    );
}

#[test]
fn live_theme_picker_previews_and_reverts_on_escape() {
    let mut app = AppState::new(PathBuf::from("/tmp/ws"), "exodia");
    assert_eq!(app.active_palette_name(), "exodia");
    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('T'),
        KeyModifiers::SHIFT,
    )));
    assert!(app.theme_picker_open);
    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Down,
        KeyModifiers::NONE,
    )));
    assert_eq!(app.active_palette_name(), "cyberpunk");
    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Esc,
        KeyModifiers::NONE,
    )));
    assert!(!app.theme_picker_open);
    assert_eq!(app.active_palette_name(), "exodia");
}

#[test]
fn clipboard_copy_sanitizes_control_sequences_and_newlines() {
    let mut app = AppState::new(PathBuf::from("/tmp/ws"), "exodia");
    app.challenges.push(Challenge {
        id: ChallengeId::from("1"),
        name: String::from("Evil Conn"),
        connection_info: Some(String::from(
            "nc ctf.local 1337\r\n\x1b]52;c;ZXZpbA==\x07curl evil\u{0085}",
        )),
        ..Challenge::default()
    });

    let effect = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('c'),
        KeyModifiers::NONE,
    )));
    assert_eq!(
        effect,
        TuiEffect::CopyClipboard(String::from("nc ctf.local 1337curl evil"))
    );

    let items = app.build_palette_items();
    let copy_item = items.iter().find(|i| i.id == "copy:1");
    assert!(copy_item.is_some());
    if let Some(item) = copy_item {
        assert_eq!(
            item.action,
            PaletteAction::CopyConnection(String::from("nc ctf.local 1337curl evil"))
        );
    }
}

#[test]
fn external_tools_reject_traversal_local_dir_and_binary_paths() {
    let mut app = AppState::new(PathBuf::from("/tmp/ws"), "exodia");
    app.challenges.push(Challenge {
        id: ChallengeId::from("9"),
        name: String::from("Escape"),
        local_dir: Some(String::from("../../etc")),
        ..Challenge::default()
    });
    app.triage_by_id.insert(
        String::from("9"),
        TriageReport {
            binaries: vec![ctf_core::models::BinaryTriage {
                path: String::from("/bin/sh"),
                ..ctf_core::models::BinaryTriage::default()
            }],
            ..TriageReport::default()
        },
    );

    for key_ch in ['e', 'g', 's'] {
        let eff = app.update(TuiEvent::Key(KeyEvent::new(
            KeyCode::Char(key_ch),
            KeyModifiers::NONE,
        )));
        assert_eq!(eff, TuiEffect::None);
        assert!(app.toast.as_ref().is_some_and(|t| t.is_error));
    }

    if let Some(ch) = app.challenges.first_mut() {
        ch.local_dir = Some(String::from("pwn/safe"));
    }
    let eff_g = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('g'),
        KeyModifiers::NONE,
    )));
    assert_eq!(eff_g, TuiEffect::None);
    assert!(app.toast.as_ref().is_some_and(|t| t.is_error));
}

#[test]
fn paste_event_sanitizes_and_updates_palette_and_filter_and_log_scroll_works() {
    let mut app = AppState::new(PathBuf::from("/tmp/ws"), "exodia");
    let items = app.build_palette_items();
    app.palette.open_with(items);
    let _ = app.update(TuiEvent::Paste(String::from("cyber\n\x1b[31mpunk")));
    assert_eq!(app.palette.query, "cyberpunk");
    app.palette.close();

    app.filter_input_active = true;
    let _ = app.update(TuiEvent::Paste(String::from("rsa\r\n")));
    assert_eq!(app.filter_query, "rsa");
    app.filter_input_active = false;

    app.active_tab = Tab::Solver;
    for i in 0..30 {
        app.push_log_line(format!("row {i}"));
    }
    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::PageUp,
        KeyModifiers::NONE,
    )));
    assert_eq!(app.log_scroll, 8);
    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::End,
        KeyModifiers::NONE,
    )));
    assert_eq!(app.log_scroll, 0);
}

#[test]
fn fuzzy_challenge_search_category_cycle_and_palette_paste_cap_work() {
    let mut app = AppState::new(PathBuf::from("/tmp/ws"), "exodia");
    app.challenges = vec![
        Challenge {
            id: ChallengeId::from("1"),
            name: String::from("Baby Heap Overflow"),
            canonical_category: String::from("pwn"),
            ..Challenge::default()
        },
        Challenge {
            id: ChallengeId::from("2"),
            name: String::from("Elliptic Curve Factoring"),
            canonical_category: String::from("crypto"),
            ..Challenge::default()
        },
        Challenge {
            id: ChallengeId::from("3"),
            name: String::from("SQLi Portal"),
            canonical_category: String::from("web"),
            ..Challenge::default()
        },
    ];

    app.filter_query = String::from("bho");
    let matched = app.filtered_challenge_indices();
    assert_eq!(matched, vec![0]);

    app.filter_query.clear();
    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('f'),
        KeyModifiers::NONE,
    )));
    assert_eq!(app.filter_category.as_deref(), Some("web"));
    assert_eq!(app.filtered_challenge_indices(), vec![2]);

    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('f'),
        KeyModifiers::NONE,
    )));
    assert_eq!(app.filter_category.as_deref(), Some("crypto"));
    assert_eq!(app.filtered_challenge_indices(), vec![1]);

    let items = app.build_palette_items();
    app.palette.open_with(items);
    app.palette.push_str(&"x".repeat(400));
    assert_eq!(app.palette.query.chars().count(), MAX_PALETTE_QUERY_CHARS);
}

#[test]
fn gdb_launch_prefers_challenge_subdir_falls_back_to_root_and_skips_virtual_archives()
-> Result<(), Box<dyn std::error::Error>> {
    let unique = format!(
        "ctf_tui_gdb_test_{}_{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    );
    let ws = std::env::temp_dir().join(unique);
    let chal_root = ws.join("pwn").join("baby");
    let chal_sub = chal_root.join("challenge");
    std::fs::create_dir_all(&chal_sub)?;
    let nested_bin = chal_sub.join("vuln");
    let flat_bin = chal_root.join("flat_vuln");
    std::fs::write(&nested_bin, b"\x7fELF")?;
    std::fs::write(&flat_bin, b"\x7fELF")?;

    let mut app = AppState::new(ws.clone(), "exodia");
    app.challenges.push(Challenge {
        id: ChallengeId::from("10"),
        name: String::from("Baby"),
        local_dir: Some(String::from("pwn/baby")),
        ..Challenge::default()
    });
    app.triage_by_id.insert(
        String::from("10"),
        TriageReport {
            binaries: vec![
                ctf_core::models::BinaryTriage {
                    path: String::from("dist.zip!vuln"),
                    ..ctf_core::models::BinaryTriage::default()
                },
                ctf_core::models::BinaryTriage {
                    path: String::from("vuln"),
                    ..ctf_core::models::BinaryTriage::default()
                },
            ],
            ..TriageReport::default()
        },
    );

    let eff_nested = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('g'),
        KeyModifiers::NONE,
    )));
    assert_eq!(
        eff_nested,
        TuiEffect::ExecExternal(ExternalTool::Gdb { binary: nested_bin })
    );

    app.triage_by_id.insert(
        String::from("10"),
        TriageReport {
            binaries: vec![ctf_core::models::BinaryTriage {
                path: String::from("flat_vuln"),
                ..ctf_core::models::BinaryTriage::default()
            }],
            ..TriageReport::default()
        },
    );
    let eff_flat = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('g'),
        KeyModifiers::NONE,
    )));
    assert_eq!(
        eff_flat,
        TuiEffect::ExecExternal(ExternalTool::Gdb { binary: flat_bin })
    );

    app.triage_by_id.insert(
        String::from("10"),
        TriageReport {
            binaries: vec![ctf_core::models::BinaryTriage {
                path: String::from("dist.zip!only_archived"),
                ..ctf_core::models::BinaryTriage::default()
            }],
            ..TriageReport::default()
        },
    );
    let eff_arch = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('g'),
        KeyModifiers::NONE,
    )));
    assert_eq!(eff_arch, TuiEffect::None);
    assert!(app.toast.as_ref().is_some_and(|t| t.is_error));

    let _ = std::fs::remove_dir_all(&ws);
    Ok(())
}

#[test]
fn keybindings_scope_tabs_brackets_splash_filter_cap_esc_and_log_byte_cap() {
    let mut app = AppState::new(PathBuf::from("/tmp/ws_keys"), "exodia");
    app.challenges.push(Challenge {
        id: ChallengeId::from("1"),
        name: String::from("Alpha"),
        local_dir: Some(String::from("pwn/alpha")),
        connection_info: Some(String::from("nc ctf.local 1337")),
        ..Challenge::default()
    });
    app.solver_workers.push(SolverWorkerRow {
        challenge_id: String::from("1"),
        challenge_name: String::from("Alpha"),
        parallel_solvers: 3,
        scout_count: 3,
        ..SolverWorkerRow::default()
    });

    app.active_tab = Tab::Solver;
    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char(']'),
        KeyModifiers::NONE,
    )));
    assert_eq!(app.selected_pair_slot, Some(0));
    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char(']'),
        KeyModifiers::NONE,
    )));
    assert_eq!(app.selected_pair_slot, Some(1));
    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('['),
        KeyModifiers::NONE,
    )));
    assert_eq!(app.selected_pair_slot, Some(0));

    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('c'),
        KeyModifiers::NONE,
    )));
    assert_eq!(app.solver_pane_mode, SolverPaneMode::LogTail);

    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('1'),
        KeyModifiers::NONE,
    )));
    assert_eq!(app.active_tab, Tab::Challenges);
    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('2'),
        KeyModifiers::NONE,
    )));
    assert_eq!(app.active_tab, Tab::Solver);
    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('3'),
        KeyModifiers::NONE,
    )));
    assert_eq!(app.active_tab, Tab::Watch);

    for ch in ['e', 'g', 'n', 's'] {
        let eff = app.update(TuiEvent::Key(KeyEvent::new(
            KeyCode::Char(ch),
            KeyModifiers::NONE,
        )));
        assert_eq!(eff, TuiEffect::None);
    }

    app.show_splash = true;
    let quit_eff = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('q'),
        KeyModifiers::NONE,
    )));
    assert_eq!(quit_eff, TuiEffect::None);
    assert!(!app.should_quit);
    assert!(app.show_splash);
    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Esc,
        KeyModifiers::NONE,
    )));
    assert!(!app.show_splash);

    app.filter_input_active = true;
    for _ in 0..(MAX_PALETTE_QUERY_CHARS + 20) {
        let _ = app.update(TuiEvent::Key(KeyEvent::new(
            KeyCode::Char('a'),
            KeyModifiers::NONE,
        )));
    }
    assert_eq!(app.filter_query.chars().count(), MAX_PALETTE_QUERY_CHARS);
    app.filter_input_active = false;

    app.filter_unsolved_only = true;
    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Esc,
        KeyModifiers::NONE,
    )));
    assert!(!app.filter_unsolved_only);

    let refresh_eff = app.execute_palette_action(PaletteAction::RefreshWorkspace);
    assert_eq!(refresh_eff, TuiEffect::ReloadWorkspace);
    assert!(app.busy_spinner_active);

    app.clear_log_lines();
    app.push_log_line(String::from("leak CTF{direct_push_secret_777} ok"));
    assert!(
        app.log_lines
            .back()
            .is_some_and(|l| !l.contains("direct_push_secret_777"))
    );

    let big_line = "A".repeat(16 * 1024);
    for _ in 0..400 {
        app.push_log_line(big_line.clone());
    }
    let total_bytes: usize = app.log_lines.iter().map(String::len).sum();
    assert!(total_bytes <= MAX_LOG_TOTAL_BYTES);
}

#[test]
fn tab_arrows_wrap_modals_swallow_and_pane_focus_cycles() {
    let mut app = AppState::new(PathBuf::from("/tmp/ws_nav"), "exodia");
    assert_eq!(app.active_tab, Tab::Challenges);

    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Left,
        KeyModifiers::NONE,
    )));
    assert_eq!(app.active_tab, Tab::System);

    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Right,
        KeyModifiers::NONE,
    )));
    assert_eq!(app.active_tab, Tab::Challenges);

    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Right,
        KeyModifiers::CONTROL,
    )));
    assert_eq!(app.active_tab, Tab::Solver);

    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Left,
        KeyModifiers::CONTROL,
    )));
    assert_eq!(app.active_tab, Tab::Challenges);

    app.show_splash = true;
    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Right,
        KeyModifiers::NONE,
    )));
    assert_eq!(app.active_tab, Tab::Challenges);
    app.show_splash = false;

    app.theme_picker_open = true;
    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Left,
        KeyModifiers::NONE,
    )));
    assert_eq!(app.active_tab, Tab::Challenges);
    app.theme_picker_open = false;

    let items = app.build_palette_items();
    app.palette.open_with(items);
    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Right,
        KeyModifiers::NONE,
    )));
    assert_eq!(app.active_tab, Tab::Challenges);
    app.palette.close();

    app.filter_input_active = true;
    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Left,
        KeyModifiers::NONE,
    )));
    assert_eq!(app.active_tab, Tab::Challenges);
    app.filter_input_active = false;

    assert_eq!(app.pane_focus, PaneFocus::Primary);
    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Tab,
        KeyModifiers::NONE,
    )));
    assert_eq!(app.pane_focus, PaneFocus::Secondary);
    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('j'),
        KeyModifiers::NONE,
    )));
    assert_eq!(app.detail_scroll, 1);
    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::BackTab,
        KeyModifiers::SHIFT,
    )));
    assert_eq!(app.pane_focus, PaneFocus::Primary);

    app.switch_tab(Tab::Solver);
    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Tab,
        KeyModifiers::NONE,
    )));
    assert_eq!(app.pane_focus, PaneFocus::Secondary);
    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Tab,
        KeyModifiers::NONE,
    )));
    assert_eq!(app.pane_focus, PaneFocus::Tertiary);
    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Tab,
        KeyModifiers::NONE,
    )));
    assert_eq!(app.pane_focus, PaneFocus::Primary);
}

#[test]
fn global_reload_works_on_all_tabs_and_no_tab1_key_leaks() {
    let mut app = AppState::new(PathBuf::from("/tmp/ws_leaks"), "exodia");
    app.challenges.push(Challenge {
        id: ChallengeId::from("1"),
        name: String::from("Web1"),
        connection_info: Some(String::from("nc ctf.local 1337")),
        ..Challenge::default()
    });

    for tab in Tab::ALL {
        app.switch_tab(tab);
        let eff = app.update(TuiEvent::Key(KeyEvent::new(
            KeyCode::Char('r'),
            KeyModifiers::NONE,
        )));
        assert_eq!(eff, TuiEffect::ReloadWorkspace);
    }

    for tab in [Tab::Watch, Tab::Scoreboard, Tab::System] {
        app.switch_tab(tab);
        let eff_c = app.update(TuiEvent::Key(KeyEvent::new(
            KeyCode::Char('c'),
            KeyModifiers::NONE,
        )));
        assert_eq!(eff_c, TuiEffect::None);
        let eff_u = app.update(TuiEvent::Key(KeyEvent::new(
            KeyCode::Char('u'),
            KeyModifiers::NONE,
        )));
        assert_eq!(eff_u, TuiEffect::None);
        assert!(!app.filter_unsolved_only);
        let _ = app.update(TuiEvent::Key(KeyEvent::new(
            KeyCode::Char('/'),
            KeyModifiers::NONE,
        )));
        assert_eq!(app.active_tab, tab);
        let _ = app.update(TuiEvent::Key(KeyEvent::new(
            KeyCode::Esc,
            KeyModifiers::NONE,
        )));
    }
}

#[test]
fn vault_reveal_toggle_copy_path_open_and_esc_mask() -> Result<(), Box<dyn std::error::Error>> {
    let unique = format!(
        "ctf_tui_vault_test_{}_{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    );
    let ws = std::env::temp_dir().join(unique);
    let solve_dir = ws.join("crypto").join("rsa1").join("solver");
    std::fs::create_dir_all(&solve_dir)?;
    let solve_py = solve_dir.join("solve.py");
    std::fs::write(&solve_py, "print('ok')\n")?;

    let mut app = AppState::new(ws.clone(), "exodia");
    app.challenges.push(Challenge {
        id: ChallengeId::from("77"),
        name: String::from("RSA One"),
        canonical_category: String::from("crypto"),
        local_dir: Some(String::from("crypto/rsa1")),
        flag_state: FlagState::Hoarded,
        ..Challenge::default()
    });
    app.vault_entries.push(VaultEntry {
        challenge_id: String::from("77"),
        challenge_name: String::from("RSA One"),
        category: String::from("crypto"),
        masked_preview: String::from("TUCTF{••••••}"),
        raw_flag: Some(SecretString::new("TUCTF{exact_vault_secret_42}")),
        flag_digest: Some(String::from("deadbeef00112233")),
        updated_at: String::from("2026-12-06 03:00:00 UTC"),
        verdict: Some(String::from("correct")),
    });
    app.switch_tab(Tab::Vault);

    assert!(!app.is_vault_flag_revealed("77"));
    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('v'),
        KeyModifiers::NONE,
    )));
    assert!(app.is_vault_flag_revealed("77"));
    assert!(app.vault_reveal_deadline.is_none());

    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Esc,
        KeyModifiers::NONE,
    )));
    assert!(!app.is_vault_flag_revealed("77"));

    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Enter,
        KeyModifiers::NONE,
    )));
    assert!(app.is_vault_flag_revealed("77"));
    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char(' '),
        KeyModifiers::NONE,
    )));
    assert!(!app.is_vault_flag_revealed("77"));

    let eff_copy_y = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('y'),
        KeyModifiers::NONE,
    )));
    assert_eq!(
        eff_copy_y,
        TuiEffect::CopyClipboard(String::from("TUCTF{exact_vault_secret_42}"))
    );
    let eff_copy_c = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('c'),
        KeyModifiers::NONE,
    )));
    assert_eq!(
        eff_copy_c,
        TuiEffect::CopyClipboard(String::from("TUCTF{exact_vault_secret_42}"))
    );

    let eff_path = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('p'),
        KeyModifiers::NONE,
    )));
    assert_eq!(
        eff_path,
        TuiEffect::CopyClipboard(solve_py.to_string_lossy().into_owned())
    );

    let eff_open = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('o'),
        KeyModifiers::NONE,
    )));
    assert_eq!(
        eff_open,
        TuiEffect::ExecExternal(ExternalTool::Editor { path: solve_py })
    );

    let eff_reload = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('r'),
        KeyModifiers::NONE,
    )));
    assert_eq!(eff_reload, TuiEffect::ReloadWorkspace);

    let _ = std::fs::remove_dir_all(&ws);
    Ok(())
}

#[test]
fn drift_free_log_follow_zoom_wrap_error_jump_search_copy_and_worker_switch() {
    let mut app = AppState::new(PathBuf::from("/tmp/ws_solver"), "exodia");
    app.viewport_cols = 80;
    app.viewport_rows = 24;
    let log_a = PathBuf::from("/tmp/ws_solver/.ctf/logs/1.log");
    let log_b = PathBuf::from("/tmp/ws_solver/.ctf/logs/2.log");
    app.solver_workers = vec![
        SolverWorkerRow {
            challenge_id: String::from("1"),
            challenge_name: String::from("Alpha"),
            status: String::from("running"),
            parallel_solvers: 2,
            log_path: Some(log_a.clone()),
            ..SolverWorkerRow::default()
        },
        SolverWorkerRow {
            challenge_id: String::from("2"),
            challenge_name: String::from("Beta"),
            status: String::from("solved"),
            log_path: Some(log_b.clone()),
            ..SolverWorkerRow::default()
        },
    ];
    app.switch_tab(Tab::Solver);
    for i in 0..30 {
        let msg = if i == 5 {
            String::from("ERROR: bad padding")
        } else if i == 20 {
            String::from("VETO issued by scout")
        } else {
            format!("step {i}")
        };
        app.push_log_line(msg);
    }

    assert!(app.log_follow);
    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::PageUp,
        KeyModifiers::NONE,
    )));
    assert!(!app.log_follow);
    assert_eq!(app.log_scroll, 8);

    app.push_log_line(String::from("new line 30"));
    app.push_log_line(String::from("new line 31"));
    assert_eq!(app.log_scroll, 10);

    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('f'),
        KeyModifiers::NONE,
    )));
    assert!(app.log_follow);
    assert_eq!(app.log_scroll, 0);

    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('E'),
        KeyModifiers::SHIFT,
    )));
    assert_eq!(app.log_cursor_line, Some(20));
    assert!(!app.log_follow);

    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('E'),
        KeyModifiers::SHIFT,
    )));
    assert_eq!(app.log_cursor_line, Some(5));

    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('e'),
        KeyModifiers::NONE,
    )));
    assert_eq!(app.log_cursor_line, Some(20));

    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('z'),
        KeyModifiers::NONE,
    )));
    assert!(app.log_zoom);
    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Esc,
        KeyModifiers::NONE,
    )));
    assert!(!app.log_zoom);

    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('w'),
        KeyModifiers::NONE,
    )));
    assert!(app.log_wrap);

    let copy_eff = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('Y'),
        KeyModifiers::SHIFT,
    )));
    assert!(matches!(copy_eff, TuiEffect::CopyClipboard(_)));
    if let TuiEffect::CopyClipboard(copied) = copy_eff {
        assert!(copied.contains('\n'));
        let cleaned = sanitize_clipboard_text(&format!("{copied}\n\x1b[31mred\x1b[0m"));
        assert!(cleaned.contains('\n'));
        assert!(!cleaned.contains("\x1b[31m"));
    }

    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('/'),
        KeyModifiers::NONE,
    )));
    assert!(app.log_search_active);
    for ch in "padding".chars() {
        let _ = app.update(TuiEvent::Key(KeyEvent::new(
            KeyCode::Char(ch),
            KeyModifiers::NONE,
        )));
    }
    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Enter,
        KeyModifiers::NONE,
    )));
    assert!(!app.log_search_active);
    assert_eq!(app.log_cursor_line, Some(5));

    app.pane_focus = PaneFocus::Primary;
    app.stream_source = StreamSource::SolverSlot(0);
    let switch_eff = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('j'),
        KeyModifiers::NONE,
    )));
    assert_eq!(app.selected_solver_idx, 1);
    assert_eq!(app.log_scroll, 0);
    assert!(app.log_follow);
    assert_eq!(switch_eff, TuiEffect::StartLogTail(log_b));

    app.solver_pane_mode = SolverPaneMode::PairsAndBus;
    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('b'),
        KeyModifiers::NONE,
    )));
    assert_eq!(app.solver_pane_mode, SolverPaneMode::BusFeed);
    app.solver_pane_mode = SolverPaneMode::PairsAndBus;
    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('l'),
        KeyModifiers::NONE,
    )));
    assert_eq!(app.solver_pane_mode, SolverPaneMode::LogTail);
    app.solver_pane_mode = SolverPaneMode::PairsAndBus;
    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('S'),
        KeyModifiers::SHIFT,
    )));
    assert_eq!(app.solver_pane_mode, SolverPaneMode::LogTail);
}

#[test]
fn rapid_shortcuts_status_filter_mouse_toggle_input_hardening_and_repeat_filter() {
    let mut app = AppState::new(PathBuf::from("/tmp/ws_rapid"), "exodia");
    app.challenges = vec![
        Challenge {
            id: ChallengeId::from("1"),
            name: String::from("OpenChal"),
            solve_state: SolveState::Unsolved,
            flag_state: FlagState::None,
            ..Challenge::default()
        },
        Challenge {
            id: ChallengeId::from("2"),
            name: String::from("SolvedChal"),
            solve_state: SolveState::SolvedByMe,
            flag_state: FlagState::SubmittedCorrect,
            ..Challenge::default()
        },
        Challenge {
            id: ChallengeId::from("3"),
            name: String::from("HoardedChal"),
            solve_state: SolveState::Unsolved,
            flag_state: FlagState::Hoarded,
            ..Challenge::default()
        },
    ];
    app.solver_workers.push(SolverWorkerRow {
        challenge_id: String::from("1"),
        challenge_name: String::from("OpenChal"),
        status: String::from("running"),
        ..SolverWorkerRow::default()
    });
    app.scoreboard = vec![
        ScoreboardEntry {
            rank: 1,
            team_id: Some(String::from("1")),
            team_name: String::from("Other"),
            score: 1000,
            solves: Some(3),
            is_me: false,
        },
        ScoreboardEntry {
            rank: 2,
            team_id: Some(String::from("2")),
            team_name: String::from("UCS_ExOdia"),
            score: 900,
            solves: Some(2),
            is_me: true,
        },
    ];

    assert_eq!(app.filtered_challenge_indices(), vec![0, 1, 2]);
    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('F'),
        KeyModifiers::SHIFT,
    )));
    assert_eq!(app.filter_status, ChallengeStatusFilter::Unsolved);
    assert_eq!(app.filtered_challenge_indices(), vec![0, 2]);
    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('F'),
        KeyModifiers::SHIFT,
    )));
    assert_eq!(app.filter_status, ChallengeStatusFilter::Solved);
    assert_eq!(app.filtered_challenge_indices(), vec![1]);
    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('F'),
        KeyModifiers::SHIFT,
    )));
    assert_eq!(app.filter_status, ChallengeStatusFilter::Hoarded);
    assert_eq!(app.filtered_challenge_indices(), vec![2]);
    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('F'),
        KeyModifiers::SHIFT,
    )));
    assert_eq!(app.filter_status, ChallengeStatusFilter::All);

    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Enter,
        KeyModifiers::NONE,
    )));
    assert_eq!(app.active_tab, Tab::Solver);
    assert_eq!(app.selected_solver_idx, 0);

    let mouse_on = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('m'),
        KeyModifiers::NONE,
    )));
    assert_eq!(mouse_on, TuiEffect::SetMouseCapture(true));
    assert!(app.mouse_capture_enabled);
    let mouse_off = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('m'),
        KeyModifiers::NONE,
    )));
    assert_eq!(mouse_off, TuiEffect::SetMouseCapture(false));
    assert!(!app.mouse_capture_enabled);

    app.switch_tab(Tab::Scoreboard);
    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('M'),
        KeyModifiers::SHIFT,
    )));
    assert_eq!(app.selected_scoreboard_idx, 1);

    app.switch_tab(Tab::Challenges);
    app.filter_input_active = true;
    let _ = app.update(TuiEvent::Paste(String::from("abce\u{0302}\u{0323}")));
    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('h'),
        KeyModifiers::CONTROL,
    )));
    assert_eq!(app.filter_query, "abc");
    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('\x08'),
        KeyModifiers::NONE,
    )));
    assert_eq!(app.filter_query, "ab");
    let huge_paste = "z".repeat(MAX_PASTE_RAW_BYTES + 4096);
    let _ = app.update(TuiEvent::Paste(huge_paste));
    assert_eq!(app.filter_query.chars().count(), MAX_PALETTE_QUERY_CHARS);
    app.filter_input_active = false;

    let repeat_down = KeyEvent::new_with_kind(KeyCode::Down, KeyModifiers::NONE, KeyEventKind::Repeat);
    let repeat_j = KeyEvent::new_with_kind(KeyCode::Char('j'), KeyModifiers::NONE, KeyEventKind::Repeat);
    let repeat_q = KeyEvent::new_with_kind(KeyCode::Char('q'), KeyModifiers::NONE, KeyEventKind::Repeat);
    let release_down = KeyEvent::new_with_kind(KeyCode::Down, KeyModifiers::NONE, KeyEventKind::Release);
    assert!(should_accept_key_event(&repeat_down, false));
    assert!(should_accept_key_event(&repeat_j, false));
    assert!(!should_accept_key_event(&repeat_q, false));
    assert!(should_accept_key_event(&repeat_q, true));
    assert!(!should_accept_key_event(&release_down, false));
}
