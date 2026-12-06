use super::chrome::pad_cells_right;
use super::render;
use crate::app::{
    AppState, BotCategoryTelemetryRow, BotGlobalSummary, BotOnlySnapshot, BusEventRow,
    EventSeverity, SolverPairRow, SolverPaneMode, SolverWorkerRow, SurfaceClaimRow, Tab, TuiEvent,
    VaultEntry, WatchEventRow, WorkerStageSummary,
};
use crate::runner::load_workspace_snapshot;
use crate::theme::{ALL_PALETTE_NAMES, ColorDepth, TuiTheme};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ctf_core::models::{
    AttachmentRef, BinaryFormat, BinaryTriage, Challenge, ChallengeId, ContainerInfo,
    ContainerStatus, ElfMitigations, FlagState, RelroLevel, ScoreboardEntry, SolveState,
    TriageReport,
};
use ctf_core::secret::SecretString;
use ctf_storage::{VerificationReceiptRecord, WorkspaceDb, digest_flag};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use std::path::PathBuf;
use unicode_width::UnicodeWidthStr;

fn sample_app_unicode() -> AppState {
    let mut app = AppState::new(PathBuf::from("/tmp/ctf_vi_你好"), "exodia");
    app.challenges = vec![
        Challenge {
            id: ChallengeId::from("1"),
            name: String::from("Thử thách Web tiếng Việt \u{202E}rtl\u{202C}"),
            category: String::from("Web / Business Logic"),
            canonical_category: String::from("web"),
            points: 450,
            solves_count: Some(12),
            description: String::from(
                "# Khởi động\n\nTìm lỗi SQLi với `UNION SELECT`.\n\n```python\ndef exploit():\n    return 'flag'\n```",
            ),
            connection_info: Some(String::from("nc ctf.local 1337")),
            files: vec![AttachmentRef {
                name: String::from("app.tar.gz"),
                url: String::from("https://ctf.local/app.tar.gz"),
                size_bytes: Some(2048),
            }],
            solve_state: SolveState::Unsolved,
            flag_state: FlagState::Hoarded,
            container: Some(ContainerInfo {
                status: ContainerStatus::Running,
                endpoint: Some(String::from("10.0.0.2:1337")),
                expires_at_unix: None,
                remaining_secs: Some(420),
                renew_count: 1,
            }),
            ..Challenge::default()
        },
        Challenge {
            id: ChallengeId::from("2"),
            name: String::from("密码学挑战 RSA-CRT"),
            category: String::from("Crypto"),
            canonical_category: String::from("crypto"),
            points: 500,
            solves_count: Some(3),
            description: String::from("Factor $N = pq$ cleanly."),
            solve_state: SolveState::SolvedByMe,
            flag_state: FlagState::SubmittedCorrect,
            ..Challenge::default()
        },
    ];
    app.triage_by_id.insert(
        String::from("1"),
        TriageReport {
            file_count: 2,
            total_bytes: 4096,
            binaries: vec![BinaryTriage {
                path: String::from("chall"),
                format: BinaryFormat::Elf,
                arch: String::from("x86_64"),
                bits: 64,
                mitigations: Some(ElfMitigations {
                    nx: Some(true),
                    pie: Some(false),
                    relro: RelroLevel::Full,
                    canary: Some(true),
                    ..ElfMitigations::default()
                }),
                ..BinaryTriage::default()
            }],
            signals: vec![String::from("elf_x86_64")],
            ..TriageReport::default()
        },
    );
    app.solver_workers.push(SolverWorkerRow {
        challenge_id: String::from("1"),
        challenge_name: String::from("Thử thách Web"),
        category: String::from("web"),
        backend: String::from("bot:gemini-4-hydrogen-high"),
        status: String::from("running"),
        elapsed_secs: 42,
        last_message: String::from("Testing payload"),
        worker_dir: Some(PathBuf::from("/tmp/ws/.ctf-bot/workers/1")),
        parallel_solvers: 2,
        scout_count: 2,
        attempt: 1,
        epoch: 2,
        tokens_used: 48_200,
        token_budget: 2_000_000,
        wall_ms: 42_000,
        wall_cap_ms: 1_800_000,
        winning_slot: Some(0),
        vetoes_issued: 1,
        vetoes_accepted: 1,
        pairs: vec![
            SolverPairRow {
                slot_index: 0,
                solver_model: String::from("gemini-4-hydrogen-high"),
                scout_model: String::from("gemini-4-hydrogen-medium"),
                hypothesis: String::from("SQLi UNION extraction"),
                surface: Some(String::from("login/sqli")),
                solver_state: String::from("solved"),
                scout_verdict: String::from("approved"),
                epoch: 2,
                attempt: 1,
                vetoes_issued: 0,
                vetoes_accepted: 0,
                tokens_used: 31_000,
                wall_ms: 42_000,
                is_winner: true,
                ..SolverPairRow::default()
            },
            SolverPairRow {
                slot_index: 1,
                solver_model: String::from("gemini-4-neon-xhigh"),
                scout_model: String::from("gemini-4-hydrogen-medium"),
                hypothesis: String::from("JWT alg none"),
                surface: Some(String::from("auth/jwt")),
                solver_state: String::from("running"),
                scout_verdict: String::from("veto"),
                epoch: 1,
                attempt: 1,
                vetoes_issued: 1,
                vetoes_accepted: 1,
                tokens_used: 17_200,
                wall_ms: 35_000,
                ..SolverPairRow::default()
            },
        ],
        recent_bus: vec![
            BusEventRow {
                seq: 1,
                timestamp: String::from("12:34:01"),
                challenge_id: String::from("1"),
                epoch: 1,
                actor: String::from("S0"),
                slot_index: Some(0),
                kind: String::from("PROPOSE"),
                summary: String::from("UNION SELECT payload"),
                severity: EventSeverity::Info,
            },
            BusEventRow {
                seq: 2,
                timestamp: String::from("12:34:08"),
                challenge_id: String::from("1"),
                epoch: 1,
                actor: String::from("C1"),
                slot_index: Some(1),
                kind: String::from("VETO"),
                summary: String::from("RS256 pinned in verifier"),
                severity: EventSeverity::Error,
            },
        ],
        active_claims: vec![SurfaceClaimRow {
            surface: String::from("login/sqli"),
            attack_class: String::from("sqli"),
            owner_slot: 0,
        }],
        ..SolverWorkerRow::default()
    });
    app.bot_summary = BotGlobalSummary {
        orchestrator_running: true,
        orchestrator_pid: Some(4242),
        total_challenges: 1,
        active_challenges: 1,
        solved_count: 1,
        active_pairs: 2,
        total_tokens: 48_200,
        peak_wall_ms: 42_000,
        total_vetoes_issued: 1,
        total_vetoes_accepted: 1,
        total_filter_blocks: 0,
        total_filter_recoveries: 0,
        categories: vec![BotCategoryTelemetryRow {
            category: String::from("web"),
            total_challenges: 1,
            solved_challenges: 1,
            total_tokens: 48_200,
            total_wall_ms: 42_000,
            vetoes_issued: 1,
            vetoes_accepted: 1,
            winning_model: Some(String::from("gemini-4-hydrogen-high")),
            ..BotCategoryTelemetryRow::default()
        }],
        ..BotGlobalSummary::default()
    };
    app.watch_events.push(WatchEventRow {
        timestamp: String::from("12:34:56"),
        kind: String::from("FIRST_BLOOD"),
        challenge_name: String::from("密码学挑战"),
        detail: String::from("UCS_ExOdia solved first"),
        severity: EventSeverity::FirstBlood,
    });
    app.vault_entries.push(VaultEntry {
        challenge_id: String::from("1"),
        challenge_name: String::from("Thử thách Web"),
        category: String::from("web"),
        masked_preview: String::from("CTF{••••••}"),
        raw_flag: Some(SecretString::new("CTF{super_secret_flag_value}")),
        flag_digest: Some(String::from("abcdef0123456789")),
        updated_at: String::from("12:30:00"),
        verdict: None,
    });
    app.scoreboard.push(ScoreboardEntry {
        rank: 1,
        team_id: Some(String::from("1")),
        team_name: String::from("UCS_ExOdia"),
        score: 1950,
        solves: Some(5),
        is_me: true,
    });
    app.push_log_line(String::from("[solver] probe \x1b[31mred\x1b[0m 你好"));
    app
}

#[test]
fn headless_test_backend_renders_all_tiers_tabs_and_ten_palettes_zero_panic()
-> Result<(), std::convert::Infallible> {
    let mut app = sample_app_unicode();
    let sizes: [(u16, u16); 5] = [(10, 5), (40, 12), (80, 24), (120, 36), (160, 45)];

    for palette_name in ALL_PALETTE_NAMES {
        let theme = TuiTheme::from_name(palette_name, ColorDepth::TrueColor);
        for (w, h) in sizes {
            app.viewport_cols = w;
            app.viewport_rows = h;
            for tab in Tab::ALL {
                app.active_tab = tab;
                let backend = TestBackend::new(w, h);
                let mut terminal = Terminal::new(backend)?;
                terminal.draw(|f| render(f, &app, &theme))?;
            }
        }
    }

    app.viewport_cols = 140;
    app.viewport_rows = 40;
    app.active_tab = Tab::Vault;
    let theme = TuiTheme::from_name("exodia", ColorDepth::TrueColor);
    let backend = TestBackend::new(140, 40);
    let mut terminal = Terminal::new(backend)?;
    terminal.draw(|f| render(f, &app, &theme))?;
    let rendered: String = terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|c| c.symbol())
        .collect();
    assert!(rendered.contains("UCS_ExOdia // cockpit"));
    assert!(rendered.contains("CTF{••••••}"));
    assert!(!rendered.contains("super_secret_flag_value"));

    let items = app.build_palette_items();
    app.palette.open_with(items);
    terminal.draw(|f| render(f, &app, &theme))?;
    app.palette.close();

    app.theme_picker_open = true;
    terminal.draw(|f| render(f, &app, &theme))?;
    app.theme_picker_open = false;

    app.show_splash = true;
    terminal.draw(|f| render(f, &app, &theme))?;
    Ok(())
}

#[test]
fn paired_solver_cockpit_renders_cleanly_at_80x24_and_160x45()
-> Result<(), std::convert::Infallible> {
    let mut app = sample_app_unicode();
    app.active_tab = Tab::Solver;
    let theme = TuiTheme::from_name("exodia", ColorDepth::TrueColor);

    let mut term_compact = Terminal::new(TestBackend::new(80, 24))?;
    term_compact.draw(|f| render(f, &app, &theme))?;
    let compact_txt: String = term_compact
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|c| c.symbol())
        .collect();
    assert!(compact_txt.contains("ORCH pid=4242"));
    assert!(compact_txt.contains("Thử thách Web"));
    assert!(compact_txt.contains("★WIN"));
    assert!(compact_txt.contains("APPROVED"));

    let mut term_wide = Terminal::new(TestBackend::new(160, 45))?;
    term_wide.draw(|f| render(f, &app, &theme))?;
    let wide_txt: String = term_wide
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|c| c.symbol())
        .collect();
    assert!(wide_txt.contains("Paired (Solver"));
    assert!(wide_txt.contains("SQLi UNION extraction"));
    assert!(wide_txt.contains("PROPOSE"));
    assert!(wide_txt.contains("VETO"));
    assert!(wide_txt.contains("RS256 pinned"));

    app.active_tab = Tab::Scoreboard;
    app.scoreboard = vec![
        ScoreboardEntry {
            rank: 1,
            team_id: Some(String::from("1")),
            team_name: String::from("AlphaTeam"),
            score: 2000,
            solves: Some(6),
            is_me: false,
        },
        ScoreboardEntry {
            rank: 2,
            team_id: Some(String::from("2")),
            team_name: String::from("UCS_ExOdia"),
            score: 1800,
            solves: Some(5),
            is_me: true,
        },
    ];
    app.selected_scoreboard_idx = 0;
    let mut sb_term = Terminal::new(TestBackend::new(80, 12))?;
    sb_term.draw(|f| render(f, &app, &theme))?;
    let sb_buf = sb_term.backend().buffer();
    let mut alpha_bg = None;
    let mut me_bg = None;
    let mut me_fg = None;
    for y in 0..sb_buf.area.height {
        for x in 0..sb_buf.area.width.saturating_sub(2) {
            let s0 = sb_buf.cell((x, y)).map(|c| c.symbol());
            let s1 = sb_buf.cell((x.saturating_add(1), y)).map(|c| c.symbol());
            let s2 = sb_buf.cell((x.saturating_add(2), y)).map(|c| c.symbol());
            if s0 == Some("A") && s1 == Some("l") && s2 == Some("p") {
                alpha_bg = sb_buf.cell((x, y)).map(|c| c.bg);
            }
            if s0 == Some("U")
                && s1 == Some("C")
                && s2 == Some("S")
                && y > 1
                && let Some(cell) = sb_buf.cell((x, y))
            {
                me_bg = Some(cell.bg);
                me_fg = Some(cell.fg);
            }
        }
    }
    assert_eq!(alpha_bg, Some(theme.selected_bg));
    assert_ne!(me_bg, Some(theme.selected_bg));
    assert_eq!(me_fg, Some(theme.firstblood));
    Ok(())
}

#[test]
fn micro_40x12_shows_all_six_tabs_and_80x24_splash_shows_full_logo()
-> Result<(), std::convert::Infallible> {
    let mut app = sample_app_unicode();
    let theme = TuiTheme::from_name("exodia", ColorDepth::TrueColor);

    app.viewport_cols = 40;
    app.viewport_rows = 12;
    let mut term_small = Terminal::new(TestBackend::new(40, 12))?;
    term_small.draw(|f| render(f, &app, &theme))?;
    let small_text: String = term_small
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|c| c.symbol())
        .collect();
    assert!(small_text.contains("5:Rk"));
    assert!(small_text.contains("6:Sy"));

    app.viewport_cols = 80;
    app.viewport_rows = 24;
    app.show_splash = true;
    let mut term_80 = Terminal::new(TestBackend::new(80, 24))?;
    term_80.draw(|f| render(f, &app, &theme))?;
    let splash_text: String = term_80
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|c| c.symbol())
        .collect();
    assert!(splash_text.contains("██╗   ██╗"));
    assert!(splash_text.contains("Keybinding Cheatsheet"));
    Ok(())
}

#[test]
fn lists_scroll_viewport_and_log_scroll_and_cjk_scoreboard_align()
-> Result<(), std::convert::Infallible> {
    let mut app = sample_app_unicode();
    let theme = TuiTheme::from_name("exodia", ColorDepth::TrueColor);
    app.viewport_cols = 80;
    app.viewport_rows = 12;

    app.solver_workers.clear();
    app.watch_events.clear();
    app.vault_entries.clear();
    app.scoreboard.clear();
    for idx in 0..25usize {
        app.solver_workers.push(SolverWorkerRow {
            challenge_id: format!("id-{idx}"),
            challenge_name: format!("SolverTask-{idx:02}"),
            category: String::from("pwn"),
            backend: String::from("bot"),
            status: String::from("running"),
            elapsed_secs: u64::try_from(idx).unwrap_or(0),
            last_message: String::from("ok"),
            log_path: None,
            ..SolverWorkerRow::default()
        });
        app.watch_events.push(WatchEventRow {
            timestamp: String::from("12:00:00"),
            kind: String::from("NOTICE"),
            challenge_name: format!("WatchEvt-{idx:02}"),
            detail: String::from("detail"),
            severity: EventSeverity::Info,
        });
        app.vault_entries.push(VaultEntry {
            challenge_id: format!("v-{idx}"),
            challenge_name: format!("VaultItem-{idx:02}"),
            category: String::from("web"),
            masked_preview: String::from("CTF{••••••}"),
            raw_flag: None,
            flag_digest: None,
            updated_at: String::from("12:00:00"),
            verdict: None,
        });
        app.scoreboard.push(ScoreboardEntry {
            rank: u32::try_from(idx + 1).unwrap_or(1),
            team_id: Some(format!("{idx}")),
            team_name: if idx == 24 {
                String::from("密码学战队-24")
            } else {
                format!("Team-{idx:02}")
            },
            score: 1000u64.saturating_sub(u64::try_from(idx).unwrap_or(0)),
            solves: Some(1),
            is_me: idx == 24,
        });
    }
    for i in 0..30 {
        app.push_log_line(format!("LOGLINE-{i:02}"));
    }

    let mut term = Terminal::new(TestBackend::new(80, 12))?;
    let buf_text = |t: &Terminal<TestBackend>| -> String {
        t.backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect()
    };

    app.active_tab = Tab::Solver;
    app.selected_solver_idx = 24;
    app.log_scroll = 15;
    term.draw(|f| render(f, &app, &theme))?;
    let solver_txt = buf_text(&term);
    assert!(solver_txt.contains("SolverTask-24"));
    assert!(solver_txt.contains("LOGLINE-10"));
    assert!(!solver_txt.contains("LOGLINE-29"));

    app.active_tab = Tab::Watch;
    app.selected_watch_idx = 24;
    term.draw(|f| render(f, &app, &theme))?;
    assert!(buf_text(&term).contains("WatchEvt-24"));

    app.active_tab = Tab::Vault;
    app.selected_vault_idx = 24;
    term.draw(|f| render(f, &app, &theme))?;
    assert!(buf_text(&term).contains("VaultItem-24"));

    app.active_tab = Tab::Scoreboard;
    app.selected_scoreboard_idx = 24;
    term.draw(|f| render(f, &app, &theme))?;
    let sb_buf = term.backend().buffer();
    let row_string = |y: u16| -> String {
        let mut s = String::new();
        for x in 0..sb_buf.area.width {
            if let Some(cell) = sb_buf.cell((x, y)) {
                s.push_str(cell.symbol());
            }
        }
        s
    };
    let find_digits_col = |y: u16, t0: &str, t1: &str, t2: &str| -> Option<u16> {
        let max_x = sb_buf.area.width.saturating_sub(2);
        for x in 0..max_x {
            let c0 = sb_buf.cell((x, y)).map(|c| c.symbol());
            let c1 = sb_buf.cell((x.saturating_add(1), y)).map(|c| c.symbol());
            let c2 = sb_buf.cell((x.saturating_add(2), y)).map(|c| c.symbol());
            if c0 == Some(t0) && c1 == Some(t1) && c2 == Some(t2) {
                return Some(x);
            }
        }
        None
    };
    let mut ascii_score_col = None;
    let mut cjk_score_col = None;
    for y in 0..sb_buf.area.height {
        let row = row_string(y);
        if row.contains("Team-23") {
            ascii_score_col = find_digits_col(y, "9", "7", "7");
        }
        if row.contains('密') && row.contains("-24") {
            cjk_score_col = find_digits_col(y, "9", "7", "6");
        }
    }
    assert!(ascii_score_col.is_some());
    assert_eq!(ascii_score_col, cjk_score_col);
    assert_eq!(
        UnicodeWidthStr::width(pad_cells_right("密码学战队-24", 20).as_str()),
        20
    );

    app.theme_picker_open = true;
    app.active_palette_idx = 9;
    term.draw(|f| render(f, &app, &theme))?;
    assert!(buf_text(&term).contains("Crimson"));
    Ok(())
}

#[test]
fn staged_dag_bus_events_render_cleanly_and_scrub_secrets_at_80x24_and_160x45()
-> Result<(), Box<dyn std::error::Error>> {
    let unique = format!(
        "ctf_tui_ui_stage_test_{}_{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    );
    let ws = std::env::temp_dir().join(unique);
    let worker_dir = ws.join(".ctf-bot").join("workers").join("55_dag_ui");
    std::fs::create_dir_all(&worker_dir)?;

    let db = WorkspaceDb::open(&ws)?;
    db.set_meta("flag_format", r"^UCS\{.+\}$")?;
    let cid = ChallengeId::from("55");
    db.upsert_challenge(&Challenge {
        id: cid.clone(),
        name: String::from("Lattice DAG"),
        category: String::from("Crypto"),
        canonical_category: String::from("crypto"),
        points: 500,
        solve_state: SolveState::Unsolved,
        ..Challenge::default()
    })?;
    let hoarded = SecretString::new("HOARD{ui_exact_hoard_secret_55}");
    db.set_hoarded_flag(&cid, &hoarded, &digest_flag(hoarded.expose_secret()))?;
    db.save_stage_plan(
        &cid,
        r#"{"plan_id":"lat-dag","stages":[{"stage_id":"lll_reduce"},{"stage_id":"crt_lift"}]}"#,
    )?;
    db.save_verification_receipt(&VerificationReceiptRecord {
        challenge_id: cid,
        solver_script_blake3: String::from("9988776655443322"),
        verified: true,
        canary_passed: true,
        ast_clean: true,
        offline_passed: true,
        flag_digest: Some(String::from("11223344")),
        detail_json: String::from(r#"{"reason":"verified UCS{ui_receipt_secret_66}"}"#),
        verified_at: 1700000300,
    })?;
    drop(db);

    std::fs::write(
        worker_dir.join("bus.jsonl"),
        concat!(
            "{\"seq\":1,\"timestamp_unix\":1700000201,\"challenge_id\":\"55\",\"epoch\":1,\"actor\":\"stage_planner\",\"kind\":\"stage_planned\",\"payload\":{\"plan_id\":\"lat-dag\",\"stage_count\":2,\"summary\":\"lll then crt UCS{ui_plan_secret_11}\"}}\n",
            "{\"seq\":2,\"timestamp_unix\":1700000205,\"challenge_id\":\"55\",\"epoch\":1,\"actor\":\"slot_0\",\"kind\":\"stage_escalated\",\"payload\":{\"slot_index\":0,\"stage_id\":\"lll_reduce\",\"mode\":\"automaton\",\"reason\":\"escalate HOARD{ui_exact_hoard_secret_55}\"}}\n",
            "{\"seq\":3,\"timestamp_unix\":1700000210,\"challenge_id\":\"55\",\"epoch\":1,\"actor\":\"mcp\",\"kind\":\"stage_witness_verified\",\"payload\":{\"slot_index\":0,\"stage_id\":\"lll_reduce\",\"checked_constraints\":6,\"witness_blake3\":\"aa11bb22cc33dd44\",\"witness\":{\"raw\":\"UCS{ui_wit_raw_33}\"},\"reason\":\"norm ok UCS{ui_wit_secret_33}\"}}\n",
            "{\"seq\":4,\"timestamp_unix\":1700000215,\"challenge_id\":\"55\",\"epoch\":1,\"actor\":\"mcp\",\"kind\":\"stage_failed\",\"payload\":{\"slot_index\":0,\"stage_id\":\"crt_lift\",\"failure_class\":\"constraint_mismatch\",\"broken_invariant\":\"mod mismatch Authorization: Bearer ui_bearer_secret sk-ui-fail-token-444444\"}}\n"
        ),
    )?;
    std::fs::write(
        worker_dir.join("status.json"),
        r#"{
            "challenge_id": "55",
            "challenge_name": "Lattice DAG",
            "category": "crypto",
            "state": {
                "state": "speculative_running",
                "attempt": 1,
                "epoch": 1,
                "model": "gemini-4-hydrogen-high",
                "receipt": {
                    "verdict": "verified_canary",
                    "recovered_flag": "UCS{ui_status_receipt_secret_77}",
                    "canary_verified": true,
                    "solver_blake3": "9988776655443322"
                }
            },
            "technique_state": { "state": "approved" },
            "attempt": 1,
            "epoch": 1,
            "active_model": "gemini-4-hydrogen-high",
            "tokens_used": 9100,
            "started_at_unix": 1700000200,
            "updated_at_unix": 1700000215
        }"#,
    )?;

    let snap = load_workspace_snapshot(&ws);
    let mut app = AppState::new(ws.clone(), "exodia");
    app.apply_snapshot(snap);
    app.active_tab = Tab::Solver;

    let theme = TuiTheme::from_name("exodia", ColorDepth::TrueColor);
    let secrets = [
        "ui_plan_secret_11",
        "ui_exact_hoard_secret_55",
        "ui_wit_raw_33",
        "ui_wit_secret_33",
        "ui_bearer_secret",
        "sk-ui-fail-token-444444",
        "ui_receipt_secret_66",
        "ui_status_receipt_secret_77",
    ];
    let extract_text = |term: &Terminal<TestBackend>| -> String {
        term.backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect()
    };

    app.viewport_cols = 80;
    app.viewport_rows = 24;
    app.solver_pane_mode = SolverPaneMode::BusFeed;
    let mut term_80_bus = Terminal::new(TestBackend::new(80, 24))?;
    term_80_bus.draw(|f| render(f, &app, &theme))?;
    let txt_80_bus = extract_text(&term_80_bus);
    assert!(txt_80_bus.contains("STAGE_PLAN"));
    assert!(txt_80_bus.contains("STAGE_ESC"));
    assert!(txt_80_bus.contains("STAGE_OK"));
    assert!(txt_80_bus.contains("STAGE_FAIL"));
    assert!(txt_80_bus.contains("lll_reduce"));
    assert!(txt_80_bus.contains("crt_lift"));
    assert!(txt_80_bus.contains("DAG:1/2"));
    assert!(txt_80_bus.contains("UCS{••••••}"));
    for secret in secrets {
        assert!(!txt_80_bus.contains(secret));
        assert!(
            !app.solver_workers
                .iter()
                .flat_map(|w| w.recent_bus.iter())
                .any(|ev| ev.summary.contains(secret) || ev.actor.contains(secret))
        );
    }
    let buf_80 = term_80_bus.backend().buffer();
    for y in 12..22u16 {
        assert_eq!(buf_80.cell((0, y)).map(|c| c.symbol()), Some("│"));
        assert_eq!(buf_80.cell((79, y)).map(|c| c.symbol()), Some("│"));
    }

    app.solver_pane_mode = SolverPaneMode::PairsAndBus;
    let mut term_80_pairs = Terminal::new(TestBackend::new(80, 24))?;
    term_80_pairs.draw(|f| render(f, &app, &theme))?;
    let txt_80_pairs = extract_text(&term_80_pairs);
    assert!(txt_80_pairs.contains("DAG 1/2 ok"));
    assert!(txt_80_pairs.contains("Receipt verified"));
    assert!(txt_80_pairs.contains("#99887766"));
    for secret in secrets {
        assert!(!txt_80_pairs.contains(secret));
    }

    app.viewport_cols = 160;
    app.viewport_rows = 45;
    app.solver_pane_mode = SolverPaneMode::PairsAndBus;
    let mut term_160 = Terminal::new(TestBackend::new(160, 45))?;
    term_160.draw(|f| render(f, &app, &theme))?;
    let txt_160 = extract_text(&term_160);
    assert!(txt_160.contains("STAGE_PLAN"));
    assert!(txt_160.contains("STAGE_ESC"));
    assert!(txt_160.contains("STAGE_OK"));
    assert!(txt_160.contains("STAGE_FAIL"));
    assert!(txt_160.contains("DAG 1/2 ok"));
    assert!(txt_160.contains("Receipt verified"));
    assert!(txt_160.contains("Rec:1"));
    for secret in secrets {
        assert!(!txt_160.contains(secret));
    }
    let buf_160 = term_160.backend().buffer();
    for y in 4..43u16 {
        assert_eq!(buf_160.cell((159, y)).map(|c| c.symbol()), Some("│"));
    }

    app.active_tab = Tab::Challenges;
    let mut term_chall_80 = Terminal::new(TestBackend::new(80, 24))?;
    term_chall_80.draw(|f| render(f, &app, &theme))?;
    let txt_chall = extract_text(&term_chall_80);
    assert!(txt_chall.contains("Receipt:"));
    assert!(txt_chall.contains("verified"));
    for secret in secrets {
        assert!(!txt_chall.contains(secret));
    }

    for (w, h) in [(10u16, 5u16), (40, 12)] {
        app.viewport_cols = w;
        app.viewport_rows = h;
        app.active_tab = Tab::Solver;
        app.solver_pane_mode = SolverPaneMode::BusFeed;
        let mut t = Terminal::new(TestBackend::new(w, h))?;
        t.draw(|f| render(f, &app, &theme))?;
    }

    let _ = std::fs::remove_dir_all(&ws);
    Ok(())
}

#[test]
fn handoff_badge_toggle_and_challenge_detail_render_cleanly_and_bot_reload_merges_stages()
-> Result<(), std::convert::Infallible> {
    let mut app = sample_app_unicode();
    if let Some(w) = app.solver_workers.first_mut() {
        w.handoff_report_path = Some(PathBuf::from("/tmp/ws/.ctf-bot/workers/1/handoff_report.md"));
        w.handoff_report_md = Some(String::from(
            "# Analyst Handoff\n\n## Scout Findings\n- Pivot to blinded oracle attack\n",
        ));
        w.started_at_unix = Some(1_700_000_000);
        w.stage_summary = WorkerStageSummary {
            plan_id: Some(String::from("plan-1")),
            total_stages: 3,
            verified_stages: 2,
            escalated_stages: 1,
            failed_stages: 0,
            active_stage: Some(String::from("stage_3")),
            last_stage_note: Some(String::from("s2 verified")),
        };
    }

    let theme = TuiTheme::from_name("exodia", ColorDepth::TrueColor);
    let extract_text = |term: &Terminal<TestBackend>| -> String {
        term.backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect()
    };

    app.active_tab = Tab::Solver;
    app.viewport_cols = 120;
    app.viewport_rows = 30;
    let mut term = Terminal::new(TestBackend::new(120, 30))?;
    term.draw(|f| render(f, &app, &theme))?;
    let before_toggle = extract_text(&term);
    assert!(before_toggle.contains("[H]"));
    assert!(before_toggle.contains("Handoff ready ([h] view)"));
    assert!(before_toggle.contains("[h] Handoff"));

    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('h'),
        KeyModifiers::NONE,
    )));
    assert!(app.show_handoff);
    term.draw(|f| render(f, &app, &theme))?;
    let after_toggle = extract_text(&term);
    assert!(after_toggle.contains("Analyst Handoff"));
    assert!(after_toggle.contains("blinded oracle attack"));

    for (cols, rows) in [(40u16, 12u16), (80, 24), (160, 45)] {
        app.viewport_cols = cols;
        app.viewport_rows = rows;
        let mut t = Terminal::new(TestBackend::new(cols, rows))?;
        t.draw(|f| render(f, &app, &theme))?;
    }

    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('h'),
        KeyModifiers::NONE,
    )));
    assert!(!app.show_handoff);

    app.active_tab = Tab::Challenges;
    app.viewport_cols = 120;
    app.viewport_rows = 36;
    let mut chall_term = Terminal::new(TestBackend::new(120, 36))?;
    chall_term.draw(|f| render(f, &app, &theme))?;
    let chall_txt = extract_text(&chall_term);
    assert!(chall_txt.contains("Analyst Handoff Report"));

    let bot_reload = BotOnlySnapshot {
        bot_workers: vec![SolverWorkerRow {
            challenge_id: String::from("1"),
            challenge_name: String::from("Thử thách Web"),
            category: String::from("web"),
            status: String::from("running"),
            worker_dir: Some(PathBuf::from("/tmp/ws/.ctf-bot/workers/1")),
            started_at_unix: Some(1_700_000_000),
            tokens_used: 55_000,
            wall_ms: 50_000,
            stage_summary: WorkerStageSummary {
                plan_id: Some(String::from("plan-1")),
                total_stages: 3,
                verified_stages: 1,
                escalated_stages: 0,
                failed_stages: 0,
                active_stage: Some(String::from("stage_3")),
                last_stage_note: None,
            },
            ..SolverWorkerRow::default()
        }],
        bot_summary: BotGlobalSummary::default(),
    };
    app.apply_bot_snapshot(bot_reload);
    assert_eq!(
        app.solver_workers
            .first()
            .map(|w| (w.stage_summary.verified_stages, w.stage_summary.escalated_stages)),
        Some((2, 1))
    );
    assert_eq!(app.bot_summary.total_stages_verified, 2);
    assert_eq!(app.bot_summary.total_stages_escalated, 1);
    assert_eq!(app.bot_summary.total_tokens, 55_000);
    Ok(())
}

#[test]
fn scout_verdict_badges_solo_mode_and_narrow_row1_truncation_render_cleanly()
-> Result<(), std::convert::Infallible> {
    let mut app = AppState::new(PathBuf::from("/tmp/ws_badges"), "exodia");
    app.active_tab = Tab::Solver;
    app.solver_pane_mode = SolverPaneMode::PairsOnly;
    app.solver_workers = vec![
        SolverWorkerRow {
            challenge_id: String::from("b1"),
            challenge_name: String::from("Badge Matrix"),
            category: String::from("reverse"),
            backend: String::from("bot:opencode/deepseek-v4.1-flash-free#max"),
            status: String::from("running"),
            worker_dir: Some(PathBuf::from("/tmp/ws_badges/.ctf-bot/workers/b1")),
            parallel_solvers: 4,
            scout_count: 4,
            attempt: 1,
            epoch: 2,
            pairs: vec![
                SolverPairRow {
                    slot_index: 0,
                    solver_model: String::from("opencode/deepseek-v4.1-flash-free#max"),
                    scout_model: String::from("opencode/nemotron-3.5-super-vl-free"),
                    solver_state: String::from("running"),
                    scout_verdict: String::from("recon_running"),
                    epoch: 1,
                    attempt: 1,
                    ..SolverPairRow::default()
                },
                SolverPairRow {
                    slot_index: 1,
                    solver_model: String::from("opencode/mimo-v2.6-flash-free"),
                    scout_model: String::from("gemini-4-hydrogen-medium"),
                    solver_state: String::from("running"),
                    scout_verdict: String::from("recon_ready"),
                    epoch: 1,
                    attempt: 1,
                    ..SolverPairRow::default()
                },
                SolverPairRow {
                    slot_index: 2,
                    solver_model: String::from("opencode/subq-savant-1.4-free"),
                    scout_model: String::new(),
                    solver_state: String::from("running"),
                    scout_verdict: String::from("disabled"),
                    epoch: 1,
                    attempt: 1,
                    ..SolverPairRow::default()
                },
                SolverPairRow {
                    slot_index: 3,
                    solver_model: String::from("opencode/deepseek-v4.1-flash-free#max"),
                    scout_model: String::from("opencode/nemotron-3.5-super-vl-free"),
                    solver_state: String::from("running"),
                    scout_verdict: String::from("closed_hypothesis_rejected"),
                    epoch: 2,
                    attempt: 2,
                    ..SolverPairRow::default()
                },
            ],
            ..SolverWorkerRow::default()
        },
        SolverWorkerRow {
            challenge_id: String::from("solo1"),
            challenge_name: String::from("Solo Solver"),
            category: String::from("crypto"),
            backend: String::from("bot:gemini-4-hydrogen-high"),
            status: String::from("running"),
            worker_dir: Some(PathBuf::from("/tmp/ws_badges/.ctf-bot/workers/solo1")),
            parallel_solvers: 1,
            scout_count: 0,
            attempt: 1,
            epoch: 1,
            pairs: vec![SolverPairRow {
                slot_index: 0,
                solver_model: String::from("gemini-4-hydrogen-high"),
                scout_model: String::new(),
                solver_state: String::from("running"),
                scout_verdict: String::from("disabled"),
                epoch: 1,
                attempt: 1,
                ..SolverPairRow::default()
            }],
            ..SolverWorkerRow::default()
        },
    ];

    let theme = TuiTheme::from_name("exodia", ColorDepth::TrueColor);
    let extract_text = |term: &Terminal<TestBackend>| -> String {
        term.backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect()
    };

    app.viewport_cols = 80;
    app.viewport_rows = 24;
    app.selected_solver_idx = 0;
    let mut term_80 = Terminal::new(TestBackend::new(80, 24))?;
    term_80.draw(|f| render(f, &app, &theme))?;
    let txt_80 = extract_text(&term_80);
    assert!(txt_80.contains("RECON"));
    assert!(txt_80.contains("READY"));
    assert!(txt_80.contains("OFF"));
    assert!(txt_80.contains("VETO"));
    assert!(!txt_80.contains("· IDLE"));
    assert!(txt_80.contains("1×S"));
    assert!(!txt_80.contains("Solo Solver 1×(S↔C)"));

    let buf_80 = term_80.backend().buffer();
    let mut bordered_rows = 0usize;
    for y in 2..23u16 {
        if buf_80.cell((0, y)).map(|c| c.symbol()) == Some("│") {
            assert_eq!(buf_80.cell((79, y)).map(|c| c.symbol()), Some("│"));
            bordered_rows = bordered_rows.saturating_add(1);
        }
    }
    assert!(bordered_rows >= 8);

    app.viewport_cols = 54;
    app.viewport_rows = 24;
    let mut term_narrow = Terminal::new(TestBackend::new(54, 24))?;
    term_narrow.draw(|f| render(f, &app, &theme))?;
    let txt_narrow = extract_text(&term_narrow);
    assert!(txt_narrow.contains("RECON"));
    assert!(txt_narrow.contains("READY"));
    assert!(txt_narrow.contains("OFF"));
    assert!(txt_narrow.contains("VETO"));

    app.viewport_cols = 100;
    app.viewport_rows = 24;
    app.selected_solver_idx = 1;
    let mut term_solo = Terminal::new(TestBackend::new(100, 24))?;
    term_solo.draw(|f| render(f, &app, &theme))?;
    let txt_solo = extract_text(&term_solo);
    assert!(txt_solo.contains("Solvers (Solo)"));
    assert!(txt_solo.contains("OFF"));
    assert!(!txt_solo.contains("C0:"));
    Ok(())
}

#[test]
fn pair_matrix_scrolls_selected_slot_into_view_and_cjk_system_and_40x12_do_not_overflow()
-> Result<(), std::convert::Infallible> {
    let mut app = sample_app_unicode();
    if let Some(w) = app.solver_workers.first_mut() {
        w.last_failure_reason = Some(String::from("timeout on stage 1"));
        w.pairs = (0..4)
            .map(|idx| SolverPairRow {
                slot_index: idx,
                solver_model: String::from("gemini-4-hydrogen-high"),
                scout_model: String::from("gemini-4-hydrogen-medium"),
                hypothesis: format!("slot-hypo-{idx}"),
                solver_state: String::from("running"),
                scout_verdict: String::from("approved"),
                epoch: 1,
                attempt: 1,
                ..SolverPairRow::default()
            })
            .collect();
    }
    app.active_tab = Tab::Solver;
    app.solver_pane_mode = SolverPaneMode::PairsAndBus;
    app.selected_pair_slot = Some(3);
    app.viewport_cols = 80;
    app.viewport_rows = 24;
    let theme = TuiTheme::from_name("exodia", ColorDepth::TrueColor);
    let mut term = Terminal::new(TestBackend::new(80, 24))?;
    term.draw(|f| render(f, &app, &theme))?;
    let rendered: String = term
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|c| c.symbol())
        .collect();
    assert!(rendered.contains("slot-hypo-3"));

    app.bot_summary.categories = vec![
        BotCategoryTelemetryRow {
            category: String::from("web"),
            total_challenges: 2,
            solved_challenges: 1,
            ..BotCategoryTelemetryRow::default()
        },
        BotCategoryTelemetryRow {
            category: String::from("密码学"),
            total_challenges: 2,
            solved_challenges: 2,
            ..BotCategoryTelemetryRow::default()
        },
    ];
    app.active_tab = Tab::System;
    app.viewport_cols = 80;
    app.viewport_rows = 24;
    let mut sys_term = Terminal::new(TestBackend::new(80, 24))?;
    sys_term.draw(|f| render(f, &app, &theme))?;
    let buf = sys_term.backend().buffer();
    let find_slash = |y: u16| -> Option<u16> {
        (0..buf.area.width).find(|&x| buf.cell((x, y)).map(|c| c.symbol()) == Some("/"))
    };
    let mut web_slash = None;
    let mut cjk_slash = None;
    for y in 0..buf.area.height {
        let row: String = (0..buf.area.width)
            .filter_map(|x| buf.cell((x, y)).map(|c| c.symbol()))
            .collect();
        if row.contains("web") && row.contains("1/2") {
            web_slash = find_slash(y);
        }
        if row.contains("密") && row.contains("学") && row.contains("2/2") {
            cjk_slash = find_slash(y);
        }
    }
    assert!(web_slash.is_some());
    assert_eq!(web_slash, cjk_slash);

    app.viewport_cols = 40;
    app.viewport_rows = 12;
    app.scoreboard = vec![ScoreboardEntry {
        rank: 123456,
        team_id: Some(String::from("1")),
        team_name: String::from("VeryLongTeamNameForMicroTerminal"),
        score: 99_999_999,
        solves: Some(1234),
        is_me: true,
    }];
    for tab in [Tab::Challenges, Tab::Solver, Tab::Scoreboard, Tab::System] {
        app.active_tab = tab;
        let mut micro = Terminal::new(TestBackend::new(40, 12))?;
        micro.draw(|f| render(f, &app, &theme))?;
        let mbuf = micro.backend().buffer();
        for y in 3..11u16 {
            if mbuf.cell((0, y)).map(|c| c.symbol()) == Some("│") {
                assert_eq!(mbuf.cell((39, y)).map(|c| c.symbol()), Some("│"));
            }
        }
    }
    Ok(())
}

#[test]
fn vault_two_pane_detail_scoreboard_empty_hint_and_system_notice_scroll_render()
-> Result<(), Box<dyn std::error::Error>> {
    let unique = format!(
        "ctf_tui_ui_ergonomics_{}_{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    );
    let ws = std::env::temp_dir().join(unique);
    let solve_dir = ws.join("web").join("sqli1").join("solver");
    std::fs::create_dir_all(&solve_dir)?;
    let solve_py = solve_dir.join("solve.py");
    std::fs::write(&solve_py, "print('solve')\n")?;

    let mut app = AppState::new(ws.clone(), "exodia");
    app.challenges.push(Challenge {
        id: ChallengeId::from("1"),
        name: String::from("SQLi Portal"),
        canonical_category: String::from("web"),
        local_dir: Some(String::from("web/sqli1")),
        flag_state: FlagState::Hoarded,
        ..Challenge::default()
    });
    app.vault_entries.push(VaultEntry {
        challenge_id: String::from("1"),
        challenge_name: String::from("SQLi Portal"),
        category: String::from("web"),
        masked_preview: String::from("TUCTF{••••••}"),
        raw_flag: Some(SecretString::new("TUCTF{full_plaintext_detail_flag}")),
        flag_digest: Some(String::from("1122334455667788")),
        updated_at: String::from("2026-12-06 03:15:00 UTC"),
        verdict: Some(String::from("correct")),
    });

    let theme = TuiTheme::from_name("exodia", ColorDepth::TrueColor);
    let extract = |t: &Terminal<TestBackend>| -> String {
        t.backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect()
    };

    app.active_tab = Tab::Vault;
    app.viewport_cols = 140;
    app.viewport_rows = 30;
    let mut term = Terminal::new(TestBackend::new(140, 30))?;
    term.draw(|f| render(f, &app, &theme))?;
    let masked_txt = extract(&term);
    assert!(masked_txt.contains("Flag Detail"));
    assert!(masked_txt.contains("TUCTF{••••••}"));
    assert!(!masked_txt.contains("full_plaintext_detail_flag"));
    assert!(masked_txt.contains("solve.py"));
    assert!(masked_txt.contains("[exists]"));
    assert!(masked_txt.contains("workspace.db"));
    assert!(masked_txt.contains("blake3:1122334455667788"));

    let _ = app.update(TuiEvent::Key(KeyEvent::new(
        KeyCode::Char('v'),
        KeyModifiers::NONE,
    )));
    term.draw(|f| render(f, &app, &theme))?;
    let revealed_txt = extract(&term);
    assert!(revealed_txt.contains("TUCTF{full_plaintext_detail_flag}"));

    app.active_tab = Tab::Scoreboard;
    app.scoreboard.clear();
    term.draw(|f| render(f, &app, &theme))?;
    let sb_empty = extract(&term);
    assert!(sb_empty.contains("No cached scoreboard entries yet"));
    assert!(sb_empty.contains("ctf rank"));

    app.active_tab = Tab::System;
    app.system_scroll = 2;
    let mut short_term = Terminal::new(TestBackend::new(80, 12))?;
    short_term.draw(|f| render(f, &app, &theme))?;
    let sys_txt = extract(&short_term);
    assert!(sys_txt.contains("[+2↓]"));

    app.active_tab = Tab::Watch;
    app.watch_events.push(WatchEventRow {
        timestamp: String::from("12:00:00"),
        kind: String::from("NOTICE"),
        challenge_name: String::from("Long Notice"),
        detail: String::from("line1\nline2\nline3\nline4\nline5"),
        severity: EventSeverity::Info,
    });
    app.watch_detail_scroll = 1;
    let mut watch_term = Terminal::new(TestBackend::new(120, 20))?;
    watch_term.draw(|f| render(f, &app, &theme))?;
    let watch_txt = extract(&watch_term);
    assert!(watch_txt.contains("Notice Detail [+1↓]"));

    let _ = std::fs::remove_dir_all(&ws);
    Ok(())
}
