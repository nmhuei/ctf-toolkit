use super::chrome::{
    format_duration_ms, format_tokens, gradient_meter_spans, pad_cells_right, render_log_tail_pane,
    safe_text, short_model_slug, viewport_offset, wrap_text_cells,
};
use crate::app::{
    AppState, BusEventRow, EventSeverity, LayoutTier, PaneFocus, SolverPairRow, SolverPaneMode,
    SolverWorkerRow, StreamSource, VerificationSummary, WorkerStageSummary,
};
use crate::theme::TuiTheme;
use ctf_core::sanitize::sanitize_terminal_text;
use ctf_core::theme::{DOT, FAIL, OK, SPINNER, WARN};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph, Wrap};
use unicode_width::UnicodeWidthStr;

fn format_worker_elapsed(w: &SolverWorkerRow) -> String {
    if w.wall_ms > 0 && !w.elapsed_is_staleness {
        format_duration_ms(w.wall_ms)
    } else if w.elapsed_is_staleness {
        format!("{}s ago", w.elapsed_secs)
    } else {
        format_duration_ms(w.elapsed_secs.saturating_mul(1000))
    }
}

fn render_bot_summary_strip(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &AppState,
    theme: &TuiTheme,
) {
    if area.width < 12 || area.height == 0 {
        return;
    }
    let s = &app.bot_summary;
    let mut spans = Vec::new();
    if s.orchestrator_running {
        let pid_txt = s
            .orchestrator_pid
            .map(|p| format!(" pid={p}"))
            .unwrap_or_default();
        spans.push(Span::styled(
            format!(" ● ORCH{pid_txt}"),
            theme.success_style().add_modifier(Modifier::BOLD),
        ));
    } else {
        spans.push(Span::styled(
            String::from(" ○ ORCH IDLE"),
            theme.muted_style(),
        ));
    }
    spans.push(Span::styled(format!(" {DOT} "), theme.faint_style()));
    spans.push(Span::styled(
        format!(
            "Act:{} Solv:{} Pairs:{}",
            s.active_challenges, s.solved_count, s.active_pairs
        ),
        theme.text_style(),
    ));
    let max_w = usize::from(area.width);
    let mut used_w: usize = spans
        .iter()
        .map(|sp| UnicodeWidthStr::width(sp.content.as_ref()))
        .sum();
    let mut push_opt = |text: String, style: Style| {
        let sep = format!(" {DOT} ");
        let need = UnicodeWidthStr::width(sep.as_str())
            .saturating_add(UnicodeWidthStr::width(text.as_str()));
        if used_w.saturating_add(need) <= max_w {
            spans.push(Span::styled(sep, theme.faint_style()));
            spans.push(Span::styled(text, style));
            used_w = used_w.saturating_add(need);
        }
    };
    if max_w >= 56 {
        push_opt(
            format!("V:{}/{}", s.total_vetoes_accepted, s.total_vetoes_issued),
            if s.total_vetoes_issued > 0 {
                theme.warning_style()
            } else {
                theme.muted_style()
            },
        );
    }
    if max_w >= 72 {
        push_opt(
            format!("Tok:{}", format_tokens(s.total_tokens)),
            theme.accent_hi_style(),
        );
    }
    if s.total_stages_planned > 0
        || s.total_stages_verified > 0
        || s.total_stages_escalated > 0
        || s.total_stages_failed > 0
    {
        let mut dag_txt = format!("DAG:{}/{}", s.total_stages_verified, s.total_stages_planned);
        if s.total_stages_escalated > 0 {
            dag_txt.push_str(&format!(" ↑{}", s.total_stages_escalated));
        }
        if s.total_stages_failed > 0 {
            dag_txt.push_str(&format!(" {FAIL}{}", s.total_stages_failed));
        }
        let dag_style = if s.total_stages_failed > 0 {
            theme.error_style()
        } else if s.total_stages_planned > 0 && s.total_stages_verified >= s.total_stages_planned {
            theme.success_style()
        } else if s.total_stages_escalated > 0 {
            theme.warning_style()
        } else {
            theme.accent_hi_style()
        };
        push_opt(dag_txt, dag_style);
    }
    if max_w >= 92 {
        push_opt(
            format!("Peak:{}", format_duration_ms(s.peak_wall_ms)),
            theme.muted_style(),
        );
    }
    if s.verified_receipts > 0 {
        push_opt(
            format!("{OK}Rec:{}", s.verified_receipts),
            theme.success_style(),
        );
    }
    if max_w >= 112 && s.total_filter_blocks > 0 {
        push_opt(
            format!("Filt:{}/{}", s.total_filter_recoveries, s.total_filter_blocks),
            theme.accent_style(),
        );
    }
    if s.opencode_models_tracked > 0 {
        let oc_style = if s.opencode_models_cooling > 0 {
            theme.warning_style()
        } else {
            theme.success_style()
        };
        push_opt(
            format!("OC:{}/{}", s.opencode_models_healthy, s.opencode_models_tracked),
            oc_style,
        );
    }
    if s.total_opencode_rotations > 0 {
        push_opt(
            format!("Rot:{}", s.total_opencode_rotations),
            theme.warning_style(),
        );
    }
    if s.analysis_cache_entries > 0 {
        push_opt(
            format!("Cache:{}", s.analysis_cache_entries),
            theme.muted_style(),
        );
    }
    if s.open_world_challenges > 0 {
        push_opt(
            format!("OW:{}", s.open_world_challenges),
            theme.accent_hi_style(),
        );
    }
    frame.render_widget(
        Paragraph::new(Line::from(spans)).style(theme.surface_style()),
        area,
    );
}

fn worker_status_badge(status: &str, theme: &TuiTheme) -> (&'static str, Style) {
    match status.to_ascii_lowercase().as_str() {
        "solved" => (OK, theme.success_style().add_modifier(Modifier::BOLD)),
        "running" | "speculative_running" | "planning" | "verifying" | "starting" => {
            ("▸", theme.accent_style())
        }
        "distilling" | "recovering" | "poison_and_recover" | "switching" | "model_switch"
        | "cooldown" | "cooldown_wait" => (WARN, theme.warning_style()),
        "exhausted" | "quarantined" | "quarantined_refused" | "stale_crashed" | "failed"
        | "error" => (FAIL, theme.error_style()),
        _ => (DOT, theme.muted_style()),
    }
}

fn scout_verdict_badge(verdict: &str, theme: &TuiTheme) -> (&'static str, Style) {
    let normalized = verdict.trim().to_ascii_lowercase();
    let head = normalized.split_whitespace().next().unwrap_or("");
    match head {
        "approved" | "feasible" => ("✔ APPROVED", theme.success_style()),
        "scouting" | "proposed" => ("◎ SCOUTING", theme.accent_style()),
        "recon_running" => ("◎ RECON", theme.accent_style()),
        "recon_ready" => ("✔ READY", theme.success_style()),
        "disabled" | "none" => ("○ OFF", theme.muted_style()),
        "veto" | "veto_pending" | "infeasible" | "closed_hypothesis_rejected" => {
            ("✗ VETO", theme.error_style())
        }
        "probation" | "rebutted" => ("⚡ PROBATION", theme.warning_style()),
        "disproved" => ("× DISPROVED", theme.muted_style()),
        "unavailable" | "scout_unavailable" => ("! NO_SCOUT", theme.warning_style()),
        _ => ("· IDLE", theme.muted_style()),
    }
}

fn render_workers_list_pane(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &AppState,
    theme: &TuiTheme,
) {
    if area.width < 4 || area.height < 3 {
        return;
    }
    let border_style = if app.pane_focus == PaneFocus::Primary && !app.log_zoom {
        theme.active_border_style()
    } else {
        theme.border_style()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(border_style)
        .style(theme.base_style())
        .title(Span::styled(
            format!(" Solver Workers ({}) ", app.solver_workers.len()),
            theme.accent_style(),
        ));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }
    if app.solver_workers.is_empty() {
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                String::from("No solver workers recorded"),
                theme.muted_style(),
            ))),
            inner,
        );
        return;
    }

    let visible_h = usize::from(inner.height);
    let offset = viewport_offset(app.selected_solver_idx, visible_h);
    let inner_w = usize::from(inner.width);

    let items: Vec<ListItem<'static>> = app
        .solver_workers
        .iter()
        .enumerate()
        .skip(offset)
        .take(visible_h)
        .map(|(i, w)| {
            let marker = if w.is_running() {
                SPINNER
                    .get(app.spinner_frame % SPINNER.len())
                    .copied()
                    .unwrap_or("⠋")
            } else {
                worker_status_badge(&w.status, theme).0
            };
            let elapsed_s = format_worker_elapsed(w);
            let pair_tag = if let Some(win) = w.winning_slot {
                format!(" ★#{win}")
            } else if w.effective_pair_count() > 0 && w.worker_dir.is_some() {
                let pairs = w.effective_pair_count();
                if w.scout_count == 0 {
                    format!(" {pairs}×S")
                } else if w.scout_count == pairs {
                    format!(" {pairs}×(S↔C)")
                } else {
                    format!(" {pairs}s/{}c", w.scout_count)
                }
            } else {
                String::new()
            };
            let tok_tag = if w.tokens_used > 0 {
                format!(" {}", format_tokens(w.tokens_used))
            } else {
                String::new()
            };
            let dag_tag = if w.stage_summary.total_stages > 0 && inner_w >= 46 {
                format!(
                    " D{}/{}",
                    w.stage_summary.verified_stages, w.stage_summary.total_stages
                )
            } else {
                String::new()
            };
            let handoff_tag = if w.has_handoff_report() { " [H]" } else { "" };

            if i == app.selected_solver_idx {
                let row = safe_text(
                    &format!(
                        "{marker} [{}] {}{}{}{} {} ({elapsed_s}){tok_tag}",
                        w.category, w.challenge_name, pair_tag, dag_tag, handoff_tag, w.status
                    ),
                    inner_w,
                );
                return ListItem::new(Line::from(Span::styled(row, theme.selected_style())));
            }

            let (_, status_style) = worker_status_badge(&w.status, theme);
            let cat_txt = safe_text(&w.category, 8);
            let tail = format!(
                "{pair_tag}{dag_tag}{handoff_tag} {} ({elapsed_s}){tok_tag}",
                w.status
            );
            let reserved = 2usize
                .saturating_add(UnicodeWidthStr::width(cat_txt.as_str()))
                .saturating_add(3)
                .saturating_add(UnicodeWidthStr::width(tail.as_str()));
            if inner_w <= reserved {
                let compact = safe_text(
                    &format!("{marker} [{cat_txt}] {}{tail}", w.challenge_name),
                    inner_w,
                );
                return ListItem::new(Line::from(Span::styled(compact, status_style)));
            }
            let name_w = inner_w.saturating_sub(reserved);
            let name_txt = safe_text(&w.challenge_name, name_w);

            let mut spans = vec![
                Span::styled(format!("{marker} "), status_style),
                Span::styled(
                    format!("[{cat_txt}] "),
                    theme.category_badge_style(&w.category),
                ),
                Span::styled(name_txt, theme.text_style()),
            ];
            if !pair_tag.is_empty() {
                spans.push(Span::styled(
                    pair_tag,
                    if w.winning_slot.is_some() {
                        theme.firstblood_style()
                    } else {
                        theme.accent_hi_style()
                    },
                ));
            }
            if !dag_tag.is_empty() {
                let dag_style = if w.stage_summary.failed_stages > 0 {
                    theme.error_style()
                } else if w.stage_summary.verified_stages >= w.stage_summary.total_stages {
                    theme.success_style()
                } else {
                    theme.accent_hi_style()
                };
                spans.push(Span::styled(dag_tag, dag_style));
            }
            if !handoff_tag.is_empty() {
                spans.push(Span::styled(
                    handoff_tag.to_owned(),
                    theme.warning_style().add_modifier(Modifier::BOLD),
                ));
            }
            spans.push(Span::styled(format!(" {}", w.status), status_style));
            spans.push(Span::styled(
                format!(" ({elapsed_s}){tok_tag}"),
                theme.muted_style(),
            ));
            ListItem::new(Line::from(spans))
        })
        .collect();
    frame.render_widget(List::new(items), inner);
}

fn pair_card_lines(
    pair: &SolverPairRow,
    selected: bool,
    inner_w: usize,
    theme: &TuiTheme,
) -> Vec<Line<'static>> {
    let (verdict_txt, verdict_style) = scout_verdict_badge(&pair.scout_verdict, theme);
    let solv = short_model_slug(&pair.solver_model);
    let scout = short_model_slug(&pair.scout_model);
    let has_scout = !scout.is_empty() && scout != "-" && !scout.eq_ignore_ascii_case("none");
    let prefix = if selected { "▸" } else { " " };
    let head = format!("{prefix}#{} ", pair.slot_index);
    let win_str = if pair.is_winner { "★WIN " } else { "" };
    let meta = format!(" ep{} att#{}", pair.epoch, pair.attempt);

    let head_w = UnicodeWidthStr::width(head.as_str());
    let win_w = UnicodeWidthStr::width(win_str);
    let verdict_w = UnicodeWidthStr::width(verdict_txt);
    let meta_w = UnicodeWidthStr::width(meta.as_str());

    let s_prefix = format!("S{}:", pair.slot_index);
    let c_prefix = format!("C{}:", pair.slot_index);
    let sep = " ↔ ";
    let s_prefix_w = UnicodeWidthStr::width(s_prefix.as_str());
    let c_prefix_w = UnicodeWidthStr::width(c_prefix.as_str());
    let sep_w = UnicodeWidthStr::width(sep);
    let solv_w = UnicodeWidthStr::width(solv.as_str());
    let scout_w = UnicodeWidthStr::width(scout.as_str());

    let full_models_w = if has_scout {
        s_prefix_w
            .saturating_add(solv_w)
            .saturating_add(sep_w)
            .saturating_add(c_prefix_w)
            .saturating_add(scout_w)
    } else {
        s_prefix_w.saturating_add(solv_w)
    };

    let fixed_base_w = head_w
        .saturating_add(win_w)
        .saturating_add(1)
        .saturating_add(verdict_w);
    let full_w = fixed_base_w
        .saturating_add(full_models_w)
        .saturating_add(meta_w);

    let min_models_for_meta = if has_scout { 16usize } else { 8usize };
    let show_meta = full_w <= inner_w
        || inner_w >= fixed_base_w.saturating_add(meta_w).saturating_add(min_models_for_meta);
    let reserved_w = fixed_base_w.saturating_add(if show_meta { meta_w } else { 0 });
    let models_budget = inner_w.saturating_sub(reserved_w);

    let mut row1 = Vec::new();
    if inner_w < head_w.saturating_add(win_w).saturating_add(verdict_w) {
        let compact = safe_text(&format!("{head}{win_str}{verdict_txt}"), inner_w);
        row1.push(Span::styled(compact, verdict_style));
    } else {
        row1.push(Span::styled(
            head,
            if selected {
                theme.selected_style()
            } else {
                theme.accent_style()
            },
        ));
        if pair.is_winner {
            row1.push(Span::styled(String::from("★WIN "), theme.firstblood_style()));
        }
        if full_models_w <= models_budget {
            row1.push(Span::styled(
                format!("{s_prefix}{solv}"),
                theme.accent_style(),
            ));
            if has_scout {
                row1.push(Span::styled(String::from(sep), theme.faint_style()));
                row1.push(Span::styled(
                    format!("{c_prefix}{scout}"),
                    Style::default()
                        .fg(theme.category_crypto)
                        .add_modifier(Modifier::BOLD),
                ));
            }
            row1.push(Span::raw(String::from(" ")));
        } else if has_scout
            && models_budget
                >= s_prefix_w
                    .saturating_add(sep_w)
                    .saturating_add(c_prefix_w)
                    .saturating_add(6)
        {
            let avail = models_budget.saturating_sub(
                s_prefix_w
                    .saturating_add(sep_w)
                    .saturating_add(c_prefix_w),
            );
            let half = avail / 2;
            let s_target = solv_w.min(avail.saturating_sub(half));
            let c_target = scout_w.min(avail.saturating_sub(s_target));
            let s_final = solv_w.min(avail.saturating_sub(c_target));
            let solv_fit = safe_text(&solv, s_final);
            let scout_fit = safe_text(&scout, c_target);
            row1.push(Span::styled(
                format!("{s_prefix}{solv_fit}"),
                theme.accent_style(),
            ));
            row1.push(Span::styled(String::from(sep), theme.faint_style()));
            row1.push(Span::styled(
                format!("{c_prefix}{scout_fit}"),
                Style::default()
                    .fg(theme.category_crypto)
                    .add_modifier(Modifier::BOLD),
            ));
            row1.push(Span::raw(String::from(" ")));
        } else if models_budget >= s_prefix_w.saturating_add(2) {
            let solv_fit = safe_text(&solv, models_budget.saturating_sub(s_prefix_w));
            row1.push(Span::styled(
                format!("{s_prefix}{solv_fit}"),
                theme.accent_style(),
            ));
            row1.push(Span::raw(String::from(" ")));
        }
        row1.push(Span::styled(verdict_txt, verdict_style));
        if show_meta {
            row1.push(Span::styled(meta, theme.muted_style()));
        }
    }

    let mut stat_parts = Vec::new();
    if pair.vetoes_issued > 0 || pair.vetoes_accepted > 0 {
        stat_parts.push(format!("V:{}/{}", pair.vetoes_accepted, pair.vetoes_issued));
    }
    if pair.filter_blocks > 0 || pair.filter_recoveries > 0 {
        stat_parts.push(format!(
            "F:{}/{}",
            pair.filter_recoveries, pair.filter_blocks
        ));
    }
    stat_parts.push(format_tokens(pair.tokens_used));
    stat_parts.push(format_duration_ms(pair.wall_ms));
    let stats = stat_parts.join(" ");
    let stats_w = UnicodeWidthStr::width(stats.as_str());
    let detail_raw = match (&pair.surface, &pair.active_stage) {
        (Some(surf), Some(stg)) => {
            if !pair.hypothesis.is_empty() {
                format!("[{surf}|stg:{stg}] {}", pair.hypothesis)
            } else if !pair.last_note.is_empty() {
                format!("[{surf}|stg:{stg}] {}", pair.last_note)
            } else {
                format!("[{surf}|stg:{stg}]")
            }
        }
        (Some(surf), None) => {
            if pair.hypothesis.is_empty() {
                format!("[{surf}] {}", pair.last_note)
            } else {
                format!("[{surf}] {}", pair.hypothesis)
            }
        }
        (None, Some(stg)) => {
            if !pair.last_note.is_empty() {
                format!("[stg:{stg}] {}", pair.last_note)
            } else if !pair.hypothesis.is_empty() {
                format!("[stg:{stg}] {}", pair.hypothesis)
            } else {
                format!("[stg:{stg}]")
            }
        }
        (None, None) => {
            if !pair.hypothesis.is_empty() {
                pair.hypothesis.clone()
            } else if !pair.last_note.is_empty() {
                pair.last_note.clone()
            } else {
                pair.solver_state.clone()
            }
        }
    };
    let row2 = if inner_w < stats_w.saturating_add(5) {
        let compact = safe_text(&format!("   {detail_raw}  {stats}"), inner_w);
        vec![Span::styled(compact, theme.text_style())]
    } else {
        let detail_budget = inner_w.saturating_sub(stats_w.saturating_add(5));
        let detail_clean = safe_text(&detail_raw, detail_budget);
        vec![
            Span::styled(String::from("   "), theme.faint_style()),
            Span::styled(
                pad_cells_right(&detail_clean, detail_budget),
                theme.text_style(),
            ),
            Span::raw(String::from("  ")),
            Span::styled(
                stats,
                if pair.vetoes_issued > 0 {
                    theme.warning_style()
                } else {
                    theme.muted_style()
                },
            ),
        ]
    };

    vec![Line::from(row1), Line::from(row2)]
}

fn stage_summary_line(
    stage: &WorkerStageSummary,
    inner_w: usize,
    theme: &TuiTheme,
) -> Option<Line<'static>> {
    if !stage.is_active() || inner_w < 8 {
        return None;
    }
    let mut spans = vec![Span::styled(String::from("DAG "), theme.muted_style())];
    let mut used = 4usize;

    let prog = if stage.total_stages > 0 {
        format!("{}/{} ok", stage.verified_stages, stage.total_stages)
    } else {
        String::from("planned")
    };
    let prog_style = if stage.failed_stages > 0 {
        theme.error_style()
    } else if stage.total_stages > 0 && stage.verified_stages >= stage.total_stages {
        theme.success_style()
    } else {
        theme.accent_hi_style()
    };
    let prog_clean = safe_text(&prog, inner_w.saturating_sub(used));
    used = used.saturating_add(UnicodeWidthStr::width(prog_clean.as_str()));
    spans.push(Span::styled(prog_clean, prog_style));

    let mut push_seg = |text: String, style: Style| {
        if text.is_empty() {
            return;
        }
        let sep = format!(" {DOT} ");
        let sep_w = UnicodeWidthStr::width(sep.as_str());
        let rem = inner_w.saturating_sub(used.saturating_add(sep_w));
        if rem < 4 {
            return;
        }
        let clean = safe_text(&text, rem);
        if clean.is_empty() {
            return;
        }
        let cw = UnicodeWidthStr::width(clean.as_str());
        spans.push(Span::styled(sep, theme.faint_style()));
        spans.push(Span::styled(clean, style));
        used = used.saturating_add(sep_w).saturating_add(cw);
    };

    if stage.escalated_stages > 0 {
        push_seg(format!("↑{}", stage.escalated_stages), theme.warning_style());
    }
    if stage.failed_stages > 0 {
        push_seg(format!("{FAIL}{}", stage.failed_stages), theme.error_style());
    }
    if let Some(ref cur) = stage.active_stage {
        push_seg(format!("stg:{cur}"), theme.text_style());
    } else if let Some(ref pid) = stage.plan_id {
        push_seg(format!("plan:{pid}"), theme.muted_style());
    }
    Some(Line::from(spans))
}

fn verification_receipt_line(
    ver: &VerificationSummary,
    inner_w: usize,
    theme: &TuiTheme,
) -> Line<'static> {
    let (glyph, label, style) = if ver.verified {
        (OK, "verified", theme.success_style().add_modifier(Modifier::BOLD))
    } else {
        (FAIL, "unverified", theme.error_style())
    };
    let flag_mark = |ok: bool| if ok { OK } else { FAIL };
    let checks = if inner_w >= 54 {
        format!(
            "[canary:{} ast:{} off:{}]",
            flag_mark(ver.canary_passed),
            flag_mark(ver.ast_clean),
            flag_mark(ver.offline_passed),
        )
    } else {
        format!(
            "[C{} A{} O{}]",
            flag_mark(ver.canary_passed),
            flag_mark(ver.ast_clean),
            flag_mark(ver.offline_passed),
        )
    };
    let hash_part = if ver.script_blake3_short.is_empty() {
        String::new()
    } else {
        format!(" #{}", ver.script_blake3_short)
    };
    let head = format!("{glyph} Receipt {label} ");
    let head_clean = safe_text(&head, inner_w);
    let head_w = UnicodeWidthStr::width(head_clean.as_str());
    let rem = inner_w.saturating_sub(head_w);
    if rem == 0 {
        return Line::from(Span::styled(head_clean, style));
    }
    let tail = safe_text(&format!("{checks}{hash_part}"), rem);
    Line::from(vec![
        Span::styled(head_clean, style),
        Span::styled(tail, theme.muted_style()),
    ])
}

fn render_pair_matrix_pane(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &AppState,
    worker: Option<&SolverWorkerRow>,
    theme: &TuiTheme,
    title_override: Option<&str>,
) {
    if area.width < 4 || area.height < 3 {
        return;
    }
    let title = match title_override {
        Some(t) => t.to_owned(),
        None => match worker {
            Some(w) if w.scout_count == 0 => format!(
                " Solvers (Solo) · {} [/] ",
                safe_text(&w.challenge_name, 22)
            ),
            Some(w) => format!(
                " Paired (Solver ↔ Scout) · {} [/] ",
                safe_text(&w.challenge_name, 22)
            ),
            None => String::from(" Paired (Solver ↔ Scout) "),
        },
    };
    let pairs_border = if app.pane_focus == PaneFocus::Secondary && !app.log_zoom {
        theme.active_border_style()
    } else {
        theme.border_style()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(pairs_border)
        .style(theme.base_style())
        .title(Span::styled(title, theme.accent_style()));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let Some(w) = worker else {
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                String::from("Select a worker to inspect Solver ↔ Scout pairs"),
                theme.muted_style(),
            ))),
            inner,
        );
        return;
    };

    let inner_w = usize::from(inner.width);
    let mut lines: Vec<Line<'static>> = Vec::new();

    let tok_cap = w.token_budget.max(1);
    let tok_pct = u8::try_from(w.tokens_used.saturating_mul(100) / tok_cap).unwrap_or(100);
    let tok_ramp = if tok_pct >= 80 {
        &theme.risk_ramp
    } else {
        &theme.utility_ramp
    };
    let wall_cap = w.wall_cap_ms.max(1);
    let wall_pct = u8::try_from(w.wall_ms.saturating_mul(100) / wall_cap).unwrap_or(100);

    let mut gauge_spans = vec![Span::styled(String::from("Tok "), theme.muted_style())];
    gauge_spans.extend(gradient_meter_spans(tok_pct, 8, tok_ramp, theme));
    gauge_spans.push(Span::styled(
        format!(" {} ", format_tokens(w.tokens_used)),
        theme.text_style(),
    ));
    if inner_w >= 46 {
        gauge_spans.push(Span::styled(format!("{DOT} Wall "), theme.muted_style()));
        gauge_spans.extend(gradient_meter_spans(wall_pct, 6, &theme.solve_ramp, theme));
        gauge_spans.push(Span::styled(
            format!(" {}", format_worker_elapsed(w)),
            theme.muted_style(),
        ));
    }
    lines.push(Line::from(gauge_spans));

    if let Some(stage_line) = stage_summary_line(&w.stage_summary, inner_w, theme) {
        lines.push(stage_line);
    }

    if let Some(ver) = &w.verification {
        lines.push(verification_receipt_line(ver, inner_w, theme));
    }

    if let Some(fail_reason) = &w.last_failure_reason {
        lines.push(Line::from(vec![
            Span::styled(format!("{FAIL} Last fail: "), theme.error_style()),
            Span::styled(
                safe_text(fail_reason, inner_w.saturating_sub(14)),
                theme.error_style(),
            ),
        ]));
    }

    if w.has_handoff_report() {
        let hint = if app.show_handoff {
            "↳ Handoff open ([h] close)"
        } else {
            "↳ Handoff ready ([h] view)"
        };
        lines.push(Line::from(Span::styled(
            safe_text(hint, inner_w),
            theme.warning_style().add_modifier(Modifier::BOLD),
        )));
    }

    if !w.active_claims.is_empty() {
        let mut claim_spans = vec![Span::styled(String::from("Claims: "), theme.muted_style())];
        for (idx, c) in w.active_claims.iter().take(4).enumerate() {
            if idx > 0 {
                claim_spans.push(Span::styled(format!(" {DOT} "), theme.faint_style()));
            }
            claim_spans.push(Span::styled(
                format!("#{} {}", c.owner_slot, safe_text(&c.surface, 18)),
                theme.accent_hi_style(),
            ));
        }
        lines.push(Line::from(claim_spans));
    }

    let mut selected_pair_range: Option<(usize, usize)> = None;
    if w.pairs.is_empty() {
        lines.push(Line::from(Span::styled(
            safe_text(
                &format!("{} · {} · {}", w.backend, w.status, w.last_message),
                inner_w,
            ),
            theme.muted_style(),
        )));
    } else {
        for pair in &w.pairs {
            let is_sel = app.selected_pair_slot == Some(pair.slot_index);
            let start = lines.len();
            lines.extend(pair_card_lines(pair, is_sel, inner_w, theme));
            if is_sel {
                selected_pair_range = Some((start, lines.len()));
            }
        }
    }

    let vis_h = usize::from(inner.height);
    let scroll_y: u16 = if lines.len() > vis_h
        && let Some((sel_start, sel_end)) = selected_pair_range
    {
        let max_scroll = lines.len().saturating_sub(vis_h);
        let target = if sel_end > vis_h {
            sel_end.saturating_sub(vis_h).min(sel_start)
        } else {
            0
        };
        u16::try_from(target.min(max_scroll)).unwrap_or(u16::MAX)
    } else {
        0
    };

    frame.render_widget(Paragraph::new(lines).scroll((scroll_y, 0)), inner);
}

fn bus_kind_badge(kind: &str, severity: EventSeverity, theme: &TuiTheme) -> (String, Style) {
    match kind {
        "STAGE_PLAN" => (String::from("▸ STAGE_PLAN"), theme.accent_hi_style()),
        "STAGE_ESC" => (
            String::from("↑ STAGE_ESC"),
            theme.warning_style().add_modifier(Modifier::BOLD),
        ),
        "STAGE_OK" => (
            format!("{OK} STAGE_OK"),
            theme.success_style().add_modifier(Modifier::BOLD),
        ),
        "STAGE_FAIL" => (format!("{FAIL} STAGE_FAIL"), theme.error_style()),
        _ => {
            let style = match severity {
                EventSeverity::Success => theme.success_style(),
                EventSeverity::Warning => theme.warning_style(),
                EventSeverity::Error => theme.error_style(),
                EventSeverity::FirstBlood => theme.firstblood_style(),
                EventSeverity::Info => theme.accent_style(),
            };
            (sanitize_terminal_text(kind), style)
        }
    }
}

fn format_bus_line(ev: &BusEventRow, inner_w: usize, theme: &TuiTheme) -> Line<'static> {
    if inner_w == 0 {
        return Line::default();
    }
    let (badge, kind_style) = bus_kind_badge(&ev.kind, ev.severity, theme);
    let head = if inner_w < 48 {
        format!("#{:03} e{} [{}] ", ev.seq, ev.epoch, ev.actor)
    } else {
        format!(
            "#{:03} {} e{} [{}] ",
            ev.seq, ev.timestamp, ev.epoch, ev.actor
        )
    };
    let head_clean = safe_text(&head, inner_w);
    let head_w = UnicodeWidthStr::width(head_clean.as_str());
    let after_head = inner_w.saturating_sub(head_w);
    if after_head == 0 {
        return Line::from(Span::styled(head_clean, theme.muted_style()));
    }
    let kind_pad = format!("{badge} ");
    let kind_clean = safe_text(&kind_pad, after_head);
    let kind_w = UnicodeWidthStr::width(kind_clean.as_str());
    let rem = after_head.saturating_sub(kind_w);
    if rem == 0 {
        return Line::from(vec![
            Span::styled(head_clean, theme.muted_style()),
            Span::styled(kind_clean, kind_style),
        ]);
    }
    Line::from(vec![
        Span::styled(head_clean, theme.muted_style()),
        Span::styled(kind_clean, kind_style),
        Span::styled(safe_text(&ev.summary, rem), theme.text_style()),
    ])
}

fn render_solver_feed_pane(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &AppState,
    worker: Option<&SolverWorkerRow>,
    theme: &TuiTheme,
    title_override: Option<&str>,
) {
    if area.width < 4 || area.height < 3 {
        return;
    }
    let show_bus = matches!(app.stream_source, StreamSource::Bus)
        && worker.is_some_and(|w| !w.recent_bus.is_empty());
    let feed_focused = app.pane_focus == PaneFocus::Tertiary || app.log_zoom;
    let feed_border = if feed_focused {
        theme.active_border_style()
    } else {
        theme.border_style()
    };
    let inner_w = usize::from(area.width.saturating_sub(2));
    let inner_h = usize::from(area.height.saturating_sub(2));
    let query = app.log_search_query.trim();
    let filter_only = app.log_search_filter_only && !query.is_empty();
    let wrap_tag = if app.log_wrap { " [WRAP]" } else { "" };
    let zoom_tag = if app.log_zoom { " [ZOOM]" } else { "" };
    let search_tag = if query.is_empty() {
        String::new()
    } else if filter_only {
        format!(" [FILTER:{}]", safe_text(query, 12))
    } else {
        format!(" [/{}]", safe_text(query, 12))
    };

    if !show_bus {
        let slot_label = match app.stream_source {
            StreamSource::Bus => String::from("Bus/Log"),
            StreamSource::SolverSlot(k) => format!("Solver S{k}"),
            StreamSource::ScoutSlot(k) => format!("Scout C{k}"),
            StreamSource::LegacyLog => String::from("Legacy Log"),
        };
        let mut visual_lines: Vec<Line<'static>> = Vec::new();
        let mut visible_pos = 0usize;
        for line in &app.log_lines {
            if filter_only && !AppState::log_line_matches_search(line, query) {
                continue;
            }
            let is_cursor = app.log_cursor_line == Some(visible_pos);
            let is_match = !query.is_empty() && AppState::log_line_matches_search(line, query);
            let is_err = AppState::is_error_like_log_line(line);
            let style = if is_cursor {
                theme.selected_style()
            } else if is_match {
                theme.accent_hi_style()
            } else if is_err {
                theme.warning_style()
            } else {
                theme.muted_style()
            };
            if app.log_wrap {
                for seg in wrap_text_cells(line, inner_w) {
                    visual_lines.push(Line::from(Span::styled(seg, style)));
                }
            } else {
                visual_lines.push(Line::from(Span::styled(safe_text(line, inner_w), style)));
            }
            visible_pos = visible_pos.saturating_add(1);
        }
        let total = visual_lines.len();
        let max_scroll = total.saturating_sub(inner_h);
        let clamped_scroll = app.log_scroll.min(max_scroll);
        let follow_tag = if app.log_follow && clamped_scroll == 0 {
            " [LIVE]"
        } else {
            " [PAUSED]"
        };
        let scroll_tag = if clamped_scroll > 0 {
            format!(" [+{clamped_scroll}↑]")
        } else {
            String::new()
        };
        let title = match title_override {
            Some(t) => format!("{t}{follow_tag}{wrap_tag}{zoom_tag}{search_tag}{scroll_tag} "),
            None => format!(
                " [b] Bus · [l] Live ({slot_label}) ({total}){follow_tag}{wrap_tag}{zoom_tag}{search_tag}{scroll_tag} "
            ),
        };
        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(feed_border)
            .style(theme.base_style())
            .title(Span::styled(title, theme.accent_style()));
        let inner = block.inner(area);
        frame.render_widget(block, area);
        if inner.width == 0 || inner.height == 0 {
            return;
        }
        let cap = usize::from(inner.height);
        let skip = total.saturating_sub(cap).saturating_sub(clamped_scroll);
        let slice: Vec<Line<'static>> = visual_lines.into_iter().skip(skip).take(cap).collect();
        frame.render_widget(Paragraph::new(slice), inner);
        return;
    }

    let filtered_bus: Vec<&BusEventRow> = worker
        .map(|w| {
            w.recent_bus
                .iter()
                .filter(|ev| match app.selected_pair_slot {
                    Some(slot) => ev.slot_index.is_none() || ev.slot_index == Some(slot),
                    None => true,
                })
                .filter(|ev| {
                    if !filter_only {
                        return true;
                    }
                    let text = format!(
                        "#{} {} e{} [{}] {} {}",
                        ev.seq, ev.timestamp, ev.epoch, ev.actor, ev.kind, ev.summary
                    );
                    AppState::log_line_matches_search(&text, query)
                })
                .collect()
        })
        .unwrap_or_default();

    let mut visual_lines: Vec<Line<'static>> = Vec::new();
    for (pos, ev) in filtered_bus.iter().enumerate() {
        let is_cursor = app.log_cursor_line == Some(pos);
        let full_text = format!(
            "#{:03} {} e{} [{}] {} {}",
            ev.seq, ev.timestamp, ev.epoch, ev.actor, ev.kind, ev.summary
        );
        let is_match = !query.is_empty() && AppState::log_line_matches_search(&full_text, query);
        if app.log_wrap {
            let style = if is_cursor {
                theme.selected_style()
            } else if is_match {
                theme.accent_hi_style()
            } else {
                bus_kind_badge(&ev.kind, ev.severity, theme).1
            };
            for seg in wrap_text_cells(&full_text, inner_w) {
                visual_lines.push(Line::from(Span::styled(seg, style)));
            }
        } else if is_cursor {
            visual_lines.push(Line::from(Span::styled(
                safe_text(&full_text, inner_w),
                theme.selected_style(),
            )));
        } else if is_match {
            visual_lines.push(Line::from(Span::styled(
                safe_text(&full_text, inner_w),
                theme.accent_hi_style(),
            )));
        } else {
            visual_lines.push(format_bus_line(ev, inner_w, theme));
        }
    }

    let total = visual_lines.len();
    let max_scroll = total.saturating_sub(inner_h);
    let clamped_scroll = app.log_scroll.min(max_scroll);
    let slot_suffix = match app.selected_pair_slot {
        Some(k) => format!(" slot#{k}"),
        None => String::new(),
    };
    let follow_tag = if app.log_follow && clamped_scroll == 0 {
        " [LIVE]"
    } else {
        " [PAUSED]"
    };
    let scroll_tag = if clamped_scroll > 0 {
        format!(" [+{clamped_scroll}↑]")
    } else {
        String::new()
    };
    let title = match title_override {
        Some(t) => format!(
            "{t}{slot_suffix}{follow_tag}{wrap_tag}{zoom_tag}{search_tag}{scroll_tag} "
        ),
        None => format!(
            " [b] Bus ({total}){slot_suffix} · [l] Live{follow_tag}{wrap_tag}{zoom_tag}{search_tag}{scroll_tag} "
        ),
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(feed_border)
        .style(theme.base_style())
        .title(Span::styled(title, theme.accent_style()));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }
    let cap = usize::from(inner.height);
    let skip = total.saturating_sub(cap).saturating_sub(clamped_scroll);
    let slice: Vec<Line<'static>> = visual_lines.into_iter().skip(skip).take(cap).collect();
    frame.render_widget(Paragraph::new(slice), inner);
}

fn render_handoff_pane(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &AppState,
    worker: Option<&SolverWorkerRow>,
    theme: &TuiTheme,
) {
    if area.width < 4 || area.height < 3 {
        return;
    }
    let inner_w = area.width.saturating_sub(2);
    let inner_h = area.height.saturating_sub(2);

    let Some(w) = worker else {
        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(theme.active_border_style())
            .style(theme.base_style())
            .title(Span::styled(
                String::from(" Analyst Handoff [h] close "),
                theme.warning_style(),
            ));
        let inner = block.inner(area);
        frame.render_widget(block, area);
        if inner.width > 0 && inner.height > 0 {
            frame.render_widget(
                Paragraph::new(Line::from(Span::styled(
                    String::from("No worker selected"),
                    theme.muted_style(),
                ))),
                inner,
            );
        }
        return;
    };

    let lines: Vec<Line<'static>> = match w
        .handoff_report_md
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        Some(md) if inner_w > 0 => {
            let cache_key = format!("handoff:{}", w.challenge_id);
            let md_lines = app.markdown_cache.borrow_mut().get_or_render(
                &cache_key,
                md,
                app.active_palette_idx,
                inner_w,
                app.snapshot_revision,
                theme,
            );
            md_lines.iter().cloned().collect()
        }
        _ => vec![Line::from(Span::styled(
            String::from("No handoff report available for selected worker"),
            theme.muted_style(),
        ))],
    };

    let total_lines = lines.len();
    let vis_h = usize::from(inner_h.max(1));
    let scroll_tag = if total_lines > vis_h {
        let scroll_u = usize::from(app.detail_scroll);
        let max_scroll = total_lines.saturating_sub(vis_h).max(1);
        let pct = scroll_u
            .saturating_mul(100)
            .checked_div(max_scroll)
            .unwrap_or(0)
            .min(100);
        if scroll_u == 0 {
            String::from(" [↓]")
        } else {
            format!(" [{pct}%]")
        }
    } else {
        String::new()
    };
    let title = format!(
        " Analyst Handoff · {} [h] close{scroll_tag} ",
        safe_text(&w.challenge_name, 20)
    );
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme.active_border_style())
        .style(theme.base_style())
        .title(Span::styled(
            title,
            theme.warning_style().add_modifier(Modifier::BOLD),
        ));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let para = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .scroll((app.detail_scroll, 0));
    frame.render_widget(para, inner);
}

pub(super) fn render_solver_tab(frame: &mut Frame<'_>, area: Rect, app: &AppState, theme: &TuiTheme) {
    if area.width < 4 || area.height < 3 {
        return;
    }
    let tier = LayoutTier::from_width(frame.area().width);
    let selected_worker = app.selected_solver_worker();
    let has_pairs = selected_worker.is_some_and(|w| !w.pairs.is_empty());

    let (strip_area, body_area) = if area.height >= 12 || (area.height >= 8 && has_pairs) {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(3)])
            .split(area);
        (
            chunks.first().copied().unwrap_or(Rect::ZERO),
            chunks.get(1).copied().unwrap_or(Rect::ZERO),
        )
    } else {
        (Rect::ZERO, area)
    };

    if strip_area.height > 0 {
        render_bot_summary_strip(frame, strip_area, app, theme);
    }

    if app.log_zoom {
        if app.show_handoff {
            render_handoff_pane(frame, body_area, app, selected_worker, theme);
        } else {
            render_solver_feed_pane(frame, body_area, app, selected_worker, theme, None);
        }
        return;
    }

    if app.show_handoff {
        match tier {
            LayoutTier::Ultrawide => {
                let cols = Layout::default()
                    .direction(Direction::Horizontal)
                    .constraints([
                        Constraint::Percentage(26),
                        Constraint::Percentage(34),
                        Constraint::Percentage(40),
                    ])
                    .split(body_area);
                render_workers_list_pane(
                    frame,
                    cols.first().copied().unwrap_or(Rect::ZERO),
                    app,
                    theme,
                );
                render_pair_matrix_pane(
                    frame,
                    cols.get(1).copied().unwrap_or(Rect::ZERO),
                    app,
                    selected_worker,
                    theme,
                    None,
                );
                render_handoff_pane(
                    frame,
                    cols.get(2).copied().unwrap_or(Rect::ZERO),
                    app,
                    selected_worker,
                    theme,
                );
            }
            LayoutTier::Standard => {
                let cols = Layout::default()
                    .direction(Direction::Horizontal)
                    .constraints([Constraint::Percentage(36), Constraint::Percentage(64)])
                    .split(body_area);
                render_workers_list_pane(
                    frame,
                    cols.first().copied().unwrap_or(Rect::ZERO),
                    app,
                    theme,
                );
                render_handoff_pane(
                    frame,
                    cols.get(1).copied().unwrap_or(Rect::ZERO),
                    app,
                    selected_worker,
                    theme,
                );
            }
            LayoutTier::Compact => {
                let rows = Layout::default()
                    .direction(Direction::Vertical)
                    .constraints([Constraint::Percentage(32), Constraint::Percentage(68)])
                    .split(body_area);
                render_workers_list_pane(
                    frame,
                    rows.first().copied().unwrap_or(Rect::ZERO),
                    app,
                    theme,
                );
                render_handoff_pane(
                    frame,
                    rows.get(1).copied().unwrap_or(Rect::ZERO),
                    app,
                    selected_worker,
                    theme,
                );
            }
            LayoutTier::Micro => {
                render_handoff_pane(frame, body_area, app, selected_worker, theme);
            }
        }
        return;
    }

    match tier {
        LayoutTier::Ultrawide => {
            let cols = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([
                    Constraint::Percentage(26),
                    Constraint::Percentage(38),
                    Constraint::Percentage(36),
                ])
                .split(body_area);
            render_workers_list_pane(
                frame,
                cols.first().copied().unwrap_or(Rect::ZERO),
                app,
                theme,
            );
            render_pair_matrix_pane(
                frame,
                cols.get(1).copied().unwrap_or(Rect::ZERO),
                app,
                selected_worker,
                theme,
                None,
            );
            render_solver_feed_pane(
                frame,
                cols.get(2).copied().unwrap_or(Rect::ZERO),
                app,
                selected_worker,
                theme,
                None,
            );
        }
        LayoutTier::Standard => {
            let cols = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Percentage(36), Constraint::Percentage(64)])
                .split(body_area);
            render_workers_list_pane(
                frame,
                cols.first().copied().unwrap_or(Rect::ZERO),
                app,
                theme,
            );
            let right = cols.get(1).copied().unwrap_or(Rect::ZERO);
            match app.solver_pane_mode {
                SolverPaneMode::PairsOnly => {
                    render_pair_matrix_pane(frame, right, app, selected_worker, theme, None);
                }
                SolverPaneMode::BusFeed | SolverPaneMode::LogTail => {
                    render_solver_feed_pane(frame, right, app, selected_worker, theme, None);
                }
                SolverPaneMode::PairsAndBus => {
                    let right_rows = Layout::default()
                        .direction(Direction::Vertical)
                        .constraints([Constraint::Percentage(48), Constraint::Percentage(52)])
                        .split(right);
                    render_pair_matrix_pane(
                        frame,
                        right_rows.first().copied().unwrap_or(Rect::ZERO),
                        app,
                        selected_worker,
                        theme,
                        None,
                    );
                    render_solver_feed_pane(
                        frame,
                        right_rows.get(1).copied().unwrap_or(Rect::ZERO),
                        app,
                        selected_worker,
                        theme,
                        None,
                    );
                }
            }
        }
        LayoutTier::Compact => {
            let use_horizontal_legacy =
                body_area.height < 12 && !has_pairs && !app.log_lines.is_empty();
            if use_horizontal_legacy {
                let cols = Layout::default()
                    .direction(Direction::Horizontal)
                    .constraints([Constraint::Percentage(45), Constraint::Percentage(55)])
                    .split(body_area);
                render_workers_list_pane(
                    frame,
                    cols.first().copied().unwrap_or(Rect::ZERO),
                    app,
                    theme,
                );
                render_log_tail_pane(
                    frame,
                    cols.get(1).copied().unwrap_or(Rect::ZERO),
                    app,
                    theme,
                );
            } else {
                let rows = Layout::default()
                    .direction(Direction::Vertical)
                    .constraints([Constraint::Percentage(38), Constraint::Percentage(62)])
                    .split(body_area);
                render_workers_list_pane(
                    frame,
                    rows.first().copied().unwrap_or(Rect::ZERO),
                    app,
                    theme,
                );
                let bottom = rows.get(1).copied().unwrap_or(Rect::ZERO);
                match app.solver_pane_mode {
                    SolverPaneMode::PairsOnly => {
                        render_pair_matrix_pane(
                            frame,
                            bottom,
                            app,
                            selected_worker,
                            theme,
                            Some(" [v] Pairs · Bus · Log "),
                        );
                    }
                    SolverPaneMode::BusFeed => {
                        render_solver_feed_pane(
                            frame,
                            bottom,
                            app,
                            selected_worker,
                            theme,
                            Some(" [v] Pairs · [Bus] · Log"),
                        );
                    }
                    SolverPaneMode::LogTail => {
                        render_solver_feed_pane(
                            frame,
                            bottom,
                            app,
                            selected_worker,
                            theme,
                            None,
                        );
                    }
                    SolverPaneMode::PairsAndBus => {
                        if has_pairs
                            && matches!(app.stream_source, StreamSource::Bus)
                            && app.pane_focus != PaneFocus::Tertiary
                        {
                            render_pair_matrix_pane(
                                frame,
                                bottom,
                                app,
                                selected_worker,
                                theme,
                                Some(" [v] [Pairs] · Bus · Log "),
                            );
                        } else {
                            render_solver_feed_pane(
                                frame,
                                bottom,
                                app,
                                selected_worker,
                                theme,
                                Some(" [v] Pairs · Bus · [Log]"),
                            );
                        }
                    }
                }
            }
        }
        LayoutTier::Micro => match app.solver_pane_mode {
            SolverPaneMode::PairsAndBus => {
                render_workers_list_pane(frame, body_area, app, theme);
            }
            SolverPaneMode::PairsOnly => {
                render_pair_matrix_pane(frame, body_area, app, selected_worker, theme, None);
            }
            SolverPaneMode::BusFeed => {
                render_solver_feed_pane(frame, body_area, app, selected_worker, theme, None);
            }
            SolverPaneMode::LogTail => {
                render_solver_feed_pane(frame, body_area, app, selected_worker, theme, None);
            }
        },
    }
}
