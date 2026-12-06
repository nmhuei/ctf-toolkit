use super::chrome::{gradient_meter_spans, render_log_tail_pane, safe_text, viewport_offset};
use crate::app::{AppState, ChallengeStatusFilter, LayoutTier, PaneFocus};
use crate::theme::TuiTheme;
use ctf_core::models::{
    Challenge, ContainerStatus, FlagState, RelroLevel, SolveState, TriageReport,
};
use ctf_core::sanitize::sanitize_terminal_text;
use ctf_core::theme::{BRANCH, DOT, FAIL, OK};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph, Wrap};
use unicode_width::UnicodeWidthStr;

fn format_challenge_row(
    ch: &Challenge,
    selected: bool,
    bot_active: bool,
    max_width: usize,
    theme: &TuiTheme,
) -> ListItem<'static> {
    let (status_glyph, status_style) = match ch.solve_state {
        SolveState::SolvedByMe => (OK, theme.success_style()),
        SolveState::SolvedByTeam => (OK, theme.accent_style()),
        SolveState::Unsolved => (DOT, theme.muted_style()),
    };

    let cat_badge = safe_text(&ch.canonical_category, 10);
    let pts_text = format!("{:>4}p", ch.points);

    let flags_tag = match ch.flag_state {
        FlagState::Hoarded => " [H]",
        FlagState::FoundUnverified => " [?]",
        FlagState::SubmittedWrong => " [!]",
        _ => "",
    };
    let cont_tag = match ch.container.as_ref().map(|c| c.status) {
        Some(ContainerStatus::Running) => " ●",
        Some(ContainerStatus::Starting) => " ◐",
        _ => "",
    };
    let bot_tag = if bot_active { " ⚡" } else { "" };

    let reserved = UnicodeWidthStr::width(status_glyph)
        .saturating_add(1)
        .saturating_add(UnicodeWidthStr::width(cat_badge.as_str()))
        .saturating_add(3)
        .saturating_add(1)
        .saturating_add(UnicodeWidthStr::width(pts_text.as_str()))
        .saturating_add(UnicodeWidthStr::width(flags_tag))
        .saturating_add(UnicodeWidthStr::width(cont_tag))
        .saturating_add(UnicodeWidthStr::width(bot_tag));
    if selected {
        let full = safe_text(
            &format!(
                "{status_glyph} [{cat_badge}] {} {pts_text}{flags_tag}{cont_tag}{bot_tag}",
                ch.name
            ),
            max_width,
        );
        return ListItem::new(Line::from(Span::styled(full, theme.selected_style())));
    }
    if max_width <= reserved {
        let compact = safe_text(
            &format!(
                "{status_glyph} [{cat_badge}] {} {pts_text}{flags_tag}{cont_tag}{bot_tag}",
                ch.name
            ),
            max_width,
        );
        return ListItem::new(Line::from(Span::styled(compact, theme.text_style())));
    }
    let name_budget = max_width.saturating_sub(reserved);
    let name_clean = safe_text(&ch.name, name_budget);

    let mut spans = vec![
        Span::styled(format!("{status_glyph} "), status_style),
        Span::styled(
            format!("[{cat_badge}] "),
            theme.category_badge_style(&ch.canonical_category),
        ),
        Span::styled(name_clean, theme.text_style()),
        Span::styled(format!(" {pts_text}"), theme.muted_style()),
    ];
    if !flags_tag.is_empty() {
        spans.push(Span::styled(flags_tag.to_owned(), theme.warning_style()));
    }
    if !cont_tag.is_empty() {
        spans.push(Span::styled(cont_tag.to_owned(), theme.success_style()));
    }
    if !bot_tag.is_empty() {
        spans.push(Span::styled(bot_tag.to_owned(), theme.accent_hi_style()));
    }
    ListItem::new(Line::from(spans))
}

fn triage_lines(triage: &TriageReport, theme: &TuiTheme) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    lines.push(Line::from(vec![
        Span::styled(format!("{BRANCH} "), theme.accent_style()),
        Span::styled(
            format!(
                "Triage ({} files, {} B)",
                triage.file_count, triage.total_bytes
            ),
            Style::default()
                .fg(theme.text)
                .add_modifier(Modifier::BOLD),
        ),
    ]));
    for bin in triage.binaries.iter().take(4) {
        lines.push(Line::from(vec![
            Span::styled(format!("  {DOT} "), theme.accent_style()),
            Span::styled(
                sanitize_terminal_text(&bin.path),
                Style::default().fg(theme.accent_hi),
            ),
            Span::styled(
                format!(
                    " ({:?} {}-bit {})",
                    bin.format,
                    bin.bits,
                    sanitize_terminal_text(&bin.arch)
                ),
                theme.muted_style(),
            ),
        ]));
        if let Some(m) = &bin.mitigations {
            let nx = match m.nx {
                Some(true) => ("NX:ON", theme.success_style()),
                Some(false) => ("NX:OFF", theme.error_style()),
                None => ("NX:?", theme.muted_style()),
            };
            let pie = match m.pie {
                Some(true) => ("PIE:ON", theme.success_style()),
                Some(false) => ("PIE:OFF", theme.warning_style()),
                None => ("PIE:?", theme.muted_style()),
            };
            let canary = match m.canary {
                Some(true) => ("CANARY:ON", theme.success_style()),
                Some(false) => ("CANARY:OFF", theme.error_style()),
                None => ("CANARY:?", theme.muted_style()),
            };
            let relro = match m.relro {
                RelroLevel::Full => ("RELRO:FULL", theme.success_style()),
                RelroLevel::Partial => ("RELRO:PART", theme.warning_style()),
                RelroLevel::None => ("RELRO:NONE", theme.error_style()),
                RelroLevel::Unknown => ("RELRO:?", theme.muted_style()),
            };
            lines.push(Line::from(vec![
                Span::raw(String::from("    ")),
                Span::styled(nx.0, nx.1),
                Span::raw(String::from("  ")),
                Span::styled(pie.0, pie.1),
                Span::raw(String::from("  ")),
                Span::styled(canary.0, canary.1),
                Span::raw(String::from("  ")),
                Span::styled(relro.0, relro.1),
            ]));
        }
    }
    if let Some(cont) = &triage.container
        && !cont.exposed_ports.is_empty()
    {
        let ports: Vec<String> = cont.exposed_ports.iter().map(u16::to_string).collect();
        lines.push(Line::from(vec![
            Span::styled(format!("  {DOT} Ports: "), theme.muted_style()),
            Span::styled(ports.join(", "), theme.accent_style()),
        ]));
    }
    if !triage.signals.is_empty() {
        let sigs: Vec<String> = triage
            .signals
            .iter()
            .take(8)
            .map(|s| sanitize_terminal_text(s))
            .collect();
        lines.push(Line::from(vec![
            Span::styled(format!("  {DOT} Signals: "), theme.muted_style()),
            Span::styled(sigs.join(" · "), theme.warning_style()),
        ]));
    }
    lines
}

fn render_challenge_detail(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &AppState,
    selected: Option<&Challenge>,
    theme: &TuiTheme,
) {
    if area.width < 4 || area.height < 3 {
        return;
    }
    let inner_w = area.width.saturating_sub(2);
    let inner_h = area.height.saturating_sub(2);

    let detail_focused = app.pane_focus == PaneFocus::Secondary;
    let detail_border = if detail_focused {
        theme.active_border_style()
    } else {
        theme.border_style()
    };

    let Some(ch) = selected else {
        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(detail_border)
            .style(theme.base_style())
            .title(Span::styled(String::from(" Detail "), theme.accent_style()));
        let inner = block.inner(area);
        frame.render_widget(block, area);
        if inner.width > 0 && inner.height > 0 {
            let empty = Paragraph::new(Line::from(Span::styled(
                String::from("No challenge selected"),
                theme.muted_style(),
            )));
            frame.render_widget(empty, inner);
        }
        return;
    };

    let mut lines: Vec<Line<'static>> = Vec::new();
    lines.push(Line::from(vec![Span::styled(
        safe_text(&ch.name, usize::from(inner_w)),
        theme.accent_hi_style(),
    )]));
    lines.push(Line::from(vec![
        Span::styled(
            sanitize_terminal_text(&ch.category),
            theme.category_badge_style(&ch.canonical_category),
        ),
        Span::styled(format!(" {DOT} {} pts", ch.points), theme.muted_style()),
        Span::styled(
            ch.solves_count
                .map(|s| format!(" {DOT} {s} solves"))
                .unwrap_or_default(),
            theme.muted_style(),
        ),
    ]));
    if let Some(conn) = &ch.connection_info
        && !conn.trim().is_empty()
    {
        lines.push(Line::from(vec![
            Span::styled(String::from("Target: "), theme.muted_style()),
            Span::styled(sanitize_terminal_text(conn), theme.accent_style()),
        ]));
    }
    if let Some(cont) = &ch.container {
        let rem = cont
            .remaining_secs
            .map(|s| format!(" ({s}s left)"))
            .unwrap_or_default();
        lines.push(Line::from(vec![
            Span::styled(String::from("Container: "), theme.muted_style()),
            Span::styled(format!("{:?}{rem}", cont.status), theme.warning_style()),
        ]));
    }
    if let Some(ver) = app.verification_by_id.get(ch.id.as_str()) {
        let (glyph, label, style) = if ver.verified {
            (OK, "verified", theme.success_style())
        } else {
            (FAIL, "unverified", theme.error_style())
        };
        let mark = |ok: bool| if ok { OK } else { FAIL };
        let hash_s = if ver.script_blake3_short.is_empty() {
            String::new()
        } else {
            format!(" #{}", ver.script_blake3_short)
        };
        lines.push(Line::from(vec![
            Span::styled(String::from("Receipt: "), theme.muted_style()),
            Span::styled(format!("{glyph} {label} "), style),
            Span::styled(
                safe_text(
                    &format!(
                        "[canary:{} ast:{} off:{}]{hash_s}",
                        mark(ver.canary_passed),
                        mark(ver.ast_clean),
                        mark(ver.offline_passed),
                    ),
                    usize::from(inner_w).saturating_sub(22),
                ),
                theme.muted_style(),
            ),
        ]));
    }
    lines.push(Line::default());

    if !ch.description.trim().is_empty() && inner_w > 0 {
        let md_lines = app.markdown_cache.borrow_mut().get_or_render(
            ch.id.as_str(),
            &ch.description,
            app.active_palette_idx,
            inner_w,
            app.snapshot_revision,
            theme,
        );
        lines.extend(md_lines.iter().cloned());
    }

    if let Some(triage) = app.triage_by_id.get(ch.id.as_str()) {
        lines.push(Line::default());
        lines.extend(triage_lines(triage, theme));
    }

    if let Some(worker) = app.solver_worker_for(ch.id.as_str())
        && let Some(handoff_md) = worker
            .handoff_report_md
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        && inner_w > 0
    {
        lines.push(Line::default());
        lines.push(Line::from(vec![
            Span::styled(format!("{BRANCH} "), theme.warning_style()),
            Span::styled(
                String::from("Analyst Handoff Report"),
                Style::default()
                    .fg(theme.warning)
                    .add_modifier(Modifier::BOLD),
            ),
        ]));
        let cache_key = format!("handoff:{}", ch.id.as_str());
        let md_lines = app.markdown_cache.borrow_mut().get_or_render(
            &cache_key,
            handoff_md,
            app.active_palette_idx,
            inner_w,
            app.snapshot_revision,
            theme,
        );
        lines.extend(md_lines.iter().cloned());
    }

    if !ch.files.is_empty() {
        lines.push(Line::default());
        lines.push(Line::from(Span::styled(
            String::from("Attachments:"),
            theme.accent_style(),
        )));
        for f in &ch.files {
            let sz = f
                .size_bytes
                .map(|b| format!(" ({b} B)"))
                .unwrap_or_default();
            lines.push(Line::from(vec![
                Span::styled(format!("  {DOT} "), theme.accent_style()),
                Span::styled(sanitize_terminal_text(&f.name), theme.text_style()),
                Span::styled(sz, theme.muted_style()),
            ]));
        }
    }

    let total_lines = lines.len();
    let vis_h = usize::from(inner_h.max(1));
    let title = if total_lines > vis_h {
        let scroll_u = usize::from(app.detail_scroll);
        let max_scroll = total_lines.saturating_sub(vis_h).max(1);
        let pct = scroll_u
            .saturating_mul(100)
            .checked_div(max_scroll)
            .unwrap_or(0)
            .min(100);
        if scroll_u == 0 {
            String::from(" Detail [↓] ")
        } else {
            format!(" Detail [{pct}%] ")
        }
    } else {
        String::from(" Detail ")
    };

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(detail_border)
        .style(theme.base_style())
        .title(Span::styled(title, theme.accent_style()));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let detail = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .scroll((app.detail_scroll, 0));
    frame.render_widget(detail, inner);
}

pub(super) fn render_challenges_tab(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &AppState,
    theme: &TuiTheme,
    solve_summary: (usize, usize, usize, usize),
) {
    if area.width < 4 || area.height < 2 {
        return;
    }
    let tier = LayoutTier::from_width(frame.area().width);
    let (solved, total, hoarded, containers) = solve_summary;
    let pct = u8::try_from(
        solved
            .saturating_mul(100)
            .checked_div(total)
            .unwrap_or(0),
    )
    .unwrap_or(100);

    let (summary_area, body_area) = if area.height >= 5 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(2)])
            .split(area);
        (
            chunks.first().copied().unwrap_or(Rect::ZERO),
            chunks.get(1).copied().unwrap_or(Rect::ZERO),
        )
    } else {
        (Rect::ZERO, area)
    };

    if summary_area.height > 0 && summary_area.width > 12 {
        let meter_w = usize::from(summary_area.width).saturating_sub(30).min(24);
        let mut s = vec![Span::styled(String::from(" Solve "), theme.muted_style())];
        s.extend(gradient_meter_spans(pct, meter_w, &theme.solve_ramp, theme));
        s.push(Span::styled(
            format!(" {pct:>3}% ({solved}/{total})"),
            theme.text_style(),
        ));
        if usize::from(summary_area.width) >= 64 {
            s.push(Span::styled(
                format!(" {DOT} Hoard:{hoarded} {DOT} Inst:{containers}"),
                theme.muted_style(),
            ));
        }
        if let Some(cat) = &app.filter_category {
            s.push(Span::styled(
                format!(" [cat:{cat}]"),
                theme.category_badge_style(cat),
            ));
        }
        match app.filter_status {
            ChallengeStatusFilter::Solved => {
                s.push(Span::styled(
                    String::from(" [SOLVED]"),
                    theme.success_style(),
                ));
            }
            ChallengeStatusFilter::Hoarded => {
                s.push(Span::styled(
                    String::from(" [HOARDED]"),
                    theme.accent_hi_style(),
                ));
            }
            ChallengeStatusFilter::Unsolved => {
                s.push(Span::styled(
                    String::from(" [UNSOLVED]"),
                    theme.warning_style(),
                ));
            }
            ChallengeStatusFilter::All if app.filter_unsolved_only => {
                s.push(Span::styled(
                    String::from(" [UNSOLVED]"),
                    theme.warning_style(),
                ));
            }
            ChallengeStatusFilter::All => {}
        }
        frame.render_widget(
            Paragraph::new(Line::from(s)).style(theme.base_style()),
            summary_area,
        );
    }

    app.with_filtered_challenge_indices(|indices| {
        let selected_challenge = indices
            .get(app.selected_challenge_idx)
            .copied()
            .and_then(|real_idx| app.challenges.get(real_idx));

        let render_list = |f: &mut Frame<'_>, rect: Rect| {
            if rect.width < 4 || rect.height < 2 {
                return;
            }
            let title = if app.filter_query.is_empty() {
                format!(" Challenges ({}) ", indices.len())
            } else {
                format!(
                    " Challenges ({}) /{} ",
                    indices.len(),
                    safe_text(&app.filter_query, 12)
                )
            };
            let list_border = if app.pane_focus == PaneFocus::Primary {
                theme.active_border_style()
            } else {
                theme.border_style()
            };
            let block = Block::default()
                .borders(Borders::ALL)
                .border_style(list_border)
                .style(theme.base_style())
                .title(Span::styled(title, theme.accent_style()));
            let inner = block.inner(rect);
            f.render_widget(block, rect);
            if inner.width == 0 || inner.height == 0 {
                return;
            }
            let visible_h = usize::from(inner.height);
            let offset = viewport_offset(app.selected_challenge_idx, visible_h);
            let items: Vec<ListItem<'static>> = indices
                .iter()
                .enumerate()
                .skip(offset)
                .take(visible_h)
                .filter_map(|(pos, &real_idx)| {
                    let ch = app.challenges.get(real_idx)?;
                    Some(format_challenge_row(
                        ch,
                        pos == app.selected_challenge_idx,
                        app.has_active_bot_for(ch.id.as_str()),
                        usize::from(inner.width),
                        theme,
                    ))
                })
                .collect();
            f.render_widget(List::new(items).style(theme.base_style()), inner);
        };

        match tier {
            LayoutTier::Micro => {
                render_list(frame, body_area);
            }
            LayoutTier::Compact => {
                let chunks = Layout::default()
                    .direction(Direction::Vertical)
                    .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
                    .split(body_area);
                render_list(frame, chunks.first().copied().unwrap_or(Rect::ZERO));
                render_challenge_detail(
                    frame,
                    chunks.get(1).copied().unwrap_or(Rect::ZERO),
                    app,
                    selected_challenge,
                    theme,
                );
            }
            LayoutTier::Standard => {
                let chunks = Layout::default()
                    .direction(Direction::Horizontal)
                    .constraints([Constraint::Percentage(42), Constraint::Percentage(58)])
                    .split(body_area);
                render_list(frame, chunks.first().copied().unwrap_or(Rect::ZERO));
                render_challenge_detail(
                    frame,
                    chunks.get(1).copied().unwrap_or(Rect::ZERO),
                    app,
                    selected_challenge,
                    theme,
                );
            }
            LayoutTier::Ultrawide => {
                let chunks = Layout::default()
                    .direction(Direction::Horizontal)
                    .constraints([
                        Constraint::Percentage(28),
                        Constraint::Percentage(44),
                        Constraint::Percentage(28),
                    ])
                    .split(body_area);
                render_list(frame, chunks.first().copied().unwrap_or(Rect::ZERO));
                render_challenge_detail(
                    frame,
                    chunks.get(1).copied().unwrap_or(Rect::ZERO),
                    app,
                    selected_challenge,
                    theme,
                );
                render_log_tail_pane(
                    frame,
                    chunks.get(2).copied().unwrap_or(Rect::ZERO),
                    app,
                    theme,
                );
            }
        }
    });
}
