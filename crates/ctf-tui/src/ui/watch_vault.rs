use super::chrome::{gradient_meter_spans, safe_text, viewport_offset};
use crate::app::{AppState, EventSeverity, LayoutTier, PaneFocus, VaultEntry};
use crate::theme::TuiTheme;
use ctf_core::models::{ContainerStatus, FlagState, SolveState};
use ctf_core::sanitize::sanitize_terminal_text;
use ctf_core::theme::{BRANCH, DOT, FAIL, OK, WARN};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::Modifier;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph, Wrap};

pub(super) fn render_watch_tab(frame: &mut Frame<'_>, area: Rect, app: &AppState, theme: &TuiTheme) {
    if area.width < 4 || area.height < 3 {
        return;
    }
    let tier = LayoutTier::from_width(frame.area().width);
    let (feed_area, side_area) = match tier {
        LayoutTier::Standard | LayoutTier::Ultrawide => {
            let cols = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Percentage(65), Constraint::Percentage(35)])
                .split(area);
            (
                cols.first().copied().unwrap_or(Rect::ZERO),
                cols.get(1).copied(),
            )
        }
        LayoutTier::Micro | LayoutTier::Compact => (area, None),
    };

    let filtered_indices = app.filtered_watch_indices();
    let feed_title = if app.watch_filter_query.trim().is_empty() {
        format!(" Watch Feed ({}) ", filtered_indices.len())
    } else {
        format!(
            " Watch Feed ({}) /{} ",
            filtered_indices.len(),
            safe_text(&app.watch_filter_query, 14)
        )
    };
    let feed_border = if app.pane_focus == PaneFocus::Primary {
        theme.active_border_style()
    } else {
        theme.border_style()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(feed_border)
        .style(theme.base_style())
        .title(Span::styled(feed_title, theme.accent_style()));
    let inner = block.inner(feed_area);
    frame.render_widget(block, feed_area);
    if inner.width > 0 && inner.height > 0 {
        if app.watch_events.is_empty() {
            let empty_lines = vec![
                Line::from(Span::styled(
                    String::from("No watch events or notices cached yet."),
                    theme.muted_style(),
                )),
                Line::from(Span::styled(
                    String::from("Run `ctf watch` in this workspace, then press [r] to reload."),
                    theme.accent_style(),
                )),
            ];
            frame.render_widget(Paragraph::new(empty_lines).wrap(Wrap { trim: false }), inner);
        } else if filtered_indices.is_empty() {
            let empty_lines = vec![Line::from(Span::styled(
                format!(
                    "No watch events match \"/{}\" — press [Esc] to clear.",
                    safe_text(&app.watch_filter_query, 24)
                ),
                theme.muted_style(),
            ))];
            frame.render_widget(Paragraph::new(empty_lines).wrap(Wrap { trim: false }), inner);
        } else {
            let visible_h = usize::from(inner.height);
            let offset = viewport_offset(app.selected_watch_idx, visible_h);
            let items: Vec<ListItem<'static>> = filtered_indices
                .iter()
                .enumerate()
                .skip(offset)
                .take(visible_h)
                .filter_map(|(pos, &real_idx)| {
                    let ev = app.watch_events.get(real_idx)?;
                    let (glyph, style) = match ev.severity {
                        EventSeverity::Success => (OK, theme.success_style()),
                        EventSeverity::Warning => (WARN, theme.warning_style()),
                        EventSeverity::Error => (FAIL, theme.error_style()),
                        EventSeverity::FirstBlood => (OK, theme.firstblood_style()),
                        EventSeverity::Info => (DOT, theme.accent_style()),
                    };
                    let line = safe_text(
                        &format!(
                            "{glyph} {} [{}] {} {BRANCH} {}",
                            ev.timestamp, ev.kind, ev.challenge_name, ev.detail
                        ),
                        usize::from(inner.width),
                    );
                    let final_style = if pos == app.selected_watch_idx {
                        theme.selected_style()
                    } else {
                        style
                    };
                    Some(ListItem::new(Line::from(Span::styled(line, final_style))))
                })
                .collect();
            frame.render_widget(List::new(items), inner);
        }
    }

    if let Some(side) = side_area
        && side.width >= 8
        && side.height >= 6
    {
        let side_rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(45), Constraint::Percentage(55)])
            .split(side);
        let cont_rect = side_rows.first().copied().unwrap_or(Rect::ZERO);
        let notice_rect = side_rows.get(1).copied().unwrap_or(Rect::ZERO);

        let cont_block = Block::default()
            .borders(Borders::ALL)
            .border_style(theme.border_style())
            .style(theme.base_style())
            .title(Span::styled(
                String::from(" Live Containers "),
                theme.accent_style(),
            ));
        let cont_inner = cont_block.inner(cont_rect);
        frame.render_widget(cont_block, cont_rect);
        if cont_inner.width > 0 && cont_inner.height > 0 {
            let mut clines = Vec::new();
            for ch in &app.challenges {
                if let Some(cont) = &ch.container
                    && matches!(
                        cont.status,
                        ContainerStatus::Running | ContainerStatus::Starting
                    )
                {
                    let rem = cont.remaining_secs.unwrap_or(0).max(0);
                    let pct = u8::try_from((rem.min(1800) * 100) / 1800).unwrap_or(100);
                    let mut sp = vec![Span::styled(
                        format!("● {} ", safe_text(&ch.name, 14)),
                        theme.text_style(),
                    )];
                    sp.extend(gradient_meter_spans(pct, 6, &theme.risk_ramp, theme));
                    sp.push(Span::styled(format!(" {rem}s"), theme.warning_style()));
                    clines.push(Line::from(sp));
                }
            }
            if clines.is_empty() {
                clines.push(Line::from(Span::styled(
                    String::from("No active containers"),
                    theme.muted_style(),
                )));
            }
            frame.render_widget(Paragraph::new(clines), cont_inner);
        }

        let lines = if let Some(ev) = app.selected_watch_event() {
            vec![
                Line::from(Span::styled(
                    sanitize_terminal_text(&ev.challenge_name),
                    theme.accent_hi_style(),
                )),
                Line::from(Span::styled(
                    format!("{} · {}", ev.timestamp, ev.kind),
                    theme.muted_style(),
                )),
                Line::default(),
                Line::from(Span::styled(
                    sanitize_terminal_text(&ev.detail),
                    theme.text_style(),
                )),
            ]
        } else {
            vec![Line::from(Span::styled(
                String::from("No notice selected"),
                theme.muted_style(),
            ))]
        };
        let notice_title = if app.watch_detail_scroll > 0 {
            format!(" Notice Detail [+{}↓] ", app.watch_detail_scroll)
        } else {
            String::from(" Notice Detail ")
        };
        let notice_border = if app.pane_focus == PaneFocus::Secondary {
            theme.active_border_style()
        } else {
            theme.border_style()
        };
        let notice_block = Block::default()
            .borders(Borders::ALL)
            .border_style(notice_border)
            .style(theme.base_style())
            .title(Span::styled(notice_title, theme.accent_style()));
        let notice_inner = notice_block.inner(notice_rect);
        frame.render_widget(notice_block, notice_rect);
        if notice_inner.width > 0 && notice_inner.height > 0 {
            frame.render_widget(
                Paragraph::new(lines)
                    .wrap(Wrap { trim: false })
                    .scroll((app.watch_detail_scroll, 0)),
                notice_inner,
            );
        }
    }
}

fn render_vault_list_pane(frame: &mut Frame<'_>, area: Rect, app: &AppState, theme: &TuiTheme) {
    if area.width < 4 || area.height < 3 {
        return;
    }
    let list_border = if app.pane_focus == PaneFocus::Primary {
        theme.active_border_style()
    } else {
        theme.border_style()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(list_border)
        .style(theme.base_style())
        .title(Span::styled(
            format!(
                " Hoarded Flag Vault ({}) [v/Enter: flag] ",
                app.vault_entries.len()
            ),
            theme.accent_style(),
        ));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    if app.vault_entries.is_empty() {
        let empty = vec![
            Line::from(Span::styled(
                String::from("No hoarded flags in vault yet."),
                theme.muted_style(),
            )),
            Line::from(Span::styled(
                String::from("Run `ctf hoard <id> <flag>` or solve a challenge, then press [r] to reload."),
                theme.accent_style(),
            )),
        ];
        frame.render_widget(Paragraph::new(empty).wrap(Wrap { trim: false }), inner);
        return;
    }

    let rem_secs = app.vault_remaining_secs(app.now);
    let (timer_area, list_area) = if let Some(secs) = rem_secs
        && inner.height >= 4
    {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(inner);
        (
            Some((secs, chunks.first().copied().unwrap_or(Rect::ZERO))),
            chunks.get(1).copied().unwrap_or(Rect::ZERO),
        )
    } else {
        (None, inner)
    };

    if let Some((secs, bar_rect)) = timer_area {
        let pct = u8::try_from(secs.saturating_mul(10).min(100)).unwrap_or(100);
        let mut bar = vec![Span::styled(
            format!(" {WARN} Flag reveal timer ({secs}s): "),
            theme.warning_style(),
        )];
        bar.extend(gradient_meter_spans(pct, 16, &theme.risk_ramp, theme));
        frame.render_widget(Paragraph::new(Line::from(bar)), bar_rect);
    }

    let visible_h = usize::from(list_area.height);
    let offset = viewport_offset(app.selected_vault_idx, visible_h);
    let width = usize::from(list_area.width);
    let items: Vec<ListItem<'static>> = app
        .vault_entries
        .iter()
        .enumerate()
        .skip(offset)
        .take(visible_h)
        .map(|(i, entry)| {
            let is_revealed = app.is_vault_flag_revealed(&entry.challenge_id);
            let displayed = if is_revealed {
                let raw = entry
                    .raw_flag
                    .as_ref()
                    .map(|s| sanitize_terminal_text(s.expose_secret()))
                    .unwrap_or_else(|| entry.masked_preview.clone());
                if let Some(secs) = rem_secs {
                    format!("{raw} [AUTO-MASK {secs}s]")
                } else {
                    format!("{raw} [REVEALED]")
                }
            } else {
                entry.masked_preview.clone()
            };
            let ts_part = if width >= 54 && !entry.updated_at.is_empty() {
                format!(" ({})", entry.updated_at)
            } else {
                String::new()
            };
            let text = safe_text(
                &format!(
                    "{DOT} [{}] {} {BRANCH} {}{ts_part}",
                    entry.category, entry.challenge_name, displayed
                ),
                width,
            );
            let style = if i == app.selected_vault_idx {
                theme.selected_style()
            } else if is_revealed {
                theme.warning_style()
            } else {
                theme.text_style()
            };
            ListItem::new(Line::from(Span::styled(text, style)))
        })
        .collect();
    frame.render_widget(List::new(items), list_area);
}

fn vault_submission_status<'a>(
    app: &'a AppState,
    entry: &'a VaultEntry,
    theme: &TuiTheme,
) -> (String, ratatui::style::Style) {
    let chal = app
        .challenges
        .iter()
        .find(|c| c.id.as_str() == entry.challenge_id);
    if let Some(verdict) = entry.verdict.as_deref().filter(|s| !s.trim().is_empty()) {
        let low = verdict.to_ascii_lowercase();
        let style = if matches!(low.as_str(), "correct" | "already_solved") {
            theme.success_style()
        } else if matches!(low.as_str(), "incorrect" | "cheat_detected") {
            theme.error_style()
        } else {
            theme.warning_style()
        };
        return (format!("verdict:{verdict}"), style);
    }
    if let Some(ch) = chal {
        match (ch.solve_state, ch.flag_state) {
            (SolveState::SolvedByMe, _) => (String::from("Solved (me)"), theme.success_style()),
            (SolveState::SolvedByTeam, _) => {
                (String::from("Solved (team)"), theme.accent_style())
            }
            (_, FlagState::SubmittedCorrect) => {
                (String::from("Submitted correct"), theme.success_style())
            }
            (_, FlagState::SubmittedWrong) => {
                (String::from("Submitted wrong"), theme.error_style())
            }
            (_, FlagState::Hoarded) => (
                String::from("Hoarded (pending submit)"),
                theme.warning_style(),
            ),
            _ => (String::from("Hoarded"), theme.muted_style()),
        }
    } else {
        (String::from("Hoarded"), theme.warning_style())
    }
}

fn render_vault_detail_pane(frame: &mut Frame<'_>, area: Rect, app: &AppState, theme: &TuiTheme) {
    if area.width < 4 || area.height < 3 {
        return;
    }
    let detail_border = if app.pane_focus == PaneFocus::Secondary {
        theme.active_border_style()
    } else {
        theme.border_style()
    };
    let title = if app.vault_detail_scroll > 0 {
        format!(" Flag Detail [+{}↓] ", app.vault_detail_scroll)
    } else {
        String::from(" Flag Detail ")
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

    let Some(entry) = app.vault_entries.get(app.selected_vault_idx) else {
        let empty = vec![
            Line::from(Span::styled(
                String::from("No vault flag selected."),
                theme.muted_style(),
            )),
            Line::from(Span::styled(
                String::from("Use [j/k] to select a hoarded flag or press [r] to reload."),
                theme.muted_style(),
            )),
        ];
        frame.render_widget(Paragraph::new(empty).wrap(Wrap { trim: false }), inner);
        return;
    };

    let mut lines: Vec<Line<'static>> = Vec::new();
    lines.push(Line::from(vec![
        Span::styled(
            sanitize_terminal_text(&entry.challenge_name),
            theme.accent_hi_style(),
        ),
        Span::styled(
            format!("  [id:{}]", sanitize_terminal_text(&entry.challenge_id)),
            theme.muted_style(),
        ),
    ]));

    let (status_label, status_style) = vault_submission_status(app, entry, theme);
    let mut meta_spans = vec![
        Span::styled(
            format!("[{}]", sanitize_terminal_text(&entry.category)),
            theme.category_badge_style(&entry.category),
        ),
        Span::styled(format!(" {DOT} "), theme.faint_style()),
        Span::styled(status_label, status_style),
    ];
    if !entry.updated_at.is_empty() {
        meta_spans.push(Span::styled(
            format!(" {DOT} Hoarded: {}", sanitize_terminal_text(&entry.updated_at)),
            theme.muted_style(),
        ));
    }
    lines.push(Line::from(meta_spans));
    lines.push(Line::default());

    let is_revealed = app.is_vault_flag_revealed(&entry.challenge_id);
    let rem_secs = app.vault_remaining_secs(app.now);
    if is_revealed {
        let reveal_badge = if let Some(secs) = rem_secs {
            format!("[REVEALED · AUTO-MASK {secs}s]")
        } else {
            String::from("[REVEALED · v/Esc to mask]")
        };
        lines.push(Line::from(vec![
            Span::styled(String::from("Flag:    "), theme.muted_style()),
            Span::styled(reveal_badge, theme.warning_style()),
        ]));
        let raw_text = entry
            .raw_flag
            .as_ref()
            .map(|s| sanitize_terminal_text(s.expose_secret()))
            .unwrap_or_else(|| sanitize_terminal_text(&entry.masked_preview));
        lines.push(Line::from(Span::styled(
            format!("  {raw_text}"),
            theme.warning_style().add_modifier(Modifier::BOLD),
        )));
    } else {
        lines.push(Line::from(vec![
            Span::styled(String::from("Flag:    "), theme.muted_style()),
            Span::styled(
                String::from("[MASKED · v/Space/Enter to reveal]"),
                theme.accent_style(),
            ),
        ]));
        lines.push(Line::from(Span::styled(
            format!("  {}", sanitize_terminal_text(&entry.masked_preview)),
            theme.text_style(),
        )));
    }

    lines.push(Line::default());

    match app.resolve_challenge_solve_script(&entry.challenge_id) {
        Some(solve_path) => {
            let exists = std::fs::symlink_metadata(&solve_path)
                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file());
            let (tag, tag_style) = if exists {
                (" [exists]", theme.success_style())
            } else {
                (" [missing]", theme.warning_style())
            };
            lines.push(Line::from(vec![
                Span::styled(String::from("Solver:  "), theme.muted_style()),
                Span::styled(
                    sanitize_terminal_text(&solve_path.to_string_lossy()),
                    theme.text_style(),
                ),
                Span::styled(tag, tag_style),
            ]));
        }
        None => {
            lines.push(Line::from(vec![
                Span::styled(String::from("Solver:  "), theme.muted_style()),
                Span::styled(
                    String::from("No local challenge dir recorded"),
                    theme.muted_style(),
                ),
                Span::styled(String::from(" [missing]"), theme.warning_style()),
            ]));
        }
    }

    let db_path = app.workspace_path.join(".ctf").join("workspace.db");
    let hoard_dir = app.workspace_path.join(".ctf").join("hoard");
    let storage_text = if hoard_dir.exists() {
        format!(
            "{}  (hoard: {})",
            sanitize_terminal_text(&db_path.to_string_lossy()),
            sanitize_terminal_text(&hoard_dir.to_string_lossy())
        )
    } else {
        format!(
            "{} (hoarded_flags)",
            sanitize_terminal_text(&db_path.to_string_lossy())
        )
    };
    lines.push(Line::from(vec![
        Span::styled(String::from("Vault:   "), theme.muted_style()),
        Span::styled(storage_text, theme.muted_style()),
    ]));

    if let Some(ver) = app.verification_by_id.get(&entry.challenge_id) {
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
                format!(
                    "[canary:{} ast:{} off:{}]{hash_s}",
                    mark(ver.canary_passed),
                    mark(ver.ast_clean),
                    mark(ver.offline_passed),
                ),
                theme.muted_style(),
            ),
        ]));
        if let Some(detail) = ver.detail.as_deref().filter(|s| !s.trim().is_empty()) {
            lines.push(Line::from(vec![
                Span::styled(String::from("         "), theme.muted_style()),
                Span::styled(sanitize_terminal_text(detail), theme.muted_style()),
            ]));
        }
    }

    if let Some(digest) = entry.flag_digest.as_deref().filter(|s| !s.trim().is_empty()) {
        let short: String = digest.chars().take(16).collect();
        lines.push(Line::from(vec![
            Span::styled(String::from("Digest:  "), theme.muted_style()),
            Span::styled(format!("blake3:{short}"), theme.muted_style()),
        ]));
    }

    lines.push(Line::default());
    lines.push(Line::from(vec![
        Span::styled(String::from("[v/Enter]"), theme.accent_style()),
        Span::styled(String::from(" toggle full flag  "), theme.muted_style()),
        Span::styled(String::from("[y/c]"), theme.accent_style()),
        Span::styled(String::from(" copy flag  "), theme.muted_style()),
        Span::styled(String::from("[p]"), theme.accent_style()),
        Span::styled(String::from(" copy solve.py  "), theme.muted_style()),
        Span::styled(String::from("[o]"), theme.accent_style()),
        Span::styled(String::from(" open $EDITOR  "), theme.muted_style()),
        Span::styled(String::from("[r]"), theme.accent_style()),
        Span::styled(String::from(" reload"), theme.muted_style()),
    ]));

    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .scroll((app.vault_detail_scroll, 0)),
        inner,
    );
}

pub(super) fn render_vault_tab(frame: &mut Frame<'_>, area: Rect, app: &AppState, theme: &TuiTheme) {
    if area.width < 4 || area.height < 3 {
        return;
    }
    if area.width >= 80 {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(42), Constraint::Percentage(58)])
            .split(area);
        render_vault_list_pane(frame, cols.first().copied().unwrap_or(Rect::ZERO), app, theme);
        render_vault_detail_pane(frame, cols.get(1).copied().unwrap_or(Rect::ZERO), app, theme);
    } else if area.width >= 60 && area.height >= 10 {
        let rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(45), Constraint::Percentage(55)])
            .split(area);
        render_vault_list_pane(frame, rows.first().copied().unwrap_or(Rect::ZERO), app, theme);
        render_vault_detail_pane(frame, rows.get(1).copied().unwrap_or(Rect::ZERO), app, theme);
    } else if app.pane_focus == PaneFocus::Secondary {
        render_vault_detail_pane(frame, area, app, theme);
    } else {
        render_vault_list_pane(frame, area, app, theme);
    }
}
