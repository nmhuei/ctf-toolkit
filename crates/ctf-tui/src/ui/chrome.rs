use crate::app::input::format_text_with_cursor;
use crate::app::{AppState, PaneFocus, Tab};
use crate::theme::TuiTheme;
use ctf_core::sanitize::{sanitize_terminal_text, truncate_cells};
use ctf_core::theme::{
    CROSS, DOT, FULL_LOGO, METER_EMPTY, METER_FILL, OK, RAIL_GLYPH, SPINNER,
};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

pub(super) fn safe_text(raw: &str, max_cells: usize) -> String {
    truncate_cells(&sanitize_terminal_text(raw), max_cells)
}

pub(super) fn wrap_text_cells(raw: &str, max_width: usize) -> Vec<String> {
    let clean = sanitize_terminal_text(raw);
    if max_width == 0 {
        return vec![String::new()];
    }
    if clean.is_empty() || UnicodeWidthStr::width(clean.as_str()) <= max_width {
        return vec![clean];
    }
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut cur_w = 0usize;
    for g in clean.graphemes(true) {
        let gw = UnicodeWidthStr::width(g);
        if cur_w > 0 && cur_w.saturating_add(gw) > max_width {
            out.push(cur);
            cur = String::new();
            cur_w = 0;
        }
        cur.push_str(g);
        cur_w = cur_w.saturating_add(gw);
        if cur_w >= max_width {
            out.push(cur);
            cur = String::new();
            cur_w = 0;
        }
    }
    if !cur.is_empty() || out.is_empty() {
        out.push(cur);
    }
    out
}

pub(super) fn viewport_offset(selected: usize, visible_rows: usize) -> usize {
    if visible_rows == 0 || selected < visible_rows {
        0
    } else {
        selected.saturating_add(1).saturating_sub(visible_rows)
    }
}

pub(super) fn pad_cells_right(raw: &str, width: usize) -> String {
    let truncated = safe_text(raw, width);
    let used = UnicodeWidthStr::width(truncated.as_str());
    let pad = width.saturating_sub(used);
    if pad == 0 {
        truncated
    } else {
        format!("{truncated}{}", " ".repeat(pad))
    }
}

pub(super) fn format_duration_ms(ms: u64) -> String {
    if ms < 1_000 {
        format!("{ms}ms")
    } else if ms < 60_000 {
        format!("{:.1}s", (ms as f64) / 1000.0)
    } else if ms < 3_600_000 {
        let secs = ms / 1000;
        format!("{}m{:02}s", secs / 60, secs % 60)
    } else {
        let secs = ms / 1000;
        format!("{}h{:02}m", secs / 3600, (secs % 3600) / 60)
    }
}

pub(super) fn format_tokens(tokens: u64) -> String {
    if tokens < 1_000 {
        format!("{tokens}")
    } else if tokens < 1_000_000 {
        format!("{:.1}k", (tokens as f64) / 1_000.0)
    } else {
        format!("{:.2}M", (tokens as f64) / 1_000_000.0)
    }
}

pub(super) fn short_model_slug(raw: &str) -> String {
    let clean = sanitize_terminal_text(raw);
    let trimmed = clean.trim().strip_prefix("bot:").unwrap_or(clean.trim());
    let base = if let Some(oc_rest) = trimmed.strip_prefix("opencode/") {
        format!("oc/{oc_rest}")
    } else {
        trimmed
            .strip_prefix("gemini-4-")
            .or_else(|| trimmed.strip_prefix("claude-"))
            .unwrap_or(trimmed)
            .to_owned()
    };
    base.replace("-free", "")
        .replace("-medium", "-med")
        .replace("hydrogen-", "h-")
        .replace("neon-", "n-")
}

pub(super) fn operation_rail_spans(theme: &TuiTheme, cells_per_stage: usize) -> Vec<Span<'static>> {
    let Some(idx) = cells_per_stage.checked_sub(1).filter(|&i| i < 3) else {
        return Vec::new();
    };
    let Some(stages) = theme.rail_colors.get(idx) else {
        return Vec::new();
    };
    let mut spans =
        Vec::with_capacity(stages.len().saturating_mul(cells_per_stage.saturating_add(1)));
    let total_stages = stages.len();
    for (stage_idx, stage_colors) in stages.iter().enumerate() {
        for &color in stage_colors {
            spans.push(Span::styled(
                String::from(RAIL_GLYPH),
                Style::default().fg(color).add_modifier(Modifier::BOLD),
            ));
        }
        if stage_idx.saturating_add(1) < total_stages {
            spans.push(Span::raw(String::from(" ")));
        }
    }
    spans
}

pub(super) fn gradient_meter_spans(
    pct: u8,
    width: usize,
    ramp: &[Color],
    theme: &TuiTheme,
) -> Vec<Span<'static>> {
    if width == 0 {
        return Vec::new();
    }
    let clamped = pct.min(100);
    let mut filled = (width.saturating_mul(usize::from(clamped))) / 100;
    if clamped > 0 && filled == 0 {
        filled = 1;
    }
    let mut spans = Vec::with_capacity(width);
    for i in 0..width {
        if i < filled {
            let cell_pct = u8::try_from(
                i.saturating_add(1)
                    .saturating_mul(100)
                    .checked_div(width)
                    .unwrap_or(100),
            )
            .unwrap_or(100);
            spans.push(Span::styled(
                String::from(METER_FILL),
                Style::default().fg(TuiTheme::ramp_color(ramp, cell_pct)),
            ));
        } else {
            spans.push(Span::styled(String::from(METER_EMPTY), theme.faint_style()));
        }
    }
    spans
}

pub(super) fn gradient_logo_lines(theme: &TuiTheme) -> Vec<Line<'static>> {
    let mut lines = Vec::with_capacity(FULL_LOGO.len());
    let grad = &theme.logo_gradient;
    let fallback_color = theme.accent;
    for raw_line in FULL_LOGO {
        let mut spans = Vec::new();
        for (pos, ch) in raw_line.chars().enumerate() {
            if ch.is_whitespace() {
                spans.push(Span::raw(ch.to_string()));
            } else {
                let color = grad
                    .get(pos.min(grad.len().saturating_sub(1)))
                    .copied()
                    .unwrap_or(fallback_color);
                spans.push(Span::styled(
                    ch.to_string(),
                    Style::default().fg(color).add_modifier(Modifier::BOLD),
                ));
            }
        }
        lines.push(Line::from(spans));
    }
    lines
}

pub(super) fn render_header(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &AppState,
    theme: &TuiTheme,
    solve_summary: (usize, usize, usize, usize),
) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let cols = usize::from(area.width);
    let (solved, total, _, _) = solve_summary;

    let mut left_spans = vec![
        Span::styled(theme.brand_name.clone(), theme.accent_style()),
        Span::styled(String::from(" // "), theme.faint_style()),
        Span::styled(
            String::from("cockpit"),
            Style::default()
                .fg(theme.text)
                .add_modifier(Modifier::BOLD),
        ),
    ];

    if cols >= 44 && !app.workspace_name.is_empty() {
        left_spans.push(Span::styled(format!(" {DOT} "), theme.faint_style()));
        left_spans.push(Span::styled(
            safe_text(&app.workspace_name, cols / 4),
            theme.muted_style(),
        ));
    }

    let rail_cells = if cols < 54 {
        0
    } else if cols < 92 {
        1
    } else if cols < 140 {
        2
    } else {
        3
    };
    let rail = operation_rail_spans(theme, rail_cells);

    let mut right_spans = Vec::new();
    if app.has_active_animation() {
        let sp = SPINNER
            .get(app.spinner_frame % SPINNER.len())
            .copied()
            .unwrap_or("⠋");
        right_spans.push(Span::styled(format!("{sp} "), theme.accent_style()));
    }
    if cols >= 74 && app.bot_summary.active_pairs > 0 {
        right_spans.push(Span::styled(
            format!("⚡{}P ", app.bot_summary.active_pairs),
            theme.accent_hi_style(),
        ));
    }
    if cols >= 30 {
        right_spans.push(Span::styled(
            format!("{OK} {solved}/{total} "),
            if total > 0 && solved == total {
                theme.success_style()
            } else {
                theme.muted_style()
            },
        ));
    }
    right_spans.push(Span::styled(
        String::from("v4"),
        Style::default()
            .fg(theme.muted)
            .add_modifier(Modifier::BOLD),
    ));

    let left_w: usize = left_spans
        .iter()
        .map(|s| UnicodeWidthStr::width(s.content.as_ref()))
        .sum();
    let rail_w: usize = rail
        .iter()
        .map(|s| UnicodeWidthStr::width(s.content.as_ref()))
        .sum();
    let right_w: usize = right_spans
        .iter()
        .map(|s| UnicodeWidthStr::width(s.content.as_ref()))
        .sum();

    let mut row = Vec::new();
    if left_w.saturating_add(right_w).saturating_add(1) > cols {
        let compact = safe_text(&format!("{} // v4", theme.brand_name), cols);
        row.push(Span::styled(compact, theme.accent_style()));
    } else {
        row.extend(left_spans);
        if rail_w > 0
            && left_w
                .saturating_add(rail_w)
                .saturating_add(right_w)
                .saturating_add(3)
                <= cols
        {
            row.push(Span::raw(String::from("  ")));
            row.extend(rail);
            let used = left_w
                .saturating_add(2)
                .saturating_add(rail_w)
                .saturating_add(right_w);
            let pad = cols.saturating_sub(used);
            if pad > 0 {
                row.push(Span::raw(" ".repeat(pad)));
            }
        } else {
            let pad = cols.saturating_sub(left_w.saturating_add(right_w));
            if pad > 0 {
                row.push(Span::raw(" ".repeat(pad)));
            }
        }
        row.extend(right_spans);
    }

    let bar = Paragraph::new(Line::from(row)).style(theme.surface_style());
    frame.render_widget(bar, area);
}

pub(super) fn render_tabs(frame: &mut Frame<'_>, area: Rect, app: &AppState, theme: &TuiTheme) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let cols = usize::from(area.width);
    let mut spans = Vec::new();
    let mut used = 0usize;
    let active_solvers = app
        .solver_workers
        .iter()
        .filter(|w| w.is_running())
        .count();

    for (idx, tab) in Tab::ALL.iter().enumerate() {
        let badge = if cols >= 104 {
            match tab {
                Tab::Solver if active_solvers > 0 => format!("({active_solvers})"),
                Tab::Vault if !app.vault_entries.is_empty() => {
                    format!("({})", app.vault_entries.len())
                }
                _ => String::new(),
            }
        } else {
            String::new()
        };
        let (label, sep) = if cols >= 82 {
            (
                format!(" {}:{}{} ", tab.digit(), tab.title(), badge),
                if idx > 0 {
                    format!(" {DOT} ")
                } else {
                    String::new()
                },
            )
        } else if cols >= 56 {
            (
                format!("{}:{}", tab.digit(), tab.short_title()),
                if idx > 0 {
                    format!(" {DOT} ")
                } else {
                    String::new()
                },
            )
        } else if cols >= 30 {
            (
                format!("{}:{}", tab.digit(), tab.tiny_title()),
                if idx > 0 {
                    String::from(" ")
                } else {
                    String::new()
                },
            )
        } else {
            (
                tab.digit().to_string(),
                if idx > 0 {
                    String::from(" ")
                } else {
                    String::new()
                },
            )
        };
        let piece_w = UnicodeWidthStr::width(sep.as_str())
            .saturating_add(UnicodeWidthStr::width(label.as_str()));
        if used.saturating_add(piece_w) > cols {
            break;
        }
        if !sep.is_empty() {
            spans.push(Span::styled(sep, theme.faint_style()));
        }
        if *tab == app.active_tab {
            spans.push(Span::styled(label, theme.selected_style()));
        } else {
            spans.push(Span::styled(label, theme.muted_style()));
        }
        used = used.saturating_add(piece_w);
    }

    let mouse_tag = if app.mouse_capture_enabled {
        " [MOUSE]"
    } else {
        ""
    };
    let hint = format!("[←/→] tab {DOT} [Tab] pane{mouse_tag}");
    let hint_w = UnicodeWidthStr::width(hint.as_str());
    if cols >= 100 && used.saturating_add(hint_w).saturating_add(2) <= cols {
        let pad = cols.saturating_sub(used.saturating_add(hint_w));
        spans.push(Span::raw(" ".repeat(pad)));
        spans.push(Span::styled(
            format!("[←/→] tab {DOT} [Tab] pane"),
            theme.faint_style(),
        ));
        if app.mouse_capture_enabled {
            spans.push(Span::styled(
                String::from(" [MOUSE]"),
                theme.accent_hi_style(),
            ));
        }
    } else if app.mouse_capture_enabled && used.saturating_add(9) <= cols {
        let pad = cols.saturating_sub(used.saturating_add(8));
        spans.push(Span::raw(" ".repeat(pad)));
        spans.push(Span::styled(
            String::from(" [MOUSE]"),
            theme.accent_hi_style(),
        ));
    }

    let bar = Paragraph::new(Line::from(spans)).style(theme.base_style());
    frame.render_widget(bar, area);
}

pub(super) fn render_footer(frame: &mut Frame<'_>, area: Rect, app: &AppState, theme: &TuiTheme) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let cols = usize::from(area.width);

    if let Some(toast) = &app.toast {
        let (glyph, style) = if toast.is_error {
            (CROSS, theme.error_style())
        } else {
            (OK, theme.success_style())
        };
        let text = safe_text(&format!(" {glyph} {}", toast.message), cols);
        let widget = Paragraph::new(Line::from(Span::styled(text, style)))
            .style(theme.surface_style());
        frame.render_widget(widget, area);
        return;
    }

    if app.filter_input_active {
        let with_cur = format_text_with_cursor(&app.filter_query, app.filter_cursor);
        let text = safe_text(&format!(" / {with_cur}"), cols);
        let widget = Paragraph::new(Line::from(Span::styled(text, theme.accent_style())))
            .style(theme.surface_style());
        frame.render_widget(widget, area);
        return;
    }

    if app.log_search_active {
        let mode = if app.log_search_filter_only {
            "FILTER"
        } else {
            "FIND"
        };
        let with_cur = format_text_with_cursor(&app.log_search_query, app.log_search_cursor);
        let text = safe_text(
            &format!(" /log [{mode}] {with_cur}  (Ctrl+F: mode · !exclude · Enter: jump)"),
            cols,
        );
        let widget = Paragraph::new(Line::from(Span::styled(text, theme.accent_style())))
            .style(theme.surface_style());
        frame.render_widget(widget, area);
        return;
    }

    if app.watch_search_active {
        let with_cur = format_text_with_cursor(&app.watch_filter_query, app.watch_filter_cursor);
        let text = safe_text(&format!(" /watch {with_cur}"), cols);
        let widget = Paragraph::new(Line::from(Span::styled(text, theme.accent_style())))
            .style(theme.surface_style());
        frame.render_widget(widget, area);
        return;
    }

    if app.scoreboard_search_active {
        let with_cur =
            format_text_with_cursor(&app.scoreboard_filter_query, app.scoreboard_filter_cursor);
        let text = safe_text(&format!(" /team {with_cur}"), cols);
        let widget = Paragraph::new(Line::from(Span::styled(text, theme.accent_style())))
            .style(theme.surface_style());
        frame.render_widget(widget, area);
        return;
    }

    let bindings: &[(&str, &str)] = match app.active_tab {
        Tab::Challenges => &[
            ("←/→", "tabs"),
            ("Tab", "pane"),
            ("/", "fuzzy"),
            ("f/F/u", "filter"),
            ("Enter/w", "worker"),
            ("o/e", "solve"),
            ("p/y/c", "copy"),
            ("r", "reload"),
            ("?", "help"),
        ],
        Tab::Solver => &[
            ("Tab", "pane"),
            ("f", "follow"),
            ("z", "zoom"),
            ("w", "wrap"),
            ("e/E", "err"),
            ("/", "find"),
            ("h", "Handoff"),
            ("b/l/c", "feed"),
            ("[/]", "pair"),
            ("y", "copy"),
            ("r", "reload"),
            ("?", "help"),
        ],
        Tab::Watch => &[
            ("←/→", "tabs"),
            ("Tab", "pane"),
            ("/", "filter"),
            ("j/k", "nav"),
            ("y", "copy"),
            ("r", "reload"),
            ("?", "help"),
            ("q", "quit"),
        ],
        Tab::Vault => &[
            ("v/Enter", "flag"),
            ("y/c", "copy"),
            ("p", "solve.py"),
            ("o", "edit"),
            ("Tab", "pane"),
            ("r", "reload"),
            ("Esc", "mask"),
            ("?", "help"),
        ],
        Tab::Scoreboard => &[
            ("←/→", "tabs"),
            ("/", "find"),
            ("M", "my team"),
            ("j/k", "nav"),
            ("y", "copy"),
            ("r", "reload"),
            ("?", "help"),
            ("q", "quit"),
        ],
        Tab::System => &[
            ("←/→", "tabs"),
            ("j/k", "scroll"),
            ("y", "copy"),
            ("t/T", "theme"),
            ("m", "mouse"),
            ("r", "reload"),
            ("?", "help"),
            ("q", "quit"),
        ],
    };

    let mut spans = Vec::new();
    let mut used = 0usize;
    for (idx, (key, label)) in bindings.iter().enumerate() {
        let sep = if idx > 0 {
            format!(" {DOT} ")
        } else {
            String::from(" ")
        };
        let piece = format!("{sep}[{key}] {label}");
        let pw = UnicodeWidthStr::width(piece.as_str());
        if used.saturating_add(pw) > cols {
            break;
        }
        spans.push(Span::styled(sep, theme.faint_style()));
        spans.push(Span::styled(format!("[{key}]"), theme.accent_style()));
        spans.push(Span::styled(format!(" {label}"), theme.muted_style()));
        used = used.saturating_add(pw);
    }

    let widget = Paragraph::new(Line::from(spans)).style(theme.surface_style());
    frame.render_widget(widget, area);
}

pub(super) fn render_log_tail_pane(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &AppState,
    theme: &TuiTheme,
) {
    if area.width < 4 || area.height < 3 {
        return;
    }
    let inner_w = usize::from(area.width.saturating_sub(2));
    let inner_h = usize::from(area.height.saturating_sub(2));
    let query = app.log_search_query.trim();
    let filter_only = app.log_search_filter_only && !query.is_empty();

    let mut visual_lines: Vec<Line<'static>> = Vec::new();
    for (idx, line) in app.log_lines.iter().enumerate() {
        if filter_only && !AppState::log_line_matches_search(line, query) {
            continue;
        }
        let is_cursor = app.log_cursor_line == Some(idx);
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
    }

    let total = visual_lines.len();
    let max_scroll = total.saturating_sub(inner_h);
    let clamped_scroll = app.log_scroll.min(max_scroll);
    let follow_tag = if app.log_follow && clamped_scroll == 0 {
        " [LIVE]"
    } else {
        " [PAUSED]"
    };
    let wrap_tag = if app.log_wrap { " [WRAP]" } else { "" };
    let scroll_tag = if clamped_scroll > 0 {
        format!(" [+{clamped_scroll}↑]")
    } else {
        String::new()
    };
    let title = format!(" Live Log Tail ({total}){follow_tag}{wrap_tag}{scroll_tag} ");
    let focused =
        app.active_tab == Tab::Solver && (app.pane_focus == PaneFocus::Tertiary || app.log_zoom);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(if focused {
            theme.active_border_style()
        } else {
            theme.border_style()
        })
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
