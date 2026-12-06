use super::chrome::{
    format_duration_ms, format_tokens, gradient_logo_lines, gradient_meter_spans, pad_cells_right,
    safe_text, short_model_slug, viewport_offset,
};
use crate::app::AppState;
use crate::theme::{ColorDepth, TuiTheme};
use ctf_core::sanitize::sanitize_terminal_text;
use ctf_core::theme::{DOT, FAIL, FULL_LOGO_WIDTH, OK, WARN};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph, Wrap};

pub(super) fn render_scoreboard_tab(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &AppState,
    theme: &TuiTheme,
) {
    if area.width < 4 || area.height < 3 {
        return;
    }
    let filtered_indices = app.filtered_scoreboard_indices();
    let title = if app.scoreboard_filter_query.trim().is_empty() {
        format!(" Scoreboard ({}) ", filtered_indices.len())
    } else {
        format!(
            " Scoreboard ({}) /{} ",
            filtered_indices.len(),
            safe_text(&app.scoreboard_filter_query, 14)
        )
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme.active_border_style())
        .style(theme.base_style())
        .title(Span::styled(title, theme.accent_style()));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }
    if app.scoreboard.is_empty() {
        let empty = vec![
            Line::from(Span::styled(
                String::from(
                    "No cached scoreboard entries yet — run `ctf rank` in this workspace, then press [r] to reload.",
                ),
                theme.accent_style(),
            )),
            Line::default(),
            Line::from(Span::styled(
                String::from("Tips: [←/→] switch tabs · [r] reload workspace · [?] help"),
                theme.muted_style(),
            )),
        ];
        frame.render_widget(Paragraph::new(empty).wrap(Wrap { trim: false }), inner);
        return;
    }
    if filtered_indices.is_empty() {
        let empty = vec![Line::from(Span::styled(
            format!(
                "No teams match \"/{}\" — press [Esc] to clear filter.",
                safe_text(&app.scoreboard_filter_query, 24)
            ),
            theme.muted_style(),
        ))];
        frame.render_widget(Paragraph::new(empty).wrap(Wrap { trim: false }), inner);
        return;
    }
    let top_score = app
        .scoreboard
        .iter()
        .map(|e| e.score)
        .max()
        .unwrap_or(1)
        .max(1);
    let visible_h = usize::from(inner.height);
    let offset = viewport_offset(app.selected_scoreboard_idx, visible_h);
    let inner_w = usize::from(inner.width);
    let rank_digits = app
        .scoreboard
        .iter()
        .map(|e| e.rank.to_string().len())
        .max()
        .unwrap_or(1)
        .max(4);
    let score_digits = top_score.to_string().len().max(6);
    let solves_digits = app
        .scoreboard
        .iter()
        .filter_map(|e| e.solves)
        .map(|s| s.to_string().len())
        .max()
        .unwrap_or(1)
        .max(3);
    let rank_col_w = rank_digits.saturating_add(4);
    let score_col_w = score_digits.saturating_add(2);
    let solves_col_w = solves_digits.saturating_add(2);
    let meter_col_w = 10usize;
    let base_reserved = rank_col_w.saturating_add(score_col_w);
    let show_meter = inner_w >= base_reserved.saturating_add(meter_col_w).saturating_add(8);
    let show_solves = inner_w
        >= base_reserved
            .saturating_add(if show_meter { meter_col_w } else { 0 })
            .saturating_add(solves_col_w)
            .saturating_add(8);
    let reserved = base_reserved
        .saturating_add(if show_solves { solves_col_w } else { 0 })
        .saturating_add(if show_meter { meter_col_w } else { 0 });
    let name_w = inner_w.saturating_sub(reserved);

    let items: Vec<ListItem<'static>> = filtered_indices
        .iter()
        .enumerate()
        .skip(offset)
        .take(visible_h)
        .filter_map(|(pos, &real_idx)| {
            let entry = app.scoreboard.get(real_idx)?;
            let pct = u8::try_from(entry.score.saturating_mul(100) / top_score).unwrap_or(100);
            let marker = if entry.is_me { "★" } else { DOT };
            let is_selected = pos == app.selected_scoreboard_idx;
            if inner_w < base_reserved {
                let compact = safe_text(
                    &format!("{marker} #{} {} {}", entry.rank, entry.team_name, entry.score),
                    inner_w,
                );
                let style = if is_selected {
                    theme.selected_style()
                } else if entry.is_me {
                    theme.firstblood_style()
                } else {
                    theme.text_style()
                };
                return Some(ListItem::new(Line::from(Span::styled(compact, style))));
            }
            let rank_part = format!("{marker} #{:<rank_digits$} ", entry.rank);
            let name_part = pad_cells_right(&entry.team_name, name_w);
            let score_part = format!(" {:>score_digits$} ", entry.score);
            let solves_part = if show_solves {
                entry
                    .solves
                    .map(|s| format!("{s:>solves_digits$}s "))
                    .unwrap_or_else(|| format!("{:>solves_digits$}  ", "-"))
            } else {
                String::new()
            };

            if is_selected {
                let mut spans = vec![
                    Span::styled(rank_part, theme.selected_style()),
                    Span::styled(name_part, theme.selected_style()),
                    Span::styled(score_part, theme.selected_style()),
                ];
                if show_solves {
                    spans.push(Span::styled(solves_part, theme.selected_style()));
                }
                if show_meter {
                    spans.extend(gradient_meter_spans(pct, 10, &theme.utility_ramp, theme));
                }
                return Some(ListItem::new(Line::from(spans)));
            }

            let rank_style = if entry.is_me {
                theme.firstblood_style()
            } else {
                theme.muted_style()
            };
            let name_style = if entry.is_me {
                theme.firstblood_style()
            } else {
                theme.text_style()
            };
            let mut spans = vec![
                Span::styled(rank_part, rank_style),
                Span::styled(name_part, name_style),
                Span::styled(score_part, theme.accent_style()),
            ];
            if show_solves {
                spans.push(Span::styled(solves_part, theme.muted_style()));
            }
            if show_meter {
                spans.extend(gradient_meter_spans(pct, 10, &theme.utility_ramp, theme));
            }
            Some(ListItem::new(Line::from(spans)))
        })
        .collect();
    frame.render_widget(List::new(items), inner);
}

fn color_depth_label(depth: ColorDepth) -> &'static str {
    match depth {
        ColorDepth::NoColor => "no-color",
        ColorDepth::Ansi16 => "ansi16",
        ColorDepth::Ansi256 => "ansi256",
        ColorDepth::TrueColor => "truecolor",
    }
}

fn format_bytes_short(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes}B")
    } else if bytes < 1024 * 1024 {
        format!("{}KB", bytes / 1024)
    } else {
        format!("{:.1}MB", (bytes as f64) / (1024.0 * 1024.0))
    }
}

pub(super) fn render_system_tab(frame: &mut Frame<'_>, area: Rect, app: &AppState, theme: &TuiTheme) {
    if area.width < 4 || area.height < 3 {
        return;
    }
    let scroll_tag = if app.system_scroll > 0 {
        format!(" [+{}↓]", app.system_scroll)
    } else {
        String::new()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme.active_border_style())
        .style(theme.base_style())
        .title(Span::styled(
            format!(" System & Theme ({}){scroll_tag} ", theme.display_name),
            theme.accent_style(),
        ));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let inner_w = usize::from(inner.width);
    let mut lines: Vec<Line<'static>> = Vec::new();
    if inner_w >= FULL_LOGO_WIDTH && inner.height >= 16 {
        lines.extend(gradient_logo_lines(theme));
        lines.push(Line::default());
    }
    let db_badge = if app.system.db_ok { OK } else { FAIL };
    let db_sz = app
        .system
        .db_size_bytes
        .map(|b| format!(" ({})", format_bytes_short(b)))
        .unwrap_or_default();
    let vault_badge = if app.system.vault_ok { OK } else { WARN };
    let watch_badge = if app.system.watch_lease_active {
        "active"
    } else {
        "idle"
    };
    let mouse_label = if app.mouse_capture_enabled {
        "on"
    } else {
        "off"
    };
    lines.push(Line::from(vec![
        Span::styled(String::from("Workspace: "), theme.muted_style()),
        Span::styled(
            safe_text(
                &app.system.workspace_path.to_string_lossy(),
                inner_w.saturating_sub(12),
            ),
            theme.accent_style(),
        ),
    ]));
    lines.push(Line::from(vec![
        Span::styled(String::from("Platform:  "), theme.muted_style()),
        Span::styled(
            safe_text(
                &if app.system.platform_url.is_empty() {
                    app.system.platform_name.clone()
                } else {
                    format!("{} ({})", app.system.platform_name, app.system.platform_url)
                },
                inner_w.saturating_sub(12),
            ),
            theme.text_style(),
        ),
    ]));
    lines.push(Line::from(vec![
        Span::styled(String::from("Health:    "), theme.muted_style()),
        Span::styled(
            format!(
                "{db_badge} SQLite{db_sz}  {vault_badge} Vault  {DOT} Watch:{watch_badge}  {DOT} Bridge:{}  {DOT} Color:{}",
                sanitize_terminal_text(&app.system.bridge_status),
                color_depth_label(theme.depth)
            ),
            theme.text_style(),
        ),
    ]));
    lines.push(Line::from(vec![
        Span::styled(String::from("Counters:  "), theme.muted_style()),
        Span::styled(
            format!(
                "Solved:{}/{}  Hoarded:{}  Containers:{}  Palette:{}  Mouse:{mouse_label}",
                app.system.solved_challenges,
                app.system.total_challenges,
                app.system.hoarded_flags,
                app.system.active_containers,
                theme.palette_name
            ),
            theme.muted_style(),
        ),
    ]));
    lines.push(Line::from(vec![
        Span::styled(String::from("Spectrum:  "), theme.muted_style()),
        Span::styled(String::from("■■ "), Style::default().fg(theme.accent)),
        Span::styled(String::from("■■ "), Style::default().fg(theme.accent_hi)),
        Span::styled(String::from("■■ "), Style::default().fg(theme.success)),
        Span::styled(String::from("■■ "), Style::default().fg(theme.warning)),
        Span::styled(String::from("■■ "), Style::default().fg(theme.error)),
        Span::styled(String::from("■■"), Style::default().fg(theme.firstblood)),
    ]));
    lines.push(Line::from(vec![
        Span::styled(String::from("Category:  "), theme.muted_style()),
        Span::styled(String::from("■ Web "), theme.category_badge_style("web")),
        Span::styled(
            String::from("■ Crypto "),
            theme.category_badge_style("crypto"),
        ),
        Span::styled(String::from("■ Pwn "), theme.category_badge_style("pwn")),
        Span::styled(String::from("■ Rev "), theme.category_badge_style("rev")),
        Span::styled(
            String::from("■ Forensics "),
            theme.category_badge_style("forensics"),
        ),
        Span::styled(String::from("■ Misc"), theme.category_badge_style("misc")),
    ]));

    if app.bot_summary.opencode_models_tracked > 0
        || app.bot_summary.analysis_cache_entries > 0
        || app.bot_summary.total_opencode_rotations > 0
        || app.bot_summary.open_world_challenges > 0
    {
        lines.push(Line::from(vec![
            Span::styled(String::from("Bot Aux:   "), theme.muted_style()),
            Span::styled(
                safe_text(
                    &format!(
                        "OpenCode:{}/{} ok ({} cool, {} rot)  {DOT} Cache:{}  {DOT} OpenWorld:{}",
                        app.bot_summary.opencode_models_healthy,
                        app.bot_summary.opencode_models_tracked,
                        app.bot_summary.opencode_models_cooling,
                        app.bot_summary.total_opencode_rotations,
                        app.bot_summary.analysis_cache_entries,
                        app.bot_summary.open_world_challenges
                    ),
                    inner_w.saturating_sub(12),
                ),
                theme.text_style(),
            ),
        ]));
    }

    if !app.bot_summary.categories.is_empty() {
        lines.push(Line::default());
        lines.push(Line::from(Span::styled(
            String::from("Bot Category Telemetry:"),
            theme.accent_style(),
        )));
        for cat in &app.bot_summary.categories {
            let win_m = cat
                .winning_model
                .as_deref()
                .map(|m| format!(" {DOT} win:{}", short_model_slug(m)))
                .unwrap_or_default();
            lines.push(Line::from(vec![
                Span::styled(
                    format!("  {}", pad_cells_right(&cat.category, 10)),
                    theme.category_badge_style(&cat.category),
                ),
                Span::styled(
                    format!(
                        " {:>2}/{:<2}  tok:{:<7}  wall:{:<7}  V:{}/{}  F:{}/{}{win_m}",
                        cat.solved_challenges,
                        cat.total_challenges,
                        format_tokens(cat.total_tokens),
                        format_duration_ms(cat.total_wall_ms),
                        cat.vetoes_accepted,
                        cat.vetoes_issued,
                        cat.filter_recoveries,
                        cat.filter_blocks
                    ),
                    theme.muted_style(),
                ),
            ]));
        }
    }

    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .scroll((app.system_scroll, 0)),
        inner,
    );
}
