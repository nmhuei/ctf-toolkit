use super::chrome::{
    gradient_logo_lines, operation_rail_spans, pad_cells_right, safe_text, viewport_offset,
};
use crate::app::AppState;
use crate::app::input::format_text_with_cursor;
use crate::theme::{ALL_PALETTE_NAMES, TuiTheme};
use ctf_core::theme::{FULL_LOGO_WIDTH, OK, hex_to_rgb, lookup_palette};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, Paragraph};

fn centered_rect(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
    let vert = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage(100u16.saturating_sub(percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage(100u16.saturating_sub(percent_y) / 2),
        ])
        .split(area);
    let mid_v = vert.get(1).copied().unwrap_or(area);
    let horiz = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(100u16.saturating_sub(percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage(100u16.saturating_sub(percent_x) / 2),
        ])
        .split(mid_v);
    horiz.get(1).copied().unwrap_or(area)
}

pub(super) fn render_command_palette_overlay(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &AppState,
    theme: &TuiTheme,
) {
    if area.width < 20 || area.height < 7 {
        return;
    }
    let popup = centered_rect(72, 65, area);
    frame.render_widget(Clear, popup);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme.active_border_style())
        .style(theme.surface_style())
        .title(Span::styled(
            String::from(" Command Palette [Ctrl+P] "),
            theme.accent_style(),
        ));
    let inner = block.inner(popup);
    frame.render_widget(block, popup);
    if inner.width < 4 || inner.height < 3 {
        return;
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(1)])
        .split(inner);
    let prompt_area = chunks.first().copied().unwrap_or(Rect::ZERO);
    let list_area = chunks.get(1).copied().unwrap_or(Rect::ZERO);

    let with_cur = format_text_with_cursor(&app.palette.query, app.palette.cursor);
    let prompt_text = safe_text(&format!("> {with_cur}"), usize::from(prompt_area.width));
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(prompt_text, theme.accent_style()))),
        prompt_area,
    );

    let cap = usize::from(list_area.height);
    let offset = viewport_offset(app.palette.selected, cap);
    let items: Vec<ListItem<'static>> = app
        .palette
        .filtered
        .iter()
        .enumerate()
        .skip(offset)
        .take(cap)
        .filter_map(|(pos, &(idx, _))| {
            let item = app.palette.items.get(idx)?;
            let row = safe_text(
                &format!("[{}] {}  {}", item.category, item.label, item.hint),
                usize::from(list_area.width),
            );
            let style = if pos == app.palette.selected {
                theme.selected_style()
            } else {
                theme.text_style()
            };
            Some(ListItem::new(Line::from(Span::styled(row, style))))
        })
        .collect();
    frame.render_widget(List::new(items), list_area);
}

pub(super) fn render_theme_picker_overlay(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &AppState,
    theme: &TuiTheme,
) {
    if area.width < 24 || area.height < 8 {
        return;
    }
    let popup = centered_rect(64, 62, area);
    frame.render_widget(Clear, popup);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme.active_border_style())
        .style(theme.surface_style())
        .title(Span::styled(
            String::from(" UCS_ExOdia Themes (Live Preview) "),
            theme.accent_style(),
        ));
    let inner = block.inner(popup);
    frame.render_widget(block, popup);
    if inner.width < 4 || inner.height < 2 {
        return;
    }
    let (list_area, desc_area) = if inner.height >= 5 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(2), Constraint::Length(1)])
            .split(inner);
        (
            chunks.first().copied().unwrap_or(inner),
            chunks.get(1).copied(),
        )
    } else {
        (inner, None)
    };
    let visible_h = usize::from(list_area.height);
    let offset = viewport_offset(app.active_palette_idx, visible_h);
    let items: Vec<ListItem<'static>> = ALL_PALETTE_NAMES
        .iter()
        .enumerate()
        .skip(offset)
        .take(visible_h)
        .map(|(i, name)| {
            let pal = lookup_palette(name);
            let is_sel = i == app.active_palette_idx;
            let mut spans = vec![
                Span::styled(
                    if is_sel {
                        format!("{OK} ")
                    } else {
                        String::from("  ")
                    },
                    if is_sel {
                        theme.accent_style()
                    } else {
                        theme.muted_style()
                    },
                ),
                Span::styled(
                    String::from("■"),
                    Style::default().fg(theme.color_from_rgb(hex_to_rgb(pal.accent))),
                ),
                Span::styled(
                    String::from("■"),
                    Style::default().fg(theme.color_from_rgb(hex_to_rgb(pal.accent_hi))),
                ),
                Span::styled(
                    String::from("■"),
                    Style::default().fg(theme.color_from_rgb(hex_to_rgb(pal.success))),
                ),
                Span::styled(
                    String::from("■"),
                    Style::default().fg(theme.color_from_rgb(hex_to_rgb(pal.warning))),
                ),
                Span::styled(
                    String::from("■"),
                    Style::default().fg(theme.color_from_rgb(hex_to_rgb(pal.error))),
                ),
                Span::styled(
                    String::from("■ "),
                    Style::default().fg(theme.color_from_rgb(hex_to_rgb(pal.firstblood))),
                ),
                Span::styled(
                    safe_text(
                        pal.display_name,
                        usize::from(list_area.width).saturating_sub(14),
                    ),
                    if is_sel {
                        theme.selected_style()
                    } else {
                        theme.text_style()
                    },
                ),
            ];
            if usize::from(list_area.width) >= 56 {
                spans.push(Span::styled(format!(" ({name})"), theme.muted_style()));
            }
            ListItem::new(Line::from(spans))
        })
        .collect();
    frame.render_widget(List::new(items), list_area);

    if let Some(d_rect) = desc_area {
        let active_pal = app.active_palette();
        let desc = safe_text(active_pal.description, usize::from(d_rect.width));
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(desc, theme.muted_style()))),
            d_rect,
        );
    }
}

pub(super) fn render_splash_overlay(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &AppState,
    theme: &TuiTheme,
) {
    if area.width < 20 || area.height < 8 {
        return;
    }
    let desired_w = u16::try_from(FULL_LOGO_WIDTH.saturating_add(2)).unwrap_or(79);
    let popup_w = if area.width >= desired_w {
        desired_w
            .max(area.width.saturating_mul(88) / 100)
            .min(area.width)
    } else {
        (area.width.saturating_mul(88) / 100)
            .max(20)
            .min(area.width)
    };
    let popup_h = (area.height.saturating_mul(84) / 100)
        .max(11)
        .min(area.height);
    let x = area
        .x
        .saturating_add(area.width.saturating_sub(popup_w) / 2);
    let y = area
        .y
        .saturating_add(area.height.saturating_sub(popup_h) / 2);
    let popup = Rect::new(x, y, popup_w, popup_h);
    frame.render_widget(Clear, popup);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme.active_border_style())
        .style(theme.base_style())
        .title(Span::styled(
            format!(" {} // v4 Help & Cheatsheet ", theme.brand_name),
            theme.accent_style(),
        ));
    let inner = block.inner(popup);
    frame.render_widget(block, popup);
    let mut lines = if usize::from(inner.width) >= FULL_LOGO_WIDTH {
        gradient_logo_lines(theme)
    } else {
        vec![Line::from(Span::styled(
            theme.brand_name.clone(),
            theme.accent_style(),
        ))]
    };
    lines.push(Line::default());
    let mut rail_line = vec![Span::styled(
        format!("{}  v4   ", theme.brand_name),
        theme.accent_style(),
    )];
    rail_line.extend(operation_rail_spans(theme, 2));
    lines.push(Line::from(rail_line));

    if inner.height >= 12 {
        lines.push(Line::default());
        lines.push(Line::from(Span::styled(
            String::from("Keybinding Cheatsheet (Esc / ? / F1 to close, j/k scroll):"),
            theme.accent_hi_style(),
        )));
        let rows: [(&str, &str, &str, &str); 9] = [
            ("←/→ / H/L / 1-6", "Switch tabs (1↔6)", "Tab / S-Tab", "Cycle pane focus"),
            ("j/k / ↑↓", "Move / scroll", "PgUp/Dn / ^U/^D", "Page / half-page"),
            ("Home/g / End/G", "Jump top / bottom", "r / m", "Reload all / Mouse"),
            ("Ctrl+P / ? / F1", "Palette / Help", "t / T / q", "Theme / pick / quit"),
            ("Challs: / f F u", "Fuzzy/cat/stat/open", "Challs: Enter/w", "Jump to worker"),
            ("Challs: o e p y", "Open/edit/path/flag", "Challs: c g n s", "Copy/gdb/nc/shell"),
            ("Solver: f z w", "Follow/zoom/wrap", "Solver: e/E / n/N", "Err jump / log find"),
            ("Solver: b l c S", "Bus/solv/scout log", "Solver: h v [/] y", "Handoff/view/copy"),
            ("Vault: v/Enter", "Toggle full flag", "Vault: y/c p o r", "Copy/path/edit/rld"),
        ];
        let col_w = usize::from(inner.width) / 2;
        for (k1, d1, k2, d2) in rows {
            let left = pad_cells_right(&format!("[{k1}] {d1}"), col_w.saturating_sub(1));
            let right = safe_text(&format!("[{k2}] {d2}"), col_w.saturating_sub(1));
            lines.push(Line::from(vec![
                Span::styled(left, theme.text_style()),
                Span::styled(String::from(" "), theme.faint_style()),
                Span::styled(right, theme.muted_style()),
            ]));
        }
    }

    frame.render_widget(Paragraph::new(lines).scroll((app.splash_scroll, 0)), inner);
}
