mod challenges;
mod chrome;
mod overlays;
mod rank_system;
mod solver;
mod watch_vault;

#[cfg(test)]
mod tests;

use crate::app::{AppState, Tab};
use crate::theme::TuiTheme;
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::widgets::Block;

pub fn render(frame: &mut Frame<'_>, app: &AppState, theme: &TuiTheme) {
    let area = frame.area();
    if area.width == 0 || area.height == 0 {
        return;
    }

    let bg_block = Block::default().style(theme.base_style());
    frame.render_widget(bg_block, area);

    let solve_summary = app.solve_summary();

    if area.height < 4 {
        chrome::render_header(frame, area, app, theme, solve_summary);
        return;
    }

    let constraints = if area.height < 6 {
        vec![Constraint::Length(1), Constraint::Length(1), Constraint::Min(1)]
    } else {
        vec![
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(2),
            Constraint::Length(1),
        ]
    };
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(area);

    chrome::render_header(
        frame,
        rows.first().copied().unwrap_or(Rect::ZERO),
        app,
        theme,
        solve_summary,
    );
    chrome::render_tabs(frame, rows.get(1).copied().unwrap_or(Rect::ZERO), app, theme);

    let body = rows.get(2).copied().unwrap_or(Rect::ZERO);
    match app.active_tab {
        Tab::Challenges => challenges::render_challenges_tab(frame, body, app, theme, solve_summary),
        Tab::Solver => solver::render_solver_tab(frame, body, app, theme),
        Tab::Watch => watch_vault::render_watch_tab(frame, body, app, theme),
        Tab::Vault => watch_vault::render_vault_tab(frame, body, app, theme),
        Tab::Scoreboard => rank_system::render_scoreboard_tab(frame, body, app, theme),
        Tab::System => rank_system::render_system_tab(frame, body, app, theme),
    }

    if let Some(footer) = rows.get(3).copied() {
        chrome::render_footer(frame, footer, app, theme);
    }

    if app.show_splash {
        overlays::render_splash_overlay(frame, area, app, theme);
    }
    if app.theme_picker_open {
        overlays::render_theme_picker_overlay(frame, area, app, theme);
    }
    if app.palette.open {
        overlays::render_command_palette_overlay(frame, area, app, theme);
    }
}
