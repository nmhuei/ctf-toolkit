use super::input::{
    delete_next_grapheme, delete_prev_grapheme, delete_prev_word, insert_char_bounded,
    insert_str_bounded, is_backspace_key, move_cursor_left, move_cursor_right,
};
use super::models::{ChallengeStatusFilter, PaneFocus, Tab, TuiEffect};
use super::state::AppState;
use crate::terminal::ExternalTool;
use crate::theme::ALL_PALETTE_NAMES;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ctf_core::models::SolveState;
use ctf_core::sanitize::sanitize_terminal_text;
use ctf_core::theme::{Palette, lookup_palette};
use nucleo_matcher::pattern::{CaseMatching, Normalization, Pattern};
use nucleo_matcher::{Config as NucleoConfig, Matcher, Utf32Str};

pub const MAX_PALETTE_QUERY_CHARS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PaletteAction {
    SwitchTab(Tab),
    SelectTheme(&'static str),
    SelectChallenge(String),
    CopyConnection(String),
    CopyVaultFlag(String),
    RevealVaultFlag(String),
    ExecExternal(ExternalTool),
    ToggleFilterUnsolved,
    CycleChallengeStatusFilter,
    ToggleMouseCapture,
    ToggleLogFollow,
    ToggleLogZoom,
    ToggleLogWrap,
    ToggleSplash,
    RefreshWorkspace,
    Quit,
}

#[derive(Debug, Clone)]
pub struct PaletteItem {
    pub id: String,
    pub label: String,
    pub category: String,
    pub hint: String,
    pub action: PaletteAction,
}

pub struct CommandPaletteState {
    pub open: bool,
    pub query: String,
    pub cursor: usize,
    pub selected: usize,
    pub items: Vec<PaletteItem>,
    pub filtered: Vec<(usize, u32)>,
    matcher: Matcher,
}

impl std::fmt::Debug for CommandPaletteState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommandPaletteState")
            .field("open", &self.open)
            .field("query", &self.query)
            .field("selected", &self.selected)
            .field("items_len", &self.items.len())
            .field("filtered_len", &self.filtered.len())
            .finish()
    }
}

impl Default for CommandPaletteState {
    fn default() -> Self {
        Self {
            open: false,
            query: String::new(),
            cursor: usize::MAX,
            selected: 0,
            items: Vec::new(),
            filtered: Vec::new(),
            matcher: Matcher::new(NucleoConfig::DEFAULT),
        }
    }
}

impl CommandPaletteState {
    pub fn open_with(&mut self, items: Vec<PaletteItem>) {
        self.items = items;
        self.query.clear();
        self.cursor = usize::MAX;
        self.selected = 0;
        self.open = true;
        self.refilter();
    }

    pub fn close(&mut self) {
        self.open = false;
        self.query.clear();
        self.cursor = usize::MAX;
        self.selected = 0;
    }

    pub fn set_query(&mut self, query: String) {
        self.query = query.chars().take(MAX_PALETTE_QUERY_CHARS).collect();
        self.cursor = usize::MAX;
        self.selected = 0;
        self.refilter();
    }

    pub fn push_char(&mut self, ch: char) {
        if insert_char_bounded(&mut self.query, &mut self.cursor, ch, MAX_PALETTE_QUERY_CHARS) {
            self.selected = 0;
            self.refilter();
        }
    }

    pub fn push_str(&mut self, text: &str) {
        if insert_str_bounded(
            &mut self.query,
            &mut self.cursor,
            text,
            MAX_PALETTE_QUERY_CHARS,
        ) {
            self.selected = 0;
            self.refilter();
        }
    }

    pub fn pop_char(&mut self) {
        if delete_prev_grapheme(&mut self.query, &mut self.cursor) {
            self.selected = 0;
            self.refilter();
        }
    }

    pub fn delete_next_char(&mut self) {
        if delete_next_grapheme(&mut self.query, &mut self.cursor) {
            self.selected = 0;
            self.refilter();
        }
    }

    pub fn delete_word(&mut self) {
        if delete_prev_word(&mut self.query, &mut self.cursor) {
            self.selected = 0;
            self.refilter();
        }
    }

    pub fn clear_query(&mut self) {
        self.query.clear();
        self.cursor = usize::MAX;
        self.selected = 0;
        self.refilter();
    }

    pub fn move_up(&mut self) {
        if self.filtered.is_empty() {
            self.selected = 0;
            return;
        }
        if self.selected == 0 {
            self.selected = self.filtered.len().saturating_sub(1);
        } else {
            self.selected = self.selected.saturating_sub(1);
        }
    }

    pub fn move_down(&mut self) {
        if self.filtered.is_empty() {
            self.selected = 0;
            return;
        }
        self.selected = (self.selected.saturating_add(1)) % self.filtered.len();
    }

    pub fn selected_item(&self) -> Option<&PaletteItem> {
        let (idx, _) = self.filtered.get(self.selected).copied()?;
        self.items.get(idx)
    }

    pub fn refilter(&mut self) {
        self.filtered.clear();
        let trimmed = self.query.trim();
        if trimmed.is_empty() {
            for idx in 0..self.items.len() {
                self.filtered.push((idx, 0));
            }
            return;
        }
        let pattern = Pattern::parse(trimmed, CaseMatching::Ignore, Normalization::Smart);
        let mut scratch = Vec::new();
        for (idx, item) in self.items.iter().enumerate() {
            let haystack = format!("{} {} {}", item.label, item.category, item.hint);
            scratch.clear();
            let utf32 = Utf32Str::new(&haystack, &mut scratch);
            if let Some(score) = pattern.score(utf32, &mut self.matcher) {
                self.filtered.push((idx, score));
            }
        }
        self.filtered
            .sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        if self.selected >= self.filtered.len() {
            self.selected = 0;
        }
    }
}

impl AppState {
    pub fn active_palette_name(&self) -> &'static str {
        ALL_PALETTE_NAMES
            .get(self.active_palette_idx)
            .copied()
            .unwrap_or("exodia")
    }

    pub fn active_palette(&self) -> &'static Palette {
        lookup_palette(self.active_palette_name())
    }

    pub fn select_theme_by_name(&mut self, name: &str) -> bool {
        let resolved = lookup_palette(name).name;
        if let Some(pos) = ALL_PALETTE_NAMES.iter().position(|&p| p == resolved) {
            self.active_palette_idx = pos;
            return true;
        }
        false
    }

    pub fn cycle_theme(&mut self, delta: isize) {
        let count = ALL_PALETTE_NAMES.len();
        if count == 0 {
            return;
        }
        let cur = isize::try_from(self.active_palette_idx).unwrap_or(0);
        let len = isize::try_from(count).unwrap_or(1);
        let next = ((cur + delta) % len + len) % len;
        self.active_palette_idx = usize::try_from(next).unwrap_or(0);
    }

    pub fn build_palette_items(&self) -> Vec<PaletteItem> {
        let mut items = Vec::new();
        for tab in Tab::ALL {
            items.push(PaletteItem {
                id: format!("tab:{}", tab.title()),
                label: format!("Switch to {} tab", tab.title()),
                category: String::from("Tab"),
                hint: format!("[{}]", tab.digit()),
                action: PaletteAction::SwitchTab(tab),
            });
        }
        for name in ALL_PALETTE_NAMES {
            let pal = lookup_palette(name);
            items.push(PaletteItem {
                id: format!("theme:{name}"),
                label: format!("Theme: {}", pal.display_name),
                category: String::from("Theme"),
                hint: name.to_owned(),
                action: PaletteAction::SelectTheme(name),
            });
        }
        items.push(PaletteItem {
            id: String::from("action:reload"),
            label: String::from("Reload workspace state from SQLite"),
            category: String::from("Action"),
            hint: String::from("[r]"),
            action: PaletteAction::RefreshWorkspace,
        });
        items.push(PaletteItem {
            id: String::from("action:filter_unsolved"),
            label: String::from("Toggle unsolved-only challenge filter"),
            category: String::from("Filter"),
            hint: String::from("[u]"),
            action: PaletteAction::ToggleFilterUnsolved,
        });
        items.push(PaletteItem {
            id: String::from("action:filter_status"),
            label: format!(
                "Cycle challenge status filter (now: {})",
                self.filter_status.label()
            ),
            category: String::from("Filter"),
            hint: String::from("[F]"),
            action: PaletteAction::CycleChallengeStatusFilter,
        });
        items.push(PaletteItem {
            id: String::from("action:mouse"),
            label: if self.mouse_capture_enabled {
                String::from("Disable terminal mouse capture")
            } else {
                String::from("Enable terminal mouse capture")
            },
            category: String::from("View"),
            hint: String::from("[m]"),
            action: PaletteAction::ToggleMouseCapture,
        });
        items.push(PaletteItem {
            id: String::from("action:log_follow"),
            label: String::from("Toggle solver log follow/pause mode"),
            category: String::from("Solver"),
            hint: String::from("[f]"),
            action: PaletteAction::ToggleLogFollow,
        });
        items.push(PaletteItem {
            id: String::from("action:log_zoom"),
            label: String::from("Toggle solver log zoom/maximize"),
            category: String::from("Solver"),
            hint: String::from("[z]"),
            action: PaletteAction::ToggleLogZoom,
        });
        items.push(PaletteItem {
            id: String::from("action:log_wrap"),
            label: String::from("Toggle solver log line wrap"),
            category: String::from("Solver"),
            hint: String::from("[w]"),
            action: PaletteAction::ToggleLogWrap,
        });
        items.push(PaletteItem {
            id: String::from("action:splash"),
            label: String::from("Help & Keybinding Cheatsheet"),
            category: String::from("Help"),
            hint: String::from("[? / F1]"),
            action: PaletteAction::ToggleSplash,
        });
        if let Some(path) = self.resolve_active_solve_script_path() {
            items.push(PaletteItem {
                id: String::from("action:open_solve"),
                label: String::from("Open solve.py in $EDITOR"),
                category: String::from("Tool"),
                hint: String::from("[o]"),
                action: PaletteAction::ExecExternal(ExternalTool::Editor { path }),
            });
        }
        items.push(PaletteItem {
            id: String::from("action:shell"),
            label: String::from("Open interactive shell in workspace"),
            category: String::from("Tool"),
            hint: String::from("[s]"),
            action: PaletteAction::ExecExternal(ExternalTool::Shell {
                cwd: self.workspace_path.clone(),
            }),
        });
        for ch in &self.challenges {
            items.push(PaletteItem {
                id: format!("chall:{}", ch.id.as_str()),
                label: format!("{} ({} pts)", ch.name, ch.points),
                category: ch.canonical_category.clone(),
                hint: match ch.solve_state {
                    SolveState::SolvedByMe | SolveState::SolvedByTeam => String::from("solved"),
                    SolveState::Unsolved => String::from("open"),
                },
                action: PaletteAction::SelectChallenge(ch.id.as_str().to_owned()),
            });
            if let Some(conn) = &ch.connection_info {
                let safe_conn = sanitize_terminal_text(conn);
                if !safe_conn.trim().is_empty() {
                    items.push(PaletteItem {
                        id: format!("copy:{}", ch.id.as_str()),
                        label: format!("Copy connection for {}", ch.name),
                        category: String::from("Clipboard"),
                        hint: safe_conn.clone(),
                        action: PaletteAction::CopyConnection(safe_conn),
                    });
                }
            }
        }
        for v in &self.vault_entries {
            items.push(PaletteItem {
                id: format!("vault:{}", v.challenge_id),
                label: format!("Reveal vaulted flag for {}", v.challenge_name),
                category: String::from("Vault"),
                hint: v.masked_preview.clone(),
                action: PaletteAction::RevealVaultFlag(v.challenge_id.clone()),
            });
            if v.raw_flag.is_some() {
                items.push(PaletteItem {
                    id: format!("vault_copy:{}", v.challenge_id),
                    label: format!("Copy vaulted flag for {}", v.challenge_name),
                    category: String::from("Vault"),
                    hint: String::from("[y/c]"),
                    action: PaletteAction::CopyVaultFlag(v.challenge_id.clone()),
                });
            }
        }
        items.push(PaletteItem {
            id: String::from("action:quit"),
            label: String::from("Quit cockpit"),
            category: String::from("System"),
            hint: String::from("[q]"),
            action: PaletteAction::Quit,
        });
        items
    }

    pub(super) fn execute_palette_action(&mut self, action: PaletteAction) -> TuiEffect {
        match action {
            PaletteAction::SwitchTab(tab) => {
                self.switch_tab(tab);
                TuiEffect::None
            }
            PaletteAction::SelectTheme(name) => {
                self.select_theme_by_name(name);
                self.set_toast(format!("Theme switched to {name}"), false, self.now);
                TuiEffect::None
            }
            PaletteAction::SelectChallenge(id) => {
                self.switch_tab(Tab::Challenges);
                self.filter_query.clear();
                self.filter_cursor = usize::MAX;
                self.filter_category = None;
                self.filter_unsolved_only = false;
                self.filter_status = ChallengeStatusFilter::All;
                if let Some(pos) = self.challenges.iter().position(|c| c.id.as_str() == id) {
                    self.selected_challenge_idx = pos;
                    self.detail_scroll = 0;
                }
                TuiEffect::None
            }
            PaletteAction::CopyConnection(conn) => {
                TuiEffect::CopyClipboard(sanitize_terminal_text(&conn))
            }
            PaletteAction::CopyVaultFlag(cid) => self.copy_vault_flag_by_id(&cid),
            PaletteAction::RevealVaultFlag(cid) => {
                self.switch_tab(Tab::Vault);
                if let Some(pos) = self
                    .vault_entries
                    .iter()
                    .position(|v| v.challenge_id == cid)
                {
                    self.selected_vault_idx = pos;
                }
                self.pane_focus = PaneFocus::Secondary;
                self.reveal_vault_flag(cid, self.now);
                TuiEffect::None
            }
            PaletteAction::ExecExternal(tool) => TuiEffect::ExecExternal(tool),
            PaletteAction::ToggleFilterUnsolved => {
                self.filter_unsolved_only = !self.filter_unsolved_only;
                if self.filter_unsolved_only && self.filter_status == ChallengeStatusFilter::Solved
                {
                    self.filter_status = ChallengeStatusFilter::All;
                }
                self.clamp_selections();
                TuiEffect::None
            }
            PaletteAction::CycleChallengeStatusFilter => {
                self.cycle_status_filter();
                TuiEffect::None
            }
            PaletteAction::ToggleMouseCapture => self.toggle_mouse_capture(),
            PaletteAction::ToggleLogFollow => {
                self.toggle_log_follow();
                TuiEffect::None
            }
            PaletteAction::ToggleLogZoom => {
                self.active_tab = Tab::Solver;
                self.toggle_log_zoom();
                TuiEffect::None
            }
            PaletteAction::ToggleLogWrap => {
                self.toggle_log_wrap();
                TuiEffect::None
            }
            PaletteAction::ToggleSplash => {
                self.show_splash = !self.show_splash;
                self.splash_scroll = 0;
                TuiEffect::None
            }
            PaletteAction::RefreshWorkspace => {
                self.busy_spinner_active = true;
                TuiEffect::ReloadWorkspace
            }
            PaletteAction::Quit => {
                self.should_quit = true;
                TuiEffect::Exit
            }
        }
    }

    pub(super) fn handle_palette_key(&mut self, key: KeyEvent) -> TuiEffect {
        if is_backspace_key(&key) {
            self.palette.pop_char();
            return TuiEffect::None;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) {
            return match key.code {
                KeyCode::Char('a') => {
                    self.palette.cursor = 0;
                    TuiEffect::None
                }
                KeyCode::Char('e') => {
                    self.palette.cursor = usize::MAX;
                    TuiEffect::None
                }
                KeyCode::Char('u') => {
                    self.palette.clear_query();
                    TuiEffect::None
                }
                KeyCode::Char('w') => {
                    self.palette.delete_word();
                    TuiEffect::None
                }
                KeyCode::Char('n') => {
                    self.palette.move_down();
                    TuiEffect::None
                }
                KeyCode::Char('k') => {
                    self.palette.move_up();
                    TuiEffect::None
                }
                _ => TuiEffect::None,
            };
        }
        match key.code {
            KeyCode::Esc => {
                self.palette.close();
                TuiEffect::None
            }
            KeyCode::Up => {
                self.palette.move_up();
                TuiEffect::None
            }
            KeyCode::Down => {
                self.palette.move_down();
                TuiEffect::None
            }
            KeyCode::PageUp => {
                for _ in 0..5 {
                    self.palette.move_up();
                }
                TuiEffect::None
            }
            KeyCode::PageDown => {
                for _ in 0..5 {
                    self.palette.move_down();
                }
                TuiEffect::None
            }
            KeyCode::Left => {
                move_cursor_left(&self.palette.query, &mut self.palette.cursor);
                TuiEffect::None
            }
            KeyCode::Right => {
                move_cursor_right(&self.palette.query, &mut self.palette.cursor);
                TuiEffect::None
            }
            KeyCode::Home => {
                self.palette.cursor = 0;
                TuiEffect::None
            }
            KeyCode::End => {
                self.palette.cursor = usize::MAX;
                TuiEffect::None
            }
            KeyCode::Delete => {
                self.palette.delete_next_char();
                TuiEffect::None
            }
            KeyCode::Enter => {
                let chosen = self.palette.selected_item().map(|i| i.action.clone());
                self.palette.close();
                match chosen {
                    Some(act) => self.execute_palette_action(act),
                    None => TuiEffect::None,
                }
            }
            KeyCode::Char(ch) => {
                self.palette.push_char(ch);
                TuiEffect::None
            }
            _ => TuiEffect::None,
        }
    }

    pub(super) fn handle_theme_picker_key(&mut self, key: KeyEvent) -> TuiEffect {
        match key.code {
            KeyCode::Esc => {
                self.active_palette_idx = self.theme_picker_origin_idx;
                self.theme_picker_open = false;
                TuiEffect::None
            }
            KeyCode::Enter => {
                self.theme_picker_open = false;
                let name = self.active_palette_name();
                self.set_toast(format!("Active palette: {name}"), false, self.now);
                TuiEffect::None
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.cycle_theme(-1);
                TuiEffect::None
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.cycle_theme(1);
                TuiEffect::None
            }
            KeyCode::Home | KeyCode::Char('g') => {
                self.active_palette_idx = 0;
                TuiEffect::None
            }
            KeyCode::End | KeyCode::Char('G') => {
                self.active_palette_idx = ALL_PALETTE_NAMES.len().saturating_sub(1);
                TuiEffect::None
            }
            _ => TuiEffect::None,
        }
    }
}
