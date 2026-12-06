use super::input::{
    delete_next_grapheme, delete_prev_grapheme, delete_prev_word, insert_char_bounded,
    insert_str_bounded, is_backspace_key, move_cursor_left, move_cursor_right,
    sanitize_bounded_paste,
};
use super::models::{
    BotGlobalSummary, BotOnlySnapshot, BusEventRow, CATEGORY_FILTER_CYCLE, ChallengeStatusFilter,
    EventSeverity, LayoutTier, MAX_LOG_LINES, MAX_LOG_TOTAL_BYTES, PaneFocus, SolverPaneMode,
    SolverWorkerRow, StreamSource, SystemHealthSummary, TOAST_DURATION, Tab, ToastNotice,
    TuiEffect, TuiEvent, VAULT_REVEAL_DURATION, VaultEntry, VerificationSummary, WatchEventRow,
    WorkspaceSnapshot, normalize_category_filter,
};
use super::palette::{CommandPaletteState, MAX_PALETTE_QUERY_CHARS};
use crate::markdown::MarkdownCache;
use crate::terminal::ExternalTool;
use crate::theme::ALL_PALETTE_NAMES;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ctf_core::models::{Challenge, ContainerStatus, FlagState, ScoreboardEntry, TriageReport};
use ctf_core::sanitize::{
    sanitize_terminal_text, scrub_sensitive_text, validate_contained_rel_path,
};
use ctf_core::theme::lookup_palette;
use nucleo_matcher::pattern::{CaseMatching, Normalization, Pattern};
use nucleo_matcher::{Config as NucleoConfig, Matcher, Utf32Str};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::time::Instant;

struct ChallengeFilterCache {
    snapshot_revision: u64,
    challenges_len: usize,
    vault_len: usize,
    first_id: String,
    last_id: String,
    filter_query: String,
    filter_category: Option<String>,
    filter_unsolved_only: bool,
    filter_status: ChallengeStatusFilter,
    indices: Vec<usize>,
    matcher: Matcher,
}

impl Default for ChallengeFilterCache {
    fn default() -> Self {
        Self {
            snapshot_revision: u64::MAX,
            challenges_len: usize::MAX,
            vault_len: usize::MAX,
            first_id: String::new(),
            last_id: String::new(),
            filter_query: String::new(),
            filter_category: None,
            filter_unsolved_only: false,
            filter_status: ChallengeStatusFilter::All,
            indices: Vec::new(),
            matcher: Matcher::new(NucleoConfig::DEFAULT),
        }
    }
}

pub struct AppState {
    pub workspace_name: String,
    pub workspace_path: PathBuf,
    pub active_tab: Tab,
    pub pane_focus: PaneFocus,
    pub viewport_cols: u16,
    pub viewport_rows: u16,
    pub challenges: Vec<Challenge>,
    pub triage_by_id: HashMap<String, TriageReport>,
    pub verification_by_id: HashMap<String, VerificationSummary>,
    pub solver_workers: Vec<SolverWorkerRow>,
    pub bot_summary: BotGlobalSummary,
    pub watch_events: Vec<WatchEventRow>,
    pub vault_entries: Vec<VaultEntry>,
    pub scoreboard: Vec<ScoreboardEntry>,
    pub system: SystemHealthSummary,
    pub selected_challenge_idx: usize,
    pub selected_solver_idx: usize,
    pub selected_watch_idx: usize,
    pub selected_vault_idx: usize,
    pub selected_scoreboard_idx: usize,
    pub solver_pane_mode: SolverPaneMode,
    pub selected_pair_slot: Option<usize>,
    pub stream_source: StreamSource,
    pub show_handoff: bool,
    pub detail_scroll: u16,
    pub watch_detail_scroll: u16,
    pub vault_detail_scroll: u16,
    pub system_scroll: u16,
    pub splash_scroll: u16,
    pub log_scroll: usize,
    pub log_follow: bool,
    pub log_zoom: bool,
    pub log_wrap: bool,
    pub log_cursor_line: Option<usize>,
    pub log_search_active: bool,
    pub log_search_query: String,
    pub log_search_cursor: usize,
    pub log_search_filter_only: bool,
    pub filter_query: String,
    pub filter_cursor: usize,
    pub filter_category: Option<String>,
    pub filter_input_active: bool,
    pub filter_unsolved_only: bool,
    pub filter_status: ChallengeStatusFilter,
    pub watch_search_active: bool,
    pub watch_filter_query: String,
    pub watch_filter_cursor: usize,
    pub scoreboard_search_active: bool,
    pub scoreboard_filter_query: String,
    pub scoreboard_filter_cursor: usize,
    pub mouse_capture_enabled: bool,
    pub log_lines: VecDeque<String>,
    log_total_bytes: usize,
    pub palette: CommandPaletteState,
    pub active_palette_idx: usize,
    pub theme_picker_open: bool,
    pub theme_picker_origin_idx: usize,
    pub show_splash: bool,
    pub revealed_vault_id: Option<String>,
    pub vault_reveal_deadline: Option<Instant>,
    pub spinner_frame: usize,
    pub busy_spinner_active: bool,
    pub toast: Option<ToastNotice>,
    pub should_quit: bool,
    pub now: Instant,
    pub snapshot_revision: u64,
    pub markdown_cache: RefCell<MarkdownCache>,
    filter_cache: RefCell<ChallengeFilterCache>,
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState")
            .field("workspace_name", &self.workspace_name)
            .field("active_tab", &self.active_tab)
            .field("pane_focus", &self.pane_focus)
            .field("challenges_len", &self.challenges.len())
            .field("solver_workers_len", &self.solver_workers.len())
            .field("snapshot_revision", &self.snapshot_revision)
            .finish()
    }
}

impl AppState {
    pub fn new(workspace_path: PathBuf, theme_name: &str) -> Self {
        let workspace_name = workspace_path
            .file_name()
            .and_then(|n| n.to_str())
            .map(sanitize_terminal_text)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| String::from("workspace"));

        let resolved_name = lookup_palette(theme_name).name;
        let active_palette_idx = ALL_PALETTE_NAMES
            .iter()
            .position(|&name| name == resolved_name)
            .unwrap_or(0);

        let now = Instant::now();
        let system = SystemHealthSummary {
            workspace_path: workspace_path.clone(),
            ..SystemHealthSummary::default()
        };

        Self {
            workspace_name,
            workspace_path,
            active_tab: Tab::Challenges,
            pane_focus: PaneFocus::Primary,
            viewport_cols: 120,
            viewport_rows: 36,
            challenges: Vec::new(),
            triage_by_id: HashMap::new(),
            verification_by_id: HashMap::new(),
            solver_workers: Vec::new(),
            bot_summary: BotGlobalSummary::default(),
            watch_events: Vec::new(),
            vault_entries: Vec::new(),
            scoreboard: Vec::new(),
            system,
            selected_challenge_idx: 0,
            selected_solver_idx: 0,
            selected_watch_idx: 0,
            selected_vault_idx: 0,
            selected_scoreboard_idx: 0,
            solver_pane_mode: SolverPaneMode::PairsAndBus,
            selected_pair_slot: None,
            stream_source: StreamSource::Bus,
            show_handoff: false,
            detail_scroll: 0,
            watch_detail_scroll: 0,
            vault_detail_scroll: 0,
            system_scroll: 0,
            splash_scroll: 0,
            log_scroll: 0,
            log_follow: true,
            log_zoom: false,
            log_wrap: false,
            log_cursor_line: None,
            log_search_active: false,
            log_search_query: String::new(),
            log_search_cursor: usize::MAX,
            log_search_filter_only: false,
            filter_query: String::new(),
            filter_cursor: usize::MAX,
            filter_category: None,
            filter_input_active: false,
            filter_unsolved_only: false,
            filter_status: ChallengeStatusFilter::All,
            watch_search_active: false,
            watch_filter_query: String::new(),
            watch_filter_cursor: usize::MAX,
            scoreboard_search_active: false,
            scoreboard_filter_query: String::new(),
            scoreboard_filter_cursor: usize::MAX,
            mouse_capture_enabled: false,
            log_lines: VecDeque::with_capacity(256),
            log_total_bytes: 0,
            palette: CommandPaletteState::default(),
            active_palette_idx,
            theme_picker_open: false,
            theme_picker_origin_idx: active_palette_idx,
            show_splash: false,
            revealed_vault_id: None,
            vault_reveal_deadline: None,
            spinner_frame: 0,
            busy_spinner_active: false,
            toast: None,
            should_quit: false,
            now,
            snapshot_revision: 1,
            markdown_cache: RefCell::new(MarkdownCache::default()),
            filter_cache: RefCell::new(ChallengeFilterCache::default()),
        }
    }

    pub fn layout_tier(&self) -> LayoutTier {
        LayoutTier::from_width(self.viewport_cols)
    }

    pub fn is_text_input_active(&self) -> bool {
        self.palette.open
            || self.filter_input_active
            || self.log_search_active
            || self.watch_search_active
            || self.scoreboard_search_active
    }

    pub fn is_modal_open(&self) -> bool {
        self.palette.open
            || self.theme_picker_open
            || self.show_splash
            || self.is_text_input_active()
    }

    pub fn switch_tab(&mut self, tab: Tab) {
        if self.active_tab != tab {
            self.active_tab = tab;
            self.pane_focus = PaneFocus::Primary;
            if tab != Tab::Solver {
                self.log_zoom = false;
            }
        }
    }

    pub fn available_panes(&self) -> &'static [PaneFocus] {
        match self.active_tab {
            Tab::Challenges | Tab::Watch | Tab::Vault => {
                &[PaneFocus::Primary, PaneFocus::Secondary]
            }
            Tab::Solver => {
                if self.log_zoom {
                    &[PaneFocus::Tertiary]
                } else if self.show_handoff {
                    &[PaneFocus::Primary, PaneFocus::Secondary]
                } else {
                    &[PaneFocus::Primary, PaneFocus::Secondary, PaneFocus::Tertiary]
                }
            }
            Tab::Scoreboard | Tab::System => &[PaneFocus::Primary],
        }
    }

    pub fn cycle_pane_focus(&mut self, forward: bool) {
        let panes = self.available_panes();
        if panes.len() <= 1 {
            self.pane_focus = PaneFocus::Primary;
            return;
        }
        let pos = panes
            .iter()
            .position(|&p| p == self.pane_focus)
            .unwrap_or(0);
        let next_pos = if forward {
            pos.saturating_add(1) % panes.len()
        } else if pos == 0 {
            panes.len().saturating_sub(1)
        } else {
            pos.saturating_sub(1)
        };
        if let Some(&next_pane) = panes.get(next_pos) {
            self.pane_focus = next_pane;
        }
        if self.active_tab == Tab::Solver && !self.show_handoff {
            let compact = matches!(self.layout_tier(), LayoutTier::Compact | LayoutTier::Micro);
            match self.pane_focus {
                PaneFocus::Secondary => {
                    if compact
                        || matches!(
                            self.solver_pane_mode,
                            SolverPaneMode::BusFeed | SolverPaneMode::LogTail
                        )
                    {
                        self.solver_pane_mode = SolverPaneMode::PairsOnly;
                    }
                }
                PaneFocus::Tertiary => {
                    if self.solver_pane_mode == SolverPaneMode::PairsOnly || compact {
                        self.solver_pane_mode = if matches!(self.stream_source, StreamSource::Bus) {
                            SolverPaneMode::BusFeed
                        } else {
                            SolverPaneMode::LogTail
                        };
                    }
                }
                PaneFocus::Primary => {}
            }
        }
    }

    fn preserve_bus_scroll_anchor(&mut self, prev_worker_id: Option<&str>, prev_last_seq: Option<u64>) {
        if self.log_follow || !self.is_showing_bus_feed() {
            return;
        }
        let Some(old_cid) = prev_worker_id else {
            return;
        };
        let Some(old_seq) = prev_last_seq else {
            return;
        };
        let Some(worker) = self.selected_solver_worker() else {
            return;
        };
        if worker.challenge_id != old_cid {
            return;
        }
        let new_count = worker
            .recent_bus
            .iter()
            .filter(|ev| match self.selected_pair_slot {
                Some(slot) => ev.slot_index.is_none() || ev.slot_index == Some(slot),
                None => true,
            })
            .filter(|ev| ev.seq > old_seq)
            .count();
        if new_count > 0 {
            let total = worker.recent_bus.len();
            self.log_scroll = self
                .log_scroll
                .saturating_add(new_count)
                .min(total.saturating_sub(1));
        }
    }

    pub fn apply_snapshot(&mut self, snapshot: WorkspaceSnapshot) {
        let prev_challenge_id = self
            .selected_challenge()
            .map(|c| c.id.as_str().to_owned());
        let prev_solver_id = self
            .selected_solver_worker()
            .map(|w| w.challenge_id.clone());
        let prev_bus_last_seq = self
            .selected_solver_worker()
            .and_then(|w| w.recent_bus.last().map(|ev| ev.seq));
        let prev_vault_id = self
            .vault_entries
            .get(self.selected_vault_idx)
            .map(|v| v.challenge_id.clone());

        if !snapshot.workspace_name.is_empty() {
            self.workspace_name = sanitize_terminal_text(&snapshot.workspace_name);
        }
        self.challenges = snapshot.challenges;
        self.triage_by_id = snapshot.triage_by_id;
        self.verification_by_id = snapshot.verification_by_id;
        self.solver_workers = snapshot.solver_workers;
        self.bot_summary = snapshot.bot_summary;
        self.watch_events = snapshot.watch_events;
        self.vault_entries = snapshot.vault_entries;
        self.scoreboard = snapshot.scoreboard;
        self.system = snapshot.system;
        self.snapshot_revision = self.snapshot_revision.saturating_add(1);

        if let Some(cid) = prev_challenge_id
            && let Some(pos) = self.with_filtered_challenge_indices(|indices| {
                indices.iter().position(|&real_idx| {
                    self.challenges
                        .get(real_idx)
                        .is_some_and(|c| c.id.as_str() == cid)
                })
            })
        {
            self.selected_challenge_idx = pos;
        }
        if let Some(ref sid) = prev_solver_id
            && let Some(pos) = self
                .solver_workers
                .iter()
                .position(|w| w.challenge_id == *sid)
        {
            self.selected_solver_idx = pos;
        }
        if let Some(vid) = prev_vault_id
            && let Some(pos) = self.vault_entries.iter().position(|v| v.challenge_id == vid)
        {
            self.selected_vault_idx = pos;
        }
        self.preserve_bus_scroll_anchor(prev_solver_id.as_deref(), prev_bus_last_seq);
        self.clamp_selections();
    }

    pub fn apply_bot_snapshot(&mut self, bot: BotOnlySnapshot) {
        let prev_solver_id = self
            .selected_solver_worker()
            .map(|w| w.challenge_id.clone());
        let prev_bus_last_seq = self
            .selected_solver_worker()
            .and_then(|w| w.recent_bus.last().map(|ev| ev.seq));

        let prev_by_cid: HashMap<
            String,
            (
                &crate::app::WorkerStageSummary,
                Option<&VerificationSummary>,
                Option<i64>,
            ),
        > = self
            .solver_workers
            .iter()
            .map(|w| {
                (
                    w.challenge_id.clone(),
                    (&w.stage_summary, w.verification.as_ref(), w.started_at_unix),
                )
            })
            .collect();
        let mut merged = bot.bot_workers;
        for w in &mut merged {
            if let Some((prev_stage, prev_ver, prev_started)) = prev_by_cid.get(&w.challenge_id) {
                let same_run = match (w.started_at_unix, *prev_started) {
                    (Some(cur), Some(old)) => cur == old,
                    _ => true,
                };
                let same_plan = match (&w.stage_summary.plan_id, &prev_stage.plan_id) {
                    (Some(cur), Some(old)) => cur == old,
                    _ => true,
                };
                if same_run && same_plan {
                    if !w.stage_summary.is_active() {
                        w.stage_summary = (*prev_stage).clone();
                    } else {
                        w.stage_summary.merge_from(prev_stage);
                    }
                }
                if w.verification.is_none() {
                    if same_run && prev_ver.is_some() {
                        w.verification = (*prev_ver).cloned();
                    } else {
                        w.verification = self.verification_by_id.get(&w.challenge_id).cloned();
                    }
                }
            } else if w.verification.is_none() {
                w.verification = self.verification_by_id.get(&w.challenge_id).cloned();
            }
        }
        let bot_cids: HashSet<&str> = merged.iter().map(|w| w.challenge_id.as_str()).collect();
        let preserved: Vec<SolverWorkerRow> = self
            .solver_workers
            .iter()
            .filter(|w| w.worker_dir.is_none() && !bot_cids.contains(w.challenge_id.as_str()))
            .cloned()
            .collect();
        merged.extend(preserved);
        merged.sort_by(|a, b| {
            b.is_running()
                .cmp(&a.is_running())
                .then_with(|| a.challenge_id.cmp(&b.challenge_id))
        });
        let mut summary = bot.bot_summary;
        summary.total_challenges = merged.len();
        summary.active_challenges = merged.iter().filter(|w| w.is_running()).count();
        summary.solved_count = merged.iter().filter(|w| w.status == "solved").count();
        summary.active_pairs = merged
            .iter()
            .filter(|w| w.is_running())
            .map(|w| w.effective_pair_count().max(1))
            .sum();
        summary.total_tokens = merged.iter().map(|w| w.tokens_used).sum();
        summary.peak_wall_ms = merged.iter().map(|w| w.wall_ms).max().unwrap_or(0);
        summary.total_vetoes_issued = merged.iter().map(|w| w.vetoes_issued).sum();
        summary.total_vetoes_accepted = merged.iter().map(|w| w.vetoes_accepted).sum();
        summary.total_filter_blocks = merged.iter().map(|w| w.filter_blocks).sum();
        summary.total_filter_recoveries = merged.iter().map(|w| w.filter_recoveries).sum();
        summary.total_opencode_rotations = merged.iter().map(|w| w.opencode_rotations).sum();
        summary.open_world_challenges = merged.iter().filter(|w| w.open_world_mode).count();
        summary.total_stages_planned = merged.iter().map(|w| w.stage_summary.total_stages).sum();
        summary.total_stages_verified = merged.iter().map(|w| w.stage_summary.verified_stages).sum();
        summary.total_stages_escalated = merged
            .iter()
            .map(|w| w.stage_summary.escalated_stages)
            .sum();
        summary.total_stages_failed = merged.iter().map(|w| w.stage_summary.failed_stages).sum();
        let mut verified_ids: HashSet<&str> = self
            .verification_by_id
            .iter()
            .filter_map(|(cid, v)| v.verified.then_some(cid.as_str()))
            .collect();
        for w in &merged {
            if w.verification.as_ref().is_some_and(|v| v.verified) {
                verified_ids.insert(w.challenge_id.as_str());
            }
        }
        summary.verified_receipts = verified_ids.len();
        self.solver_workers = merged;
        self.bot_summary = summary;
        self.snapshot_revision = self.snapshot_revision.saturating_add(1);
        if let Some(ref sid) = prev_solver_id
            && let Some(pos) = self
                .solver_workers
                .iter()
                .position(|w| w.challenge_id == *sid)
        {
            self.selected_solver_idx = pos;
        }
        self.preserve_bus_scroll_anchor(prev_solver_id.as_deref(), prev_bus_last_seq);
        self.clamp_selections();
        if self.show_handoff
            && !self
                .selected_solver_worker()
                .is_some_and(SolverWorkerRow::has_handoff_report)
        {
            self.show_handoff = false;
        }
    }

    pub fn cycle_category_filter(&mut self) {
        self.filter_category = match self.filter_category.as_deref() {
            None => Some(String::from("web")),
            Some(cur) => {
                let next_idx = CATEGORY_FILTER_CYCLE
                    .iter()
                    .position(|&c| c == cur)
                    .map(|idx| idx.saturating_add(1));
                next_idx
                    .and_then(|i| CATEGORY_FILTER_CYCLE.get(i).copied())
                    .map(str::to_owned)
            }
        };
        self.clamp_selections();
    }

    pub fn cycle_status_filter(&mut self) {
        self.filter_status = self.filter_status.cycle();
        self.filter_unsolved_only = self.filter_status == ChallengeStatusFilter::Unsolved;
        self.clamp_selections();
        self.set_toast(
            format!("Status filter: {}", self.filter_status.label()),
            false,
            self.now,
        );
    }

    pub fn toggle_mouse_capture(&mut self) -> TuiEffect {
        self.mouse_capture_enabled = !self.mouse_capture_enabled;
        let msg = if self.mouse_capture_enabled {
            "Mouse capture: ON (Shift+drag to select text)"
        } else {
            "Mouse capture: OFF (native terminal copy/paste)"
        };
        self.set_toast(msg, false, self.now);
        TuiEffect::SetMouseCapture(self.mouse_capture_enabled)
    }

    pub fn toggle_log_follow(&mut self) {
        self.log_follow = !self.log_follow;
        if self.log_follow {
            self.log_scroll = 0;
            self.log_cursor_line = None;
            self.set_toast("Log follow: LIVE", false, self.now);
        } else {
            self.set_toast("Log follow: PAUSED (scroll anchored)", false, self.now);
        }
    }

    pub fn toggle_log_zoom(&mut self) {
        self.log_zoom = !self.log_zoom;
        if self.log_zoom {
            self.pane_focus = PaneFocus::Tertiary;
        } else {
            self.pane_focus = PaneFocus::Primary;
        }
    }

    pub fn toggle_log_wrap(&mut self) {
        self.log_wrap = !self.log_wrap;
        let msg = if self.log_wrap {
            "Log wrap: ON"
        } else {
            "Log wrap: OFF"
        };
        self.set_toast(msg, false, self.now);
    }

    pub fn selected_solver_worker(&self) -> Option<&SolverWorkerRow> {
        self.solver_workers.get(self.selected_solver_idx)
    }

    pub fn solver_worker_for(&self, challenge_id: &str) -> Option<&SolverWorkerRow> {
        self.solver_workers
            .iter()
            .find(|w| w.challenge_id == challenge_id)
    }

    pub fn has_active_bot_for(&self, challenge_id: &str) -> bool {
        self.solver_workers
            .iter()
            .any(|w| w.challenge_id == challenge_id && w.is_running())
    }

    pub fn is_showing_bus_feed(&self) -> bool {
        matches!(self.stream_source, StreamSource::Bus)
            && self
                .selected_solver_worker()
                .is_some_and(|w| !w.recent_bus.is_empty())
    }

    pub fn log_line_matches_search(line: &str, query: &str) -> bool {
        let trimmed = query.trim();
        if trimmed.is_empty() {
            return true;
        }
        let low_line = line.to_ascii_lowercase();
        if let Some(neg) = trimmed.strip_prefix('!') {
            let needle = neg.trim().to_ascii_lowercase();
            if needle.is_empty() {
                return true;
            }
            !low_line.contains(&needle)
        } else {
            let needle = trimmed.to_ascii_lowercase();
            low_line.contains(&needle)
        }
    }

    pub fn is_error_like_log_line(line: &str) -> bool {
        let low = line.to_ascii_lowercase();
        const NEEDLES: [&str; 14] = [
            "error",
            "fail",
            "veto",
            "filter",
            "traceback",
            "panic",
            "exception",
            "denied",
            "timeout",
            "refused",
            "crash",
            "blocked",
            "quarantine",
            "stage_fail",
        ];
        NEEDLES.iter().any(|needle| low.contains(needle))
    }

    pub fn is_error_like_bus_event(ev: &BusEventRow) -> bool {
        ev.severity == EventSeverity::Error
            || matches!(
                ev.kind.as_str(),
                "VETO" | "FORCE_PIVOT" | "STAGE_FAIL" | "FILTER_BLOCK"
            )
            || Self::is_error_like_log_line(&ev.summary)
    }

    pub fn active_feed_lines(&self) -> Vec<(usize, String, bool)> {
        let query = self.log_search_query.trim();
        let filter_only = self.log_search_filter_only && !query.is_empty();
        if self.is_showing_bus_feed() {
            let Some(worker) = self.selected_solver_worker() else {
                return Vec::new();
            };
            worker
                .recent_bus
                .iter()
                .filter(|ev| match self.selected_pair_slot {
                    Some(slot) => ev.slot_index.is_none() || ev.slot_index == Some(slot),
                    None => true,
                })
                .enumerate()
                .filter_map(|(idx, ev)| {
                    let text = format!(
                        "#{} {} e{} [{}] {} {}",
                        ev.seq, ev.timestamp, ev.epoch, ev.actor, ev.kind, ev.summary
                    );
                    if filter_only && !Self::log_line_matches_search(&text, query) {
                        return None;
                    }
                    Some((idx, text, Self::is_error_like_bus_event(ev)))
                })
                .collect()
        } else {
            self.log_lines
                .iter()
                .enumerate()
                .filter_map(|(idx, line)| {
                    if filter_only && !Self::log_line_matches_search(line, query) {
                        return None;
                    }
                    Some((idx, line.clone(), Self::is_error_like_log_line(line)))
                })
                .collect()
        }
    }

    pub fn filtered_watch_indices(&self) -> Vec<usize> {
        let trimmed = self.watch_filter_query.trim();
        if trimmed.is_empty() {
            return (0..self.watch_events.len()).collect();
        }
        let needle = trimmed.to_ascii_lowercase();
        self.watch_events
            .iter()
            .enumerate()
            .filter_map(|(idx, ev)| {
                let matches = ev.challenge_name.to_ascii_lowercase().contains(&needle)
                    || ev.detail.to_ascii_lowercase().contains(&needle)
                    || ev.kind.to_ascii_lowercase().contains(&needle);
                matches.then_some(idx)
            })
            .collect()
    }

    pub fn selected_watch_event(&self) -> Option<&WatchEventRow> {
        let indices = self.filtered_watch_indices();
        let real_idx = indices.get(self.selected_watch_idx).copied()?;
        self.watch_events.get(real_idx)
    }

    pub fn filtered_scoreboard_indices(&self) -> Vec<usize> {
        let trimmed = self.scoreboard_filter_query.trim();
        if trimmed.is_empty() {
            return (0..self.scoreboard.len()).collect();
        }
        let needle = trimmed.to_ascii_lowercase();
        self.scoreboard
            .iter()
            .enumerate()
            .filter_map(|(idx, row)| {
                row.team_name
                    .to_ascii_lowercase()
                    .contains(&needle)
                    .then_some(idx)
            })
            .collect()
    }

    pub fn selected_scoreboard_entry(&self) -> Option<&ScoreboardEntry> {
        let indices = self.filtered_scoreboard_indices();
        let real_idx = indices.get(self.selected_scoreboard_idx).copied()?;
        self.scoreboard.get(real_idx)
    }

    pub fn tick_deadlines(&mut self, now: Instant) -> bool {
        self.now = now;
        let mut changed = self.check_vault_expiry(now);
        if let Some(toast) = &self.toast
            && toast.expires_at.is_some_and(|exp| now >= exp)
        {
            self.toast = None;
            changed = true;
        }
        changed
    }

    pub fn clear_log_lines(&mut self) {
        self.log_lines.clear();
        self.log_total_bytes = 0;
        self.log_scroll = 0;
        self.log_cursor_line = None;
    }

    pub fn push_log_line(&mut self, line: String) {
        let prev_len = self.log_lines.len();
        if prev_len == 0 {
            self.log_total_bytes = 0;
        }
        let mut clean = sanitize_terminal_text(&line);
        for entry in &self.vault_entries {
            if let Some(secret) = &entry.raw_flag {
                let raw = secret.expose_secret().trim();
                if !raw.is_empty() && clean.contains(raw) {
                    clean = clean.replace(raw, &entry.masked_preview);
                }
            }
        }
        let scrubbed = scrub_sensitive_text(&clean, None, None);
        let mut final_line = sanitize_terminal_text(&scrubbed);
        if final_line.len() > MAX_LOG_TOTAL_BYTES {
            let mut end = MAX_LOG_TOTAL_BYTES;
            while end > 0 && !final_line.is_char_boundary(end) {
                end = end.saturating_sub(1);
            }
            final_line.truncate(end);
        }
        let line_bytes = final_line.len();
        let mut evicted_count = 0usize;
        while !self.log_lines.is_empty()
            && (self.log_lines.len() >= MAX_LOG_LINES
                || self.log_total_bytes.saturating_add(line_bytes) > MAX_LOG_TOTAL_BYTES)
        {
            if let Some(evicted) = self.log_lines.pop_front() {
                self.log_total_bytes = self.log_total_bytes.saturating_sub(evicted.len());
                evicted_count = evicted_count.saturating_add(1);
            }
        }
        self.log_total_bytes = self.log_total_bytes.saturating_add(line_bytes);
        self.log_lines.push_back(final_line);
        if evicted_count > 0
            && let Some(cursor) = self.log_cursor_line
        {
            self.log_cursor_line = cursor.checked_sub(evicted_count);
        }
        if !self.log_follow && prev_len > 0 {
            self.log_scroll = self
                .log_scroll
                .saturating_add(1)
                .min(self.log_lines.len().saturating_sub(1));
        } else if self.log_scroll > self.log_lines.len() {
            self.log_scroll = self.log_lines.len();
        }
    }

    fn challenge_matches_filters(&self, ch: &Challenge) -> bool {
        if self.filter_unsolved_only && ch.solve_state.is_solved() {
            return false;
        }
        match self.filter_status {
            ChallengeStatusFilter::All => {}
            ChallengeStatusFilter::Unsolved => {
                if ch.solve_state.is_solved() {
                    return false;
                }
            }
            ChallengeStatusFilter::Solved => {
                if !ch.solve_state.is_solved() {
                    return false;
                }
            }
            ChallengeStatusFilter::Hoarded => {
                let in_vault = self
                    .vault_entries
                    .iter()
                    .any(|v| v.challenge_id == ch.id.as_str());
                if !matches!(ch.flag_state, FlagState::Hoarded) && !in_vault {
                    return false;
                }
            }
        }
        if let Some(target_cat) = self.filter_category.as_deref()
            && normalize_category_filter(&ch.canonical_category) != target_cat
        {
            return false;
        }
        true
    }

    fn ensure_filter_cache(&self) {
        let first_id = self
            .challenges
            .first()
            .map(|c| c.id.as_str())
            .unwrap_or("");
        let last_id = self
            .challenges
            .last()
            .map(|c| c.id.as_str())
            .unwrap_or("");
        let mut cache = self.filter_cache.borrow_mut();
        if cache.snapshot_revision == self.snapshot_revision
            && cache.challenges_len == self.challenges.len()
            && cache.vault_len == self.vault_entries.len()
            && cache.first_id == first_id
            && cache.last_id == last_id
            && cache.filter_query == self.filter_query
            && cache.filter_category == self.filter_category
            && cache.filter_unsolved_only == self.filter_unsolved_only
            && cache.filter_status == self.filter_status
        {
            return;
        }

        cache.snapshot_revision = self.snapshot_revision;
        cache.challenges_len = self.challenges.len();
        cache.vault_len = self.vault_entries.len();
        cache.first_id.clear();
        cache.first_id.push_str(first_id);
        cache.last_id.clear();
        cache.last_id.push_str(last_id);
        cache.filter_query.clear();
        cache.filter_query.push_str(&self.filter_query);
        cache.filter_category = self.filter_category.clone();
        cache.filter_unsolved_only = self.filter_unsolved_only;
        cache.filter_status = self.filter_status;
        cache.indices.clear();

        let trimmed = self.filter_query.trim();
        if trimmed.is_empty() {
            for (idx, ch) in self.challenges.iter().enumerate() {
                if !self.challenge_matches_filters(ch) {
                    continue;
                }
                cache.indices.push(idx);
            }
            return;
        }

        let pattern = Pattern::parse(trimmed, CaseMatching::Ignore, Normalization::Smart);
        let mut scratch = Vec::new();
        let mut scored: Vec<(usize, u32)> = Vec::new();
        for (idx, ch) in self.challenges.iter().enumerate() {
            if !self.challenge_matches_filters(ch) {
                continue;
            }
            let hay = format!(
                "{} {} {} {}",
                ch.name,
                ch.category,
                ch.canonical_category,
                ch.tags.join(" ")
            );
            scratch.clear();
            let utf32 = Utf32Str::new(&hay, &mut scratch);
            if let Some(score) = pattern.score(utf32, &mut cache.matcher) {
                scored.push((idx, score));
            }
        }
        scored.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        cache.indices.extend(scored.into_iter().map(|(idx, _)| idx));
    }

    pub fn with_filtered_challenge_indices<R>(&self, f: impl FnOnce(&[usize]) -> R) -> R {
        self.ensure_filter_cache();
        let cache = self.filter_cache.borrow();
        f(&cache.indices)
    }

    pub fn filtered_challenge_indices(&self) -> Vec<usize> {
        self.with_filtered_challenge_indices(|slice| slice.to_vec())
    }

    pub fn selected_challenge(&self) -> Option<&Challenge> {
        let real_idx = self.with_filtered_challenge_indices(|indices| {
            indices.get(self.selected_challenge_idx).copied()
        })?;
        self.challenges.get(real_idx)
    }

    pub fn solve_summary(&self) -> (usize, usize, usize, usize) {
        let total = self.challenges.len();
        let mut solved = 0usize;
        let mut hoarded = 0usize;
        let mut containers = 0usize;
        for ch in &self.challenges {
            if ch.solve_state.is_solved() {
                solved = solved.saturating_add(1);
            }
            if matches!(ch.flag_state, FlagState::Hoarded) {
                hoarded = hoarded.saturating_add(1);
            }
            if ch.container.as_ref().is_some_and(|c| {
                matches!(
                    c.status,
                    ContainerStatus::Running | ContainerStatus::Starting
                )
            }) {
                containers = containers.saturating_add(1);
            }
        }
        (
            solved,
            total,
            hoarded.max(self.vault_entries.len()),
            containers,
        )
    }

    pub fn reveal_vault_flag(&mut self, challenge_id: String, now: Instant) {
        self.revealed_vault_id = Some(challenge_id);
        self.vault_reveal_deadline = Some(now + VAULT_REVEAL_DURATION);
        self.now = now;
    }

    pub fn is_vault_flag_revealed(&self, challenge_id: &str) -> bool {
        self.revealed_vault_id.as_deref() == Some(challenge_id)
            && self
                .vault_reveal_deadline
                .is_none_or(|deadline| self.now < deadline)
    }

    pub fn toggle_vault_flag_reveal(&mut self, challenge_id: String) {
        if self.is_vault_flag_revealed(&challenge_id) {
            self.revealed_vault_id = None;
            self.vault_reveal_deadline = None;
            self.set_toast("Vault flag masked", false, self.now);
        } else {
            self.revealed_vault_id = Some(challenge_id);
            self.vault_reveal_deadline = None;
            self.set_toast("Vault flag revealed ([Esc] or [v] to mask)", false, self.now);
        }
    }

    pub fn copy_vault_flag_by_id(&mut self, challenge_id: &str) -> TuiEffect {
        let raw_opt = self
            .vault_entries
            .iter()
            .find(|v| v.challenge_id == challenge_id)
            .and_then(|v| v.raw_flag.as_ref())
            .map(|s| sanitize_terminal_text(s.expose_secret().trim()));
        if let Some(flag) = raw_opt
            && !flag.is_empty()
        {
            return TuiEffect::CopyClipboard(flag);
        }
        self.set_toast("No raw flag stored for selected entry", true, self.now);
        TuiEffect::None
    }

    pub fn resolve_challenge_dir(&self, challenge_id: &str) -> Option<PathBuf> {
        let ch = self
            .challenges
            .iter()
            .find(|c| c.id.as_str() == challenge_id)?;
        let dir = ch.local_dir.as_deref()?;
        validate_contained_rel_path(&self.workspace_path, Path::new(dir)).ok()
    }

    pub fn resolve_challenge_solve_script(&self, challenge_id: &str) -> Option<PathBuf> {
        let chal_dir = self.resolve_challenge_dir(challenge_id)?;
        validate_contained_rel_path(&chal_dir, Path::new("solver/solve.py")).ok()
    }

    pub fn resolve_active_solve_script_path(&self) -> Option<PathBuf> {
        let cid = match self.active_tab {
            Tab::Challenges => self.selected_challenge().map(|c| c.id.as_str().to_owned()),
            Tab::Solver => self
                .selected_solver_worker()
                .map(|w| w.challenge_id.clone()),
            Tab::Vault => self
                .vault_entries
                .get(self.selected_vault_idx)
                .map(|v| v.challenge_id.clone()),
            Tab::Watch | Tab::Scoreboard | Tab::System => None,
        }?;
        self.resolve_challenge_solve_script(&cid)
    }

    pub fn check_vault_expiry(&mut self, now: Instant) -> bool {
        if let Some(deadline) = self.vault_reveal_deadline
            && now >= deadline
        {
            self.revealed_vault_id = None;
            self.vault_reveal_deadline = None;
            return true;
        }
        false
    }

    pub fn vault_remaining_secs(&self, now: Instant) -> Option<u64> {
        let deadline = self.vault_reveal_deadline?;
        if now >= deadline {
            None
        } else {
            let rem = deadline.saturating_duration_since(now);
            Some(rem.as_secs().saturating_add(u64::from(rem.subsec_millis() > 0)))
        }
    }

    pub fn has_spinner_animation(&self) -> bool {
        self.busy_spinner_active || self.solver_workers.iter().any(SolverWorkerRow::is_running)
    }

    pub fn earliest_deadline(&self) -> Option<Instant> {
        let toast_exp = self.toast.as_ref().and_then(|t| t.expires_at);
        match (self.vault_reveal_deadline, toast_exp) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    pub fn has_active_animation(&self) -> bool {
        self.has_spinner_animation() || self.earliest_deadline().is_some()
    }

    pub fn set_toast(&mut self, message: impl Into<String>, is_error: bool, now: Instant) {
        self.toast = Some(ToastNotice {
            message: sanitize_terminal_text(&message.into()),
            is_error,
            expires_at: Some(now + TOAST_DURATION),
        });
    }

    pub(super) fn clamp_selections(&mut self) {
        let chall_len = self.with_filtered_challenge_indices(|s| s.len());
        if chall_len == 0 {
            self.selected_challenge_idx = 0;
        } else if self.selected_challenge_idx >= chall_len {
            self.selected_challenge_idx = chall_len.saturating_sub(1);
        }
        if self.solver_workers.is_empty() {
            self.selected_solver_idx = 0;
            self.selected_pair_slot = None;
        } else if self.selected_solver_idx >= self.solver_workers.len() {
            self.selected_solver_idx = self.solver_workers.len().saturating_sub(1);
        }
        if let Some(slot) = self.selected_pair_slot
            && self
                .solver_workers
                .get(self.selected_solver_idx)
                .is_some_and(|w| w.effective_pair_count() > 0 && slot >= w.effective_pair_count())
        {
            self.selected_pair_slot = None;
        }
        let watch_len = self.filtered_watch_indices().len();
        if watch_len == 0 {
            self.selected_watch_idx = 0;
        } else if self.selected_watch_idx >= watch_len {
            self.selected_watch_idx = watch_len.saturating_sub(1);
        }
        if self.vault_entries.is_empty() {
            self.selected_vault_idx = 0;
        } else if self.selected_vault_idx >= self.vault_entries.len() {
            self.selected_vault_idx = self.vault_entries.len().saturating_sub(1);
        }
        let sb_len = self.filtered_scoreboard_indices().len();
        if sb_len == 0 {
            self.selected_scoreboard_idx = 0;
        } else if self.selected_scoreboard_idx >= sb_len {
            self.selected_scoreboard_idx = sb_len.saturating_sub(1);
        }
    }

    fn parse_netcat_target(connection_info: &str) -> Option<(String, u16)> {
        let tokens: Vec<&str> = connection_info.split_whitespace().collect();
        for window in tokens.windows(3) {
            if let [cmd, host, port_str] = window
                && matches!(cmd.to_ascii_lowercase().as_str(), "nc" | "ncat" | "netcat")
                && let Ok(port) = port_str.parse::<u16>()
                && port > 0
            {
                return Some(((*host).to_owned(), port));
            }
        }
        for tok in tokens {
            if let Some((host, port_str)) = tok.rsplit_once(':')
                && !host.is_empty()
                && !host.contains('/')
                && let Ok(port) = port_str.parse::<u16>()
                && port > 0
            {
                return Some((host.to_owned(), port));
            }
        }
        None
    }

    fn half_page_step(&self) -> usize {
        usize::from(self.viewport_rows.saturating_sub(6) / 2).max(4)
    }

    fn max_log_feed_len(&self) -> usize {
        let bus_len = self
            .selected_solver_worker()
            .map_or(0, |w| w.recent_bus.len());
        self.log_lines.len().max(bus_len)
    }

    fn scroll_log_up(&mut self, lines: usize) {
        let max_len = self.max_log_feed_len();
        self.log_follow = false;
        self.log_scroll = self.log_scroll.saturating_add(lines).min(max_len);
    }

    fn scroll_log_down(&mut self, lines: usize) {
        self.log_scroll = self.log_scroll.saturating_sub(lines);
        if self.log_scroll == 0 {
            self.log_follow = true;
            self.log_cursor_line = None;
        }
    }

    fn move_solver_pair_slot(&mut self, forward: bool) -> TuiEffect {
        let count = self
            .selected_solver_worker()
            .map_or(0, SolverWorkerRow::effective_pair_count);
        if count == 0 {
            self.selected_pair_slot = None;
            return TuiEffect::None;
        }
        let next = if forward {
            match self.selected_pair_slot {
                None => 0,
                Some(slot) => slot.saturating_add(1) % count,
            }
        } else {
            match self.selected_pair_slot {
                Some(0) | None => count.saturating_sub(1),
                Some(slot) => slot.saturating_sub(1).min(count.saturating_sub(1)),
            }
        };
        self.selected_pair_slot = Some(next);
        self.log_scroll = 0;
        self.log_follow = true;
        self.log_cursor_line = None;
        self.reattach_active_slot_stream(next)
    }

    fn move_list_selection(&mut self, delta: isize) -> TuiEffect {
        let challenge_len = if self.active_tab == Tab::Challenges {
            self.with_filtered_challenge_indices(|s| s.len())
        } else {
            0
        };
        let watch_len = if self.active_tab == Tab::Watch {
            self.filtered_watch_indices().len()
        } else {
            0
        };
        let sb_len = if self.active_tab == Tab::Scoreboard {
            self.filtered_scoreboard_indices().len()
        } else {
            0
        };
        let prev_solver_idx = self.selected_solver_idx;
        let prev_vault_idx = self.selected_vault_idx;
        let (sel, len) = match self.active_tab {
            Tab::Challenges => (&mut self.selected_challenge_idx, challenge_len),
            Tab::Solver => (&mut self.selected_solver_idx, self.solver_workers.len()),
            Tab::Watch => (&mut self.selected_watch_idx, watch_len),
            Tab::Vault => (&mut self.selected_vault_idx, self.vault_entries.len()),
            Tab::Scoreboard => (&mut self.selected_scoreboard_idx, sb_len),
            Tab::System => return TuiEffect::None,
        };
        if len == 0 {
            *sel = 0;
            return TuiEffect::None;
        }
        let cur = isize::try_from(*sel).unwrap_or(0);
        let max_idx = isize::try_from(len.saturating_sub(1)).unwrap_or(0);
        let next = (cur + delta).clamp(0, max_idx);
        *sel = usize::try_from(next).unwrap_or(0);
        match self.active_tab {
            Tab::Challenges => {
                self.detail_scroll = 0;
                TuiEffect::None
            }
            Tab::Watch => {
                self.watch_detail_scroll = 0;
                TuiEffect::None
            }
            Tab::Vault => {
                if self.selected_vault_idx != prev_vault_idx {
                    self.vault_detail_scroll = 0;
                    if self.vault_reveal_deadline.is_none() {
                        self.revealed_vault_id = None;
                    }
                }
                TuiEffect::None
            }
            Tab::Solver => {
                if self.selected_solver_idx != prev_solver_idx {
                    self.on_solver_worker_changed()
                } else {
                    TuiEffect::None
                }
            }
            Tab::Scoreboard | Tab::System => TuiEffect::None,
        }
    }

    fn on_solver_worker_changed(&mut self) -> TuiEffect {
        self.log_scroll = 0;
        self.log_follow = true;
        self.log_cursor_line = None;
        self.detail_scroll = 0;
        if self.show_handoff
            && !self
                .selected_solver_worker()
                .is_some_and(SolverWorkerRow::has_handoff_report)
        {
            self.show_handoff = false;
        }
        if let Some(slot) = self.selected_pair_slot
            && self
                .solver_workers
                .get(self.selected_solver_idx)
                .is_some_and(|w| w.effective_pair_count() > 0 && slot >= w.effective_pair_count())
        {
            self.selected_pair_slot = None;
        }
        self.reattach_selected_worker_stream()
    }

    fn reattach_selected_worker_stream(&mut self) -> TuiEffect {
        self.clear_log_lines();
        let Some(worker) = self.selected_solver_worker() else {
            return TuiEffect::None;
        };
        let target_path = match self.stream_source {
            StreamSource::Bus => {
                if worker.recent_bus.is_empty() {
                    worker.resolve_stream_path(StreamSource::Bus)
                } else {
                    None
                }
            }
            StreamSource::SolverSlot(slot) => worker
                .resolve_stream_path(StreamSource::SolverSlot(slot))
                .or_else(|| worker.resolve_stream_path(StreamSource::SolverSlot(0))),
            StreamSource::ScoutSlot(slot) => worker
                .resolve_stream_path(StreamSource::ScoutSlot(slot))
                .or_else(|| worker.resolve_stream_path(StreamSource::ScoutSlot(0))),
            StreamSource::LegacyLog => worker.resolve_stream_path(StreamSource::LegacyLog),
        };
        match target_path {
            Some(path) => TuiEffect::StartLogTail(path),
            None => TuiEffect::None,
        }
    }

    fn navigate_vertical(&mut self, delta: isize) -> TuiEffect {
        let step_u16 = u16::try_from(delta.unsigned_abs()).unwrap_or(u16::MAX);
        match (self.active_tab, self.pane_focus) {
            (Tab::Challenges, PaneFocus::Secondary) => {
                if delta > 0 {
                    self.detail_scroll = self.detail_scroll.saturating_add(step_u16);
                } else {
                    self.detail_scroll = self.detail_scroll.saturating_sub(step_u16);
                }
                TuiEffect::None
            }
            (Tab::Solver, PaneFocus::Secondary) => {
                if self.show_handoff {
                    if delta > 0 {
                        self.detail_scroll = self.detail_scroll.saturating_add(step_u16);
                    } else {
                        self.detail_scroll = self.detail_scroll.saturating_sub(step_u16);
                    }
                    TuiEffect::None
                } else {
                    self.move_solver_pair_slot(delta > 0)
                }
            }
            (Tab::Solver, PaneFocus::Tertiary) => {
                if self.show_handoff {
                    if delta > 0 {
                        self.detail_scroll = self.detail_scroll.saturating_add(step_u16);
                    } else {
                        self.detail_scroll = self.detail_scroll.saturating_sub(step_u16);
                    }
                } else if delta < 0 {
                    self.scroll_log_up(delta.unsigned_abs());
                } else {
                    self.scroll_log_down(delta.unsigned_abs());
                }
                TuiEffect::None
            }
            (Tab::Watch, PaneFocus::Secondary) => {
                if delta > 0 {
                    self.watch_detail_scroll = self.watch_detail_scroll.saturating_add(step_u16);
                } else {
                    self.watch_detail_scroll = self.watch_detail_scroll.saturating_sub(step_u16);
                }
                TuiEffect::None
            }
            (Tab::Vault, PaneFocus::Secondary) => {
                if delta > 0 {
                    self.vault_detail_scroll = self.vault_detail_scroll.saturating_add(step_u16);
                } else {
                    self.vault_detail_scroll = self.vault_detail_scroll.saturating_sub(step_u16);
                }
                TuiEffect::None
            }
            (Tab::System, _) => {
                if delta > 0 {
                    self.system_scroll = self.system_scroll.saturating_add(step_u16);
                } else {
                    self.system_scroll = self.system_scroll.saturating_sub(step_u16);
                }
                TuiEffect::None
            }
            _ => self.move_list_selection(delta),
        }
    }

    fn navigate_page(&mut self, down: bool, step: usize) -> TuiEffect {
        let step_u16 = u16::try_from(step).unwrap_or(u16::MAX);
        let signed = isize::try_from(step).unwrap_or(8);
        let delta = if down { signed } else { -signed };
        match self.active_tab {
            Tab::Solver => {
                if self.show_handoff {
                    if down {
                        self.detail_scroll = self.detail_scroll.saturating_add(step_u16);
                    } else {
                        self.detail_scroll = self.detail_scroll.saturating_sub(step_u16);
                    }
                } else if down {
                    self.scroll_log_down(step);
                } else {
                    self.scroll_log_up(step);
                }
                TuiEffect::None
            }
            Tab::Challenges => {
                if self.pane_focus == PaneFocus::Primary {
                    if down {
                        self.detail_scroll = self.detail_scroll.saturating_add(step_u16);
                    } else {
                        self.detail_scroll = self.detail_scroll.saturating_sub(step_u16);
                    }
                    TuiEffect::None
                } else {
                    self.navigate_vertical(delta)
                }
            }
            Tab::Watch => {
                if self.pane_focus == PaneFocus::Secondary {
                    self.navigate_vertical(delta)
                } else {
                    self.move_list_selection(delta)
                }
            }
            Tab::Vault => {
                if self.pane_focus == PaneFocus::Secondary {
                    self.navigate_vertical(delta)
                } else {
                    self.move_list_selection(delta)
                }
            }
            Tab::Scoreboard => self.move_list_selection(delta),
            Tab::System => self.navigate_vertical(delta),
        }
    }

    fn navigate_home(&mut self) -> TuiEffect {
        match (self.active_tab, self.pane_focus) {
            (Tab::Challenges, PaneFocus::Secondary) => {
                self.detail_scroll = 0;
                TuiEffect::None
            }
            (Tab::Challenges, _) => {
                self.selected_challenge_idx = 0;
                self.detail_scroll = 0;
                TuiEffect::None
            }
            (Tab::Solver, PaneFocus::Tertiary) => {
                if self.show_handoff {
                    self.detail_scroll = 0;
                } else {
                    let max_len = self.max_log_feed_len();
                    self.log_follow = false;
                    self.log_scroll = max_len.saturating_sub(1);
                }
                TuiEffect::None
            }
            (Tab::Solver, PaneFocus::Secondary) => {
                if self.show_handoff {
                    self.detail_scroll = 0;
                    TuiEffect::None
                } else if self
                    .selected_solver_worker()
                    .is_some_and(|w| w.effective_pair_count() > 0)
                {
                    self.selected_pair_slot = Some(0);
                    self.reattach_active_slot_stream(0)
                } else {
                    TuiEffect::None
                }
            }
            (Tab::Solver, PaneFocus::Primary) => {
                if self.selected_solver_idx != 0 {
                    self.selected_solver_idx = 0;
                    self.on_solver_worker_changed()
                } else {
                    TuiEffect::None
                }
            }
            (Tab::Watch, PaneFocus::Secondary) => {
                self.watch_detail_scroll = 0;
                TuiEffect::None
            }
            (Tab::Watch, _) => {
                self.selected_watch_idx = 0;
                self.watch_detail_scroll = 0;
                TuiEffect::None
            }
            (Tab::Vault, PaneFocus::Secondary) => {
                self.vault_detail_scroll = 0;
                TuiEffect::None
            }
            (Tab::Vault, _) => {
                if self.selected_vault_idx != 0 {
                    self.selected_vault_idx = 0;
                    self.vault_detail_scroll = 0;
                    if self.vault_reveal_deadline.is_none() {
                        self.revealed_vault_id = None;
                    }
                }
                TuiEffect::None
            }
            (Tab::Scoreboard, _) => {
                self.selected_scoreboard_idx = 0;
                TuiEffect::None
            }
            (Tab::System, _) => {
                self.system_scroll = 0;
                TuiEffect::None
            }
        }
    }

    fn navigate_end(&mut self) -> TuiEffect {
        match (self.active_tab, self.pane_focus) {
            (Tab::Challenges, PaneFocus::Secondary) => {
                self.detail_scroll = self.detail_scroll.saturating_add(100);
                TuiEffect::None
            }
            (Tab::Challenges, _) => {
                let len = self.with_filtered_challenge_indices(|s| s.len());
                self.selected_challenge_idx = len.saturating_sub(1);
                self.detail_scroll = 0;
                TuiEffect::None
            }
            (Tab::Solver, _) => {
                if self.show_handoff {
                    self.detail_scroll = self.detail_scroll.saturating_add(100);
                } else {
                    self.log_scroll = 0;
                    self.log_follow = true;
                    self.log_cursor_line = None;
                }
                TuiEffect::None
            }
            (Tab::Watch, PaneFocus::Secondary) => {
                self.watch_detail_scroll = self.watch_detail_scroll.saturating_add(100);
                TuiEffect::None
            }
            (Tab::Watch, _) => {
                let len = self.filtered_watch_indices().len();
                self.selected_watch_idx = len.saturating_sub(1);
                self.watch_detail_scroll = 0;
                TuiEffect::None
            }
            (Tab::Vault, PaneFocus::Secondary) => {
                self.vault_detail_scroll = self.vault_detail_scroll.saturating_add(100);
                TuiEffect::None
            }
            (Tab::Vault, _) => {
                let last = self.vault_entries.len().saturating_sub(1);
                if self.selected_vault_idx != last {
                    self.selected_vault_idx = last;
                    self.vault_detail_scroll = 0;
                    if self.vault_reveal_deadline.is_none() {
                        self.revealed_vault_id = None;
                    }
                }
                TuiEffect::None
            }
            (Tab::Scoreboard, _) => {
                let len = self.filtered_scoreboard_indices().len();
                self.selected_scoreboard_idx = len.saturating_sub(1);
                TuiEffect::None
            }
            (Tab::System, _) => {
                self.system_scroll = self.system_scroll.saturating_add(100);
                TuiEffect::None
            }
        }
    }

    fn jump_log_predicate<F>(&mut self, forward: bool, label: &str, pred: F)
    where
        F: Fn(&(usize, String, bool)) -> bool,
    {
        let feed = self.active_feed_lines();
        if feed.is_empty() {
            self.set_toast(format!("No lines in feed to search for {label}"), true, self.now);
            return;
        }
        let matches: Vec<usize> = feed
            .iter()
            .enumerate()
            .filter_map(|(pos, item)| pred(item).then_some(pos))
            .collect();
        if matches.is_empty() {
            self.set_toast(format!("No {label} found in feed"), true, self.now);
            return;
        }
        let total = feed.len();
        let target_match_idx = match self.log_cursor_line {
            Some(cur) => {
                if forward {
                    matches
                        .iter()
                        .position(|&p| p > cur)
                        .unwrap_or(0)
                } else {
                    matches
                        .iter()
                        .rposition(|&p| p < cur)
                        .unwrap_or_else(|| matches.len().saturating_sub(1))
                }
            }
            None => {
                if forward {
                    if self.log_scroll > 0 {
                        let anchor = total.saturating_sub(1).saturating_sub(self.log_scroll);
                        matches.iter().position(|&p| p > anchor).unwrap_or(0)
                    } else {
                        0
                    }
                } else if self.log_scroll > 0 {
                    let anchor = total.saturating_sub(1).saturating_sub(self.log_scroll);
                    matches
                        .iter()
                        .rposition(|&p| p < anchor)
                        .unwrap_or_else(|| matches.len().saturating_sub(1))
                } else {
                    matches.len().saturating_sub(1)
                }
            }
        };
        let Some(&target_pos) = matches.get(target_match_idx) else {
            return;
        };
        self.log_follow = false;
        self.log_cursor_line = Some(target_pos);
        self.log_scroll = total.saturating_sub(1).saturating_sub(target_pos);
        if matches!(self.layout_tier(), LayoutTier::Compact | LayoutTier::Micro)
            && self.solver_pane_mode == SolverPaneMode::PairsOnly
        {
            self.solver_pane_mode = if self.is_showing_bus_feed() {
                SolverPaneMode::BusFeed
            } else {
                SolverPaneMode::LogTail
            };
        }
        self.set_toast(
            format!(
                "{label} {}/{} (line {})",
                target_match_idx.saturating_add(1),
                matches.len(),
                target_pos.saturating_add(1)
            ),
            false,
            self.now,
        );
    }

    fn jump_log_error(&mut self, forward: bool) {
        self.jump_log_predicate(forward, "error/veto", |(_, _, is_err)| *is_err);
    }

    fn jump_log_search_match(&mut self, forward: bool) {
        let query = self.log_search_query.trim().to_owned();
        if query.is_empty() {
            return;
        }
        self.jump_log_predicate(forward, "match", |(_, text, _)| {
            Self::log_line_matches_search(text, &query)
        });
    }

    fn jump_active_worker(&mut self, forward: bool) -> TuiEffect {
        let matches: Vec<usize> = self
            .solver_workers
            .iter()
            .enumerate()
            .filter_map(|(idx, w)| {
                (w.is_running() || w.status.eq_ignore_ascii_case("solved")).then_some(idx)
            })
            .collect();
        if matches.is_empty() {
            self.set_toast("No running or solved workers", true, self.now);
            return TuiEffect::None;
        }
        let cur = self.selected_solver_idx;
        let next_idx = if forward {
            matches
                .iter()
                .copied()
                .find(|&idx| idx > cur)
                .or_else(|| matches.first().copied())
        } else {
            matches
                .iter()
                .copied()
                .rfind(|&idx| idx < cur)
                .or_else(|| matches.last().copied())
        };
        if let Some(target) = next_idx
            && target != self.selected_solver_idx
        {
            self.selected_solver_idx = target;
            return self.on_solver_worker_changed();
        }
        TuiEffect::None
    }

    fn copy_solver_log(&mut self, whole_window: bool) -> TuiEffect {
        let feed = self.active_feed_lines();
        if feed.is_empty() {
            self.set_toast("No log or bus lines to copy", true, self.now);
            return TuiEffect::None;
        }
        if !whole_window
            && let Some(cursor) = self.log_cursor_line
            && let Some((_, line, _)) = feed.get(cursor)
        {
            return TuiEffect::CopyClipboard(line.clone());
        }
        let cap = usize::from(self.viewport_rows.saturating_sub(8)).max(10);
        let total = feed.len();
        let max_scroll = total.saturating_sub(cap);
        let clamped_scroll = self.log_scroll.min(max_scroll);
        let skip = total.saturating_sub(cap).saturating_sub(clamped_scroll);
        let joined: String = feed
            .into_iter()
            .skip(skip)
            .take(cap)
            .map(|(_, line, _)| line)
            .collect::<Vec<String>>()
            .join("\n");
        if joined.is_empty() {
            self.set_toast("No visible log lines to copy", true, self.now);
            return TuiEffect::None;
        }
        TuiEffect::CopyClipboard(joined)
    }

    fn open_solve_script_for_challenge(&mut self, challenge_id: &str) -> TuiEffect {
        let Some(ch) = self.challenges.iter().find(|c| c.id.as_str() == challenge_id) else {
            self.set_toast("Challenge record not found for solve.py", true, self.now);
            return TuiEffect::None;
        };
        let Some(dir) = ch.local_dir.as_deref() else {
            self.set_toast("No local directory recorded for challenge", true, self.now);
            return TuiEffect::None;
        };
        let chal_dir = match validate_contained_rel_path(&self.workspace_path, Path::new(dir)) {
            Ok(p) => p,
            Err(err) => {
                self.set_toast(format!("Blocked unsafe challenge dir: {err}"), true, self.now);
                return TuiEffect::None;
            }
        };
        let solver_py = match validate_contained_rel_path(&chal_dir, Path::new("solver/solve.py")) {
            Ok(p) => p,
            Err(err) => {
                self.set_toast(format!("Blocked unsafe editor path: {err}"), true, self.now);
                return TuiEffect::None;
            }
        };
        if solver_py.is_file() {
            return TuiEffect::ExecExternal(ExternalTool::Editor { path: solver_py });
        }
        if let Ok(root_py) = validate_contained_rel_path(&chal_dir, Path::new("solve.py"))
            && root_py.is_file()
        {
            return TuiEffect::ExecExternal(ExternalTool::Editor { path: root_py });
        }
        if solver_py.parent().is_some_and(Path::is_dir) {
            return TuiEffect::ExecExternal(ExternalTool::Editor { path: solver_py });
        }
        TuiEffect::ExecExternal(ExternalTool::Editor { path: chal_dir })
    }

    fn copy_path_for_active_tab(&mut self) -> TuiEffect {
        let cid_opt = match self.active_tab {
            Tab::Challenges => self.selected_challenge().map(|c| c.id.as_str().to_owned()),
            Tab::Solver => self
                .selected_solver_worker()
                .map(|w| w.challenge_id.clone()),
            Tab::Vault => self
                .vault_entries
                .get(self.selected_vault_idx)
                .map(|v| v.challenge_id.clone()),
            Tab::Watch | Tab::Scoreboard | Tab::System => None,
        };
        let Some(cid) = cid_opt else {
            return TuiEffect::None;
        };
        if self.active_tab == Tab::Vault {
            if let Some(solve_path) = self.resolve_challenge_solve_script(&cid) {
                return TuiEffect::CopyClipboard(solve_path.to_string_lossy().into_owned());
            }
            self.set_toast("No local solve.py path for selected vault entry", true, self.now);
            return TuiEffect::None;
        }
        if let Some(solve_path) = self.resolve_challenge_solve_script(&cid)
            && solve_path.is_file()
        {
            return TuiEffect::CopyClipboard(solve_path.to_string_lossy().into_owned());
        }
        if let Some(chal_dir) = self.resolve_challenge_dir(&cid) {
            return TuiEffect::CopyClipboard(chal_dir.to_string_lossy().into_owned());
        }
        if self.active_tab == Tab::Solver
            && let Some(wdir) = self
                .selected_solver_worker()
                .and_then(|w| w.worker_dir.as_ref())
        {
            return TuiEffect::CopyClipboard(wdir.to_string_lossy().into_owned());
        }
        self.set_toast("No local path recorded for selection", true, self.now);
        TuiEffect::None
    }

    fn jump_from_challenge_to_solver(&mut self) -> TuiEffect {
        let Some(ch) = self.selected_challenge() else {
            return TuiEffect::None;
        };
        let cid = ch.id.as_str().to_owned();
        let cname = ch.name.clone();
        if let Some(pos) = self.solver_workers.iter().position(|w| w.challenge_id == cid) {
            self.selected_solver_idx = pos;
            self.switch_tab(Tab::Solver);
            return self.on_solver_worker_changed();
        }
        self.set_toast(format!("No solver worker recorded for {cname}"), true, self.now);
        TuiEffect::None
    }

    fn jump_from_solver_to_challenge(&mut self) -> TuiEffect {
        let Some(cid) = self
            .selected_solver_worker()
            .map(|w| w.challenge_id.clone())
        else {
            return TuiEffect::None;
        };
        self.switch_tab(Tab::Challenges);
        let in_filtered = self.with_filtered_challenge_indices(|indices| {
            indices.iter().position(|&real_idx| {
                self.challenges
                    .get(real_idx)
                    .is_some_and(|c| c.id.as_str() == cid)
            })
        });
        if let Some(pos) = in_filtered {
            self.selected_challenge_idx = pos;
            self.detail_scroll = 0;
            return TuiEffect::None;
        }
        if let Some(pos) = self.challenges.iter().position(|c| c.id.as_str() == cid) {
            self.filter_query.clear();
            self.filter_cursor = usize::MAX;
            self.filter_category = None;
            self.filter_unsolved_only = false;
            self.filter_status = ChallengeStatusFilter::All;
            self.selected_challenge_idx = pos;
            self.detail_scroll = 0;
        } else {
            self.set_toast("Matching challenge not in workspace list", true, self.now);
        }
        TuiEffect::None
    }

    fn jump_to_my_team(&mut self) {
        let indices = self.filtered_scoreboard_indices();
        if let Some(pos) = indices
            .iter()
            .position(|&real_idx| self.scoreboard.get(real_idx).is_some_and(|e| e.is_me))
        {
            self.selected_scoreboard_idx = pos;
            self.set_toast("Jumped to your team", false, self.now);
        } else {
            self.set_toast("Your team was not found in cached scoreboard", true, self.now);
        }
    }

    fn copy_system_diagnostics(&self) -> TuiEffect {
        let (solved, total, hoarded, containers) = self.solve_summary();
        let db_size = self
            .system
            .db_size_bytes
            .map(|b| format!("{b} bytes"))
            .unwrap_or_else(|| String::from("unknown"));
        let summary = format!(
            "Workspace: {}\nPlatform: {} ({})\nSQLite: {} ({})\nVault: {}\nProgress: {}/{} solved, {} hoarded, {} containers\nWorkers: {} total, {} active, {} solved, {} tokens",
            self.system.workspace_path.display(),
            self.system.platform_name,
            self.system.platform_url,
            if self.system.db_ok { "ok" } else { "missing" },
            db_size,
            if self.system.vault_ok { "ok" } else { "unconfigured" },
            solved,
            total,
            hoarded,
            containers,
            self.bot_summary.total_challenges,
            self.bot_summary.active_challenges,
            self.bot_summary.solved_count,
            self.bot_summary.total_tokens,
        );
        TuiEffect::CopyClipboard(summary)
    }

    fn handle_text_input_key(
        query: &mut String,
        cursor: &mut usize,
        key: KeyEvent,
        max_chars: usize,
    ) -> Option<bool> {
        if is_backspace_key(&key) {
            return Some(delete_prev_grapheme(query, cursor));
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) {
            return match key.code {
                KeyCode::Char('a') => {
                    *cursor = 0;
                    Some(false)
                }
                KeyCode::Char('e') => {
                    *cursor = usize::MAX;
                    Some(false)
                }
                KeyCode::Char('u') => {
                    query.clear();
                    *cursor = usize::MAX;
                    Some(true)
                }
                KeyCode::Char('w') => Some(delete_prev_word(query, cursor)),
                _ => Some(false),
            };
        }
        match key.code {
            KeyCode::Esc | KeyCode::Enter => None,
            KeyCode::Left => {
                move_cursor_left(query, cursor);
                Some(false)
            }
            KeyCode::Right => {
                move_cursor_right(query, cursor);
                Some(false)
            }
            KeyCode::Home => {
                *cursor = 0;
                Some(false)
            }
            KeyCode::End => {
                *cursor = usize::MAX;
                Some(false)
            }
            KeyCode::Delete => Some(delete_next_grapheme(query, cursor)),
            KeyCode::Char(ch) => Some(insert_char_bounded(query, cursor, ch, max_chars)),
            _ => Some(false),
        }
    }

    fn handle_mouse(&mut self, mouse: MouseEvent) -> TuiEffect {
        if self.is_modal_open() {
            return TuiEffect::None;
        }
        match mouse.kind {
            MouseEventKind::ScrollUp => self.navigate_vertical(-3),
            MouseEventKind::ScrollDown => self.navigate_vertical(3),
            MouseEventKind::Down(MouseButton::Left) => {
                if mouse.row == 1 {
                    if let Some(tab) = self.tab_at_column(mouse.column) {
                        self.switch_tab(tab);
                    }
                    return TuiEffect::None;
                }
                if mouse.row >= 2 && self.viewport_cols >= 80 {
                    let mid = self.viewport_cols / 2;
                    let panes = self.available_panes();
                    if panes.len() >= 2 {
                        if mouse.column < mid {
                            self.pane_focus = PaneFocus::Primary;
                        } else if panes.len() == 3 && mouse.column >= (self.viewport_cols * 2) / 3
                        {
                            self.pane_focus = PaneFocus::Tertiary;
                        } else {
                            self.pane_focus = PaneFocus::Secondary;
                        }
                    }
                }
                TuiEffect::None
            }
            _ => TuiEffect::None,
        }
    }

    pub fn tab_at_column(&self, col: u16) -> Option<Tab> {
        let cols = usize::from(self.viewport_cols);
        let click = usize::from(col);
        let active_solvers = self
            .solver_workers
            .iter()
            .filter(|w| w.is_running())
            .count();
        let mut used = 0usize;
        for (idx, tab) in Tab::ALL.iter().enumerate() {
            let badge = if cols >= 104 {
                match tab {
                    Tab::Solver if active_solvers > 0 => format!("({active_solvers})"),
                    Tab::Vault if !self.vault_entries.is_empty() => {
                        format!("({})", self.vault_entries.len())
                    }
                    _ => String::new(),
                }
            } else {
                String::new()
            };
            let (label, sep) = if cols >= 82 {
                (
                    format!(" {}:{}{} ", tab.digit(), tab.title(), badge),
                    if idx > 0 { " · " } else { "" },
                )
            } else if cols >= 56 {
                (
                    format!("{}:{}", tab.digit(), tab.short_title()),
                    if idx > 0 { " · " } else { "" },
                )
            } else if cols >= 30 {
                (
                    format!("{}:{}", tab.digit(), tab.tiny_title()),
                    if idx > 0 { " " } else { "" },
                )
            } else {
                (tab.digit().to_string(), if idx > 0 { " " } else { "" })
            };
            let sep_w = sep.chars().count();
            let label_w = label.chars().count();
            let start = used.saturating_add(sep_w);
            let end = start.saturating_add(label_w);
            if end > cols {
                break;
            }
            if click >= start && click < end {
                return Some(*tab);
            }
            used = end;
        }
        None
    }

    pub fn update(&mut self, event: TuiEvent) -> TuiEffect {
        match event {
            TuiEvent::Resize(cols, rows) => {
                self.viewport_cols = cols;
                self.viewport_rows = rows;
                let max_len = self.max_log_feed_len();
                if self.log_scroll > max_len {
                    self.log_scroll = max_len;
                }
                TuiEffect::None
            }
            TuiEvent::Tick(now) => {
                let _ = self.tick_deadlines(now);
                if self.has_active_animation() {
                    self.spinner_frame = self.spinner_frame.wrapping_add(1);
                }
                TuiEffect::None
            }
            TuiEvent::WorkspaceReloaded(snapshot) => {
                self.apply_snapshot(*snapshot);
                self.busy_spinner_active = false;
                TuiEffect::None
            }
            TuiEvent::BotReloaded(bot) => {
                self.apply_bot_snapshot(*bot);
                TuiEffect::None
            }
            TuiEvent::LogLine(line) => {
                self.push_log_line(line);
                TuiEffect::None
            }
            TuiEvent::StatusToast { message, is_error } => {
                self.set_toast(message, is_error, self.now);
                TuiEffect::None
            }
            TuiEvent::Quit => {
                self.should_quit = true;
                TuiEffect::Exit
            }
            TuiEvent::Paste(text) => {
                let clean = sanitize_bounded_paste(&text);
                if self.palette.open {
                    self.palette.push_str(&clean);
                } else if self.filter_input_active {
                    let _ = insert_str_bounded(
                        &mut self.filter_query,
                        &mut self.filter_cursor,
                        &clean,
                        MAX_PALETTE_QUERY_CHARS,
                    );
                    self.clamp_selections();
                } else if self.log_search_active {
                    let _ = insert_str_bounded(
                        &mut self.log_search_query,
                        &mut self.log_search_cursor,
                        &clean,
                        MAX_PALETTE_QUERY_CHARS,
                    );
                } else if self.watch_search_active {
                    let _ = insert_str_bounded(
                        &mut self.watch_filter_query,
                        &mut self.watch_filter_cursor,
                        &clean,
                        MAX_PALETTE_QUERY_CHARS,
                    );
                    self.clamp_selections();
                } else if self.scoreboard_search_active {
                    let _ = insert_str_bounded(
                        &mut self.scoreboard_filter_query,
                        &mut self.scoreboard_filter_cursor,
                        &clean,
                        MAX_PALETTE_QUERY_CHARS,
                    );
                    self.clamp_selections();
                }
                TuiEffect::None
            }
            TuiEvent::Mouse(mouse) => self.handle_mouse(mouse),
            TuiEvent::Key(key) => self.handle_key(key),
        }
    }

    fn handle_key(&mut self, key: KeyEvent) -> TuiEffect {
        if key.modifiers.contains(KeyModifiers::CONTROL) && matches!(key.code, KeyCode::Char('c')) {
            self.should_quit = true;
            return TuiEffect::Exit;
        }

        if key.modifiers.contains(KeyModifiers::CONTROL) && matches!(key.code, KeyCode::Char('p')) {
            if self.palette.open {
                self.palette.close();
            } else {
                self.show_splash = false;
                self.theme_picker_open = false;
                self.filter_input_active = false;
                self.log_search_active = false;
                self.watch_search_active = false;
                self.scoreboard_search_active = false;
                let items = self.build_palette_items();
                self.palette.open_with(items);
            }
            return TuiEffect::None;
        }

        if self.palette.open {
            return self.handle_palette_key(key);
        }

        if self.theme_picker_open {
            return self.handle_theme_picker_key(key);
        }

        if self.filter_input_active {
            match Self::handle_text_input_key(
                &mut self.filter_query,
                &mut self.filter_cursor,
                key,
                MAX_PALETTE_QUERY_CHARS,
            ) {
                None => {
                    self.filter_input_active = false;
                }
                Some(true) => {
                    self.clamp_selections();
                }
                Some(false) => {}
            }
            return TuiEffect::None;
        }

        if self.log_search_active {
            if key.modifiers.contains(KeyModifiers::CONTROL)
                && matches!(key.code, KeyCode::Char('f'))
            {
                self.log_search_filter_only = !self.log_search_filter_only;
                return TuiEffect::None;
            }
            match Self::handle_text_input_key(
                &mut self.log_search_query,
                &mut self.log_search_cursor,
                key,
                MAX_PALETTE_QUERY_CHARS,
            ) {
                None => {
                    self.log_search_active = false;
                    if matches!(key.code, KeyCode::Enter)
                        && !self.log_search_query.trim().is_empty()
                    {
                        self.log_cursor_line = None;
                        self.jump_log_search_match(false);
                    }
                }
                Some(true) => {
                    self.log_cursor_line = None;
                }
                Some(false) => {}
            }
            return TuiEffect::None;
        }

        if self.watch_search_active {
            match Self::handle_text_input_key(
                &mut self.watch_filter_query,
                &mut self.watch_filter_cursor,
                key,
                MAX_PALETTE_QUERY_CHARS,
            ) {
                None => {
                    self.watch_search_active = false;
                }
                Some(true) => {
                    self.watch_detail_scroll = 0;
                    self.clamp_selections();
                }
                Some(false) => {}
            }
            return TuiEffect::None;
        }

        if self.scoreboard_search_active {
            match Self::handle_text_input_key(
                &mut self.scoreboard_filter_query,
                &mut self.scoreboard_filter_cursor,
                key,
                MAX_PALETTE_QUERY_CHARS,
            ) {
                None => {
                    self.scoreboard_search_active = false;
                }
                Some(true) => {
                    self.clamp_selections();
                }
                Some(false) => {}
            }
            return TuiEffect::None;
        }

        if self.show_splash {
            match key.code {
                KeyCode::Esc | KeyCode::Enter | KeyCode::Char('?') | KeyCode::F(1) => {
                    self.show_splash = false;
                    self.splash_scroll = 0;
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    self.splash_scroll = self.splash_scroll.saturating_add(1);
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    self.splash_scroll = self.splash_scroll.saturating_sub(1);
                }
                KeyCode::PageDown => {
                    self.splash_scroll = self.splash_scroll.saturating_add(6);
                }
                KeyCode::PageUp => {
                    self.splash_scroll = self.splash_scroll.saturating_sub(6);
                }
                KeyCode::Home | KeyCode::Char('g') => {
                    self.splash_scroll = 0;
                }
                _ => {}
            }
            return TuiEffect::None;
        }

        if key.modifiers.contains(KeyModifiers::CONTROL) {
            return match key.code {
                KeyCode::Left => {
                    self.switch_tab(self.active_tab.prev());
                    TuiEffect::None
                }
                KeyCode::Right => {
                    self.switch_tab(self.active_tab.next());
                    TuiEffect::None
                }
                KeyCode::Char('u') => {
                    let half = self.half_page_step();
                    self.navigate_page(false, half)
                }
                KeyCode::Char('d') => {
                    let half = self.half_page_step();
                    self.navigate_page(true, half)
                }
                KeyCode::Char('f') if self.active_tab == Tab::Solver => {
                    if self.log_search_query.trim().is_empty() {
                        self.log_search_active = true;
                        self.log_search_cursor = usize::MAX;
                    } else {
                        self.log_search_filter_only = !self.log_search_filter_only;
                        let mode = if self.log_search_filter_only {
                            "filter-only"
                        } else {
                            "highlight"
                        };
                        self.set_toast(format!("Log search mode: {mode}"), false, self.now);
                    }
                    TuiEffect::None
                }
                KeyCode::Char('f') if self.active_tab == Tab::Challenges => {
                    self.filter_input_active = true;
                    self.filter_cursor = usize::MAX;
                    TuiEffect::None
                }
                _ => TuiEffect::None,
            };
        }

        match key.code {
            KeyCode::Char('q') => {
                self.should_quit = true;
                TuiEffect::Exit
            }
            KeyCode::Left | KeyCode::Char('H') => {
                self.switch_tab(self.active_tab.prev());
                TuiEffect::None
            }
            KeyCode::Right | KeyCode::Char('L') => {
                self.switch_tab(self.active_tab.next());
                TuiEffect::None
            }
            KeyCode::Char(d @ '1'..='6') => {
                if let Some(tab) = Tab::from_digit(d) {
                    self.switch_tab(tab);
                }
                TuiEffect::None
            }
            KeyCode::Tab => {
                let forward = !key.modifiers.contains(KeyModifiers::SHIFT);
                self.cycle_pane_focus(forward);
                TuiEffect::None
            }
            KeyCode::BackTab => {
                self.cycle_pane_focus(false);
                TuiEffect::None
            }
            KeyCode::Char('r') => {
                self.busy_spinner_active = true;
                self.set_toast("Reloading workspace…", false, self.now);
                TuiEffect::ReloadWorkspace
            }
            KeyCode::Char('m') => self.toggle_mouse_capture(),
            KeyCode::Char('t') => {
                self.cycle_theme(1);
                let name = self.active_palette_name();
                self.set_toast(format!("Palette: {name}"), false, self.now);
                TuiEffect::None
            }
            KeyCode::Char('T') => {
                self.theme_picker_origin_idx = self.active_palette_idx;
                self.theme_picker_open = true;
                TuiEffect::None
            }
            KeyCode::Char('?') | KeyCode::F(1) => {
                self.show_splash = !self.show_splash;
                self.splash_scroll = 0;
                TuiEffect::None
            }
            KeyCode::Char('j') | KeyCode::Down => self.navigate_vertical(1),
            KeyCode::Char('k') | KeyCode::Up => self.navigate_vertical(-1),
            KeyCode::PageDown => self.navigate_page(true, 8),
            KeyCode::PageUp => self.navigate_page(false, 8),
            KeyCode::Home => self.navigate_home(),
            KeyCode::End | KeyCode::Char('G') => self.navigate_end(),
            KeyCode::Char('g') if self.active_tab != Tab::Challenges => self.navigate_home(),
            KeyCode::Char('/') => match self.active_tab {
                Tab::Challenges => {
                    self.filter_input_active = true;
                    self.filter_cursor = usize::MAX;
                    TuiEffect::None
                }
                Tab::Solver => {
                    self.log_search_active = true;
                    self.log_search_cursor = usize::MAX;
                    TuiEffect::None
                }
                Tab::Watch => {
                    self.watch_search_active = true;
                    self.watch_filter_cursor = usize::MAX;
                    TuiEffect::None
                }
                Tab::Scoreboard => {
                    self.scoreboard_search_active = true;
                    self.scoreboard_filter_cursor = usize::MAX;
                    TuiEffect::None
                }
                Tab::Vault | Tab::System => TuiEffect::None,
            },
            KeyCode::Char('[') if self.active_tab == Tab::Solver => {
                self.move_solver_pair_slot(false)
            }
            KeyCode::Char(']') if self.active_tab == Tab::Solver => {
                self.move_solver_pair_slot(true)
            }
            KeyCode::Char('a') if self.active_tab == Tab::Solver => {
                self.selected_pair_slot = None;
                self.log_scroll = 0;
                self.log_follow = true;
                self.log_cursor_line = None;
                TuiEffect::None
            }
            KeyCode::Char('h') if self.active_tab == Tab::Solver => {
                if self.show_handoff {
                    self.show_handoff = false;
                    self.detail_scroll = 0;
                } else if self
                    .selected_solver_worker()
                    .is_some_and(SolverWorkerRow::has_handoff_report)
                {
                    self.show_handoff = true;
                    self.detail_scroll = 0;
                } else {
                    self.set_toast(
                        "No handoff report available for selected worker",
                        true,
                        self.now,
                    );
                }
                TuiEffect::None
            }
            KeyCode::Char('v') if self.active_tab == Tab::Solver => {
                self.show_handoff = false;
                self.solver_pane_mode = self.solver_pane_mode.cycle();
                self.log_scroll = 0;
                self.log_follow = true;
                self.log_cursor_line = None;
                TuiEffect::None
            }
            KeyCode::Char('b') if self.active_tab == Tab::Solver => {
                self.show_handoff = false;
                self.stream_source = StreamSource::Bus;
                self.log_scroll = 0;
                self.log_follow = true;
                self.log_cursor_line = None;
                let compact = matches!(self.layout_tier(), LayoutTier::Compact | LayoutTier::Micro);
                if compact
                    || matches!(
                        self.solver_pane_mode,
                        SolverPaneMode::PairsOnly | SolverPaneMode::LogTail
                    )
                {
                    self.solver_pane_mode = SolverPaneMode::BusFeed;
                }
                if let Some(worker) = self.selected_solver_worker()
                    && worker.recent_bus.is_empty()
                    && let Some(path) = worker.resolve_stream_path(StreamSource::Bus)
                {
                    return TuiEffect::StartLogTail(path);
                }
                TuiEffect::None
            }
            KeyCode::Char('l') if self.active_tab == Tab::Solver => {
                let slot = self.selected_pair_slot.unwrap_or(0);
                self.show_handoff = false;
                self.stream_source = StreamSource::SolverSlot(slot);
                self.log_scroll = 0;
                self.log_follow = true;
                self.log_cursor_line = None;
                let compact = matches!(self.layout_tier(), LayoutTier::Compact | LayoutTier::Micro);
                if compact
                    || matches!(
                        self.solver_pane_mode,
                        SolverPaneMode::PairsOnly | SolverPaneMode::BusFeed
                    )
                {
                    self.solver_pane_mode = SolverPaneMode::LogTail;
                }
                if let Some(worker) = self.selected_solver_worker()
                    && let Some(path) = worker.resolve_stream_path(StreamSource::SolverSlot(slot))
                {
                    return TuiEffect::StartLogTail(path);
                }
                self.set_toast(format!("No solver log found for slot #{slot}"), true, self.now);
                TuiEffect::None
            }
            KeyCode::Char('S') if self.active_tab == Tab::Solver => {
                let slot = self.selected_pair_slot.unwrap_or(0);
                self.show_handoff = false;
                self.stream_source = StreamSource::ScoutSlot(slot);
                self.log_scroll = 0;
                self.log_follow = true;
                self.log_cursor_line = None;
                let compact = matches!(self.layout_tier(), LayoutTier::Compact | LayoutTier::Micro);
                if compact
                    || matches!(
                        self.solver_pane_mode,
                        SolverPaneMode::PairsOnly | SolverPaneMode::BusFeed
                    )
                {
                    self.solver_pane_mode = SolverPaneMode::LogTail;
                }
                if let Some(worker) = self.selected_solver_worker()
                    && let Some(path) = worker.resolve_stream_path(StreamSource::ScoutSlot(slot))
                {
                    return TuiEffect::StartLogTail(path);
                }
                self.set_toast(format!("No scout log found for slot #{slot}"), true, self.now);
                TuiEffect::None
            }
            KeyCode::Char('f') if self.active_tab == Tab::Solver => {
                self.toggle_log_follow();
                TuiEffect::None
            }
            KeyCode::Char('z') if self.active_tab == Tab::Solver => {
                self.toggle_log_zoom();
                TuiEffect::None
            }
            KeyCode::Char('w') if self.active_tab == Tab::Solver => {
                self.toggle_log_wrap();
                TuiEffect::None
            }
            KeyCode::Char('W') if self.active_tab == Tab::Solver => {
                self.jump_from_solver_to_challenge()
            }
            KeyCode::Char(' ') if self.active_tab == Tab::Solver => {
                self.jump_from_solver_to_challenge()
            }
            KeyCode::Char('e') if self.active_tab == Tab::Solver => {
                self.jump_log_error(true);
                TuiEffect::None
            }
            KeyCode::Char('E') if self.active_tab == Tab::Solver => {
                self.jump_log_error(false);
                TuiEffect::None
            }
            KeyCode::Char('n') if self.active_tab == Tab::Solver => {
                if !self.log_search_query.trim().is_empty() {
                    self.jump_log_search_match(true);
                    TuiEffect::None
                } else {
                    self.jump_active_worker(true)
                }
            }
            KeyCode::Char('N') if self.active_tab == Tab::Solver => {
                if !self.log_search_query.trim().is_empty() {
                    self.jump_log_search_match(false);
                    TuiEffect::None
                } else {
                    self.jump_active_worker(false)
                }
            }
            KeyCode::Char('f') if self.active_tab == Tab::Challenges => {
                self.cycle_category_filter();
                let label = self.filter_category.as_deref().unwrap_or("all");
                self.set_toast(format!("Category filter: {label}"), false, self.now);
                TuiEffect::None
            }
            KeyCode::Char('F') if self.active_tab == Tab::Challenges => {
                self.cycle_status_filter();
                TuiEffect::None
            }
            KeyCode::Char('u') if self.active_tab == Tab::Challenges => {
                self.filter_unsolved_only = !self.filter_unsolved_only;
                if self.filter_unsolved_only && self.filter_status == ChallengeStatusFilter::Solved
                {
                    self.filter_status = ChallengeStatusFilter::All;
                }
                self.clamp_selections();
                let msg = if self.filter_unsolved_only {
                    "Filter: unsolved only"
                } else {
                    "Filter: all challenges"
                };
                self.set_toast(msg, false, self.now);
                TuiEffect::None
            }
            KeyCode::Char('w') if self.active_tab == Tab::Challenges => {
                self.jump_from_challenge_to_solver()
            }
            KeyCode::Char('c') => match self.active_tab {
                Tab::Solver => {
                    let slot = self.selected_pair_slot.unwrap_or(0);
                    self.show_handoff = false;
                    self.stream_source = StreamSource::ScoutSlot(slot);
                    self.solver_pane_mode = SolverPaneMode::LogTail;
                    self.log_scroll = 0;
                    self.log_follow = true;
                    self.log_cursor_line = None;
                    if let Some(worker) = self.selected_solver_worker()
                        && let Some(path) = worker.resolve_stream_path(StreamSource::ScoutSlot(slot))
                    {
                        return TuiEffect::StartLogTail(path);
                    }
                    self.set_toast(format!("No scout log found for slot #{slot}"), true, self.now);
                    TuiEffect::None
                }
                Tab::Challenges => {
                    if let Some(ch) = self.selected_challenge()
                        && let Some(conn) = ch.connection_info.as_deref()
                    {
                        let clean = sanitize_terminal_text(conn);
                        if !clean.trim().is_empty() {
                            return TuiEffect::CopyClipboard(clean);
                        }
                    }
                    self.set_toast("No connection string on selected challenge", true, self.now);
                    TuiEffect::None
                }
                Tab::Vault => {
                    if let Some(cid) = self
                        .vault_entries
                        .get(self.selected_vault_idx)
                        .map(|v| v.challenge_id.clone())
                    {
                        return self.copy_vault_flag_by_id(&cid);
                    }
                    self.set_toast("No vault entry selected", true, self.now);
                    TuiEffect::None
                }
                Tab::Watch | Tab::Scoreboard | Tab::System => TuiEffect::None,
            },
            KeyCode::Char('v' | ' ') if self.active_tab == Tab::Vault => {
                if let Some(cid) = self
                    .vault_entries
                    .get(self.selected_vault_idx)
                    .map(|v| v.challenge_id.clone())
                {
                    self.toggle_vault_flag_reveal(cid);
                }
                TuiEffect::None
            }
            KeyCode::Char('y') => match self.active_tab {
                Tab::Challenges => {
                    if let Some(cid) = self.selected_challenge().map(|c| c.id.as_str().to_owned()) {
                        return self.copy_vault_flag_by_id(&cid);
                    }
                    TuiEffect::None
                }
                Tab::Solver => self.copy_solver_log(false),
                Tab::Vault => {
                    if let Some(cid) = self
                        .vault_entries
                        .get(self.selected_vault_idx)
                        .map(|v| v.challenge_id.clone())
                    {
                        return self.copy_vault_flag_by_id(&cid);
                    }
                    self.set_toast("No vault entry selected", true, self.now);
                    TuiEffect::None
                }
                Tab::Watch => {
                    if let Some(ev) = self.selected_watch_event() {
                        let txt = format!(
                            "[{}] [{}] {} - {}",
                            ev.timestamp, ev.kind, ev.challenge_name, ev.detail
                        );
                        return TuiEffect::CopyClipboard(sanitize_terminal_text(&txt));
                    }
                    TuiEffect::None
                }
                Tab::Scoreboard => {
                    if let Some(row) = self.selected_scoreboard_entry() {
                        let txt = format!("#{} {} ({} pts)", row.rank, row.team_name, row.score);
                        return TuiEffect::CopyClipboard(sanitize_terminal_text(&txt));
                    }
                    TuiEffect::None
                }
                Tab::System => self.copy_system_diagnostics(),
            },
            KeyCode::Char('Y') if self.active_tab == Tab::Solver => self.copy_solver_log(true),
            KeyCode::Char('p')
                if matches!(self.active_tab, Tab::Challenges | Tab::Solver | Tab::Vault) =>
            {
                self.copy_path_for_active_tab()
            }
            KeyCode::Char('o')
                if matches!(self.active_tab, Tab::Challenges | Tab::Solver | Tab::Vault) =>
            {
                let cid_opt = match self.active_tab {
                    Tab::Challenges => self.selected_challenge().map(|c| c.id.as_str().to_owned()),
                    Tab::Solver => self
                        .selected_solver_worker()
                        .map(|w| w.challenge_id.clone()),
                    Tab::Vault => self
                        .vault_entries
                        .get(self.selected_vault_idx)
                        .map(|v| v.challenge_id.clone()),
                    Tab::Watch | Tab::Scoreboard | Tab::System => None,
                };
                match cid_opt {
                    Some(cid) => self.open_solve_script_for_challenge(&cid),
                    None => TuiEffect::None,
                }
            }
            KeyCode::Char('M') if self.active_tab == Tab::Scoreboard => {
                self.jump_to_my_team();
                TuiEffect::None
            }
            KeyCode::Char('e') if self.active_tab == Tab::Challenges => {
                if let Some(ch) = self.selected_challenge()
                    && let Some(dir) = &ch.local_dir
                {
                    match validate_contained_rel_path(&self.workspace_path, Path::new(dir))
                        .and_then(|chal_dir| {
                            validate_contained_rel_path(&chal_dir, Path::new("solver/solve.py"))
                        })
                    {
                        Ok(solve_path) => {
                            return TuiEffect::ExecExternal(ExternalTool::Editor {
                                path: solve_path,
                            });
                        }
                        Err(err) => {
                            self.set_toast(
                                format!("Blocked unsafe editor path: {err}"),
                                true,
                                self.now,
                            );
                            return TuiEffect::None;
                        }
                    }
                }
                TuiEffect::None
            }
            KeyCode::Char('g') if self.active_tab == Tab::Challenges => {
                if let Some(ch) = self.selected_challenge()
                    && let Some(triage) = self.triage_by_id.get(ch.id.as_str())
                {
                    let Some(bin) = triage.binaries.iter().find(|b| !b.path.contains('!')) else {
                        if !triage.binaries.is_empty() {
                            self.set_toast(
                                String::from(
                                    "Blocked GDB launch: triage binary is inside an unextracted archive",
                                ),
                                true,
                                self.now,
                            );
                        }
                        return TuiEffect::None;
                    };
                    let base = match ch.local_dir.as_deref() {
                        Some(d) => {
                            match validate_contained_rel_path(&self.workspace_path, Path::new(d)) {
                                Ok(dir_path) => dir_path,
                                Err(err) => {
                                    self.set_toast(
                                        format!("Blocked unsafe challenge dir: {err}"),
                                        true,
                                        self.now,
                                    );
                                    return TuiEffect::None;
                                }
                            }
                        }
                        None => self.workspace_path.clone(),
                    };
                    let rel_bin = Path::new(&bin.path);
                    let under_challenge = validate_contained_rel_path(&base, Path::new("challenge"))
                        .ok()
                        .filter(|p| {
                            std::fs::symlink_metadata(p)
                                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
                        })
                        .map(|chal_dir| validate_contained_rel_path(&chal_dir, rel_bin));
                    match under_challenge {
                        Some(Ok(candidate))
                            if std::fs::symlink_metadata(&candidate)
                                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file()) =>
                        {
                            return TuiEffect::ExecExternal(ExternalTool::Gdb {
                                binary: candidate,
                            });
                        }
                        Some(Err(err)) => {
                            if let Ok(fallback) = validate_contained_rel_path(&base, rel_bin)
                                && std::fs::symlink_metadata(&fallback)
                                    .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
                            {
                                return TuiEffect::ExecExternal(ExternalTool::Gdb {
                                    binary: fallback,
                                });
                            }
                            self.set_toast(
                                format!("Blocked unsafe binary path: {err}"),
                                true,
                                self.now,
                            );
                            return TuiEffect::None;
                        }
                        other => match validate_contained_rel_path(&base, rel_bin) {
                            Ok(fallback) => {
                                if std::fs::symlink_metadata(&fallback)
                                    .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
                                {
                                    return TuiEffect::ExecExternal(ExternalTool::Gdb {
                                        binary: fallback,
                                    });
                                }
                                if let Some(Ok(candidate)) = other {
                                    return TuiEffect::ExecExternal(ExternalTool::Gdb {
                                        binary: candidate,
                                    });
                                }
                                return TuiEffect::ExecExternal(ExternalTool::Gdb {
                                    binary: fallback,
                                });
                            }
                            Err(err) => {
                                self.set_toast(
                                    format!("Blocked unsafe binary path: {err}"),
                                    true,
                                    self.now,
                                );
                                return TuiEffect::None;
                            }
                        },
                    }
                }
                TuiEffect::None
            }
            KeyCode::Char('n') if self.active_tab == Tab::Challenges => {
                if let Some(ch) = self.selected_challenge()
                    && let Some(conn) = ch.connection_info.as_deref()
                    && let Some((host, port)) = Self::parse_netcat_target(conn)
                {
                    return TuiEffect::ExecExternal(ExternalTool::Netcat { host, port });
                }
                TuiEffect::None
            }
            KeyCode::Char('s') if matches!(self.active_tab, Tab::Challenges | Tab::Solver) => {
                let target_dir = if self.active_tab == Tab::Solver {
                    self.selected_solver_worker().and_then(|w| {
                        self.challenges
                            .iter()
                            .find(|c| c.id.as_str() == w.challenge_id)
                            .and_then(|c| c.local_dir.as_deref())
                    })
                } else {
                    self.selected_challenge()
                        .and_then(|c| c.local_dir.as_deref())
                };
                let cwd = match target_dir {
                    Some(d) => {
                        match validate_contained_rel_path(&self.workspace_path, Path::new(d)) {
                            Ok(dir_path) => dir_path,
                            Err(err) => {
                                self.set_toast(
                                    format!("Blocked unsafe shell dir: {err}"),
                                    true,
                                    self.now,
                                );
                                return TuiEffect::None;
                            }
                        }
                    }
                    None => self.workspace_path.clone(),
                };
                TuiEffect::ExecExternal(ExternalTool::Shell { cwd })
            }
            KeyCode::Enter => match self.active_tab {
                Tab::Challenges => self.jump_from_challenge_to_solver(),
                Tab::Vault => {
                    if let Some(cid) = self
                        .vault_entries
                        .get(self.selected_vault_idx)
                        .map(|v| v.challenge_id.clone())
                    {
                        self.toggle_vault_flag_reveal(cid);
                    }
                    TuiEffect::None
                }
                Tab::Scoreboard => {
                    self.jump_to_my_team();
                    TuiEffect::None
                }
                Tab::Solver => {
                    if self.pane_focus == PaneFocus::Tertiary {
                        self.toggle_log_zoom();
                        return TuiEffect::None;
                    }
                    if let Some(worker) = self.solver_workers.get(self.selected_solver_idx) {
                        let target = match self.stream_source {
                            StreamSource::Bus => {
                                let slot = self.selected_pair_slot.unwrap_or(0);
                                self.stream_source = StreamSource::SolverSlot(slot);
                                StreamSource::SolverSlot(slot)
                            }
                            other => other,
                        };
                        let compact =
                            matches!(self.layout_tier(), LayoutTier::Compact | LayoutTier::Micro);
                        if compact {
                            self.solver_pane_mode = SolverPaneMode::LogTail;
                        }
                        if let Some(path) = worker.resolve_stream_path(target) {
                            return TuiEffect::StartLogTail(path);
                        }
                    }
                    TuiEffect::None
                }
                Tab::Watch | Tab::System => TuiEffect::None,
            },
            KeyCode::Esc => {
                if self.active_tab == Tab::Solver && self.log_zoom {
                    self.log_zoom = false;
                    self.pane_focus = PaneFocus::Primary;
                    return TuiEffect::None;
                }
                if self.active_tab == Tab::Solver && self.show_handoff {
                    self.show_handoff = false;
                    self.detail_scroll = 0;
                    return TuiEffect::None;
                }
                if self.active_tab == Tab::Vault && self.revealed_vault_id.is_some() {
                    self.revealed_vault_id = None;
                    self.vault_reveal_deadline = None;
                    return TuiEffect::None;
                }
                if self.pane_focus != PaneFocus::Primary {
                    self.pane_focus = PaneFocus::Primary;
                    return TuiEffect::None;
                }
                self.filter_query.clear();
                self.filter_cursor = usize::MAX;
                self.filter_category = None;
                self.filter_unsolved_only = false;
                self.filter_status = ChallengeStatusFilter::All;
                self.watch_filter_query.clear();
                self.watch_filter_cursor = usize::MAX;
                self.scoreboard_filter_query.clear();
                self.scoreboard_filter_cursor = usize::MAX;
                self.log_search_query.clear();
                self.log_search_cursor = usize::MAX;
                self.log_search_filter_only = false;
                self.log_cursor_line = None;
                self.revealed_vault_id = None;
                self.vault_reveal_deadline = None;
                self.clamp_selections();
                TuiEffect::None
            }
            _ => TuiEffect::None,
        }
    }

    fn reattach_active_slot_stream(&mut self, slot: usize) -> TuiEffect {
        let next_source = match self.stream_source {
            StreamSource::SolverSlot(_) => StreamSource::SolverSlot(slot),
            StreamSource::ScoutSlot(_) => StreamSource::ScoutSlot(slot),
            StreamSource::Bus | StreamSource::LegacyLog => return TuiEffect::None,
        };
        self.stream_source = next_source;
        if let Some(worker) = self.selected_solver_worker()
            && let Some(path) = worker.resolve_stream_path(next_source)
        {
            return TuiEffect::StartLogTail(path);
        }
        TuiEffect::None
    }
}
