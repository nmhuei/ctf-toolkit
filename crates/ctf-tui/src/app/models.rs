use crate::terminal::ExternalTool;
use crossterm::event::{KeyEvent, MouseEvent};
use ctf_core::models::{Challenge, ScoreboardEntry, TriageReport};
use ctf_core::secret::SecretString;
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

pub const MAX_LOG_LINES: usize = 4096;
pub const MAX_LOG_TOTAL_BYTES: usize = 4 * 1024 * 1024;
pub const VAULT_REVEAL_DURATION: Duration = Duration::from_secs(10);
pub const TOAST_DURATION: Duration = Duration::from_secs(4);

pub const CATEGORY_FILTER_CYCLE: [&str; 6] = ["web", "crypto", "pwn", "rev", "forensics", "misc"];

pub fn normalize_category_filter(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "web" => "web",
        "crypto" | "cryptography" => "crypto",
        "pwn" | "pwnable" | "binary" | "exploitation" => "pwn",
        "rev" | "reverse" | "reversing" => "rev",
        "forensics" | "dfir" | "stego" => "forensics",
        _ => "misc",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Tab {
    Challenges,
    Solver,
    Watch,
    Vault,
    Scoreboard,
    System,
}

impl Tab {
    pub const ALL: [Self; 6] = [
        Self::Challenges,
        Self::Solver,
        Self::Watch,
        Self::Vault,
        Self::Scoreboard,
        Self::System,
    ];

    pub const fn title(self) -> &'static str {
        match self {
            Self::Challenges => "Challenges",
            Self::Solver => "Solver",
            Self::Watch => "Watch",
            Self::Vault => "Vault",
            Self::Scoreboard => "Scoreboard",
            Self::System => "System",
        }
    }

    pub const fn short_title(self) -> &'static str {
        match self {
            Self::Challenges => "Challs",
            Self::Solver => "Solver",
            Self::Watch => "Watch",
            Self::Vault => "Vault",
            Self::Scoreboard => "Rank",
            Self::System => "Sys",
        }
    }

    pub const fn tiny_title(self) -> &'static str {
        match self {
            Self::Challenges => "Ch",
            Self::Solver => "So",
            Self::Watch => "Wa",
            Self::Vault => "Va",
            Self::Scoreboard => "Rk",
            Self::System => "Sy",
        }
    }

    pub const fn digit(self) -> char {
        match self {
            Self::Challenges => '1',
            Self::Solver => '2',
            Self::Watch => '3',
            Self::Vault => '4',
            Self::Scoreboard => '5',
            Self::System => '6',
        }
    }

    pub const fn from_digit(ch: char) -> Option<Self> {
        match ch {
            '1' => Some(Self::Challenges),
            '2' => Some(Self::Solver),
            '3' => Some(Self::Watch),
            '4' => Some(Self::Vault),
            '5' => Some(Self::Scoreboard),
            '6' => Some(Self::System),
            _ => None,
        }
    }

    pub const fn next(self) -> Self {
        match self {
            Self::Challenges => Self::Solver,
            Self::Solver => Self::Watch,
            Self::Watch => Self::Vault,
            Self::Vault => Self::Scoreboard,
            Self::Scoreboard => Self::System,
            Self::System => Self::Challenges,
        }
    }

    pub const fn prev(self) -> Self {
        match self {
            Self::Challenges => Self::System,
            Self::Solver => Self::Challenges,
            Self::Watch => Self::Solver,
            Self::Vault => Self::Watch,
            Self::Scoreboard => Self::Vault,
            Self::System => Self::Scoreboard,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutTier {
    Micro,
    Compact,
    Standard,
    Ultrawide,
}

impl LayoutTier {
    pub const fn from_width(cols: u16) -> Self {
        if cols < 60 {
            Self::Micro
        } else if cols < 100 {
            Self::Compact
        } else if cols < 160 {
            Self::Standard
        } else {
            Self::Ultrawide
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PaneFocus {
    #[default]
    Primary,
    Secondary,
    Tertiary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ChallengeStatusFilter {
    #[default]
    All,
    Unsolved,
    Solved,
    Hoarded,
}

impl ChallengeStatusFilter {
    pub const fn cycle(self) -> Self {
        match self {
            Self::All => Self::Unsolved,
            Self::Unsolved => Self::Solved,
            Self::Solved => Self::Hoarded,
            Self::Hoarded => Self::All,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Unsolved => "unsolved",
            Self::Solved => "solved",
            Self::Hoarded => "hoarded",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EventSeverity {
    #[default]
    Info,
    Success,
    Warning,
    Error,
    FirstBlood,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SolverPaneMode {
    #[default]
    PairsAndBus,
    PairsOnly,
    BusFeed,
    LogTail,
}

impl SolverPaneMode {
    pub const fn cycle(self) -> Self {
        match self {
            Self::PairsAndBus => Self::PairsOnly,
            Self::PairsOnly => Self::BusFeed,
            Self::BusFeed => Self::LogTail,
            Self::LogTail => Self::PairsAndBus,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::PairsAndBus => "Pairs+Bus",
            Self::PairsOnly => "Pairs",
            Self::BusFeed => "Bus",
            Self::LogTail => "Log",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StreamSource {
    #[default]
    Bus,
    SolverSlot(usize),
    ScoutSlot(usize),
    LegacyLog,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SolverPairRow {
    pub slot_index: usize,
    pub solver_model: String,
    pub scout_model: String,
    pub hypothesis: String,
    pub surface: Option<String>,
    pub solver_state: String,
    pub scout_verdict: String,
    pub epoch: u64,
    pub attempt: u32,
    pub vetoes_issued: u32,
    pub vetoes_accepted: u32,
    pub filter_blocks: u32,
    pub filter_recoveries: u32,
    pub tokens_used: u64,
    pub wall_ms: u64,
    pub solver_pid: Option<u32>,
    pub scout_pid: Option<u32>,
    pub last_tool: Option<String>,
    pub last_note: String,
    pub active_stage: Option<String>,
    pub is_winner: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WorkerStageSummary {
    pub plan_id: Option<String>,
    pub total_stages: usize,
    pub verified_stages: usize,
    pub escalated_stages: usize,
    pub failed_stages: usize,
    pub active_stage: Option<String>,
    pub last_stage_note: Option<String>,
}

impl WorkerStageSummary {
    pub fn is_active(&self) -> bool {
        self.plan_id.is_some()
            || self.total_stages > 0
            || self.verified_stages > 0
            || self.escalated_stages > 0
            || self.failed_stages > 0
            || self.active_stage.is_some()
    }

    pub fn merge_from(&mut self, other: &Self) {
        if self.plan_id.is_none() {
            self.plan_id = other.plan_id.clone();
        }
        self.total_stages = self.total_stages.max(other.total_stages);
        self.verified_stages = self.verified_stages.max(other.verified_stages);
        self.escalated_stages = self.escalated_stages.max(other.escalated_stages);
        self.failed_stages = self.failed_stages.max(other.failed_stages);
        let all_verified = self.total_stages > 0 && self.verified_stages >= self.total_stages;
        if all_verified {
            self.active_stage = None;
        } else if self.active_stage.is_none() {
            self.active_stage = other.active_stage.clone();
        }
        if self.last_stage_note.is_none() {
            self.last_stage_note = other.last_stage_note.clone();
        }
        let min_total = self.verified_stages.saturating_add(self.failed_stages);
        if self.total_stages < min_total {
            self.total_stages = min_total;
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VerificationSummary {
    pub verified: bool,
    pub canary_passed: bool,
    pub ast_clean: bool,
    pub offline_passed: bool,
    pub script_blake3_short: String,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BusEventRow {
    pub seq: u64,
    pub timestamp: String,
    pub challenge_id: String,
    pub epoch: u64,
    pub actor: String,
    pub slot_index: Option<usize>,
    pub kind: String,
    pub summary: String,
    pub severity: EventSeverity,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SurfaceClaimRow {
    pub surface: String,
    pub attack_class: String,
    pub owner_slot: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BotCategoryTelemetryRow {
    pub category: String,
    pub total_challenges: usize,
    pub solved_challenges: usize,
    pub total_tokens: u64,
    pub total_wall_ms: u64,
    pub vetoes_issued: u32,
    pub vetoes_accepted: u32,
    pub filter_blocks: u32,
    pub filter_recoveries: u32,
    pub winning_model: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BotGlobalSummary {
    pub orchestrator_running: bool,
    pub orchestrator_pid: Option<u32>,
    pub total_challenges: usize,
    pub active_challenges: usize,
    pub solved_count: usize,
    pub active_pairs: usize,
    pub total_tokens: u64,
    pub peak_wall_ms: u64,
    pub total_vetoes_issued: u32,
    pub total_vetoes_accepted: u32,
    pub total_filter_blocks: u32,
    pub total_filter_recoveries: u32,
    pub total_stages_planned: usize,
    pub total_stages_verified: usize,
    pub total_stages_escalated: usize,
    pub total_stages_failed: usize,
    pub verified_receipts: usize,
    pub opencode_models_tracked: usize,
    pub opencode_models_cooling: usize,
    pub opencode_models_healthy: usize,
    pub analysis_cache_entries: usize,
    pub total_opencode_rotations: u32,
    pub open_world_challenges: usize,
    pub categories: Vec<BotCategoryTelemetryRow>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SolverWorkerRow {
    pub challenge_id: String,
    pub challenge_name: String,
    pub category: String,
    pub backend: String,
    pub status: String,
    pub elapsed_secs: u64,
    pub elapsed_is_staleness: bool,
    pub last_message: String,
    pub log_path: Option<PathBuf>,
    pub worker_dir: Option<PathBuf>,
    pub parallel_solvers: usize,
    pub scout_count: usize,
    pub attempt: u32,
    pub epoch: u64,
    pub technique_state: String,
    pub tokens_used: u64,
    pub token_budget: u64,
    pub wall_ms: u64,
    pub wall_cap_ms: u64,
    pub started_at_unix: Option<i64>,
    pub winning_slot: Option<usize>,
    pub vetoes_issued: u32,
    pub vetoes_accepted: u32,
    pub filter_blocks: u32,
    pub filter_recoveries: u32,
    pub opencode_rotations: u32,
    pub open_world_mode: bool,
    pub last_failure_reason: Option<String>,
    pub pairs: Vec<SolverPairRow>,
    pub recent_bus: Vec<BusEventRow>,
    pub active_claims: Vec<SurfaceClaimRow>,
    pub slot_solver_logs: HashMap<usize, PathBuf>,
    pub slot_scout_logs: HashMap<usize, PathBuf>,
    pub bus_log_path: Option<PathBuf>,
    pub stage_summary: WorkerStageSummary,
    pub verification: Option<VerificationSummary>,
    pub handoff_report_path: Option<PathBuf>,
    pub handoff_report_md: Option<String>,
}

impl SolverWorkerRow {
    pub fn is_running(&self) -> bool {
        let low = self.status.to_ascii_lowercase();
        matches!(
            low.as_str(),
            "running"
                | "starting"
                | "verifying"
                | "planning"
                | "speculative_running"
                | "distilling"
                | "recovering"
                | "poison_and_recover"
                | "switching"
                | "model_switch"
                | "cooldown"
                | "cooldown_wait"
                | "scouting"
        )
    }

    pub fn effective_pair_count(&self) -> usize {
        self.pairs.len().max(self.parallel_solvers)
    }

    pub fn has_handoff_report(&self) -> bool {
        self.handoff_report_path.is_some()
            || self
                .handoff_report_md
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
    }

    pub fn resolve_stream_path(&self, source: StreamSource) -> Option<PathBuf> {
        match source {
            StreamSource::Bus => self.bus_log_path.clone().or_else(|| self.log_path.clone()),
            StreamSource::SolverSlot(slot) => self
                .slot_solver_logs
                .get(&slot)
                .cloned()
                .or_else(|| self.log_path.clone()),
            StreamSource::ScoutSlot(slot) => self.slot_scout_logs.get(&slot).cloned(),
            StreamSource::LegacyLog => self.log_path.clone(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct BotOnlySnapshot {
    pub bot_workers: Vec<SolverWorkerRow>,
    pub bot_summary: BotGlobalSummary,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchEventRow {
    pub timestamp: String,
    pub kind: String,
    pub challenge_name: String,
    pub detail: String,
    pub severity: EventSeverity,
}

#[derive(Debug, Clone, Default)]
pub struct VaultEntry {
    pub challenge_id: String,
    pub challenge_name: String,
    pub category: String,
    pub masked_preview: String,
    pub raw_flag: Option<SecretString>,
    pub flag_digest: Option<String>,
    pub updated_at: String,
    pub verdict: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct SystemHealthSummary {
    pub workspace_path: PathBuf,
    pub platform_name: String,
    pub platform_url: String,
    pub db_ok: bool,
    pub db_size_bytes: Option<u64>,
    pub vault_ok: bool,
    pub watch_lease_active: bool,
    pub bridge_status: String,
    pub total_challenges: usize,
    pub solved_challenges: usize,
    pub hoarded_flags: usize,
    pub active_containers: usize,
}

#[derive(Debug, Clone, Default)]
pub struct WorkspaceSnapshot {
    pub workspace_name: String,
    pub challenges: Vec<Challenge>,
    pub triage_by_id: HashMap<String, TriageReport>,
    pub verification_by_id: HashMap<String, VerificationSummary>,
    pub solver_workers: Vec<SolverWorkerRow>,
    pub watch_events: Vec<WatchEventRow>,
    pub vault_entries: Vec<VaultEntry>,
    pub scoreboard: Vec<ScoreboardEntry>,
    pub system: SystemHealthSummary,
    pub bot_summary: BotGlobalSummary,
}

#[derive(Debug, Clone)]
pub struct ToastNotice {
    pub message: String,
    pub is_error: bool,
    pub expires_at: Option<Instant>,
}

#[derive(Debug, Clone)]
pub enum TuiEvent {
    Key(KeyEvent),
    Mouse(MouseEvent),
    Paste(String),
    Resize(u16, u16),
    Tick(Instant),
    WorkspaceReloaded(Box<WorkspaceSnapshot>),
    BotReloaded(Box<BotOnlySnapshot>),
    LogLine(String),
    StatusToast { message: String, is_error: bool },
    Quit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TuiEffect {
    None,
    CopyClipboard(String),
    ExecExternal(ExternalTool),
    SetMouseCapture(bool),
    ReloadWorkspace,
    StartLogTail(PathBuf),
    Exit,
}
