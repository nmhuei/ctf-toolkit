use std::fs;
use std::path::{Path, PathBuf};

use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::ChallengeId;
pub use ctf_core::sanitize::sanitize_worker_key;
use ctf_storage::atomic::{AtomicFile, MODE_DIR_PRIVATE, MODE_PRIVATE, ensure_dir_mode};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub const DEFAULT_SOLVER_MODEL: &str = "gemini-4-hydrogen-high";
pub const DEFAULT_SCOUT_MODEL: &str = "gemini-4-hydrogen-high";
pub const DEFAULT_PLANNER_MODEL: &str = "gemini-4-hydrogen-high";
pub const DEFAULT_SPECIALIST_MODEL: &str = "gemini-4-neon-xhigh";
pub const DEFAULT_AUDITOR_MODEL: &str = "gemini-4-hydrogen-low";
pub const SOLVER_PROMPT: &str = "/goal implement task.md";
pub const SCOUT_PROMPT: &str = "/goal implement scout_task.md";
pub const BOT_DIR_NAME: &str = ".ctf-bot";

pub const DEFAULT_ESCALATION_LADDER: &[&str] = &[
    "gemini-4-hydrogen-high",
    "gemini-4-hydrogen-xhigh",
    "claude-sonnet-5-5-high",
    "gemini-4-carbon-high",
    "claude-opus-5-5-high",
    "gemini-4-neon-xhigh",
];

pub const DEFAULT_OPENCODE_MODEL_LADDER: &[&str] = &[
    "opencode/subq-savant-1.4-free",
    "opencode/seaglass-alpha-free",
    "opencode/deepseek-v4.1-flash-free#max",
    "opencode/iceman-free",
    "opencode/flint-40b-free",
    "opencode/mimo-v2.6-flash-free",
    "opencode/nemotron-3.5-super-vl-free",
    "opencode/hy4-flash-free",
    "opencode/nemotron-3.5-lightning-free",
    "opencode/big-pickle",
];

pub fn opencode_ladder_for_category(category: Option<&str>) -> Vec<&'static str> {
    let cat_low = category
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if matches!(cat_low.as_str(), "web" | "pwn") {
        let mut out = Vec::with_capacity(DEFAULT_OPENCODE_MODEL_LADDER.len());
        out.push("opencode/seaglass-alpha-free");
        out.push("opencode/subq-savant-1.4-free");
        for &model in DEFAULT_OPENCODE_MODEL_LADDER {
            if !out.contains(&model) {
                out.push(model);
            }
        }
        out
    } else {
        DEFAULT_OPENCODE_MODEL_LADDER.to_vec()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum QuotaPool {
    Gemini,
    ClaudeAndGpt,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ModelFamily {
    GeminiHydrogen,
    GeminiNeon,
    GeminiCarbon,
    ClaudeOpus,
    ClaudeSonnet,
    Custom,
}

impl ModelFamily {
    pub const fn quota_pool(self) -> QuotaPool {
        match self {
            Self::GeminiHydrogen | Self::GeminiNeon | Self::GeminiCarbon => QuotaPool::Gemini,
            Self::ClaudeOpus | Self::ClaudeSonnet => QuotaPool::ClaudeAndGpt,
            Self::Custom => QuotaPool::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelSpec {
    pub slug: &'static str,
    pub aliases: &'static [&'static str],
    pub family: ModelFamily,
    pub effort: &'static str,
    pub recommended_for_solver: bool,
    pub recommended_for_scout: bool,
    pub min_timeout_secs: u64,
}

const MODEL_CATALOG: &[ModelSpec] = &[
    ModelSpec {
        slug: "gemini-4-hydrogen-low",
        aliases: &["hydrogen-low", "h-low"],
        family: ModelFamily::GeminiHydrogen,
        effort: "low",
        recommended_for_solver: false,
        recommended_for_scout: true,
        min_timeout_secs: 30,
    },
    ModelSpec {
        slug: "gemini-4-hydrogen-medium",
        aliases: &["hydrogen-medium", "hydrogen-med", "h-medium", "h-med"],
        family: ModelFamily::GeminiHydrogen,
        effort: "medium",
        recommended_for_solver: false,
        recommended_for_scout: true,
        min_timeout_secs: 75,
    },
    ModelSpec {
        slug: "gemini-4-hydrogen-high",
        aliases: &["hydrogen-high", "hydrogen", "h-high"],
        family: ModelFamily::GeminiHydrogen,
        effort: "high",
        recommended_for_solver: true,
        recommended_for_scout: true,
        min_timeout_secs: 90,
    },
    ModelSpec {
        slug: "gemini-4-hydrogen-xhigh",
        aliases: &["hydrogen-xhigh", "h-xhigh"],
        family: ModelFamily::GeminiHydrogen,
        effort: "xhigh",
        recommended_for_solver: true,
        recommended_for_scout: false,
        min_timeout_secs: 120,
    },
    ModelSpec {
        slug: "gemini-4-carbon-low",
        aliases: &["carbon-low", "c-low"],
        family: ModelFamily::GeminiCarbon,
        effort: "low",
        recommended_for_solver: false,
        recommended_for_scout: true,
        min_timeout_secs: 90,
    },
    ModelSpec {
        slug: "gemini-4-carbon-medium",
        aliases: &["carbon-medium", "carbon-med", "c-medium", "c-med"],
        family: ModelFamily::GeminiCarbon,
        effort: "medium",
        recommended_for_solver: false,
        recommended_for_scout: true,
        min_timeout_secs: 90,
    },
    ModelSpec {
        slug: "gemini-4-carbon-high",
        aliases: &["carbon-high", "carbon", "c-high"],
        family: ModelFamily::GeminiCarbon,
        effort: "high",
        recommended_for_solver: true,
        recommended_for_scout: false,
        min_timeout_secs: 120,
    },
    ModelSpec {
        slug: "gemini-4-neon-low",
        aliases: &["neon-low", "n-low"],
        family: ModelFamily::GeminiNeon,
        effort: "low",
        recommended_for_solver: false,
        recommended_for_scout: true,
        min_timeout_secs: 90,
    },
    ModelSpec {
        slug: "gemini-4-neon-medium",
        aliases: &["neon-medium", "neon-med", "n-medium", "n-med"],
        family: ModelFamily::GeminiNeon,
        effort: "medium",
        recommended_for_solver: false,
        recommended_for_scout: true,
        min_timeout_secs: 90,
    },
    ModelSpec {
        slug: "gemini-4-neon-high",
        aliases: &["neon-high", "neon", "n-high"],
        family: ModelFamily::GeminiNeon,
        effort: "high",
        recommended_for_solver: true,
        recommended_for_scout: false,
        min_timeout_secs: 120,
    },
    ModelSpec {
        slug: "gemini-4-neon-xhigh",
        aliases: &["neon-xhigh", "n-xhigh"],
        family: ModelFamily::GeminiNeon,
        effort: "xhigh",
        recommended_for_solver: true,
        recommended_for_scout: false,
        min_timeout_secs: 150,
    },
    ModelSpec {
        slug: "claude-sonnet-5-5-low",
        aliases: &["sonnet-low"],
        family: ModelFamily::ClaudeSonnet,
        effort: "low",
        recommended_for_solver: false,
        recommended_for_scout: true,
        min_timeout_secs: 60,
    },
    ModelSpec {
        slug: "claude-sonnet-5-5-medium",
        aliases: &["sonnet-medium", "sonnet-med"],
        family: ModelFamily::ClaudeSonnet,
        effort: "medium",
        recommended_for_solver: true,
        recommended_for_scout: true,
        min_timeout_secs: 90,
    },
    ModelSpec {
        slug: "claude-sonnet-5-5-high",
        aliases: &["sonnet-high", "sonnet"],
        family: ModelFamily::ClaudeSonnet,
        effort: "high",
        recommended_for_solver: true,
        recommended_for_scout: false,
        min_timeout_secs: 90,
    },
    ModelSpec {
        slug: "claude-opus-5-5-low",
        aliases: &["opus-low"],
        family: ModelFamily::ClaudeOpus,
        effort: "low",
        recommended_for_solver: false,
        recommended_for_scout: true,
        min_timeout_secs: 60,
    },
    ModelSpec {
        slug: "claude-opus-5-5-medium",
        aliases: &["opus-medium", "opus-med"],
        family: ModelFamily::ClaudeOpus,
        effort: "medium",
        recommended_for_solver: true,
        recommended_for_scout: false,
        min_timeout_secs: 90,
    },
    ModelSpec {
        slug: "claude-opus-5-5-high",
        aliases: &["opus-high", "opus"],
        family: ModelFamily::ClaudeOpus,
        effort: "high",
        recommended_for_solver: true,
        recommended_for_scout: false,
        min_timeout_secs: 120,
    },
];

pub fn available_models() -> &'static [ModelSpec] {
    MODEL_CATALOG
}

pub fn find_model_spec(slug_or_alias: &str) -> Option<&'static ModelSpec> {
    let trimmed = slug_or_alias.trim();
    if trimmed.is_empty() {
        return None;
    }
    let normalized = trimmed.to_ascii_lowercase();
    MODEL_CATALOG.iter().find(|spec| {
        spec.slug == normalized
            || spec
                .aliases
                .iter()
                .any(|alias| alias.eq_ignore_ascii_case(&normalized))
    })
}

pub fn resolve_model_alias(input: &str) -> String {
    let trimmed = input.trim();
    if let Some(spec) = find_model_spec(trimmed) {
        return spec.slug.to_owned();
    }
    trimmed.to_owned()
}

pub fn effective_min_timeout_secs(model: &str, fallback_secs: u64) -> u64 {
    find_model_spec(model).map_or(fallback_secs, |spec| spec.min_timeout_secs)
}

pub fn provider_of_model(slug: &str) -> Option<&str> {
    let trimmed = slug.trim();
    let (provider, rest) = trimmed.split_once('/')?;
    let provider = provider.trim();
    if provider.is_empty() || rest.trim().is_empty() {
        return None;
    }
    Some(provider)
}

pub fn quota_pool_for_model(slug_or_alias: &str) -> QuotaPool {
    let trimmed = slug_or_alias.trim();
    if trimmed.is_empty() || trimmed.contains('/') {
        return QuotaPool::Unknown;
    }
    if let Some(spec) = find_model_spec(trimmed) {
        return spec.family.quota_pool();
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("gemini")
        || lower.contains("hydrogen")
        || lower.contains("neon")
        || lower.contains("carbon")
    {
        QuotaPool::Gemini
    } else if lower.contains("claude")
        || lower.contains("opus")
        || lower.contains("sonnet")
        || lower.contains("haiku")
        || lower.contains("gpt")
        || lower.contains("openai")
        || lower == "o1"
        || lower.starts_with("o1-")
        || lower == "o3"
        || lower.starts_with("o3-")
        || lower == "o4"
        || lower.starts_with("o4-")
    {
        QuotaPool::ClaudeAndGpt
    } else {
        QuotaPool::Unknown
    }
}

pub fn pool_ordered_solver_models(pool: QuotaPool) -> Vec<&'static str> {
    if pool == QuotaPool::Unknown {
        return Vec::new();
    }
    let mut out: Vec<&'static str> = Vec::new();
    for &slug in DEFAULT_ESCALATION_LADDER {
        if quota_pool_for_model(slug) == pool && !out.contains(&slug) {
            out.push(slug);
        }
    }
    for spec in MODEL_CATALOG {
        if spec.recommended_for_solver
            && spec.family.quota_pool() == pool
            && !out.contains(&spec.slug)
        {
            out.push(spec.slug);
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LaunchMode {
    #[default]
    SingleTurnPrint,
    BidirectionalStreamJson,
    AcpSharedServer,
    #[serde(rename = "opencode", alias = "opencode_cli")]
    OpenCode,
}

impl LaunchMode {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::SingleTurnPrint => "single_turn_print",
            Self::BidirectionalStreamJson => "bidirectional_stream_json",
            Self::AcpSharedServer => "acp_shared_server",
            Self::OpenCode => "opencode",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PlannerMode {
    #[default]
    Template,
    AiStructured,
}

fn default_quota_low_threshold_pct() -> u8 {
    2
}

fn default_quota_cache_ttl_secs() -> u64 {
    60
}

fn default_pacer_tpm_limit() -> u64 {
    400_000
}

fn default_pacer_rpm_limit() -> u32 {
    24
}

fn default_pacer_safety_margin_bps() -> u16 {
    8_500
}

fn default_decomposer_timeout_secs() -> u64 {
    35
}

fn default_enable_task_decomposer() -> bool {
    true
}

fn default_task_decomposer_model() -> String {
    String::from(DEFAULT_SCOUT_MODEL)
}

fn default_specialist_model() -> String {
    String::from(DEFAULT_SPECIALIST_MODEL)
}

fn default_enable_decoy_audit() -> bool {
    true
}

fn default_auditor_model() -> String {
    String::from(DEFAULT_AUDITOR_MODEL)
}

fn default_auditor_timeout_secs() -> u64 {
    20
}

fn default_opencode_binary() -> String {
    String::from(crate::opencode::DEFAULT_OPENCODE_BINARY)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct BotBudgets {
    pub max_concurrent_challenges: usize,
    pub max_attempts: u32,
    pub max_pivots_per_attempt: u32,
    pub scout_timeout_secs: u64,
    pub veto_grace_secs: u64,
    pub veto_force_restart_secs: u64,
    pub rebuttal_probation_secs: u64,
    pub auto_scout_idle_secs: u64,
    pub per_challenge_wall_cap_secs: u64,
    pub max_total_tokens_per_challenge: u64,
    pub ai_planner_timeout_secs: u64,
    pub ram_budget_mb_per_pair: u64,
    pub ram_reserve_mb: u64,
    pub max_concurrent_agent_pairs: Option<usize>,
    pub stall_token_cap: u64,
    #[serde(default)]
    pub until_solved: bool,
    #[serde(default = "default_quota_low_threshold_pct")]
    pub quota_low_threshold_pct: u8,
    #[serde(default = "default_quota_cache_ttl_secs")]
    pub quota_cache_ttl_secs: u64,
    #[serde(default = "default_pacer_tpm_limit")]
    pub pacer_tpm_limit: u64,
    #[serde(default = "default_pacer_rpm_limit")]
    pub pacer_rpm_limit: u32,
    #[serde(default = "default_pacer_safety_margin_bps")]
    pub pacer_safety_margin_bps: u16,
    #[serde(default = "default_decomposer_timeout_secs")]
    pub decomposer_timeout_secs: u64,
    #[serde(default = "default_auditor_timeout_secs")]
    pub auditor_timeout_secs: u64,
}

impl Default for BotBudgets {
    fn default() -> Self {
        Self {
            max_concurrent_challenges: 3,
            max_attempts: 3,
            max_pivots_per_attempt: 4,
            scout_timeout_secs: 90,
            veto_grace_secs: 45,
            veto_force_restart_secs: 30,
            rebuttal_probation_secs: 120,
            auto_scout_idle_secs: 35,
            per_challenge_wall_cap_secs: 1_800,
            max_total_tokens_per_challenge: 2_000_000,
            ai_planner_timeout_secs: 35,
            ram_budget_mb_per_pair: 2_560,
            ram_reserve_mb: 2_048,
            max_concurrent_agent_pairs: None,
            stall_token_cap: 400_000,
            until_solved: false,
            quota_low_threshold_pct: default_quota_low_threshold_pct(),
            quota_cache_ttl_secs: default_quota_cache_ttl_secs(),
            pacer_tpm_limit: default_pacer_tpm_limit(),
            pacer_rpm_limit: default_pacer_rpm_limit(),
            pacer_safety_margin_bps: default_pacer_safety_margin_bps(),
            decomposer_timeout_secs: default_decomposer_timeout_secs(),
            auditor_timeout_secs: default_auditor_timeout_secs(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct TopologyOverride {
    pub parallel_solvers: Option<usize>,
    pub scout_count: Option<usize>,
    pub solver_models: Vec<String>,
    pub enable_ai_planner: Option<bool>,
    #[serde(default)]
    pub scout_model: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct BotConfig {
    pub agy_binary: String,
    pub ctf_binary: String,
    pub default_solver_model: String,
    pub default_scout_model: String,
    pub escalation_ladder: Vec<String>,
    pub planner_mode: PlannerMode,
    pub ai_planner_model: String,
    #[serde(default = "default_enable_task_decomposer")]
    pub enable_task_decomposer: bool,
    #[serde(default = "default_task_decomposer_model")]
    pub task_decomposer_model: String,
    #[serde(default = "default_specialist_model")]
    pub specialist_model: String,
    #[serde(default = "default_enable_decoy_audit")]
    pub enable_decoy_audit: bool,
    #[serde(default = "default_auditor_model")]
    pub auditor_model: String,
    pub category_soft_cap: usize,
    pub auto_submit: bool,
    #[serde(default)]
    pub launch_mode: LaunchMode,
    #[serde(default = "default_opencode_binary")]
    pub opencode_binary: String,
    #[serde(default)]
    pub opencode_models: Vec<String>,
    #[serde(default)]
    pub opencode_provider_priority: Vec<String>,
    #[serde(default)]
    pub opencode_fallback: bool,
    #[serde(default)]
    pub public_callback_url: Option<String>,
    #[serde(default)]
    pub enable_public_tunnel: bool,
    pub budgets: BotBudgets,
    pub topology_override: TopologyOverride,
}

impl Default for BotConfig {
    fn default() -> Self {
        Self {
            agy_binary: String::from("agy"),
            ctf_binary: String::from("ctf"),
            default_solver_model: String::from(DEFAULT_SOLVER_MODEL),
            default_scout_model: String::from(DEFAULT_SCOUT_MODEL),
            escalation_ladder: DEFAULT_ESCALATION_LADDER
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            planner_mode: PlannerMode::Template,
            ai_planner_model: String::from(DEFAULT_PLANNER_MODEL),
            enable_task_decomposer: default_enable_task_decomposer(),
            task_decomposer_model: default_task_decomposer_model(),
            specialist_model: default_specialist_model(),
            enable_decoy_audit: default_enable_decoy_audit(),
            auditor_model: default_auditor_model(),
            category_soft_cap: 2,
            auto_submit: false,
            launch_mode: LaunchMode::SingleTurnPrint,
            opencode_binary: default_opencode_binary(),
            opencode_models: Vec::new(),
            opencode_provider_priority: Vec::new(),
            opencode_fallback: false,
            public_callback_url: None,
            enable_public_tunnel: false,
            budgets: BotBudgets::default(),
            topology_override: TopologyOverride::default(),
        }
    }
}

impl BotConfig {
    pub fn normalize_models(&mut self) {
        self.default_solver_model = resolve_model_alias(&self.default_solver_model);
        self.default_scout_model = resolve_model_alias(&self.default_scout_model);
        self.ai_planner_model = resolve_model_alias(&self.ai_planner_model);
        self.task_decomposer_model = resolve_model_alias(&self.task_decomposer_model);
        let resolved_specialist = resolve_model_alias(&self.specialist_model);
        self.specialist_model = if resolved_specialist.trim().is_empty() {
            default_specialist_model()
        } else {
            resolved_specialist
        };
        let resolved_auditor = resolve_model_alias(&self.auditor_model);
        self.auditor_model = if resolved_auditor.trim().is_empty() {
            default_auditor_model()
        } else {
            resolved_auditor
        };
        for item in &mut self.escalation_ladder {
            *item = resolve_model_alias(item);
        }
        for item in &mut self.topology_override.solver_models {
            *item = resolve_model_alias(item);
        }
        self.topology_override
            .solver_models
            .retain(|m| !m.trim().is_empty());
        if let Some(ref mut sm) = self.topology_override.scout_model {
            let resolved = resolve_model_alias(sm);
            if resolved.trim().is_empty() {
                self.topology_override.scout_model = None;
            } else {
                *sm = resolved;
            }
        }
        if self.escalation_ladder.is_empty() {
            self.escalation_ladder = DEFAULT_ESCALATION_LADDER
                .iter()
                .map(|s| (*s).to_owned())
                .collect();
        }
        if self.opencode_binary.trim().is_empty() {
            self.opencode_binary = default_opencode_binary();
        }
        for item in &mut self.opencode_models {
            *item = item.trim().to_owned();
        }
        self.opencode_models.retain(|m| !m.is_empty());
        let mut seen_providers = std::collections::HashSet::new();
        let mut norm_providers = Vec::with_capacity(self.opencode_provider_priority.len());
        for item in &self.opencode_provider_priority {
            let clean = item.trim().trim_end_matches('/').to_ascii_lowercase();
            if !clean.is_empty() && seen_providers.insert(clean.clone()) {
                norm_providers.push(clean);
            }
        }
        self.opencode_provider_priority = norm_providers;
    }

    pub fn load_from_workspace(workspace_root: &Path) -> CtfResult<Self> {
        let layout = BotWorkspaceLayout::new(workspace_root);
        let config_path = layout.config_path();
        if !config_path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(&config_path)
            .map_err(|e| CtfError::io(format!("reading {}", config_path.display()), e))?;
        let mut parsed: Self = toml::from_str(&raw)?;
        parsed.normalize_models();
        Ok(parsed)
    }

    pub fn save_to_workspace(&self, workspace_root: &Path) -> CtfResult<PathBuf> {
        let layout = BotWorkspaceLayout::new(workspace_root);
        layout.ensure_base_dirs()?;
        let mut normalized = self.clone();
        normalized.normalize_models();
        let rendered = toml::to_string_pretty(&normalized)?;
        let config_path = layout.config_path();
        AtomicFile::write_atomic(&config_path, rendered.as_bytes(), MODE_PRIVATE)?;
        Ok(config_path)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BotWorkspaceLayout {
    workspace_root: PathBuf,
}

impl BotWorkspaceLayout {
    pub fn new(workspace_root: impl Into<PathBuf>) -> Self {
        Self {
            workspace_root: workspace_root.into(),
        }
    }

    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    pub fn root_dir(&self) -> PathBuf {
        self.workspace_root.join(BOT_DIR_NAME)
    }

    pub fn config_path(&self) -> PathBuf {
        self.root_dir().join("bot.toml")
    }

    pub fn categories_dir(&self) -> PathBuf {
        self.root_dir().join("categories")
    }

    pub fn state_path(&self) -> PathBuf {
        self.root_dir().join("state.json")
    }

    pub fn workers_dir(&self) -> PathBuf {
        self.root_dir().join("workers")
    }

    pub fn orchestrators_dir(&self) -> PathBuf {
        self.root_dir().join("orchestrators")
    }

    pub fn orchestrator_pid_path(&self, run_id: &str) -> PathBuf {
        let safe = sanitize_path_segment(run_id, "run");
        self.orchestrators_dir().join(format!("{safe}.pid"))
    }

    pub fn mcp_secret_path(&self, run_id: &str) -> PathBuf {
        let safe = sanitize_path_segment(run_id, "run");
        self.orchestrators_dir().join(format!("{safe}.secret"))
    }

    pub fn live_logs_dir(&self) -> PathBuf {
        self.workspace_root.join(".ctf").join("logs")
    }

    pub fn worker_key(challenge_id: &ChallengeId) -> String {
        sanitize_worker_key(challenge_id.as_str())
    }

    pub fn worker_dir(&self, challenge_id: &ChallengeId) -> PathBuf {
        self.workers_dir().join(Self::worker_key(challenge_id))
    }

    pub fn live_log_path(&self, challenge_id: &ChallengeId) -> PathBuf {
        self.live_logs_dir()
            .join(format!("{}.log", Self::worker_key(challenge_id)))
    }

    pub fn ensure_base_dirs(&self) -> CtfResult<()> {
        ensure_dir_mode(&self.root_dir(), MODE_DIR_PRIVATE)?;
        ensure_dir_mode(&self.categories_dir(), MODE_DIR_PRIVATE)?;
        ensure_dir_mode(&self.workers_dir(), MODE_DIR_PRIVATE)?;
        ensure_dir_mode(&self.orchestrators_dir(), MODE_DIR_PRIVATE)?;
        Ok(())
    }

    pub fn worker_paths(&self, challenge_id: &ChallengeId, _slug: &str) -> WorkerPaths {
        WorkerPaths::new(self.worker_dir(challenge_id))
    }

    pub fn worker_paths_for_id(&self, challenge_id: &ChallengeId) -> WorkerPaths {
        WorkerPaths::new(self.worker_dir(challenge_id))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotPaths {
    pub dir: PathBuf,
    pub task_md: PathBuf,
    pub solver_settings_json: PathBuf,
    pub solver_stream_ndjson: PathBuf,
    pub checkpoint_json: PathBuf,
    pub agents_dir: PathBuf,
    pub mcp_config_json: PathBuf,
    pub attempts_dir: PathBuf,
    pub bus_jsonl: PathBuf,
}

impl SlotPaths {
    pub fn new(
        dir: PathBuf,
        bus_jsonl: PathBuf,
        logs_dir: &Path,
        attempts_dir: PathBuf,
        slot_index: usize,
    ) -> Self {
        let agents_dir = dir.join(".agents");
        let mcp_config_json = agents_dir.join("mcp_config.json");
        Self {
            task_md: dir.join("task.md"),
            solver_settings_json: dir.join("solver_settings.json"),
            solver_stream_ndjson: logs_dir.join(format!("slot_{slot_index}_solver.ndjson")),
            checkpoint_json: dir.join("checkpoint.json"),
            agents_dir,
            mcp_config_json,
            attempts_dir,
            bus_jsonl,
            dir,
        }
    }

    pub fn stages_dir(&self) -> PathBuf {
        self.dir.join("stages")
    }

    pub fn stage_ledger_path(&self) -> PathBuf {
        self.dir.join("stage_ledger.json")
    }

    pub fn attempt_task_md(&self, attempt: u32) -> PathBuf {
        self.attempts_dir
            .join(format!("attempt_{attempt:02}_task.md"))
    }

    pub fn solver_path(&self, solver_relpath: &str) -> PathBuf {
        let rel = if solver_relpath.trim().is_empty() {
            "solve.py"
        } else {
            solver_relpath
        };
        self.dir.join(rel)
    }

    pub fn ensure_dirs(&self) -> CtfResult<()> {
        ensure_dir_mode(&self.dir, MODE_DIR_PRIVATE)?;
        ensure_dir_mode(&self.agents_dir, MODE_DIR_PRIVATE)?;
        ensure_dir_mode(&self.attempts_dir, MODE_DIR_PRIVATE)?;
        if let Some(logs_parent) = self.solver_stream_ndjson.parent() {
            ensure_dir_mode(logs_parent, MODE_DIR_PRIVATE)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScoutPaths {
    pub dir: PathBuf,
    pub scout_task_md: PathBuf,
    pub scout_settings_json: PathBuf,
    pub scout_stream_ndjson: PathBuf,
    pub agents_dir: PathBuf,
    pub mcp_config_json: PathBuf,
    pub scout_report_md: PathBuf,
}

impl ScoutPaths {
    pub fn new(dir: PathBuf, logs_dir: &Path, scout_index: usize) -> Self {
        let agents_dir = dir.join(".agents");
        let mcp_config_json = agents_dir.join("mcp_config.json");
        Self {
            scout_task_md: dir.join("scout_task.md"),
            scout_settings_json: dir.join("scout_settings.json"),
            scout_stream_ndjson: logs_dir.join(format!("scout_{scout_index}_stream.ndjson")),
            agents_dir,
            mcp_config_json,
            scout_report_md: dir.join("scout_report.md"),
            dir,
        }
    }

    pub fn ensure_dirs(&self) -> CtfResult<()> {
        ensure_dir_mode(&self.dir, MODE_DIR_PRIVATE)?;
        ensure_dir_mode(&self.agents_dir, MODE_DIR_PRIVATE)?;
        if let Some(logs_parent) = self.scout_stream_ndjson.parent() {
            ensure_dir_mode(logs_parent, MODE_DIR_PRIVATE)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerPaths {
    pub dir: PathBuf,
    pub task_md: PathBuf,
    pub scout_task_md: PathBuf,
    pub solver_settings_json: PathBuf,
    pub scout_settings_json: PathBuf,
    pub agents_dir: PathBuf,
    pub mcp_config_json: PathBuf,
    pub bus_jsonl: PathBuf,
    pub logs_dir: PathBuf,
    pub solver_stream_ndjson: PathBuf,
    pub scout_stream_ndjson: PathBuf,
    pub planner_stream_ndjson: PathBuf,
    pub checkpoint_json: PathBuf,
    pub status_json: PathBuf,
    pub telemetry_path: PathBuf,
    pub scout_report_md: PathBuf,
    pub attempts_dir: PathBuf,
}

impl WorkerPaths {
    pub fn new(dir: PathBuf) -> Self {
        let agents_dir = dir.join(".agents");
        let mcp_config_json = agents_dir.join("mcp_config.json");
        let logs_dir = dir.join("logs");
        let attempts_dir = dir.join("attempts");
        Self {
            task_md: dir.join("task.md"),
            scout_task_md: dir.join("scout_task.md"),
            solver_settings_json: dir.join("solver_settings.json"),
            scout_settings_json: dir.join("scout_settings.json"),
            agents_dir,
            mcp_config_json,
            bus_jsonl: dir.join("bus.jsonl"),
            solver_stream_ndjson: logs_dir.join("solver_stream.ndjson"),
            scout_stream_ndjson: logs_dir.join("scout_stream.ndjson"),
            planner_stream_ndjson: logs_dir.join("planner_stream.ndjson"),
            logs_dir,
            checkpoint_json: dir.join("checkpoint.json"),
            status_json: dir.join("status.json"),
            telemetry_path: dir.join("telemetry.json"),
            scout_report_md: dir.join("scout_report.md"),
            attempts_dir,
            dir,
        }
    }

    pub fn slot_dir(&self, slot_index: usize) -> PathBuf {
        self.dir.join(format!("slot_{slot_index}"))
    }

    pub fn scout_dir(&self, scout_index: usize) -> PathBuf {
        self.dir.join(format!("scout_{scout_index}"))
    }

    pub fn scout_dir_for_slot(&self, scout_index: usize, slot_index: usize) -> PathBuf {
        self.dir.join(format!("scout_{scout_index}_slot_{slot_index}"))
    }

    pub fn slot_paths(&self, slot_index: usize) -> SlotPaths {
        let sdir = self.slot_dir(slot_index);
        let attempts = self.attempts_dir.join(format!("slot_{slot_index}"));
        SlotPaths::new(
            sdir,
            self.bus_jsonl.clone(),
            &self.logs_dir,
            attempts,
            slot_index,
        )
    }

    pub fn scout_paths(&self, scout_index: usize) -> ScoutPaths {
        ScoutPaths::new(self.scout_dir(scout_index), &self.logs_dir, scout_index)
    }

    pub fn for_slot(&self, slot_index: usize, share_bus: bool) -> Self {
        let sdir = self.slot_dir(slot_index);
        let mut slot = Self::new(sdir);
        if share_bus {
            slot.bus_jsonl = self.bus_jsonl.clone();
        }
        slot.logs_dir = self.logs_dir.clone();
        slot.solver_stream_ndjson = self.logs_dir.join(format!("slot_{slot_index}_solver.ndjson"));
        slot.scout_stream_ndjson = self.logs_dir.join(format!("slot_{slot_index}_scout.ndjson"));
        slot.planner_stream_ndjson = self.planner_stream_ndjson.clone();
        slot.attempts_dir = self.attempts_dir.join(format!("slot_{slot_index}"));
        slot.status_json = self.status_json.clone();
        slot.telemetry_path = self.telemetry_path.clone();
        slot.scout_report_md = slot.dir.join("scout_report.md");
        slot
    }

    pub fn for_scout(&self, scout_index: usize, bus_jsonl: PathBuf) -> Self {
        let sc_dir = self.scout_dir(scout_index);
        let mut scout = Self::new(sc_dir);
        scout.bus_jsonl = bus_jsonl;
        scout.logs_dir = self.logs_dir.clone();
        scout.solver_stream_ndjson = self
            .logs_dir
            .join(format!("scout_{scout_index}_solver.ndjson"));
        scout.scout_stream_ndjson = self
            .logs_dir
            .join(format!("scout_{scout_index}_stream.ndjson"));
        scout.planner_stream_ndjson = self.planner_stream_ndjson.clone();
        scout.attempts_dir = self.attempts_dir.join(format!("scout_{scout_index}"));
        scout.status_json = self.status_json.clone();
        scout.telemetry_path = self.telemetry_path.clone();
        scout.scout_report_md = self.scout_report_md.clone();
        scout
    }

    pub fn for_slot_scout(
        &self,
        scout_index: usize,
        slot_index: usize,
        bus_jsonl: PathBuf,
    ) -> Self {
        let sc_dir = self.scout_dir_for_slot(scout_index, slot_index);
        let mut scout = Self::new(sc_dir);
        scout.bus_jsonl = bus_jsonl;
        scout.logs_dir = self.logs_dir.clone();
        scout.solver_stream_ndjson = self
            .logs_dir
            .join(format!("scout_{scout_index}_slot_{slot_index}_solver.ndjson"));
        scout.scout_stream_ndjson = self
            .logs_dir
            .join(format!("scout_{scout_index}_slot_{slot_index}_stream.ndjson"));
        scout.planner_stream_ndjson = self.planner_stream_ndjson.clone();
        scout.attempts_dir = self
            .attempts_dir
            .join(format!("scout_{scout_index}_slot_{slot_index}"));
        scout.status_json = self.status_json.clone();
        scout.telemetry_path = self.telemetry_path.clone();
        scout.scout_report_md = self.slot_dir(slot_index).join("scout_report.md");
        scout
    }

    pub fn stages_dir(&self) -> PathBuf {
        self.dir.join("stages")
    }

    pub fn stage_ledger_path(&self) -> PathBuf {
        self.dir.join("stage_ledger.json")
    }

    pub fn worker_lock_path(&self) -> PathBuf {
        self.dir.join("worker.lock")
    }

    pub fn handoff_report_path(&self) -> PathBuf {
        self.dir.join("handoff_report.md")
    }

    pub fn task_decomposition_path(&self) -> PathBuf {
        self.dir.join("task_decomposition.json")
    }

    pub fn auditor_stream_ndjson(&self, slot_index: usize) -> PathBuf {
        self.logs_dir
            .join(format!("slot_{slot_index}_auditor.ndjson"))
    }

    pub fn for_formal_stage(
        &self,
        slot_index: usize,
        safe_stage_id: &str,
        formal_dir: PathBuf,
        runtime_dir: PathBuf,
    ) -> Self {
        let safe_id = sanitize_path_segment(safe_stage_id, "stage");
        let agents_dir = runtime_dir.join(".agents");
        let mcp_config_json = agents_dir.join("mcp_config.json");
        Self {
            task_md: formal_dir.join("TASK.md"),
            scout_task_md: runtime_dir.join("scout_task.md"),
            solver_settings_json: runtime_dir.join("solver_settings.json"),
            scout_settings_json: runtime_dir.join("scout_settings.json"),
            agents_dir,
            mcp_config_json,
            bus_jsonl: self.bus_jsonl.clone(),
            logs_dir: self.logs_dir.clone(),
            solver_stream_ndjson: self
                .logs_dir
                .join(format!("slot_{slot_index}_formal_{safe_id}_solver.ndjson")),
            scout_stream_ndjson: self
                .logs_dir
                .join(format!("slot_{slot_index}_formal_{safe_id}_scout.ndjson")),
            planner_stream_ndjson: self.planner_stream_ndjson.clone(),
            checkpoint_json: runtime_dir.join("checkpoint.json"),
            status_json: self.status_json.clone(),
            telemetry_path: self.telemetry_path.clone(),
            scout_report_md: self.scout_report_md.clone(),
            attempts_dir: self
                .attempts_dir
                .join(format!("slot_{slot_index}_formal_{safe_id}")),
            dir: formal_dir,
        }
    }

    pub fn attempt_task_md(&self, attempt: u32) -> PathBuf {
        self.attempts_dir
            .join(format!("attempt_{attempt:02}_task.md"))
    }

    pub fn ensure_dirs(&self) -> CtfResult<()> {
        ensure_dir_mode(&self.dir, MODE_DIR_PRIVATE)?;
        if let Some(runtime_parent) = self.agents_dir.parent() {
            ensure_dir_mode(runtime_parent, MODE_DIR_PRIVATE)?;
        }
        ensure_dir_mode(&self.agents_dir, MODE_DIR_PRIVATE)?;
        ensure_dir_mode(&self.attempts_dir, MODE_DIR_PRIVATE)?;
        ensure_dir_mode(&self.logs_dir, MODE_DIR_PRIVATE)?;
        Ok(())
    }
}

pub fn sanitize_path_segment(raw: &str, fallback: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(64));
    let mut prev_underscore = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' {
            out.push(ch.to_ascii_lowercase());
            prev_underscore = false;
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
        if out.len() >= 48 {
            break;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        fallback.to_owned()
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn model_catalog_and_alias_resolution_work() {
        assert_eq!(available_models().len(), 17);
        assert_eq!(
            resolve_model_alias("hydrogen-high"),
            "gemini-4-hydrogen-high"
        );
        assert_eq!(resolve_model_alias("neon-xhigh"), "gemini-4-neon-xhigh");
        assert_eq!(resolve_model_alias("opus-high"), "claude-opus-5-5-high");
        assert_eq!(
            resolve_model_alias("sonnet-high"),
            "claude-sonnet-5-5-high"
        );
        assert_eq!(
            resolve_model_alias("CARBON-MEDIUM"),
            "gemini-4-carbon-medium"
        );
        assert_eq!(
            resolve_model_alias("custom-future-model-v9"),
            "custom-future-model-v9"
        );
        assert!(find_model_spec("gemini-4-hydrogen-high").is_some());
        assert!(find_model_spec("unknown-model").is_none());
    }

    #[test]
    fn bot_config_defaults_and_atomic_save_load_roundtrip() -> CtfResult<()> {
        let dir = tempdir()?;
        let loaded_missing = BotConfig::load_from_workspace(dir.path())?;
        assert_eq!(DEFAULT_SOLVER_MODEL, "gemini-4-hydrogen-high");
        assert_eq!(DEFAULT_SCOUT_MODEL, "gemini-4-hydrogen-high");
        assert_eq!(DEFAULT_PLANNER_MODEL, "gemini-4-hydrogen-high");
        assert_eq!(loaded_missing, BotConfig::default());
        assert_eq!(loaded_missing.default_solver_model, DEFAULT_SOLVER_MODEL);
        assert_eq!(loaded_missing.default_scout_model, DEFAULT_SCOUT_MODEL);
        assert_eq!(loaded_missing.ai_planner_model, DEFAULT_PLANNER_MODEL);
        assert!(loaded_missing.enable_task_decomposer);
        assert_eq!(loaded_missing.task_decomposer_model, DEFAULT_SCOUT_MODEL);
        assert_eq!(loaded_missing.budgets.max_concurrent_challenges, 3);
        assert_eq!(loaded_missing.budgets.scout_timeout_secs, 90);
        assert_eq!(loaded_missing.budgets.veto_grace_secs, 45);
        assert_eq!(loaded_missing.budgets.veto_force_restart_secs, 30);
        assert_eq!(loaded_missing.budgets.rebuttal_probation_secs, 120);
        assert_eq!(loaded_missing.budgets.auto_scout_idle_secs, 35);
        assert_eq!(loaded_missing.budgets.ai_planner_timeout_secs, 35);
        assert_eq!(loaded_missing.budgets.decomposer_timeout_secs, 35);
        assert_eq!(loaded_missing.budgets.ram_budget_mb_per_pair, 2_560);
        assert_eq!(loaded_missing.budgets.ram_reserve_mb, 2_048);
        assert_eq!(loaded_missing.budgets.max_concurrent_agent_pairs, None);
        assert_eq!(loaded_missing.budgets.per_challenge_wall_cap_secs, 1_800);
        assert_eq!(
            loaded_missing.budgets.max_total_tokens_per_challenge,
            2_000_000
        );
        assert!(
            DEFAULT_ESCALATION_LADDER.contains(&"claude-sonnet-5-5-high")
        );
        assert_eq!(
            find_model_spec("gemini-4-hydrogen-low").map(|s| s.min_timeout_secs),
            Some(30)
        );
        assert_eq!(
            find_model_spec("gemini-4-hydrogen-medium").map(|s| s.min_timeout_secs),
            Some(75)
        );
        assert_eq!(effective_min_timeout_secs("hydrogen-med", 40), 75);
        assert_eq!(effective_min_timeout_secs("custom-unknown-v9", 55), 55);

        let cfg = BotConfig {
            default_solver_model: String::from("hydrogen-xhigh"),
            default_scout_model: String::from("neon-med"),
            task_decomposer_model: String::from("hydrogen-med"),
            specialist_model: String::from("neon-xhigh"),
            enable_task_decomposer: false,
            planner_mode: PlannerMode::AiStructured,
            budgets: BotBudgets {
                max_concurrent_challenges: 4,
                decomposer_timeout_secs: 45,
                ..BotBudgets::default()
            },
            ..BotConfig::default()
        };

        let saved_path = cfg.save_to_workspace(dir.path())?;
        assert!(saved_path.exists());

        let reloaded = BotConfig::load_from_workspace(dir.path())?;
        assert_eq!(reloaded.default_solver_model, "gemini-4-hydrogen-xhigh");
        assert_eq!(reloaded.default_scout_model, "gemini-4-neon-medium");
        assert_eq!(reloaded.task_decomposer_model, "gemini-4-hydrogen-medium");
        assert_eq!(reloaded.specialist_model, "gemini-4-neon-xhigh");
        assert_eq!(loaded_missing.specialist_model, DEFAULT_SPECIALIST_MODEL);
        assert!(!reloaded.enable_task_decomposer);
        assert_eq!(reloaded.planner_mode, PlannerMode::AiStructured);
        assert_eq!(reloaded.budgets.max_concurrent_challenges, 4);
        assert_eq!(reloaded.budgets.decomposer_timeout_secs, 45);
        Ok(())
    }

    #[test]
    fn workspace_layout_and_worker_paths_sanitize_traversal() -> CtfResult<()> {
        let dir = tempdir()?;
        let layout = BotWorkspaceLayout::new(dir.path());
        layout.ensure_base_dirs()?;
        assert!(layout.root_dir().is_dir());
        assert!(layout.categories_dir().is_dir());
        assert!(layout.workers_dir().is_dir());
        assert!(layout.orchestrators_dir().is_dir());
        assert_eq!(
            layout
                .orchestrator_pid_path("../run-1")
                .strip_prefix(layout.orchestrators_dir())
                .ok()
                .and_then(|p| p.to_str()),
            Some("run-1.pid")
        );
        assert_eq!(
            layout
                .mcp_secret_path("mcp-abc123")
                .strip_prefix(layout.orchestrators_dir())
                .ok()
                .and_then(|p| p.to_str()),
            Some("mcp-abc123.secret")
        );

        let wp = layout.worker_paths(&ChallengeId::from("../42"), "Baby Heap / v2");
        wp.ensure_dirs()?;
        assert!(wp.dir.starts_with(layout.workers_dir()));
        assert_eq!(wp.dir.file_name().and_then(|s| s.to_str()), Some("42"));
        assert_eq!(
            BotWorkspaceLayout::worker_key(&ChallengeId::from("crypto/rsa 01")),
            "crypto_rsa_01"
        );
        assert_eq!(
            layout
                .live_log_path(&ChallengeId::from("crypto/rsa 01"))
                .strip_prefix(dir.path())
                .ok()
                .and_then(|p| p.to_str()),
            Some(".ctf/logs/crypto_rsa_01.log")
        );
        assert!(wp.agents_dir.is_dir());
        assert!(wp.attempts_dir.is_dir());
        assert_eq!(
            wp.attempt_task_md(2).file_name().and_then(|s| s.to_str()),
            Some("attempt_02_task.md")
        );
        assert_eq!(
            wp.mcp_config_json
                .strip_prefix(&wp.dir)
                .ok()
                .and_then(|p| p.to_str()),
            Some(".agents/mcp_config.json")
        );
        assert_eq!(
            wp.telemetry_path.file_name().and_then(|s| s.to_str()),
            Some("telemetry.json")
        );
        assert_eq!(
            wp.slot_dir(1).file_name().and_then(|s| s.to_str()),
            Some("slot_1")
        );
        assert_eq!(
            wp.scout_dir(1).file_name().and_then(|s| s.to_str()),
            Some("scout_1")
        );

        let slot0 = wp.for_slot(0, true);
        slot0.ensure_dirs()?;
        assert!(slot0.dir.is_dir());
        assert_eq!(slot0.bus_jsonl, wp.bus_jsonl);
        assert_eq!(slot0.telemetry_path, wp.telemetry_path);
        assert!(slot0.attempts_dir.starts_with(&wp.attempts_dir));
        assert!(!slot0.attempts_dir.starts_with(&slot0.dir));
        assert!(slot0.solver_stream_ndjson.starts_with(&wp.logs_dir));
        assert!(!slot0.solver_stream_ndjson.starts_with(&slot0.dir));
        assert_eq!(
            slot0.checkpoint_json.file_name().and_then(|s| s.to_str()),
            Some("checkpoint.json")
        );

        let scout1 = wp.for_scout(1, wp.bus_jsonl.clone());
        scout1.ensure_dirs()?;
        assert!(scout1.dir.is_dir());
        assert_eq!(
            scout1.scout_task_md.file_name().and_then(|s| s.to_str()),
            Some("scout_task.md")
        );

        let slot0_scout = wp.for_slot_scout(0, 0, wp.bus_jsonl.clone());
        let slot1_scout = wp.for_slot_scout(0, 1, wp.bus_jsonl.clone());
        assert_ne!(slot0_scout.dir, slot1_scout.dir);
        assert_ne!(
            slot0_scout.scout_stream_ndjson,
            slot1_scout.scout_stream_ndjson
        );
        assert_eq!(
            sanitize_worker_key("CON"),
            ctf_core::sanitize::sanitize_worker_key("CON")
        );
        assert_eq!(
            sanitize_worker_key("   ---   "),
            ctf_core::sanitize::sanitize_worker_key("   ---   ")
        );
        assert_eq!(
            wp.worker_lock_path().file_name().and_then(|s| s.to_str()),
            Some("worker.lock")
        );
        assert_eq!(
            wp.handoff_report_path()
                .file_name()
                .and_then(|s| s.to_str()),
            Some("handoff_report.md")
        );
        assert_eq!(
            wp.task_decomposition_path()
                .file_name()
                .and_then(|s| s.to_str()),
            Some("task_decomposition.json")
        );

        let formal_dir = slot0.stages_dir().join("stage_1").join("formal");
        let runtime_dir = slot0.stages_dir().join("stage_1").join("formal_runtime");
        let formal_paths =
            slot0.for_formal_stage(0, "stage_1", formal_dir.clone(), runtime_dir.clone());
        formal_paths.ensure_dirs()?;
        assert_eq!(formal_paths.dir, formal_dir);
        assert_eq!(formal_paths.task_md, formal_dir.join("TASK.md"));
        assert_eq!(formal_paths.agents_dir, runtime_dir.join(".agents"));
        assert_eq!(
            formal_paths.mcp_config_json,
            runtime_dir.join(".agents").join("mcp_config.json")
        );
        assert_eq!(
            formal_paths.solver_settings_json,
            runtime_dir.join("solver_settings.json")
        );
        assert_eq!(
            formal_paths.checkpoint_json,
            runtime_dir.join("checkpoint.json")
        );
        assert!(!formal_paths.agents_dir.starts_with(&formal_dir));
        assert!(formal_paths.agents_dir.is_dir());
        Ok(())
    }

    #[test]
    fn quota_pool_launch_mode_and_pacer_budget_defaults_work() -> CtfResult<()> {
        assert_eq!(ModelFamily::GeminiHydrogen.quota_pool(), QuotaPool::Gemini);
        assert_eq!(ModelFamily::GeminiNeon.quota_pool(), QuotaPool::Gemini);
        assert_eq!(ModelFamily::GeminiCarbon.quota_pool(), QuotaPool::Gemini);
        assert_eq!(ModelFamily::ClaudeOpus.quota_pool(), QuotaPool::ClaudeAndGpt);
        assert_eq!(ModelFamily::ClaudeSonnet.quota_pool(), QuotaPool::ClaudeAndGpt);
        assert_eq!(ModelFamily::Custom.quota_pool(), QuotaPool::Unknown);

        assert_eq!(quota_pool_for_model("hydrogen-high"), QuotaPool::Gemini);
        assert_eq!(quota_pool_for_model("gemini-4-neon-xhigh"), QuotaPool::Gemini);
        assert_eq!(quota_pool_for_model("claude-opus-5-5-high"), QuotaPool::ClaudeAndGpt);
        assert_eq!(quota_pool_for_model("sonnet"), QuotaPool::ClaudeAndGpt);
        assert_eq!(quota_pool_for_model("gpt-5.4-high"), QuotaPool::ClaudeAndGpt);
        assert_eq!(quota_pool_for_model("custom-future-model"), QuotaPool::Unknown);
        assert_eq!(quota_pool_for_model("   "), QuotaPool::Unknown);

        assert_eq!(LaunchMode::default(), LaunchMode::SingleTurnPrint);
        let cfg = BotConfig::default();
        assert_eq!(cfg.launch_mode, LaunchMode::SingleTurnPrint);
        assert_eq!(cfg.budgets.quota_low_threshold_pct, 2);
        assert_eq!(cfg.budgets.quota_cache_ttl_secs, 60);
        assert_eq!(cfg.budgets.pacer_tpm_limit, 400_000);
        assert_eq!(cfg.budgets.pacer_rpm_limit, 24);
        assert_eq!(cfg.budgets.pacer_safety_margin_bps, 8_500);

        let dir = tempdir()?;
        let acp_cfg = BotConfig {
            launch_mode: LaunchMode::AcpSharedServer,
            budgets: BotBudgets {
                quota_low_threshold_pct: 5,
                quota_cache_ttl_secs: 120,
                pacer_tpm_limit: 250_000,
                pacer_rpm_limit: 12,
                pacer_safety_margin_bps: 9_000,
                ..BotBudgets::default()
            },
            ..BotConfig::default()
        };
        acp_cfg.save_to_workspace(dir.path())?;
        let reloaded = BotConfig::load_from_workspace(dir.path())?;
        assert_eq!(reloaded.launch_mode, LaunchMode::AcpSharedServer);
        assert_eq!(reloaded.budgets.quota_low_threshold_pct, 5);
        assert_eq!(reloaded.budgets.quota_cache_ttl_secs, 120);
        assert_eq!(reloaded.budgets.pacer_tpm_limit, 250_000);
        assert_eq!(reloaded.budgets.pacer_rpm_limit, 12);
        assert_eq!(reloaded.budgets.pacer_safety_margin_bps, 9_000);
        Ok(())
    }

    #[test]
    fn opencode_config_defaults_launch_mode_and_toml_roundtrip() -> CtfResult<()> {
        let cfg = BotConfig::default();
        assert_eq!(cfg.opencode_binary, "opencode");
        assert!(cfg.opencode_models.is_empty());
        assert!(!cfg.opencode_fallback);
        assert_eq!(LaunchMode::SingleTurnPrint.as_str(), "single_turn_print");
        assert_eq!(
            LaunchMode::BidirectionalStreamJson.as_str(),
            "bidirectional_stream_json"
        );
        assert_eq!(LaunchMode::AcpSharedServer.as_str(), "acp_shared_server");
        assert_eq!(LaunchMode::OpenCode.as_str(), "opencode");

        let legacy_toml = "agy_binary = \"agy\"\ncategory_soft_cap = 3\n";
        let from_legacy: BotConfig = toml::from_str(legacy_toml)?;
        assert_eq!(from_legacy.opencode_binary, "opencode");
        assert!(from_legacy.opencode_models.is_empty());
        assert!(!from_legacy.opencode_fallback);
        assert_eq!(from_legacy.launch_mode, LaunchMode::SingleTurnPrint);

        let alias_toml = "launch_mode = \"opencode_cli\"\n";
        let from_alias: BotConfig = toml::from_str(alias_toml)?;
        assert_eq!(from_alias.launch_mode, LaunchMode::OpenCode);

        let dir = tempdir()?;
        let oc_cfg = BotConfig {
            launch_mode: LaunchMode::OpenCode,
            opencode_binary: String::from("/opt/opencode/bin/opencode"),
            opencode_models: vec![
                String::from("opencode/deepseek-v4.1-flash-free#max"),
                String::from("opencode/big-pickle"),
            ],
            opencode_fallback: true,
            ..BotConfig::default()
        };
        oc_cfg.save_to_workspace(dir.path())?;
        let raw = fs::read_to_string(BotWorkspaceLayout::new(dir.path()).config_path())?;
        assert!(raw.contains("launch_mode = \"opencode\""));

        let reloaded = BotConfig::load_from_workspace(dir.path())?;
        assert_eq!(reloaded.launch_mode, LaunchMode::OpenCode);
        assert_eq!(reloaded.opencode_binary, "/opt/opencode/bin/opencode");
        assert_eq!(
            reloaded.opencode_models,
            vec![
                String::from("opencode/deepseek-v4.1-flash-free#max"),
                String::from("opencode/big-pickle"),
            ]
        );
        assert!(reloaded.opencode_fallback);
        Ok(())
    }

    #[test]
    fn opencode_default_and_category_ladders_prioritize_tier_a_models() {
        assert_eq!(
            DEFAULT_OPENCODE_MODEL_LADDER.first().copied(),
            Some("opencode/subq-savant-1.4-free")
        );
        assert_eq!(
            DEFAULT_OPENCODE_MODEL_LADDER.get(1).copied(),
            Some("opencode/seaglass-alpha-free")
        );
        assert_eq!(
            DEFAULT_OPENCODE_MODEL_LADDER.get(2).copied(),
            Some("opencode/deepseek-v4.1-flash-free#max")
        );
        assert_eq!(
            DEFAULT_OPENCODE_MODEL_LADDER.get(3).copied(),
            Some("opencode/iceman-free")
        );
        assert_eq!(
            DEFAULT_OPENCODE_MODEL_LADDER.get(4).copied(),
            Some("opencode/flint-40b-free")
        );
        assert_eq!(
            DEFAULT_OPENCODE_MODEL_LADDER.get(5).copied(),
            Some("opencode/mimo-v2.6-flash-free")
        );
        assert_eq!(
            DEFAULT_OPENCODE_MODEL_LADDER.get(6).copied(),
            Some("opencode/nemotron-3.5-super-vl-free")
        );
        assert_eq!(
            DEFAULT_OPENCODE_MODEL_LADDER.get(7).copied(),
            Some("opencode/hy4-flash-free")
        );
        assert!(
            !DEFAULT_OPENCODE_MODEL_LADDER
                .iter()
                .any(|m| m.contains("tidepool") || m.contains("tinsel"))
        );

        let web = opencode_ladder_for_category(Some("Web"));
        assert_eq!(web.first().copied(), Some("opencode/seaglass-alpha-free"));
        assert_eq!(web.get(1).copied(), Some("opencode/subq-savant-1.4-free"));
        assert_eq!(web.len(), DEFAULT_OPENCODE_MODEL_LADDER.len());

        let pwn = opencode_ladder_for_category(Some("pwn"));
        assert_eq!(pwn.first().copied(), Some("opencode/seaglass-alpha-free"));
        assert_eq!(pwn.get(1).copied(), Some("opencode/subq-savant-1.4-free"));

        let crypto = opencode_ladder_for_category(Some("crypto"));
        assert_eq!(crypto.first().copied(), Some("opencode/subq-savant-1.4-free"));
        assert_eq!(crypto.get(1).copied(), Some("opencode/seaglass-alpha-free"));

        let rev = opencode_ladder_for_category(Some("rev"));
        assert_eq!(rev, crypto);
        assert_eq!(opencode_ladder_for_category(None), crypto);
    }

    #[test]
    fn external_provider_models_never_collide_with_agy_quota_pools_and_catalog_reordered()
    -> CtfResult<()> {
        assert_eq!(
            provider_of_model("openrouter/anthropic/claude-sonnet-4"),
            Some("openrouter")
        );
        assert_eq!(provider_of_model("ollama/gpt-oss:20b"), Some("ollama"));
        assert_eq!(
            provider_of_model("opencode/subq-savant-1.4-free"),
            Some("opencode")
        );
        assert_eq!(provider_of_model("gemini-4-hydrogen-high"), None);
        assert_eq!(provider_of_model("  /no-provider"), None);
        assert_eq!(provider_of_model("no-model/  "), None);

        assert_eq!(
            quota_pool_for_model("openrouter/anthropic/claude-sonnet-4"),
            QuotaPool::Unknown
        );
        assert_eq!(quota_pool_for_model("ollama/gpt-oss:20b"), QuotaPool::Unknown);
        assert_eq!(
            quota_pool_for_model("opencode/deepseek-v4.1-flash-free#max"),
            QuotaPool::Unknown
        );
        assert_eq!(
            quota_pool_for_model("google/gemini-2.5-pro"),
            QuotaPool::Unknown
        );

        assert_eq!(
            DEFAULT_ESCALATION_LADDER,
            &[
                "gemini-4-hydrogen-high",
                "gemini-4-hydrogen-xhigh",
                "claude-sonnet-5-5-high",
                "gemini-4-carbon-high",
                "claude-opus-5-5-high",
                "gemini-4-neon-xhigh",
            ]
        );

        assert_eq!(
            find_model_spec("gemini-4-hydrogen-high").map(|s| s.recommended_for_scout),
            Some(true)
        );

        let families: Vec<ModelFamily> = available_models().iter().map(|s| s.family).collect();
        let pos = |fam: ModelFamily| families.iter().position(|f| *f == fam);
        assert!(pos(ModelFamily::GeminiHydrogen) < pos(ModelFamily::GeminiCarbon));
        assert!(pos(ModelFamily::GeminiCarbon) < pos(ModelFamily::GeminiNeon));
        assert!(pos(ModelFamily::GeminiNeon) < pos(ModelFamily::ClaudeSonnet));
        assert!(pos(ModelFamily::ClaudeSonnet) < pos(ModelFamily::ClaudeOpus));

        assert_eq!(
            pool_ordered_solver_models(QuotaPool::Gemini),
            vec![
                "gemini-4-hydrogen-high",
                "gemini-4-hydrogen-xhigh",
                "gemini-4-carbon-high",
                "gemini-4-neon-xhigh",
                "gemini-4-neon-high",
            ]
        );
        assert_eq!(
            pool_ordered_solver_models(QuotaPool::ClaudeAndGpt),
            vec![
                "claude-sonnet-5-5-high",
                "claude-opus-5-5-high",
                "claude-sonnet-5-5-medium",
                "claude-opus-5-5-medium",
            ]
        );
        assert!(pool_ordered_solver_models(QuotaPool::Unknown).is_empty());

        let legacy: BotConfig = toml::from_str("agy_binary = \"agy\"\n")?;
        assert!(legacy.opencode_provider_priority.is_empty());

        let mut cfg = BotConfig {
            opencode_provider_priority: vec![
                String::from(" Ollama/ "),
                String::from("openrouter"),
                String::from("ollama"),
                String::from("  "),
            ],
            ..BotConfig::default()
        };
        cfg.normalize_models();
        assert_eq!(
            cfg.opencode_provider_priority,
            vec![String::from("ollama"), String::from("openrouter")]
        );
        Ok(())
    }
}
