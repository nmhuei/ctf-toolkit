use clap::{ArgAction, Args, CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::{CompleteEnv, Shell};
use std::fmt;
use std::path::PathBuf;
use url::Url;

fn is_sensitive_query_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    is_sensitive_config_key(&lower)
        || matches!(
            lower.as_str(),
            "key" | "sig" | "signature" | "session" | "pass" | "pwd" | "access_token"
        )
}

pub fn redact_url_credentials(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Ok(parsed) = Url::parse(trimmed) {
        let has_userinfo = !parsed.username().is_empty() || parsed.password().is_some();
        let has_sensitive_query = parsed
            .query_pairs()
            .any(|(k, _)| is_sensitive_query_key(&k));
        if has_userinfo || has_sensitive_query {
            let scheme = parsed.scheme();
            let host = parsed.host_str().unwrap_or("");
            let port = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
            let raw_path = parsed.path();
            let path = if raw_path == "/" && parsed.query().is_none() && !trimmed.ends_with('/') {
                ""
            } else {
                raw_path
            };
            let userinfo = if has_userinfo { "<redacted>@" } else { "" };
            let query = if parsed.query().is_some() {
                let pairs: Vec<String> = parsed
                    .query_pairs()
                    .map(|(k, v)| {
                        if is_sensitive_query_key(&k) {
                            format!("{k}=<redacted>")
                        } else {
                            format!("{k}={v}")
                        }
                    })
                    .collect();
                if pairs.is_empty() {
                    String::new()
                } else {
                    format!("?{}", pairs.join("&"))
                }
            } else {
                String::new()
            };
            return format!("{scheme}://{userinfo}{host}{port}{path}{query}");
        }
        return trimmed.to_owned();
    }
    if trimmed.contains('@') {
        return String::from("<redacted>");
    }
    trimmed.to_owned()
}

pub fn is_sensitive_config_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    const SENSITIVE_FRAGMENTS: &[&str] = &[
        "proxy",
        "token",
        "secret",
        "password",
        "cookie",
        "auth",
        "custom_headers",
        "header",
        "api_key",
        "apikey",
        "private_key",
        "credential",
    ];
    SENSITIVE_FRAGMENTS.iter().any(|frag| lower.contains(frag))
}

#[derive(Parser, Debug, Clone)]
#[command(
    name = "ctf",
    version,
    about = "UCS_ExOdia CTF Toolkit v4",
    long_about = None,
    propagate_version = true
)]
pub struct Cli {
    #[command(flatten)]
    pub global: GlobalOpts,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Args, Clone)]
pub struct GlobalOpts {
    #[arg(
        short = 'w',
        long,
        global = true,
        value_name = "PATH",
        help = "Path to CTF workspace directory"
    )]
    pub workspace: Option<PathBuf>,

    #[arg(
        id = "output_format",
        long = "output",
        global = true,
        value_enum,
        help = "Output format (human, json, ndjson, plain)"
    )]
    pub output: Option<OutputFormatArg>,

    #[arg(
        long,
        global = true,
        conflicts_with_all = ["output_format", "ndjson", "plain"],
        help = "Emit structured JSON envelope to stdout"
    )]
    pub json: bool,

    #[arg(
        long,
        global = true,
        conflicts_with_all = ["output_format", "json", "plain"],
        help = "Emit newline-delimited JSON to stdout"
    )]
    pub ndjson: bool,

    #[arg(
        long,
        global = true,
        conflicts_with_all = ["output_format", "json", "ndjson"],
        help = "Emit ANSI-free TSV to stdout"
    )]
    pub plain: bool,

    #[arg(
        long,
        global = true,
        value_enum,
        default_value_t = ColorArg::Auto,
        help = "Color output policy (auto, always, never)"
    )]
    pub color: ColorArg,

    #[arg(
        long,
        global = true,
        value_enum,
        help = "Display language (en, vi)"
    )]
    pub lang: Option<LangArg>,

    #[arg(
        short = 'q',
        long,
        global = true,
        conflicts_with = "verbose",
        help = "Suppress non-essential diagnostics"
    )]
    pub quiet: bool,

    #[arg(
        short = 'v',
        long,
        global = true,
        action = ArgAction::Count,
        help = "Increase diagnostic verbosity (-v, -vv)"
    )]
    pub verbose: u8,

    #[arg(
        short = 'k',
        long,
        global = true,
        help = "Disable TLS certificate verification for self-signed CTF targets"
    )]
    pub insecure: bool,

    #[arg(
        long,
        global = true,
        value_name = "URL",
        help = "Proxy URL for outbound HTTP requests"
    )]
    pub proxy: Option<String>,

    #[arg(
        long,
        global = true,
        value_name = "NAME",
        help = "Override active UCS_ExOdia theme palette"
    )]
    pub theme: Option<String>,
}

impl fmt::Debug for GlobalOpts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_proxy = self.proxy.as_deref().map(redact_url_credentials);
        f.debug_struct("GlobalOpts")
            .field("workspace", &self.workspace)
            .field("output", &self.output)
            .field("json", &self.json)
            .field("ndjson", &self.ndjson)
            .field("plain", &self.plain)
            .field("color", &self.color)
            .field("lang", &self.lang)
            .field("quiet", &self.quiet)
            .field("verbose", &self.verbose)
            .field("insecure", &self.insecure)
            .field("proxy", &redacted_proxy)
            .field("theme", &self.theme)
            .finish()
    }
}

impl GlobalOpts {
    pub fn resolved_output_format(&self) -> OutputFormatArg {
        if let Some(explicit) = self.output {
            return explicit;
        }
        if self.json {
            return OutputFormatArg::Json;
        }
        if self.ndjson {
            return OutputFormatArg::Ndjson;
        }
        if self.plain {
            return OutputFormatArg::Plain;
        }
        OutputFormatArg::Human
    }

    pub fn color_choice(&self) -> anstream::ColorChoice {
        match self.color {
            ColorArg::Always => anstream::ColorChoice::Always,
            ColorArg::Never => anstream::ColorChoice::Never,
            ColorArg::Auto => {
                if std::env::var_os("NO_COLOR").is_some() {
                    anstream::ColorChoice::Never
                } else if std::env::var("CLICOLOR_FORCE")
                    .map(|v| !v.is_empty() && v != "0")
                    .unwrap_or(false)
                {
                    anstream::ColorChoice::Always
                } else {
                    anstream::ColorChoice::Auto
                }
            }
        }
    }
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormatArg {
    Human,
    Json,
    Ndjson,
    Plain,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ColorArg {
    #[default]
    Auto,
    Always,
    Never,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ChallengePathKind {
    #[default]
    Challenge,
    Attachments,
    Solver,
    Worker,
    Log,
    Writeup,
    State,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum LangArg {
    En,
    Vi,
}

#[derive(Subcommand, Debug, Clone)]
pub enum EscalateAction {
    #[command(about = "Deterministically verify a mathematical candidate against a task specification")]
    Verify {
        #[arg(help = "Path to task JSON (v2 TaskManifest, EscalateTask, or v1 instance.json)")]
        task_json: PathBuf,

        #[arg(
            required_unless_present = "candidate_inline",
            conflicts_with = "candidate_inline",
            help = "Path to candidate JSON witness"
        )]
        candidate_json: Option<PathBuf>,

        #[arg(
            long,
            value_name = "JSON",
            conflicts_with = "candidate_json",
            help = "Inline candidate JSON witness payload"
        )]
        candidate_inline: Option<String>,

        #[arg(long, value_name = "POLICY", help = "Policy mode override (truthful_quarantine, strict_math_only)")]
        policy: Option<String>,

        #[arg(long, value_name = "PATH", help = "Write verified handoff JSON atomically outside the formal workspace")]
        handoff_out: Option<PathBuf>,

        #[arg(long, value_name = "DIR", help = "Formal workspace directory to digest when writing --handoff-out")]
        formal_workspace: Option<PathBuf>,

        #[arg(id = "worker_workspace", long = "worker-workspace", value_name = "DIR", help = "Worker workspace directory for sandboxed local witness execution")]
        workspace: Option<PathBuf>,

        #[arg(long, value_name = "DIR", help = "Read-only challenge directory mounted during local witness execution")]
        challenge_dir: Option<PathBuf>,
    },

    #[command(about = "Run reject-only preflight hygiene check on a formal workspace directory or task/plan JSON")]
    Preflight {
        #[arg(help = "Path to formal workspace directory or task/plan JSON file")]
        target_path: PathBuf,

        #[arg(long, value_name = "POLICY", help = "Policy mode (truthful_quarantine, strict_math_only)")]
        policy: Option<String>,
    },

    #[command(about = "Validate a multi-stage escalation DAG plan and inspect topological order and components")]
    Plan {
        #[arg(help = "Path to StagePlan JSON file")]
        plan_json: PathBuf,

        #[arg(long = "out", value_name = "PATH", help = "Write normalized StagePlan JSON atomically to PATH when valid")]
        out: Option<PathBuf>,
    },

    #[command(about = "List all built-in deterministic mathematical verifier kinds")]
    Kinds,
}

#[derive(Subcommand, Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum BotAction {
    #[command(about = "List supported agy bot models, aliases, and escalation ladder")]
    Models {
        #[arg(long, value_name = "FAMILY", help = "Filter by model family (gemini, claude, opencode)")]
        family: Option<String>,
    },

    #[command(about = "Render and write worker task.md and scout_task.md plans")]
    Plan {
        #[arg(help = "Optional challenge ID, slug, or name")]
        challenge: Option<String>,

        #[arg(short = 'c', long, value_name = "CAT", help = "Filter by canonical or raw category")]
        category: Option<String>,

        #[arg(long, value_name = "MODEL", help = "Override default solver model slug or alias")]
        model: Option<String>,

        #[arg(long, value_name = "MODEL", help = "Override default scout model slug or alias")]
        scout_model: Option<String>,

        #[arg(long, value_name = "N", help = "Override parallel solver slots (1-4)")]
        solvers: Option<usize>,

        #[arg(long, value_name = "M", help = "Override scout count (0-4)")]
        scouts: Option<usize>,

        #[arg(long, help = "Enable structured AI planner mode")]
        ai_planner: bool,

        #[arg(
            long,
            value_name = "MODE",
            value_parser = ["single-turn", "stream-json", "acp", "opencode"],
            help = "Worker launch transport (single-turn, stream-json, acp, or opencode)"
        )]
        launch_mode: Option<String>,

        #[arg(
            long,
            conflicts_with_all = ["launch_mode", "opencode"],
            help = "Shorthand for --launch-mode acp (shared ACP multiplexed server)"
        )]
        acp: bool,

        #[arg(
            long,
            conflicts_with_all = ["launch_mode", "acp"],
            help = "Preview plan in hybrid OpenCode solver mode"
        )]
        opencode: bool,

        #[arg(
            long,
            conflicts_with = "no_opencode_fallback",
            help = "Preview plan with OpenCode fallback enabled"
        )]
        opencode_fallback: bool,

        #[arg(
            long,
            conflicts_with = "opencode_fallback",
            help = "Preview plan with automatic OpenCode fallback disabled"
        )]
        no_opencode_fallback: bool,

        #[arg(
            long,
            value_delimiter = ',',
            value_name = "MODELS",
            help = "Comma-separated OpenCode model slugs to override the rotation ladder"
        )]
        opencode_models: Vec<String>,
    },

    #[command(about = "Run autonomous agy multi-slot solver/scout bot orchestrator")]
    Run {
        #[arg(help = "Optional challenge ID, slug, or name")]
        challenge: Option<String>,

        #[arg(short = 'c', long, value_name = "CAT", help = "Filter by canonical or raw category")]
        category: Option<String>,

        #[arg(long, value_name = "MODEL", help = "Override default solver model slug or alias")]
        model: Option<String>,

        #[arg(long, value_name = "MODEL", help = "Override default scout model slug or alias")]
        scout_model: Option<String>,

        #[arg(long, value_name = "N", help = "Override parallel solver slots (1-4)")]
        solvers: Option<usize>,

        #[arg(long, value_name = "M", help = "Override scout count (0-4)")]
        scouts: Option<usize>,

        #[arg(long, help = "Enable structured AI planner mode")]
        ai_planner: bool,

        #[arg(long, value_name = "N", help = "Maximum concurrent challenges")]
        max_concurrent: Option<usize>,

        #[arg(long, value_name = "SECS", help = "Per-challenge wall-clock cap in seconds")]
        timeout: Option<u64>,

        #[arg(long, value_name = "N", help = "Maximum solver attempts per challenge")]
        max_attempts: Option<u32>,

        #[arg(long, help = "Automatically submit verified flags to the remote platform")]
        auto_submit: bool,

        #[arg(long, value_name = "REGEX", help = "Explicit flag format regex override")]
        flag_format: Option<String>,

        #[arg(long, help = "Keep retrying across models without wall-clock, attempt, or token caps until solved")]
        until_solved: bool,

        #[arg(
            long,
            value_name = "MODE",
            value_parser = ["single-turn", "stream-json", "acp", "opencode"],
            help = "Worker launch transport (single-turn, stream-json, acp, or opencode)"
        )]
        launch_mode: Option<String>,

        #[arg(
            long,
            conflicts_with_all = ["launch_mode", "opencode"],
            help = "Shorthand for --launch-mode acp (shared ACP multiplexed server)"
        )]
        acp: bool,

        #[arg(
            long,
            conflicts_with_all = ["launch_mode", "acp"],
            help = "Shorthand for --launch-mode opencode with automatic 12-model rotation"
        )]
        opencode: bool,

        #[arg(
            long,
            conflicts_with = "no_opencode_fallback",
            help = "Automatically hand off to OpenCode with 12-model rotation if agy exhausts filter tiers"
        )]
        opencode_fallback: bool,

        #[arg(
            long,
            conflicts_with = "opencode_fallback",
            help = "Disable automatic OpenCode fallback even when opencode is installed"
        )]
        no_opencode_fallback: bool,

        #[arg(
            long,
            value_delimiter = ',',
            value_name = "MODELS",
            help = "Comma-separated OpenCode model slugs to override the rotation ladder"
        )]
        opencode_models: Vec<String>,

        #[arg(
            long,
            help = "Disable upfront task decomposer agent and run monolithic solver turns"
        )]
        no_decompose: bool,

        #[arg(
            long,
            value_name = "MODEL",
            help = "Override upfront task decomposer model slug or alias"
        )]
        decomposer_model: Option<String>,

        #[arg(
            long,
            value_name = "MODEL",
            help = "Override isolated formal specialist model slug or alias (default: gemini-4-neon-xhigh)"
        )]
        specialist_model: Option<String>,

        #[arg(
            long,
            help = "Disable flag authenticity / anti-decoy auditor before promotion and live submission"
        )]
        no_decoy_audit: bool,

        #[arg(
            long,
            value_name = "MODEL",
            help = "Override flag authenticity auditor model slug or alias (default: gemini-4-hydrogen-low)"
        )]
        auditor_model: Option<String>,

        #[arg(
            long,
            value_delimiter = ',',
            value_name = "FILTER",
            help = "Exclude challenges matching ID, slug, or name substring (repeatable or comma-separated)"
        )]
        exclude: Vec<String>,

        #[arg(
            long = "target",
            value_name = "SPEC",
            help = "Override live target URL or nc/ncat endpoint (repeatable for multi-endpoint challenges)"
        )]
        target: Vec<String>,

        #[arg(
            long = "callback-url",
            value_name = "URL",
            help = "Public HTTP(S) callback base URL reachable from remote internet targets"
        )]
        callback_url: Option<String>,

        #[arg(
            long = "public-tunnel",
            help = "Opt-in ephemeral cloudflared quick tunnel exposing the local callback hub for remote non-loopback targets"
        )]
        public_tunnel: bool,
    },

    #[command(about = "Inspect bot orchestrator state, paired workers, and category telemetry")]
    Status {
        #[arg(help = "Optional challenge ID, slug, or name")]
        challenge: Option<String>,

        #[arg(long, help = "Continuously refresh bot status")]
        watch: bool,

        #[arg(long, default_value_t = 2, value_name = "SECS", help = "Refresh interval in seconds when --watch is set")]
        interval: u64,
    },

    #[command(about = "Inspect or tail worker-scout coordination bus events")]
    Bus {
        #[arg(help = "Challenge ID, slug, or name")]
        challenge: String,

        #[arg(long, default_value_t = 0, value_name = "N", help = "Show messages strictly after sequence number")]
        since_seq: u64,

        #[arg(long, value_name = "K", help = "Filter bus events by slot index")]
        slot: Option<usize>,

        #[arg(long, value_name = "KIND", help = "Filter bus events by message kind")]
        kind: Option<String>,

        #[arg(long, value_name = "N", help = "Show at most N trailing matching events")]
        lines: Option<usize>,

        #[arg(long, help = "Follow bus events in real time")]
        follow: bool,
    },

    #[command(about = "Inspect or tail scrubbed worker solver/scout/orchestrator logs")]
    Logs {
        #[arg(help = "Challenge ID, slug, or name")]
        challenge: String,

        #[arg(long, value_name = "ROLE", help = "Filter role (solver, scout, auditor, decomposer, planner, orchestrator)")]
        role: Option<String>,

        #[arg(long, value_name = "K", help = "Filter slot or paired scout index")]
        slot: Option<usize>,

        #[arg(long, default_value_t = 100, value_name = "N", help = "Number of trailing log lines to show")]
        lines: usize,

        #[arg(long, help = "Emit raw scrubbed log lines in human output")]
        raw: bool,

        #[arg(long, help = "Follow log output in real time")]
        follow: bool,
    },

    #[command(about = "Gracefully stop active bot orchestrator or worker processes")]
    Stop {
        #[arg(help = "Optional challenge ID, slug, or name")]
        challenge: Option<String>,

        #[arg(
            long,
            conflicts_with = "challenge",
            help = "Stop orchestrator and all active bot workers"
        )]
        all: bool,
    },

    #[command(about = "Run deterministic post-mortem root-cause attribution and waterfall diagnostics on bot workers")]
    Diagnose {
        #[arg(help = "Optional challenge ID, slug, or name")]
        challenge: Option<String>,
    },
}

#[derive(Subcommand, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum Command {
    #[command(about = "Run runtime environment or live platform health diagnostics")]
    Doctor {
        #[arg(help = "Optional platform URL to probe")]
        url: Option<String>,

        #[arg(long, help = "Check local runtime tools and workspace health")]
        runtime: bool,

        #[arg(short = 'c', long, value_name = "COOKIE", help = "Session cookie string, raw HTTP request, or cookie file path")]
        cookie: Option<String>,

        #[arg(short = 't', long, value_name = "TOKEN", help = "API authentication token")]
        token: Option<String>,
    },

    #[command(about = "Detect platform, pull challenges, download attachments, and build workspace")]
    Pull {
        #[arg(help = "CTF platform URL (defaults to workspace recorded platform URL)")]
        url: Option<String>,

        #[arg(short = 'c', long, value_name = "COOKIE", help = "Session cookie string, raw HTTP request, or cookie file path")]
        cookie: Option<String>,

        #[arg(short = 't', long, value_name = "TOKEN", help = "API authentication token")]
        token: Option<String>,

        #[arg(long, value_name = "KEY", help = "Force a specific platform adapter key")]
        platform: Option<String>,

        #[arg(long, value_name = "MODE", help = "Attachment integrity verification mode (fast, normal, strict)")]
        verify: Option<String>,

        #[arg(long, value_name = "REGEX", help = "Explicit flag format regex override")]
        flag_format: Option<String>,

        #[arg(long, help = "Skip downloading challenge attachments")]
        no_download: bool,

        #[arg(long, help = "Skip automated binary/container/web triage")]
        no_triage: bool,

        #[arg(long, help = "Skip automatic extraction of downloaded archive attachments")]
        no_extract: bool,
    },

    #[command(about = "Show workspace challenge status and solve progress")]
    Status {
        #[arg(short = 'c', long, help = "Filter by canonical or raw category")]
        category: Option<String>,

        #[arg(long, help = "Show only unsolved challenges")]
        unsolved: bool,
    },

    #[command(about = "Inspect a single challenge's metadata, directory paths, files, and bot status")]
    Info {
        #[arg(help = "Challenge ID, slug, or name")]
        challenge: String,
    },

    #[command(about = "Print the canonical filesystem path for a challenge, solver, worker, or log")]
    Path {
        #[arg(help = "Challenge ID, slug, or name")]
        challenge: String,

        #[arg(
            long,
            value_enum,
            default_value_t = ChallengePathKind::Challenge,
            help = "Which path to print (challenge, attachments, solver, worker, log, writeup, state)"
        )]
        kind: ChallengePathKind,
    },

    #[command(about = "Set, show, or clear live target URL(s) or nc/ncat endpoint(s) for a challenge")]
    Target {
        #[arg(help = "Action: set, show, clear")]
        action: String,

        #[arg(help = "Challenge ID, slug, or name")]
        challenge: String,

        #[arg(help = "One or more live target URLs or nc/ncat specs (for `set`)")]
        endpoints: Vec<String>,
    },

    #[command(about = "Submit a flag to the remote CTF platform")]
    Submit {
        #[arg(help = "Challenge ID, slug, or name")]
        challenge: String,

        #[arg(help = "Flag string to submit")]
        flag: String,

        #[arg(long, value_name = "REGEX", help = "Explicit flag format regex override")]
        flag_format: Option<String>,

        #[arg(long, help = "Bypass duplicate-history confirmation guard")]
        force: bool,
    },

    #[command(about = "Manage locally hoarded flags in workspace vault")]
    Hoard {
        #[arg(default_value = "", help = "Challenge ID, slug, or name")]
        challenge: String,

        #[arg(
            conflicts_with_all = ["list", "remove"],
            help = "Flag string to store locally"
        )]
        flag: Option<String>,

        #[arg(
            long,
            conflicts_with_all = ["list", "flag"],
            help = "Remove the hoarded flag for the challenge"
        )]
        remove: bool,

        #[arg(
            long,
            conflicts_with_all = ["remove", "flag"],
            help = "List all hoarded flags in the workspace"
        )]
        list: bool,

        #[arg(long, help = "Overwrite an existing hoarded flag")]
        force: bool,
    },

    #[command(about = "Monitor live contest notices, solves, and container keepalive")]
    Watch {
        #[arg(short = 'i', long, value_name = "SECS", help = "Polling interval in seconds")]
        interval: Option<u64>,

        #[arg(long, help = "Disable automatic container keepalive renewal")]
        no_keepalive: bool,
    },

    #[command(about = "Control dynamic challenge instances (start, stop, extend, status)")]
    Instance {
        #[arg(help = "Action: start, stop, extend, status")]
        action: String,

        #[arg(help = "Challenge ID, slug, or name")]
        challenge: String,

        #[arg(long, help = "Approve rotating a dead instance with a new flag")]
        approve_rotate: bool,
    },

    #[command(about = "Fetch and display live contest scoreboard")]
    Rank {
        #[arg(long, value_name = "N", help = "Show top N teams")]
        top: Option<usize>,
    },

    #[command(about = "Inspect or rerun automated challenge triage reports")]
    Triage {
        #[arg(help = "Optional challenge ID, slug, or name")]
        challenge: Option<String>,
    },

    #[command(about = "Search workspace metadata and files")]
    Search {
        #[arg(help = "Search query or regex pattern")]
        query: String,

        #[arg(long, default_value = "hybrid", help = "Search mode: hybrid, meta, files, regex")]
        mode: String,

        #[arg(long, default_value_t = 50, help = "Maximum number of results")]
        limit: usize,
    },

    #[command(about = "Audit disk usage, archive, export, or clean workspace storage")]
    Storage {
        #[arg(help = "Action: usage, export, archive, clean")]
        action: String,

        #[arg(help = "Optional target challenge or path")]
        target: Option<String>,

        #[arg(id = "dest_path", short = 'o', long = "out", alias = "dest", value_name = "PATH", help = "Output path for export/archive")]
        output: Option<PathBuf>,

        #[arg(long, default_value = "smart", help = "Redaction policy: smart, strict, none")]
        redact: String,
    },

    #[command(about = "Manage workspace Git repository (init, status, checkpoint, sync, finish)")]
    Git {
        #[arg(help = "Action: init, status, checkpoint, sync, finish")]
        action: String,

        #[arg(long, help = "Remote repository URL or name")]
        remote: Option<String>,

        #[arg(short = 'm', long, help = "Commit message")]
        message: Option<String>,

        #[arg(long, help = "Force operation when permitted")]
        force: bool,
    },

    #[command(about = "Control autonomous agy bot orchestration, planning, status, bus, and logs")]
    Bot {
        #[command(subcommand)]
        action: BotAction,
    },

    #[command(about = "Deterministic mathematical escalation preflight, DAG planning, and candidate verification")]
    Escalate {
        #[command(subcommand)]
        action: EscalateAction,
    },

    #[command(about = "Start the native stdio JSON-RPC 2.0 MCP server")]
    Mcp {
        #[arg(long, value_name = "TOKEN", help = "HMAC-scoped MCP session token")]
        token: Option<String>,

        #[arg(long, help = "Restrict MCP scope to a single challenge")]
        challenge: Option<String>,
    },

    #[command(about = "Control the Split-Plane browser bridge daemon")]
    Bridge {
        #[arg(help = "Action: start, status, stop")]
        action: String,

        #[arg(long, help = "Loopback WebSocket port override")]
        port: Option<u16>,
    },

    #[command(about = "Launch the interactive 6-tab UCS_ExOdia terminal cockpit")]
    Tui,

    #[command(about = "Inspect or update layered TOML configuration")]
    Config {
        #[arg(help = "Action: show, get, set, path")]
        action: String,

        #[arg(help = "Configuration key (domain.field)")]
        key: Option<String>,

        #[arg(help = "Configuration value")]
        value: Option<String>,
    },

    #[command(about = "Generate shell completion script")]
    Completions {
        #[arg(value_enum, help = "Target shell")]
        shell: Shell,
    },

    #[command(about = "List or switch between the 10 UCS_ExOdia theme palettes")]
    Themes {
        #[arg(long, value_name = "NAME", help = "Set default theme palette in global config")]
        set: Option<String>,
    },
}

impl Command {
    pub const fn command_name(&self) -> &'static str {
        match self {
            Self::Doctor { .. } => "doctor",
            Self::Pull { .. } => "pull",
            Self::Status { .. } => "status",
            Self::Info { .. } => "info",
            Self::Path { .. } => "path",
            Self::Target { .. } => "target",
            Self::Submit { .. } => "submit",
            Self::Hoard { .. } => "hoard",
            Self::Watch { .. } => "watch",
            Self::Instance { .. } => "instance",
            Self::Rank { .. } => "rank",
            Self::Triage { .. } => "triage",
            Self::Search { .. } => "search",
            Self::Storage { .. } => "storage",
            Self::Git { .. } => "git",
            Self::Bot { .. } => "bot",
            Self::Escalate { .. } => "escalate",
            Self::Mcp { .. } => "mcp",
            Self::Bridge { .. } => "bridge",
            Self::Tui => "tui",
            Self::Config { .. } => "config",
            Self::Completions { .. } => "completions",
            Self::Themes { .. } => "themes",
        }
    }
}

impl fmt::Debug for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Doctor {
                url,
                runtime,
                cookie,
                token,
            } => f
                .debug_struct("Doctor")
                .field("url", &url.as_deref().map(redact_url_credentials))
                .field("runtime", runtime)
                .field("cookie", &cookie.as_ref().map(|_| "<redacted>"))
                .field("token", &token.as_ref().map(|_| "<redacted>"))
                .finish(),
            Self::Pull {
                url,
                cookie,
                token,
                platform,
                verify,
                flag_format,
                no_download,
                no_triage,
                no_extract,
            } => f
                .debug_struct("Pull")
                .field("url", &url.as_deref().map(redact_url_credentials))
                .field("cookie", &cookie.as_ref().map(|_| "<redacted>"))
                .field("token", &token.as_ref().map(|_| "<redacted>"))
                .field("platform", platform)
                .field("verify", verify)
                .field("flag_format", flag_format)
                .field("no_download", no_download)
                .field("no_triage", no_triage)
                .field("no_extract", no_extract)
                .finish(),
            Self::Status { category, unsolved } => f
                .debug_struct("Status")
                .field("category", category)
                .field("unsolved", unsolved)
                .finish(),
            Self::Info { challenge } => f
                .debug_struct("Info")
                .field("challenge", challenge)
                .finish(),
            Self::Path { challenge, kind } => f
                .debug_struct("Path")
                .field("challenge", challenge)
                .field("kind", kind)
                .finish(),
            Self::Target {
                action,
                challenge,
                endpoints,
            } => {
                let redacted: Vec<String> = endpoints
                    .iter()
                    .map(|e| redact_url_credentials(e))
                    .collect();
                f.debug_struct("Target")
                    .field("action", action)
                    .field("challenge", challenge)
                    .field("endpoints", &redacted)
                    .finish()
            }
            Self::Submit {
                challenge,
                flag: _,
                flag_format,
                force,
            } => f
                .debug_struct("Submit")
                .field("challenge", challenge)
                .field("flag", &"<redacted>")
                .field("flag_format", flag_format)
                .field("force", force)
                .finish(),
            Self::Hoard {
                challenge,
                flag,
                remove,
                list,
                force,
            } => f
                .debug_struct("Hoard")
                .field("challenge", challenge)
                .field("flag", &flag.as_ref().map(|_| "<redacted>"))
                .field("remove", remove)
                .field("list", list)
                .field("force", force)
                .finish(),
            Self::Watch {
                interval,
                no_keepalive,
            } => f
                .debug_struct("Watch")
                .field("interval", interval)
                .field("no_keepalive", no_keepalive)
                .finish(),
            Self::Instance {
                action,
                challenge,
                approve_rotate,
            } => f
                .debug_struct("Instance")
                .field("action", action)
                .field("challenge", challenge)
                .field("approve_rotate", approve_rotate)
                .finish(),
            Self::Rank { top } => f.debug_struct("Rank").field("top", top).finish(),
            Self::Triage { challenge } => {
                f.debug_struct("Triage").field("challenge", challenge).finish()
            }
            Self::Search { query, mode, limit } => f
                .debug_struct("Search")
                .field("query", query)
                .field("mode", mode)
                .field("limit", limit)
                .finish(),
            Self::Storage {
                action,
                target,
                output,
                redact,
            } => f
                .debug_struct("Storage")
                .field("action", action)
                .field("target", target)
                .field("output", output)
                .field("redact", redact)
                .finish(),
            Self::Git {
                action,
                remote,
                message,
                force,
            } => f
                .debug_struct("Git")
                .field("action", action)
                .field("remote", &remote.as_deref().map(redact_url_credentials))
                .field("message", message)
                .field("force", force)
                .finish(),
            Self::Bot { action } => f.debug_struct("Bot").field("action", action).finish(),
            Self::Escalate { action } => {
                f.debug_struct("Escalate").field("action", action).finish()
            }
            Self::Mcp { token, challenge } => f
                .debug_struct("Mcp")
                .field("token", &token.as_ref().map(|_| "<redacted>"))
                .field("challenge", challenge)
                .finish(),
            Self::Bridge { action, port } => f
                .debug_struct("Bridge")
                .field("action", action)
                .field("port", port)
                .finish(),
            Self::Tui => f.write_str("Tui"),
            Self::Config { action, key, value } => {
                let redacted_value = value.as_deref().map(|v| {
                    if v.contains("://") {
                        redact_url_credentials(v)
                    } else if key.as_deref().is_some_and(is_sensitive_config_key) {
                        String::from("<redacted>")
                    } else {
                        v.to_owned()
                    }
                });
                f.debug_struct("Config")
                    .field("action", action)
                    .field("key", key)
                    .field("value", &redacted_value)
                    .finish()
            }
            Self::Completions { shell } => {
                f.debug_struct("Completions").field("shell", shell).finish()
            }
            Self::Themes { set } => f.debug_struct("Themes").field("set", set).finish(),
        }
    }
}

pub fn try_handle_dynamic_completions() -> clap::error::Result<bool> {
    let args = std::env::args_os();
    let current_dir = std::env::current_dir().ok();
    CompleteEnv::with_factory(Cli::command).try_complete(args, current_dir.as_deref())
}

pub fn generate_completions_bytes(shell: Shell) -> Vec<u8> {
    let mut cmd = Cli::command();
    let mut out = Vec::new();
    clap_complete::generate(shell, &mut cmd, "ctf", &mut out);
    out
}

pub fn concise_usage_line() -> String {
    let mut cmd = Cli::command();
    cmd.render_usage().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_global_flags_and_subcommands() -> Result<(), String> {
        let cli = Cli::try_parse_from([
            "ctf",
            "-w",
            "/tmp/ws",
            "--json",
            "--lang",
            "vi",
            "--theme",
            "cyberpunk",
            "status",
            "--unsolved",
            "--category",
            "pwn",
        ])
        .map_err(|e| e.to_string())?;
        assert_eq!(cli.global.workspace, Some(PathBuf::from("/tmp/ws")));
        assert_eq!(cli.global.resolved_output_format(), OutputFormatArg::Json);
        assert_eq!(cli.global.lang, Some(LangArg::Vi));
        assert_eq!(cli.global.theme.as_deref(), Some("cyberpunk"));
        match cli.command {
            Some(Command::Status { category, unsolved }) => {
                assert_eq!(category.as_deref(), Some("pwn"));
                assert!(unsolved);
            }
            _ => return Err("expected Status command".to_owned()),
        }
        Ok(())
    }

    #[test]
    fn rejects_conflicting_output_flags_and_pruned_commands() {
        assert!(Cli::try_parse_from(["ctf", "--json", "--plain", "status"]).is_err());
        for pruned in ["serve", "solve", "register", "sniper", "open", "pack"] {
            assert!(
                Cli::try_parse_from(["ctf", pruned]).is_err(),
                "pruned command `{pruned}` must be rejected"
            );
        }
        for esc_argv in [
            vec!["ctf", "escalate", "kinds"],
            vec![
                "ctf",
                "escalate",
                "verify",
                "task.json",
                "cand.json",
                "--policy",
                "strict_math_only",
                "--handoff-out",
                "/tmp/handoff.json",
                "--formal-workspace",
                "/tmp/formal_ws",
                "--workspace",
                "/tmp/worker_ws",
                "--challenge-dir",
                "/tmp/chall_dir",
            ],
            vec![
                "ctf",
                "escalate",
                "preflight",
                "/tmp/formal_ws",
                "--policy",
                "truthful_quarantine",
            ],
            vec![
                "ctf",
                "escalate",
                "plan",
                "plan.json",
                "--out",
                "/tmp/normalized_plan.json",
            ],
        ] {
            let parsed = Cli::try_parse_from(esc_argv);
            assert!(matches!(parsed, Ok(Cli { command: Some(Command::Escalate { .. }), .. })));
        }
    }

    #[test]
    fn redacts_secrets_and_query_tokens_in_debug_output() -> Result<(), String> {
        let cli = Cli::try_parse_from([
            "ctf",
            "--proxy",
            "http://alice:proxy_secret_pass@proxy.local:8080",
            "pull",
            "https://ctf.example.com/login?token=secret_query_tok&page=1",
            "--cookie",
            "session=super_secret_cookie_value",
            "--token",
            "tok_secret_12345",
        ])
        .map_err(|e| e.to_string())?;
        let rendered = format!("{cli:?}");
        assert!(!rendered.contains("super_secret_cookie_value"));
        assert!(!rendered.contains("tok_secret_12345"));
        assert!(!rendered.contains("proxy_secret_pass"));
        assert!(!rendered.contains("secret_query_tok"));
        assert!(!rendered.contains("alice"));
        assert!(rendered.contains("proxy.local:8080"));
        assert!(rendered.contains("page=1"));
        assert!(rendered.contains("<redacted>"));

        let cfg_cli = Cli::try_parse_from([
            "ctf",
            "config",
            "set",
            "platform.base_url",
            "https://user:pw123@127.0.0.1:8080/api?api_key=xyz",
        ])
        .map_err(|e| e.to_string())?;
        let cfg_rendered = format!("{cfg_cli:?}");
        assert!(!cfg_rendered.contains("pw123"));
        assert!(!cfg_rendered.contains("xyz"));
        assert!(cfg_rendered.contains("<redacted>"));
        Ok(())
    }

    #[test]
    fn enforces_hoard_flag_constraints() {
        assert!(Cli::try_parse_from(["ctf", "hoard", "--list", "--remove"]).is_err());
        assert!(Cli::try_parse_from(["ctf", "hoard", "1", "CTF{x}", "--remove"]).is_err());
        assert!(Cli::try_parse_from(["ctf", "hoard", "1", "CTF{x}", "--list"]).is_err());
        assert!(Cli::try_parse_from(["ctf", "hoard", "--list"]).is_ok());
    }

    #[test]
    fn parses_pull_optional_url_and_all_upgraded_bot_subcommands() -> Result<(), String> {
        let pull = Cli::try_parse_from([
            "ctf",
            "pull",
            "--flag-format",
            "^CTF\\{.+\\}$",
            "--no-extract",
        ])
        .map_err(|e| e.to_string())?;
        assert!(matches!(
            pull.command,
            Some(Command::Pull {
                url: None,
                flag_format: Some(_),
                no_extract: true,
                ..
            })
        ));

        for argv in [
            vec!["ctf", "bot", "models", "--family", "gemini"],
            vec![
                "ctf",
                "bot",
                "plan",
                "1",
                "--scout-model",
                "neon-med",
                "--solvers",
                "4",
                "--scouts",
                "4",
                "--ai-planner",
            ],
            vec![
                "ctf",
                "bot",
                "run",
                "--category",
                "crypto",
                "--model",
                "hydrogen-high",
                "--scout-model",
                "neon-med",
                "--solvers",
                "2",
                "--scouts",
                "2",
                "--max-concurrent",
                "2",
                "--timeout",
                "600",
                "--max-attempts",
                "3",
                "--auto-submit",
                "--until-solved",
                "--flag-format",
                "^UCS\\{.+\\}$",
                "--launch-mode",
                "acp",
            ],
            vec!["ctf", "bot", "run", "--acp"],
            vec!["ctf", "bot", "run", "--opencode"],
            vec!["ctf", "bot", "run", "--opencode-fallback"],
            vec!["ctf", "bot", "run", "--launch-mode", "opencode"],
            vec![
                "ctf",
                "bot",
                "run",
                "--no-decompose",
                "--decomposer-model",
                "hydrogen-low",
            ],
            vec!["ctf", "bot", "status", "1", "--watch", "--interval", "5"],
            vec![
                "ctf",
                "bot",
                "bus",
                "1",
                "--since-seq",
                "3",
                "--slot",
                "1",
                "--kind",
                "veto",
                "--lines",
                "20",
                "--follow",
            ],
            vec![
                "ctf",
                "bot",
                "logs",
                "1",
                "--role",
                "orchestrator",
                "--slot",
                "0",
                "--lines",
                "50",
                "--raw",
            ],
            vec!["ctf", "bot", "stop", "--all"],
            vec!["ctf", "bot", "diagnose"],
            vec!["ctf", "bot", "diagnose", "1"],
        ] {
            let parsed = Cli::try_parse_from(argv).map_err(|e| e.to_string())?;
            assert!(matches!(parsed.command, Some(Command::Bot { .. })));
        }
        let decomp_cli = Cli::try_parse_from([
            "ctf",
            "bot",
            "run",
            "--no-decompose",
            "--decomposer-model",
            "hydrogen-low",
        ])
        .map_err(|e| e.to_string())?;
        assert!(matches!(
            decomp_cli.command,
            Some(Command::Bot {
                action: BotAction::Run {
                    no_decompose: true,
                    decomposer_model: Some(ref m),
                    ..
                }
            }) if m == "hydrogen-low"
        ));
        let diag_none = Cli::try_parse_from(["ctf", "bot", "diagnose"])
            .map_err(|e| e.to_string())?;
        assert!(matches!(
            diag_none.command,
            Some(Command::Bot {
                action: BotAction::Diagnose { challenge: None }
            })
        ));
        let diag_one = Cli::try_parse_from(["ctf", "bot", "diagnose", "rsa-1"])
            .map_err(|e| e.to_string())?;
        assert!(matches!(
            diag_one.command,
            Some(Command::Bot {
                action: BotAction::Diagnose {
                    challenge: Some(ref c)
                }
            }) if c == "rsa-1"
        ));
        let oc_cli = Cli::try_parse_from(["ctf", "bot", "run", "--opencode"])
            .map_err(|e| e.to_string())?;
        assert!(matches!(
            oc_cli.command,
            Some(Command::Bot {
                action: BotAction::Run {
                    opencode: true,
                    opencode_fallback: false,
                    ..
                }
            })
        ));
        let bare_run_cli = Cli::try_parse_from(["ctf", "bot", "run"])
            .map_err(|e| e.to_string())?;
        assert!(matches!(
            bare_run_cli.command,
            Some(Command::Bot {
                action: BotAction::Run {
                    opencode_fallback: false,
                    no_opencode_fallback: false,
                    ..
                }
            })
        ));
        let oc_fb_cli = Cli::try_parse_from(["ctf", "bot", "run", "--opencode-fallback"])
            .map_err(|e| e.to_string())?;
        assert!(matches!(
            oc_fb_cli.command,
            Some(Command::Bot {
                action: BotAction::Run {
                    opencode: false,
                    opencode_fallback: true,
                    no_opencode_fallback: false,
                    ..
                }
            })
        ));
        let no_oc_fb_cli = Cli::try_parse_from(["ctf", "bot", "run", "--no-opencode-fallback"])
            .map_err(|e| e.to_string())?;
        assert!(matches!(
            no_oc_fb_cli.command,
            Some(Command::Bot {
                action: BotAction::Run {
                    opencode_fallback: false,
                    no_opencode_fallback: true,
                    ..
                }
            })
        ));
        for argv in [
            vec!["ctf", "bot", "run", "--acp", "--launch-mode", "single-turn"],
            vec!["ctf", "bot", "run", "--opencode", "--launch-mode", "acp"],
            vec!["ctf", "bot", "run", "--opencode", "--acp"],
            vec!["ctf", "bot", "run", "--opencode-fallback", "--no-opencode-fallback"],
            vec!["ctf", "bot", "run", "--launch-mode", "unknown"],
            vec!["ctf", "bot", "plan", "--acp", "--opencode"],
            vec!["ctf", "bot", "plan", "--opencode-fallback", "--no-opencode-fallback"],
            vec!["ctf", "bot", "stop", "1", "--all"],
            vec!["ctf", "escalate", "verify", "task.json", "cand.json", "--candidate-inline", "{}"],
            vec!["ctf", "escalate", "verify", "task.json"],
        ] {
            assert!(Cli::try_parse_from(argv).is_err());
        }
        let inline_esc = Cli::try_parse_from([
            "ctf",
            "-w",
            "/ws_root",
            "escalate",
            "verify",
            "task.json",
            "--candidate-inline",
            r#"{"x":1}"#,
        ])
        .map_err(|e| e.to_string())?;
        assert_eq!(inline_esc.global.workspace, Some(PathBuf::from("/ws_root")));
        assert!(matches!(
            inline_esc.command,
            Some(Command::Escalate {
                action: EscalateAction::Verify {
                    candidate_json: None,
                    candidate_inline: Some(_),
                    workspace: None,
                    ..
                }
            })
        ));
        let plan_oc = Cli::try_parse_from([
            "ctf",
            "bot",
            "plan",
            "--opencode",
            "--opencode-models",
            "opencode/m1,opencode/m2",
        ])
        .map_err(|e| e.to_string())?;
        assert!(matches!(
            plan_oc.command,
            Some(Command::Bot {
                action: BotAction::Plan {
                    opencode: true,
                    ref opencode_models,
                    ..
                }
            }) if opencode_models.len() == 2
        ));
        let run_oc = Cli::try_parse_from([
            "ctf",
            "bot",
            "run",
            "--opencode",
            "--opencode-models",
            "opencode/m1,opencode/m2",
        ])
        .map_err(|e| e.to_string())?;
        assert!(matches!(
            run_oc.command,
            Some(Command::Bot {
                action: BotAction::Run {
                    opencode: true,
                    ref opencode_models,
                    ..
                }
            }) if opencode_models.len() == 2
        ));
        let info_cmd = Cli::try_parse_from(["ctf", "-w", "/ws", "info", "X3Renderer"])
            .map_err(|e| e.to_string())?;
        assert!(matches!(
            info_cmd.command,
            Some(Command::Info { ref challenge }) if challenge == "X3Renderer"
        ));
        let path_cmd =
            Cli::try_parse_from(["ctf", "-w", "/ws", "path", "X3Renderer", "--kind", "solver"])
                .map_err(|e| e.to_string())?;
        assert!(matches!(
            path_cmd.command,
            Some(Command::Path {
                ref challenge,
                kind: ChallengePathKind::Solver,
            }) if challenge == "X3Renderer"
        ));
        let tunnel_cmd = Cli::try_parse_from([
            "ctf",
            "bot",
            "run",
            "X3Renderer",
            "--public-tunnel",
            "--callback-url",
            "https://cb.example.com",
        ])
        .map_err(|e| e.to_string())?;
        assert!(matches!(
            tunnel_cmd.command,
            Some(Command::Bot {
                action: BotAction::Run {
                    public_tunnel: true,
                    callback_url: Some(ref cb),
                    ..
                }
            }) if cb == "https://cb.example.com"
        ));
        Ok(())
    }

    #[test]
    fn generates_shell_completions() {
        let script = generate_completions_bytes(Shell::Bash);
        assert!(!script.is_empty());
    }
}
