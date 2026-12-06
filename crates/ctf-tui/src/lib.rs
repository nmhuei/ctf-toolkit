pub mod app;
pub mod clipboard;
pub mod markdown;
pub mod runner;
pub mod terminal;
pub mod theme;
pub mod ui;

pub const TUI_VERSION: u32 = 1;

pub use app::{
    AppState, BotCategoryTelemetryRow, BotGlobalSummary, BotOnlySnapshot, BusEventRow,
    ChallengeStatusFilter, CommandPaletteState, EventSeverity, LayoutTier, MAX_LOG_LINES,
    MAX_LOG_TOTAL_BYTES, MAX_PALETTE_QUERY_CHARS, MAX_PASTE_RAW_BYTES, PaletteAction, PaletteItem,
    PaneFocus, SolverPairRow, SolverPaneMode, SolverWorkerRow, StreamSource, SurfaceClaimRow,
    SystemHealthSummary, Tab, ToastNotice, TuiEffect, TuiEvent, VAULT_REVEAL_DURATION, VaultEntry,
    VerificationSummary, WatchEventRow, WorkerStageSummary, WorkspaceSnapshot,
};
pub use clipboard::{
    CLIPBOARD_PIPE_TIMEOUT, ClipboardBackend, MAX_OSC52_RAW_BYTES, copy_to_clipboard,
    copy_to_clipboard_async, format_osc52, write_osc52,
};
pub use markdown::{MarkdownCache, render_markdown};
pub use runner::{
    LogTailMsg, ScrubContext, WatcherRelevance, classify_tui_watch_path, compile_flag_scrub_regex,
    load_workspace_snapshot, run_tui, run_tui_with_cancel, scrub_log_line,
    validate_challenge_log_id,
};
pub use terminal::{
    ExternalCommandSpec, ExternalTool, TerminalGuard, build_external_command,
    build_external_command_with_env, suspend_and_exec, suspend_and_exec_async,
};
pub use theme::{ALL_PALETTE_NAMES, ColorDepth, TuiTheme, rgb_to_color};
pub use ui::render;
