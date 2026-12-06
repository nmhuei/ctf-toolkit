pub(crate) mod input;
mod models;
mod palette;
mod state;

#[cfg(test)]
mod tests;

pub use input::{
    MAX_PASTE_RAW_BYTES, sanitize_bounded_paste, sanitize_clipboard_text, should_accept_key_event,
};
pub use models::{
    BotCategoryTelemetryRow, BotGlobalSummary, BotOnlySnapshot, BusEventRow,
    CATEGORY_FILTER_CYCLE, ChallengeStatusFilter, EventSeverity, LayoutTier, MAX_LOG_LINES,
    MAX_LOG_TOTAL_BYTES, PaneFocus, SolverPairRow, SolverPaneMode, SolverWorkerRow, StreamSource,
    SurfaceClaimRow, SystemHealthSummary, TOAST_DURATION, Tab, ToastNotice, TuiEffect, TuiEvent,
    VAULT_REVEAL_DURATION, VaultEntry, VerificationSummary, WatchEventRow, WorkerStageSummary,
    WorkspaceSnapshot, normalize_category_filter,
};
pub use palette::{CommandPaletteState, MAX_PALETTE_QUERY_CHARS, PaletteAction, PaletteItem};
pub use state::AppState;
