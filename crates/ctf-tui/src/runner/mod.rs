mod bot_hydration;
mod events;
mod log_tail;
mod loop_rt;
mod snapshot;

#[cfg(test)]
mod tests;

pub use events::{WatcherRelevance, classify_tui_watch_path};
pub use log_tail::{
    LogTailMsg, ScrubContext, compile_flag_scrub_regex, scrub_log_line, validate_challenge_log_id,
};
pub use loop_rt::{run_tui, run_tui_with_cancel};
pub use snapshot::load_workspace_snapshot;
