mod gate;
mod manager;
mod service;
mod state;
#[cfg(test)]
mod tests;

pub use gate::{InstanceOpGate, parse_host_port, tcp_probe};
pub use manager::{KeepaliveManager, is_fatal_renew_error};
pub use service::InstanceService;
pub use state::{
    EscalationLevel, KeepaliveEscalation, KeepaliveState, KeepaliveTracker, RestartPhase,
    resolve_remaining_secs,
};

pub const ALIVE_FLAP_RESET_SECS: i64 = 600;
pub const RENEW_LEAD_NUMERATOR: i64 = 6;
pub const RENEW_LEAD_DENOMINATOR: i64 = 10;
pub const RENEW_WINDOW_CAP_SECS: i64 = 600;
pub const SAFETY_MARGIN_SECS: i64 = 90;
pub const RENEW_MAX_ATTEMPTS: u32 = 4;
pub const DEFAULT_MAX_RESTARTS: u32 = 3;
pub const RESTART_COOLDOWN_SECS: i64 = 10;
pub const BOOT_WAIT_SECS: i64 = 25;
pub const BOOT_HEALTH_CHECKS: u32 = 3;
pub const BOOT_HEALTH_RETRY_SECS: i64 = 10;
pub const RESTART_BACKOFF_BASE_SECS: i64 = 30;
pub const RESTART_BACKOFF_CAP_SECS: i64 = 600;
pub const TCP_PROBE_THRESHOLD: u32 = 3;
pub const TCP_PROBE_PERIOD_SECS: i64 = 15;
pub const TCP_PROBE_TIMEOUT_SECS: u64 = 3;
pub const ESCALATION_REPEAT_SECS: i64 = 300;
pub const WHALE_OP_GAP_SECS: u64 = 61;
pub const MAX_INSTANCE_GATE_WAIT_SECS: u64 = 600;
