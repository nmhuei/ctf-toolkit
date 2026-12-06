use super::MAX_INSTANCE_GATE_WAIT_SECS;
use crate::live::submit::{
    LockWaitSpec, OriginThrottleState, acquire_lock_handle_cancelable, bounded_unix_wait_ms,
    compute_boot_epoch_ms, is_same_boot, sleep_cancelable,
};
use crate::live::watch::system_unix_ms;
use ctf_core::error::{CtfError, CtfResult};
use ctf_storage::atomic::{AtomicFile, MODE_PRIVATE, SyncPolicy};
use ctf_storage::locks::{LockKind, ProcessLockManager};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;
use url::Url;

const GATE_LOCK_POLL_MS: u64 = 25;

pub fn parse_host_port(value: &str) -> Option<(String, u16)> {
    let text = value.trim();
    if text.is_empty() {
        return None;
    }

    let (host, raw_port): (String, &str) = if text.contains("://") {
        let parsed = Url::parse(text).ok()?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return None;
        }
        let host = parsed.host_str()?.trim_matches(['[', ']']).to_owned();
        let port = parsed.port_or_known_default()?;
        if port == 0 || host.is_empty() {
            return None;
        }
        if host.parse::<IpAddr>().is_err() && !is_valid_hostname(&host) {
            return None;
        }
        return Some((host, port));
    } else if let Some(rest) = text.strip_prefix('[') {
        let close = rest.find(']')?;
        let host_part = rest.get(..close)?;
        let after = rest.get(close.saturating_add(1)..)?;
        let port_part = after.strip_prefix(':')?;
        (host_part.to_owned(), port_part)
    } else {
        let mut parts = text.split(':');
        let h = parts.next()?;
        let p = parts.next()?;
        if parts.next().is_some() {
            return None;
        }
        (h.to_owned(), p)
    };

    if host.is_empty() || raw_port.is_empty() || !raw_port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = raw_port.parse::<u16>().ok()?;
    if port == 0 {
        return None;
    }

    if host.parse::<IpAddr>().is_err() && !is_valid_hostname(&host) {
        return None;
    }

    Some((host, port))
}

fn is_valid_hostname(host: &str) -> bool {
    if host.is_empty() || host.contains("..") {
        return false;
    }
    let bytes = host.as_bytes();
    let first_ok = bytes.first().is_some_and(|b| b.is_ascii_alphanumeric());
    let last_ok = bytes.last().is_some_and(|b| b.is_ascii_alphanumeric());
    first_ok
        && last_ok
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'.')
}

pub async fn tcp_probe(endpoint: &str, timeout: Duration) -> bool {
    let Some((host, port)) = parse_host_port(endpoint) else {
        return false;
    };
    let addr = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    matches!(
        tokio::time::timeout(timeout, TcpStream::connect(addr)).await,
        Ok(Ok(_))
    )
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct GateTimestamp {
    last_op_unix: i64,
    last_op_unix_ms: i64,
    last_op_boottime_ms: Option<u64>,
    boot_epoch_ms: Option<i64>,
}

impl GateTimestamp {
    fn compute_wait_ms(
        &self,
        now_boottime_ms: Option<u64>,
        now_unix_ms: i64,
        gap_ms: u64,
    ) -> u64 {
        let max_wait_ms = MAX_INSTANCE_GATE_WAIT_SECS.saturating_mul(1000);
        let current_boot_epoch =
            now_boottime_ms.and_then(|bt| compute_boot_epoch_ms(now_unix_ms, bt));
        let same_boot = is_same_boot(self.boot_epoch_ms, current_boot_epoch);

        let raw_wait = match (now_boottime_ms, self.last_op_boottime_ms) {
            (Some(now_bt), Some(last_bt)) if same_boot => {
                let next_bt = last_bt.saturating_add(gap_ms);
                if next_bt <= now_bt {
                    0
                } else {
                    let delta = next_bt.saturating_sub(now_bt);
                    if delta > max_wait_ms {
                        self.fallback_unix_wait_ms(now_unix_ms, gap_ms)
                    } else {
                        delta
                    }
                }
            }
            _ => self.fallback_unix_wait_ms(now_unix_ms, gap_ms),
        };
        raw_wait.min(max_wait_ms)
    }

    fn fallback_unix_wait_ms(&self, now_unix_ms: i64, gap_ms: u64) -> u64 {
        let base_unix_ms = if self.last_op_unix_ms > 0 {
            self.last_op_unix_ms
        } else if self.last_op_unix > 0 {
            self.last_op_unix.saturating_mul(1000)
        } else {
            return 0;
        };
        let gap_i64 = i64::try_from(gap_ms).unwrap_or(i64::MAX);
        let next_unix_ms = base_unix_ms.saturating_add(gap_i64);
        bounded_unix_wait_ms(next_unix_ms, now_unix_ms)
            .min(MAX_INSTANCE_GATE_WAIT_SECS.saturating_mul(1000))
    }
}

#[derive(Debug, Clone)]
pub struct InstanceOpGate {
    locks: ProcessLockManager,
    origin_key: String,
    state_path: PathBuf,
}

impl InstanceOpGate {
    pub fn new(workspace_dir: &Path, origin_key: impl Into<String>) -> Self {
        let origin = origin_key.into();
        let locks = ProcessLockManager::for_workspace(workspace_dir);
        let digest = blake3::hash(origin.as_bytes()).to_hex();
        let short: String = digest.as_str().chars().take(16).collect();
        let state_path = locks.gates_dir().join(format!("instance_op_{short}.json"));
        Self {
            locks,
            origin_key: origin,
            state_path,
        }
    }

    pub async fn wait_and_acquire_slot(&self, min_gap_secs: u64) -> CtfResult<()> {
        self.wait_and_acquire_slot_with_cancel(min_gap_secs, None)
            .await
    }

    pub async fn wait_and_acquire_slot_with_cancel(
        &self,
        min_gap_secs: u64,
        cancel: Option<&CancellationToken>,
    ) -> CtfResult<()> {
        if cancel.is_some_and(CancellationToken::is_cancelled) {
            return Err(CtfError::cancelled("instance op gate wait cancelled"));
        }
        if min_gap_secs == 0 {
            return Ok(());
        }
        let kind = LockKind::OriginGate(format!("instance:{}", self.origin_key));
        let wait_ms = {
            let _guard = acquire_lock_handle_cancelable(
                &self.locks,
                &kind,
                LockWaitSpec {
                    op: "instance_op",
                    timeout: Duration::from_secs(10),
                    poll_interval: Duration::from_millis(GATE_LOCK_POLL_MS),
                    cancel_msg: "instance op gate lock cancelled",
                    timeout_msg: String::from(
                        "timed out waiting for instance gate lock 'instance_op' after 10s",
                    ),
                },
                cancel,
            )
            .await?;
            let now_bt = OriginThrottleState::clock_boottime_ms();
            let now_unix_ms = system_unix_ms();
            let gap_ms = min_gap_secs
                .min(MAX_INSTANCE_GATE_WAIT_SECS)
                .saturating_mul(1000);
            let wait_ms = self
                .read_gate_timestamp()
                .map(|g| g.compute_wait_ms(now_bt, now_unix_ms, gap_ms))
                .unwrap_or(0);
            let reserved_unix_ms =
                now_unix_ms.saturating_add(i64::try_from(wait_ms).unwrap_or(0));
            let boot_epoch_ms = now_bt.and_then(|bt| compute_boot_epoch_ms(now_unix_ms, bt));
            let reserved = GateTimestamp {
                last_op_unix: reserved_unix_ms.div_euclid(1000),
                last_op_unix_ms: reserved_unix_ms,
                last_op_boottime_ms: now_bt.map(|bt| bt.saturating_add(wait_ms)),
                boot_epoch_ms,
            };
            let _ = self.write_gate_timestamp(&reserved);
            wait_ms
        };
        if wait_ms > 0 {
            sleep_cancelable(Duration::from_millis(wait_ms), cancel).await?;
        }
        Ok(())
    }

    pub fn record_op_now(&self) -> CtfResult<()> {
        let kind = LockKind::OriginGate(format!("instance:{}", self.origin_key));
        let _guard = self
            .locks
            .acquire_with_timeout(&kind, "instance_op_mark", Duration::from_secs(5))?;
        self.write_current_op_timestamp()
    }

    pub async fn record_op_now_async(&self) -> CtfResult<()> {
        let kind = LockKind::OriginGate(format!("instance:{}", self.origin_key));
        let _guard = acquire_lock_handle_cancelable(
            &self.locks,
            &kind,
            LockWaitSpec {
                op: "instance_op_mark",
                timeout: Duration::from_secs(5),
                poll_interval: Duration::from_millis(GATE_LOCK_POLL_MS),
                cancel_msg: "instance op timestamp lock cancelled",
                timeout_msg: String::from(
                    "timed out waiting for instance gate lock 'instance_op_mark' after 5s",
                ),
            },
            None,
        )
        .await?;
        self.write_current_op_timestamp()
    }

    fn write_current_op_timestamp(&self) -> CtfResult<()> {
        let now_bt = OriginThrottleState::clock_boottime_ms();
        let now_unix_ms = system_unix_ms();
        let current_boot_epoch = now_bt.and_then(|bt| compute_boot_epoch_ms(now_unix_ms, bt));
        let prev = self.read_gate_timestamp();

        let next_bt = match (now_bt, prev.as_ref()) {
            (Some(bt), Some(p)) if is_same_boot(p.boot_epoch_ms, current_boot_epoch) => {
                Some(p.last_op_boottime_ms.unwrap_or(0).max(bt))
            }
            (Some(bt), _) => Some(bt),
            (None, _) => None,
        };
        let next_unix_ms = prev
            .as_ref()
            .map(|p| {
                let p_ms = if p.last_op_unix_ms > 0 {
                    p.last_op_unix_ms
                } else {
                    p.last_op_unix.saturating_mul(1000)
                };
                p_ms.max(now_unix_ms)
            })
            .unwrap_or(now_unix_ms);

        let updated = GateTimestamp {
            last_op_unix: next_unix_ms.div_euclid(1000),
            last_op_unix_ms: next_unix_ms,
            last_op_boottime_ms: next_bt,
            boot_epoch_ms: current_boot_epoch,
        };
        self.write_gate_timestamp(&updated)
    }

    fn read_gate_timestamp(&self) -> Option<GateTimestamp> {
        let raw = std::fs::read_to_string(&self.state_path).ok()?;
        serde_json::from_str::<GateTimestamp>(&raw).ok()
    }

    fn write_gate_timestamp(&self, ts: &GateTimestamp) -> CtfResult<()> {
        let bytes = serde_json::to_vec(ts)?;
        AtomicFile::write_atomic_with_policy(
            &self.state_path,
            &bytes,
            MODE_PRIVATE,
            SyncPolicy::AtomicNoSync,
        )
    }
}
