use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use ctf_core::sanitize::scrub_sensitive_text;
use ctf_solver::verifier::{
    CanaryComposeSession, ComposeCliRunner, VerifierGate, find_dockerfile,
    parse_compose_service_ports, parse_compose_services_and_primary_port,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::status::lock_unpoisoned;

const MAX_OOB_REQUEST_BYTES: usize = 4_096;
const MAX_OOB_CALLBACK_HITS: usize = 64;
const MAX_OOB_HIT_CHARS: usize = 256;
const OOB_CONN_IO_TIMEOUT_MS: u64 = 500;
const OOB_TEARDOWN_WAIT_MS: u64 = 500;
const LOCAL_COMPOSE_DISCOVERY_TIMEOUT_SECS: u64 = 5;
const LOCAL_COMPOSE_BOOT_TIMEOUT_SECS: u64 = 120;
const LOCAL_COMPOSE_TEARDOWN_TIMEOUT_SECS: u64 = 35;
const OOB_HTTP_OK_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK";

fn parse_oob_http_request_summary(raw_bytes: &[u8]) -> Option<String> {
    let decoded = String::from_utf8_lossy(raw_bytes);
    let first_line = decoded
        .split(['\r', '\n'])
        .next()
        .map(str::trim)
        .unwrap_or_default();
    if first_line.is_empty() {
        return None;
    }
    let mut parts = first_line.split_whitespace();
    let raw_summary = match (parts.next(), parts.next()) {
        (Some(method), Some(path_and_query)) => format!("{method} {path_and_query}"),
        (Some(only), None) => only.to_owned(),
        _ => return None,
    };
    let scrubbed = scrub_sensitive_text(&raw_summary, None, None);
    let cleaned: String = scrubbed
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    let compact = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if compact.is_empty() {
        return None;
    }
    Some(compact.chars().take(MAX_OOB_HIT_CHARS).collect())
}

fn spawn_oob_callback_server(
    listener: TcpListener,
    received_hits: Arc<StdMutex<Vec<String>>>,
    cancel: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _peer)) = accepted else {
                        continue;
                    };
                    let hits_arc = Arc::clone(&received_hits);
                    tokio::spawn(async move {
                        let mut buf = [0u8; MAX_OOB_REQUEST_BYTES];
                        let n = tokio::time::timeout(
                            Duration::from_millis(OOB_CONN_IO_TIMEOUT_MS),
                            stream.read(&mut buf),
                        )
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .unwrap_or(0);
                        if n > 0
                            && let Some(slice) = buf.get(..n)
                            && let Some(summary) = parse_oob_http_request_summary(slice)
                        {
                            let mut guard = lock_unpoisoned(&hits_arc);
                            if guard.len() < MAX_OOB_CALLBACK_HITS {
                                guard.push(summary);
                            }
                        }
                        let _ = tokio::time::timeout(
                            Duration::from_millis(OOB_CONN_IO_TIMEOUT_MS),
                            stream.write_all(OOB_HTTP_OK_RESPONSE),
                        )
                        .await;
                        let _ = stream.shutdown().await;
                    });
                }
            }
        }
    })
}

async fn start_compose_session_for_challenge(challenge_dir: &Path) -> Option<CanaryComposeSession> {
    let dir_owned = challenge_dir.to_path_buf();
    let (compose_file, dockerfile) = tokio::time::timeout(
        Duration::from_secs(LOCAL_COMPOSE_DISCOVERY_TIMEOUT_SECS),
        tokio::task::spawn_blocking(move || {
            let compose = VerifierGate::find_compose_file(&dir_owned);
            let df = if compose.is_none() {
                find_dockerfile(&dir_owned)
            } else {
                None
            };
            (compose, df)
        }),
    )
    .await
    .ok()
    .and_then(Result::ok)?;

    if compose_file.is_none() && dockerfile.is_none() {
        return None;
    }

    let detector = ComposeCliRunner::default();
    let engine = detector.detect_engine_async().await?;
    let runner = ComposeCliRunner {
        preferred_engine: Some(engine),
    };

    let boot_res = tokio::time::timeout(Duration::from_secs(LOCAL_COMPOSE_BOOT_TIMEOUT_SECS), async {
        if let Some(compose_path) = compose_file {
            let raw = tokio::fs::read_to_string(&compose_path)
                .await
                .unwrap_or_default();
            let (all_services, primary_service, primary_port) = if raw.is_empty() {
                (vec![String::from("app")], String::from("app"), 8000)
            } else {
                parse_compose_services_and_primary_port(&raw)
            };
            let parsed_ports = parse_compose_service_ports(&raw);
            let mut container_ports: Vec<(String, u16)> = Vec::new();
            for sp in parsed_ports {
                let pair = (sp.service, sp.container_port);
                if !container_ports.contains(&pair) {
                    container_ports.push(pair);
                }
            }
            if container_ports.is_empty() {
                container_ports.push((primary_service, primary_port));
            }
            runner
                .start_canary_harness(&compose_path, &all_services, &container_ports)
                .await
        } else if let Some(df_path) = dockerfile {
            runner.start_dockerfile_canary_harness(&df_path).await
        } else {
            Err(ctf_core::error::CtfError::verifier(
                "no compose file or Dockerfile candidate",
            ))
        }
    })
    .await;

    let Ok(Ok(mut session)) = boot_res else {
        return None;
    };

    if session.primary_port().is_none() {
        let _ = ComposeCliRunner::teardown(&mut session).await;
        return None;
    }

    Some(session)
}

struct OobStartupGuard {
    cancel: Option<CancellationToken>,
    handle: Option<JoinHandle<()>>,
}

impl OobStartupGuard {
    fn new(cancel: CancellationToken, handle: JoinHandle<()>) -> Self {
        Self {
            cancel: Some(cancel),
            handle: Some(handle),
        }
    }

    fn disarm(&mut self) -> Option<JoinHandle<()>> {
        self.cancel = None;
        self.handle.take()
    }
}

impl Drop for OobStartupGuard {
    fn drop(&mut self) {
        if let Some(cancel) = self.cancel.take() {
            cancel.cancel();
        }
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

pub(super) struct LocalEnvLease {
    compose_session: Arc<StdMutex<Option<CanaryComposeSession>>>,
    oob_handle: StdMutex<Option<JoinHandle<()>>>,
    target_env: BTreeMap<String, String>,
    local_target_url: Option<String>,
    has_local_canary: bool,
    callback_url: Option<String>,
    callback_port: Option<u16>,
    protected_compose_project: Option<String>,
    received_hits: Arc<StdMutex<Vec<String>>>,
    oob_cancel: CancellationToken,
}

impl LocalEnvLease {
    pub(super) async fn start_for_challenge(
        challenge_dir: &Path,
        enable_compose: bool,
        enable_oob_callback: bool,
    ) -> Option<Self> {
        if !enable_compose && !enable_oob_callback {
            return None;
        }

        let mut target_env: BTreeMap<String, String> = BTreeMap::new();
        let mut local_target_url: Option<String> = None;
        let mut has_local_canary = false;
        let mut callback_url: Option<String> = None;
        let mut callback_port: Option<u16> = None;
        let mut protected_compose_project: Option<String> = None;
        let received_hits: Arc<StdMutex<Vec<String>>> = Arc::new(StdMutex::new(Vec::new()));
        let oob_cancel = CancellationToken::new();
        let mut oob_guard: Option<OobStartupGuard> = None;

        if enable_oob_callback
            && let Ok(listener) = TcpListener::bind("127.0.0.1:0").await
            && let Ok(addr) = listener.local_addr()
        {
            let port = addr.port();
            let url = format!("http://127.0.0.1:{port}");
            target_env.insert(String::from("CTF_CALLBACK_PORT"), port.to_string());
            target_env.insert(String::from("CTF_CALLBACK_URL"), url.clone());
            callback_port = Some(port);
            callback_url = Some(url);
            let handle = spawn_oob_callback_server(
                listener,
                Arc::clone(&received_hits),
                oob_cancel.clone(),
            );
            oob_guard = Some(OobStartupGuard::new(oob_cancel.clone(), handle));
        }

        let compose_session_opt = if enable_compose {
            start_compose_session_for_challenge(challenge_dir).await
        } else {
            None
        };

        if let Some(ref session) = compose_session_opt {
            for (k, v) in session.target_env_map() {
                target_env.insert(k, v);
            }
            if let Some(port) = session.primary_port() {
                let url = format!("http://127.0.0.1:{port}");
                target_env.insert(String::from("LOCAL_TARGET_URL"), url.clone());
                target_env.insert(String::from("LOCAL_HOST"), String::from("127.0.0.1"));
                target_env.insert(String::from("LOCAL_PORT"), port.to_string());
                local_target_url = Some(url);
            }
            if !session.canary_flag().trim().is_empty() {
                target_env.insert(
                    String::from("LOCAL_CANARY_FLAG"),
                    session.canary_flag().to_owned(),
                );
                has_local_canary = true;
            }
            protected_compose_project = Some(session.project_name().to_owned());
        }

        if compose_session_opt.is_none() && callback_port.is_none() {
            oob_cancel.cancel();
            return None;
        }

        let oob_handle = oob_guard.as_mut().and_then(OobStartupGuard::disarm);

        Some(Self {
            compose_session: Arc::new(StdMutex::new(compose_session_opt)),
            oob_handle: StdMutex::new(oob_handle),
            target_env,
            local_target_url,
            has_local_canary,
            callback_url,
            callback_port,
            protected_compose_project,
            received_hits,
            oob_cancel,
        })
    }

    pub(super) fn target_env(&self) -> BTreeMap<String, String> {
        self.target_env.clone()
    }

    pub(super) fn local_target_url(&self) -> Option<&str> {
        self.local_target_url.as_deref()
    }

    pub(super) fn has_local_canary(&self) -> bool {
        self.has_local_canary
    }

    pub(super) fn callback_url(&self) -> Option<&str> {
        self.callback_url.as_deref()
    }

    pub(super) fn callback_port(&self) -> Option<u16> {
        self.callback_port
    }

    pub(super) fn protected_compose_project(&self) -> Option<&str> {
        self.protected_compose_project.as_deref()
    }

    pub(super) fn received_callback_hits(&self) -> Vec<String> {
        lock_unpoisoned(&self.received_hits).clone()
    }

    pub(super) async fn teardown(&self) {
        self.oob_cancel.cancel();
        let handle_opt = lock_unpoisoned(&self.oob_handle).take();
        if let Some(mut handle) = handle_opt {
            let _ = tokio::time::timeout(
                Duration::from_millis(OOB_TEARDOWN_WAIT_MS),
                &mut handle,
            )
            .await;
            handle.abort();
        }
        let session_opt = lock_unpoisoned(&self.compose_session).take();
        if let Some(mut session) = session_opt {
            let teardown_res = tokio::time::timeout(
                Duration::from_secs(LOCAL_COMPOSE_TEARDOWN_TIMEOUT_SECS),
                ComposeCliRunner::teardown(&mut session),
            )
            .await;
            if teardown_res.is_err() {
                let _ = tokio::task::spawn_blocking(move || drop(session)).await;
            }
        }
    }
}

impl Drop for LocalEnvLease {
    fn drop(&mut self) {
        self.oob_cancel.cancel();
        if let Some(handle) = lock_unpoisoned(&self.oob_handle).take() {
            handle.abort();
        }
        let _ = lock_unpoisoned(&self.compose_session).take();
    }
}

#[cfg(test)]
mod tests {
    use ctf_core::error::{CtfError, CtfResult};
    use tempfile::tempdir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use super::*;

    #[tokio::test]
    async fn start_for_challenge_returns_none_when_disabled() -> CtfResult<()> {
        let dir = tempdir().map_err(|e| CtfError::io("tempdir", e))?;
        let lease = LocalEnvLease::start_for_challenge(dir.path(), false, false).await;
        assert!(lease.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn oob_callback_server_logs_hits_and_tears_down_cleanly() -> CtfResult<()> {
        let dir = tempdir().map_err(|e| CtfError::io("tempdir", e))?;
        let lease = LocalEnvLease::start_for_challenge(dir.path(), false, true)
            .await
            .ok_or_else(|| CtfError::internal("expected OOB callback lease"))?;

        let port = lease
            .callback_port()
            .ok_or_else(|| CtfError::internal("expected callback port"))?;
        let expected_url = format!("http://127.0.0.1:{port}");
        let expected_port = port.to_string();
        assert_eq!(lease.callback_url(), Some(expected_url.as_str()));
        assert!(lease.local_target_url().is_none());
        assert!(!lease.has_local_canary());
        assert!(lease.protected_compose_project().is_none());

        let env = lease.target_env();
        assert_eq!(
            env.get("CTF_CALLBACK_PORT").map(String::as_str),
            Some(expected_port.as_str())
        );
        assert_eq!(
            env.get("CTF_CALLBACK_URL").map(String::as_str),
            Some(expected_url.as_str())
        );

        let mut stream = TcpStream::connect(("127.0.0.1", port))
            .await
            .map_err(|e| CtfError::io("connect oob", e))?;
        stream
            .write_all(b"GET /exfil?data=hello123 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .map_err(|e| CtfError::io("write oob", e))?;
        let mut resp = Vec::new();
        let _ = stream.read_to_end(&mut resp).await;
        let resp_text = String::from_utf8_lossy(&resp);
        assert!(resp_text.contains("200 OK"));
        assert!(resp_text.ends_with("\r\n\r\nOK"));

        let mut hits = Vec::new();
        for _ in 0..20 {
            hits = lease.received_callback_hits();
            if !hits.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(hits.first().map(String::as_str), Some("GET /exfil?data=hello123"));

        lease.teardown().await;
        Ok(())
    }
}
