use super::scheduler::{ClientStreamMap, ConnSender};
use super::uds::handle_uds_client;
use super::ws::handle_ws_extension;
use super::{ACCEPT_ERR_BACKOFF, MAX_CONCURRENT_UDS_CONNS, MAX_CONCURRENT_WS_CONNS};
use ctf_core::error::{CtfError, CtfResult};
use dashmap::DashMap;
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::{RwLock, Semaphore};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

#[derive(Clone)]
pub(super) struct StreamRoute {
    pub(super) reply_tx: ConnSender,
    pub(super) ext_tx: ConnSender,
    pub(super) client_sid: u32,
    pub(super) ext_conn_id: u64,
    pub(super) conn_streams: Arc<StdMutex<ClientStreamMap>>,
}

pub(super) struct DaemonSharedState {
    pub(super) token: String,
    #[cfg(unix)]
    pub(super) expected_uid: u32,
    pub(super) extension_tx: RwLock<Option<(u64, ConnSender)>>,
    pub(super) extension_count: AtomicUsize,
    next_ext_conn_id: AtomicU64,
    pub(super) stream_routes: DashMap<u32, StreamRoute>,
    next_stream_id: AtomicU32,
}

impl DaemonSharedState {
    #[cfg(unix)]
    fn new(token: String, expected_uid: u32) -> Self {
        Self {
            token,
            expected_uid,
            extension_tx: RwLock::new(None),
            extension_count: AtomicUsize::new(0),
            next_ext_conn_id: AtomicU64::new(1),
            stream_routes: DashMap::new(),
            next_stream_id: AtomicU32::new(1),
        }
    }

    #[cfg(not(unix))]
    fn new(token: String) -> Self {
        Self {
            token,
            extension_tx: RwLock::new(None),
            extension_count: AtomicUsize::new(0),
            next_ext_conn_id: AtomicU64::new(1),
            stream_routes: DashMap::new(),
            next_stream_id: AtomicU32::new(1),
        }
    }

    pub(super) fn alloc_stream_id(&self) -> u32 {
        loop {
            let id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }

    pub(super) fn alloc_ext_conn_id(&self) -> u64 {
        loop {
            let id = self.next_ext_conn_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }
}

fn is_transient_accept_error(err: &std::io::Error) -> bool {
    if matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::WouldBlock
    ) {
        return true;
    }
    #[cfg(unix)]
    {
        matches!(
            err.raw_os_error(),
            Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS)
        )
    }
    #[cfg(not(unix))]
    {
        false
    }
}

#[derive(Clone)]
pub struct BridgeDaemonConfig {
    pub uds_path: PathBuf,
    pub ws_bind_addr: SocketAddr,
    pub token: String,
}

impl fmt::Debug for BridgeDaemonConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BridgeDaemonConfig")
            .field("uds_path", &self.uds_path)
            .field("ws_bind_addr", &self.ws_bind_addr)
            .field("token", &"<redacted>")
            .finish()
    }
}

struct UdsSocketGuard {
    path: PathBuf,
}

impl UdsSocketGuard {
    const fn new(path: PathBuf) -> Self {
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn unlink(&self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

impl Drop for UdsSocketGuard {
    fn drop(&mut self) {
        self.unlink();
    }
}

pub struct BridgeDaemonHandle {
    uds_guard: UdsSocketGuard,
    ws_addr: SocketAddr,
    cancel: CancellationToken,
    state: Arc<DaemonSharedState>,
    uds_accept_task: Option<JoinHandle<()>>,
    ws_accept_task: Option<JoinHandle<()>>,
}

impl fmt::Debug for BridgeDaemonHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BridgeDaemonHandle")
            .field("uds_path", &self.uds_guard.path())
            .field("ws_addr", &self.ws_addr)
            .field("extension_connected", &self.is_extension_connected())
            .finish()
    }
}

impl BridgeDaemonHandle {
    pub fn uds_path(&self) -> &Path {
        self.uds_guard.path()
    }

    pub const fn ws_addr(&self) -> SocketAddr {
        self.ws_addr
    }

    pub fn is_extension_connected(&self) -> bool {
        self.state.extension_count.load(Ordering::Relaxed) > 0
    }

    pub fn shutdown(&self) {
        self.cancel.cancel();
        self.uds_guard.unlink();
    }

    pub async fn shutdown_and_wait(mut self, timeout: Duration) {
        self.cancel.cancel();
        self.uds_guard.unlink();
        let uds_task = self.uds_accept_task.take();
        let ws_task = self.ws_accept_task.take();
        let deadline = tokio::time::Instant::now().checked_add(timeout);
        if let Some(mut handle) = uds_task {
            let rem = deadline
                .map(|d| d.saturating_duration_since(tokio::time::Instant::now()))
                .unwrap_or(timeout);
            if tokio::time::timeout(rem, &mut handle).await.is_err() {
                handle.abort();
                let _ = handle.await;
            }
        }
        if let Some(mut handle) = ws_task {
            let rem = deadline
                .map(|d| d.saturating_duration_since(tokio::time::Instant::now()))
                .unwrap_or(timeout);
            if tokio::time::timeout(rem, &mut handle).await.is_err() {
                handle.abort();
                let _ = handle.await;
            }
        }
    }
}

impl Drop for BridgeDaemonHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

pub struct BridgeDaemon;

impl BridgeDaemon {
    pub async fn start(config: BridgeDaemonConfig) -> CtfResult<BridgeDaemonHandle> {
        if config.token.trim().is_empty() {
            return Err(CtfError::validation(
                "token",
                "bridge daemon token must not be empty",
            ));
        }

        if !config.ws_bind_addr.ip().is_loopback() {
            return Err(CtfError::validation(
                "ws_bind_addr",
                "bridge WebSocket server must bind to a loopback address only",
            ));
        }

        if let Some(parent) = config.uds_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| CtfError::io("creating bridge socket parent directory", e))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }

        if config.uds_path.exists() {
            let _ = std::fs::remove_file(&config.uds_path);
        }

        let uds_listener = UnixListener::bind(&config.uds_path)
            .map_err(|e| CtfError::io("binding bridge Unix domain socket", e))?;
        let uds_guard = UdsSocketGuard::new(config.uds_path);

        #[cfg(unix)]
        let expected_uid = {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            std::fs::set_permissions(uds_guard.path(), std::fs::Permissions::from_mode(0o600))
                .map_err(|e| CtfError::io("setting 0600 permissions on bridge socket", e))?;
            std::fs::metadata(uds_guard.path())
                .map_err(|e| CtfError::io("reading bridge socket owner UID", e))?
                .uid()
        };

        let tcp_listener = TcpListener::bind(config.ws_bind_addr)
            .await
            .map_err(|e| CtfError::io("binding bridge loopback WebSocket listener", e))?;
        let bound_ws_addr = tcp_listener
            .local_addr()
            .map_err(|e| CtfError::io("reading bridge WebSocket local address", e))?;

        let cancel = CancellationToken::new();
        #[cfg(unix)]
        let state = Arc::new(DaemonSharedState::new(config.token, expected_uid));
        #[cfg(not(unix))]
        let state = Arc::new(DaemonSharedState::new(config.token));

        let uds_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_UDS_CONNS));
        let uds_cancel = cancel.clone();
        let uds_state = Arc::clone(&state);
        let uds_accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    () = uds_cancel.cancelled() => break,
                    accepted = uds_listener.accept() => {
                        match accepted {
                            Ok((stream, _addr)) => {
                                let Ok(permit) = Arc::clone(&uds_sem).try_acquire_owned() else {
                                    drop(stream);
                                    continue;
                                };
                                let conn_state = Arc::clone(&uds_state);
                                let conn_cancel = uds_cancel.child_token();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let _ = handle_uds_client(stream, conn_state, conn_cancel).await;
                                });
                            }
                            Err(err) if is_transient_accept_error(&err) => {
                                tracing::warn!(error = %err, "bridge UDS listener accept error; backing off");
                                tokio::select! {
                                    () = uds_cancel.cancelled() => break,
                                    () = tokio::time::sleep(ACCEPT_ERR_BACKOFF) => {}
                                }
                                continue;
                            }
                            Err(err) => {
                                tracing::warn!(error = %err, "bridge UDS listener fatal accept error");
                                break;
                            }
                        }
                    }
                }
            }
        });

        let ws_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_WS_CONNS));
        let ws_cancel = cancel.clone();
        let ws_state = Arc::clone(&state);
        let ws_accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    () = ws_cancel.cancelled() => break,
                    accepted = tcp_listener.accept() => {
                        match accepted {
                            Ok((stream, _peer)) => {
                                let _ = stream.set_nodelay(true);
                                let Ok(permit) = Arc::clone(&ws_sem).try_acquire_owned() else {
                                    drop(stream);
                                    continue;
                                };
                                let conn_state = Arc::clone(&ws_state);
                                let conn_cancel = ws_cancel.child_token();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let _ = handle_ws_extension(stream, conn_state, conn_cancel).await;
                                });
                            }
                            Err(err) if is_transient_accept_error(&err) => {
                                tracing::warn!(error = %err, "bridge WS listener accept error; backing off");
                                tokio::select! {
                                    () = ws_cancel.cancelled() => break,
                                    () = tokio::time::sleep(ACCEPT_ERR_BACKOFF) => {}
                                }
                                continue;
                            }
                            Err(err) => {
                                tracing::warn!(error = %err, "bridge WS listener fatal accept error");
                                break;
                            }
                        }
                    }
                }
            }
        });

        Ok(BridgeDaemonHandle {
            uds_guard,
            ws_addr: bound_ws_addr,
            cancel,
            state,
            uds_accept_task: Some(uds_accept_task),
            ws_accept_task: Some(ws_accept_task),
        })
    }
}
