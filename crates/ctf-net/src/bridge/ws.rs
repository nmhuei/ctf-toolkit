use super::daemon::DaemonSharedState;
use super::protocol::{
    BridgeFrame, FrameKind, HandshakeAckPayload, HandshakePayload, decode_frame_bytes,
    encode_frame, verify_bridge_token,
};
use super::scheduler::{BudgetedFrame, BudgetedMuxScheduler, conn_channel, drain_conn_rx_into};
use super::{
    BRIDGE_PROTOCOL_VERSION, FRAME_HEADER_LEN, FRAME_WRITE_TIMEOUT, HANDSHAKE_TIMEOUT,
    INITIAL_CREDIT_WINDOW, MAX_FRAME_PAYLOAD, MAX_HANDSHAKE_PAYLOAD, WRITE_FLUSH_BATCH_BYTES,
    WRITER_SHUTDOWN_GRACE, WS_HEARTBEAT_INTERVAL, WS_PONG_TIMEOUT,
};
use bytes::Bytes;
use ctf_core::error::{CtfError, CtfResult};
use futures_util::{SinkExt, StreamExt};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tokio::sync::mpsc;
use tokio_tungstenite::accept_hdr_async_with_config;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::protocol::{Message, WebSocketConfig};
use tokio_util::sync::CancellationToken;

enum WsControl {
    Ping(Bytes),
    Pong(Bytes),
}

pub(super) fn is_allowed_ws_origin(origin: Option<&str>) -> bool {
    let Some(raw) = origin else {
        return true;
    };
    let trimmed = raw.trim();
    if let Some(ext_id) = trimmed.strip_prefix("chrome-extension://") {
        return ext_id.len() == 32 && ext_id.bytes().all(|b| (b'a'..=b'p').contains(&b));
    }
    if let Some(ext_id) = trimmed.strip_prefix("moz-extension://") {
        return (16..=64).contains(&ext_id.len())
            && ext_id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b'-');
    }
    false
}

pub(super) async fn handle_ws_extension(
    stream: tokio::net::TcpStream,
    state: Arc<DaemonSharedState>,
    conn_cancel: CancellationToken,
) -> CtfResult<()> {
    let ws_cfg = WebSocketConfig::default()
        .max_message_size(Some(MAX_FRAME_PAYLOAD + FRAME_HEADER_LEN))
        .max_frame_size(Some(MAX_FRAME_PAYLOAD + FRAME_HEADER_LEN));

    let ws_stream = tokio::select! {
        () = conn_cancel.cancelled() => return Ok(()),
        res = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            accept_hdr_async_with_config(
                stream,
                |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
                    let origin = req.headers().get("origin").and_then(|v| v.to_str().ok());
                    if !is_allowed_ws_origin(origin) {
                        let denied = http::Response::builder()
                            .status(http::StatusCode::FORBIDDEN)
                            .body(Some("forbidden WebSocket origin".to_string()))
                            .unwrap_or_else(|_| http::Response::new(None));
                        return Err(denied);
                    }
                    Ok(resp)
                },
                Some(ws_cfg),
            ),
        ) => res
            .map_err(|_| CtfError::auth("bridge WebSocket upgrade timed out"))?
            .map_err(|e| CtfError::network(format!("bridge WebSocket handshake failed: {e}"), None, false))?,
    };

    let (mut ws_sink, mut ws_source) = ws_stream.split();

    let first_msg = tokio::select! {
        () = conn_cancel.cancelled() => return Ok(()),
        res = tokio::time::timeout(HANDSHAKE_TIMEOUT, ws_source.next()) => res
            .map_err(|_| CtfError::auth("bridge WebSocket handshake frame timed out"))?
            .ok_or_else(|| CtfError::auth("bridge WebSocket closed before handshake"))?
            .map_err(|e| CtfError::network(format!("bridge WS read error: {e}"), None, false))?,
    };

    let first_bytes = match first_msg {
        Message::Binary(b) => b,
        _ => {
            return Err(CtfError::auth(
                "bridge WebSocket requires binary v4 handshake frame",
            ));
        }
    };

    if first_bytes.len() > FRAME_HEADER_LEN + MAX_HANDSHAKE_PAYLOAD {
        return Err(CtfError::validation(
            "bridge_frame",
            format!(
                "bridge WS handshake frame size {} exceeds cap {}",
                first_bytes.len(),
                FRAME_HEADER_LEN + MAX_HANDSHAKE_PAYLOAD
            ),
        ));
    }

    let (handshake, _) = decode_frame_bytes(first_bytes)?;
    if handshake.kind != FrameKind::Handshake {
        return Err(CtfError::auth("bridge WebSocket missing handshake frame"));
    }
    if handshake.payload.len() > MAX_HANDSHAKE_PAYLOAD {
        return Err(CtfError::validation(
            "bridge_frame",
            format!(
                "bridge WS handshake payload {} exceeds cap {MAX_HANDSHAKE_PAYLOAD}",
                handshake.payload.len()
            ),
        ));
    }
    let payload: HandshakePayload = serde_json::from_slice(&handshake.payload)?;
    if !verify_bridge_token(&state.token, &payload.token) {
        let err_frame = encode_frame(&BridgeFrame::control(
            FrameKind::Error,
            0,
            Bytes::from_static(b"invalid token"),
        ))?;
        let _ = ws_sink.send(Message::Binary(err_frame)).await;
        let _ = ws_sink.close().await;
        return Err(CtfError::auth("bridge extension presented invalid token"));
    }

    let ack_bytes = serde_json::to_vec(&HandshakeAckPayload {
        protocol_version: BRIDGE_PROTOCOL_VERSION,
        extension_connected: true,
        initial_window: INITIAL_CREDIT_WINDOW,
    })?;
    let ack_encoded = encode_frame(&BridgeFrame::control(
        FrameKind::HandshakeAck,
        0,
        ack_bytes,
    ))?;
    ws_sink
        .send(Message::Binary(ack_encoded))
        .await
        .map_err(|e| CtfError::network(format!("bridge WS ack write failed: {e}"), None, false))?;

    let conn_id = state.alloc_ext_conn_id();
    let (ext_tx, mut ext_rx) = conn_channel();
    let (ws_ctrl_tx, mut ws_ctrl_rx) = mpsc::channel::<WsControl>(16);
    *state.extension_tx.write().await = Some((conn_id, ext_tx.clone()));
    state.extension_count.fetch_add(1, Ordering::Relaxed);

    let send_cancel = conn_cancel.clone();
    let mut send_task = tokio::spawn(async move {
        let mut scheduler = BudgetedMuxScheduler::new(256);
        let mut ctrl_closed = false;
        let mut data_closed = false;
        let mut ws_ctrl_closed = false;
        loop {
            if ctrl_closed && data_closed && ws_ctrl_closed {
                return;
            }
            let first = tokio::select! {
                biased;
                () = send_cancel.cancelled() => return,
                maybe = ws_ctrl_rx.recv(), if !ws_ctrl_closed => match maybe {
                    Some(WsControl::Ping(p)) => {
                        let send_res = tokio::select! {
                            biased;
                            () = send_cancel.cancelled() => return,
                            res = tokio::time::timeout(FRAME_WRITE_TIMEOUT, ws_sink.send(Message::Ping(p))) => res,
                        };
                        if !matches!(send_res, Ok(Ok(()))) {
                            send_cancel.cancel();
                            return;
                        }
                        None
                    }
                    Some(WsControl::Pong(p)) => {
                        let send_res = tokio::select! {
                            biased;
                            () = send_cancel.cancelled() => return,
                            res = tokio::time::timeout(FRAME_WRITE_TIMEOUT, ws_sink.send(Message::Pong(p))) => res,
                        };
                        if !matches!(send_res, Ok(Ok(()))) {
                            send_cancel.cancel();
                            return;
                        }
                        None
                    }
                    None => {
                        ws_ctrl_closed = true;
                        None
                    }
                },
                maybe = ext_rx.ctrl_rx.recv(), if !ctrl_closed => match maybe {
                    Some(frame) => Some(BudgetedFrame { frame, _permit: None }),
                    None => {
                        ctrl_closed = true;
                        None
                    }
                },
                maybe = ext_rx.data_rx.recv(), if !data_closed => match maybe {
                    Some(item) => Some(item),
                    None => {
                        data_closed = true;
                        None
                    }
                },
            };
            let Some(item) = first else {
                continue;
            };
            scheduler.enqueue(item);

            let mut fed_bytes = 0usize;
            while let Some(next) = {
                drain_conn_rx_into(&mut ext_rx, &mut scheduler);
                scheduler.next_frame()
            } {
                while let Ok(ws_ctrl) = ws_ctrl_rx.try_recv() {
                    let msg = match ws_ctrl {
                        WsControl::Ping(p) => Message::Ping(p),
                        WsControl::Pong(p) => Message::Pong(p),
                    };
                    let feed_res = tokio::select! {
                        biased;
                        () = send_cancel.cancelled() => return,
                        res = tokio::time::timeout(FRAME_WRITE_TIMEOUT, ws_sink.feed(msg)) => res,
                    };
                    if !matches!(feed_res, Ok(Ok(()))) {
                        send_cancel.cancel();
                        return;
                    }
                }
                let Ok(raw) = encode_frame(&next.frame) else {
                    continue;
                };
                let raw_len = raw.len();
                let feed_res = tokio::select! {
                    biased;
                    () = send_cancel.cancelled() => return,
                    res = tokio::time::timeout(FRAME_WRITE_TIMEOUT, ws_sink.feed(Message::Binary(raw))) => res,
                };
                if !matches!(feed_res, Ok(Ok(()))) {
                    send_cancel.cancel();
                    return;
                }
                drop(next);
                fed_bytes = fed_bytes.saturating_add(raw_len);
                drain_conn_rx_into(&mut ext_rx, &mut scheduler);
                if fed_bytes >= WRITE_FLUSH_BATCH_BYTES || scheduler.is_empty() {
                    let flush_res = tokio::select! {
                        biased;
                        () = send_cancel.cancelled() => return,
                        res = tokio::time::timeout(FRAME_WRITE_TIMEOUT, ws_sink.flush()) => res,
                    };
                    if !matches!(flush_res, Ok(Ok(()))) {
                        send_cancel.cancel();
                        return;
                    }
                    fed_bytes = 0;
                }
            }
        }
    });

    let mut heartbeat = tokio::time::interval(WS_HEARTBEAT_INTERVAL);
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    heartbeat.tick().await;
    let mut last_activity = tokio::time::Instant::now();

    loop {
        let msg = tokio::select! {
            biased;
            () = conn_cancel.cancelled() => break,
            _ = heartbeat.tick() => {
                if last_activity.elapsed() >= WS_PONG_TIMEOUT {
                    break;
                }
                let _ = ws_ctrl_tx.try_send(WsControl::Ping(Bytes::from_static(b"ctf-hb")));
                continue;
            }
            next = ws_source.next() => match next {
                Some(Ok(msg)) => msg,
                _ => break,
            }
        };
        match msg {
            Message::Ping(data) => {
                last_activity = tokio::time::Instant::now();
                let _ = ws_ctrl_tx.try_send(WsControl::Pong(data));
            }
            Message::Pong(_) => {
                last_activity = tokio::time::Instant::now();
            }
            Message::Binary(raw) => {
                last_activity = tokio::time::Instant::now();
                let Ok((mut frame, _)) = decode_frame_bytes(raw) else {
                    continue;
                };
                match frame.kind {
                    FrameKind::Ping => {
                        let _ = ext_tx.try_send_control(BridgeFrame::control(
                            FrameKind::Pong,
                            0,
                            frame.payload,
                        ));
                    }
                    FrameKind::StreamHeaders
                    | FrameKind::StreamData
                    | FrameKind::StreamEnd
                    | FrameKind::StreamError => {
                        let daemon_sid = frame.stream_id;
                        let is_terminal = matches!(
                            frame.kind,
                            FrameKind::StreamEnd | FrameKind::StreamError
                        );
                        let target = if is_terminal {
                            state
                                .stream_routes
                                .remove_if(&daemon_sid, |_, r| r.ext_conn_id == conn_id)
                                .map(|(_, r)| r)
                        } else {
                            state
                                .stream_routes
                                .get(&daemon_sid)
                                .filter(|r| r.ext_conn_id == conn_id)
                                .map(|r| r.clone())
                        };
                        if let Some(route) = target {
                            if is_terminal {
                                route
                                    .conn_streams
                                    .lock()
                                    .unwrap_or_else(|p| p.into_inner())
                                    .remove_by_daemon(daemon_sid);
                            }
                            frame.stream_id = route.client_sid;
                            let delivered =
                                route.reply_tx.send_cancellable(frame, &conn_cancel).await;
                            if conn_cancel.is_cancelled() {
                                break;
                            }
                            if !delivered && !is_terminal {
                                state.stream_routes.remove(&daemon_sid);
                                route
                                    .conn_streams
                                    .lock()
                                    .unwrap_or_else(|p| p.into_inner())
                                    .remove_by_daemon(daemon_sid);
                                let _ = ext_tx.try_send_control(BridgeFrame::control(
                                    FrameKind::CancelStream,
                                    daemon_sid,
                                    Bytes::new(),
                                ));
                            }
                        }
                    }
                    FrameKind::GoAway => break,
                    _ => {}
                }
            }
            Message::Close(_) => break,
            _ => {}
        }
    }

    state.extension_count.fetch_sub(1, Ordering::Relaxed);
    {
        let mut guard = state.extension_tx.write().await;
        if guard.as_ref().is_some_and(|(id, _)| *id == conn_id) {
            *guard = None;
        }
    }

    let matching_ids: Vec<u32> = state
        .stream_routes
        .iter()
        .filter_map(|entry| (entry.value().ext_conn_id == conn_id).then_some(*entry.key()))
        .collect();
    for dsid in matching_ids {
        if let Some((_, route)) = state
            .stream_routes
            .remove_if(&dsid, |_, r| r.ext_conn_id == conn_id)
        {
            route
                .conn_streams
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove_by_daemon(dsid);
            let _ = route.reply_tx.try_send_control(BridgeFrame::control(
                FrameKind::StreamError,
                route.client_sid,
                Bytes::from_static(b"extension disconnected"),
            ));
        }
    }

    drop(ws_ctrl_tx);
    drop(ext_tx);
    if tokio::time::timeout(WRITER_SHUTDOWN_GRACE, &mut send_task)
        .await
        .is_err()
    {
        conn_cancel.cancel();
        send_task.abort();
        let _ = send_task.await;
    }
    Ok(())
}
