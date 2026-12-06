use super::daemon::{DaemonSharedState, StreamRoute};
use super::protocol::{
    BridgeFrame, FrameKind, HandshakeAckPayload, HandshakePayload, read_frame_async,
    read_frame_async_with_limit, verify_bridge_token, write_frame_async, write_frame_unflushed,
};
use super::scheduler::{
    BudgetedFrame, BudgetedMuxScheduler, ClientStreamMap, StreamInsertError, conn_channel,
    drain_conn_rx_into,
};
use super::{
    BRIDGE_PROTOCOL_VERSION, FRAME_WRITE_TIMEOUT, HANDSHAKE_TIMEOUT, INITIAL_CREDIT_WINDOW,
    MAX_HANDSHAKE_PAYLOAD, MAX_STREAMS_PER_CONN, MAX_TOTAL_STREAMS, UDS_IO_BUF_BYTES,
    WRITE_FLUSH_BATCH_BYTES, WRITER_SHUTDOWN_GRACE,
};
use bytes::Bytes;
use ctf_core::error::{CtfError, CtfResult};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex as StdMutex};
use tokio::io::{AsyncWriteExt, BufReader, BufWriter};
use tokio::net::UnixStream;
use tokio_util::sync::CancellationToken;

pub(super) async fn handle_uds_client(
    mut stream: UnixStream,
    state: Arc<DaemonSharedState>,
    conn_cancel: CancellationToken,
) -> CtfResult<()> {
    #[cfg(unix)]
    {
        let cred = stream
            .peer_cred()
            .map_err(|e| CtfError::io("reading bridge UDS peer credentials", e))?;
        if cred.uid() != state.expected_uid {
            return Err(CtfError::auth(format!(
                "bridge UDS peer UID {} does not match daemon EUID {}",
                cred.uid(),
                state.expected_uid
            )));
        }
    }

    let handshake = tokio::select! {
        () = conn_cancel.cancelled() => return Ok(()),
        res = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            read_frame_async_with_limit(&mut stream, MAX_HANDSHAKE_PAYLOAD),
        ) => res.map_err(|_| CtfError::auth("bridge UDS client handshake timed out"))??,
    };

    if handshake.kind != FrameKind::Handshake {
        let err =
            BridgeFrame::control(FrameKind::Error, 0, Bytes::from_static(b"handshake required"));
        let _ = write_frame_async(&mut stream, &err).await;
        return Err(CtfError::auth("bridge UDS client did not send handshake"));
    }

    let payload: HandshakePayload = serde_json::from_slice(&handshake.payload)?;
    if !verify_bridge_token(&state.token, &payload.token) {
        let err = BridgeFrame::control(FrameKind::Error, 0, Bytes::from_static(b"invalid token"));
        let _ = write_frame_async(&mut stream, &err).await;
        return Err(CtfError::auth("bridge UDS client presented invalid token"));
    }

    let ack_bytes = serde_json::to_vec(&HandshakeAckPayload {
        protocol_version: BRIDGE_PROTOCOL_VERSION,
        extension_connected: state.extension_count.load(Ordering::Relaxed) > 0,
        initial_window: INITIAL_CREDIT_WINDOW,
    })?;
    write_frame_async(
        &mut stream,
        &BridgeFrame::control(FrameKind::HandshakeAck, 0, ack_bytes),
    )
    .await?;

    let (raw_reader, raw_writer) = stream.into_split();
    let mut reader = BufReader::with_capacity(UDS_IO_BUF_BYTES, raw_reader);
    let mut writer = BufWriter::with_capacity(UDS_IO_BUF_BYTES, raw_writer);
    let (reply_tx, mut reply_rx) = conn_channel();

    let write_cancel = conn_cancel.clone();
    let mut write_task = tokio::spawn(async move {
        let mut scheduler = BudgetedMuxScheduler::new(256);
        let mut ctrl_closed = false;
        let mut data_closed = false;
        loop {
            if ctrl_closed && data_closed {
                return;
            }
            let first = tokio::select! {
                biased;
                () = write_cancel.cancelled() => return,
                maybe = reply_rx.ctrl_rx.recv(), if !ctrl_closed => match maybe {
                    Some(frame) => Some(BudgetedFrame { frame, _permit: None }),
                    None => {
                        ctrl_closed = true;
                        None
                    }
                },
                maybe = reply_rx.data_rx.recv(), if !data_closed => match maybe {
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

            let mut buffered_bytes = 0usize;
            while let Some(next) = {
                drain_conn_rx_into(&mut reply_rx, &mut scheduler);
                scheduler.next_frame()
            } {
                let write_res = tokio::select! {
                    biased;
                    () = write_cancel.cancelled() => return,
                    res = tokio::time::timeout(
                        FRAME_WRITE_TIMEOUT,
                        write_frame_unflushed(&mut writer, &next.frame),
                    ) => res,
                };
                match write_res {
                    Ok(Ok(written)) => {
                        buffered_bytes = buffered_bytes.saturating_add(written);
                    }
                    _ => {
                        write_cancel.cancel();
                        return;
                    }
                }
                drop(next);
                drain_conn_rx_into(&mut reply_rx, &mut scheduler);
                if buffered_bytes >= WRITE_FLUSH_BATCH_BYTES || scheduler.is_empty() {
                    let flush_res = tokio::select! {
                        biased;
                        () = write_cancel.cancelled() => return,
                        res = tokio::time::timeout(FRAME_WRITE_TIMEOUT, writer.flush()) => res,
                    };
                    if !matches!(flush_res, Ok(Ok(()))) {
                        write_cancel.cancel();
                        return;
                    }
                    buffered_bytes = 0;
                }
            }
        }
    });

    let conn_streams = Arc::new(StdMutex::new(ClientStreamMap::default()));
    loop {
        let frame = tokio::select! {
            biased;
            () = conn_cancel.cancelled() => break,
            res = read_frame_async(&mut reader) => match res {
                Ok(frame) => frame,
                Err(_) => break,
            }
        };
        match frame.kind {
            FrameKind::Ping => {
                let _ = reply_tx
                    .send_cancellable(
                        BridgeFrame::control(FrameKind::Pong, 0, frame.payload),
                        &conn_cancel,
                    )
                    .await;
            }
            FrameKind::StreamOpen => {
                let daemon_sid = state.alloc_stream_id();
                let client_sid = if frame.stream_id == 0 {
                    daemon_sid
                } else {
                    frame.stream_id
                };
                let ext_entry = state.extension_tx.read().await.clone();
                if let Some((ext_conn_id, ext_sender)) = ext_entry {
                    let insert_res = conn_streams
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .try_insert(client_sid, daemon_sid, MAX_STREAMS_PER_CONN);
                    match insert_res {
                        Ok(()) => {}
                        Err(StreamInsertError::Duplicate) => {
                            let _ = reply_tx
                                .send_cancellable(
                                    BridgeFrame::control(
                                        FrameKind::StreamError,
                                        client_sid,
                                        Bytes::from_static(b"duplicate active stream_id"),
                                    ),
                                    &conn_cancel,
                                )
                                .await;
                            continue;
                        }
                        Err(StreamInsertError::PerConnLimitReached) => {
                            let _ = reply_tx
                                .send_cancellable(
                                    BridgeFrame::control(
                                        FrameKind::StreamError,
                                        client_sid,
                                        Bytes::from_static(b"per-connection stream limit reached"),
                                    ),
                                    &conn_cancel,
                                )
                                .await;
                            continue;
                        }
                    }

                    let registered_globally = if state.stream_routes.len() >= MAX_TOTAL_STREAMS
                        || state.stream_routes.contains_key(&daemon_sid)
                    {
                        false
                    } else {
                        state.stream_routes.insert(
                            daemon_sid,
                            StreamRoute {
                                reply_tx: reply_tx.clone(),
                                ext_tx: ext_sender.clone(),
                                client_sid,
                                ext_conn_id,
                                conn_streams: Arc::clone(&conn_streams),
                            },
                        );
                        true
                    };
                    if !registered_globally {
                        conn_streams
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .remove_by_daemon(daemon_sid);
                        let _ = reply_tx
                            .send_cancellable(
                                BridgeFrame::control(
                                    FrameKind::StreamError,
                                    client_sid,
                                    Bytes::from_static(b"bridge total stream limit reached"),
                                ),
                                &conn_cancel,
                            )
                            .await;
                        continue;
                    }

                    let mut forwarded = frame;
                    forwarded.stream_id = daemon_sid;
                    if !ext_sender.send_cancellable(forwarded, &conn_cancel).await {
                        state.stream_routes.remove(&daemon_sid);
                        conn_streams
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .remove_by_daemon(daemon_sid);
                        let _ = reply_tx
                            .send_cancellable(
                                BridgeFrame::control(
                                    FrameKind::StreamError,
                                    client_sid,
                                    Bytes::from_static(b"extension disconnected"),
                                ),
                                &conn_cancel,
                            )
                            .await;
                    }
                } else {
                    let _ = reply_tx
                        .send_cancellable(
                            BridgeFrame::control(
                                FrameKind::StreamError,
                                client_sid,
                                Bytes::from_static(b"no browser extension connected"),
                            ),
                            &conn_cancel,
                        )
                        .await;
                }
            }
            FrameKind::WindowUpdate => {
                let daemon_sid_opt = conn_streams
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .lookup_daemon(frame.stream_id);
                if let Some(daemon_sid) = daemon_sid_opt {
                    let target_ext = state
                        .stream_routes
                        .get(&daemon_sid)
                        .map(|r| r.ext_tx.clone());
                    if let Some(ext_sender) = target_ext {
                        let mut forwarded = frame;
                        forwarded.stream_id = daemon_sid;
                        let _ = ext_sender.send_cancellable(forwarded, &conn_cancel).await;
                    }
                }
            }
            FrameKind::CancelStream => {
                let daemon_sid_opt = conn_streams
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove_by_client(frame.stream_id);
                if let Some(daemon_sid) = daemon_sid_opt
                    && let Some((_, route)) = state.stream_routes.remove(&daemon_sid)
                {
                    let mut forwarded = frame;
                    forwarded.stream_id = daemon_sid;
                    let _ = route.ext_tx.send_cancellable(forwarded, &conn_cancel).await;
                }
            }
            FrameKind::GoAway => break,
            _ => {}
        }
    }

    let owned_daemon_sids = conn_streams
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .drain_daemon_ids();
    for dsid in owned_daemon_sids {
        if let Some((_, route)) = state.stream_routes.remove(&dsid)
            && !conn_cancel.is_cancelled()
        {
            let _ = route.ext_tx.try_send_control(BridgeFrame::control(
                FrameKind::CancelStream,
                dsid,
                Bytes::new(),
            ));
        }
    }
    drop(reply_tx);
    if tokio::time::timeout(WRITER_SHUTDOWN_GRACE, &mut write_task)
        .await
        .is_err()
    {
        conn_cancel.cancel();
        write_task.abort();
        let _ = write_task.await;
    }
    Ok(())
}
