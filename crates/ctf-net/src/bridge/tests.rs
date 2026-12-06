use super::ws::is_allowed_ws_origin;
use super::*;
use bytes::Bytes;
use ctf_core::error::CtfError;
use futures_util::{SinkExt, StreamExt};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::protocol::Message;

#[test]
fn binary_frame_21_byte_header_roundtrip() -> Result<(), Box<dyn std::error::Error>> {
    let frame = BridgeFrame {
        kind: FrameKind::StreamData,
        flags: FLAG_FIN,
        stream_id: 42,
        seq: 7,
        priority: FramePriority::Interactive,
        payload: Bytes::from_static(b"hello-bridge-v4"),
    };

    let encoded = encode_frame(&frame)?;
    assert_eq!(encoded.len(), FRAME_HEADER_LEN + 15);
    assert_eq!(FRAME_HEADER_LEN, 21);

    let (decoded, consumed) = decode_frame(&encoded)?;
    assert_eq!(consumed, encoded.len());
    assert_eq!(decoded, frame);

    let mut bad_magic = encoded.to_vec();
    if let Some(first) = bad_magic.first_mut() {
        *first = b'X';
    }
    assert!(decode_frame(&bad_magic).is_err());
    assert!(decode_frame(&encoded.slice(..10)).is_err());
    Ok(())
}

#[test]
fn credit_receiver_window_and_refill_threshold() -> Result<(), Box<dyn std::error::Error>> {
    let mut credit = CreditReceiverState::new();
    assert_eq!(credit.available_window(), INITIAL_CREDIT_WINDOW);

    credit.on_receive(512 * 1024)?;
    assert_eq!(credit.available_window(), INITIAL_CREDIT_WINDOW - 512 * 1024);
    assert_eq!(credit.on_consume(512 * 1024), None);

    credit.on_receive(512 * 1024)?;
    let refill = credit.on_consume(512 * 1024);
    assert_eq!(refill, Some(CREDIT_REFILL_THRESHOLD));
    assert_eq!(credit.available_window(), INITIAL_CREDIT_WINDOW);

    assert!(credit.on_receive(INITIAL_CREDIT_WINDOW + 1).is_err());
    Ok(())
}

#[test]
fn priority_mux_scheduler_orders_control_interactive_bulk() -> Result<(), Box<dyn std::error::Error>> {
    let mut sched = PriorityMuxScheduler::new(16);
    sched.enqueue(BridgeFrame {
        kind: FrameKind::StreamData,
        flags: 0,
        stream_id: 1,
        seq: 1,
        priority: FramePriority::Bulk,
        payload: Bytes::from_static(b"bulk"),
    })?;
    sched.enqueue(BridgeFrame {
        kind: FrameKind::StreamOpen,
        flags: 0,
        stream_id: 2,
        seq: 0,
        priority: FramePriority::Interactive,
        payload: Bytes::from_static(b"interactive"),
    })?;
    sched.enqueue(BridgeFrame::control(
        FrameKind::Ping,
        0,
        Bytes::from_static(b"ctrl"),
    ))?;

    let first = sched.next_frame();
    let second = sched.next_frame();
    let third = sched.next_frame();
    assert_eq!(first.map(|f| f.kind), Some(FrameKind::Ping));
    assert_eq!(second.map(|f| f.kind), Some(FrameKind::StreamOpen));
    assert_eq!(third.map(|f| f.kind), Some(FrameKind::StreamData));
    assert!(sched.next_frame().is_none());

    sched.enqueue(BridgeFrame {
        kind: FrameKind::StreamData,
        flags: 0,
        stream_id: 9,
        seq: 1,
        priority: FramePriority::Bulk,
        payload: Bytes::from_static(b"chunk"),
    })?;
    sched.enqueue(BridgeFrame {
        kind: FrameKind::StreamEnd,
        flags: FLAG_FIN,
        stream_id: 9,
        seq: 2,
        priority: FramePriority::Interactive,
        payload: Bytes::new(),
    })?;
    assert_eq!(sched.next_frame().map(|f| f.kind), Some(FrameKind::StreamData));
    assert_eq!(sched.next_frame().map(|f| f.kind), Some(FrameKind::StreamEnd));
    Ok(())
}

#[test]
fn constant_time_token_verification_and_origin_guard() {
    assert!(verify_bridge_token("secret-token-123", "secret-token-123"));
    assert!(!verify_bridge_token("secret-token-123", "secret-token-124"));
    assert!(!verify_bridge_token("secret-token-123", "short"));
    assert!(!verify_bridge_token("", ""));

    assert!(is_allowed_ws_origin(None));
    assert!(is_allowed_ws_origin(Some(
        "chrome-extension://abcdefghijklmnopabcdefghijklmnop"
    )));
    assert!(is_allowed_ws_origin(Some(
        "moz-extension://12345678-1234-5678-9abc-1234567890ab"
    )));
    assert!(!is_allowed_ws_origin(Some("https://evil.example.com")));
}

#[tokio::test]
async fn daemon_and_uds_client_handshake_and_ping() -> Result<(), Box<dyn std::error::Error>> {
    let unique = format!(
        "ctf-net-bridge-test-{}-{}.sock",
        std::process::id(),
        rand::random::<u32>()
    );
    let sock_path = std::env::temp_dir().join(unique);
    let ws_addr: SocketAddr = "127.0.0.1:0".parse()?;
    let token = "test-bridge-token-v4";

    let handle = BridgeDaemon::start(BridgeDaemonConfig {
        uds_path: sock_path.clone(),
        ws_bind_addr: ws_addr,
        token: token.to_string(),
    })
    .await?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&sock_path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let bad_auth = BridgeClient::connect_uds(&sock_path, "wrong-token").await;
    assert!(bad_auth.is_err());

    let mut client = BridgeClient::connect_uds(&sock_path, token).await?;
    assert!(!client.extension_connected());
    let pong = client.ping(Bytes::from_static(b"ping-42")).await?;
    assert_eq!(pong, Bytes::from_static(b"ping-42"));

    handle.shutdown();
    Ok(())
}

#[tokio::test]
async fn end_to_end_uds_daemon_ws_extension_forward() -> Result<(), Box<dyn std::error::Error>> {
    let unique = format!(
        "ctf-net-bridge-e2e-{}-{}.sock",
        std::process::id(),
        rand::random::<u32>()
    );
    let sock_path = std::env::temp_dir().join(unique);
    let ws_addr: SocketAddr = "127.0.0.1:0".parse()?;
    let token = "e2e-bridge-token-v4";

    let handle = BridgeDaemon::start(BridgeDaemonConfig {
        uds_path: sock_path.clone(),
        ws_bind_addr: ws_addr,
        token: token.to_string(),
    })
    .await?;

    let ws_url = format!("ws://{}/ws", handle.ws_addr());
    let (mut ws_stream, _) = tokio_tungstenite::connect_async(&ws_url).await?;

    let hs_bytes = serde_json::to_vec(&HandshakePayload {
        token: token.to_string(),
        client: "extension".to_string(),
    })?;
    let hs_frame = encode_frame(&BridgeFrame::control(FrameKind::Handshake, 0, hs_bytes))?;
    ws_stream.send(Message::Binary(hs_frame)).await?;

    let ack_msg = ws_stream.next().await.ok_or("missing WS ack")??;
    let Message::Binary(ack_raw) = ack_msg else {
        return Err("expected binary ack".into());
    };
    let (ack_frame, _) = decode_frame(&ack_raw)?;
    assert_eq!(ack_frame.kind, FrameKind::HandshakeAck);

    let ext_task = tokio::spawn(async move {
        if let Some(Ok(Message::Binary(raw))) = ws_stream.next().await
            && let Ok((open_frame, _)) = decode_frame(&raw)
            && open_frame.kind == FrameKind::StreamOpen
        {
            let sid = open_frame.stream_id;
            let hdr_bytes = serde_json::to_vec(&BridgeResponseHeaders {
                status: 200,
                headers: vec![("content-type".to_string(), "text/plain".to_string())],
            })
            .unwrap_or_default();
            if let Ok(encoded_hdr) = encode_frame(&BridgeFrame {
                kind: FrameKind::StreamHeaders,
                flags: 0,
                stream_id: sid,
                seq: 0,
                priority: FramePriority::Interactive,
                payload: Bytes::from(hdr_bytes),
            }) {
                let _ = ws_stream.send(Message::Binary(encoded_hdr)).await;
            }
            if let Ok(encoded_data) = encode_frame(&BridgeFrame {
                kind: FrameKind::StreamData,
                flags: 0,
                stream_id: sid,
                seq: 1,
                priority: FramePriority::Bulk,
                payload: Bytes::from_static(b"bridged-payload"),
            }) {
                let _ = ws_stream.send(Message::Binary(encoded_data)).await;
            }
            if let Ok(encoded_end) = encode_frame(&BridgeFrame {
                kind: FrameKind::StreamEnd,
                flags: FLAG_FIN,
                stream_id: sid,
                seq: 2,
                priority: FramePriority::Interactive,
                payload: Bytes::new(),
            }) {
                let _ = ws_stream.send(Message::Binary(encoded_end)).await;
            }
        }
    });

    let mut client = BridgeClient::connect_uds(&sock_path, token).await?;
    assert!(client.extension_connected());
    let resp = client
        .forward_request(&BridgeForwardRequest {
            method: "GET".to_string(),
            url: "https://ctf.example.com/challenges".to_string(),
            headers: Vec::new(),
            body: None,
            timeout_ms: 5000,
        })
        .await?;

    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, Bytes::from_static(b"bridged-payload"));

    let _ = ext_task.await;
    handle.shutdown();
    Ok(())
}

#[tokio::test]
async fn rejects_empty_token_and_isolates_concurrent_client_streams_and_reconnects()
-> Result<(), Box<dyn std::error::Error>> {
    let unique = format!(
        "ctf-net-bridge-sec-{}-{}.sock",
        std::process::id(),
        rand::random::<u32>()
    );
    let sock_path = std::env::temp_dir().join(unique);
    let ws_addr: SocketAddr = "127.0.0.1:0".parse()?;

    let empty_err = BridgeDaemon::start(BridgeDaemonConfig {
        uds_path: sock_path.clone(),
        ws_bind_addr: ws_addr,
        token: "   ".to_string(),
    })
    .await;
    assert!(empty_err.is_err());

    let token = "sec-bridge-token-v4";
    let handle = BridgeDaemon::start(BridgeDaemonConfig {
        uds_path: sock_path.clone(),
        ws_bind_addr: ws_addr,
        token: token.to_string(),
    })
    .await?;

    let ws_url = format!("ws://{}/ws", handle.ws_addr());
    let hs_bytes = serde_json::to_vec(&HandshakePayload {
        token: token.to_string(),
        client: "extension".to_string(),
    })?;
    let hs_frame = encode_frame(&BridgeFrame::control(FrameKind::Handshake, 0, hs_bytes))?;

    let (mut ws1, _) = tokio_tungstenite::connect_async(&ws_url).await?;
    ws1.send(Message::Binary(hs_frame.clone())).await?;
    let _ = ws1.next().await;

    let (mut ws2, _) = tokio_tungstenite::connect_async(&ws_url).await?;
    ws2.send(Message::Binary(hs_frame)).await?;
    let _ = ws2.next().await;

    let _ = ws1.close(None).await;
    drop(ws1);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(handle.is_extension_connected());

    let ext_task = tokio::spawn(async move {
        let mut opened = Vec::new();
        for _ in 0..2 {
            if let Some(Ok(Message::Binary(raw))) = ws2.next().await
                && let Ok((open_frame, _)) = decode_frame(&raw)
                && open_frame.kind == FrameKind::StreamOpen
            {
                let req: BridgeForwardRequest = serde_json::from_slice(&open_frame.payload)
                    .unwrap_or(BridgeForwardRequest {
                        method: String::new(),
                        url: String::new(),
                        headers: Vec::new(),
                        body: None,
                        timeout_ms: 0,
                    });
                opened.push((open_frame.stream_id, req.url));
            }
        }
        for (dsid, url) in opened {
            let hdr_bytes = serde_json::to_vec(&BridgeResponseHeaders {
                status: 200,
                headers: Vec::new(),
            })
            .unwrap_or_default();
            if let Ok(h) = encode_frame(&BridgeFrame {
                kind: FrameKind::StreamHeaders,
                flags: 0,
                stream_id: dsid,
                seq: 0,
                priority: FramePriority::Interactive,
                payload: Bytes::from(hdr_bytes),
            }) {
                let _ = ws2.send(Message::Binary(h)).await;
            }
            if let Ok(d) = encode_frame(&BridgeFrame {
                kind: FrameKind::StreamData,
                flags: 0,
                stream_id: dsid,
                seq: 1,
                priority: FramePriority::Bulk,
                payload: Bytes::from(url.into_bytes()),
            }) {
                let _ = ws2.send(Message::Binary(d)).await;
            }
            if let Ok(e) = encode_frame(&BridgeFrame {
                kind: FrameKind::StreamEnd,
                flags: FLAG_FIN,
                stream_id: dsid,
                seq: 2,
                priority: FramePriority::Interactive,
                payload: Bytes::new(),
            }) {
                let _ = ws2.send(Message::Binary(e)).await;
            }
        }
    });

    let mut client_a = BridgeClient::connect_uds(&sock_path, token).await?;
    let mut client_b = BridgeClient::connect_uds(&sock_path, token).await?;

    let req_a = BridgeForwardRequest {
        method: "GET".to_string(),
        url: "https://a.example/one".to_string(),
        headers: Vec::new(),
        body: None,
        timeout_ms: 3000,
    };
    let req_b = BridgeForwardRequest {
        method: "GET".to_string(),
        url: "https://b.example/two".to_string(),
        headers: Vec::new(),
        body: None,
        timeout_ms: 3000,
    };

    let (res_a, res_b) = tokio::join!(
        client_a.forward_request(&req_a),
        client_b.forward_request(&req_b)
    );
    assert_eq!(res_a?.body, Bytes::from_static(b"https://a.example/one"));
    assert_eq!(res_b?.body, Bytes::from_static(b"https://b.example/two"));

    let _ = ext_task.await;
    handle.shutdown();
    Ok(())
}

#[tokio::test]
async fn forward_request_enforces_timeout_and_scheduler_has_capacity()
-> Result<(), Box<dyn std::error::Error>> {
    let mut sched = PriorityMuxScheduler::new(1);
    assert!(sched.has_capacity());
    sched.enqueue(BridgeFrame::control(FrameKind::Ping, 0, Bytes::new()))?;
    assert!(!sched.has_capacity());

    let unique = format!(
        "ctf-net-bridge-to-{}-{}.sock",
        std::process::id(),
        rand::random::<u32>()
    );
    let sock_path = std::env::temp_dir().join(unique);
    let ws_addr: SocketAddr = "127.0.0.1:0".parse()?;
    let token = "to-bridge-token-v4";
    let handle = BridgeDaemon::start(BridgeDaemonConfig {
        uds_path: sock_path.clone(),
        ws_bind_addr: ws_addr,
        token: token.to_string(),
    })
    .await?;

    let ws_url = format!("ws://{}/ws", handle.ws_addr());
    let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url).await?;
    let hs_bytes = serde_json::to_vec(&HandshakePayload {
        token: token.to_string(),
        client: "extension".to_string(),
    })?;
    ws.send(Message::Binary(encode_frame(&BridgeFrame::control(
        FrameKind::Handshake,
        0,
        hs_bytes,
    ))?))
    .await?;
    let _ = ws.next().await;

    let mut client = BridgeClient::connect_uds(&sock_path, token).await?;
    let timed_out = client
        .forward_request(&BridgeForwardRequest {
            method: "GET".to_string(),
            url: "https://slow.example/hang".to_string(),
            headers: Vec::new(),
            body: None,
            timeout_ms: 80,
        })
        .await;
    assert!(matches!(
        timed_out,
        Err(CtfError::Network { ref message, .. }) if message.contains("timed out")
    ));

    drop(ws);
    handle.shutdown();
    Ok(())
}

#[tokio::test]
async fn uds_cleanup_guard_removes_socket_on_start_error_and_drop()
-> Result<(), Box<dyn std::error::Error>> {
    let occupied = TcpListener::bind("127.0.0.1:0").await?;
    let occupied_addr = occupied.local_addr()?;

    let unique = format!(
        "ctf-net-bridge-guard-{}-{}.sock",
        std::process::id(),
        rand::random::<u32>()
    );
    let sock_path = std::env::temp_dir().join(unique);

    let err = BridgeDaemon::start(BridgeDaemonConfig {
        uds_path: sock_path.clone(),
        ws_bind_addr: occupied_addr,
        token: "guard-token".to_string(),
    })
    .await;
    assert!(err.is_err());
    assert!(!sock_path.exists());
    drop(occupied);

    let handle = BridgeDaemon::start(BridgeDaemonConfig {
        uds_path: sock_path.clone(),
        ws_bind_addr: "127.0.0.1:0".parse()?,
        token: "guard-token".to_string(),
    })
    .await?;
    assert!(sock_path.exists());
    drop(handle);
    assert!(!sock_path.exists());
    Ok(())
}

#[tokio::test]
async fn stream_caps_enforced_per_connection_and_globally() -> Result<(), Box<dyn std::error::Error>> {
    let unique = format!(
        "ctf-net-bridge-caps-{}-{}.sock",
        std::process::id(),
        rand::random::<u32>()
    );
    let sock_path = std::env::temp_dir().join(unique);
    let token = "caps-bridge-token";
    let handle = BridgeDaemon::start(BridgeDaemonConfig {
        uds_path: sock_path.clone(),
        ws_bind_addr: "127.0.0.1:0".parse()?,
        token: token.to_string(),
    })
    .await?;

    let ws_url = format!("ws://{}/ws", handle.ws_addr());
    let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url).await?;
    let hs_bytes = serde_json::to_vec(&HandshakePayload {
        token: token.to_string(),
        client: "extension".to_string(),
    })?;
    ws.send(Message::Binary(encode_frame(&BridgeFrame::control(
        FrameKind::Handshake,
        0,
        hs_bytes,
    ))?))
    .await?;
    let _ = ws.next().await;

    let opened_count = Arc::new(AtomicUsize::new(0));
    let opened_notify = Arc::new(tokio::sync::Notify::new());
    let ext_opened = Arc::clone(&opened_count);
    let ext_notify = Arc::clone(&opened_notify);
    let ext_task = tokio::spawn(async move {
        while let Some(Ok(Message::Binary(raw))) = ws.next().await {
            if let Ok((frame, _)) = decode_frame(&raw)
                && frame.kind == FrameKind::StreamOpen
            {
                let count = ext_opened.fetch_add(1, Ordering::SeqCst) + 1;
                if count == MAX_STREAMS_PER_CONN || count == MAX_TOTAL_STREAMS {
                    ext_notify.notify_waiters();
                }
            }
        }
    });

    let mut clients = Vec::new();
    let mut first_client = BridgeClient::connect_uds(&sock_path, token).await?;
    for sid in 1..=(MAX_STREAMS_PER_CONN as u32) {
        first_client
            .send_frame(&BridgeFrame {
                kind: FrameKind::StreamOpen,
                flags: FLAG_FIN,
                stream_id: sid,
                seq: 0,
                priority: FramePriority::Interactive,
                payload: Bytes::from_static(b"{}"),
            })
            .await?;
    }
    while opened_count.load(Ordering::SeqCst) < MAX_STREAMS_PER_CONN {
        tokio::time::timeout(Duration::from_secs(3), opened_notify.notified()).await?;
    }

    let overflow_sid = (MAX_STREAMS_PER_CONN as u32) + 1;
    first_client
        .send_frame(&BridgeFrame {
            kind: FrameKind::StreamOpen,
            flags: FLAG_FIN,
            stream_id: overflow_sid,
            seq: 0,
            priority: FramePriority::Interactive,
            payload: Bytes::from_static(b"{}"),
        })
        .await?;
    let per_conn_err =
        tokio::time::timeout(Duration::from_secs(3), first_client.recv_frame()).await??;
    assert_eq!(per_conn_err.kind, FrameKind::StreamError);
    assert_eq!(per_conn_err.stream_id, overflow_sid);
    assert!(String::from_utf8_lossy(&per_conn_err.payload).contains("per-connection"));
    clients.push(first_client);

    let full_conns = MAX_TOTAL_STREAMS / MAX_STREAMS_PER_CONN;
    for _ in 1..full_conns {
        let mut client = BridgeClient::connect_uds(&sock_path, token).await?;
        for sid in 1..=(MAX_STREAMS_PER_CONN as u32) {
            client
                .send_frame(&BridgeFrame {
                    kind: FrameKind::StreamOpen,
                    flags: FLAG_FIN,
                    stream_id: sid,
                    seq: 0,
                    priority: FramePriority::Interactive,
                    payload: Bytes::from_static(b"{}"),
                })
                .await?;
        }
        clients.push(client);
    }
    while opened_count.load(Ordering::SeqCst) < MAX_TOTAL_STREAMS {
        tokio::time::timeout(Duration::from_secs(5), opened_notify.notified()).await?;
    }

    let mut extra_client = BridgeClient::connect_uds(&sock_path, token).await?;
    extra_client
        .send_frame(&BridgeFrame {
            kind: FrameKind::StreamOpen,
            flags: FLAG_FIN,
            stream_id: 1,
            seq: 0,
            priority: FramePriority::Interactive,
            payload: Bytes::from_static(b"{}"),
        })
        .await?;
    let global_err =
        tokio::time::timeout(Duration::from_secs(3), extra_client.recv_frame()).await??;
    assert_eq!(global_err.kind, FrameKind::StreamError);
    assert_eq!(global_err.stream_id, 1);
    assert!(String::from_utf8_lossy(&global_err.payload).contains("total stream limit"));

    drop(extra_client);
    drop(clients);
    handle.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(2), ext_task).await;
    Ok(())
}

#[tokio::test]
async fn stalled_uds_client_evicted_with_cancel_stream_without_blocking_healthy_client()
-> Result<(), Box<dyn std::error::Error>> {
    let unique = format!(
        "ctf-net-bridge-hol-{}-{}.sock",
        std::process::id(),
        rand::random::<u32>()
    );
    let sock_path = std::env::temp_dir().join(unique);
    let token = "hol-bridge-token";
    let handle = BridgeDaemon::start(BridgeDaemonConfig {
        uds_path: sock_path.clone(),
        ws_bind_addr: "127.0.0.1:0".parse()?,
        token: token.to_string(),
    })
    .await?;

    let ws_url = format!("ws://{}/ws", handle.ws_addr());
    let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url).await?;
    let hs_bytes = serde_json::to_vec(&HandshakePayload {
        token: token.to_string(),
        client: "extension".to_string(),
    })?;
    ws.send(Message::Binary(encode_frame(&BridgeFrame::control(
        FrameKind::Handshake,
        0,
        hs_bytes,
    ))?))
    .await?;
    let _ = ws.next().await;

    let mut stalled_client = BridgeClient::connect_uds(&sock_path, token).await?;
    stalled_client
        .send_frame(&BridgeFrame {
            kind: FrameKind::StreamOpen,
            flags: FLAG_FIN,
            stream_id: 1,
            seq: 0,
            priority: FramePriority::Interactive,
            payload: Bytes::from_static(b"{}"),
        })
        .await?;

    let first_open = tokio::time::timeout(Duration::from_secs(3), ws.next())
        .await?
        .ok_or("missing stalled StreamOpen")??;
    let Message::Binary(open_raw) = first_open else {
        return Err("expected binary StreamOpen".into());
    };
    let (open_frame, _) = decode_frame(&open_raw)?;
    assert_eq!(open_frame.kind, FrameKind::StreamOpen);
    let stalled_dsid = open_frame.stream_id;

    let (mut ws_sink, mut ws_source) = ws.split();
    let (sink_tx, mut sink_rx) = mpsc::channel::<Bytes>(256);
    let ws_writer = tokio::spawn(async move {
        while let Some(raw) = sink_rx.recv().await {
            if ws_sink.send(Message::Binary(raw)).await.is_err() {
                break;
            }
        }
    });

    let responder_tx = sink_tx.clone();
    let ext_rx_task = tokio::spawn(async move {
        let mut got_cancel = false;
        let mut served_healthy = false;
        while !(got_cancel && served_healthy) {
            let Some(Ok(Message::Binary(raw))) = ws_source.next().await else {
                break;
            };
            if let Ok((frame, _)) = decode_frame(&raw) {
                if frame.kind == FrameKind::CancelStream && frame.stream_id == stalled_dsid {
                    got_cancel = true;
                } else if frame.kind == FrameKind::StreamOpen {
                    let healthy_dsid = frame.stream_id;
                    if let Ok(hdr_bytes) = serde_json::to_vec(&BridgeResponseHeaders {
                        status: 200,
                        headers: Vec::new(),
                    }) {
                        if let Ok(raw_hdr) = encode_frame(&BridgeFrame {
                            kind: FrameKind::StreamHeaders,
                            flags: 0,
                            stream_id: healthy_dsid,
                            seq: 0,
                            priority: FramePriority::Interactive,
                            payload: Bytes::from(hdr_bytes),
                        }) {
                            let _ = responder_tx.send(raw_hdr).await;
                        }
                        if let Ok(raw_data) = encode_frame(&BridgeFrame {
                            kind: FrameKind::StreamData,
                            flags: 0,
                            stream_id: healthy_dsid,
                            seq: 1,
                            priority: FramePriority::Bulk,
                            payload: Bytes::from_static(b"healthy-ok"),
                        }) {
                            let _ = responder_tx.send(raw_data).await;
                        }
                        if let Ok(raw_end) = encode_frame(&BridgeFrame {
                            kind: FrameKind::StreamEnd,
                            flags: FLAG_FIN,
                            stream_id: healthy_dsid,
                            seq: 2,
                            priority: FramePriority::Interactive,
                            payload: Bytes::new(),
                        }) {
                            let _ = responder_tx.send(raw_end).await;
                        }
                        served_healthy = true;
                    }
                }
            }
        }
        (got_cancel, served_healthy)
    });

    let chunk = Bytes::from(vec![b'Z'; 64 * 1024]);
    for seq in 0..160u32 {
        let encoded = encode_frame(&BridgeFrame {
            kind: FrameKind::StreamData,
            flags: 0,
            stream_id: stalled_dsid,
            seq,
            priority: FramePriority::Bulk,
            payload: chunk.clone(),
        })?;
        sink_tx
            .send(encoded)
            .await
            .map_err(|_| "ws writer closed early")?;
    }

    let mut healthy_client = BridgeClient::connect_uds(&sock_path, token).await?;
    let healthy_req = BridgeForwardRequest {
        method: "GET".to_string(),
        url: "https://healthy.example/ok".to_string(),
        headers: Vec::new(),
        body: None,
        timeout_ms: 4000,
    };
    let resp = healthy_client.forward_request(&healthy_req).await?;
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, Bytes::from_static(b"healthy-ok"));

    let (got_cancel, served_healthy) =
        tokio::time::timeout(Duration::from_secs(5), ext_rx_task).await??;
    assert!(got_cancel);
    assert!(served_healthy);

    drop(sink_tx);
    let _ = ws_writer.await;
    drop(stalled_client);
    drop(healthy_client);
    handle.shutdown();
    Ok(())
}

#[tokio::test]
async fn forward_request_sends_cancel_stream_on_bad_headers_and_credit_violation()
-> Result<(), Box<dyn std::error::Error>> {
    let unique = format!(
        "ctf-net-bridge-cancel-{}-{}.sock",
        std::process::id(),
        rand::random::<u32>()
    );
    let sock_path = std::env::temp_dir().join(unique);
    let token = "cancel-bridge-token";
    let handle = BridgeDaemon::start(BridgeDaemonConfig {
        uds_path: sock_path.clone(),
        ws_bind_addr: "127.0.0.1:0".parse()?,
        token: token.to_string(),
    })
    .await?;

    let ws_url = format!("ws://{}/ws", handle.ws_addr());
    let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url).await?;
    let hs_bytes = serde_json::to_vec(&HandshakePayload {
        token: token.to_string(),
        client: "extension".to_string(),
    })?;
    ws.send(Message::Binary(encode_frame(&BridgeFrame::control(
        FrameKind::Handshake,
        0,
        hs_bytes,
    ))?))
    .await?;
    let _ = ws.next().await;

    let ext_task = tokio::spawn(async move {
        let mut cancels = Vec::new();

        if let Some(Ok(Message::Binary(raw))) = ws.next().await
            && let Ok((open, _)) = decode_frame(&raw)
            && open.kind == FrameKind::StreamOpen
        {
            let dsid = open.stream_id;
            if let Ok(bad_hdr) = encode_frame(&BridgeFrame {
                kind: FrameKind::StreamHeaders,
                flags: 0,
                stream_id: dsid,
                seq: 0,
                priority: FramePriority::Interactive,
                payload: Bytes::from_static(b"{not-valid-json"),
            }) {
                let _ = ws.send(Message::Binary(bad_hdr)).await;
            }
            if let Ok(Some(Ok(Message::Binary(c_raw)))) =
                tokio::time::timeout(Duration::from_secs(3), ws.next()).await
                && let Ok((cancel_frame, _)) = decode_frame(&c_raw)
                && cancel_frame.kind == FrameKind::CancelStream
                && cancel_frame.stream_id == dsid
            {
                cancels.push(dsid);
            }
        }

        if let Some(Ok(Message::Binary(raw))) = ws.next().await
            && let Ok((open, _)) = decode_frame(&raw)
            && open.kind == FrameKind::StreamOpen
        {
            let dsid = open.stream_id;
            let hdr_bytes = serde_json::to_vec(&BridgeResponseHeaders {
                status: 200,
                headers: Vec::new(),
            })
            .unwrap_or_default();
            if let Ok(hdr) = encode_frame(&BridgeFrame {
                kind: FrameKind::StreamHeaders,
                flags: 0,
                stream_id: dsid,
                seq: 0,
                priority: FramePriority::Interactive,
                payload: Bytes::from(hdr_bytes),
            }) {
                let _ = ws.send(Message::Binary(hdr)).await;
            }
            if let Ok(d1) = encode_frame(&BridgeFrame {
                kind: FrameKind::StreamData,
                flags: 0,
                stream_id: dsid,
                seq: 1,
                priority: FramePriority::Bulk,
                payload: Bytes::from(vec![b'A'; 512 * 1024]),
            }) {
                let _ = ws.send(Message::Binary(d1)).await;
            }
            if let Ok(d2) = encode_frame(&BridgeFrame {
                kind: FrameKind::StreamData,
                flags: 0,
                stream_id: dsid,
                seq: 2,
                priority: FramePriority::Bulk,
                payload: Bytes::from(vec![b'B'; MAX_FRAME_PAYLOAD]),
            }) {
                let _ = ws.send(Message::Binary(d2)).await;
            }
            if let Ok(Some(Ok(Message::Binary(c_raw)))) =
                tokio::time::timeout(Duration::from_secs(3), ws.next()).await
                && let Ok((cancel_frame, _)) = decode_frame(&c_raw)
                && cancel_frame.kind == FrameKind::CancelStream
                && cancel_frame.stream_id == dsid
            {
                cancels.push(dsid);
            }
        }

        cancels
    });

    let mut client = BridgeClient::connect_uds(&sock_path, token).await?;
    let req = BridgeForwardRequest {
        method: "GET".to_string(),
        url: "https://ctf.example/test".to_string(),
        headers: Vec::new(),
        body: None,
        timeout_ms: 3000,
    };
    let bad_hdr_res = client.forward_request(&req).await;
    assert!(bad_hdr_res.is_err());

    let credit_err_res = client.forward_request(&req).await;
    assert!(matches!(
        credit_err_res,
        Err(CtfError::Network { ref message, .. }) if message.contains("flow-control")
    ));

    let cancels = tokio::time::timeout(Duration::from_secs(5), ext_task).await??;
    assert_eq!(cancels.len(), 2);

    handle.shutdown();
    Ok(())
}

#[tokio::test]
async fn shutdown_cancels_active_uds_and_ws_connections_promptly()
-> Result<(), Box<dyn std::error::Error>> {
    let unique = format!(
        "ctf-net-bridge-cancel-shutdown-{}-{}.sock",
        std::process::id(),
        rand::random::<u32>()
    );
    let sock_path = std::env::temp_dir().join(unique);
    let token = "shutdown-bridge-token";
    let handle = BridgeDaemon::start(BridgeDaemonConfig {
        uds_path: sock_path.clone(),
        ws_bind_addr: "127.0.0.1:0".parse()?,
        token: token.to_string(),
    })
    .await?;

    let ws_url = format!("ws://{}/ws", handle.ws_addr());
    let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url).await?;
    let hs_bytes = serde_json::to_vec(&HandshakePayload {
        token: token.to_string(),
        client: "extension".to_string(),
    })?;
    ws.send(Message::Binary(encode_frame(&BridgeFrame::control(
        FrameKind::Handshake,
        0,
        hs_bytes,
    ))?))
    .await?;
    let _ = ws.next().await;

    let mut client = BridgeClient::connect_uds(&sock_path, token).await?;
    assert!(client.extension_connected());

    handle.shutdown();

    let uds_closed = tokio::time::timeout(Duration::from_secs(2), client.recv_frame()).await?;
    assert!(uds_closed.is_err());

    let ws_closed = tokio::time::timeout(Duration::from_secs(2), ws.next()).await?;
    assert!(matches!(
        ws_closed,
        None | Some(Err(_)) | Some(Ok(Message::Close(_)))
    ));
    assert!(!sock_path.exists());
    Ok(())
}

#[tokio::test]
async fn zero_copy_decode_cancel_safe_client_timeout_and_shutdown_and_wait()
-> Result<(), Box<dyn std::error::Error>> {
    let frame = BridgeFrame {
        kind: FrameKind::StreamData,
        flags: FLAG_FIN,
        stream_id: 77,
        seq: 3,
        priority: FramePriority::Bulk,
        payload: Bytes::from_static(b"zero-copy-slice-payload"),
    };
    let encoded = encode_frame(&frame)?;
    let (decoded, consumed) = decode_frame_bytes(encoded.clone())?;
    assert_eq!(consumed, encoded.len());
    assert_eq!(decoded, frame);

    let unique = format!(
        "ctf-net-bridge-shutdown-wait-{}-{}.sock",
        std::process::id(),
        rand::random::<u32>()
    );
    let sock_path = std::env::temp_dir().join(unique);
    let token = "wait-bridge-token";
    let handle = BridgeDaemon::start(BridgeDaemonConfig {
        uds_path: sock_path.clone(),
        ws_bind_addr: "127.0.0.1:0".parse()?,
        token: token.to_string(),
    })
    .await?;

    let ws_url = format!("ws://{}/ws", handle.ws_addr());
    let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url).await?;
    let hs_bytes = serde_json::to_vec(&HandshakePayload {
        token: token.to_string(),
        client: "extension".to_string(),
    })?;
    ws.send(Message::Binary(encode_frame(&BridgeFrame::control(
        FrameKind::Handshake,
        0,
        hs_bytes,
    ))?))
    .await?;
    let _ = ws.next().await;

    ws.send(Message::Ping(Bytes::from_static(b"ping-check")))
        .await?;
    let pong = tokio::time::timeout(Duration::from_secs(2), ws.next()).await?;
    assert!(matches!(
        pong,
        Some(Ok(Message::Pong(ref data))) if data.as_ref() == b"ping-check"
    ));

    let mut client = BridgeClient::connect_uds(&sock_path, token).await?;
    let slow_req = BridgeForwardRequest {
        method: "GET".to_string(),
        url: "https://ctf.example/slow".to_string(),
        headers: Vec::new(),
        body: None,
        timeout_ms: 80,
    };
    let timed_out = client.forward_request(&slow_req).await;
    assert!(timed_out.is_err());

    let pong_payload = client.ping(Bytes::from_static(b"still-aligned")).await?;
    assert_eq!(pong_payload, Bytes::from_static(b"still-aligned"));

    handle.shutdown_and_wait(Duration::from_secs(2)).await;
    assert!(!sock_path.exists());
    Ok(())
}

#[tokio::test]
async fn send_http_via_uds_returns_http_response_with_waf_classification_and_skips_loopback()
-> Result<(), Box<dyn std::error::Error>> {
    let loopback = url::Url::parse("http://127.0.0.1:18080/api/challenges")?;
    let skipped = BridgeClient::send_http_via_bridge("GET", &loopback, Vec::new(), None, 5_000)
        .await?;
    assert!(skipped.is_none());

    let unique = format!(
        "ctf-net-bridge-http-{}-{}.sock",
        std::process::id(),
        rand::random::<u32>()
    );
    let sock_path = std::env::temp_dir().join(unique);
    let token = "http-helper-bridge-token";
    let handle = BridgeDaemon::start(BridgeDaemonConfig {
        uds_path: sock_path.clone(),
        ws_bind_addr: "127.0.0.1:0".parse()?,
        token: token.to_string(),
    })
    .await?;

    let target_url = url::Url::parse("https://ctf.example.org/api/graphql/")?;
    let no_ext = BridgeClient::send_http_via_uds(
        &sock_path,
        token,
        "POST",
        &target_url,
        vec![("content-type".to_string(), "application/json".to_string())],
        Some(br#"{"id":"test"}"#.to_vec()),
        3_000,
    )
    .await?;
    assert!(no_ext.is_none());

    let ws_url = format!("ws://{}/ws", handle.ws_addr());
    let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url).await?;
    let hs_bytes = serde_json::to_vec(&HandshakePayload {
        token: token.to_string(),
        client: "extension".to_string(),
    })?;
    ws.send(Message::Binary(encode_frame(&BridgeFrame::control(
        FrameKind::Handshake,
        0,
        hs_bytes,
    ))?))
    .await?;
    let _ = ws.next().await;

    let ext_task = tokio::spawn(async move {
        for idx in 0..2u8 {
            let Some(Ok(Message::Binary(raw))) = ws.next().await else {
                break;
            };
            let Ok((frame, _)) = decode_frame(&raw) else {
                break;
            };
            let sid = frame.stream_id;
            let (status, headers, body_bytes): (u16, Vec<(String, String)>, Vec<u8>) = if idx == 0 {
                (
                    200,
                    vec![("content-type".to_string(), "application/json".to_string())],
                    br#"{"data":{"ok":true}}"#.to_vec(),
                )
            } else {
                (
                    403,
                    vec![
                        ("content-type".to_string(), "text/html".to_string()),
                        ("cf-mitigated".to_string(), "challenge".to_string()),
                    ],
                    b"<html><title>Just a moment...</title></html>".to_vec(),
                )
            };
            let hdr_payload = serde_json::to_vec(&BridgeResponseHeaders { status, headers })
                .unwrap_or_default();
            if let Ok(enc) = encode_frame(&BridgeFrame {
                kind: FrameKind::StreamHeaders,
                flags: 0,
                stream_id: sid,
                seq: 0,
                priority: FramePriority::Interactive,
                payload: Bytes::from(hdr_payload),
            }) {
                let _ = ws.send(Message::Binary(enc)).await;
            }
            if let Ok(enc) = encode_frame(&BridgeFrame {
                kind: FrameKind::StreamData,
                flags: 0,
                stream_id: sid,
                seq: 1,
                priority: FramePriority::Interactive,
                payload: Bytes::from(body_bytes),
            }) {
                let _ = ws.send(Message::Binary(enc)).await;
            }
            if let Ok(enc) = encode_frame(&BridgeFrame {
                kind: FrameKind::StreamEnd,
                flags: FLAG_FIN,
                stream_id: sid,
                seq: 2,
                priority: FramePriority::Interactive,
                payload: Bytes::new(),
            }) {
                let _ = ws.send(Message::Binary(enc)).await;
            }
        }
    });

    let ok_resp = BridgeClient::send_http_via_uds(
        &sock_path,
        token,
        "POST",
        &target_url,
        vec![("content-type".to_string(), "application/json".to_string())],
        Some(br#"{"id":"test"}"#.to_vec()),
        3_000,
    )
    .await?;
    let ok_resp = ok_resp.ok_or_else(|| CtfError::internal("expected bridged 200 response"))?;
    assert_eq!(ok_resp.status, 200);
    assert!(!ok_resp.waf.is_blocking());
    assert_eq!(ok_resp.text_lossy(), r#"{"data":{"ok":true}}"#);

    let waf_resp = BridgeClient::send_http_via_uds(
        &sock_path,
        token,
        "GET",
        &target_url,
        Vec::new(),
        None,
        3_000,
    )
    .await?;
    let waf_resp = waf_resp.ok_or_else(|| CtfError::internal("expected bridged 403 WAF response"))?;
    assert_eq!(waf_resp.status, 403);
    assert!(waf_resp.waf.is_blocking());

    let _ = ext_task.await;
    handle.shutdown_and_wait(Duration::from_secs(2)).await;
    assert!(!sock_path.exists());
    Ok(())
}

#[test]
fn bridge_target_guard_blocks_ipv6_imds_private_ips_and_foreign_origins()
-> Result<(), Box<dyn std::error::Error>> {
    use super::client::is_bridge_url_statically_allowed;
    use crate::client::{ClientConfig, CtfHttpClient};

    let blocked_urls = [
        "http://127.0.0.1:8080/api",
        "http://[::1]:8080/api",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://[fe80::1]/",
        "http://100.100.100.200/latest/meta-data/",
        "http://168.63.129.16/metadata/instance",
        "http://192.0.0.192/opc/v2/instance/",
        "http://100.64.0.1/status",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://localhost/admin",
        "http://foo.local/api",
    ];
    for raw in blocked_urls {
        let u = url::Url::parse(raw)?;
        assert!(
            !is_bridge_url_statically_allowed(None, &u),
            "expected bridge SSRF guard to block {raw}"
        );
    }

    let ctf_base = url::Url::parse("https://ctf.bi0s.in/")?;
    let http_client = CtfHttpClient::new(ClientConfig {
        base_url: Some(ctf_base.clone()),
        ..ClientConfig::default()
    })?;
    assert!(is_bridge_url_statically_allowed(
        Some(&http_client),
        &url::Url::parse("https://ctf.bi0s.in/api/graphql/")?
    ));
    assert!(is_bridge_url_statically_allowed(
        Some(&http_client),
        &url::Url::parse("https://api.bi0s.in/v1/challenges")?
    ));
    assert!(!is_bridge_url_statically_allowed(
        Some(&http_client),
        &url::Url::parse("http://ctf.bi0s.in/api/graphql/")?
    ));
    assert!(!is_bridge_url_statically_allowed(
        Some(&http_client),
        &url::Url::parse("https://github.com/settings/tokens")?
    ));
    Ok(())
}
