use super::protocol::{
    BridgeForwardRequest, BridgeForwardResponse, BridgeFrame, BridgeResponseHeaders, FrameKind,
    FramePriority, HandshakeAckPayload, HandshakePayload, decode_header, write_frame_async,
};
use super::scheduler::CreditReceiverState;
use super::{
    CLIENT_REPLY_SEND_TIMEOUT, FLAG_FIN, FRAME_HEADER_LEN, HANDSHAKE_TIMEOUT,
    MAX_BRIDGE_RESPONSE_BYTES, MAX_FRAME_PAYLOAD, MAX_HANDSHAKE_PAYLOAD, UDS_IO_BUF_BYTES,
};
use bytes::{Bytes, BytesMut};
use ctf_core::error::{CtfError, CtfResult};
use std::fmt;
use std::path::Path;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::UnixStream;

pub struct BridgeClient {
    stream: UnixStream,
    read_buf: BytesMut,
    extension_connected: bool,
    next_stream_id: u32,
}

impl fmt::Debug for BridgeClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BridgeClient")
            .field("extension_connected", &self.extension_connected)
            .field("next_stream_id", &self.next_stream_id)
            .finish()
    }
}

impl BridgeClient {
    pub async fn connect_uds(path: &Path, token: &str) -> CtfResult<Self> {
        let mut stream = UnixStream::connect(path)
            .await
            .map_err(|e| CtfError::io("connecting to bridge Unix domain socket", e))?;

        let hs_bytes = serde_json::to_vec(&HandshakePayload {
            token: token.to_string(),
            client: "cli-uds".to_string(),
        })?;
        write_frame_async(
            &mut stream,
            &BridgeFrame::control(FrameKind::Handshake, 0, hs_bytes),
        )
        .await?;

        let mut client = Self {
            stream,
            read_buf: BytesMut::with_capacity(UDS_IO_BUF_BYTES),
            extension_connected: false,
            next_stream_id: 1,
        };

        let reply = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            client.recv_frame_with_limit(MAX_HANDSHAKE_PAYLOAD),
        )
        .await
        .map_err(|_| CtfError::network("bridge UDS handshake timed out", None, true))??;
        if reply.kind == FrameKind::Error {
            let msg = String::from_utf8_lossy(&reply.payload);
            return Err(CtfError::auth(format!("bridge handshake rejected: {msg}")));
        }
        if reply.kind != FrameKind::HandshakeAck {
            return Err(CtfError::network(
                format!("unexpected bridge handshake response {:?}", reply.kind),
                None,
                false,
            ));
        }
        let ack: HandshakeAckPayload = serde_json::from_slice(&reply.payload)?;
        client.extension_connected = ack.extension_connected;
        Ok(client)
    }

    pub const fn extension_connected(&self) -> bool {
        self.extension_connected
    }

    pub async fn send_frame(&mut self, frame: &BridgeFrame) -> CtfResult<()> {
        write_frame_async(&mut self.stream, frame).await
    }

    async fn recv_frame_with_limit(&mut self, max_payload: usize) -> CtfResult<BridgeFrame> {
        loop {
            if self.read_buf.len() >= FRAME_HEADER_LEN {
                let hdr: [u8; FRAME_HEADER_LEN] = self
                    .read_buf
                    .get(..FRAME_HEADER_LEN)
                    .and_then(|s| s.try_into().ok())
                    .ok_or_else(|| {
                        CtfError::validation("bridge_frame", "bridge header slice conversion failed")
                    })?;
                let header = decode_header(&hdr)?;
                if (header.payload_len as usize) > max_payload {
                    return Err(CtfError::validation(
                        "bridge_frame",
                        format!(
                            "bridge frame payload {} exceeds allowed cap {max_payload}",
                            header.payload_len
                        ),
                    ));
                }
                let total = FRAME_HEADER_LEN
                    .checked_add(header.payload_len as usize)
                    .ok_or_else(|| CtfError::validation("bridge_frame", "frame size overflow"))?;
                if self.read_buf.len() >= total {
                    let raw = self.read_buf.split_to(total).freeze();
                    return Ok(BridgeFrame {
                        kind: header.kind,
                        flags: header.flags,
                        stream_id: header.stream_id,
                        seq: header.seq,
                        priority: header.priority,
                        payload: raw.slice(FRAME_HEADER_LEN..total),
                    });
                }
            }

            let n = self
                .stream
                .read_buf(&mut self.read_buf)
                .await
                .map_err(|e| CtfError::io("reading bridge frame", e))?;
            if n == 0 {
                return Err(CtfError::io(
                    "reading bridge frame",
                    std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "bridge peer closed",
                    ),
                ));
            }
        }
    }

    pub async fn recv_frame(&mut self) -> CtfResult<BridgeFrame> {
        self.recv_frame_with_limit(MAX_FRAME_PAYLOAD).await
    }

    pub async fn ping(&mut self, nonce: Bytes) -> CtfResult<Bytes> {
        let ping = BridgeFrame::control(FrameKind::Ping, 0, nonce);
        self.send_frame(&ping).await?;
        let pong = self.recv_frame().await?;
        if pong.kind != FrameKind::Pong {
            return Err(CtfError::network(
                format!("expected Pong, got {:?}", pong.kind),
                None,
                false,
            ));
        }
        Ok(pong.payload)
    }

    pub async fn forward_request(
        &mut self,
        req: &BridgeForwardRequest,
    ) -> CtfResult<BridgeForwardResponse> {
        let stream_id = self.next_stream_id;
        self.next_stream_id = self.next_stream_id.wrapping_add(1).max(1);

        let payload = serde_json::to_vec(req)?;
        let open = BridgeFrame {
            kind: FrameKind::StreamOpen,
            flags: FLAG_FIN,
            stream_id,
            seq: 0,
            priority: FramePriority::Interactive,
            payload: Bytes::from(payload),
        };
        self.send_frame(&open).await?;

        let timeout_ms = if req.timeout_ms == 0 {
            30_000
        } else {
            req.timeout_ms
        };
        let timeout_dur = Duration::from_millis(timeout_ms);

        let mut stream_terminated = false;
        let result = tokio::time::timeout(timeout_dur, async {
            let mut credit = CreditReceiverState::new();
            let mut resp_headers: Option<BridgeResponseHeaders> = None;
            let mut body = BytesMut::new();

            loop {
                let frame = self.recv_frame().await?;
                if frame.stream_id != stream_id {
                    continue;
                }
                match frame.kind {
                    FrameKind::StreamHeaders => {
                        let parsed: BridgeResponseHeaders =
                            serde_json::from_slice(&frame.payload)?;
                        resp_headers = Some(parsed);
                    }
                    FrameKind::StreamData => {
                        let len = u32::try_from(frame.payload.len()).unwrap_or(u32::MAX);
                        credit.on_receive(len)?;
                        if body.len().saturating_add(frame.payload.len())
                            > MAX_BRIDGE_RESPONSE_BYTES
                        {
                            return Err(CtfError::network(
                                format!(
                                    "bridge response body exceeded limit ({MAX_BRIDGE_RESPONSE_BYTES} bytes)"
                                ),
                                None,
                                false,
                            ));
                        }
                        body.extend_from_slice(&frame.payload);
                        if let Some(increment) = credit.on_consume(len) {
                            self.send_frame(&BridgeFrame::window_update(stream_id, increment))
                                .await?;
                        }
                    }
                    FrameKind::StreamEnd => {
                        stream_terminated = true;
                        let hdrs = resp_headers.ok_or_else(|| {
                            CtfError::network(
                                "bridge StreamEnd received before StreamHeaders",
                                None,
                                false,
                            )
                        })?;
                        return Ok(BridgeForwardResponse {
                            status: hdrs.status,
                            headers: hdrs.headers,
                            body: body.freeze(),
                        });
                    }
                    FrameKind::StreamError => {
                        stream_terminated = true;
                        let msg = String::from_utf8_lossy(&frame.payload);
                        return Err(CtfError::network(
                            format!("bridge stream error: {msg}"),
                            None,
                            false,
                        ));
                    }
                    _ => {}
                }
            }
        })
        .await;

        match result {
            Ok(Ok(resp)) => Ok(resp),
            Ok(Err(err)) => {
                if !stream_terminated {
                    let _ = tokio::time::timeout(
                        CLIENT_REPLY_SEND_TIMEOUT,
                        self.send_frame(&BridgeFrame::control(
                            FrameKind::CancelStream,
                            stream_id,
                            Bytes::new(),
                        )),
                    )
                    .await;
                }
                Err(err)
            }
            Err(_) => {
                let _ = tokio::time::timeout(
                    CLIENT_REPLY_SEND_TIMEOUT,
                    self.send_frame(&BridgeFrame::control(
                        FrameKind::CancelStream,
                        stream_id,
                        Bytes::new(),
                    )),
                )
                .await;
                Err(CtfError::network(
                    format!("bridge forward_request timed out after {timeout_ms}ms"),
                    None,
                    true,
                ))
            }
        }
    }
}
