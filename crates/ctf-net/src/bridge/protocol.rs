use super::{BRIDGE_PROTOCOL_VERSION, FRAME_HEADER_LEN, FRAME_MAGIC, MAX_FRAME_PAYLOAD};
use bytes::{BufMut, Bytes, BytesMut};
use ctf_core::error::{CtfError, CtfResult};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FrameKind {
    Handshake = 0x01,
    HandshakeAck = 0x02,
    Ping = 0x03,
    Pong = 0x04,
    WindowUpdate = 0x05,
    CancelStream = 0x06,
    CookieSync = 0x07,
    GoAway = 0x08,
    Error = 0x0f,
    StreamOpen = 0x20,
    StreamHeaders = 0x21,
    StreamData = 0x22,
    StreamEnd = 0x23,
    StreamError = 0x24,
}

impl FrameKind {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0x01 => Some(Self::Handshake),
            0x02 => Some(Self::HandshakeAck),
            0x03 => Some(Self::Ping),
            0x04 => Some(Self::Pong),
            0x05 => Some(Self::WindowUpdate),
            0x06 => Some(Self::CancelStream),
            0x07 => Some(Self::CookieSync),
            0x08 => Some(Self::GoAway),
            0x0f => Some(Self::Error),
            0x20 => Some(Self::StreamOpen),
            0x21 => Some(Self::StreamHeaders),
            0x22 => Some(Self::StreamData),
            0x23 => Some(Self::StreamEnd),
            0x24 => Some(Self::StreamError),
            _ => None,
        }
    }

    pub const fn is_control(self) -> bool {
        (self as u8) < 0x20
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum FramePriority {
    Control = 0,
    Interactive = 1,
    Bulk = 2,
}

impl FramePriority {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Control),
            1 => Some(Self::Interactive),
            2 => Some(Self::Bulk),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub kind: FrameKind,
    pub flags: u8,
    pub stream_id: u32,
    pub seq: u32,
    pub payload_len: u32,
    pub priority: FramePriority,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeFrame {
    pub kind: FrameKind,
    pub flags: u8,
    pub stream_id: u32,
    pub seq: u32,
    pub priority: FramePriority,
    pub payload: Bytes,
}

impl BridgeFrame {
    pub fn control(kind: FrameKind, stream_id: u32, payload: impl Into<Bytes>) -> Self {
        Self {
            kind,
            flags: 0,
            stream_id,
            seq: 0,
            priority: FramePriority::Control,
            payload: payload.into(),
        }
    }

    pub fn window_update(stream_id: u32, increment: u32) -> Self {
        Self::control(
            FrameKind::WindowUpdate,
            stream_id,
            Bytes::copy_from_slice(&increment.to_be_bytes()),
        )
    }
}

pub fn encode_frame(frame: &BridgeFrame) -> CtfResult<Bytes> {
    if frame.payload.len() > MAX_FRAME_PAYLOAD {
        return Err(CtfError::validation(
            "bridge_frame",
            format!(
                "frame payload {} exceeds max {}",
                frame.payload.len(),
                MAX_FRAME_PAYLOAD
            ),
        ));
    }
    let payload_len = u32::try_from(frame.payload.len())
        .map_err(|_| CtfError::validation("bridge_frame", "frame payload length overflow"))?;

    let mut buf = BytesMut::with_capacity(FRAME_HEADER_LEN + frame.payload.len());
    buf.put_slice(&FRAME_MAGIC);
    buf.put_u8(BRIDGE_PROTOCOL_VERSION);
    buf.put_u8(frame.kind as u8);
    buf.put_u8(frame.flags);
    buf.put_u32(frame.stream_id);
    buf.put_u32(frame.seq);
    buf.put_u32(payload_len);
    buf.put_u8(frame.priority as u8);
    buf.put_u8(0);
    buf.put_slice(&frame.payload);
    Ok(buf.freeze())
}

pub fn decode_header(hdr: &[u8; FRAME_HEADER_LEN]) -> CtfResult<FrameHeader> {
    let [
        m0,
        m1,
        m2,
        m3,
        version,
        kind_raw,
        flags,
        s0,
        s1,
        s2,
        s3,
        q0,
        q1,
        q2,
        q3,
        l0,
        l1,
        l2,
        l3,
        prio_raw,
        _reserved,
    ] = *hdr;

    if [m0, m1, m2, m3] != FRAME_MAGIC {
        return Err(CtfError::validation(
            "bridge_frame",
            "invalid bridge frame magic",
        ));
    }
    if version != BRIDGE_PROTOCOL_VERSION {
        return Err(CtfError::validation(
            "bridge_frame",
            format!("unsupported bridge protocol version {version}"),
        ));
    }
    let kind = FrameKind::from_u8(kind_raw).ok_or_else(|| {
        CtfError::validation(
            "bridge_frame",
            format!("unknown bridge frame kind 0x{kind_raw:02x}"),
        )
    })?;
    let stream_id = u32::from_be_bytes([s0, s1, s2, s3]);
    let seq = u32::from_be_bytes([q0, q1, q2, q3]);
    let payload_len = u32::from_be_bytes([l0, l1, l2, l3]);
    if (payload_len as usize) > MAX_FRAME_PAYLOAD {
        return Err(CtfError::validation(
            "bridge_frame",
            format!("bridge frame payload {payload_len} exceeds cap {MAX_FRAME_PAYLOAD}"),
        ));
    }
    let priority = FramePriority::from_u8(prio_raw).ok_or_else(|| {
        CtfError::validation(
            "bridge_frame",
            format!("invalid bridge frame priority {prio_raw}"),
        )
    })?;

    Ok(FrameHeader {
        kind,
        flags,
        stream_id,
        seq,
        payload_len,
        priority,
    })
}

pub fn decode_frame(buf: &[u8]) -> CtfResult<(BridgeFrame, usize)> {
    let hdr_slice = buf.get(..FRAME_HEADER_LEN).ok_or_else(|| {
        CtfError::validation(
            "bridge_frame",
            format!(
                "truncated bridge header: need {FRAME_HEADER_LEN} bytes, got {}",
                buf.len()
            ),
        )
    })?;
    let hdr_arr: [u8; FRAME_HEADER_LEN] = hdr_slice.try_into().map_err(|_| {
        CtfError::validation("bridge_frame", "bridge header slice conversion failed")
    })?;
    let header = decode_header(&hdr_arr)?;
    let total_len = FRAME_HEADER_LEN
        .checked_add(header.payload_len as usize)
        .ok_or_else(|| CtfError::validation("bridge_frame", "frame size overflow"))?;
    let payload_slice = buf.get(FRAME_HEADER_LEN..total_len).ok_or_else(|| {
        CtfError::validation(
            "bridge_frame",
            format!(
                "truncated bridge payload: need {total_len} bytes, got {}",
                buf.len()
            ),
        )
    })?;

    Ok((
        BridgeFrame {
            kind: header.kind,
            flags: header.flags,
            stream_id: header.stream_id,
            seq: header.seq,
            priority: header.priority,
            payload: Bytes::copy_from_slice(payload_slice),
        },
        total_len,
    ))
}

pub fn decode_frame_bytes(buf: Bytes) -> CtfResult<(BridgeFrame, usize)> {
    let hdr_slice = buf.get(..FRAME_HEADER_LEN).ok_or_else(|| {
        CtfError::validation(
            "bridge_frame",
            format!(
                "truncated bridge header: need {FRAME_HEADER_LEN} bytes, got {}",
                buf.len()
            ),
        )
    })?;
    let hdr_arr: [u8; FRAME_HEADER_LEN] = hdr_slice.try_into().map_err(|_| {
        CtfError::validation("bridge_frame", "bridge header slice conversion failed")
    })?;
    let header = decode_header(&hdr_arr)?;
    let total_len = FRAME_HEADER_LEN
        .checked_add(header.payload_len as usize)
        .ok_or_else(|| CtfError::validation("bridge_frame", "frame size overflow"))?;
    if buf.len() < total_len {
        return Err(CtfError::validation(
            "bridge_frame",
            format!(
                "truncated bridge payload: need {total_len} bytes, got {}",
                buf.len()
            ),
        ));
    }

    Ok((
        BridgeFrame {
            kind: header.kind,
            flags: header.flags,
            stream_id: header.stream_id,
            seq: header.seq,
            priority: header.priority,
            payload: buf.slice(FRAME_HEADER_LEN..total_len),
        },
        total_len,
    ))
}

pub fn verify_bridge_token(expected: &str, provided: &str) -> bool {
    if expected.is_empty() || provided.is_empty() {
        return false;
    }
    bool::from(expected.as_bytes().ct_eq(provided.as_bytes()))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakePayload {
    pub token: String,
    pub client: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakeAckPayload {
    pub protocol_version: u8,
    pub extension_connected: bool,
    pub initial_window: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeForwardRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeResponseHeaders {
    pub status: u16,
    pub headers: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
pub struct BridgeForwardResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Bytes,
}

pub(super) async fn read_frame_async<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> CtfResult<BridgeFrame> {
    read_frame_async_with_limit(reader, MAX_FRAME_PAYLOAD).await
}

pub(super) async fn read_frame_async_with_limit<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_payload: usize,
) -> CtfResult<BridgeFrame> {
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    reader
        .read_exact(&mut hdr)
        .await
        .map_err(|e| CtfError::io("reading bridge frame header", e))?;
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
    let mut payload = vec![0u8; header.payload_len as usize];
    if !payload.is_empty() {
        reader
            .read_exact(&mut payload)
            .await
            .map_err(|e| CtfError::io("reading bridge frame payload", e))?;
    }
    Ok(BridgeFrame {
        kind: header.kind,
        flags: header.flags,
        stream_id: header.stream_id,
        seq: header.seq,
        priority: header.priority,
        payload: Bytes::from(payload),
    })
}

fn encode_header_bytes(frame: &BridgeFrame) -> CtfResult<[u8; FRAME_HEADER_LEN]> {
    if frame.payload.len() > MAX_FRAME_PAYLOAD {
        return Err(CtfError::validation(
            "bridge_frame",
            format!(
                "frame payload {} exceeds max {}",
                frame.payload.len(),
                MAX_FRAME_PAYLOAD
            ),
        ));
    }
    let payload_len = u32::try_from(frame.payload.len())
        .map_err(|_| CtfError::validation("bridge_frame", "frame payload length overflow"))?;
    let [m0, m1, m2, m3] = FRAME_MAGIC;
    let [s0, s1, s2, s3] = frame.stream_id.to_be_bytes();
    let [q0, q1, q2, q3] = frame.seq.to_be_bytes();
    let [l0, l1, l2, l3] = payload_len.to_be_bytes();
    Ok([
        m0,
        m1,
        m2,
        m3,
        BRIDGE_PROTOCOL_VERSION,
        frame.kind as u8,
        frame.flags,
        s0,
        s1,
        s2,
        s3,
        q0,
        q1,
        q2,
        q3,
        l0,
        l1,
        l2,
        l3,
        frame.priority as u8,
        0,
    ])
}

pub(super) async fn write_frame_unflushed<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &BridgeFrame,
) -> CtfResult<usize> {
    let hdr = encode_header_bytes(frame)?;
    writer
        .write_all(&hdr)
        .await
        .map_err(|e| CtfError::io("writing bridge frame header", e))?;
    if !frame.payload.is_empty() {
        writer
            .write_all(&frame.payload)
            .await
            .map_err(|e| CtfError::io("writing bridge frame payload", e))?;
    }
    Ok(FRAME_HEADER_LEN.saturating_add(frame.payload.len()))
}

pub(super) async fn write_frame_async<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &BridgeFrame,
) -> CtfResult<()> {
    let _ = write_frame_unflushed(writer, frame).await?;
    writer
        .flush()
        .await
        .map_err(|e| CtfError::io("flushing bridge frame", e))?;
    Ok(())
}
