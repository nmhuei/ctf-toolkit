mod client;
mod daemon;
mod protocol;
mod scheduler;
mod uds;
mod ws;

#[cfg(test)]
mod tests;

use std::time::Duration;

pub const FRAME_MAGIC: [u8; 4] = *b"CTFB";
pub const BRIDGE_PROTOCOL_VERSION: u8 = 4;
pub const FRAME_HEADER_LEN: usize = 21;
pub const MAX_FRAME_PAYLOAD: usize = 4 * 1024 * 1024;
pub const MAX_HANDSHAKE_PAYLOAD: usize = 8 * 1024;
pub const MAX_BRIDGE_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
pub const INITIAL_CREDIT_WINDOW: u32 = 4 * 1024 * 1024;
pub const CREDIT_REFILL_THRESHOLD: u32 = 1024 * 1024;
pub const FLAG_FIN: u8 = 0x01;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const CLIENT_REPLY_SEND_TIMEOUT: Duration = Duration::from_millis(250);
const FRAME_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const WRITER_SHUTDOWN_GRACE: Duration = Duration::from_millis(500);
const ACCEPT_ERR_BACKOFF: Duration = Duration::from_millis(50);
const WS_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(20);
const WS_PONG_TIMEOUT: Duration = Duration::from_secs(45);
const UDS_IO_BUF_BYTES: usize = 64 * 1024;
const WRITE_FLUSH_BATCH_BYTES: usize = 256 * 1024;
const CONN_BYTE_BUDGET_BYTES: usize = 8 * 1024 * 1024;
const CTRL_CHANNEL_CAP: usize = 64;
const DATA_CHANNEL_CAP: usize = 32;
const MAX_CONCURRENT_UDS_CONNS: usize = 64;
const MAX_CONCURRENT_WS_CONNS: usize = 16;
pub const MAX_STREAMS_PER_CONN: usize = 64;
pub const MAX_TOTAL_STREAMS: usize = 1024;

pub use client::BridgeClient;
pub use daemon::{BridgeDaemon, BridgeDaemonConfig, BridgeDaemonHandle};
pub use protocol::{
    BridgeForwardRequest, BridgeForwardResponse, BridgeFrame, BridgeResponseHeaders, FrameHeader,
    FrameKind, FramePriority, HandshakeAckPayload, HandshakePayload, decode_frame,
    decode_frame_bytes, decode_header, encode_frame, verify_bridge_token,
};
pub use scheduler::{CreditReceiverState, PriorityMuxScheduler};
