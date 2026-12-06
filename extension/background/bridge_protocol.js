export const FRAME_MAGIC = new Uint8Array([0x43, 0x54, 0x46, 0x42]);
export const BRIDGE_PROTOCOL_VERSION = 4;
export const FRAME_HEADER_LEN = 21;
export const MAX_FRAME_PAYLOAD = 4 * 1024 * 1024;
export const INITIAL_CREDIT_WINDOW = 4 * 1024 * 1024;
export const FLAG_FIN = 0x01;

export const FrameKind = Object.freeze({
  Handshake: 0x01,
  HandshakeAck: 0x02,
  Ping: 0x03,
  Pong: 0x04,
  WindowUpdate: 0x05,
  CancelStream: 0x06,
  CookieSync: 0x07,
  GoAway: 0x08,
  Error: 0x0f,
  StreamOpen: 0x20,
  StreamHeaders: 0x21,
  StreamData: 0x22,
  StreamEnd: 0x23,
  StreamError: 0x24,
});

export const FramePriority = Object.freeze({
  Control: 0,
  Interactive: 1,
  Bulk: 2,
});

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export function utf8Encode(str) {
  return textEncoder.encode(str);
}

export function utf8Decode(bytes) {
  return textDecoder.decode(bytes);
}

export function jsonEncode(obj) {
  return textEncoder.encode(JSON.stringify(obj));
}

export function jsonDecode(bytes) {
  return JSON.parse(textDecoder.decode(bytes));
}

export function encodeFrame({
  kind,
  flags = 0,
  streamId = 0,
  seq = 0,
  priority = FramePriority.Control,
  payload = new Uint8Array(0),
}) {
  const payloadBytes = payload instanceof Uint8Array ? payload : new Uint8Array(payload);
  if (payloadBytes.byteLength > MAX_FRAME_PAYLOAD) {
    throw new Error(`bridge frame payload ${payloadBytes.byteLength} exceeds max ${MAX_FRAME_PAYLOAD}`);
  }
  const out = new Uint8Array(FRAME_HEADER_LEN + payloadBytes.byteLength);
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  out.set(FRAME_MAGIC, 0);
  view.setUint8(4, BRIDGE_PROTOCOL_VERSION);
  view.setUint8(5, kind);
  view.setUint8(6, flags);
  view.setUint32(7, streamId >>> 0, false);
  view.setUint32(11, seq >>> 0, false);
  view.setUint32(15, payloadBytes.byteLength >>> 0, false);
  view.setUint8(19, priority);
  view.setUint8(20, 0);
  out.set(payloadBytes, FRAME_HEADER_LEN);
  return out;
}

export function decodeFrame(buffer) {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  if (bytes.byteLength < FRAME_HEADER_LEN) {
    throw new Error(`truncated bridge header: got ${bytes.byteLength}`);
  }
  for (let i = 0; i < 4; i++) {
    if (bytes[i] !== FRAME_MAGIC[i]) {
      throw new Error('invalid bridge frame magic');
    }
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const version = view.getUint8(4);
  if (version !== BRIDGE_PROTOCOL_VERSION) {
    throw new Error(`unsupported bridge protocol version ${version}`);
  }
  const kind = view.getUint8(5);
  const flags = view.getUint8(6);
  const streamId = view.getUint32(7, false);
  const seq = view.getUint32(11, false);
  const payloadLen = view.getUint32(15, false);
  const priority = view.getUint8(19);
  if (payloadLen > MAX_FRAME_PAYLOAD) {
    throw new Error(`bridge frame payload ${payloadLen} exceeds cap ${MAX_FRAME_PAYLOAD}`);
  }
  const totalLen = FRAME_HEADER_LEN + payloadLen;
  if (bytes.byteLength < totalLen) {
    throw new Error(`truncated bridge payload: need ${totalLen}, got ${bytes.byteLength}`);
  }
  return {
    kind,
    flags,
    streamId,
    seq,
    priority,
    payload: bytes.subarray(FRAME_HEADER_LEN, totalLen),
  };
}
