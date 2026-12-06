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

const enc = new TextEncoder();
const dec = new TextDecoder();

export const utf8Encode = (s) => enc.encode(s);
export const utf8Decode = (b) => dec.decode(b);
export const jsonEncode = (o) => enc.encode(JSON.stringify(o));
export const jsonDecode = (b) => JSON.parse(dec.decode(b));

export function encodeFrame({
  kind,
  flags = 0,
  streamId = 0,
  seq = 0,
  priority = FramePriority.Control,
  payload = new Uint8Array(0),
}) {
  const bytes = payload instanceof Uint8Array ? payload : new Uint8Array(payload);
  const out = new Uint8Array(FRAME_HEADER_LEN + bytes.byteLength);
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  out.set(FRAME_MAGIC, 0);
  view.setUint8(4, BRIDGE_PROTOCOL_VERSION);
  view.setUint8(5, kind);
  view.setUint8(6, flags);
  view.setUint32(7, streamId >>> 0, false);
  view.setUint32(11, seq >>> 0, false);
  view.setUint32(15, bytes.byteLength >>> 0, false);
  view.setUint8(19, priority);
  view.setUint8(20, 0);
  out.set(bytes, FRAME_HEADER_LEN);
  return out;
}

export function decodeFrame(buffer) {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  if (bytes.byteLength < FRAME_HEADER_LEN) {
    throw new Error('truncated bridge header');
  }
  for (let i = 0; i < 4; i++) {
    if (bytes[i] !== FRAME_MAGIC[i]) throw new Error('invalid magic');
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (view.getUint8(4) !== BRIDGE_PROTOCOL_VERSION) {
    throw new Error('unsupported protocol version');
  }
  const len = view.getUint32(15, false);
  const total = FRAME_HEADER_LEN + len;
  if (len > MAX_FRAME_PAYLOAD || bytes.byteLength < total) {
    throw new Error('invalid frame payload length');
  }
  return {
    kind: view.getUint8(5),
    flags: view.getUint8(6),
    streamId: view.getUint32(7, false),
    seq: view.getUint32(11, false),
    priority: view.getUint8(19),
    payload: bytes.subarray(FRAME_HEADER_LEN, total),
  };
}
