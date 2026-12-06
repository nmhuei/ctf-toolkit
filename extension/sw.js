import {
  FLAG_FIN,
  FrameKind,
  FramePriority,
  INITIAL_CREDIT_WINDOW,
  decodeFrame,
  encodeFrame,
  jsonDecode,
  jsonEncode,
  utf8Encode,
} from './protocol.js';

const CHUNK_BYTES = 64 * 1024;
const HEARTBEAT_MS = 15000;
const RECONNECT_MS = 3000;
const KEEPALIVE_ALARM = 'ctf-bridge-keepalive';

const FORBIDDEN = new Set([
  'host', 'origin', 'referer', 'content-length', 'connection', 'keep-alive',
  'proxy-connection', 'transfer-encoding', 'upgrade', 'cookie', 'user-agent',
  'accept-encoding', 'te', 'trailer',
]);

let ws = null;
let connected = false;
let port = 18765;
let token = '';
let initialWindow = INITIAL_CREDIT_WINDOW;
let reconnectTimer = null;
let heartbeatTimer = null;
const streams = new Map();

function setBadge(state) {
  if (state === 'ON') {
    chrome.action.setBadgeText({ text: 'ON' });
    chrome.action.setBadgeBackgroundColor({ color: '#22c55e' });
  } else {
    chrome.action.setBadgeText({ text: '' });
  }
}

function sendFrame(opts) {
  if (!ws || ws.readyState !== WebSocket.OPEN) return false;
  ws.send(encodeFrame(opts));
  return true;
}

async function loadLocalConfig() {
  try {
    const resp = await fetch(chrome.runtime.getURL('local_bridge.json'), { cache: 'no-store' });
    if (!resp.ok) return false;
    const cfg = await resp.json();
    if (typeof cfg.token === 'string' && cfg.token.trim()) token = cfg.token.trim();
    const p = Number(cfg.port);
    if (Number.isInteger(p) && p >= 1 && p <= 65535) port = p;
    return Boolean(token);
  } catch {
    return false;
  }
}

function cleanup() {
  if (heartbeatTimer) {
    clearInterval(heartbeatTimer);
    heartbeatTimer = null;
  }
  for (const [, ctx] of streams) {
    ctx.aborted = true;
    ctx.controller.abort();
    if (ctx.wake) ctx.wake();
  }
  streams.clear();
  if (ws) {
    ws.onopen = ws.onmessage = ws.onclose = ws.onerror = null;
    try { ws.close(); } catch {}
    ws = null;
  }
  connected = false;
  setBadge('OFF');
}

function scheduleReconnect() {
  if (reconnectTimer) return;
  reconnectTimer = setTimeout(async () => {
    reconnectTimer = null;
    await connect();
  }, RECONNECT_MS);
}

async function connect() {
  if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) return;
  if (!(await loadLocalConfig())) {
    scheduleReconnect();
    return;
  }
  try {
    ws = new WebSocket(`ws://127.0.0.1:${port}/ws`);
    ws.binaryType = 'arraybuffer';
  } catch {
    scheduleReconnect();
    return;
  }

  ws.onopen = () => {
    sendFrame({
      kind: FrameKind.Handshake,
      priority: FramePriority.Control,
      payload: jsonEncode({ token, client: 'chrome-ext-v4' }),
    });
  };

  ws.onmessage = (ev) => {
    if (!(ev.data instanceof ArrayBuffer)) return;
    let frame;
    try {
      frame = decodeFrame(ev.data);
    } catch {
      return;
    }
    if (frame.kind === FrameKind.HandshakeAck) {
      try {
        const ack = jsonDecode(frame.payload);
        if (typeof ack.initial_window === 'number' && ack.initial_window > 0) {
          initialWindow = ack.initial_window;
        }
      } catch {}
      connected = true;
      setBadge('ON');
      if (heartbeatTimer) clearInterval(heartbeatTimer);
      heartbeatTimer = setInterval(() => {
        if (connected) {
          sendFrame({ kind: FrameKind.Ping, payload: utf8Encode('hb') });
        }
      }, HEARTBEAT_MS);
    } else if (frame.kind === FrameKind.Ping) {
      sendFrame({ kind: FrameKind.Pong, payload: frame.payload });
    } else if (frame.kind === FrameKind.WindowUpdate && frame.payload.byteLength >= 4) {
      const inc = new DataView(
        frame.payload.buffer,
        frame.payload.byteOffset,
        frame.payload.byteLength
      ).getUint32(0, false);
      const ctx = streams.get(frame.streamId);
      if (ctx) {
        ctx.window += inc;
        if (ctx.wake) {
          const w = ctx.wake;
          ctx.wake = null;
          w();
        }
      }
    } else if (frame.kind === FrameKind.CancelStream) {
      const ctx = streams.get(frame.streamId);
      if (ctx) {
        ctx.aborted = true;
        ctx.controller.abort();
        if (ctx.wake) ctx.wake();
        streams.delete(frame.streamId);
      }
    } else if (frame.kind === FrameKind.StreamOpen) {
      handleStreamOpen(frame.streamId, frame.payload);
    } else if (frame.kind === FrameKind.GoAway || frame.kind === FrameKind.Error) {
      cleanup();
      scheduleReconnect();
    }
  };

  ws.onclose = () => {
    cleanup();
    scheduleReconnect();
  };

  ws.onerror = () => {
    connected = false;
  };
}

async function waitWindow(ctx, need) {
  while (!ctx.aborted && ctx.window < need) {
    await new Promise((r) => { ctx.wake = r; });
  }
}

async function sendBytesChunked(streamId, ctx, bytes) {
  let seq = 0;
  for (let off = 0; off < bytes.byteLength && !ctx.aborted; off += CHUNK_BYTES) {
    const slice = bytes.subarray(off, Math.min(off + CHUNK_BYTES, bytes.byteLength));
    await waitWindow(ctx, slice.byteLength);
    if (ctx.aborted) return seq;
    ctx.window -= slice.byteLength;
    sendFrame({
      kind: FrameKind.StreamData,
      streamId,
      seq,
      priority: FramePriority.Interactive,
      payload: slice,
    });
    seq += 1;
  }
  return seq;
}

async function fetchInMatchingTab(urlStr, method, safeHeaders, bodyArray) {
  let origin;
  try {
    origin = new URL(urlStr).origin;
  } catch {
    return { result: null, note: 'bad-url' };
  }
  let tabs = [];
  try {
    tabs = await chrome.tabs.query({ url: `${origin}/*` });
  } catch (e) {
    return { result: null, note: `query-err:${e}` };
  }
  if (!tabs.length) return { result: null, note: 'no-tab' };
  const tab = tabs.find((t) => t.active && t.status === 'complete')
    || tabs.find((t) => t.status === 'complete')
    || tabs[0];
  if (!tab || typeof tab.id !== 'number') return { result: null, note: 'no-tab-id' };

  try {
    const out = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      world: 'MAIN',
      args: [urlStr, method, safeHeaders, bodyArray || null],
      func: async (u, m, hdrPairs, bodyBytes) => {
        const hdrs = new Headers();
        for (const [k, v] of hdrPairs) {
          try { hdrs.append(k, v); } catch {}
        }
        const opts = { method: m, headers: hdrs, credentials: 'include', redirect: 'follow' };
        if (bodyBytes && m !== 'GET' && m !== 'HEAD') opts.body = new Uint8Array(bodyBytes);
        const resp = await fetch(u, opts);
        const rh = [];
        resp.headers.forEach((v, k) => rh.push([k, v]));
        const bytes = new Uint8Array(await resp.arrayBuffer());
        let bin = '';
        for (let i = 0; i < bytes.byteLength; i += 8192) {
          bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 8192));
        }
        return { status: resp.status, headers: rh, bodyBase64: btoa(bin) };
      },
    });
    const res = out && out[0] ? out[0].result : null;
    if (!res || typeof res.status !== 'number') return { result: null, note: 'empty-script-res' };
    const raw = atob(res.bodyBase64 || '');
    const bytes = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
    return {
      result: {
        status: res.status,
        headers: [...res.headers, ['x-ctf-bridge-via', `tab-main:${tab.id}`]],
        bytes,
      },
      note: 'ok',
    };
  } catch (e) {
    return { result: null, note: `exec-err:${e}` };
  }
}

async function handleStreamOpen(streamId, payload) {
  let req;
  try {
    req = jsonDecode(payload);
  } catch (e) {
    sendFrame({ kind: FrameKind.StreamError, streamId, payload: utf8Encode(String(e)) });
    return;
  }

  let parsed;
  try {
    parsed = new URL(req.url);
  } catch {
    sendFrame({ kind: FrameKind.StreamError, streamId, payload: utf8Encode('invalid URL') });
    return;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    sendFrame({ kind: FrameKind.StreamError, streamId, payload: utf8Encode('disallowed scheme') });
    return;
  }

  const controller = new AbortController();
  const timeoutMs = Math.max(5000, Math.min(Number(req.timeout_ms) || 30000, 120000));
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const ctx = { controller, window: initialWindow, aborted: false, wake: null };
  streams.set(streamId, ctx);

  const method = String(req.method || 'GET').toUpperCase();
  const safeHeaders = [];
  const hdrs = new Headers();
  if (Array.isArray(req.headers)) {
    for (const pair of req.headers) {
      if (!Array.isArray(pair) || pair.length < 2) continue;
      const k = String(pair[0] || '').trim();
      const low = k.toLowerCase();
      if (!low || FORBIDDEN.has(low) || low.startsWith('sec-') || low.startsWith('proxy-')) continue;
      const v = String(pair[1] || '');
      safeHeaders.push([k, v]);
      try { hdrs.append(k, v); } catch {}
    }
  }

  try {
    const tabAttempt = await fetchInMatchingTab(req.url, method, safeHeaders, req.body || null);
    if (ctx.aborted) return;

    if (tabAttempt.result) {
      const r = tabAttempt.result;
      sendFrame({
        kind: FrameKind.StreamHeaders,
        streamId,
        priority: FramePriority.Interactive,
        payload: jsonEncode({ status: r.status, headers: r.headers }),
      });
      const seq = await sendBytesChunked(streamId, ctx, r.bytes);
      if (!ctx.aborted) {
        sendFrame({ kind: FrameKind.StreamEnd, flags: FLAG_FIN, streamId, seq, priority: FramePriority.Interactive });
      }
      return;
    }

    const opts = { method, headers: hdrs, credentials: 'include', redirect: 'follow', signal: controller.signal };
    if (req.body && method !== 'GET' && method !== 'HEAD') opts.body = new Uint8Array(req.body);
    const resp = await fetch(req.url, opts);
    if (ctx.aborted) return;

    const rh = [];
    resp.headers.forEach((v, k) => rh.push([k, v]));
    rh.push(['x-ctf-bridge-via', `sw:${tabAttempt.note}`]);

    sendFrame({
      kind: FrameKind.StreamHeaders,
      streamId,
      priority: FramePriority.Interactive,
      payload: jsonEncode({ status: resp.status, headers: rh }),
    });

    let seq = 0;
    if (resp.body && typeof resp.body.getReader === 'function') {
      const reader = resp.body.getReader();
      while (!ctx.aborted) {
        const { value, done } = await reader.read();
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        for (let off = 0; off < value.byteLength && !ctx.aborted; off += CHUNK_BYTES) {
          const slice = value.subarray(off, Math.min(off + CHUNK_BYTES, value.byteLength));
          await waitWindow(ctx, slice.byteLength);
          if (ctx.aborted) break;
          ctx.window -= slice.byteLength;
          sendFrame({
            kind: FrameKind.StreamData,
            streamId,
            seq,
            priority: FramePriority.Interactive,
            payload: slice,
          });
          seq += 1;
        }
      }
    } else {
      seq = await sendBytesChunked(streamId, ctx, new Uint8Array(await resp.arrayBuffer()));
    }

    if (!ctx.aborted) {
      sendFrame({ kind: FrameKind.StreamEnd, flags: FLAG_FIN, streamId, seq, priority: FramePriority.Interactive });
    }
  } catch (e) {
    if (!ctx.aborted) {
      sendFrame({ kind: FrameKind.StreamError, streamId, payload: utf8Encode(String(e)) });
    }
  } finally {
    clearTimeout(timer);
    streams.delete(streamId);
  }
}

chrome.action.onClicked.addListener(() => chrome.runtime.reload());

chrome.alarms.create(KEEPALIVE_ALARM, { periodInMinutes: 0.4 });
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === KEEPALIVE_ALARM && !connected) connect();
});

connect();
