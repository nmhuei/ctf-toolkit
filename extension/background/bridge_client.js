import {
  FLAG_FIN,
  FrameKind,
  FramePriority,
  INITIAL_CREDIT_WINDOW,
  decodeFrame,
  encodeFrame,
  jsonDecode,
  jsonEncode,
  utf8Decode,
  utf8Encode,
} from './bridge_protocol.js';

const STREAM_CHUNK_BYTES = 64 * 1024;
const HEARTBEAT_INTERVAL_MS = 15000;
const RECONNECT_DELAY_MS = 3000;

const FORBIDDEN_FETCH_HEADERS = new Set([
  'host',
  'origin',
  'referer',
  'content-length',
  'connection',
  'keep-alive',
  'proxy-connection',
  'transfer-encoding',
  'upgrade',
  'cookie',
  'user-agent',
  'accept-encoding',
  'te',
  'trailer',
]);

function isForbiddenHeader(name) {
  const low = String(name || '').trim().toLowerCase();
  return !low || FORBIDDEN_FETCH_HEADERS.has(low) || low.startsWith('sec-') || low.startsWith('proxy-');
}

function normalizeAllowedHosts(raw) {
  if (!raw || typeof raw !== 'string') return [];
  return raw
    .split(/[\s,]+/)
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean);
}

function isHostAllowed(urlStr, allowedHosts) {
  let parsed;
  try {
    parsed = new URL(urlStr);
  } catch {
    return { ok: false, reason: 'invalid URL' };
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, reason: `disallowed URL scheme ${parsed.protocol}` };
  }
  if (!allowedHosts || allowedHosts.length === 0) {
    return { ok: true };
  }
  const host = parsed.hostname.toLowerCase();
  const matched = allowedHosts.some((rule) => host === rule || host.endsWith(`.${rule}`));
  if (!matched) {
    return { ok: false, reason: `host ${host} not in extension allowed hosts list` };
  }
  return { ok: true };
}

export class BridgeClient {
  constructor(port = 18765) {
    this.port = port;
    this.ws = null;
    this.connected = false;
    this.reconnectTimer = null;
    this.heartbeatTimer = null;
    this.token = '';
    this.allowedHostsRaw = '';
    this.allowedHosts = [];
    this.requestCount = 0;
    this.lastError = '';
    this.initialWindow = INITIAL_CREDIT_WINDOW;
    this.activeStreams = new Map();
  }

  async loadBundledConfig() {
    try {
      const url = chrome.runtime.getURL('local_bridge.json');
      const resp = await fetch(url, { cache: 'no-store' });
      if (!resp.ok) return false;
      const cfg = await resp.json();
      let changed = false;
      if (typeof cfg.token === 'string' && cfg.token.trim()) {
        this.token = cfg.token.trim();
        changed = true;
      }
      const p = Number(cfg.port);
      if (Number.isInteger(p) && p >= 1 && p <= 65535) {
        this.port = p;
        changed = true;
      }
      return changed;
    } catch {
      return false;
    }
  }

  async init() {
    const data = await chrome.storage.local.get([
      'bridge_token',
      'bridge_port',
      'bridge_allowed_hosts',
    ]);
    this.token = (data.bridge_token || '').trim();
    const parsedPort = Number(data.bridge_port);
    if (Number.isInteger(parsedPort) && parsedPort >= 1 && parsedPort <= 65535) {
      this.port = parsedPort;
    }
    this.allowedHostsRaw = typeof data.bridge_allowed_hosts === 'string' ? data.bridge_allowed_hosts : '';
    this.allowedHosts = normalizeAllowedHosts(this.allowedHostsRaw);
    await this.loadBundledConfig();
    this.connect();
  }

  async updateSettings({ token, port, allowedHosts }) {
    const updates = {};
    if (typeof token === 'string') {
      this.token = token.trim();
      updates.bridge_token = this.token;
    }
    const parsedPort = Number(port);
    if (Number.isInteger(parsedPort) && parsedPort >= 1 && parsedPort <= 65535) {
      this.port = parsedPort;
      updates.bridge_port = this.port;
    }
    if (typeof allowedHosts === 'string') {
      this.allowedHostsRaw = allowedHosts.trim();
      this.allowedHosts = normalizeAllowedHosts(this.allowedHostsRaw);
      updates.bridge_allowed_hosts = this.allowedHostsRaw;
    }
    await chrome.storage.local.set(updates);
    this.disconnect(false);
    this.connect();
  }

  disconnect(keepError = false) {
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    for (const [, ctx] of this.activeStreams) {
      ctx.aborted = true;
      ctx.controller.abort();
      if (ctx.wakeWindow) {
        ctx.wakeWindow();
        ctx.wakeWindow = null;
      }
    }
    this.activeStreams.clear();
    if (this.ws) {
      try {
        this.ws.onclose = null;
        this.ws.onerror = null;
        this.ws.onmessage = null;
        this.ws.onopen = null;
        this.ws.close();
      } catch {}
      this.ws = null;
    }
    this.connected = false;
    if (!keepError) {
      this.lastError = '';
    }
    this.updateBadge('OFF');
  }

  connect() {
    if (this.ws && (this.ws.readyState === WebSocket.OPEN || this.ws.readyState === WebSocket.CONNECTING)) {
      return;
    }
    if (!this.token) {
      this.connected = false;
      this.lastError = 'Missing bridge token (paste ~/.config/ctf_toolkit/bridge.token)';
      this.updateBadge('OFF');
      return;
    }

    const url = `ws://127.0.0.1:${this.port}/ws`;
    this.lastError = '';

    let ws;
    try {
      ws = new WebSocket(url);
      ws.binaryType = 'arraybuffer';
    } catch (e) {
      this.lastError = `WebSocket init failed: ${e}`;
      this.updateBadge('ERR');
      this.scheduleReconnect();
      return;
    }
    this.ws = ws;

    ws.onopen = () => {
      try {
        this.sendFrame({
          kind: FrameKind.Handshake,
          priority: FramePriority.Control,
          payload: jsonEncode({
            token: this.token,
            client: 'chrome-extension-v4',
          }),
        });
      } catch (err) {
        this.lastError = `Handshake send failed: ${err}`;
        this.updateBadge('ERR');
        ws.close();
      }
    };

    ws.onmessage = (event) => {
      if (!(event.data instanceof ArrayBuffer)) {
        return;
      }
      try {
        const frame = decodeFrame(event.data);
        this.handleFrame(frame);
      } catch (err) {
        this.lastError = `Frame decode error: ${err}`;
        console.error('[CTF Bridge v4]', this.lastError);
      }
    };

    ws.onclose = () => {
      const prevErr = this.lastError;
      this.disconnect(Boolean(prevErr));
      if (!this.lastError) {
        this.lastError = `Daemon unreachable on 127.0.0.1:${this.port}`;
      }
      this.scheduleReconnect();
    };

    ws.onerror = () => {
      this.connected = false;
      if (!this.lastError) {
        this.lastError = `Connection error on 127.0.0.1:${this.port}`;
      }
      this.updateBadge('ERR');
    };
  }

  scheduleReconnect() {
    if (this.reconnectTimer) return;
    this.reconnectTimer = setTimeout(async () => {
      this.reconnectTimer = null;
      await this.loadBundledConfig();
      this.connect();
    }, RECONNECT_DELAY_MS);
  }

  startHeartbeat() {
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
    }
    this.heartbeatTimer = setInterval(() => {
      if (this.connected && this.ws && this.ws.readyState === WebSocket.OPEN) {
        this.sendFrame({
          kind: FrameKind.Ping,
          priority: FramePriority.Control,
          payload: utf8Encode('ext-hb'),
        });
      }
    }, HEARTBEAT_INTERVAL_MS);
  }

  sendFrame(opts) {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return false;
    const raw = encodeFrame(opts);
    this.ws.send(raw);
    return true;
  }

  sendCookieSync(cookieEvent) {
    if (!this.connected) return;
    this.sendFrame({
      kind: FrameKind.CookieSync,
      priority: FramePriority.Control,
      payload: jsonEncode(cookieEvent),
    });
  }

  updateBadge(status) {
    if (status === 'OK') {
      chrome.action.setBadgeText({ text: 'ON' });
      chrome.action.setBadgeBackgroundColor({ color: '#22c55e' });
    } else if (status === 'ERR') {
      chrome.action.setBadgeText({ text: '!' });
      chrome.action.setBadgeBackgroundColor({ color: '#ef4444' });
    } else {
      chrome.action.setBadgeText({ text: '' });
    }
  }

  handleFrame(frame) {
    switch (frame.kind) {
      case FrameKind.HandshakeAck: {
        try {
          const ack = jsonDecode(frame.payload);
          if (typeof ack.initial_window === 'number' && ack.initial_window > 0) {
            this.initialWindow = ack.initial_window;
          }
        } catch {}
        this.connected = true;
        this.lastError = '';
        this.updateBadge('OK');
        this.startHeartbeat();
        break;
      }
      case FrameKind.Error: {
        const msg = utf8Decode(frame.payload) || 'bridge error';
        this.lastError = `Rejected: ${msg}`;
        this.connected = false;
        this.updateBadge('ERR');
        break;
      }
      case FrameKind.Ping: {
        this.sendFrame({
          kind: FrameKind.Pong,
          priority: FramePriority.Control,
          payload: frame.payload,
        });
        break;
      }
      case FrameKind.Pong:
        break;
      case FrameKind.WindowUpdate: {
        if (frame.payload.byteLength >= 4) {
          const view = new DataView(
            frame.payload.buffer,
            frame.payload.byteOffset,
            frame.payload.byteLength
          );
          const inc = view.getUint32(0, false);
          const ctx = this.activeStreams.get(frame.streamId);
          if (ctx) {
            ctx.window += inc;
            if (ctx.wakeWindow) {
              const wake = ctx.wakeWindow;
              ctx.wakeWindow = null;
              wake();
            }
          }
        }
        break;
      }
      case FrameKind.CancelStream: {
        const ctx = this.activeStreams.get(frame.streamId);
        if (ctx) {
          ctx.aborted = true;
          ctx.controller.abort();
          if (ctx.wakeWindow) {
            const wake = ctx.wakeWindow;
            ctx.wakeWindow = null;
            wake();
          }
          this.activeStreams.delete(frame.streamId);
        }
        break;
      }
      case FrameKind.StreamOpen: {
        this.executeStreamOpen(frame.streamId, frame.payload);
        break;
      }
      case FrameKind.GoAway: {
        this.disconnect(false);
        this.scheduleReconnect();
        break;
      }
      default:
        break;
    }
  }

  async waitForWindow(ctx, neededBytes) {
    while (!ctx.aborted && ctx.window < neededBytes) {
      await new Promise((resolve) => {
        ctx.wakeWindow = resolve;
      });
    }
  }

  async fetchViaMatchingTab(urlStr, method, safeHeaders, bodyArray) {
    if (!chrome.tabs || !chrome.scripting) return null;
    let origin;
    try {
      origin = new URL(urlStr).origin;
    } catch {
      return null;
    }
    let tabs;
    try {
      tabs = await chrome.tabs.query({ url: `${origin}/*` });
    } catch {
      return null;
    }
    if (!tabs || tabs.length === 0) return null;
    const tab = tabs.find((t) => t.active && t.status === 'complete')
      || tabs.find((t) => t.status === 'complete')
      || tabs[0];
    if (!tab || typeof tab.id !== 'number') return null;

    try {
      const results = await chrome.scripting.executeScript({
        target: { tabId: tab.id },
        world: 'MAIN',
        args: [urlStr, method, safeHeaders, bodyArray || null],
        func: async (u, m, hdrPairs, bodyBytes) => {
          const hdrs = new Headers();
          for (const [k, v] of hdrPairs) {
            try {
              hdrs.append(k, v);
            } catch {}
          }
          const opts = {
            method: m,
            headers: hdrs,
            credentials: 'include',
            redirect: 'follow',
          };
          if (bodyBytes && m !== 'GET' && m !== 'HEAD') {
            opts.body = new Uint8Array(bodyBytes);
          }
          const resp = await fetch(u, opts);
          const respHeaders = [];
          resp.headers.forEach((val, key) => {
            respHeaders.push([key, val]);
          });
          const bytes = new Uint8Array(await resp.arrayBuffer());
          let bin = '';
          const step = 8192;
          for (let i = 0; i < bytes.byteLength; i += step) {
            bin += String.fromCharCode.apply(null, bytes.subarray(i, i + step));
          }
          return {
            status: resp.status,
            headers: respHeaders,
            bodyBase64: btoa(bin),
          };
        },
      });
      const res = results && results[0] ? results[0].result : null;
      if (!res || typeof res.status !== 'number') return null;
      const rawBin = atob(res.bodyBase64 || '');
      const bytes = new Uint8Array(rawBin.length);
      for (let i = 0; i < rawBin.length; i++) {
        bytes[i] = rawBin.charCodeAt(i);
      }
      return {
        status: res.status,
        headers: [...(res.headers || []), ['x-ctf-bridge-via', `tab-main:${tab.id}`]],
        bytes,
      };
    } catch {
      return null;
    }
  }

  async executeStreamOpen(streamId, payloadBytes) {
    let req;
    try {
      req = jsonDecode(payloadBytes);
    } catch (err) {
      this.sendFrame({
        kind: FrameKind.StreamError,
        streamId,
        priority: FramePriority.Control,
        payload: utf8Encode(`invalid StreamOpen JSON: ${err}`),
      });
      return;
    }

    const check = isHostAllowed(req.url, this.allowedHosts);
    if (!check.ok) {
      this.sendFrame({
        kind: FrameKind.StreamError,
        streamId,
        priority: FramePriority.Control,
        payload: utf8Encode(check.reason),
      });
      return;
    }

    this.requestCount += 1;
    const controller = new AbortController();
    const timeoutMs = Math.max(5000, Math.min(Number(req.timeout_ms) || 30000, 120000));
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    const ctx = {
      controller,
      window: this.initialWindow,
      aborted: false,
      wakeWindow: null,
    };
    this.activeStreams.set(streamId, ctx);

    const headers = new Headers();
    const safeHeaders = [];
    if (Array.isArray(req.headers)) {
      for (const pair of req.headers) {
        if (!Array.isArray(pair) || pair.length < 2) continue;
        const k = String(pair[0] || '').trim();
        const v = String(pair[1] || '');
        if (!isForbiddenHeader(k)) {
          safeHeaders.push([k, v]);
          try {
            headers.append(k, v);
          } catch {}
        }
      }
    }

    const method = String(req.method || 'GET').toUpperCase();
    const fetchOpts = {
      method,
      headers,
      credentials: 'include',
      redirect: 'follow',
      signal: controller.signal,
    };
    if (req.body && method !== 'GET' && method !== 'HEAD') {
      fetchOpts.body = new Uint8Array(req.body);
    }

    try {
      const tabResult = await this.fetchViaMatchingTab(
        req.url,
        method,
        safeHeaders,
        req.body || null
      );
      if (ctx.aborted) return;

      if (tabResult) {
        this.sendFrame({
          kind: FrameKind.StreamHeaders,
          streamId,
          seq: 0,
          priority: FramePriority.Interactive,
          payload: jsonEncode({
            status: tabResult.status,
            headers: tabResult.headers,
          }),
        });
        let seq = 0;
        const bytes = tabResult.bytes;
        for (let off = 0; off < bytes.byteLength && !ctx.aborted; off += STREAM_CHUNK_BYTES) {
          const slice = bytes.subarray(off, Math.min(off + STREAM_CHUNK_BYTES, bytes.byteLength));
          await this.waitForWindow(ctx, slice.byteLength);
          if (ctx.aborted) break;
          ctx.window -= slice.byteLength;
          this.sendFrame({
            kind: FrameKind.StreamData,
            streamId,
            seq,
            priority: FramePriority.Interactive,
            payload: slice,
          });
          seq += 1;
        }
        if (!ctx.aborted) {
          this.sendFrame({
            kind: FrameKind.StreamEnd,
            flags: FLAG_FIN,
            streamId,
            seq,
            priority: FramePriority.Interactive,
            payload: new Uint8Array(0),
          });
        }
        return;
      }

      const response = await fetch(req.url, fetchOpts);
      if (ctx.aborted) return;

      const respHeaders = [];
      response.headers.forEach((val, key) => {
        respHeaders.push([key, val]);
      });
      respHeaders.push(['x-ctf-bridge-via', 'service-worker']);

      this.sendFrame({
        kind: FrameKind.StreamHeaders,
        streamId,
        seq: 0,
        priority: FramePriority.Interactive,
        payload: jsonEncode({
          status: response.status,
          headers: respHeaders,
        }),
      });

      let seq = 0;
      if (response.body && typeof response.body.getReader === 'function') {
        const reader = response.body.getReader();
        while (!ctx.aborted) {
          const { value, done } = await reader.read();
          if (done) break;
          if (!value || value.byteLength === 0) continue;

          for (let off = 0; off < value.byteLength && !ctx.aborted; off += STREAM_CHUNK_BYTES) {
            const slice = value.subarray(off, Math.min(off + STREAM_CHUNK_BYTES, value.byteLength));
            await this.waitForWindow(ctx, slice.byteLength);
            if (ctx.aborted) break;
            ctx.window -= slice.byteLength;
            this.sendFrame({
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
        const bytes = new Uint8Array(await response.arrayBuffer());
        for (let off = 0; off < bytes.byteLength && !ctx.aborted; off += STREAM_CHUNK_BYTES) {
          const slice = bytes.subarray(off, Math.min(off + STREAM_CHUNK_BYTES, bytes.byteLength));
          await this.waitForWindow(ctx, slice.byteLength);
          if (ctx.aborted) break;
          ctx.window -= slice.byteLength;
          this.sendFrame({
            kind: FrameKind.StreamData,
            streamId,
            seq,
            priority: FramePriority.Interactive,
            payload: slice,
          });
          seq += 1;
        }
      }

      if (!ctx.aborted) {
        this.sendFrame({
          kind: FrameKind.StreamEnd,
          flags: FLAG_FIN,
          streamId,
          seq,
          priority: FramePriority.Interactive,
          payload: new Uint8Array(0),
        });
      }
    } catch (err) {
      if (!ctx.aborted) {
        this.sendFrame({
          kind: FrameKind.StreamError,
          streamId,
          priority: FramePriority.Control,
          payload: utf8Encode(String(err)),
        });
      }
    } finally {
      clearTimeout(timer);
      this.activeStreams.delete(streamId);
    }
  }
}
