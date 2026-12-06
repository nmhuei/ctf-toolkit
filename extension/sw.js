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
import {
  DEFAULT_RELOAD_SECS,
  clampIntervalSecs,
  computeRefreshIntervalFromTtl,
  extractCookieCandidates,
  isLikelyCtfTab,
  selectPrimaryTokenCandidate,
} from './ttl.js';

const CHUNK_BYTES = 64 * 1024;
const HEARTBEAT_MS = 15000;
const RECONNECT_MS = 3000;
const KEEPALIVE_ALARM = 'ctf-bridge-keepalive';
const AUTO_RELOAD_ALARM_PREFIX = 'ctf-auto-reload:';
const AUTO_RELOAD_STORAGE_KEY = 'autoReloadOrigins';
const PAUSED_STORAGE_KEY = 'bridgePaused';
const TAB_COMPLETE_WAIT_MS = 10000;
const POST_RELOAD_SETTLE_MS = 1500;
const COOKIE_RESCAN_DEBOUNCE_MS = 2000;

const FORBIDDEN = new Set([
  'host', 'origin', 'referer', 'content-length', 'connection', 'keep-alive',
  'proxy-connection', 'transfer-encoding', 'upgrade', 'cookie', 'user-agent',
  'accept-encoding', 'te', 'trailer',
]);

let ws = null;
let connected = false;
let paused = true;
let connecting = false;
let port = 18765;
let token = '';
let initialWindow = INITIAL_CREDIT_WINDOW;
let reconnectTimer = null;
let heartbeatTimer = null;
const streams = new Map();
const autoReloadTimers = new Map();
const cookieRescanTimers = new Map();
const inFlightOrigins = new Set();
let autoReloadLock = Promise.resolve();

function withAutoReloadLock(fn) {
  const next = autoReloadLock.then(fn, fn);
  autoReloadLock = next.then(() => {}, () => {});
  return next;
}

function autoReloadAlarmName(origin) {
  return `${AUTO_RELOAD_ALARM_PREFIX}${origin}`;
}

function parseAutoReloadOrigin(alarmName) {
  if (typeof alarmName !== 'string' || !alarmName.startsWith(AUTO_RELOAD_ALARM_PREFIX)) {
    return null;
  }
  const origin = alarmName.slice(AUTO_RELOAD_ALARM_PREFIX.length);
  return origin || null;
}

function storageArea() {
  return chrome.storage && chrome.storage.session ? chrome.storage.session : chrome.storage.local;
}

function extractOrigin(urlStr) {
  try {
    const parsed = new URL(urlStr);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:' ? parsed.origin : '';
  } catch {
    return '';
  }
}

async function readTrackedOrigins() {
  try {
    const data = await storageArea().get(AUTO_RELOAD_STORAGE_KEY);
    const raw = data && data[AUTO_RELOAD_STORAGE_KEY];
    return raw && typeof raw === 'object' ? { ...raw } : {};
  } catch {
    return {};
  }
}

async function writeTrackedOrigins(map) {
  try {
    await storageArea().set({ [AUTO_RELOAD_STORAGE_KEY]: map });
  } catch {}
  updateBadge(map);
}

function clearLocalTimer(origin) {
  const existing = autoReloadTimers.get(origin);
  if (existing) {
    clearTimeout(existing);
    autoReloadTimers.delete(origin);
  }
}

async function scheduleOriginAlarm(origin, intervalSec, nextReloadAt, generation) {
  clearLocalTimer(origin);
  const now = Date.now();
  const targetWhen = Math.max(now + 1000, nextReloadAt || now + intervalSec * 1000);
  const delayMs = Math.max(1000, targetWhen - now);
  try {
    await chrome.alarms.clear(autoReloadAlarmName(origin));
    await chrome.alarms.create(autoReloadAlarmName(origin), { when: targetWhen });
  } catch {
    return false;
  }
  if (delayMs < 35000) {
    const timer = setTimeout(() => {
      autoReloadTimers.delete(origin);
      triggerOriginReload(origin, generation);
    }, delayMs);
    autoReloadTimers.set(origin, timer);
  }
  return true;
}

async function queryOriginTabs(origin) {
  try {
    const tabs = await chrome.tabs.query({ url: `${origin}/*` });
    return Array.isArray(tabs) ? tabs.filter((t) => t && typeof t.id === 'number') : [];
  } catch {
    return [];
  }
}

function pickReloadTargetTab(tabs) {
  return (
    tabs.find((t) => !t.active && t.status === 'complete') ||
    tabs.find((t) => !t.active) ||
    tabs.find((t) => t.status === 'complete') ||
    tabs[0] ||
    null
  );
}

async function scanStorageJwtCandidates(tabId) {
  try {
    const out = await chrome.scripting.executeScript({
      target: { tabId },
      world: 'MAIN',
      func: () => {
        const nowSec = Date.now() / 1000;
        const authRe = /(?:jwt|token|access|auth|session|sid|user|login|id_token|bearer)/i;
        const refreshRe = /refresh/i;
        const decodeB64Url = (seg) => {
          if (typeof seg !== 'string' || !seg || seg.length > 16384 || !/^[A-Za-z0-9_-]+$/.test(seg)) {
            return null;
          }
          const pad = seg.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (seg.length % 4)) % 4);
          try {
            const bin = atob(pad);
            const bytes = new Uint8Array(bin.length);
            for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
            return new TextDecoder().decode(bytes);
          } catch {
            return null;
          }
        };
        const parseJwt = (raw) => {
          if (typeof raw !== 'string') return null;
          let s = raw.trim();
          if (!s || s.length > 32768) return null;
          if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
            s = s.slice(1, -1).trim();
          }
          if (/^bearer\s+/i.test(s)) s = s.replace(/^bearer\s+/i, '').trim();
          const parts = s.split('.');
          if (parts.length !== 3) return null;
          const h = decodeB64Url(parts[0]);
          const p = decodeB64Url(parts[1]);
          if (!h || !p) return null;
          try {
            const hj = JSON.parse(h);
            const pj = JSON.parse(p);
            if (!hj || typeof hj !== 'object' || !pj || typeof pj !== 'object') return null;
            const exp = Number(pj.exp);
            if (!Number.isFinite(exp) || exp <= nowSec || exp > nowSec + 10 * 365 * 86400) return null;
            const iat = Number(pj.iat ?? pj.nbf);
            const lifetimeSec =
              Number.isFinite(iat) && iat > 0 && exp > iat && exp - iat <= 365 * 86400
                ? Math.round(exp - iat)
                : null;
            return {
              expiresAtMs: Math.floor(exp * 1000),
              remainingSec: Math.floor(exp - nowSec),
              lifetimeSec,
            };
          } catch {
            return null;
          }
        };
        const results = [];
        for (const [label, store] of [
          ['localStorage', window.localStorage],
          ['sessionStorage', window.sessionStorage],
        ]) {
          if (!store) continue;
          let len = 0;
          try { len = Math.min(store.length, 64); } catch { continue; }
          for (let i = 0; i < len; i += 1) {
            let key;
            let val;
            try {
              key = store.key(i);
              val = key ? store.getItem(key) : null;
            } catch { continue; }
            if (!key || typeof val !== 'string' || !val) continue;
            const direct = parseJwt(val);
            if (direct) {
              const isRefreshName = refreshRe.test(key);
              results.push({
                source: 'storage-jwt',
                name: `${label}:${key}`,
                expiresAtMs: direct.expiresAtMs,
                remainingSec: direct.remainingSec,
                lifetimeSec: direct.lifetimeSec,
                isAuthName: true,
                isRefreshName,
                priority: isRefreshName ? 2 : 0,
              });
              continue;
            }
            if (val.startsWith('{') && val.length <= 65536) {
              try {
                const parsed = JSON.parse(val);
                if (parsed && typeof parsed === 'object') {
                  for (const [subKey, subVal] of Object.entries(parsed)) {
                    if (typeof subVal === 'string') {
                      const nested = parseJwt(subVal);
                      if (nested) {
                        const isRefreshName = refreshRe.test(subKey) || refreshRe.test(key);
                        results.push({
                          source: 'storage-jwt',
                          name: `${label}:${key}.${subKey}`,
                          expiresAtMs: nested.expiresAtMs,
                          remainingSec: nested.remainingSec,
                          lifetimeSec: nested.lifetimeSec,
                          isAuthName: true,
                          isRefreshName,
                          priority: isRefreshName ? 2 : 0,
                        });
                      }
                    } else if (
                      (typeof subVal === 'number' || typeof subVal === 'string') &&
                      /^(?:exp|expires_?at|expiry|expiration)$/i.test(subKey) &&
                      authRe.test(key)
                    ) {
                      const num = Number(subVal);
                      if (Number.isFinite(num)) {
                        const expSec = num > 1e12 ? num / 1000 : num;
                        if (expSec > nowSec && expSec < nowSec + 10 * 365 * 86400) {
                          results.push({
                            source: 'storage-expiry',
                            name: `${label}:${key}.${subKey}`,
                            expiresAtMs: Math.floor(expSec * 1000),
                            remainingSec: Math.floor(expSec - nowSec),
                            lifetimeSec: null,
                            isAuthName: true,
                            isRefreshName: refreshRe.test(key),
                            priority: 1,
                          });
                        }
                      }
                    }
                  }
                }
              } catch {}
            }
          }
        }
        return results;
      },
    });
    const res = out && out[0] ? out[0].result : null;
    return Array.isArray(res) ? res : [];
  } catch {
    return [];
  }
}

async function inspectOriginTtl(origin, tab, prevExpiresAtMs = null) {
  const url = tab && typeof tab.url === 'string' && tab.url.startsWith(origin) ? tab.url : `${origin}/`;
  let cookies = [];
  if (chrome.cookies && typeof chrome.cookies.getAll === 'function') {
    try {
      cookies = await chrome.cookies.getAll({ url });
    } catch {
      cookies = [];
    }
  }
  const cookieCandidates = extractCookieCandidates(cookies, Date.now());
  const storageCandidates =
    tab && typeof tab.id === 'number' ? await scanStorageJwtCandidates(tab.id) : [];
  const best = selectPrimaryTokenCandidate([...cookieCandidates, ...storageCandidates]);
  const plan = computeRefreshIntervalFromTtl(best, DEFAULT_RELOAD_SECS, prevExpiresAtMs);
  return {
    cookies,
    best,
    intervalSec: plan.intervalSec,
    expiresAtMs: best ? best.expiresAtMs : null,
    tokenName: best ? best.name : null,
  };
}

function waitForTabReloadSettled(tabId) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      chrome.tabs.onUpdated.removeListener(onUpdated);
      chrome.tabs.onRemoved.removeListener(onRemoved);
      resolve();
    };
    const onUpdated = (updatedId, changeInfo) => {
      if (updatedId === tabId && changeInfo && changeInfo.status === 'complete') finish();
    };
    const onRemoved = (removedId) => {
      if (removedId === tabId) finish();
    };
    const timer = setTimeout(finish, TAB_COMPLETE_WAIT_MS);
    chrome.tabs.onUpdated.addListener(onUpdated);
    chrome.tabs.onRemoved.addListener(onRemoved);
  });
}

function stopOriginAutoReload(origin) {
  return withAutoReloadLock(async () => {
    clearLocalTimer(origin);
    try {
      await chrome.alarms.clear(autoReloadAlarmName(origin));
    } catch {}
    const map = await readTrackedOrigins();
    if (Object.prototype.hasOwnProperty.call(map, origin)) {
      delete map[origin];
      await writeTrackedOrigins(map);
    }
  });
}

function trackOriginAutoReload(origin, source = 'auto', forceRescan = false) {
  if (!origin) return Promise.resolve();
  return withAutoReloadLock(async () => {
    const tabs = await queryOriginTabs(origin);
    if (!tabs.length) return;
    const target = pickReloadTargetTab(tabs);
    const map = await readTrackedOrigins();
    const existing = map[origin];
    const now = Date.now();
    if (
      existing &&
      !forceRescan &&
      typeof existing.nextReloadAt === 'number' &&
      existing.nextReloadAt > now + 5000
    ) {
      if (source === 'bridge' && existing.source !== 'bridge') {
        map[origin] = { ...existing, source: 'bridge' };
        await writeTrackedOrigins(map);
      }
      return;
    }

    const probe = await inspectOriginTtl(origin, target, null);
    if (
      existing &&
      forceRescan &&
      probe.expiresAtMs !== null &&
      existing.lastExpiresAtMs === probe.expiresAtMs &&
      typeof existing.nextReloadAt === 'number' &&
      existing.nextReloadAt > now + 5000
    ) {
      return;
    }

    const intervalSec = clampIntervalSecs(probe.intervalSec, DEFAULT_RELOAD_SECS);
    const nextReloadAt = now + intervalSec * 1000;
    const generation = `${now}-${Math.random().toString(36).slice(2, 10)}`;
    const scheduled = await scheduleOriginAlarm(origin, intervalSec, nextReloadAt, generation);
    if (!scheduled) return;

    map[origin] = {
      origin,
      source: existing && existing.source === 'bridge' ? 'bridge' : source,
      generation,
      intervalSec,
      nextReloadAt,
      tokenName: probe.tokenName,
      lastExpiresAtMs: probe.expiresAtMs,
    };
    await writeTrackedOrigins(map);
  });
}

async function triggerOriginReload(origin, expectedGeneration = null) {
  if (!origin || inFlightOrigins.has(origin)) return;
  inFlightOrigins.add(origin);
  try {
    const prep = await withAutoReloadLock(async () => {
      const map = await readTrackedOrigins();
      const entry = map[origin];
      if (!entry) return null;
      if (expectedGeneration !== null && entry.generation !== expectedGeneration) return null;
      const now = Date.now();
      if (typeof entry.nextReloadAt === 'number' && entry.nextReloadAt - now > 1500) {
        await scheduleOriginAlarm(origin, entry.intervalSec, entry.nextReloadAt, entry.generation);
        return null;
      }
      clearLocalTimer(origin);
      try {
        await chrome.alarms.clear(autoReloadAlarmName(origin));
      } catch {}
      return entry;
    });
    if (!prep) return;

    const tabs = await queryOriginTabs(origin);
    const target = pickReloadTargetTab(tabs);
    if (!target) {
      await stopOriginAutoReload(origin);
      return;
    }

    try {
      await chrome.tabs.reload(target.id);
    } catch {
      await stopOriginAutoReload(origin);
      return;
    }

    await waitForTabReloadSettled(target.id);
    await new Promise((r) => setTimeout(r, POST_RELOAD_SETTLE_MS));

    const postTabs = await queryOriginTabs(origin);
    const postTarget = pickReloadTargetTab(postTabs);
    if (!postTarget) {
      await stopOriginAutoReload(origin);
      return;
    }

    const postProbe = await inspectOriginTtl(origin, postTarget, prep.lastExpiresAtMs ?? null);

    await withAutoReloadLock(async () => {
      const map = await readTrackedOrigins();
      const current = map[origin];
      if (!current || current.generation !== prep.generation) return;
      const intervalSec = clampIntervalSecs(postProbe.intervalSec, DEFAULT_RELOAD_SECS);
      const nextReloadAt = Date.now() + intervalSec * 1000;
      const scheduled = await scheduleOriginAlarm(
        origin,
        intervalSec,
        nextReloadAt,
        current.generation
      );
      if (!scheduled) {
        delete map[origin];
        await writeTrackedOrigins(map);
        return;
      }
      map[origin] = {
        ...current,
        intervalSec,
        nextReloadAt,
        tokenName: postProbe.tokenName,
        lastExpiresAtMs: postProbe.expiresAtMs,
      };
      await writeTrackedOrigins(map);
    });
  } finally {
    inFlightOrigins.delete(origin);
  }
}

async function maybeAutoTrackTab(tab) {
  if (!tab || typeof tab.id !== 'number' || typeof tab.url !== 'string') return;
  const origin = extractOrigin(tab.url);
  if (!origin) return;
  let cookies = [];
  if (chrome.cookies && typeof chrome.cookies.getAll === 'function') {
    try {
      cookies = await chrome.cookies.getAll({ url: tab.url });
    } catch {}
  }
  if (isLikelyCtfTab(tab.url, tab.title || '', cookies)) {
    await trackOriginAutoReload(origin, 'auto', false);
  }
}

async function pruneClosedOrigins() {
  await withAutoReloadLock(async () => {
    const map = await readTrackedOrigins();
    let changed = false;
    for (const origin of Object.keys(map)) {
      const tabs = await queryOriginTabs(origin);
      if (!tabs.length) {
        clearLocalTimer(origin);
        try {
          await chrome.alarms.clear(autoReloadAlarmName(origin));
        } catch {}
        delete map[origin];
        changed = true;
      }
    }
    if (changed) {
      await writeTrackedOrigins(map);
    }
  });
}

async function restoreAndScanOrigins() {
  await withAutoReloadLock(async () => {
    const map = await readTrackedOrigins();
    let changed = false;
    const now = Date.now();
    for (const origin of Object.keys(map)) {
      const entry = map[origin];
      const tabs = await queryOriginTabs(origin);
      if (!tabs.length || !entry) {
        clearLocalTimer(origin);
        try {
          await chrome.alarms.clear(autoReloadAlarmName(origin));
        } catch {}
        delete map[origin];
        changed = true;
        continue;
      }
      const intervalSec = clampIntervalSecs(entry.intervalSec, DEFAULT_RELOAD_SECS);
      const nextReloadAt =
        typeof entry.nextReloadAt === 'number' && entry.nextReloadAt > now
          ? entry.nextReloadAt
          : now + intervalSec * 1000;
      const generation =
        typeof entry.generation === 'string' && entry.generation
          ? entry.generation
          : `${now}-${Math.random().toString(36).slice(2, 10)}`;
      const scheduled = await scheduleOriginAlarm(origin, intervalSec, nextReloadAt, generation);
      if (!scheduled) {
        delete map[origin];
        changed = true;
        continue;
      }
      map[origin] = { ...entry, intervalSec, nextReloadAt, generation };
      changed = true;
    }
    if (changed) {
      await writeTrackedOrigins(map);
    } else {
      updateBadge(map);
    }
  });

  try {
    const allTabs = await chrome.tabs.query({});
    for (const tab of allTabs) {
      await maybeAutoTrackTab(tab);
    }
  } catch {}
}

function currentStatus() {
  return { connected, paused, connecting, port };
}

function notifyPopup() {
  try {
    const p = chrome.runtime.sendMessage({ type: 'bridge:state', ...currentStatus() });
    if (p && typeof p.catch === 'function') p.catch(() => {});
  } catch {}
}

async function readPausedFlag() {
  try {
    const data = await storageArea().get(PAUSED_STORAGE_KEY);
    if (!data || typeof data[PAUSED_STORAGE_KEY] !== 'boolean') {
      return true;
    }
    return data[PAUSED_STORAGE_KEY];
  } catch {
    return true;
  }
}

async function writePausedFlag(val) {
  paused = Boolean(val);
  try {
    await storageArea().set({ [PAUSED_STORAGE_KEY]: paused });
  } catch {}
}

function updateBadge(preloadedMap = null) {
  const apply = (map) => {
    const entries = Object.values(map || {});
    if (connected) {
      chrome.action.setBadgeText({ text: 'ON' });
      chrome.action.setBadgeBackgroundColor({ color: '#22c55e' });
    } else {
      chrome.action.setBadgeText({ text: '' });
    }
    const suffix =
      entries.length > 0
        ? ` | Auto-refresh: ${entries
            .map((e) => {
              const host = e.origin.replace(/^https?:\/\//, '');
              return e.tokenName ? `${host} (${e.tokenName})` : host;
            })
            .slice(0, 3)
            .join(', ')}`
        : '';
    chrome.action.setTitle({
      title: `WyrmFlag Bridge: ${connected ? 'ON' : paused ? 'OFF' : 'OFFLINE'}${suffix}`,
    });
    notifyPopup();
  };
  if (preloadedMap) {
    apply(preloadedMap);
  } else {
    readTrackedOrigins().then(apply);
  }
}

function setBadge(state) {
  connected = state === 'ON';
  if (connected) connecting = false;
  updateBadge();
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
  if (reconnectTimer) {
    clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }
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
  connecting = false;
  connected = false;
  setBadge('OFF');
}

function scheduleReconnect() {
  if (paused || reconnectTimer) return;
  reconnectTimer = setTimeout(async () => {
    reconnectTimer = null;
    await connect();
  }, RECONNECT_MS);
}

async function connect() {
  if (paused) return;
  if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) return;
  connecting = true;
  notifyPopup();
  if (!(await loadLocalConfig())) {
    connecting = false;
    notifyPopup();
    scheduleReconnect();
    return;
  }
  if (paused) {
    connecting = false;
    notifyPopup();
    return;
  }
  try {
    ws = new WebSocket(`ws://127.0.0.1:${port}/ws`);
    ws.binaryType = 'arraybuffer';
  } catch {
    connecting = false;
    notifyPopup();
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
  const origin = extractOrigin(urlStr);
  if (!origin) return { result: null, note: 'bad-url' };
  const tabs = await queryOriginTabs(origin);
  if (!tabs.length) return { result: null, note: 'no-tab' };
  const tab =
    tabs.find((t) => t.active && t.status === 'complete') ||
    tabs.find((t) => t.status === 'complete') ||
    tabs[0];
  if (!tab || typeof tab.id !== 'number') return { result: null, note: 'no-tab-id' };

  trackOriginAutoReload(origin, 'bridge', false);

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
    for (let i = 0; i < raw.length; i += 1) bytes[i] = raw.charCodeAt(i);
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

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (!msg || typeof msg.type !== 'string') return false;
  if (msg.type === 'bridge:status') {
    readPausedFlag().then((p) => {
      paused = p;
      sendResponse(currentStatus());
    });
    return true;
  }
  if (msg.type === 'bridge:toggle') {
    (async () => {
      paused = await readPausedFlag();
      if (!paused) {
        await writePausedFlag(true);
        cleanup();
      } else {
        await writePausedFlag(false);
        cleanup();
        restoreAndScanOrigins();
        connect();
      }
      sendResponse(currentStatus());
    })();
    return true;
  }
  return false;
});

chrome.tabs.onUpdated.addListener((_tabId, changeInfo, tab) => {
  if (changeInfo && changeInfo.status === 'complete') {
    readPausedFlag().then((p) => {
      paused = p;
      if (!paused) maybeAutoTrackTab(tab);
    });
  }
});

chrome.tabs.onRemoved.addListener(() => {
  pruneClosedOrigins();
});

if (chrome.cookies && chrome.cookies.onChanged) {
  chrome.cookies.onChanged.addListener((changeInfo) => {
    if (!changeInfo || changeInfo.removed || !changeInfo.cookie) return;
    const domain = String(changeInfo.cookie.domain || '').replace(/^\./, '').toLowerCase();
    if (!domain) return;
    readTrackedOrigins().then((map) => {
      for (const origin of Object.keys(map)) {
        let host = '';
        try { host = new URL(origin).hostname.toLowerCase(); } catch { continue; }
        if (host !== domain && !host.endsWith(`.${domain}`)) continue;
        const prev = cookieRescanTimers.get(origin);
        if (prev) clearTimeout(prev);
        const t = setTimeout(() => {
          cookieRescanTimers.delete(origin);
          trackOriginAutoReload(origin, map[origin].source || 'auto', true);
        }, COOKIE_RESCAN_DEBOUNCE_MS);
        cookieRescanTimers.set(origin, t);
      }
    });
  });
}

chrome.alarms.create(KEEPALIVE_ALARM, { periodInMinutes: 0.4 });
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === KEEPALIVE_ALARM) {
    readPausedFlag().then((p) => {
      paused = p;
      if (!paused && !connected) connect();
    });
    return;
  }
  const origin = parseAutoReloadOrigin(alarm.name);
  if (origin) {
    readPausedFlag().then((p) => {
      paused = p;
      if (!paused) triggerOriginReload(origin);
    });
  }
});

async function boot() {
  paused = await readPausedFlag();
  if (!paused) {
    restoreAndScanOrigins();
    connect();
  } else {
    updateBadge();
  }
}

chrome.runtime.onStartup.addListener(() => {
  boot();
});

boot();
