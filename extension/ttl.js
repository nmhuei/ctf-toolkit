export const MIN_AUTO_RELOAD_SECS = 10;
export const DEFAULT_RELOAD_SECS = 240;
export const MIN_LEAD_SECS = 15;
export const MAX_LEAD_SECS = 60;

const AUTH_NAME_RE =
  /(?:^|[._-])(?:jwt|token|access|auth|session|sess|sid|clearance|cf_clearance|csrf|xsrf|ctfd|gzctf|rctf|login|sso|oauth|id_token|bearer)(?:$|[._-])|phpsessid|jsessionid|connect\.sid/i;
const REFRESH_NAME_RE = /refresh/i;
const IGNORE_COOKIE_RE =
  /^(?:_ga|_gid|_gat|_fbp|_fbc|__utm|theme|color[_-]?scheme|lang|locale|next_locale|i18n|cookieconsent|consent|sidebar|tz|timezone)/i;
const CTF_HOST_OR_TITLE_RE =
  /(?:^|[.\-_\s])(?:[a-z0-9]*ctf[a-z0-9]*|traboda|hackthebox|cryptohack|cyberdefenders|bi0s|pwnable|wargame|root-me)(?:$|[.\-_\s])/i;
const CTF_PATH_RE = /\/(?:challenges|scoreboard|challs)(?:\/|$|\?)/i;
const CTF_COOKIE_RE = /^(?:ctfd|gzctf|rctf|bl_session|jwt_access_token)$/i;

export function clampIntervalSecs(raw, fallback = DEFAULT_RELOAD_SECS) {
  const n = Math.round(Number(raw));
  if (!Number.isFinite(n)) return fallback;
  return Math.max(MIN_AUTO_RELOAD_SECS, Math.min(n, DEFAULT_RELOAD_SECS));
}

export function isLikelyCtfTab(urlStr, title = '', cookies = []) {
  if (typeof urlStr !== 'string') return false;
  let parsed;
  try {
    parsed = new URL(urlStr);
  } catch {
    return false;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
  const host = parsed.hostname.toLowerCase();
  if (host === 'localhost' || host === '127.0.0.1' || host === '::1' || host.endsWith('.local')) {
    return false;
  }
  if (CTF_HOST_OR_TITLE_RE.test(host)) return true;
  if (typeof title === 'string' && CTF_HOST_OR_TITLE_RE.test(title)) return true;
  if (
    CTF_PATH_RE.test(parsed.pathname) &&
    Array.isArray(cookies) &&
    cookies.some((c) => c && typeof c.name === 'string' && AUTH_NAME_RE.test(c.name))
  ) {
    return true;
  }
  return (
    Array.isArray(cookies) &&
    cookies.some((c) => c && typeof c.name === 'string' && CTF_COOKIE_RE.test(c.name.trim()))
  );
}

function decodeBase64UrlToUtf8(segment) {
  if (typeof segment !== 'string' || !segment || segment.length > 16384) return null;
  if (!/^[A-Za-z0-9_-]+$/.test(segment)) return null;
  const padded =
    segment.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (segment.length % 4)) % 4);
  try {
    const bin = atob(padded);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
    return new TextDecoder().decode(bytes);
  } catch {
    return null;
  }
}

export function decodeJwtTiming(rawValue, nowMs = Date.now()) {
  if (typeof rawValue !== 'string') return null;
  let candidate = rawValue.trim();
  if (!candidate || candidate.length > 32768) return null;
  if (
    (candidate.startsWith('"') && candidate.endsWith('"')) ||
    (candidate.startsWith("'") && candidate.endsWith("'"))
  ) {
    candidate = candidate.slice(1, -1).trim();
  }
  if (/^bearer\s+/i.test(candidate)) {
    candidate = candidate.replace(/^bearer\s+/i, '').trim();
  }
  if (candidate.includes('%')) {
    try {
      candidate = decodeURIComponent(candidate);
    } catch {}
  }
  const parts = candidate.split('.');
  if (parts.length !== 3) return null;
  const headerStr = decodeBase64UrlToUtf8(parts[0]);
  const payloadStr = decodeBase64UrlToUtf8(parts[1]);
  if (!headerStr || !payloadStr) return null;
  let header;
  let payload;
  try {
    header = JSON.parse(headerStr);
    payload = JSON.parse(payloadStr);
  } catch {
    return null;
  }
  if (!header || typeof header !== 'object' || !payload || typeof payload !== 'object') {
    return null;
  }
  const expSec = Number(payload.exp);
  const nowSec = nowMs / 1000;
  if (!Number.isFinite(expSec) || expSec <= nowSec || expSec > nowSec + 10 * 365 * 86400) {
    return null;
  }
  return {
    expiresAtMs: Math.floor(expSec * 1000),
    remainingSec: Math.floor(expSec - nowSec),
  };
}

export function extractCookieCandidates(cookies, nowMs = Date.now()) {
  if (!Array.isArray(cookies)) return [];
  const nowSec = nowMs / 1000;
  const out = [];

  for (const cookie of cookies) {
    if (!cookie || typeof cookie.name !== 'string') continue;
    const name = cookie.name.trim();
    if (!name || IGNORE_COOKIE_RE.test(name)) continue;

    const value = typeof cookie.value === 'string' ? cookie.value : '';
    const isAuthName = AUTH_NAME_RE.test(name);
    const isRefreshName = REFRESH_NAME_RE.test(name);

    const jwt = decodeJwtTiming(value, nowMs);
    if (jwt && jwt.remainingSec > 0) {
      out.push({
        source: 'cookie-jwt',
        name,
        expiresAtMs: jwt.expiresAtMs,
        remainingSec: jwt.remainingSec,
        isAuthName: true,
        isRefreshName,
      });
      continue;
    }

    const expSec = Number(cookie.expirationDate);
    if (!cookie.session && Number.isFinite(expSec) && expSec > nowSec && isAuthName) {
      out.push({
        source: 'cookie-expiry',
        name,
        expiresAtMs: Math.floor(expSec * 1000),
        remainingSec: Math.floor(expSec - nowSec),
        isAuthName: true,
        isRefreshName,
      });
    }
  }
  return out;
}

export function selectPrimaryTokenCandidate(candidates) {
  if (!Array.isArray(candidates) || candidates.length === 0) return null;
  const valid = candidates.filter(
    (c) => c && typeof c.remainingSec === 'number' && c.remainingSec > 0
  );
  if (valid.length === 0) return null;

  const nonRefresh = valid.filter((c) => !c.isRefreshName);
  const pool = nonRefresh.length > 0 ? nonRefresh : valid;

  return [...pool].sort((a, b) => {
    const aJwt = a.source === 'cookie-jwt' || a.source === 'storage-jwt' ? 0 : 1;
    const bJwt = b.source === 'cookie-jwt' || b.source === 'storage-jwt' ? 0 : 1;
    if (aJwt !== bJwt) return aJwt - bJwt;
    return a.remainingSec - b.remainingSec;
  })[0];
}

export function computeRefreshIntervalFromTtl(
  candidate,
  defaultSec = DEFAULT_RELOAD_SECS,
  prevExpiresAtMs = null
) {
  const cap = clampIntervalSecs(defaultSec, DEFAULT_RELOAD_SECS);
  if (!candidate || typeof candidate.remainingSec !== 'number' || candidate.remainingSec <= 0) {
    return { intervalSec: cap, reason: 'default-4m' };
  }

  if (
    typeof prevExpiresAtMs === 'number' &&
    Math.abs(candidate.expiresAtMs - prevExpiresAtMs) <= 2000 &&
    candidate.remainingSec <= Math.max(MIN_AUTO_RELOAD_SECS * 2, MIN_LEAD_SECS + 5)
  ) {
    return { intervalSec: cap, reason: 'token-not-rotated' };
  }

  const remaining = candidate.remainingSec;
  if (remaining > cap + MAX_LEAD_SECS) {
    return { intervalSec: cap, reason: 'default-4m' };
  }

  const leadSec = Math.max(MIN_LEAD_SECS, Math.min(Math.round(remaining * 0.2), MAX_LEAD_SECS));
  const targetSec =
    remaining > leadSec + MIN_AUTO_RELOAD_SECS
      ? remaining - leadSec
      : Math.max(MIN_AUTO_RELOAD_SECS, Math.floor(remaining * 0.75));
  return {
    intervalSec: clampIntervalSecs(targetSec, cap),
    reason: 'short-token-ttl',
  };
}
