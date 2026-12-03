// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 the Subscription Graveyard authors. See LICENSE.
// worker.js — Subscription Graveyard API
// Cloudflare Worker + D1 database
// Auth: PBKDF2 password hashing + HS256 JWT (30-day sessions)

import { reportServerError, alertPayloadFor, stripAlertHeader, markNoAlert } from './lib/alert.js';
import { hitCount, overLimit, dropNewest, ipKey } from './lib/ratelimit.js';
import { WATCHLIST_MAX_PER_USER, PER_USER_PER_RUN, DAILY_SEND_MAX, planFairSends, claimDailySends } from './lib/send-budget.js';
import { emailLayout, emailPara, emailSmall, emailCode, emailButton, emailBigStat, emailLabel, FONT_BODY } from './lib/email-look.js';

// ── Auth-mail limits ───────────────────────────────
// Every route that mails a typed address has three limits: per-IP (existing),
// per-address (a rotating-IP script can't flood one inbox), and an app-wide
// daily ceiling so a flood can't eat the Resend quota the renewal warnings
// share. Sign-up/verification mail and reset mail have SEPARATE ceilings, so
// signup spam can't lock real users out of a password reset.
const VERIFY_MAIL_DAILY = 150;   // signup + resend-verification codes per UTC day
const RESET_MAIL_DAILY = 150;    // password reset links per UTC day
const MAIL_PER_ADDRESS = 3;      // per address per window, for each kind
const MAIL_PER_ADDRESS_WINDOW = 900; // 15 minutes
const MAIL_PER_NETWORK_DAY = 10; // mails of each kind one network can cause per day

// Free plan caps. Everyone on a copy is on the free plan, so change these numbers
// if you want bigger caps on your own copy.
const FREE_BURIALS = 5;
const FREE_LAST_RITES = 5;

// Link previews and search engines need full addresses. The pages ship with
// site-relative ones, so this fills in the site's own address (APP_URL) and adds
// the canonical link on the way out.
function absoluteMeta(html, base) {
  const b = escapeHtml(base);
  let canonical = '';
  html = html.replace(/(<meta (?:property|name)="(og:url|og:image|twitter:image)" content=")(\/[^"]*)"/g, (m, head, name, path) => {
    if (name === 'og:url') canonical = b + path;
    return head + b + path + '"';
  });
  if (canonical && !html.includes('<link rel="canonical"')) {
    html = html.replace('</head>', () => `<link rel="canonical" href="${canonical}"/>\n</head>`);
  }
  return html;
}

// This site's own address, from APP_URL in wrangler.toml. Set on every request.
let APP_BASE = '';
function setAppBase(env) {
  APP_BASE = String(env.APP_URL || '').replace(/\/+$/, '');
}

// Email theme ("Blood Moon" + the Keeper). Layout: lib/email-look.js.
const EMAIL_THEME = {
  name: 'Subscription Graveyard', get mascotUrl() { return APP_BASE + '/email-mascot.png'; }, mascotAlt: 'The Keeper', mascotW: 80,
  bg: '#141113', card: '#1F191B', line: '#3A2F33', pri: '#FF6B57', pri2: '#E5533F', on: '#2A0905', a2: '#6EDBA8', text: '#E9DFC9', muted: '#B4A7A6',
};

// Pro on a copy. Pro is part of the hosted version.
// A copy has no billing, so nobody has Pro here: the free plan caps apply to
// everyone and the Pro-only routes answer 402. This is the one place that decides.
function hasProAccess() {
  return false;
}

// A request is trusted only when its Origin is this site's own address, so a
// self-hosted copy works on any domain with nothing to configure.
function getCorsHeaders(request) {
  const allowOrigin = new URL(request.url).origin;
  return {
    'Access-Control-Allow-Origin': allowOrigin,
    'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Max-Age': '86400',
    'Vary': 'Origin',
  };
}

// CSRF Origin/Referer check. The session is an HttpOnly cookie, which the
// browser attaches to every request to this host no matter which site started
// it, so every state-changing request has to prove it came from one of our own
// pages: the origin the request was sent to.
// Returns null if OK, or a 403 Response.
function checkOrigin(request, cors) {
  const own = [new URL(request.url).origin];
  const origin = request.headers.get('Origin') || '';
  const referer = request.headers.get('Referer') || '';
  if (origin) return own.includes(origin) ? null : res({ error: 'Forbidden' }, 403, cors);
  if (referer && own.some(o => referer.startsWith(o + '/'))) return null;
  return res({ error: 'Forbidden' }, 403, cors);
}

// State-changing routes that skip the Origin check, each with its reason.
// A route belongs here only if no browser ever calls it with our cookie.
// Subscription Graveyard has none: the cron runs as scheduled() not fetch(),
// and there is no payment webhook in this app.
const CSRF_EXEMPT = new Set([]);

// ── Session cookie ──────────────────────────────────────────────────────────
// The login session is an HS256 JWT held in an HttpOnly cookie, so page
// scripts can never read it. Same 30-day life as the JWT inside it.
const SESSION_COOKIE = 'sg_session';
const SESSION_TTL = 30 * 86400;
const COOKIE_ATTRS = 'Path=/; HttpOnly; Secure; SameSite=Lax';

function sessionCookie(jwt, maxAge = SESSION_TTL) {
  return `${SESSION_COOKIE}=${jwt}; ${COOKIE_ATTRS}; Max-Age=${Math.max(0, Math.floor(maxAge))}`;
}
function clearSessionCookie() {
  return `${SESSION_COOKIE}=; ${COOKIE_ATTRS}; Max-Age=0`;
}
function readCookie(request, name) {
  const header = request.headers.get('Cookie') || '';
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return null;
}
async function mintSession(uid, tokenVersion, env) {
  return makeJWT({ sub: uid, tv: tokenVersion ?? 0, exp: Math.floor(Date.now() / 1000) + SESSION_TTL }, env.JWT_SECRET);
}
// A JSON response that also starts (or replaces) the session cookie.
function resWithSession(data, jwt, cors) {
  const r = res(data, 200, cors);
  r.headers.append('Set-Cookie', sessionCookie(jwt));
  return r;
}
function hasSession(request) {
  return !!readCookie(request, SESSION_COOKIE);
}

// SHA-256 hex helper — used to store opaque tokens (reset, email-verify) as
// hashes-at-rest so a DB read can't replay them.
async function sha256Hex(s) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
}

// Email validator: single source of truth for signup, login and reset-request.
function isValidEmail(s) {
  return typeof s === 'string' && s.length > 3 && s.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s);
}

// Password length policy: min 10, max 200. Min enforces strength; max defends
// PBKDF2-100k DoS from attacker-controlled blob.
function isValidPassword(s) {
  return typeof s === 'string' && s.length >= 10 && s.length <= 200;
}

// A date field must be a string naming a real calendar day. The shape check
// alone let "2020-13-45" through (it later threw inside the daily job) and let
// an array through (D1 can't store one, so the request ended in a 500).
function isRealDate(v) {
  if (typeof v !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(v)) return false;
  const d = new Date(v + 'T00:00:00Z');
  return !isNaN(d.getTime()) && d.toISOString().slice(0, 10) === v;
}

const ALLOWED_CATEGORIES = ['streaming','software','fitness','food','news','gaming','music','audiobooks','storage','productivity','other'];
const ALLOWED_CYCLES = ['monthly','quarterly','annual','weekly'];
const ALLOWED_REMINDER_MODES = ['cancel','negotiate'];

export default {
  // Any 5xx that leaves this worker fires an email beacon (alert.js) so a
  // real visitor hitting a server error is a same-minute email, not a
  // someday discovery in the logs.
  async fetch(request, env, ctx) {
    setAppBase(env);
    // A THROW out of handle() has to become a Response before the 5xx branch
    // below can see it. Without this catch the exception escaped the worker,
    // the runtime returned its own 500, and NO alert email was sent — silent on
    // exactly the crash class the beacon exists for.
    let response;
    let errDetail = '';
    try {
      response = await this.handle(request, env, ctx);
    } catch (e) {
      console.error('unhandled route error', request.method, new URL(request.url).pathname, (e && e.stack) || e);
      response = new Response(JSON.stringify({ error: 'Server error' }), {
        status: 500,
        headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
      });
      // The message the beacon reads comes off this body, so name the cause.
      errDetail = String((e && e.message) || e).slice(0, 200);
    }
    try {
      if (response && response.status >= 500) {
        // The message is read off a clone of the response body inside
        // waitUntil, so it never delays the client. Responses tagged by markNoAlert()
        // are skipped.
        const job = alertPayloadFor(request, response, errDetail)
          .then(info => (info ? reportServerError(env, null, info) : null))
          .catch(() => {});
        if (ctx && typeof ctx.waitUntil === 'function') ctx.waitUntil(job);
      }
    } catch { /* never block the response */ }
    return stripAlertHeader(response);
  },

  async handle(request, env, ctx) {
    const cors = getCorsHeaders(request);

    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: cors });
    }

    const url = new URL(request.url);
    const p = url.pathname;

    if (!p.startsWith('/api/')) {
      // /reset/<token> is a virtual route: there is no asset at that path, so
      // ask ASSETS for the SPA shell instead. Without this the reset link 404s.
      const assetReq = /^\/reset\/[A-Za-z0-9._-]{16,256}\/?$/.test(p)
        ? new Request(new URL('/', request.url), request)
        : request;
      const asset = await env.ASSETS.fetch(assetReq);
      const headers = new Headers(asset.headers);
      headers.set('X-Content-Type-Options', 'nosniff');
      headers.set('X-Frame-Options', 'DENY');
      headers.set('Referrer-Policy', 'strict-origin-when-cross-origin');
      headers.set('Strict-Transport-Security', 'max-age=31536000');
      headers.set('Content-Security-Policy',
        "default-src 'self'; " +
        "script-src 'self' https://static.cloudflareinsights.com; " +
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; " +
        "font-src 'self' https://fonts.gstatic.com data:; " +
        "img-src 'self' data: blob:; " +
        "connect-src 'self' https://cloudflareinsights.com; " +
        "frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none';");
      headers.set('Permissions-Policy', 'geolocation=(), microphone=(), camera=(), payment=(), usb=()');
      headers.set('Cache-Control', 'public, max-age=0, must-revalidate, no-cache');
      if (asset.status === 200 && request.method === 'GET' && APP_BASE && (headers.get('Content-Type') || '').includes('text/html')) {
        headers.delete('Content-Length');
        return new Response(absoluteMeta(await asset.text(), APP_BASE), { status: 200, headers });
      }
      return new Response(asset.body, { status: asset.status, headers });
    }

    // Reject oversized request bodies (64KB max)
    const contentLength = parseInt(request.headers.get('Content-Length') || '0');
    if (contentLength > 65536) {
      return res({ error: 'Request too large' }, 413, cors);
    }

    try {
      // A copy with no session secret can't log anyone in. Say so before any
      // account is written, instead of failing halfway with "Server error".
      if (p.startsWith('/api/auth/') && request.method === 'POST' && p !== '/api/auth/logout'
          && (typeof env.JWT_SECRET !== 'string' || env.JWT_SECRET.length < 32)) {
        console.error('JWT_SECRET is not set (or is shorter than 32 characters). Sign up and log in are off until it is.');
        return markNoAlert(res({ error: "This server isn't set up yet. Its owner needs to set JWT_SECRET to a random string of 32 or more characters.", code: 'setup_required' }, 503, cors));
      }

      // ── Rate-limit auth routes ──────────────────────────
      if (p.startsWith('/api/auth/') && request.method === 'POST' && p !== '/api/auth/logout') {
        const rl = await rateLimit(request, env, 'auth', 10, 300, undefined, cors);
        if (rl) return rl;
      }

      // ── CSRF: every state-changing request must come from our own pages ──
      // The session rides in a cookie the browser sends automatically, so
      // this runs on ALL POST/PUT/PATCH/DELETE, not a hand-picked list.
      if (!['GET', 'HEAD', 'OPTIONS'].includes(request.method) && !CSRF_EXEMPT.has(p)) {
        const csrf = checkOrigin(request, cors);
        if (csrf) return csrf;
      }

      // ── Unauthenticated routes ──────────────────────────
      // Logout needs no valid session: it always clears the cookie, so a
      // stale or revoked cookie can still be removed.
      if (p === '/api/auth/logout'        && request.method === 'POST') return logout(cors);
      if (p === '/api/auth/signup'        && request.method === 'POST') return steady(env, () => signup(request, env, cors));
      if (p === '/api/auth/login'         && request.method === 'POST') return login(request, env, cors);
      if (p === '/api/auth/reset-request' && request.method === 'POST') return steady(env, () => resetRequest(request, env, cors, ctx));
      if (p === '/api/auth/resend-verification' && request.method === 'POST') return steady(env, () => resendVerification(request, env, cors));
      if (p === '/api/auth/reset-confirm' && request.method === 'POST') return resetConfirm(request, env, cors);
      if (p === '/api/auth/verify-code'   && request.method === 'POST') return steady(env, () => verifyCode(request, env, cors));
      // Retired magic-link verify: answers with a page, never verifies (see verifyEmail).
      if (p === '/api/auth/verify-email'  && request.method === 'GET')  return verifyEmail(url, env);

      // ── Feedback widget relay (no login needed, same-origin POST only) ─
      if (p === '/api/feedback' && request.method === 'POST') {
        const fbLimited = await rateLimit(request, env, 'feedback', 5, 600, undefined, cors);
        if (fbLimited) return fbLimited;
        return feedback(request, env, cors);
      }

      // ── What this server offers (no login needed) ─
      if (p === '/api/pro-status' && request.method === 'GET') {
        return res({
          is_pro: hasProAccess(),
          // False when FEEDBACK_WEBHOOK_URL is blank: the page then hides the Feedback button.
          feedback_available: !!env.FEEDBACK_WEBHOOK_URL,
        }, 200, cors);
      }

      // ── Authenticated routes ────────────────────────────
      const uid = await requireAuth(request, env, cors);

      // Per-user write rate limit: 120 writes per minute per user
      if (['POST','PUT','DELETE','PATCH'].includes(request.method)) {
        const userRL = await rateLimit(request, env, '', 120, 60, `user:${uid}:writes`, cors);
        if (userRL) return userRL;
      }

      // GDPR data export — authed only
      if (p === '/api/account/export' && request.method === 'GET') return exportAccount(uid, env, cors);

      // Subscriptions (graveyard)
      if (p === '/api/subscriptions' && request.method === 'GET')  return getSubs(uid, env, cors);
      if (p === '/api/subscriptions' && request.method === 'POST') return addSub(uid, request, env, cors);

      const subMatch = p.match(/^\/api\/subscriptions\/([^/]+)$/);
      if (subMatch && request.method === 'PUT')    return updateSub(uid, subMatch[1], request, env, cors);
      if (subMatch && request.method === 'DELETE')  return deleteSub(uid, subMatch[1], env, cors);

      // Death Row
      if (p === '/api/death-row' && request.method === 'GET')  return getDeathRow(uid, env, cors);
      if (p === '/api/death-row' && request.method === 'POST') return addDeathRow(uid, request, env, cors);

      const drMatch = p.match(/^\/api\/death-row\/([^/]+)$/);
      if (drMatch && request.method === 'DELETE') return deleteDeathRow(uid, drMatch[1], env, cors);

      const execMatch = p.match(/^\/api\/death-row\/([^/]+)\/execute$/);
      if (execMatch && request.method === 'POST') return executeDeathRow(uid, execMatch[1], request, env, cors);

      // Renewal Watchlist (Pro-only)
      if (p === '/api/watchlist' && request.method === 'GET')    return getWatchlist(uid, env, cors);
      if (p === '/api/watchlist' && request.method === 'POST')   return addWatchlist(uid, request, env, cors);
      if (p === '/api/watchlist' && request.method === 'PUT')    return updateWatchlist(uid, request, env, cors);
      if (p === '/api/watchlist' && request.method === 'DELETE') return deleteWatchlist(uid, request, env, cors);

      // Profile & settings. /api/me is the boot check: the page can't read
      // the HttpOnly cookie, so one GET here decides "logged in?" (401 = no).
      if (p === '/api/me'            && request.method === 'GET')    return getProfile(uid, env, cors, request);
      if (p === '/api/profile'       && request.method === 'GET')    return getProfile(uid, env, cors, request);
      if (p === '/api/profile'       && request.method === 'PUT')    return updateProfile(uid, request, env, cors);
      if (p === '/api/auth/password' && request.method === 'PUT')    return changePassword(uid, request, env, cors);
      if (p === '/api/auth/account'  && request.method === 'DELETE') return deleteAccount(uid, request, env, cors);

      return res({ error: 'Not found' }, 404, cors);
    } catch (e) {
      if (e instanceof Response) return e;
      console.error(e.stack || e);
      return res({ error: 'Server error' }, 500, cors);
    }
  },

  // Scheduled: daily renewal warning emails (cron: "0 14 * * *")
  // Same daily run also purges expired rate-limit rows and dead tokens.
  async scheduled(event, env, ctx) {
    setAppBase(env);
    ctx.waitUntil(Promise.allSettled([sendRenewalWarnings(env), purgeExpired(env)]).then((results) => {
      // allSettled never rejects, so a job that threw would vanish without this.
      for (const r of results) {
        if (r.status === 'rejected') console.error('scheduled job failed', (r.reason && r.reason.stack) || r.reason);
      }
      return results;
    }));
  },
};

// ── Daily purge (retention) ─────────────────────────────────────────────────
// Expired rate-limit rows go the day they lapse. Reset and email-verification
// tokens are kept 7 days past expiry (used ones included), then deleted.
async function purgeExpired(env) {
  const now = Math.floor(Date.now() / 1000);
  const weekAgo = now - 7 * 86400;
  try {
    await env.DB.batch([
      env.DB.prepare('DELETE FROM rate_limits WHERE expires_at < ?').bind(now),
      env.DB.prepare('DELETE FROM reset_tokens WHERE expires_at < ?').bind(new Date(weekAgo * 1000).toISOString()),
      env.DB.prepare('DELETE FROM email_verification_tokens WHERE expires_at < ?').bind(weekAgo),
      // Auth-mail ceiling rows ('verify:YYYY-MM-DD', 'reset:YYYY-MM-DD') share
      // daily_send_counts with the renewal budget. Its own cleanup compares
      // bare dates, so these prefixed rows are cleared here after 30 days.
      env.DB.prepare("DELETE FROM daily_send_counts WHERE (day LIKE 'verify:%' OR day LIKE 'reset:%') AND substr(day, instr(day, ':') + 1) < ?")
        .bind(new Date(Date.now() - 30 * 86400000).toISOString().slice(0, 10)),
    ]);
  } catch (e) {
    console.error('purgeExpired failed', e && e.message);
  }
}

// ── Response helper ─────────────────────────────────────────────────────────

// CORS headers are passed explicitly per-request to avoid module-level mutable
// state racing between concurrent requests in the same Worker isolate.
function res(data, status = 200, cors = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...cors, 'Content-Type': 'application/json', 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store' },
  });
}

// Every handler that reads a JSON body goes through here. A malformed body
// used to escape a bare request.json() as a 500, which also fired the 5xx
// alert beacon (anyone could trigger an alert by POSTing garbage). Now it is a 400.
// The body is read as a stream and cut off at 64 KB: the Content-Length check
// in handle() can't see a chunked body with no length, and reading it whole
// first would hold any size in memory. A JSON null/array/number reads as null
// too, so `(await readJson(r)) || {}` never destructures null (that TypeError
// was a 500 + alert email).
const MAX_BODY_BYTES = 65536;
async function readJson(request) {
  let text;
  try {
    if (!request.body) return null;
    const reader = request.body.getReader();
    const parts = []; let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_BODY_BYTES) { try { await reader.cancel(); } catch { /* already closed */ } return null; }
      parts.push(value);
    }
    const all = new Uint8Array(total); let at = 0;
    for (const part of parts) { all.set(part, at); at += part.byteLength; }
    text = new TextDecoder().decode(all);
  } catch { return null; }
  let body;
  try { body = JSON.parse(text); } catch { return null; }
  return body && typeof body === 'object' && !Array.isArray(body) ? body : null;
}

// ── Same-time answers for routes that may send mail ─────────────────────────
// Signup, resend, reset and the code check do more work for some addresses
// than others (a real account gets an email or a code lookup, an unknown one
// doesn't), and that difference showed in how fast the answer came back. Every
// answer from those routes now leaves no sooner than MAIL_ROUTE_MS after the
// request arrived. AUTH_MAIL_MIN_MS overrides the wait, but only inside node's
// test runner (see testOverride): a Worker var can never shorten it.
const MAIL_ROUTE_MS = 1200;
// An env value that lowers a delay or a limit is honored ONLY when the code is
// running under `node --test` (it sets NODE_TEST_CONTEXT in every test file's
// process). A deployed Worker has no such marker, so a stray dashboard var or
// [vars] entry can't switch a protection off. Returns undefined otherwise.
function testOverride(env, name) {
  const inTests = !!(globalThis.process && globalThis.process.env && globalThis.process.env.NODE_TEST_CONTEXT);
  return inTests ? env[name] : undefined;
}
async function steady(env, run) {
  const started = Date.now();
  const raw = testOverride(env, 'AUTH_MAIL_MIN_MS');
  const n = Number(raw);
  const min = raw !== undefined && Number.isFinite(n) ? Math.min(Math.max(n, 0), 5000) : MAIL_ROUTE_MS;
  let out, err;
  try { out = await run(); } catch (e) { err = e; }
  const left = started + min - Date.now();
  if (left > 0) await new Promise(r => setTimeout(r, left));
  if (err) throw err;
  return out;
}

// Security event log (Workers Logs, [observability] in wrangler.toml). One
// JSON line per auth event. Never a raw password, token, email or IP: the
// email and IP are hashed with a server-side pepper so the log can link
// events for one account or one address without holding either.
async function peppered(env, kind, value) {
  if (!value) return null;
  if (!env.JWT_SECRET) throw new Error('JWT_SECRET is not set');
  return (await sha256Hex(`${env.JWT_SECRET}:${kind}:${value}`)).slice(0, 24);
}
async function secLog(env, request, type, { uid = null, email = null } = {}) {
  try {
    const ip = request?.headers?.get('CF-Connecting-IP') || '';
    console.log(JSON.stringify({
      evt: 'auth', type,
      ...(uid ? { uid } : {}),
      ...(email ? { email_hash: await peppered(env, 'email', String(email).toLowerCase()) } : {}),
      ip_hash: await peppered(env, 'ip', ip),
    }));
  } catch { /* logging must never break a request */ }
}
const badBody = (cors) => res({ error: 'Invalid request body.' }, 400, cors);

// ── Email footer ────────────────────────────────────────────────────────────
// Every email this Worker sends ends with the same footer. Put your own company
// name and postal address here (many countries require one in email).
const EMAIL_SENDER_LINE = 'YOUR COMPANY NAME · YOUR BUSINESS ADDRESS';
const emailPrivacyUrl = () => `${APP_BASE}/legal/privacy`;
const emailFooterText = () => `${EMAIL_SENDER_LINE} · Privacy: ${emailPrivacyUrl()}`;
function emailFooterHtml(color = '#888', rule = '#3A2F33') {
  return `<p style="font-size:12px;color:${color};margin-top:24px;text-align:center;border-top:1px solid ${rule};padding-top:12px;line-height:1.5">${EMAIL_SENDER_LINE.replace(' · ', ' &middot; ')} &middot; Privacy: <a href="${emailPrivacyUrl()}" style="color:${color}">${emailPrivacyUrl()}</a></p>`;
}

// ── Rate Limiting ───────────────────────────────────────────────────────────

// Email verification: send a 6-digit CODE, not a magic link. A long tokenized
// verify-link to a young domain reads as phishing to Gmail, which accepts then
// silently drops it (Resend shows "delivered" but it never reaches the inbox).
// A code has no clickable credential link, so it lands normally. Store only the
// SHA-256 hash so a DB read can't replay the code.
// Returns true only when Resend accepted the message, so callers can tell the
// user when nothing went out instead of promising an inbox.
async function sendVerificationEmail(userId, email, env) {
  const code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1000000).padStart(6, '0');
  // USER-SCOPED hash: `token` is the table's PRIMARY KEY, so a bare sha256(code)
  // collides whenever two users draw the same 6-digit code → second INSERT throws
  // a PK violation → non-JSON 500 on signup. Salting with the user id makes every
  // stored hash unique per user.
  const codeHash = await sha256Hex(userId + ':' + code);
  const now = Math.floor(Date.now() / 1000);
  // The account is already created at this point; a DB error storing the code must
  // never 500 the signup. Log and bail — the user can just resend the code.
  try {
    // One live code per user: clear any prior unused codes first.
    await env.DB.prepare('DELETE FROM email_verification_tokens WHERE user_id=? AND used=0').bind(userId).run();
    // A fresh code starts with a fresh 5-miss count on every network. The
    // daily ceilings stay: resetting them here would give unlimited guesses
    // through Resend code.
    const missPrefix = `verify-miss:${userId}|`;
    await env.DB.prepare('DELETE FROM rate_limits WHERE substr(key, 1, ?) = ?').bind(missPrefix.length, missPrefix).run();
    // And a fresh 5-miss burn count for the code itself (plus its wrong-password
    // twin, see verifyCode). The account's 30-a-day try count is NOT reset: a
    // resend must never buy more guesses. Codes issued per day are capped too
    // (mayIssueCode), so guesses per day stay bounded at codes x misses.
    await env.DB.prepare('DELETE FROM rate_limits WHERE key = ?').bind(`verify-miss-code:${userId}`).run();
    await env.DB.prepare('DELETE FROM rate_limits WHERE key = ?').bind(`verify-miss-nopw:${userId}`).run();
    await env.DB.prepare('INSERT INTO email_verification_tokens (token, user_id, expires_at, used, created_at) VALUES (?, ?, ?, 0, ?)')
      .bind(codeHash, userId, now + 1800, now).run(); // 30-minute window
  } catch (e) {
    console.error('sendVerificationEmail: DB store failed', e.message);
    return false;
  }
  if (!env.RESEND_API_KEY) {
    // Local testing only: DEV_LOG_CODES=true prints the code when no email key is set.
    if (env.DEV_LOG_CODES === 'true') { console.log('[dev] verify code for', email, code); return true; }
    console.error('sendVerificationEmail: RESEND_API_KEY not set'); return false;
  }
  // Awaited so the send completes before the request ends (un-awaited fetches
  // get cancelled when the Worker returns). Errors logged, not thrown.
  try {
    const r = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: { 'Authorization': `Bearer ${env.RESEND_API_KEY}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        from: env.FROM_EMAIL || 'Subscription Graveyard <onboarding@resend.dev>',
        to: email,
        subject: `Your Subscription Graveyard code is ${code}`,
        text: `Your Subscription Graveyard verification code is: ${code}\n\nEnter it on the sign-in screen to finish setting up your account. It expires in 30 minutes.\n\nIf you didn't sign up for Subscription Graveyard, ignore this email.\n\n${emailFooterText()}`,
        html: emailLayout(EMAIL_THEME, {
          title: 'Your verification code',
          body: emailPara(EMAIL_THEME, 'Enter this code on the sign-in screen to finish setting up your Subscription Graveyard account:')
            + emailCode(EMAIL_THEME, code)
            + emailSmall(EMAIL_THEME, "This code expires in 30 minutes. If you didn't sign up for Subscription Graveyard, ignore this email."),
          footer: emailFooterHtml(EMAIL_THEME.muted, EMAIL_THEME.line),
        })
      })
    });
    if (!r.ok) { console.error('sendVerificationEmail: Resend FAIL', r.status, await r.text()); return false; }
    return true;
  } catch (e) { console.error('sendVerificationEmail threw', e.message); return false; }
}

// Most signup codes one account can be issued in a day, from every route and
// network together. A resend can't reset it. Past it no code is made and no
// mail goes out, and the route answers exactly as if one had. Fail-closed: a
// D1 error issues no code.
const CODES_ISSUED_PER_DAY = 5;
async function mayIssueCode(env, userId) {
  return !(await overLimit(env, `verify-codes-issued:${userId}`, CODES_ISSUED_PER_DAY, 86400));
}

const BAD_CODE_MSG = "That code is invalid or expired, or the password doesn't match. Already verified? Log in instead.";
// Most right-password, wrong-code misses one code takes; the last one burns it.
const VERIFY_MISSES_PER_CODE = 5;
// Every code check against one account per day, from every network, right or
// wrong password. Past it, checks are refused until the day rolls over.
const VERIFY_TRIES_PER_DAY = 30;
const DUMMY_PW_HASH = 'pbkdf2:00000000000000000000000000000000:0000000000000000000000000000000000000000000000000000000000000000';

// POST /api/auth/verify-code  body: { email, code, password } — finish email
// verification with the 6-digit code. Rate-limited (codes are low-entropy) and
// single-use. Sets the session cookie on success so the user is logged straight in.
// The password is required: signup on an unverified row
// replaces its password, so without this check someone could re-sign-up on the
// owner's address right after them and the owner's code would verify an account
// whose password the other person chose.
async function verifyCode(request, env, cors) {
  const { email, code, password } = (await readJson(request)) || {};
  const cleanEmail = String(email || '').trim().toLowerCase();
  const cleanCode = String(code || '').replace(/\D/g, '');
  if (!isValidEmail(cleanEmail) || cleanCode.length !== 6) return res({ error: 'Enter the 6-digit code from your email.' }, 400, cors);
  if (typeof password !== 'string' || !password || password.length > 200) {
    return res({ error: 'Enter your password along with the code.' }, 400, cors);
  }
  // Throttle guesses: 8/min per email + network, 30/min per network, plus the wrong-code budget below.
  // The per-address cap is counted per network, so a stranger hammering this
  // route with someone else's address can't use up the owner's tries.
  const emailLimited = await rateLimit(request, env, 'verify-code', 8, 60, `verify-code:${cleanEmail}|${await netKey(env, request)}`, cors);
  if (emailLimited) return emailLimited;
  const ipLimited = await rateLimit(request, env, 'verify-code-ip', 30, 60, null, cors);
  if (ipLimited) return ipLimited;

  // Unknown email, already-verified email and wrong code all get this same
  // 400. A distinct "already verified" 409 told anyone which emails had
  // accounts.
  const badCode = () => res({ error: BAD_CODE_MSG }, 400, cors);
  const user = await env.DB.prepare('SELECT id, email, email_verified, newsletter_consent, token_version, password_hash FROM users WHERE email = ?').bind(cleanEmail).first();
  // Every answer from here does one PBKDF2 run, so how long it takes never
  // says whether the address has a pending account.
  const dummyCheck = () => checkPw(password, DUMMY_PW_HASH).catch(() => false);
  if (!user) { await dummyCheck(); return badCode(); }
  // Already verified → DON'T issue a session. Minting a token here just because
  // the email is verified would be a password-free login bypass. A session is
  // only issued on a real code match below.
  if (user.email_verified) { await dummyCheck(); return badCode(); }
  // Guess budgets, only for a real unverified account, so junk requests
  // naming an address with no pending signup can't use them up.
  //   Per network (account + network): 5 tries per 30 minutes, 20 a day.
  //   Over these, that network is refused, so a stranger guessing at someone
  //   else's code spends only their own network's tries.
  //   Per account (every network): 30 tries a day, right or wrong password.
  //   Over it, every check is refused until the day rolls over. Never handed
  //   back, and a resent code doesn't reset it. A locked-out owner gets in
  //   with Forgot password (a used reset link verifies the account).
  //   Per code: 5 misses with the RIGHT password and a wrong code burn the
  //   code; Resend code issues a fresh one with a fresh count. A wrong password
  //   never counts here, so a stranger without the password can't burn it.
  // All of it is reserved before the code and password are checked (parallel
  // guesses can't race past it) and fails closed on a D1 error.
  const net = await netKey(env, request);
  const netKeys = [[`verify-miss:${user.id}|${net}`, 5, 1800], [`verify-miss-day:${user.id}|${net}`, 20, 86400]];
  const tryKey = `verify-try:${user.id}`;
  const budgets = [...netKeys, [tryKey, VERIFY_TRIES_PER_DAY, 86400]];
  for (let k = 0; k < budgets.length; k++) {
    if (await overLimit(env, budgets[k][0], budgets[k][1], budgets[k][2])) {
      for (let j = 0; j < k; j++) await dropNewest(env, budgets[j][0]);
      await dummyCheck();
      return badCode();
    }
  }
  const codeKey = `verify-miss-code:${user.id}`;
  const burnCode = async () => {
    try { await env.DB.prepare('UPDATE email_verification_tokens SET used=1 WHERE user_id=? AND used=0').bind(user.id).run(); }
    catch (e) { console.error('verify-code burn failed:', (e && e.message) || e); }
  };
  // Right and wrong passwords do the same work from here: one PBKDF2 run, one
  // counted hit (the burn count for a right password, a twin key that burns
  // nothing for a wrong one), one code lookup. A wrong code and a wrong
  // password get the same answer, so the answer never says the code was right.
  const pwOk = !!user.password_hash && await checkPw(password, user.password_hash).catch(() => false);
  let missN;
  try { missN = await hitCount(env, pwOk ? codeKey : `verify-miss-nopw:${user.id}`, 86400); }
  catch (e) { console.error('verify-code burn count failed (refusing):', (e && e.message) || e); return badCode(); }
  // New codes are stored user-scoped (sha256(userId+':'+code)). Codes emailed
  // before this fix were hashed bare, so accept the legacy hash too during the
  // transition window.
  const codeHash = await sha256Hex(user.id + ':' + cleanCode);
  const legacyHash = await sha256Hex(cleanCode);
  const now = Math.floor(Date.now() / 1000);
  // Scope the match to THIS user (user_id AND code hash). A bare hash lookup
  // collides across users who happen to share a 6-digit code.
  const row = await env.DB.prepare('SELECT token FROM email_verification_tokens WHERE user_id=? AND token IN (?,?) AND used=0 AND expires_at > ?')
    .bind(user.id, codeHash, legacyHash, now).first();
  // Parallel right-password tries past the per-code count never pass, even if
  // they looked the code up before the burn landed.
  const overCode = pwOk && missN > VERIFY_MISSES_PER_CODE;
  if (!row || !pwOk || overCode) {
    // Right password, wrong code: the 5th such miss burns the code.
    if (pwOk && missN >= VERIFY_MISSES_PER_CODE) await burnCode();
    return badCode();
  }
  // Both right: hand back the network tries and the burn count (the
  // account-wide try is kept).
  for (const [key] of netKeys) await dropNewest(env, key);
  await dropNewest(env, codeKey);
  // Atomic finish: verify only if the row is still exactly what was just
  // checked (still unverified, same password hash and token_version) AND the
  // matched code is still unused. A signup that swapped the password, or a
  // second request racing this one, changes 0 rows and gets the generic 400.
  const out = await env.DB.batch([
    env.DB.prepare(
      'UPDATE users SET email_verified=1, verified_at=? WHERE id=? AND email_verified=0 AND password_hash=? AND COALESCE(token_version,0)=? ' +
      'AND EXISTS (SELECT 1 FROM email_verification_tokens WHERE user_id=? AND token=? AND used=0 AND expires_at > ?)'
    ).bind(new Date().toISOString(), user.id, user.password_hash, user.token_version ?? 0, user.id, row.token, now),
    env.DB.prepare('UPDATE email_verification_tokens SET used=1 WHERE user_id=? AND used=0').bind(user.id),
  ]);
  if (!out?.[0]?.meta?.changes || !out?.[1]?.meta?.changes) return badCode();
  const token = await mintSession(user.id, user.token_version ?? 0, env);
  return resWithSession({ user: { id: user.id, email: user.email, newsletter_consent: user.newsletter_consent === 1 } }, token, cors);
}

// GET /api/auth/verify-email: the old magic-link route. Links stopped going out
// when verification switched to 6-digit codes, and every link
// expired long ago. It no longer verifies anything: a link that verified an
// unverified row without the password would reopen an account-takeover race (a
// re-signup replaces that row's password). It just points people to log in.
async function verifyEmail(url, env) {
  const base = APP_BASE || '/';
  return new Response(`<!DOCTYPE html><html><head><title>Link expired</title><meta name="viewport" content="width=device-width,initial-scale=1"/><style>body{font-family:-apple-system,sans-serif;background:#1C1719;color:#fff;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;text-align:center;padding:20px}a{color:#6EDBA8}h1{color:#FF6B57}</style></head><body><div><h1>This link has expired</h1><p>Log in with your email and password and we'll send you a fresh 6-digit code.</p><p><a href="${base}">Go to Subscription Graveyard</a></p></div></body></html>`, { headers: { 'Content-Type': 'text/html;charset=utf-8', 'Cache-Control': 'no-store' } });
}

// hitCount / overLimit / dropNewest live in ./lib/ratelimit.js.

// A caller's network as stored in rate-limit keys: a peppered hash, never the
// raw address. IPv6 is cut to its /64 first (see ipKey).
async function netKey(env, request) {
  return peppered(env, 'ip', ipKey(request));
}

// Wrong-password lockout, keyed by account AND network: someone guessing at an
// address locks out their own network only, so the real owner (on another
// network) still gets in with the right password. Each try is recorded BEFORE
// the password check, and a right password takes its own try back.
const LOGIN_TRIES = 5;          // tries per account + network per window
const LOGIN_WINDOW = 900;       // 15 min
// Wrong-password tries against ONE account from every network added together.
// A hard stop well above one network's 5, so a single guesser can't trip it,
// and guessing spread across many networks stays slow. A password reset
// clears it (clearPasswordTries), so the owner always has a way back in.
const LOGIN_ALL_TRIES = 50;
const LOGIN_ALL_WINDOW = 1800;  // 30 min
const lockKeyFor = async (env, emailLower, request) => `failed-login:${emailLower}|${await netKey(env, request)}`;
const allLockKey = (emailLower) => `failed-login-all:${emailLower}`;
const lockedOut = (cors) => res({ error: 'Too many failed attempts. Try again later, or use Forgot password to get back in now.' }, 429, { ...cors, 'Retry-After': String(LOGIN_WINDOW) });
// True when this try is over a lockout cap: the per-account + network one or
// the account-wide one. Call BEFORE checking the password. Used by login only
// (signed-in routes use signedInTryRefused). Fails closed on
// a D1 error (overLimit's default).
async function passwordTryRefused(env, emailLower, request) {
  const netK = await lockKeyFor(env, emailLower, request);
  if (await overLimit(env, netK, LOGIN_TRIES, LOGIN_WINDOW)) return true;
  if (await overLimit(env, allLockKey(emailLower), LOGIN_ALL_TRIES, LOGIN_ALL_WINDOW)) {
    await dropNewest(env, netK);
    return true;
  }
  return false;
}
// A right password hands its try back to both counts.
async function passwordTryOk(env, emailLower, request) {
  await dropNewest(env, await lockKeyFor(env, emailLower, request));
  await dropNewest(env, allLockKey(emailLower));
}
// Signed-in change-password and delete-account already need a valid session,
// so they skip the account-wide login count (a stranger filling it must not
// stop the owner from changing a password). They get their own cap instead:
// 5 wrong current passwords per user + network per 15 minutes, fail closed.
const signedInKeyFor = async (env, uid, request) => `pw-confirm:${uid}|${await netKey(env, request)}`;
async function signedInTryRefused(env, uid, request) {
  return overLimit(env, await signedInKeyFor(env, uid, request), LOGIN_TRIES, LOGIN_WINDOW);
}
async function signedInTryOk(env, uid, request) {
  await dropNewest(env, await signedInKeyFor(env, uid, request));
}
// Every wrong-password count for one account, from every network.
async function clearPasswordTries(env, emailLower) {
  try {
    const prefix = 'failed-login:' + emailLower + '|';
    await env.DB.prepare('DELETE FROM rate_limits WHERE substr(key, 1, ?) = ? OR key = ?')
      .bind(prefix.length, prefix, 'failed-login-all:' + emailLower).run();
  } catch (e) { console.error('lock clear failed:', (e && e.message) || e); }
}

// Called only when an email is about to go to a real account, so junk requests
// for an unknown address never touch anyone's budget. Charges the per-address
// cap (record-then-count, one batch), then the daily ceiling (one atomic
// upsert). False = skip the send. The caller answers exactly as if it had
// sent, so a cap never reveals an account.
async function mayMail(env, kind, emailLower, max, request) {
  // One network can cause at most MAIL_PER_NETWORK_DAY mails of each kind a
  // day, so a single sender naming many addresses can't spend the app's whole
  // daily ceiling and leave real signups and resets with no mail.
  const netDay = `${kind}-mail-net:${await netKey(env, request)}`;
  if (await overLimit(env, netDay, MAIL_PER_NETWORK_DAY, 86400, { failOpen: true })) {
    console.log(JSON.stringify({ evt: 'mail_skipped', kind, reason: 'per_network_day' }));
    return false;
  }
  if (await overLimit(env, `${kind}-email:${emailLower}`, MAIL_PER_ADDRESS, MAIL_PER_ADDRESS_WINDOW, { failOpen: true })) {
    await dropNewest(env, netDay);
    console.log(JSON.stringify({ evt: 'mail_skipped', kind, reason: 'per_address_cap' }));
    return false;
  }
  if (!(await withinMailCeiling(env, kind, max))) {
    await dropNewest(env, netDay);
    console.log(JSON.stringify({ evt: 'mail_skipped', kind, reason: 'daily_ceiling' }));
    return false;
  }
  return true;
}

// App-wide daily ceiling for one kind of auth mail. Reuses the renewal
// budget's daily_send_counts table under a prefixed key ('verify:2026-11-02'),
// so the renewal row (bare date) is never touched. One atomic upsert: two
// requests at once can't both read the same count (the charge and the room
// check are the same statement). Returns true while today's count is within
// `max`. Only called right before a real send (mayMail). Fails OPEN on a D1 error (logged): the per-IP and
// per-address limits, which fail closed, still stand, and a missing row must
// never lock every user out of sign-up or reset.
async function withinMailCeiling(env, kind, max) {
  const day = `${kind}:${new Date().toISOString().slice(0, 10)}`;
  try {
    const row = await env.DB.prepare(
      'INSERT INTO daily_send_counts (day, count) VALUES (?, 1) ON CONFLICT(day) DO UPDATE SET count = count + 1 RETURNING count'
    ).bind(day).first();
    return Number(row?.count || 0) <= max;
  } catch (e) {
    console.error('withinMailCeiling failed (allowing send)', kind, e && e.message);
    return true;
  }
}

// One cap, keyed by `customKey` or by `prefix` + the caller's network (hashed,
// IPv6 cut to its /64). Returns null when the request may go on, or the 429.
async function rateLimit(request, env, prefix, maxAttempts, windowSecs, customKey, cors = {}) {
  const key = customKey || `${prefix}:ip:${await netKey(env, request)}`;
  const now = Math.floor(Date.now() / 1000);
  await env.DB.prepare('DELETE FROM rate_limits WHERE expires_at < ?').bind(now).run();
  // A refused hit is taken back out, so hammering a capped route can't keep it capped forever.
  if (await overLimit(env, key, maxAttempts, windowSecs)) {
    return res({ error: 'Too many attempts. Please try again later.' }, 429, cors);
  }
  return null;
}

// ── Crypto: PBKDF2 password hashing ─────────────────────────────────────────

async function hashPw(pw) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const saltHex = [...salt].map(b => b.toString(16).padStart(2, '0')).join('');
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' }, key, 256);
  const hashHex = [...new Uint8Array(bits)].map(b => b.toString(16).padStart(2, '0')).join('');
  return `pbkdf2:${saltHex}:${hashHex}`;
}

async function checkPw(pw, stored) {
  const [, saltHex, hashHex] = stored.split(':');
  const salt = new Uint8Array(saltHex.match(/.{2}/g).map(h => parseInt(h, 16)));
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' }, key, 256);
  return [...new Uint8Array(bits)].map(b => b.toString(16).padStart(2, '0')).join('') === hashHex;
}

// ── Crypto: HS256 JWT ────────────────────────────────────────────────────────

function b64(str) { return btoa(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, ''); }
function unb64(str) { const p = str.replace(/-/g, '+').replace(/_/g, '/'); return atob(p + '='.repeat((4 - p.length % 4) % 4)); }

function requireSecret(secret) {
  // Refuse to sign or check logins without a real secret. A missing one would turn
  // into the word 'undefined', and anyone could forge a session.
  if (typeof secret !== 'string' || secret.length < 32) throw new Error('JWT_SECRET must be set to a random string of 32+ characters.');
}

async function makeJWT(payload, secret) {
  requireSecret(secret);
  const h = b64(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const p = b64(JSON.stringify(payload));
  const data = `${h}.${p}`;
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(data));
  return `${data}.${b64(String.fromCharCode(...new Uint8Array(sig)))}`;
}

// A malformed token (bad base64 or JSON) is just an invalid token. It must get a
// 401, not a 500: every 500 fires the optional alert webhook.
async function verifyJWT(token, secret) {
  try { return await verifyJWTStrict(token, secret); } catch { return null; }
}

async function verifyJWTStrict(token, secret) {
  requireSecret(secret);
  const parts = String(token || '').split('.');
  if (parts.length !== 3) return null;
  const [h, p, s] = parts;
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
  const valid = await crypto.subtle.verify('HMAC', key,
    Uint8Array.from(unb64(s), c => c.charCodeAt(0)),
    new TextEncoder().encode(`${h}.${p}`)
  );
  if (!valid) return null;
  const payload = JSON.parse(unb64(p));
  // A missing exp compared as undefined < n is false, which would make such a
  // token immortal. Every token this worker mints has one; require it.
  if (typeof payload.exp !== 'number' || payload.exp < Date.now() / 1000) return null;
  return payload;
}

// ── Auth middleware ──────────────────────────────────────────────────────────

async function requireAuth(request, env, cors = {}) {
  // Session cookie only. The old localStorage `Authorization: Bearer` path
  // is gone, so a Bearer header alone is a 401.
  const cookieJwt = readCookie(request, SESSION_COOKIE);
  if (!cookieJwt) throw res({ error: 'Unauthorized' }, 401, cors);
  const payload = await verifyJWT(cookieJwt, env.JWT_SECRET);
  if (!payload || typeof payload.sub !== 'string') throw res({ error: 'Invalid or expired token' }, 401, cors);
  // Verify token version matches (invalidates old tokens after password change)
  if (payload.tv !== undefined) {
    const user = await env.DB.prepare('SELECT token_version FROM users WHERE id=?').bind(payload.sub).first();
    if (!user || (user.token_version ?? 0) !== payload.tv) throw res({ error: 'Token revoked' }, 401, cors);
  }
  return payload.sub;
}

// POST /api/auth/logout: clears the cookie. Subscription Graveyard keeps no
// server-side session list, so there is nothing else to revoke here; a
// password change or reset still ends every session via token_version.
function logout(cors) {
  const r = res({ ok: true }, 200, cors);
  r.headers.append('Set-Cookie', clearSessionCookie());
  return r;
}

// ── Auth routes ──────────────────────────────────────────────────────────────

async function signup(request, env, cors) {
  const reqBody = await readJson(request);
  if (!reqBody) return badBody(cors);
  const { email, password, newsletter_consent = false } = reqBody;
  const emailLower = String(email || '').trim().toLowerCase();
  if (!isValidEmail(emailLower)) {
    return res({ error: 'A valid email is required.' }, 400, cors);
  }
  if (!isValidPassword(password)) {
    return res({ error: 'Password must be 10-200 characters.' }, 400, cors);
  }
  // Mail caps (mayMail) are charged only when a code is really about to go
  // out. A capped send is skipped silently and the answer is the normal one,
  // so it never reveals an account. They can use Resend code later.
  const existing = await env.DB.prepare('SELECT id, email_verified FROM users WHERE email = ?').bind(emailLower).first();
  if (existing) {
    if (!existing.email_verified) {
      // Nobody has proved they own this address yet. The newest signer-up
      // takes over the credentials and gets a fresh code; entering it is what
      // proves ownership. Before this, a row squatted by someone else kept ITS
      // password after the real owner verified (pre-hijack account takeover).
      // The password is swapped only when a fresh code really went out. A
      // capped or failed send leaves the row alone: otherwise anyone could
      // re-submit signup for an address and quietly break the code its owner
      // is still holding (their password would stop matching).
      const hash = await hashPw(password);
      let sent = true;
      if (await mayMail(env, 'verify', emailLower, VERIFY_MAIL_DAILY, request) && await mayIssueCode(env, existing.id)) {
        sent = await sendVerificationEmail(existing.id, emailLower, env);
        if (sent) {
          await env.DB.prepare('UPDATE users SET password_hash=?, has_password=1, token_version=COALESCE(token_version,0)+1 WHERE id=? AND email_verified=0').bind(hash, existing.id).run();
        }
      }
      return res({ ok: true, awaiting_verification: true, email: emailLower, email_sent: sent, message: 'Check your inbox to verify your email before logging in.' }, 200, cors);
    }
    // Don't leak account existence. Burn PBKDF2 cycles to match timing and
    // answer with the exact shape of a fresh signup.
    await hashPw(password);
    return res({ ok: true, awaiting_verification: true, email: emailLower, email_sent: true, message: 'Check your inbox to verify your email before logging in.' }, 200, cors);
  }

  const id = crypto.randomUUID();
  const hash = await hashPw(password);
  const now = new Date().toISOString();
  await env.DB.prepare(
    'INSERT INTO users (id,email,password_hash,newsletter_consent,newsletter_consent_at,currency,created_at) VALUES (?,?,?,?,?,?,?)'
  ).bind(id, emailLower, hash, newsletter_consent ? 1 : 0, newsletter_consent ? now : null, 'USD', now).run();

  const emailSent = (await mayMail(env, 'verify', emailLower, VERIFY_MAIL_DAILY, request) && await mayIssueCode(env, id))
    ? await sendVerificationEmail(id, emailLower, env) : true;
  // Optional operator ping on each signup (SIGNUP_WEBHOOK_URL). Off when unset.
  await notifySignup(env, 'subscription-graveyard', emailLower, newsletter_consent === true);

  return res({ ok: true, awaiting_verification: true, email: emailLower, email_sent: emailSent, message: 'Check your inbox to verify your email before logging in.' }, 200, cors);
}

async function resendVerification(request, env, cors) {
  const { email } = (await readJson(request)) || {};
  if (!email) return res({ ok: true }, 200, cors);
  const emailLower = String(email).trim().toLowerCase();
  if (!isValidEmail(emailLower)) return res({ ok: true }, 200, cors);
  const emailLimited = await rateLimit(request, env, 'verify-resend', 1, 60, `verify-resend:${emailLower}`, cors);
  if (emailLimited) return emailLimited;
  const ipLimited = await rateLimit(request, env, 'verify-resend-ip', 10, 60, null, cors);
  if (ipLimited) return ipLimited;
  const user = await env.DB.prepare('SELECT id, email_verified FROM users WHERE email = ?').bind(emailLower).first();
  // An unknown or already-verified email still reads as sent (no enumeration);
  // only a real send that Resend refused reports email_sent:false.
  let emailSent = true;
  // Shares the 'verify' per-address count and daily ceiling with signup. A
  // capped send is skipped and still reads as sent.
  if (user && !user.email_verified && await mayMail(env, 'verify', emailLower, VERIFY_MAIL_DAILY, request) && await mayIssueCode(env, user.id)) {
    emailSent = await sendVerificationEmail(user.id, emailLower, env);
  }
  return res({ ok: true, email_sent: emailSent, message: 'If that account exists and needs verification, an email has been sent.' }, 200, cors);
}

// Optional signup notification to the operator. Set SIGNUP_WEBHOOK_URL and
// SIGNUP_WEBHOOK_SECRET to get a POST on each signup (the secret rides in the
// X-Signup-Secret header). Must be awaited: an un-awaited fetch is cancelled when
// the response returns.
async function notifySignup(env, appName, email, appNewsletterConsent) {
  if (!env.SIGNUP_WEBHOOK_URL || !env.SIGNUP_WEBHOOK_SECRET) return;
  await fetch(env.SIGNUP_WEBHOOK_URL, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Signup-Secret': env.SIGNUP_WEBHOOK_SECRET,
    },
    body: JSON.stringify({
      app_name: appName,
      email: (email || '').toLowerCase(),
      app_newsletter_consent: !!appNewsletterConsent,
      ss_newsletter_consent: false,
      timestamp: new Date().toISOString(),
    }),
  }).catch(() => {});
}

async function login(request, env, cors) {
  const reqBody = await readJson(request);
  if (!reqBody) return badBody(cors);
  const { email, password } = reqBody;
  const emailLower = String(email || '').trim().toLowerCase();
  // Length validation runs BEFORE dummy-hash so a 10MB body can't burn PBKDF2 cycles.
  if (!isValidEmail(emailLower) || !isValidPassword(password)) {
    return res({ error: 'Invalid email or password' }, 401, cors);
  }
  const DUMMY_HASH = 'pbkdf2:00000000000000000000000000000000:0000000000000000000000000000000000000000000000000000000000000000';
  // Wrong-password lockout (see passwordTryRefused): per account + network,
  // plus a higher cap across all networks. The try is recorded before the
  // password check, so parallel guesses can't race past it. It is keyed by the
  // address typed, whether or not an account exists, so it reveals nothing.
  if (await passwordTryRefused(env, emailLower, request)) {
    await secLog(env, request, 'login_fail', { email: emailLower });
    return lockedOut(cors);
  }
  // Explicit column list, not SELECT *: the login path is the last place a
  // future sensitive column should be able to ride along by accident. These
  // six are every field this function touches.
  const user = await env.DB.prepare(
    'SELECT id, email, password_hash, email_verified, token_version, newsletter_consent FROM users WHERE email = ?'
  ).bind(emailLower).first();
  // Constant-time compare: always run PBKDF2 even if user not found, so attacker can't time-enumerate emails
  const storedHash = user?.password_hash || DUMMY_HASH;
  const pwValid = await checkPw(password, storedHash);
  if (!user || !pwValid) {
    await secLog(env, request, 'login_fail', { email: emailLower });
    return res({ error: 'Invalid email or password' }, 401, cors);
  }
  // A correct password gives back only its own reserved try. Wrong tries keep
  // counting, so the owner logging in never resets someone else's guessing budget.
  await passwordTryOk(env, emailLower, request);
  if (!user.email_verified) {
    return res({ error: 'Please verify your email before logging in.', code: 'email_not_verified', email: user.email }, 403, cors);
  }
  const token = await mintSession(user.id, user.token_version, env);
  await secLog(env, request, 'login_ok', { uid: user.id });
  return resWithSession({ user: { id: user.id, email: user.email, newsletter_consent: user.newsletter_consent === 1 } }, token, cors);
}

async function resetRequest(request, env, cors, ctx) {
  const { email } = (await readJson(request)) || {};
  const emailLower = String(email || '').trim().toLowerCase();
  // Identical response shape regardless of email validity / existence — no enumeration.
  if (!isValidEmail(emailLower)) return res({ success: true }, 200, cors);
  const user = await env.DB.prepare('SELECT id FROM users WHERE email = ?').bind(emailLower).first();
  if (!user) return res({ success: true }, 200, cors);
  // Per-address cap (3 per 15 min) and daily ceiling, charged only for a real
  // send. Every outcome is the same generic success, so none reveals an account.
  if (!(await mayMail(env, 'reset', emailLower, RESET_MAIL_DAILY, request))) return res({ success: true }, 200, cors);

  // Store the SHA-256 of the token at rest; mail the raw token.
  const rawToken = [...crypto.getRandomValues(new Uint8Array(32))].map(b => b.toString(16).padStart(2, '0')).join('');
  const tokenHash = await sha256Hex(rawToken);
  const expires = new Date(Date.now() + 3600000).toISOString();
  await env.DB.prepare('INSERT OR REPLACE INTO reset_tokens (token,user_id,expires_at,used) VALUES (?,?,?,0)')
    .bind(tokenHash, user.id, expires).run();

  if (!env.RESEND_API_KEY && env.DEV_LOG_CODES === 'true') console.log('[dev] reset link:', `${APP_BASE}/reset/${rawToken}`);
  if (env.RESEND_API_KEY) {
    // /reset/<token>, NOT ?reset=<token>. Mail transfer agents quoted-printable
    // encode the body, and "=" is the QP escape character: the link arrives with
    // the "=" and the next two characters replaced by a control byte, so the
    // token is corrupted and a locked-out user can never get back in. Proven on
    // a real delivered email:
    //   sent    .../?reset=1a2b00f74d...
    //   arrived ...?reset\x041a00f74d...
    // A path segment has no "=" for QP to eat.
    const resetUrl = `${APP_BASE}/reset/${rawToken}`;
    // Sent after the response (waitUntil) so a real account and an unknown
    // address answer in the same time. Timing used to tell them apart.
    const send = fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: { 'Authorization': `Bearer ${env.RESEND_API_KEY}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        from: env.FROM_EMAIL || 'Subscription Graveyard <onboarding@resend.dev>',
        to: emailLower,
        subject: 'Reset your Subscription Graveyard password',
        text: `Reset your Subscription Graveyard password\n\nOpen this link to reset your password. It expires in 1 hour.\n${resetUrl}\n\nIf you didn't request this, ignore this email.\n\n${emailFooterText()}`,
        html: emailLayout(EMAIL_THEME, {
          title: 'Reset your password',
          body: emailPara(EMAIL_THEME, 'Tap below to reset your Subscription Graveyard password. This link expires in 1 hour.')
            + emailButton(EMAIL_THEME, resetUrl, 'Reset password')
            + emailSmall(EMAIL_THEME, "If you didn't request this, ignore this email."),
          footer: emailFooterHtml(EMAIL_THEME.muted, EMAIL_THEME.line),
        })
      })
    }).catch(e => console.error('reset mail failed', e && e.message));
    if (ctx && typeof ctx.waitUntil === 'function') ctx.waitUntil(send); else await send;
  }
  return res({ success: true }, 200, cors);
}

async function resetConfirm(request, env, cors) {
  const reqBody = await readJson(request);
  if (!reqBody) return badBody(cors);
  const { token, password } = reqBody;
  if (!token || typeof token !== 'string' || token.length > 256) {
    return res({ error: 'Invalid or expired reset link' }, 400, cors);
  }
  if (!isValidPassword(password)) {
    return res({ error: 'Password must be 10-200 characters.' }, 400, cors);
  }
  const tokenHash = await sha256Hex(token);
  const rt = await env.DB.prepare('SELECT * FROM reset_tokens WHERE token=? AND used=0').bind(tokenHash).first();
  if (!rt || new Date(rt.expires_at) < new Date()) {
    return res({ error: 'Invalid or expired reset link' }, 400, cors);
  }
  const hash = await hashPw(password);
  // Claim the link in one statement: two requests racing with the same link
  // can't both get through. Then every other reset link for this user dies too.
  const claim = await env.DB.prepare('UPDATE reset_tokens SET used=1 WHERE token=? AND used=0').bind(tokenHash).run();
  if (!claim?.meta?.changes) return res({ error: 'Invalid or expired reset link' }, 400, cors);
  await env.DB.batch([
    // Opening the emailed link proved the inbox, so the account is verified too.
    env.DB.prepare('UPDATE users SET password_hash=?, has_password=1, token_version=COALESCE(token_version,0)+1, email_verified=1, verified_at=COALESCE(verified_at, ?) WHERE id=?').bind(hash, new Date().toISOString(), rt.user_id),
    env.DB.prepare('UPDATE reset_tokens SET used=1 WHERE user_id=?').bind(rt.user_id),
  ]);
  const user = await env.DB.prepare('SELECT id,email,newsletter_consent,token_version FROM users WHERE id=?').bind(rt.user_id).first();
  if (!user) return res({ error: 'Invalid or expired reset link' }, 400, cors);
  // The owner proved the inbox, so earlier wrong-password counts are cleared.
  await clearPasswordTries(env, String(user.email).toLowerCase());
  await secLog(env, request, 'password_reset', { uid: rt.user_id });
  const jwt = await mintSession(user.id, user.token_version, env);
  return resWithSession({ user: { id: user.id, email: user.email, newsletter_consent: user.newsletter_consent === 1 } }, jwt, cors);
}

// ── Profile routes ──────────────────────────────────────────────────────────

async function getProfile(uid, env, cors, request) {
  const u = await env.DB.prepare('SELECT id,email,currency,newsletter_consent,timezone FROM users WHERE id=?').bind(uid).first();
  if (!u) return res({ error: 'Not found' }, 404, cors);
  // Backfill the timezone the browser reports, so renewal warnings go out on
  // the user's calendar day. Only writes when it changed, and a failure here
  // must never break loading the app.
  const tz = request && request.headers ? request.headers.get('X-Timezone') : null;
  if (tz && tz !== u.timezone && isValidTimezone(tz)) {
    try {
      await env.DB.prepare('UPDATE users SET timezone=? WHERE id=?').bind(tz, uid).run();
    } catch (e) { /* non-fatal */ }
  }
  return res({ id: u.id, email: u.email, currency: u.currency, newsletter_consent: u.newsletter_consent === 1 }, 200, cors);
}

// Only accept a real IANA zone name — this string is user-controlled and is
// fed to Intl later. Anything unrecognised is dropped rather than stored.
function isValidTimezone(tz) {
  if (typeof tz !== 'string' || tz.length > 64 || !/^[A-Za-z0-9_+\-\/]+$/.test(tz)) return false;
  try { new Intl.DateTimeFormat('en-CA', { timeZone: tz }); return true; } catch (e) { return false; }
}
// "Today" on the user's wall calendar, not the server's.
function localToday(tz) {
  try { return new Intl.DateTimeFormat('en-CA', { timeZone: tz || 'UTC' }).format(new Date()); }
  catch (e) { return new Date().toISOString().slice(0, 10); }
}

async function updateProfile(uid, request, env, cors) {
  const body = await readJson(request);
  if (!body) return badBody(cors);
  const sets = [], vals = [];
  if ('currency' in body) {
    if (typeof body.currency !== 'string' || body.currency.length > 8) {
      return res({ error: 'Invalid currency' }, 400, cors);
    }
    sets.push('currency=?'); vals.push(body.currency);
  }
  if ('newsletter_consent' in body) {
    sets.push('newsletter_consent=?'); vals.push(body.newsletter_consent ? 1 : 0);
    sets.push('newsletter_consent_at=?'); vals.push(body.newsletter_consent ? new Date().toISOString() : null);
  }
  if (sets.length) await env.DB.prepare(`UPDATE users SET ${sets.join(',')} WHERE id=?`).bind(...vals, uid).run();
  return res({ success: true }, 200, cors);
}

async function changePassword(uid, request, env, cors) {
  const reqBody = await readJson(request);
  if (!reqBody) return badBody(cors);
  const { current_password, password } = reqBody;
  if (!current_password || typeof current_password !== 'string' || current_password.length > 200) {
    return res({ error: 'Current password required' }, 400, cors);
  }
  if (!isValidPassword(password)) {
    return res({ error: 'New password must be 10-200 characters.' }, 400, cors);
  }
  const user = await env.DB.prepare('SELECT email, password_hash FROM users WHERE id=?').bind(uid).first();
  if (!user) return res({ error: 'Current password is incorrect' }, 401, cors);
  // Its own per-user + network cap, so a stolen session can't be used to guess the password.
  if (await signedInTryRefused(env, uid, request)) return lockedOut(cors);
  if (!user.password_hash || !(await checkPw(current_password, user.password_hash).catch(() => false))) {
    return res({ error: 'Current password is incorrect' }, 401, cors);
  }
  await signedInTryOk(env, uid, request);
  // A password change also kills any reset link still sitting in an inbox.
  await env.DB.batch([
    env.DB.prepare('UPDATE users SET password_hash=?, has_password=1, token_version=COALESCE(token_version,0)+1 WHERE id=?').bind(await hashPw(password), uid),
    env.DB.prepare('UPDATE reset_tokens SET used=1 WHERE user_id=?').bind(uid),
  ]);
  await secLog(env, request, 'password_change', { uid });
  // The bump revokes every old session, including this one. Hand back a fresh
  // token so the person who just changed their password stays logged in.
  const fresh = await env.DB.prepare('SELECT token_version FROM users WHERE id=?').bind(uid).first();
  const token = await mintSession(uid, fresh?.token_version, env);
  return resWithSession({ success: true }, token, cors);
}

// Account delete needs a fresh proof, so a stolen JWT alone can't wipe data.
// The proof is the account's current password.
async function deleteAccount(uid, request, env, cors) {
  const body = await readJson(request);
  if (!body) return badBody(cors);
  const { current_password } = body;
  const user = await env.DB.prepare('SELECT email, password_hash FROM users WHERE id=?').bind(uid).first();
  if (!user) return res({ error: 'Not found' }, 404, cors);
  if (!current_password || typeof current_password !== 'string' || current_password.length > 200) {
    return res({ error: 'Current password required to delete account' }, 400, cors);
  }
  // Its own per-user + network cap, so a stolen session can't be used to guess the password.
  if (await signedInTryRefused(env, uid, request)) return lockedOut(cors);
  const ok = !!user.password_hash && await checkPw(current_password, user.password_hash).catch(() => false);
  if (!ok) return res({ error: 'Current password is incorrect' }, 401, cors);
  await signedInTryOk(env, uid, request);
  await env.DB.batch([
    env.DB.prepare('DELETE FROM renewal_watchlist WHERE user_id=?').bind(uid),
    env.DB.prepare('DELETE FROM death_row WHERE user_id=?').bind(uid),
    env.DB.prepare('DELETE FROM subscriptions WHERE user_id=?').bind(uid),
    env.DB.prepare('DELETE FROM reset_tokens WHERE user_id=?').bind(uid),
    env.DB.prepare('DELETE FROM email_verification_tokens WHERE user_id=?').bind(uid),
    env.DB.prepare('DELETE FROM users WHERE id=?').bind(uid),
  ]);
  await clearPasswordTries(env, String(user.email).toLowerCase());
  try {
    const pre = `pw-confirm:${uid}|`;
    await env.DB.prepare('DELETE FROM rate_limits WHERE substr(key, 1, ?) = ?').bind(pre.length, pre).run();
  } catch (e) { console.error('pw-confirm clear failed:', (e && e.message) || e); }
  await secLog(env, request, 'account_delete', { uid });
  const out = res({ success: true }, 200, cors);
  out.headers.append('Set-Cookie', clearSessionCookie());
  return out;
}

// GDPR Article 15 / 20 — data export. Returns user profile + all owned rows.
async function exportAccount(uid, env, cors) {
  const user = await env.DB.prepare(
    'SELECT id, email, currency, timezone, newsletter_consent, newsletter_consent_at, created_at FROM users WHERE id=?'
  ).bind(uid).first();
  if (!user) return res({ error: 'Not found' }, 404, cors);
  const subs = await env.DB.prepare('SELECT * FROM subscriptions WHERE user_id=?').bind(uid).all();
  const deathRow = await env.DB.prepare('SELECT * FROM death_row WHERE user_id=?').bind(uid).all();
  const watchlist = await env.DB.prepare('SELECT * FROM renewal_watchlist WHERE user_id=?').bind(uid).all();
  return res({
    exported_at: new Date().toISOString(),
    user,
    subscriptions: subs.results || [],
    death_row: deathRow.results || [],
    watchlist: watchlist.results || [],
  }, 200, cors);
}

// ── Subscription routes (graveyard) ─────────────────────────────────────────

async function getSubs(uid, env, cors) {
  const r = await env.DB.prepare(
    'SELECT * FROM subscriptions WHERE user_id=? ORDER BY cancelled_date DESC'
  ).bind(uid).all();
  return res(r.results || [], 200, cors);
}

// Per-account ceilings, Pro included, so one account can't fill the database.
// Free accounts stop at FREE_LIMIT in each list (the upgrade answer).
const FREE_LIMIT = 5;
const MAX_BURIALS = 2000;
const MAX_DEATH_ROW = 500;
const burialsFull = (cors) => res({ error: `Your graveyard holds up to ${MAX_BURIALS.toLocaleString('en-US')} subscriptions. Delete an old one to bury another.` }, 400, cors);
const proRequired = (feature, cors) => res({
  error: 'Pro required',
  feature,
}, 402, cors);

async function addSub(uid, request, env, cors) {
  if (!hasProAccess()) {
    const count = await env.DB.prepare('SELECT COUNT(*) as n FROM subscriptions WHERE user_id=?').bind(uid).first();
    if (count.n >= FREE_BURIALS) {
      return res({
        error: 'Pro required',
        feature: 'unlimited-burials',
      }, 402, cors);
    }
  }
  const reqBody = await readJson(request);
  if (!reqBody) return badBody(cors);
  const { name, monthly_cost, category = 'other', cancelled_date, started_date, cancel_reason } = reqBody;
  if (!name || !monthly_cost || !cancelled_date) {
    return res({ error: 'Name, monthly cost, and cancellation date required' }, 400, cors);
  }
  if (typeof name !== 'string' || name.length > 200) return res({ error: 'Invalid name' }, 400, cors);
  if (typeof monthly_cost !== 'number' || !isFinite(monthly_cost) || monthly_cost <= 0 || monthly_cost > 1000000) {
    return res({ error: 'monthly_cost must be a positive number under 1,000,000' }, 400, cors);
  }
  if (!ALLOWED_CATEGORIES.includes(category)) return res({ error: 'Invalid category' }, 400, cors);
  if (cancel_reason && (typeof cancel_reason !== 'string' || cancel_reason.length > 2000)) {
    return res({ error: 'cancel_reason too long' }, 400, cors);
  }
  if (!isRealDate(cancelled_date)) {
    return res({ error: 'cancelled_date must be YYYY-MM-DD' }, 400, cors);
  }
  if (started_date && !isRealDate(started_date)) {
    return res({ error: 'started_date must be YYYY-MM-DD' }, 400, cors);
  }
  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  // Count and insert in one statement, so parallel requests can't pass the
  // free 5 or the per-account ceiling.
  const isPro = hasProAccess();
  const added = await env.DB.prepare(
    `INSERT INTO subscriptions (id,user_id,name,monthly_cost,category,cancelled_date,started_date,cancel_reason,created_at)
     SELECT ?,?,?,?,?,?,?,?,? WHERE (SELECT COUNT(*) FROM subscriptions WHERE user_id=?) < ?`
  ).bind(id, uid, name, monthly_cost, category, cancelled_date, started_date || null, cancel_reason || null, now, uid, isPro ? MAX_BURIALS : FREE_LIMIT).run();
  if ((added?.meta?.changes ?? 0) !== 1) return isPro ? burialsFull(cors) : proRequired('unlimited-burials', cors);
  return res({ id, name, monthly_cost, category, cancelled_date, started_date, cancel_reason, created_at: now }, 200, cors);
}

async function updateSub(uid, subId, request, env, cors) {
  const existing = await env.DB.prepare('SELECT id FROM subscriptions WHERE id=? AND user_id=?').bind(subId, uid).first();
  if (!existing) return res({ error: 'Not found' }, 404, cors);
  const body = await readJson(request);
  if (!body) return badBody(cors);
  if ('monthly_cost' in body) {
    const n = body.monthly_cost;
    if (typeof n !== 'number' || !isFinite(n) || n <= 0 || n > 1000000) return res({ error: 'Invalid monthly_cost' }, 400, cors);
  }
  if ('name' in body && (typeof body.name !== 'string' || body.name.length > 200)) return res({ error: 'Invalid name' }, 400, cors);
  if ('category' in body && !ALLOWED_CATEGORIES.includes(body.category)) return res({ error: 'Invalid category' }, 400, cors);
  if ('cancelled_date' in body && !isRealDate(body.cancelled_date)) return res({ error: 'cancelled_date must be YYYY-MM-DD' }, 400, cors);
  if ('started_date' in body && body.started_date !== null && body.started_date !== '' && !isRealDate(body.started_date)) return res({ error: 'started_date must be YYYY-MM-DD' }, 400, cors);
  if ('cancel_reason' in body && body.cancel_reason !== null && (typeof body.cancel_reason !== 'string' || body.cancel_reason.length > 2000)) return res({ error: 'cancel_reason too long' }, 400, cors);
  const sets = [], vals = [];
  for (const field of ['name', 'monthly_cost', 'category', 'cancelled_date', 'started_date', 'cancel_reason']) {
    if (field in body) { sets.push(`${field}=?`); vals.push(body[field]); }
  }
  if (sets.length) await env.DB.prepare(`UPDATE subscriptions SET ${sets.join(',')} WHERE id=? AND user_id=?`).bind(...vals, subId, uid).run();
  return res({ success: true }, 200, cors);
}

async function deleteSub(uid, subId, env, cors) {
  const existing = await env.DB.prepare('SELECT id FROM subscriptions WHERE id=? AND user_id=?').bind(subId, uid).first();
  if (!existing) return res({ error: 'Not found' }, 404, cors);
  await env.DB.prepare('DELETE FROM subscriptions WHERE id=? AND user_id=?').bind(subId, uid).run();
  return res({ success: true }, 200, cors);
}

// ── Death Row routes ────────────────────────────────────────────────────────

async function getDeathRow(uid, env, cors) {
  const r = await env.DB.prepare(
    'SELECT * FROM death_row WHERE user_id=? ORDER BY created_at DESC'
  ).bind(uid).all();
  return res(r.results || [], 200, cors);
}

async function addDeathRow(uid, request, env, cors) {
  if (!hasProAccess()) {
    const count = await env.DB.prepare('SELECT COUNT(*) as n FROM death_row WHERE user_id=?').bind(uid).first();
    if (count.n >= FREE_LAST_RITES) {
      return res({
        error: 'Pro required',
        feature: 'unlimited-death-row',
      }, 402, cors);
    }
  }
  const reqBody = await readJson(request);
  if (!reqBody) return badBody(cors);
  const { name, monthly_cost, category = 'other', notes } = reqBody;
  if (!name || !monthly_cost) {
    return res({ error: 'Name and monthly cost required' }, 400, cors);
  }
  if (typeof name !== 'string' || name.length > 200) return res({ error: 'Invalid name' }, 400, cors);
  if (typeof monthly_cost !== 'number' || !isFinite(monthly_cost) || monthly_cost <= 0 || monthly_cost > 1000000) {
    return res({ error: 'monthly_cost must be a positive number under 1,000,000' }, 400, cors);
  }
  if (!ALLOWED_CATEGORIES.includes(category)) return res({ error: 'Invalid category' }, 400, cors);
  if (notes && (typeof notes !== 'string' || notes.length > 2000)) return res({ error: 'notes too long' }, 400, cors);
  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  // Count and insert in one statement (see addSub).
  const isPro = hasProAccess();
  const added = await env.DB.prepare(
    `INSERT INTO death_row (id,user_id,name,monthly_cost,category,notes,created_at)
     SELECT ?,?,?,?,?,?,? WHERE (SELECT COUNT(*) FROM death_row WHERE user_id=?) < ?`
  ).bind(id, uid, name, monthly_cost, category, notes || null, now, uid, isPro ? MAX_DEATH_ROW : FREE_LIMIT).run();
  if ((added?.meta?.changes ?? 0) !== 1) {
    return isPro
      ? res({ error: `Death Row holds up to ${MAX_DEATH_ROW} subscriptions. Execute or pardon one to add another.` }, 400, cors)
      : proRequired('unlimited-death-row', cors);
  }
  return res({ id, name, monthly_cost, category, notes, created_at: now }, 200, cors);
}

async function deleteDeathRow(uid, drId, env, cors) {
  const existing = await env.DB.prepare('SELECT id FROM death_row WHERE id=? AND user_id=?').bind(drId, uid).first();
  if (!existing) return res({ error: 'Not found' }, 404, cors);
  await env.DB.prepare('DELETE FROM death_row WHERE id=? AND user_id=?').bind(drId, uid).run();
  return res({ success: true }, 200, cors);
}

async function executeDeathRow(uid, drId, request, env, cors) {
  const item = await env.DB.prepare('SELECT * FROM death_row WHERE id=? AND user_id=?').bind(drId, uid).first();
  if (!item) return res({ error: 'Not found' }, 404, cors);

  if (!hasProAccess()) {
    const count = await env.DB.prepare('SELECT COUNT(*) as n FROM subscriptions WHERE user_id=?').bind(uid).first();
    if (count.n >= FREE_BURIALS) {
      return res({
        error: 'Pro required',
        feature: 'unlimited-burials',
      }, 402, cors);
    }
  }

  const { cancelled_date, cancel_reason } = (await readJson(request)) || {};
  if (cancelled_date && !isRealDate(cancelled_date)) {
    return res({ error: 'cancelled_date must be YYYY-MM-DD' }, 400, cors);
  }
  if (cancel_reason && (typeof cancel_reason !== 'string' || cancel_reason.length > 2000)) {
    return res({ error: 'cancel_reason too long' }, 400, cors);
  }
  const id = crypto.randomUUID();
  const now = new Date().toISOString();

  // Count and insert in one statement, and only remove the Death Row item when
  // the burial really went in (one transaction).
  const isPro = hasProAccess();
  const [added] = await env.DB.batch([
    env.DB.prepare(
      `INSERT INTO subscriptions (id,user_id,name,monthly_cost,category,cancelled_date,cancel_reason,created_at)
       SELECT ?,?,?,?,?,?,?,? WHERE (SELECT COUNT(*) FROM subscriptions WHERE user_id=?) < ?`
    ).bind(id, uid, item.name, item.monthly_cost, item.category, cancelled_date || now.slice(0, 10), cancel_reason || item.notes || null, now, uid, isPro ? MAX_BURIALS : FREE_LIMIT),
    env.DB.prepare('DELETE FROM death_row WHERE id=? AND user_id=? AND EXISTS (SELECT 1 FROM subscriptions WHERE id=? AND user_id=?)').bind(drId, uid, id, uid),
  ]);
  if ((added?.meta?.changes ?? 0) !== 1) return isPro ? burialsFull(cors) : proRequired('unlimited-burials', cors);

  return res({ id, name: item.name, monthly_cost: item.monthly_cost, category: item.category, cancelled_date: cancelled_date || now.slice(0, 10), created_at: now }, 200, cors);
}

// ── Pro-only Renewal Watchlist ──────────────────────────────────────────────

function requirePro(featureId, cors) {
  if (hasProAccess()) return null;
  return res({
    error: 'Pro required',
    feature: featureId,
  }, 402, cors);
}

// Validate user-supplied URL: must be http(s), reasonable length. Defends
// against javascript: schemes embedded in renewal warning emails.
function isValidUrl(s) {
  if (typeof s !== 'string') return false;
  if (s.length === 0 || s.length > 500) return false;
  return /^https?:\/\//i.test(s);
}

async function getWatchlist(uid, env, cors) {
  const blocked = requirePro('renewal-watchlist', cors);
  if (blocked) return blocked;
  const items = await env.DB.prepare(
    'SELECT id, name, monthly_cost, category, next_renewal_date, warning_days, cancel_url, notes, last_warned_at, billing_cycle, reminder_mode, created_at FROM renewal_watchlist WHERE user_id=? ORDER BY next_renewal_date ASC'
  ).bind(uid).all();
  return res({ items: items.results || [] }, 200, cors);
}

async function addWatchlist(uid, request, env, cors) {
  const blocked = requirePro('renewal-watchlist', cors);
  if (blocked) return blocked;
  const body = (await readJson(request)) || {};
  const { name, monthly_cost, category = 'other', next_renewal_date, warning_days = '7,1', cancel_url = null, notes = null, billing_cycle = 'monthly', reminder_mode = 'cancel' } = body;
  if (!ALLOWED_CYCLES.includes(billing_cycle)) return res({ error: 'billing_cycle must be monthly, quarterly, annual, or weekly' }, 400, cors);
  if (!ALLOWED_REMINDER_MODES.includes(reminder_mode)) return res({ error: 'reminder_mode must be cancel or negotiate' }, 400, cors);
  if (!name || typeof monthly_cost !== 'number' || !next_renewal_date) {
    return res({ error: 'name, monthly_cost (number), next_renewal_date required' }, 400, cors);
  }
  if (typeof name !== 'string' || name.length > 200) return res({ error: 'Invalid name' }, 400, cors);
  if (!isFinite(monthly_cost) || monthly_cost <= 0 || monthly_cost > 1000000) {
    return res({ error: 'monthly_cost must be a positive number under 1,000,000' }, 400, cors);
  }
  if (!ALLOWED_CATEGORIES.includes(category)) return res({ error: 'Invalid category' }, 400, cors);
  if (!isRealDate(next_renewal_date)) {
    return res({ error: 'next_renewal_date must be YYYY-MM-DD' }, 400, cors);
  }
  if (typeof warning_days !== 'string' || warning_days.length > 64 || !/^[\d,\s]+$/.test(warning_days)) {
    return res({ error: 'warning_days must be comma-separated digits' }, 400, cors);
  }
  if (cancel_url !== null && cancel_url !== undefined && cancel_url !== '' && !isValidUrl(cancel_url)) {
    return res({ error: 'cancel_url must be a https URL under 500 chars' }, 400, cors);
  }
  if (notes && (typeof notes !== 'string' || notes.length > 2000)) {
    return res({ error: 'notes too long' }, 400, cors);
  }
  const have = await env.DB.prepare('SELECT COUNT(*) AS c FROM renewal_watchlist WHERE user_id=?').bind(uid).first();
  if (Number(have?.c || 0) >= WATCHLIST_MAX_PER_USER) {
    return res({ error: `Your watchlist is full. It holds up to ${WATCHLIST_MAX_PER_USER} subscriptions, so remove one you're not watching anymore to add this one.` }, 409, cors);
  }
  const id = crypto.randomUUID();
  const created_at = new Date().toISOString();
  // The count above gives the friendly answer; the insert re-checks it in the
  // same statement so parallel requests can't pass the cap.
  const added = await env.DB.prepare(
    `INSERT INTO renewal_watchlist (id, user_id, name, monthly_cost, category, next_renewal_date, warning_days, cancel_url, notes, billing_cycle, reminder_mode, created_at)
     SELECT ?,?,?,?,?,?,?,?,?,?,?,? WHERE (SELECT COUNT(*) FROM renewal_watchlist WHERE user_id=?) < ?`
  ).bind(id, uid, name, monthly_cost, category, next_renewal_date, warning_days, cancel_url || null, notes, billing_cycle, reminder_mode, created_at, uid, WATCHLIST_MAX_PER_USER).run();
  if ((added?.meta?.changes ?? 0) !== 1) {
    return res({ error: `Your watchlist is full. It holds up to ${WATCHLIST_MAX_PER_USER} subscriptions, so remove one you're not watching anymore to add this one.` }, 409, cors);
  }
  return res({ id, name, monthly_cost, category, next_renewal_date, warning_days, cancel_url, notes, billing_cycle, reminder_mode, created_at }, 200, cors);
}

async function updateWatchlist(uid, request, env, cors) {
  const blocked = requirePro('renewal-watchlist', cors);
  if (blocked) return blocked;
  const { id, name, monthly_cost, category, next_renewal_date, warning_days, cancel_url, notes, billing_cycle, reminder_mode } = (await readJson(request)) || {};
  if (!id || typeof id !== 'string' || id.length > 64) return res({ error: 'id required' }, 400, cors);
  const updates = [];
  const binds = [];
  if (name !== undefined) {
    if (typeof name !== 'string' || name.length > 200) return res({ error: 'Invalid name' }, 400, cors);
    updates.push('name=?'); binds.push(name);
  }
  if (monthly_cost !== undefined) {
    if (typeof monthly_cost !== 'number' || !isFinite(monthly_cost) || monthly_cost <= 0 || monthly_cost > 1000000) {
      return res({ error: 'Invalid monthly_cost' }, 400, cors);
    }
    updates.push('monthly_cost=?'); binds.push(monthly_cost);
  }
  if (category !== undefined) {
    if (!ALLOWED_CATEGORIES.includes(category)) return res({ error: 'Invalid category' }, 400, cors);
    updates.push('category=?'); binds.push(category);
  }
  if (next_renewal_date !== undefined) {
    if (!isRealDate(next_renewal_date)) return res({ error: 'next_renewal_date must be YYYY-MM-DD' }, 400, cors);
    updates.push('next_renewal_date=?'); binds.push(next_renewal_date);
  }
  if (warning_days !== undefined) {
    if (typeof warning_days !== 'string' || warning_days.length > 64 || !/^[\d,\s]+$/.test(warning_days)) {
      return res({ error: 'warning_days must be comma-separated digits' }, 400, cors);
    }
    updates.push('warning_days=?'); binds.push(warning_days);
  }
  if (cancel_url !== undefined) {
    if (cancel_url !== null && cancel_url !== '' && !isValidUrl(cancel_url)) {
      return res({ error: 'cancel_url must be a https URL under 500 chars' }, 400, cors);
    }
    updates.push('cancel_url=?'); binds.push(cancel_url || null);
  }
  if (notes !== undefined) {
    if (notes !== null && (typeof notes !== 'string' || notes.length > 2000)) return res({ error: 'notes too long' }, 400, cors);
    updates.push('notes=?'); binds.push(notes);
  }
  if (billing_cycle !== undefined) {
    if (!ALLOWED_CYCLES.includes(billing_cycle)) return res({ error: 'Invalid billing_cycle' }, 400, cors);
    updates.push('billing_cycle=?'); binds.push(billing_cycle);
  }
  if (reminder_mode !== undefined) {
    if (!ALLOWED_REMINDER_MODES.includes(reminder_mode)) return res({ error: 'Invalid reminder_mode' }, 400, cors);
    updates.push('reminder_mode=?'); binds.push(reminder_mode);
  }
  if (!updates.length) return res({ error: 'no fields to update' }, 400, cors);
  binds.push(id, uid);
  await env.DB.prepare(
    `UPDATE renewal_watchlist SET ${updates.join(',')} WHERE id=? AND user_id=?`
  ).bind(...binds).run();
  return res({ id, updated: true }, 200, cors);
}

async function deleteWatchlist(uid, request, env, cors) {
  const blocked = requirePro('renewal-watchlist', cors);
  if (blocked) return blocked;
  const { id } = (await readJson(request)) || {};
  if (!id || typeof id !== 'string' || id.length > 64) return res({ error: 'id required' }, 400, cors);
  await env.DB.prepare('DELETE FROM renewal_watchlist WHERE id=? AND user_id=?').bind(id, uid).run();
  return res({ deleted: true }, 200, cors);
}

// ── Scheduled: daily renewal warning emails ─────────────────────────────────

async function sendRenewalWarnings(env) {
  if (!env.RESEND_API_KEY) {
    console.error('Renewal warnings: RESEND_API_KEY not set, aborting');
    return;
  }
  const today = new Date().toISOString().slice(0, 10);  // YYYY-MM-DD
  const todayMs = new Date(today).getTime();

  // Find items renewing within next 14 days (broader filter; narrowed below)
  const fourteenDaysOut = new Date(todayMs + 14 * 86400000).toISOString().slice(0, 10);
  const rows = await env.DB.prepare(
    'SELECT w.*, u.email, u.timezone FROM renewal_watchlist w JOIN users u ON u.id = w.user_id WHERE w.next_renewal_date BETWEEN ? AND ? ORDER BY w.next_renewal_date ASC'
  ).bind(today, fourteenDaysOut).all();

  // Pick out what's actually due today first, then spend the budget fairly.
  const due = [];
  for (const item of rows.results || []) {
    // Count days from the USER's calendar day. This cron fires at 14:00 UTC,
    // still today in the Americas/Europe/Asia but already tomorrow at UTC+10
    // and east — so a Sydney or Auckland user was warned a day late, and a
    // "1 day before" setting could land on the renewal day itself.
    const userToday = localToday(item.timezone);
    const userTodayMs = new Date(userToday).getTime();
    const renewalMs = new Date(item.next_renewal_date).getTime();
    const daysOut = Math.round((renewalMs - userTodayMs) / 86400000);
    const warningDays = (item.warning_days || '7,1').split(',').map(s => parseInt(s.trim(), 10)).filter(n => !isNaN(n));
    if (!warningDays.includes(daysOut)) continue;
    // Skip if already warned today
    if (item.last_warned_at && item.last_warned_at.slice(0, 10) === userToday) continue;
    due.push({ item, daysOut });
  }

  // At most PER_USER_PER_RUN per account, round-robin across accounts, and no
  // more than DAILY_SEND_MAX per UTC day in total (counted in D1). Anything
  // left over keeps its old last_warned_at, so it's still due on the next run.
  const fair = planFairSends(due.map(d => ({ ...d, user_id: d.item.user_id, next_renewal_date: d.item.next_renewal_date })), PER_USER_PER_RUN);
  // Renewal Alerts are Pro-only, so a warning goes out only where hasProAccess()
  // says yes. On a copy that is nobody, and this job sends nothing.
  const plan = fair.filter(() => hasProAccess());
  let granted = 0;
  try {
    granted = await claimDailySends(env, plan.length, DAILY_SEND_MAX);
  } catch (err) {
    console.error('Renewal warnings: daily send budget unavailable, sending nothing:', err);
    granted = 0;
  }
  if (granted < plan.length) {
    console.warn(`Renewal warnings: ${plan.length} due, sending ${granted}, ${plan.length - granted} held for the next run`);
  }
  for (const { item, daysOut } of plan.slice(0, granted)) {
    await sendWarningEmail(env, item, daysOut);
    await env.DB.prepare('UPDATE renewal_watchlist SET last_warned_at=? WHERE id=?')
      .bind(new Date().toISOString(), item.id).run();
  }

  // Bump items past their renewal date forward one full billing cycle. Loop
  // until the date is in the future so long-dormant rows (e.g. an annual sub
  // that lapsed two cycles ago) land on the NEXT real renewal, not a past one.
  const past = await env.DB.prepare(
    'SELECT id, next_renewal_date, billing_cycle FROM renewal_watchlist WHERE next_renewal_date < ?'
  ).bind(today).all();
  let rollFailed = 0;
  for (const row of past.results || []) {
    // Each row on its own: one bad row must never stop the rows after it.
    try {
      if (!isRealDate(row.next_renewal_date)) { rollFailed++; continue; }
      let next = row.next_renewal_date;
      for (let i = 0; i < 60 && next < today; i++) next = advanceByCycle(next, row.billing_cycle);
      await env.DB.prepare('UPDATE renewal_watchlist SET next_renewal_date=? WHERE id=?')
        .bind(next, row.id).run();
    } catch (err) {
      rollFailed++;
      console.error('Renewal rollover: row skipped', row.id, err && err.message);
    }
  }
  if (rollFailed) console.error(`Renewal rollover: ${rollFailed} row(s) could not be rolled forward`);
}

// One billing cycle forward, in UTC, returning YYYY-MM-DD.
function advanceByCycle(dateStr, cycle) {
  const d = new Date(dateStr + 'T00:00:00Z');
  if (cycle === 'weekly') d.setUTCDate(d.getUTCDate() + 7);
  else if (cycle === 'quarterly') d.setUTCMonth(d.getUTCMonth() + 3);
  else if (cycle === 'annual') d.setUTCFullYear(d.getUTCFullYear() + 1);
  else d.setUTCMonth(d.getUTCMonth() + 1);
  return d.toISOString().slice(0, 10);
}

async function sendWarningEmail(env, item, daysOut) {
  // Re-validate cancel_url at send time — even though addWatchlist filters, defense in depth.
  const safeCancelUrl = isValidUrl(item.cancel_url) ? item.cancel_url : null;
  const t = EMAIL_THEME;
  const dayWord = daysOut === 1 ? 'day' : 'days';
  const safeName = escapeHtml(item.name);
  const safeDate = escapeHtml(item.next_renewal_date);
  const negotiate = item.reminder_mode === 'negotiate';
  const subject = negotiate
    ? `${item.name} renews in ${daysOut} ${dayWord}. Time to make them beg.`
    : `${item.name} renews in ${daysOut} ${dayWord}`;
  // Negotiation mode: the renewal window is leverage. Give a short script
  // instead of a cancel link so the call actually happens.
  const negotiateBlock = `
      <div style="background:${t.bg};border:1px solid ${t.line};border-radius:14px;padding:14px 16px;margin:16px 0">
        <p style="margin:0 0 8px;font-family:${FONT_BODY};font-weight:bold;color:${t.a2}">Your negotiation script:</p>
        <ol style="margin:0;padding-left:20px;font-family:${FONT_BODY};color:${t.text};font-size:14px;line-height:1.7">
          <li>Call or chat with ${safeName} support and ask for the <strong>retention or cancellation department</strong>.</li>
          <li>Say: "My renewal is coming up on ${safeDate} and I'm planning to cancel. Are there any offers that would change my mind?"</li>
          <li>Mention any new-customer promo they advertise and ask for it as a loyal customer.</li>
          <li>Silence is fine. Let them fill it with a better offer.</li>
          <li>No deal? Follow through. The graveyard has room.</li>
        </ol>
      </div>`;
  const cost = `$${Number(item.monthly_cost).toFixed(2)}`;
  const html = emailLayout(t, {
    title: negotiate ? `Time to negotiate: ${safeName} renews in ${daysOut} ${dayWord}` : `${safeName} renews in ${daysOut} ${dayWord}`,
    body: emailPara(t, `It'll charge <strong>${cost}</strong> on <strong>${safeDate}</strong>.`)
      + emailBigStat(t, cost, `Charges on ${safeDate}`)
      + (negotiate ? negotiateBlock : '')
      + (safeCancelUrl ? emailButton(t, escapeHtml(safeCancelUrl), 'Cancel here') : '')
      + emailSmall(t, `Manage your watchlist at <a href="${escapeHtml(APP_BASE || '/')}" style="color:${t.pri}">Subscription Graveyard</a>.`),
    footer: emailFooterHtml(t.muted, t.line),
  });
  const negotiateText = `Your negotiation script:
1. Call or chat with ${item.name} support and ask for the retention or cancellation department.
2. Say: "My renewal is coming up on ${item.next_renewal_date} and I'm planning to cancel. Are there any offers that would change my mind?"
3. Mention any new-customer promo they advertise and ask for it as a loyal customer.
4. Silence is fine. Let them fill it with a better offer.
5. No deal? Follow through. The graveyard has room.`;
  const text = [
    negotiate ? `Time to negotiate: ${item.name} renews in ${daysOut} ${dayWord}` : `${item.name} renews in ${daysOut} ${dayWord}`,
    `It'll charge $${Number(item.monthly_cost).toFixed(2)} on ${item.next_renewal_date}.`,
    negotiate ? negotiateText : '',
    safeCancelUrl ? `Cancel here: ${safeCancelUrl}` : '',
    `Manage your watchlist at ${APP_BASE}`,
    emailFooterText(),
  ].filter(Boolean).join('\n\n');
  await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      'Authorization': `Bearer ${env.RESEND_API_KEY}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      from: env.FROM_EMAIL || 'Subscription Graveyard <onboarding@resend.dev>',
      to: item.email,
      subject,
      text,
      html,
    }),
  }).catch(err => console.error('Resend error:', err));
}

// POST /api/feedback: the feedback widget's relay. Rate-limited per
// IP in handle() (5 per 10 min, D1), then honeypot, type allowlist and length
// caps here, then forwarded to your feedback webhook with the payload shape the widget
// used to send itself. Set FEEDBACK_WEBHOOK_URL to turn it on. Unset = off.
async function feedback(request, env, cors) {
  const body = await readJson(request);
  if (!body || typeof body !== 'object' || Array.isArray(body)) return badBody(cors);
  // Honeypot: a hidden field people never see. Bots fill it. Answer as if sent.
  if (body.website) return res({ ok: true }, 200, cors);
  if (!env.FEEDBACK_WEBHOOK_URL) return markNoAlert(res({ error: "Feedback isn't set up on this server." }, 503, cors));
  const str = (v, max) => (typeof v === 'string' ? v.trim().slice(0, max) : '');
  const message = str(body.message, 2000);
  if (message.length < 3) return res({ error: 'Please write a bit more so I know what you mean.' }, 400, cors);
  const email = str(body.email, 200);
  if (email && !isValidEmail(email.toLowerCase())) return res({ error: "That email doesn't look right. Fix it or leave it blank." }, 400, cors);
  const type = ['bug', 'feature', 'other'].includes(body.type) ? body.type : 'other';
  const r = await fetch(env.FEEDBACK_WEBHOOK_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      app: env.APP_NAME || 'Subscription Graveyard',
      type,
      message,
      email,
      url: str(body.url, 500),
      user_agent: (request.headers.get('User-Agent') || '').slice(0, 500),
    }),
    signal: AbortSignal.timeout(8000),
  }).catch(() => null);
  // markNoAlert keeps a webhook outage out of the error beacon.
  if (!r || !r.ok) return markNoAlert(res({ error: 'Could not send. Try again in a minute.' }, 502, cors));
  return res({ ok: true }, 200, cors);
}

function escapeHtml(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
