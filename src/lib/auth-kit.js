// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 the Subscription Graveyard authors. See LICENSE.
// auth-kit: sign-in + safety code for a Cloudflare Worker + D1 app. One module
// holds password hashing, the session, login lockout, the origin check and the
// counters, so they can't drift apart.
//
// Built to the OWASP Password Storage, Authentication, Session Management and CSRF
// Prevention cheat sheets. What each part does:
//   passwords  PBKDF2-SHA256, 100k rounds (the Workers cap), 16-byte random salt per
//              user, constant-time compare, never throws on a bad stored hash
//   sessions   HS256 JWT in an HttpOnly + Secure + SameSite=Lax cookie, exp required,
//              alg pinned, token_version checked against D1 on EVERY read
//   limits     record-then-count in one D1 batch (parallel tries can't slip past),
//              FAIL CLOSED on a D1 error unless the caller opts out for a mail send
//   lockout    login: per account + network AND per account across all networks.
//              A browser that signed in to that account before carries a signed
//              device cookie (bound to the user id + token_version, 180 days) and is
//              counted on its own, so a stranger filling the account-wide count
//              can't lock the owner out of a device they use. A password change or
//              reset bumps token_version, which retires every device cookie too.
//   confirm    signed-in password confirm (change password, delete account): per
//              user + network AND per user across all networks
//   origin     originAllowed() returns TRUE when the request may go on. One meaning.
//
// Needs the D1 table auth_hits (migrations/0007_auth_kit.sql).
// Uses the app's `users` table: id, email (stored lowercased), token_version.

export const AUTH_KIT_VERSION = '1.1.0';

// ── fixed numbers: the same in every app, never per-app config ────────────────
export const PBKDF2_ITERATIONS = 100000; // Workers refuses more (workerd issue 1346)
export const LIMITS = Object.freeze({
  LOGIN_NET: Object.freeze([5, 900]),      // wrong passwords per account + network / 15 min
  LOGIN_ALL: Object.freeze([50, 1800]),    // per account, every network added up / 30 min
  LOGIN_DEVICE: Object.freeze([5, 900]),   // per account + known device / 15 min
  CONFIRM_NET: Object.freeze([5, 900]),    // signed-in confirm per user + network / 15 min
  CONFIRM_ALL: Object.freeze([15, 1800]),  // signed-in confirm per user, all networks / 30 min
});
export const PASSWORD_MIN = 10;
export const PASSWORD_MAX = 200;
const LOGIN_INPUT_MAX = 1024;            // a login try longer than this is refused unhashed
const MAX_WINDOW_S = 86400;              // longest window any limit may use
const DEVICE_TTL_S = 180 * 86400;
const SESSION_TTL_MAX_S = 90 * 86400;

// ── config ────────────────────────────────────────────────────────────────────
let CFG = null;
const COOKIE_PATH_RE = /^\/[A-Za-z0-9_\-/]*$/;

// Call once at the top of the app's worker file. Throws on a bad config so a
// mistake fails the first request loudly instead of opening anything.
//   cookieName   e.g. 'sg_session' (keep the app's current name so nobody is logged out)
//   cookiePath   '/' or (request) => path
//   sessionTtlS  default 30 days, max 90
//   secretEnv    env var holding the signing secret, default 'JWT_SECRET'
//   origins      ['https://app.example'] or (env) => [...]; the request's own origin is always allowed
//   csrfExempt   { '/api/stripe/webhook': 'why no browser ever calls it with our cookie' }
//   hashFormat   'colon-hex'  pbkdf2:<saltHex>:<hashHex>         (this app)
//                'dollar-b64' pbkdf2$100000$<saltB64>$<hashB64>
export function configureAuth(opts) {
  const o = opts || {};
  if (!/^(?:__Host-)?[A-Za-z0-9_]{1,40}$/.test(o.cookieName || '')) throw new Error('auth-kit: cookieName must be letters, digits or _ (an __Host- prefix is allowed)');
  if (o.hashFormat !== 'colon-hex' && o.hashFormat !== 'dollar-b64') throw new Error('auth-kit: hashFormat must be colon-hex or dollar-b64');
  const ttl = o.sessionTtlS ?? 30 * 86400;
  if (!Number.isInteger(ttl) || ttl < 300 || ttl > SESSION_TTL_MAX_S) throw new Error('auth-kit: sessionTtlS must be 300..7776000');
  const path = o.cookiePath ?? '/';
  if (typeof path !== 'function' && !COOKIE_PATH_RE.test(path)) throw new Error('auth-kit: bad cookiePath');
  if (/^__Host-/.test(o.cookieName) && path !== '/') throw new Error('auth-kit: an __Host- cookie needs cookiePath "/"');
  const origins = o.origins ?? [];
  if (typeof origins !== 'function') checkOriginList(origins);
  const exempt = o.csrfExempt ?? {};
  for (const [p, why] of Object.entries(exempt)) {
    if (!p.startsWith('/') || typeof why !== 'string' || why.trim().length < 10) throw new Error(`auth-kit: csrfExempt ${p} needs a real reason`);
  }
  CFG = Object.freeze({
    cookieName: o.cookieName,
    cookiePath: path,
    sessionTtlS: ttl,
    secretEnv: o.secretEnv || 'JWT_SECRET',
    origins,
    csrfExempt: Object.freeze({ ...exempt }),
    hashFormat: o.hashFormat,
  });
  return CFG;
}
function cfg() {
  if (!CFG) throw new Error('auth-kit: configureAuth() was never called');
  return CFG;
}
function checkOriginList(list) {
  if (!Array.isArray(list)) throw new Error('auth-kit: origins must be an array');
  for (const x of list) {
    let ok = false;
    try { ok = new URL(x).origin === x && x !== 'null'; } catch { ok = false; }
    if (!ok) throw new Error(`auth-kit: "${x}" is not an origin (scheme://host[:port], no path)`);
  }
  return list;
}
// The signing secret. Refuse to sign or check logins without a real one: missing
// or under 32 characters throws, never a guessable fallback (a short HS256 secret
// can be guessed offline from any session cookie).
function secretOf(env) {
  const s = env && env[cfg().secretEnv];
  if (typeof s !== 'string' || s.length < 32) throw new Error(`${cfg().secretEnv} must be set to a random string of 32+ characters.`);
  return s;
}

// ── bytes ─────────────────────────────────────────────────────────────────────
const enc = new TextEncoder();
const toHex = (u8) => [...u8].map((b) => b.toString(16).padStart(2, '0')).join('');
function fromHex(s) {
  if (typeof s !== 'string' || !/^(?:[0-9a-fA-F]{2})+$/.test(s)) return null;
  return new Uint8Array(s.match(/.{2}/g).map((h) => parseInt(h, 16)));
}
function toB64(u8) { let bin = ''; for (const b of u8) bin += String.fromCharCode(b); return btoa(bin); }
function fromB64(s) {
  if (typeof s !== 'string' || !/^[A-Za-z0-9+/]+={0,2}$/.test(s)) return null;
  try { return Uint8Array.from(atob(s), (c) => c.charCodeAt(0)); } catch { return null; }
}
const toB64url = (u8) => toB64(u8).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
function fromB64url(s) {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]*$/.test(s)) return null;
  const p = s.replace(/-/g, '+').replace(/_/g, '/');
  return fromB64(p + '='.repeat((4 - (p.length % 4)) % 4));
}
async function sha256Hex(s) {
  return toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(s))));
}
async function hmacKey(secret) {
  return crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
}

// Constant-time compare of two byte arrays (length is not secret: both are fixed size).
export function timingSafeEqualBytes(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length || !a.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}
// Constant-time compare of two strings (secrets, header keys). Empty or
// non-string on either side is false, so an unset secret never matches an
// empty header.
export function timingSafeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || !a || !b) return false;
  const x = enc.encode(a), y = enc.encode(b);
  const n = Math.max(x.length, y.length);
  let diff = x.length ^ y.length;
  for (let i = 0; i < n; i++) diff |= (x[i] | 0) ^ (y[i] | 0);
  return diff === 0;
}

// ── passwords ─────────────────────────────────────────────────────────────────
// A NEW password's problem, or null when it's fine. Login never calls this (an
// older account may have a shorter password); login only caps the length.
export function passwordProblem(pw) {
  if (typeof pw !== 'string') return 'Password required.';
  if (pw.length < PASSWORD_MIN) return `Password must be at least ${PASSWORD_MIN} characters.`;
  if (pw.length > PASSWORD_MAX) return `Password must be ${PASSWORD_MAX} characters or fewer.`;
  return null;
}
// Login input shape: a string, 1..1024 chars. Anything else is a wrong password.
export function loginPasswordShapeOk(pw) {
  return typeof pw === 'string' && pw.length > 0 && pw.length <= LOGIN_INPUT_MAX;
}

async function derive(pw, salt, iterations) {
  const key = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations, hash: 'SHA-256' }, key, 256));
}

export async function hashPw(pw) {
  if (typeof pw !== 'string' || !pw) throw new Error('auth-kit: hashPw needs a password');
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const bits = await derive(pw, salt, PBKDF2_ITERATIONS);
  return cfg().hashFormat === 'dollar-b64'
    ? `pbkdf2$${PBKDF2_ITERATIONS}$${toB64(salt)}$${toB64(bits)}`
    : `pbkdf2:${toHex(salt)}:${toHex(bits)}`;
}

// Both stored shapes the kit reads. null = malformed.
function parseStored(stored) {
  if (typeof stored !== 'string') return null;
  let m = /^pbkdf2:([0-9a-fA-F]+):([0-9a-fA-F]+)$/.exec(stored);
  if (m) {
    const salt = fromHex(m[1]), hash = fromHex(m[2]);
    return salt && hash && hash.length === 32 ? { format: 'colon-hex', iterations: 100000, salt, hash } : null;
  }
  m = /^pbkdf2\$(\d{1,7})\$([A-Za-z0-9+/=]+)\$([A-Za-z0-9+/=]+)$/.exec(stored);
  if (m) {
    const iterations = Number(m[1]), salt = fromB64(m[2]), hash = fromB64(m[3]);
    if (!salt || !hash || hash.length !== 32 || iterations < 1000 || iterations > PBKDF2_ITERATIONS) return null;
    return { format: 'dollar-b64', iterations, salt, hash };
  }
  return null;
}

// A well-formed hash of no real password, for the "no such account" path, so
// an unknown email takes as long as a known one. Pass it as the WHOLE second
// argument: checkPw(pw, DUMMY_HASH). Never `user?.hash || DUMMY_HASH` inline:
// write `const stored = user?.password_hash || DUMMY_HASH;` then checkPw(pw, stored).
export const DUMMY_HASH = 'pbkdf2:00000000000000000000000000000000:0000000000000000000000000000000000000000000000000000000000000000';

// True only for the right password. Never throws: a malformed stored hash, a
// non-string password or an over-long one is just false, after the same
// PBKDF2 work, so a 500 or a fast reply can't tell accounts apart.
export async function checkPw(pw, stored) {
  let parsed = parseStored(stored);
  const usable = !!parsed && loginPasswordShapeOk(pw);
  if (!parsed) parsed = parseStored(DUMMY_HASH);
  try {
    const got = await derive(usable ? pw : 'x', parsed.salt, parsed.iterations);
    return timingSafeEqualBytes(got, parsed.hash) && usable && stored !== DUMMY_HASH;
  } catch {
    return false;
  }
}

// True when a stored hash should be rewritten after a successful login (old
// round count, or the other format). OWASP: re-hash at the next sign-in.
export function needsRehash(stored) {
  const p = parseStored(stored);
  return !p || p.iterations < PBKDF2_ITERATIONS || p.format !== cfg().hashFormat;
}

// ── JWT (HS256) ───────────────────────────────────────────────────────────────
export async function makeJWT(payload, secret) {
  if (typeof secret !== 'string' || !secret) throw new Error('auth-kit: makeJWT needs a secret');
  if (!payload || typeof payload.exp !== 'number') throw new Error('auth-kit: a JWT needs exp');
  const h = toB64url(enc.encode(JSON.stringify({ alg: 'HS256', typ: 'JWT' })));
  const p = toB64url(enc.encode(JSON.stringify(payload)));
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', await hmacKey(secret), enc.encode(`${h}.${p}`)));
  return `${h}.${p}.${toB64url(sig)}`;
}
// The payload, or null. Never throws. alg must be HS256 (no "none", no swap),
// the signature is checked by WebCrypto (constant time), exp is REQUIRED.
export async function verifyJWT(token, secret) {
  try {
    if (typeof token !== 'string' || token.length > 4096 || typeof secret !== 'string' || !secret) return null;
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    const [h, p, s] = parts;
    const header = JSON.parse(new TextDecoder().decode(fromB64url(h)));
    if (!header || header.alg !== 'HS256') return null;
    const sig = fromB64url(s);
    if (!sig || sig.length !== 32) return null;
    const ok = await crypto.subtle.verify('HMAC', await hmacKey(secret), sig, enc.encode(`${h}.${p}`));
    if (!ok) return null;
    const payload = JSON.parse(new TextDecoder().decode(fromB64url(p)));
    if (!payload || typeof payload !== 'object' || typeof payload.exp !== 'number') return null;
    if (payload.exp <= Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch {
    return null;
  }
}

// ── cookies ───────────────────────────────────────────────────────────────────
export function readCookie(request, name) {
  const header = request.headers.get('Cookie') || '';
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return null;
}
function pathFor(request) {
  const p = cfg().cookiePath;
  const v = typeof p === 'function' ? p(request) : p;
  if (typeof v !== 'string' || !COOKIE_PATH_RE.test(v)) throw new Error('auth-kit: cookiePath() returned a bad path');
  return v;
}
function cookie(request, name, value, maxAge) {
  return `${name}=${value}; Path=${pathFor(request)}; HttpOnly; Secure; SameSite=Lax; Max-Age=${Math.max(0, Math.floor(maxAge))}`;
}
export function sessionCookie(request, token) {
  return cookie(request, cfg().cookieName, token, cfg().sessionTtlS);
}
export function clearSessionCookie(request) {
  return cookie(request, cfg().cookieName, '', 0);
}

// ── sessions ──────────────────────────────────────────────────────────────────
// Mint a session for a user. Reads the CURRENT token_version, so a token made
// right after a password change carries the new one. null if the user is gone.
// extraClaims can't overwrite sub / tv / iat / exp.
export async function issueSession(env, request, uid, extraClaims = {}) {
  const secret = secretOf(env);
  const row = await env.DB.prepare('SELECT token_version FROM users WHERE id = ?').bind(uid).first();
  if (!row) return null;
  const now = Math.floor(Date.now() / 1000);
  const token = await makeJWT({ ...extraClaims, sub: uid, tv: Number(row.token_version ?? 0), iat: now, exp: now + cfg().sessionTtlS }, secret);
  return { token, cookie: sessionCookie(request, token) };
}

// The signed-in user, or null. Checks the signature, expiry AND that the
// token's version still matches users.token_version, on every call. A token
// with no version is refused (it could never be revoked).
export async function readSession(request, env) {
  const token = readCookie(request, cfg().cookieName);
  if (!token) return null;
  const claims = await verifyJWT(token, secretOf(env));
  if (!claims || (typeof claims.sub !== 'string' && typeof claims.sub !== 'number') || typeof claims.tv !== 'number') return null;
  const row = await env.DB.prepare('SELECT token_version FROM users WHERE id = ?').bind(claims.sub).first();
  if (!row || Number(row.token_version ?? 0) !== claims.tv) return null;
  return { uid: claims.sub, claims };
}

// Ends every session of a user (password change, reset, "log out everywhere").
// Returns the statement so it can ride in the same D1 batch as the password write.
export function tokenVersionBumpStmt(env, uid) {
  return env.DB.prepare('UPDATE users SET token_version = COALESCE(token_version, 0) + 1 WHERE id = ?').bind(uid);
}

// ── keys (no raw IP or email is ever stored) ─────────────────────────────────
export function normalizeEmail(email) {
  return String(email ?? '').trim().toLowerCase();
}
// The account part of a lockout key: a peppered hash of the typed address,
// whether or not an account exists, so the key reveals nothing.
export async function accountKey(env, email) {
  return (await sha256Hex(`${secretOf(env)}|acct|${normalizeEmail(email)}`)).slice(0, 32);
}
// The caller's network: CF-Connecting-IP only (a client can set X-Forwarded-For),
// IPv6 cut to its /64 so hopping inside one home network gets no fresh allowance,
// then peppered and hashed.
export async function netKey(env, request) {
  let ip = (request.headers.get('CF-Connecting-IP') || 'unknown').trim().toLowerCase();
  if (ip.includes('.') && ip.includes(':')) ip = ip.slice(ip.lastIndexOf(':') + 1); // ::ffff:1.2.3.4 is IPv4
  if (ip.includes(':')) {
    const [head, tail = ''] = ip.split('::');
    const h = head ? head.split(':') : [], t = tail ? tail.split(':') : [];
    const groups = ip.includes('::') ? [...h, ...Array(Math.max(0, 8 - h.length - t.length)).fill('0'), ...t] : h;
    ip = groups.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, '')).join(':') + '::/64';
  }
  return (await sha256Hex(`${secretOf(env)}|net|${ip}`)).slice(0, 32);
}

// ── counting (table auth_hits) ────────────────────────────────────────────────
// Record this hit THEN count, in one D1 batch (one transaction), so a burst of
// parallel requests can't all read "under the cap" before any is recorded.
async function hitCount(env, key, windowS) {
  const now = Math.floor(Date.now() / 1000);
  const [, counted] = await env.DB.batch([
    env.DB.prepare('INSERT INTO auth_hits (key, ts) VALUES (?, ?)').bind(key, now),
    env.DB.prepare('SELECT COUNT(*) AS n FROM auth_hits WHERE key = ? AND ts > ?').bind(key, now - windowS),
  ]);
  if (Math.random() < 0.02) {
    try { await env.DB.prepare('DELETE FROM auth_hits WHERE ts < ?').bind(now - MAX_WINDOW_S - 60).run(); } catch { /* next time */ }
  }
  const n = Number(counted?.results?.[0]?.n);
  if (!Number.isFinite(n)) throw new Error('auth-kit: count came back empty');
  return n;
}
// Take back the newest hit for a key: a refused one, or a try that turned out right.
export async function dropNewest(env, key) {
  try {
    await env.DB.prepare('DELETE FROM auth_hits WHERE rowid IN (SELECT rowid FROM auth_hits WHERE key = ? ORDER BY rowid DESC LIMIT 1)').bind(key).run();
  } catch (e) {
    console.error('auth-kit dropNewest failed:', (e && e.message) || e);
  }
}

// TRUE = refuse this request. True when `key` is already at `max` hits in the
// last `windowS` seconds. A refused hit is taken back out, so hammering a
// capped key can't keep it capped forever. On ANY D1 error it refuses (fails
// closed). Only a cap that guards a mail send may pass { failOpen: true }, so
// an outage never stops a real signup or reset mail.
export async function overLimit(env, key, max, windowS, opts) {
  const failOpen = !!(opts && opts.failOpen === true);
  if (typeof key !== 'string' || !key || !Number.isInteger(max) || max < 1 || !Number.isInteger(windowS) || windowS < 1 || windowS > MAX_WINDOW_S) {
    throw new Error('auth-kit: overLimit(env, key, max, windowS) got a bad argument');
  }
  try {
    const n = await hitCount(env, key, windowS);
    if (n <= max) return false;
    await dropNewest(env, key);
    return true;
  } catch (e) {
    console.error(`auth-kit overLimit failed (${failOpen ? 'allowing, mail cap' : 'refusing'}):`, (e && e.message) || e);
    return !failOpen;
  }
}
// Same, keyed on a name + the caller's network. TRUE = refuse.
export async function netOverLimit(env, request, name, max, windowS, opts) {
  return overLimit(env, `${name}:net:${await netKey(env, request)}`, max, windowS, opts);
}

// ── login lockout ──
const deviceCookieName = () => `${cfg().cookieName}_dev`;
// Signed over the USER ID and its current token_version (not the typed email),
// so it opens nothing for a look-alike address and dies with a password change
// or reset. The issue time is inside the signature: 180 days, enforced here.
async function deviceSig(env, uid, tv, devId, iat) {
  return new Uint8Array(await crypto.subtle.sign('HMAC', await hmacKey(secretOf(env)), enc.encode(`dev|${uid}|${tv}|${devId}|${iat}`)));
}
async function userByEmail(env, email) {
  return env.DB.prepare('SELECT id, token_version FROM users WHERE email = ?').bind(normalizeEmail(email)).first();
}
// The id of a device that signed in to THIS user (at this token_version) in
// the last 180 days, or null.
async function knownDevice(env, request, user) {
  if (!user) return null;
  const v = readCookie(request, deviceCookieName());
  const m = v && /^([A-Za-z0-9_-]{22})\.(\d{10})\.([A-Za-z0-9_-]{43})$/.exec(v);
  if (!m) return null;
  const iat = Number(m[2]), now = Math.floor(Date.now() / 1000);
  if (iat > now + 60 || now - iat > DEVICE_TTL_S) return null;
  const sig = fromB64url(m[3]);
  const want = await deviceSig(env, user.id, Number(user.token_version ?? 0), m[1], iat);
  return sig && timingSafeEqualBytes(sig, want) ? m[1] : null;
}

// TRUE = refuse this login try (answer lockedOutResponse()). Call BEFORE the
// password check, for every try, whether or not the account exists. The try is
// recorded first, so parallel guesses can't race past.
//  - a browser holding this user's device cookie: its own count only
//  - anyone else: per account + network, and per account across all networks
export async function loginTryRefused(env, email, request) {
  const acct = await accountKey(env, email);
  let dev = null;
  try { dev = await knownDevice(env, request, await userByEmail(env, email)); } catch { dev = null; }
  if (dev) return overLimit(env, `failed-login-dev:${acct}|${dev}`, ...LIMITS.LOGIN_DEVICE);
  const netK = `failed-login:${acct}|${await netKey(env, request)}`;
  if (await overLimit(env, netK, ...LIMITS.LOGIN_NET)) return true;
  if (await overLimit(env, `failed-login-all:${acct}`, ...LIMITS.LOGIN_ALL)) {
    await dropNewest(env, netK);
    return true;
  }
  return false;
}
// After a RIGHT password for `user` (the row the app just checked: { id,
// token_version }): hands this try back (only this one: the owner signing in
// never resets someone else's guessing budget) and returns a Set-Cookie value
// marking this browser as a known device for that user. Append it.
export async function loginTryOk(env, email, request, user) {
  if (!user || (typeof user.id !== 'string' && typeof user.id !== 'number')) throw new Error('auth-kit: loginTryOk needs the signed-in user row');
  const acct = await accountKey(env, email);
  const dev = await knownDevice(env, request, user);
  if (dev) {
    await dropNewest(env, `failed-login-dev:${acct}|${dev}`);
  } else {
    await dropNewest(env, `failed-login:${acct}|${await netKey(env, request)}`);
    await dropNewest(env, `failed-login-all:${acct}`);
  }
  const id = dev || toB64url(crypto.getRandomValues(new Uint8Array(16)));
  const iat = Math.floor(Date.now() / 1000);
  const sig = await deviceSig(env, user.id, Number(user.token_version ?? 0), id, iat);
  return cookie(request, deviceCookieName(), `${id}.${iat}.${toB64url(sig)}`, DEVICE_TTL_S);
}
// Wipe every wrong-password count for an account. Call after a password reset
// by email link succeeds: the person proved they own the inbox.
export async function clearLoginTries(env, email) {
  const acct = await accountKey(env, email);
  try {
    await env.DB.prepare('DELETE FROM auth_hits WHERE substr(key, 1, ?) = ? OR substr(key, 1, ?) = ? OR key = ?')
      .bind(`failed-login:${acct}|`.length, `failed-login:${acct}|`, `failed-login-dev:${acct}|`.length, `failed-login-dev:${acct}|`, `failed-login-all:${acct}`).run();
  } catch (e) {
    console.error('auth-kit clearLoginTries failed:', (e && e.message) || e);
  }
}

// ── signed-in password confirm (change password, delete account) ─────────────
// TRUE = refuse. Needs a valid session already, so only someone holding this
// account's session can fill these counts. Per user + network, and per user
// across every network so a stolen session can't spread guesses over many IPs.
export async function confirmTryRefused(env, uid, request) {
  const netK = `pw-confirm:${uid}|${await netKey(env, request)}`;
  if (await overLimit(env, netK, ...LIMITS.CONFIRM_NET)) return true;
  if (await overLimit(env, `pw-confirm-all:${uid}`, ...LIMITS.CONFIRM_ALL)) {
    await dropNewest(env, netK);
    return true;
  }
  return false;
}
export async function confirmTryOk(env, uid, request) {
  await dropNewest(env, `pw-confirm:${uid}|${await netKey(env, request)}`);
  await dropNewest(env, `pw-confirm-all:${uid}`);
}

// ── CSRF origin check ─────────────────────────────────────────────────────────
// TRUE = the request may go on. FALSE = answer 403. Same meaning in every app:
//   if (!originAllowed(request, env)) return forbidden();
// GET/HEAD/OPTIONS pass (they must never change anything). For the rest:
//   1. An Origin header decides: exact match against the allowed list plus this
//      request's own origin. "null" never passes.
//   2. No Origin: Sec-Fetch-Site must say same-origin.
//   3. Neither: the Referer's origin (parsed, exact match, never startsWith).
//   4. Nothing to judge by: refused (OWASP: missing headers are not proof).
// Paths in csrfExempt (each with a written reason) pass.
export function originAllowed(request, env) {
  const method = String(request.method || 'GET').toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') return true;
  const url = new URL(request.url);
  if (Object.prototype.hasOwnProperty.call(cfg().csrfExempt, url.pathname)) return true;
  const list = typeof cfg().origins === 'function' ? checkOriginList(cfg().origins(env) || []) : cfg().origins;
  const own = new Set([...list, url.origin]);
  const origin = request.headers.get('Origin');
  if (origin) return origin !== 'null' && own.has(origin);
  const site = request.headers.get('Sec-Fetch-Site');
  if (site) return site === 'same-origin';
  const referer = request.headers.get('Referer');
  if (!referer) return false;
  try { return own.has(new URL(referer).origin); } catch { return false; }
}

// ── standard answers ──────────────────────────────────────────────────────────
function json(body, status, headers) {
  const h = new Headers(headers || {});
  h.set('Content-Type', 'application/json');
  h.set('Cache-Control', 'no-store');
  return new Response(JSON.stringify(body), { status, headers: h });
}
export function tooManyResponse(retryS = 900, headers = {}) {
  return json({ error: 'Too many tries. Please try again later.', retry_after: retryS }, 429, { ...headers, 'Retry-After': String(retryS) });
}
export function lockedOutResponse(headers = {}) {
  return json({ error: "Too many tries. Try again later, or use Forgot password to get back in now." }, 429, { ...headers, 'Retry-After': String(LIMITS.LOGIN_NET[1]) });
}
export function forbiddenResponse(headers = {}) {
  return json({ error: 'Forbidden' }, 403, headers);
}
