// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 the Subscription Graveyard authors. See LICENSE.
// Sliding-window limits on the D1 rate_limits table.
//
// hitCount records this hit THEN counts, in one D1 batch (a single
// transaction). Counting first and inserting after let a burst of parallel
// requests all read "under the cap" before any of them was recorded.
// Returns the count INCLUDING this hit.
export async function hitCount(env, key, windowS) {
  const now = Math.floor(Date.now() / 1000);
  const [, counted] = await env.DB.batch([
    env.DB.prepare('INSERT INTO rate_limits (key, created_at, expires_at) VALUES (?, ?, ?)').bind(key, now, now + windowS),
    env.DB.prepare('SELECT COUNT(*) as c FROM rate_limits WHERE key = ? AND created_at > ?').bind(key, now - windowS),
  ]);
  return Number(counted?.results?.[0]?.c ?? 0);
}

// True when `key` has already been hit `max` times in the last `windowS`
// seconds. A hit that gets refused is taken back out, so hammering a capped
// route can't keep it capped forever.
// On a D1 error it fails CLOSED (true, refuse) by default: a lockout or a
// code-guess budget that silently stops counting is a free pass. Only a caller
// that guards a mail send passes { failOpen: true }, so an outage never stops
// a real person's signup or reset mail.
export async function overLimit(env, key, max, windowS, { failOpen = false } = {}) {
  try {
    const n = await hitCount(env, key, windowS);
    if (n <= max) return false;
    await dropNewest(env, key);
    return true;
  } catch (e) {
    console.error('rate_limits overLimit failed (' + (failOpen ? 'allowing' : 'refusing') + '):', (e && e.message) || e);
    return !failOpen;
  }
}

// Removes the newest hit for a key: a refused hit, or a try that turned out
// to be a correct password or code.
export async function dropNewest(env, key) {
  try {
    await env.DB.prepare('DELETE FROM rate_limits WHERE rowid IN (SELECT rowid FROM rate_limits WHERE key = ? ORDER BY rowid DESC LIMIT 1)').bind(key).run();
  } catch (e) {
    console.error('rate_limits dropNewest failed:', (e && e.message) || e);
  }
}

// The caller's network key (peppered hash, IPv6 cut to its /64) comes from
// auth-kit's netKey.
