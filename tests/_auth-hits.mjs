// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 the Subscription Graveyard authors. See LICENSE.
// Test helper (not a test file): adds a small in-memory auth_hits table to a
// fake D1, so routes that go through auth-kit's counters (login lockout,
// signed-in confirm, rateLimit) behave as they do on real D1. Without it a fake
// batch returns no COUNT row and the kit refuses (it fails closed), which is
// right in production but would turn every fake-DB test into a 429.
// Extras: db.seedAuthHits(key, n) to pre-fill a
// count, db.authHitsFail = (key) => bool to make that key's insert throw like a
// D1 outage, and loginAllKey() for the kit's account-wide login key.)
import { accountKey } from '../src/lib/auth-kit.js';
export const loginAllKey = async (env, email) => `failed-login-all:${await accountKey(env, email)}`;
export function withAuthHits(db) {
  const rows = [];
  let rowid = 0;
  const origPrepare = db.prepare.bind(db);
  const origBatch = db.batch.bind(db);
  db.authHits = rows;
  db.authHitsFail = null;
  db.seedAuthHits = (key, n, ts = Math.floor(Date.now() / 1000)) => { for (let i = 0; i < n; i++) rows.push({ rowid: ++rowid, key, ts }); };
  db.prepare = (sql) => {
    if (!/auth_hits/.test(sql)) return origPrepare(sql);
    let args = [];
    const exec = () => {
      const empty = { results: [], meta: { changes: 0 } };
      if (/^INSERT INTO auth_hits/.test(sql) && db.authHitsFail && db.authHitsFail(args[0])) throw new Error('D1 down');
      if (/^INSERT INTO auth_hits/.test(sql)) { rows.push({ rowid: ++rowid, key: args[0], ts: args[1] }); return { results: [], meta: { changes: 1 } }; }
      if (/SELECT COUNT\(\*\) AS n FROM auth_hits WHERE key = \? AND ts > \?/.test(sql)) {
        return { results: [{ n: rows.filter((r) => r.key === args[0] && r.ts > args[1]).length }], meta: {} };
      }
      const drop = (keep) => { let n = 0; for (let i = rows.length - 1; i >= 0; i--) if (!keep(rows[i])) { rows.splice(i, 1); n++; } return { results: [], meta: { changes: n } }; };
      if (/ORDER BY rowid DESC LIMIT 1/.test(sql)) {
        const mine = rows.filter((r) => r.key === args[0]);
        if (!mine.length) return empty;
        const newest = Math.max(...mine.map((r) => r.rowid));
        return drop((r) => r.rowid !== newest);
      }
      if (/DELETE FROM auth_hits WHERE ts < \?/.test(sql)) return drop((r) => r.ts >= args[0]);
      if (/substr\(key, 1, \?\)/.test(sql)) return drop((r) => !(r.key.startsWith(args[1]) || r.key.startsWith(args[3]) || r.key === args[4]));
      throw new Error('auth_hits fake: unknown SQL ' + sql);
    };
    const stmt = {
      _kit: true,
      bind(...a) { args = a; return stmt; },
      async first() { return exec().results[0] ?? null; },
      async all() { return exec(); },
      async run() { return exec(); },
      _exec: exec,
    };
    return stmt;
  };
  db.batch = async (stmts) => {
    if (!stmts.some((s) => s._kit)) return origBatch(stmts);
    const out = [];
    for (const s of stmts) out.push(s._kit ? s._exec() : await s.run());
    return out;
  };
  return db;
}
