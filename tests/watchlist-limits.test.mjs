// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 the Subscription Graveyard authors. See LICENSE.
// Watchlist row cap + renewal-warning send budget.
// Run: node --test tests/
import { test } from 'node:test';
import assert from 'node:assert/strict';
import worker from '../src/worker.js';
import { withAuthHits } from './_auth-hits.mjs';
import { planFairSends, claimDailySends, WATCHLIST_MAX_PER_USER, DAILY_SEND_MAX } from '../src/lib/send-budget.js';

// Tiny D1 stand-in: every statement goes through `handler(sql, args, kind)`.
// auth-kit counters (table auth_hits) need their own little store in a fake D1.
const fakeDB = (...a) => withAuthHits(fakeDBRaw(...a));
function fakeDBRaw(handler) {
  const log = [];
  return {
    log,
    prepare(sql) {
      let args = [];
      const stmt = {
        bind(...a) { args = a; return stmt; },
        async first() { log.push({ sql, args }); return handler(sql, args, 'first') ?? null; },
        async all() { log.push({ sql, args }); return handler(sql, args, 'all') ?? { results: [] }; },
        async run() { log.push({ sql, args }); return handler(sql, args, 'run') ?? { meta: { changes: 1 } }; },
      };
      return stmt;
    },
    async batch(stmts) { return Promise.all(stmts.map(s => s.run())); },
  };
}

// In-memory daily_send_counts table.
function counterTable(start = {}) {
  const rows = { ...start };
  return {
    rows,
    handle(sql, args) {
      if (/INSERT OR IGNORE INTO daily_send_counts/.test(sql)) { if (!(args[0] in rows)) rows[args[0]] = 0; return { meta: { changes: 1 } }; }
      if (/SELECT count FROM daily_send_counts/.test(sql)) return args[0] in rows ? { count: rows[args[0]] } : null;
      if (/UPDATE daily_send_counts/.test(sql)) {
        const [n, day, n2, max] = args;
        if (rows[day] + n2 <= max) { rows[day] += n; return { meta: { changes: 1 } }; }
        return { meta: { changes: 0 } };
      }
      if (/DELETE FROM daily_send_counts/.test(sql)) return { meta: { changes: 0 } };
      return undefined;
    },
  };
}

const today = () => new Date().toISOString().slice(0, 10);
const inDays = (n) => new Date(Date.parse(today()) + n * 86400000).toISOString().slice(0, 10);

test('claimDailySends grants up to the ceiling and survives a "restart"', async () => {
  const t = counterTable();
  const env = { DB: fakeDB((s, a) => t.handle(s, a)) };
  assert.equal(await claimDailySends(env, 250, 300), 250);
  // A fresh run (new isolate) reads the same D1 counter.
  assert.equal(await claimDailySends(env, 250, 300), 50);
  assert.equal(await claimDailySends(env, 10, 300), 0);
  assert.equal(t.rows[today()], 300);
});

test('planFairSends caps each user and interleaves users', () => {
  const rows = [];
  for (let i = 0; i < 50; i++) rows.push({ user_id: 'heavy', next_renewal_date: inDays(1), id: 'h' + i });
  rows.push({ user_id: 'light', next_renewal_date: inDays(7), id: 'l1' });
  const plan = planFairSends(rows, 20);
  assert.equal(plan.filter(r => r.user_id === 'heavy').length, 20);
  assert.ok(plan.slice(0, 2).some(r => r.user_id === 'light'), 'light user is served in round one');
});
