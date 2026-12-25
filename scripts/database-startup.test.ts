import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';

import worker from '../src/index';
import type { Env } from '../src/types';

// Answers with a fixed "{}", so it depends on nothing but database startup.
const PROBE_URL = 'https://vault.example.test/.well-known/appspecific/com.chrome.devtools.json';

const sqlite = new DatabaseSync(':memory:');
let mode: 'ok' | 'stalled' | 'failing' = 'ok';
let queries = 0;

function runQuery<T>(query: () => T): Promise<T> {
  queries++;
  if (mode === 'stalled') return new Promise<T>(() => {});
  if (mode === 'failing') return Promise.reject(new Error('D1 is unavailable'));
  return new Promise((resolve) => resolve(query()));
}

function prepare(sql: string, params: string[] = []) {
  return {
    bind: (...values: string[]) => prepare(sql, values),
    first: () => runQuery(() => sqlite.prepare(sql).get(...params) ?? null),
    all: () => runQuery(() => ({ results: sqlite.prepare(sql).all(...params) })),
    run: () => runQuery(() => ({ meta: { changes: Number(sqlite.prepare(sql).run(...params).changes) } })),
  };
}

const env = { DB: { prepare }, JWT_SECRET: 'database-startup-test-secret-32-bytes' } as unknown as Env;
const ctx = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext;
const probe = () => worker.fetch(new Request(PROBE_URL), env, ctx);

// The Worker remembers a successful startup, so the order of these tests matters.
test('a stalled database returns an error instead of hanging', async (t) => {
  t.mock.method(console, 'error', () => {});
  t.mock.timers.enable({ apis: ['setTimeout'] });
  mode = 'stalled';

  const response = probe();
  await new Promise((resolve) => setImmediate(resolve));
  t.mock.timers.tick(10_000);

  assert.equal((await response).status, 500);
});

test('a failed attempt returns an error', async (t) => {
  t.mock.method(console, 'error', () => {});
  mode = 'failing';

  assert.equal((await probe()).status, 500);
});

test('a stalled attempt does not block the next request', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const outsideCalls = t.mock.method(globalThis, 'fetch', async () => new Response(null, { status: 500 }));

  mode = 'stalled';
  void probe();
  await new Promise((resolve) => setImmediate(resolve));

  mode = 'ok';
  assert.equal((await probe()).status, 200);
  assert.equal(outsideCalls.mock.callCount(), 0, 'startup must not depend on outside services');
});

test('startup runs only once after it succeeds', async () => {
  queries = 0;

  assert.equal((await probe()).status, 200);
  assert.equal(queries, 0);
});
