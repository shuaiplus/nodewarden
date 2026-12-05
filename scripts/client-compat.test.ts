import assert from 'node:assert/strict';
import test from 'node:test';

import { handlePublicRoute } from '../src/router-public';
import type { Env } from '../src/types';

const baseEnv = (): Env => ({
  DB: {} as D1Database,
  NOTIFICATIONS_HUB: {} as DurableObjectNamespace,
  BACKUP_TRANSFER_RUNNER: {} as DurableObjectNamespace,
  JWT_SECRET: '0123456789abcdef0123456789abcdef',
});

function fakeDb(): D1Database {
  const make = (): any => ({
    bind: () => make(),
    first: async () => null,
    all: async () => ({ results: [] }),
    run: async () => ({ meta: { changes: 1 } }),
  });
  return { prepare: () => make() } as unknown as D1Database;
}

const notBlocked = async () => null;

const hintRequest = (origin: string) =>
  new Request('https://example.com/api/accounts/password-hint', {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin, 'CF-Connecting-IP': '203.0.113.7' },
    body: JSON.stringify({ email: 'user@example.com' }),
  });

test('password-hint is reachable from a browser-extension origin (no same-origin gate)', async () => {
  const env = { ...baseEnv(), DB: fakeDb() };

  // Before the fix, the extension origin hit a 403 "Forbidden origin" while the
  // same-origin web app passed. The endpoint must not vary by origin.
  const extension = await handlePublicRoute(
    hintRequest('chrome-extension://abcdefghijklmnopabcdefghijklmnop'),
    env,
    '/api/accounts/password-hint',
    'POST',
    notBlocked
  );
  const sameOrigin = await handlePublicRoute(
    hintRequest('https://example.com'),
    env,
    '/api/accounts/password-hint',
    'POST',
    notBlocked
  );

  assert.ok(extension, 'route returned a response');
  assert.ok(sameOrigin, 'route returned a response');
  assert.notEqual(extension!.status, 403, 'extension origin must not be forbidden');
  assert.equal(extension!.status, sameOrigin!.status, 'response must not depend on the request origin');
});

test('registration is still origin-gated (a cross-site page cannot register)', async () => {
  const env = { ...baseEnv(), DB: fakeDb() };
  const res = await handlePublicRoute(
    new Request('https://example.com/api/accounts/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: 'https://evil.example.com' },
      body: JSON.stringify({ email: 'user@example.com' }),
    }),
    env,
    '/api/accounts/register',
    'POST',
    notBlocked
  );
  assert.equal(res!.status, 403);
});
