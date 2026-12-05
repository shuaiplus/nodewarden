import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';

import { generateEmailCode, hashEmailCode, verifyEmailCodeHash } from '../src/services/mail/codes';
import { createEmailLinkToken, verifyEmailLinkToken } from '../src/services/mail/links';
import { deleteUserCompletely } from '../src/services/user-deletion';
import { handleDeleteAccountRecover, handleDeleteAccountRecoverToken } from '../src/handlers/accounts';
import type { Env } from '../src/types';

function repoFile(rel: string): string {
  return readFileSync(new URL(`../${rel}`, import.meta.url), 'utf8');
}

const baseEnv = (): Env => ({
  DB: {} as D1Database,
  NOTIFICATIONS_HUB: {} as DurableObjectNamespace,
  BACKUP_TRANSFER_RUNNER: {} as DurableObjectNamespace,
  JWT_SECRET: '0123456789abcdef0123456789abcdef',
});

test('pending email-change columns are mirrored in every schema location', () => {
  const columns = ['email_new', 'email_new_token'];
  const locations = [
    'migrations/0001_init.sql',
    'src/services/storage-schema.ts',
    'src/services/storage-user-repo.ts',
    'src/services/backup-archive.ts',
    'src/services/backup-import.ts',
  ];
  for (const file of locations) {
    const text = repoFile(file);
    for (const column of columns) {
      assert.ok(text.includes(column), `${file} is missing ${column}`);
    }
  }
  assert.match(repoFile('src/services/storage.ts'), /STORAGE_SCHEMA_VERSION = '2026-12-06-email-change'/);
  assert.match(repoFile('src/types/index.ts'), /emailNewToken/);
});

test('change-email code hash is bound to its scope and id', async () => {
  const secret = baseEnv().JWT_SECRET as string;
  const code = generateEmailCode(6);
  const hash = await hashEmailCode(secret, { scope: 'change-email', id: 'user-1', code });
  assert.equal(await verifyEmailCodeHash(secret, { scope: 'change-email', id: 'user-1', code }, hash), true);
  assert.equal(await verifyEmailCodeHash(secret, { scope: 'verify-email', id: 'user-1', code }, hash), false);
  assert.equal(await verifyEmailCodeHash(secret, { scope: 'change-email', id: 'user-2', code }, hash), false);
  assert.equal(await verifyEmailCodeHash(secret, { scope: 'change-email', id: 'user-1', code: '000000' }, hash), false);
});

test('delete-account link verifies only for its own purpose', async () => {
  const env = baseEnv();
  const token = await createEmailLinkToken(env, { purpose: 'delete-account', userId: 'user-1', email: 'a@example.com' });
  assert.ok(await verifyEmailLinkToken(env, token, 'delete-account'));
  assert.equal(await verifyEmailLinkToken(env, token, 'verify-email'), null);
});

test('deleteUserCompletely removes refresh tokens then the user, and invalidates the cache', async () => {
  const calls: string[] = [];
  const storage = {
    getAttachmentsByUserId: async () => new Map(),
    getAllSends: async () => [],
    deleteRefreshTokensByUserId: async (id: string) => { calls.push(`tokens:${id}`); return 1; },
    deleteUserById: async (id: string) => { calls.push(`user:${id}`); return true; },
  } as any;
  const env = { ATTACHMENTS: { delete: async () => {} } } as unknown as Env;
  await deleteUserCompletely(env, storage, { id: 'user-1', email: 'a@example.com' } as any);
  assert.deepEqual(calls, ['tokens:user-1', 'user:user-1']);
});

test('delete-account link is bound to its user', async () => {
  const env = baseEnv();
  const token = await createEmailLinkToken(env, { purpose: 'delete-account', userId: 'user-1', email: 'a@example.com' });
  const claims = await verifyEmailLinkToken(env, token, 'delete-account');
  assert.equal(claims?.sub, 'user-1');
});

function fakeDb(userRow: Record<string, unknown> | null): { db: D1Database; ran: string[] } {
  const ran: string[] = [];
  const db = {
    prepare(sql: string) {
      return {
        bind(..._args: unknown[]) {
          return {
            async first() {
              return sql.includes('FROM users WHERE id') ? userRow : null;
            },
            async all() {
              return { results: [] };
            },
            async run() {
              ran.push(sql);
              return { meta: { changes: 1 } };
            },
          };
        },
      };
    },
  } as unknown as D1Database;
  return { db, ran };
}

test('delete-recover always returns 200 so accounts cannot be enumerated', async () => {
  const { db } = fakeDb(null);
  const env = { ...baseEnv(), DB: db };
  for (const email of ['known@example.com', 'unknown@example.com', 'not-an-email']) {
    const res = await handleDeleteAccountRecover(
      new Request('https://example.com/api/accounts/delete-recover', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email }),
      }),
      env
    );
    assert.equal(res.status, 200, `email=${email}`);
  }
});

test('delete-recover-token rejects forged/missing and deletes on a valid token', async () => {
  const mk = (db: D1Database, token: string) =>
    new Request('https://example.com/api/accounts/delete-recover-token', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ userId: 'user-1', token }),
    });

  // Forged token.
  {
    const { db } = fakeDb({ id: 'user-1', email: 'a@example.com' });
    const env = { ...baseEnv(), DB: db };
    assert.equal((await handleDeleteAccountRecoverToken(mk(db, 'forged'), env)).status, 400);
  }

  // Valid token but no such user: still 400, never a 500.
  {
    const { db } = fakeDb(null);
    const env = { ...baseEnv(), DB: db };
    const token = await createEmailLinkToken(env, { purpose: 'delete-account', userId: 'user-1', email: 'a@example.com' });
    assert.equal((await handleDeleteAccountRecoverToken(mk(db, token), env)).status, 400);
  }

  // Valid token and existing user: deletes and returns 200.
  {
    const { db, ran } = fakeDb({ id: 'user-1', email: 'a@example.com' });
    const env = { ...baseEnv(), DB: db };
    const token = await createEmailLinkToken(env, { purpose: 'delete-account', userId: 'user-1', email: 'a@example.com' });
    assert.equal((await handleDeleteAccountRecoverToken(mk(db, token), env)).status, 200);
    assert.ok(ran.some((sql) => sql.startsWith('DELETE FROM users')), 'user row deleted');
    assert.ok(ran.some((sql) => sql.startsWith('DELETE FROM refresh_tokens')), 'refresh tokens deleted');
  }
});
