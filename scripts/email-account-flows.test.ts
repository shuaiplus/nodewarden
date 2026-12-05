import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';

import { generateEmailCode, hashEmailCode, verifyEmailCodeHash } from '../src/services/mail/codes';
import { createEmailLinkToken, verifyEmailLinkToken } from '../src/services/mail/links';
import { deleteUserCompletely } from '../src/services/user-deletion';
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
