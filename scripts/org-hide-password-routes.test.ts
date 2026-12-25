// Route-level regression tests: a member who may edit but not see passwords
// must never get password material back from a write endpoint.
import assert from 'node:assert/strict';
import test, { type TestContext } from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { StorageService } from '../src/services/storage';
import { handleAuthenticatedRoute } from '../src/router-authenticated';
import { bytesToBase64, encryptBw } from '../webapp/src/lib/crypto';

const owner = '00000000-0000-4000-8000-000000000001';
const otherOwner = '00000000-0000-4000-8000-000000000002';
const id = '00000000-0000-4000-8000-000000000003';
const otherId = '00000000-0000-4000-8000-000000000004';
const attachmentId = '00000000-0000-4000-8000-000000000005';
const revision = '2026-10-04T00:00:00.000Z';
const enc = new Uint8Array(32).fill(1);
const mac = new Uint8Array(32).fill(2);
const session: any = { symEncKey: bytesToBase64(enc), symMacKey: bytesToBase64(mac) };
const encrypt = (value: string) => encryptBw(new TextEncoder().encode(value), enc, mac);

async function fixture(ctx: TestContext) {
  // Execute production SQL in a fresh in-memory SQLite database. Only the D1
  // result wrapper and unrelated audit/notification integrations are substituted.
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(async () => { await new Promise((resolve) => setImmediate(resolve)); sqlite.close(); });
  sqlite.exec(`
    CREATE TABLE ciphers(id TEXT PRIMARY KEY, user_id TEXT, organization_id TEXT,
      type INTEGER, folder_id TEXT, name TEXT, notes TEXT, favorite INTEGER,
      data TEXT, reprompt INTEGER, key TEXT, created_at TEXT, updated_at TEXT,
      archived_at TEXT, deleted_at TEXT);
    CREATE TABLE attachments(id TEXT PRIMARY KEY, cipher_id TEXT,
      file_name TEXT, size INTEGER, size_name TEXT, key TEXT);
    CREATE TABLE folders(id TEXT PRIMARY KEY, user_id TEXT, name TEXT,
      created_at TEXT, updated_at TEXT);
    CREATE TABLE devices(user_id TEXT, push_token TEXT);
    -- Org tables exist on this branch's schema; the vault handlers under test
    -- read and prune them, so the fixture mirrors their production shape
    -- (without FK wiring, matching the minimal style above).
    CREATE TABLE organizations(id TEXT PRIMARY KEY, name TEXT, private_key TEXT,
      public_key TEXT, billing_email TEXT, creation_date TEXT, revision_date TEXT);
    CREATE TABLE organization_users(id TEXT PRIMARY KEY, organization_id TEXT,
      user_id TEXT, email TEXT, key TEXT, status INTEGER, type INTEGER,
      access_all INTEGER, restrict_personal INTEGER NOT NULL DEFAULT 0,
      creation_date TEXT, revision_date TEXT);
    CREATE TABLE collections(id TEXT PRIMARY KEY, organization_id TEXT, name TEXT,
      external_id TEXT, creation_date TEXT, revision_date TEXT);
    CREATE TABLE collection_users(collection_id TEXT, organization_user_id TEXT,
      read_only INTEGER, hide_passwords INTEGER,
      PRIMARY KEY (collection_id, organization_user_id));
    CREATE TABLE cipher_collections(cipher_id TEXT, collection_id TEXT,
      PRIMARY KEY (cipher_id, collection_id));
    CREATE TABLE cipher_user_folders(cipher_id TEXT, user_id TEXT, folder_id TEXT,
      created_at TEXT, updated_at TEXT, PRIMARY KEY (cipher_id, user_id));
  `);
  const db: any = {
    prepare(sql: string) {
      let values: any[] = [];
      const statement = {
        bind(...bound: any[]) { values = bound; return statement; },
        async run() { const result = sqlite.prepare(sql).run(...values); return { success: true, meta: { changes: Number(result.changes) } }; },
        async all() { return { success: true, results: sqlite.prepare(sql).all(...values) }; },
        async first() { return sqlite.prepare(sql).get(...values) ?? null; },
      };
      return statement;
    },
    // Sequential execution is sufficient for the tests; production relies on
    // D1's atomic batches.
    async batch(statements: any[]) { for (const statement of statements) await statement.run(); },
  };
  ctx.mock.method(StorageService.prototype, 'updateRevisionDate', async () => revision);
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
  ctx.mock.method(StorageService.prototype, 'getConfigValue', async () => null);
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogs', async () => {});
  const deletedBlobs: string[] = [];
  const notifications: any[] = [];
  const env: any = {
    DB: db,
    ATTACHMENTS: { delete: async (key: string) => { deletedBlobs.push(key); } },
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async (_url: string, init: RequestInit) => { notifications.push(JSON.parse(init.body as string)); return new Response(null, { status: 204 }); } }),
    },
  };
  const storage = new StorageService(db);
  const base: any = {
    id, userId: owner, type: 1, name: await encrypt('Initial title'),
    notes: await encrypt('Notes'), favorite: false, folderId: null, key: null,
    login: { username: await encrypt('Username'), password: await encrypt('Password') },
    createdAt: revision, updatedAt: revision, deletedAt: null,
  };
  await storage.saveCipher(base);
  await storage.saveCipher({ ...base, id: otherId, userId: otherOwner });
  const route = async (path: string, method: string, body?: unknown, headers: Record<string, string> = {}) => {
    const request = new Request(`https://vault.example.test${path}`, {
      method, headers: { 'Content-Type': 'application/json', ...headers },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const response = await handleAuthenticatedRoute(request, env, owner, { id: owner } as any, path, method);
    assert.ok(response, `${method} ${path} must be handled`);
    return response;
  };
  const attachment = { id: attachmentId, cipherId: id, fileName: await encrypt('file.txt'), key: null, size: 7, sizeName: '7 B' };
  return { storage, base, env, sqlite, route, deletedBlobs, notifications, attachment };
}

const orgCipherId = '00000000-0000-4000-8000-000000000010';

async function hidden(ctx: TestContext) {
  const f = await fixture(ctx);
  // `owner` is the signed-in user: a confirmed plain member, can edit, passwords hidden.
  f.sqlite.exec(`
    INSERT INTO organizations(id, name, creation_date, revision_date) VALUES ('org', 'Team', '${revision}', '${revision}');
    INSERT INTO organization_users(id, organization_id, user_id, email, status, type, access_all, creation_date, revision_date)
      VALUES ('member', 'org', '${owner}', 'm@example.test', 2, 2, 0, '${revision}', '${revision}');
    INSERT INTO collections(id, organization_id, name, creation_date, revision_date) VALUES ('col', 'org', 'c', '${revision}', '${revision}');
    INSERT INTO collection_users(collection_id, organization_user_id, read_only, hide_passwords) VALUES ('col', 'member', 0, 1);
    INSERT INTO cipher_collections(cipher_id, collection_id) VALUES ('${orgCipherId}', 'col');
  `);
  await f.storage.saveCipher({ ...f.base, id: orgCipherId, userId: null, organizationId: 'org' });
  return f;
}

function assertHidden(cipher: any, where: string) {
  assert.equal(cipher.viewPassword, false, `${where}: viewPassword`);
  assert.equal(cipher.login?.password ?? null, null, `${where}: password leaked`);
}

test('update cannot lift hide-passwords with client-sent flags', async (ctx) => {
  const f = await hidden(ctx);
  const response = await f.route(`/api/ciphers/${orgCipherId}`, 'PUT', {
    name: f.base.name, type: 1, viewPassword: true, ViewPassword: true, edit: true, collectionIds: ['col'],
  });
  assert.equal(response.status, 200);
  assertHidden(await response.json(), 'PUT');
});

test('attachment create and delete responses keep passwords hidden', async (ctx) => {
  const f = await hidden(ctx);
  ctx.mock.method(StorageService.prototype, 'updateCipherRevisionDate', async () => ({ userId: owner, revisionDate: revision }));
  f.env.JWT_SECRET = 'test-secret-test-secret-test-secret-0123';
  const created = await f.route(`/api/ciphers/${orgCipherId}/attachment/v2`, 'POST', {
    fileName: await encrypt('a.txt'), key: await encrypt('k'), fileSize: 7,
  });
  assert.equal(created.status, 200);
  const body = await created.json() as any;
  assertHidden(body.cipherResponse, 'attachment create');
  const removed = await f.route(`/api/ciphers/${orgCipherId}/attachment/${body.attachmentId}`, 'DELETE');
  assert.equal(removed.status, 200);
  const after = await removed.json() as any;
  assertHidden(after.cipher ?? after.Cipher ?? after.cipherResponse, 'attachment delete');
});
