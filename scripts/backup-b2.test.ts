import assert from 'node:assert/strict';
import test, { type TestContext } from 'node:test';
import { createBackupDestinationRecord, type S3BackupDestination } from '../shared/backup-schema';
import {
  createRemoteBackupTransferSession,
  deleteRemoteBackupFile,
  pruneRemoteBackupArchives,
} from '../src/services/backup-uploader';

const endpoint = 'https://s3.us-west-004.backblazeb2.com';
const archive = 'nodewarden_backup_20260101_030000_abcde.zip';

function s3(options: Partial<S3BackupDestination> = {}) {
  return {
    ...createBackupDestinationRecord('s3', 1),
    destination: {
      endpoint, bucket: 'backups', rootPath: '', region: 'us-west-004', addressingStyle: 'path-style' as const,
      accessKeyId: crypto.randomUUID(), secretAccessKey: crypto.randomUUID(), ...options,
    },
  };
}

function intercept(ctx: TestContext, ...responses: Response[]) {
  const calls: { method: string; url: URL }[] = [];
  ctx.mock.method(globalThis, 'fetch', async (input: string | URL, init: RequestInit) => {
    calls.push({ method: init.method!, url: new URL(input) });
    const response = responses.shift();
    assert.ok(response, 'Unexpected request');
    return response;
  });
  return calls;
}

function version(id: string, key = archive, latest = true, tag = 'Version') {
  return `<${tag}><Key>${key.replaceAll('&', '&amp;')}</Key><VersionId>${id}</VersionId><IsLatest>${latest}</IsLatest></${tag}>`;
}

function page(entries = '', next = '') {
  return new Response(`<ListVersionsResult><IsTruncated>${!!next}</IsTruncated>${entries}${next}</ListVersionsResult>`);
}

test('B2 collects all pages before deleting only exact keys, keeping the current marker until last', async (ctx) => {
  const key = `a & b/${archive}`;
  const cursor = `<NextKeyMarker>a &amp; b/${archive}</NextKeyMarker><NextVersionIdMarker>v+/=</NextVersionIdMarker>`;
  const calls = intercept(ctx,
    page(version('hide', key, true, 'DeleteMarker') + version('v+/=', key, false), cursor),
    page(version('old', key, false) + version('similar', key + '.bak') + version('space', key + ' ')),
    new Response(), new Response(), new Response(), page(version('similar', key + '.bak')),
  );
  await deleteRemoteBackupFile(s3({ rootPath: 'a & b' }), archive);
  assert.deepEqual(calls.map(c => c.method), ['GET', 'GET', 'DELETE', 'DELETE', 'DELETE', 'GET']);
  for (const { method, url } of calls) {
    if (method === 'GET') {
      assert.equal(url.pathname, '/backups');
      assert.ok(url.searchParams.has('versions'));
      assert.equal(url.searchParams.get('prefix'), key);
    } else {
      assert.equal(decodeURIComponent(url.pathname), '/backups/' + key);
    }
  }
  assert.equal(calls[1].url.searchParams.get('key-marker'), key);
  assert.match(calls[1].url.search, /key-marker=a%20%26%20b%2F/);
  assert.match(calls[1].url.search, /version-id-marker=v%2B%2F%3D/);
  assert.equal(calls[1].url.searchParams.get('version-id-marker'), 'v+/=');
  assert.equal(calls[5].url.searchParams.has('key-marker'), false);
  const ids = calls.slice(2, 5).map(c => c.url.searchParams.get('versionId'));
  assert.equal(ids.pop(), 'hide');
  assert.deepEqual(ids.sort(), ['old', 'v+/=']);
});

test('B2 retention counts managed archives, protects the fresh upload, and ignores other ZIPs', async (ctx) => {
  const fresh = 'nodewarden_backup_20260102_030000_123ab.zip';
  const keep = 'nodewarden_backup_20260103_030000_98765.zip';
  const files = [
    fresh, archive, keep, 'unrelated.zip', 'attachments/' + archive, 'attachments/.nodewarden-attachment-index.v1.json',
    '/' + archive, archive + '/', archive + ' ',
  ];
  const contents = files.map((key, i) =>
    `<Contents><Key>${key}</Key><LastModified>2026-01-0${i + 1}T00:00:00Z</LastModified></Contents>`
  );
  const calls = intercept(ctx,
    new Response(`<ListBucketResult>${contents.join('')}</ListBucketResult>`),
    page(version('current') + version('prior', archive, false)), new Response(), new Response(), page(),
  );
  assert.equal(await pruneRemoteBackupArchives(s3({ addressingStyle: 'virtual-hosted-style' }), 2, fresh), 1);
  assert.ok(calls.every(c => c.url.hostname === 'backups.s3.us-west-004.backblazeb2.com'));
  const removed = calls.filter(c => c.method === 'DELETE');
  assert.deepEqual(removed.map(c => c.url.pathname), ['/' + archive, '/' + archive]);
  assert.deepEqual(removed.map(c => c.url.searchParams.get('versionId')), ['prior', 'current']);
});

test('B2 rechecks a 404 on an already bucket-hosted endpoint with a legacy archive', async (ctx) => {
  const legacy = 'nodewarden_backup_20250601_010203.zip';
  const destination = s3({ endpoint: 'https://backups.s3.us-west-004.backblazeb2.com', addressingStyle: 'virtual-hosted-style' });
  const xml = `<s:ListVersionsResult xmlns:s="http://s3.amazonaws.com/doc/2006-03-01/">
    <s:Version><s:Key>${legacy}</s:Key><s:VersionId>v&#43;&#x2F;&#61;</s:VersionId><s:IsLatest>true</s:IsLatest></s:Version>
    <s:IsTruncated>false</s:IsTruncated></s:ListVersionsResult>`;
  const calls = intercept(ctx, new Response(xml), new Response(null, { status: 404 }), page());
  await deleteRemoteBackupFile(destination, legacy);
  assert.deepEqual(calls.map(c => c.method), ['GET', 'DELETE', 'GET']);
  const url = calls[1].url;
  assert.equal(url.hostname, 'backups.s3.us-west-004.backblazeb2.com');
  assert.equal(url.pathname, '/' + legacy);
  assert.equal(url.searchParams.get('versionId'), 'v+/=');
});

test('B2 rejects unmanaged keys and treats a missing archive as already deleted', async (ctx) => {
  const calls = intercept(ctx, page());
  for (const path of ['unrelated.zip', 'nodewarden_backup_bad.zip', 'attachments/' + archive, '/' + archive, archive + '/']) {
    await assert.rejects(deleteRemoteBackupFile(s3(), path));
  }
  assert.equal(calls.length, 0);
  await deleteRemoteBackupFile(s3(), archive);
  assert.deepEqual(calls.map(c => c.method), ['GET']);
});

test('B2 uses one canonical folder for listing and deletion, and rejects dot segments', async (ctx) => {
  const key = `dir/backups/${archive}`;
  const calls = intercept(ctx, page(version('v1', key)), new Response(), page());
  for (const rootPath of ['dir/../backups', 'dir/./backups']) {
    await assert.rejects(deleteRemoteBackupFile(s3({ rootPath }), archive));
  }
  assert.equal(calls.length, 0);
  await deleteRemoteBackupFile(s3({ rootPath: 'dir//backups' }), archive);
  assert.deepEqual(calls.map(c => c.method), ['GET', 'DELETE', 'GET']);
  assert.equal(calls[0].url.searchParams.get('prefix'), key);
  assert.equal(calls[1].url.pathname, '/backups/' + key);
  assert.equal(calls[2].url.searchParams.get('prefix'), key);
});

for (const [name, response] of [
  ['permission denied', new Response(null, { status: 403 })],
  ['non-list response', new Response('<Error/>')],
  ['incomplete version element', page(`<Version><Key>${archive}</Key>`)],
  ['missing version ID', page(version(''))],
  ['missing current version', page(version('orphan', archive, false))],
  ['contradictory latest flags', page(version('v1') + version('v2'))],
  ['incomplete cursor', page(version('v1'), '<NextKeyMarker>partial</NextKeyMarker>')],
] as const) {
  test(`B2 does not delete after a failed listing: ${name}`, async (ctx) => {
    const calls = intercept(ctx, response);
    await assert.rejects(deleteRemoteBackupFile(s3(), archive));
    assert.deepEqual(calls.map(c => c.method), ['GET']);
  });
}

test('B2 aborts a repeated pagination cursor before making changes', async (ctx) => {
  const cursor = `<NextKeyMarker>${archive}</NextKeyMarker><NextVersionIdMarker>v2</NextVersionIdMarker>`;
  const calls = intercept(ctx, page(version('v2'), cursor), page(version('v1', archive, false), cursor));
  await assert.rejects(deleteRemoteBackupFile(s3(), archive));
  assert.deepEqual(calls.map(c => c.method), ['GET', 'GET']);
});

test('B2 does not remove the current marker or fall back to key-only deletion on failure', async (ctx) => {
  const calls = intercept(ctx,
    page(version('hide', archive, true, 'DeleteMarker') + version('locked', archive, false)),
    new Response(null, { status: 403 }),
  );
  await assert.rejects(deleteRemoteBackupFile(s3(), archive));
  assert.deepEqual(calls.map(c => c.method), ['GET', 'DELETE']);
  assert.equal(calls[1].url.searchParams.get('versionId'), 'locked');
});

test('B2 reports a concurrent version without deleting it', async (ctx) => {
  const calls = intercept(ctx, page(version('initial')), new Response(), page(version('concurrent')));
  await assert.rejects(deleteRemoteBackupFile(s3(), archive));
  assert.deepEqual(calls.map(c => c.method), ['GET', 'DELETE', 'GET']);
  assert.equal(calls[1].url.searchParams.get('versionId'), 'initial');
});

test('B2 rollback only removes the version returned by the upload and requires its ID', async (ctx) => {
  const calls = intercept(ctx, new Response(null, { headers: { 'x-amz-version-id': 'put+/=' } }), new Response(), new Response());
  const session = createRemoteBackupTransferSession(s3());
  const upload = await session.uploadArchive(new Uint8Array(), archive);
  assert.equal(upload.versionId, 'put+/=');
  await assert.rejects(session.rollbackArchive('nodewarden_backup_20260102_030000.zip', upload));
  await session.rollbackArchive(archive, upload);
  const noId = await session.uploadArchive(new Uint8Array(), archive);
  await assert.rejects(session.rollbackArchive(archive, noId));
  assert.deepEqual(calls.map(c => c.method), ['PUT', 'DELETE', 'PUT']);
  assert.equal(calls[1].url.searchParams.get('versionId'), 'put+/=');
});

test('other S3 endpoints and WebDAV retain ordinary deletion', async (ctx) => {
  const destinations = [
    s3({ endpoint: 'https://s3.amazonaws.com' }),
    s3({ endpoint: 'https://example.r2.cloudflarestorage.com' }),
    s3({ endpoint: 'https://s3.example.backblazeb2.com.example.org' }),
    s3({ endpoint: 'https://other.s3.us-west-004.backblazeb2.com', addressingStyle: 'virtual-hosted-style' }),
    s3({ endpoint: 'https://backups.s3.us-west-004.backblazeb2.com', addressingStyle: 'path-style' }),
    {
      ...createBackupDestinationRecord('webdav', 1),
      destination: { baseUrl: 'https://dav.example.org', username: 'example', password: crypto.randomUUID(), remotePath: 'files' },
    },
  ];
  const calls = intercept(ctx, ...destinations.map(() => new Response()));
  for (const destination of destinations) await deleteRemoteBackupFile(destination, archive);
  assert.deepEqual(calls.map(c => c.method), destinations.map(() => 'DELETE'));
  assert.ok(calls.every(c => !c.url.search));
});
