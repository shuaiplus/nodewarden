import assert from 'node:assert/strict';
import test from 'node:test';

import {
  REMOTE_ATTACHMENT_SYNC_EXTERNAL_SUBREQUEST_LIMIT,
  REMOTE_ATTACHMENT_SYNC_S3_SUBREQUESTS_PER_ATTACHMENT,
  REMOTE_ATTACHMENT_SYNC_WEB_DAV_SUBREQUESTS_PER_ATTACHMENT,
  countRemotePathSegments,
  getRemoteAttachmentSyncBatchSize,
} from '../src/services/backup-attachment-batch';
import {
  type BackupDestinationRecord,
  type WebDavBackupDestination,
  createBackupDestinationRecord,
} from '../shared/backup-schema';

function createWebDavDestination(remotePath: string): BackupDestinationRecord {
  const record = createBackupDestinationRecord('webdav', 1, { id: 'webdav-test' });
  return {
    ...record,
    destination: {
      ...(record.destination as WebDavBackupDestination),
      remotePath,
    },
  };
}

function createS3Destination(): BackupDestinationRecord {
  return createBackupDestinationRecord('s3', 1, { id: 's3-test' });
}

function worstCaseChunkSubrequests(
  destination: BackupDestinationRecord,
  batchSize: number
): number {
  if (destination.type === 's3') {
    return batchSize * REMOTE_ATTACHMENT_SYNC_S3_SUBREQUESTS_PER_ATTACHMENT;
  }
  const remotePath = String((destination.destination as WebDavBackupDestination).remotePath || '');
  const fixedDirectoryCalls = countRemotePathSegments(remotePath) + 1;
  return fixedDirectoryCalls + batchSize * REMOTE_ATTACHMENT_SYNC_WEB_DAV_SUBREQUESTS_PER_ATTACHMENT;
}

test('WebDAV attachment batch stays inside the Workers free plan subrequest budget', () => {
  // Issue #432: a scheduled WebDAV backup hit "Too many subrequests by single
  // Worker invocation" because the batch size did not account for the per-cipher
  // MKCOL that precedes every attachment upload.
  for (const remotePath of ['', '/', 'nodewarden', 'apps/nodewarden/backups']) {
    const destination = createWebDavDestination(remotePath);
    const batchSize = getRemoteAttachmentSyncBatchSize(destination);
    assert.ok(batchSize >= 1, `batch size must allow progress for ${remotePath || '(root)'}`);
    assert.ok(
      worstCaseChunkSubrequests(destination, batchSize) <= REMOTE_ATTACHMENT_SYNC_EXTERNAL_SUBREQUEST_LIMIT,
      `worst-case chunk used ${worstCaseChunkSubrequests(destination, batchSize)} subrequests for ${remotePath || '(root)'}`
    );
  }
});

test('S3 attachment batch stays inside the Workers free plan subrequest budget', () => {
  // 40 attachments used to cost 40 KV/R2 reads plus 40 PUTs, which is 80
  // subrequests in a single invocation.
  const destination = createS3Destination();
  const batchSize = getRemoteAttachmentSyncBatchSize(destination);
  assert.ok(
    worstCaseChunkSubrequests(destination, batchSize) <= REMOTE_ATTACHMENT_SYNC_EXTERNAL_SUBREQUEST_LIMIT,
    `worst-case chunk used ${worstCaseChunkSubrequests(destination, batchSize)} subrequests`
  );
  assert.ok(batchSize > 1);
});

test('a remote path that leaves no room for attachments is rejected', () => {
  const deepPath = Array.from({ length: 60 }, (_, index) => `segment-${index}`).join('/');
  assert.throws(
    () => getRemoteAttachmentSyncBatchSize(createWebDavDestination(deepPath)),
    /too deep/
  );
});
