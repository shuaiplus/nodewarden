import type { BackupDestinationRecord, WebDavBackupDestination } from './backup-config';

// Cloudflare counts every Workers KV / R2 / D1 binding call and every fetch()
// (including each redirect hop) as a subrequest. The Workers Free plan allows
// 50 subrequests per invocation, so the attachment sync keeps each Durable
// Object chunk well below that budget.
export const REMOTE_ATTACHMENT_SYNC_EXTERNAL_SUBREQUEST_LIMIT = 50;
export const REMOTE_ATTACHMENT_SYNC_SUBREQUEST_RESERVE = 6;

// Live in the free plan subrequest budget while still allowing the sync loop to
// make progress when a destination does not need many requests.
export const REMOTE_ATTACHMENT_SYNC_MAX_WEB_DAV_BATCH_SIZE = 18;
export const REMOTE_ATTACHMENT_SYNC_MAX_S3_BATCH_SIZE = 40;

// Per-attachment cost inside the upload chunk invocation:
// - one blob read from KV/R2,
// - one PUT to the remote provider,
// - for WebDAV, one MKCOL for the per-cipher attachment directory.
export const REMOTE_ATTACHMENT_SYNC_WEB_DAV_SUBREQUESTS_PER_ATTACHMENT = 3;
export const REMOTE_ATTACHMENT_SYNC_S3_SUBREQUESTS_PER_ATTACHMENT = 2;

export function countRemotePathSegments(value: string): number {
  return String(value || '').replace(/\\/g, '/').split('/').filter(Boolean).length;
}

export function getRemoteAttachmentSyncBatchSize(destination: BackupDestinationRecord): number {
  const available = REMOTE_ATTACHMENT_SYNC_EXTERNAL_SUBREQUEST_LIMIT
    - REMOTE_ATTACHMENT_SYNC_SUBREQUEST_RESERVE;

  if (destination.type === 's3') {
    return Math.max(1, Math.min(
      REMOTE_ATTACHMENT_SYNC_MAX_S3_BATCH_SIZE,
      Math.floor(available / REMOTE_ATTACHMENT_SYNC_S3_SUBREQUESTS_PER_ATTACHMENT)
    ));
  }

  const remotePath = String((destination.destination as WebDavBackupDestination).remotePath || '');
  // remotePath segments plus the shared "attachments" directory. Each distinct
  // cipher directory is already covered by the per-attachment cost above.
  const fixedWebDavDirectoryCalls = countRemotePathSegments(remotePath) + 1;
  const availableForAttachments = available - fixedWebDavDirectoryCalls;

  if (availableForAttachments < REMOTE_ATTACHMENT_SYNC_WEB_DAV_SUBREQUESTS_PER_ATTACHMENT) {
    throw new Error('WebDAV remote backup path is too deep for safe attachment batching');
  }

  return Math.max(1, Math.min(
    REMOTE_ATTACHMENT_SYNC_MAX_WEB_DAV_BATCH_SIZE,
    Math.floor(availableForAttachments / REMOTE_ATTACHMENT_SYNC_WEB_DAV_SUBREQUESTS_PER_ATTACHMENT)
  ));
}
