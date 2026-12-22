import type { BackupDestinationConfig } from './backup-schema';

// Use the saved endpoint for destructive operations, even when the form has unsaved edits.
export function isBackblazeB2(config?: BackupDestinationConfig): boolean {
  if (!config || !('endpoint' in config)) return false;
  try {
    const host = new URL(config.endpoint).hostname.toLowerCase().replace(/\.$/, '');
    const bucket = config.bucket.trim().toLowerCase();
    const regional = /^s3\.[a-z0-9-]+\.backblazeb2\.com$/;
    return regional.test(host) || (
      config.addressingStyle === 'virtual-hosted-style' &&
      host.startsWith(bucket + '.') && regional.test(host.slice(bucket.length + 1))
    );
  } catch {
    return false;
  }
}

// Current and pre-checksum archive names, relative to the destination root.
export function isManagedBackupArchive(path: string): boolean {
  return /^nodewarden_backup_\d{8}_\d{6}(?:_[0-9a-f]{5})?\.zip$/.test(path);
}
