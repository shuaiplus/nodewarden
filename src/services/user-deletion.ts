import type { Env, User } from '../types';
import type { StorageService } from './storage';
import { AuthService } from './auth';
import { deleteBlobObject, getAttachmentObjectKey, getSendFileObjectKey } from './blob-store';

// Delete a user and everything the DB cascade cannot reach: R2 attachment and
// send blobs first (while their metadata rows still exist), then the user row
// and its refresh tokens, then the auth caches. Callers own audit logging.
export async function deleteUserCompletely(env: Env, storage: StorageService, user: User): Promise<void> {
  const attachmentMap = await storage.getAttachmentsByUserId(user.id);
  for (const [cipherId, attachments] of attachmentMap) {
    for (const att of attachments) {
      await deleteBlobObject(env, getAttachmentObjectKey(cipherId, att.id));
    }
  }

  const sends = await storage.getAllSends(user.id);
  for (const send of sends) {
    if (send.type === 1) {
      try {
        const parsed = JSON.parse(send.data) as Record<string, unknown>;
        const fileId = typeof parsed.id === 'string' ? parsed.id : null;
        if (fileId) await deleteBlobObject(env, getSendFileObjectKey(send.id, fileId));
      } catch { /* non-file send or bad data, skip */ }
    }
  }

  await storage.deleteRefreshTokensByUserId(user.id);
  await storage.deleteUserById(user.id);
  AuthService.invalidateUserCache(user.id);
}
