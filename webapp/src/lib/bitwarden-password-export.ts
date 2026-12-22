import { argon2idAsync } from '@noble/hashes/argon2.js';
import type { PreloginKdfConfig } from './api/auth';
import { decryptStr, hkdfExpand, MacMismatchError, pbkdf2, requireWebCrypto } from './crypto';
import { t } from './i18n';
import type { BitwardenJsonInput } from './import-formats-bitwarden';

interface PasswordExportKdf extends Partial<PreloginKdfConfig> {
  salt?: string;
}

export interface BitwardenPasswordProtectedInput extends BitwardenJsonInput, PasswordExportKdf {
  encrypted: true;
  passwordProtected: true;
  data?: string;
}

function isPositiveInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}

export async function derivePasswordProtectedFileKey(
  file: PasswordExportKdf,
  password: string,
  format: 'bitwarden' | 'legacy-nodewarden' = 'bitwarden'
): Promise<{ enc: Uint8Array; mac: Uint8Array }> {
  const { salt, kdfType, kdfIterations: iterations } = file;
  if (typeof salt !== 'string' || !salt.trim() || !isPositiveInteger(iterations)) {
    throw new Error(t('txt_import_invalid_password_protected_file'));
  }

  let keyMaterial: Uint8Array;
  if (kdfType === 0) {
    keyMaterial = await pbkdf2(password, salt, iterations, 32);
  } else if (kdfType === 1) {
    const { kdfMemory: memoryMiB, kdfParallelism: parallelism } = file;
    if (!isPositiveInteger(memoryMiB) || !isPositiveInteger(parallelism)) {
      throw new Error(t('txt_invalid_argon2id_params'));
    }
    // Bitwarden hashes the UTF-8 bytes of the base64 text, without decoding it first.
    const encoder = new TextEncoder();
    const saltText = encoder.encode(salt);
    const argonSalt = format === 'legacy-nodewarden'
      ? saltText
      : new Uint8Array(await requireWebCrypto().subtle.digest('SHA-256', saltText));
    const memoryKiB = memoryMiB * 1024;
    keyMaterial = await argon2idAsync(encoder.encode(password), argonSalt, {
      t: iterations,
      m: memoryKiB,
      p: parallelism,
      dkLen: 32,
      maxmem: memoryKiB * 1024 + 1024 * 1024,
      asyncTick: 10,
    });
  } else {
    throw new Error(t('txt_unsupported_kdf_type', { type: String(kdfType) }));
  }

  const enc = await hkdfExpand(keyMaterial, 'enc', 32);
  const mac = await hkdfExpand(keyMaterial, 'mac', 32);
  return { enc, mac };
}

export async function decryptPasswordProtectedExport(
  file: BitwardenPasswordProtectedInput,
  password: string
): Promise<unknown> {
  const { encKeyValidation_DO_NOT_EDIT: validation, data } = file;
  if (typeof validation !== 'string' || !validation.startsWith('2.') || typeof data !== 'string' || !data.startsWith('2.')) {
    throw new Error(t('txt_import_invalid_password_protected_file'));
  }
  const trimmed = password.trim();
  if (!trimmed) throw new Error(t('txt_import_file_password_required'));

  // Older NodeWarden exports trimmed the password and used the salt text directly for Argon2id.
  for (const format of ['bitwarden', 'legacy-nodewarden'] as const) {
    const legacy = format === 'legacy-nodewarden';
    if (legacy && file.kdfType === 0 && password === trimmed) break;
    const key = await derivePasswordProtectedFileKey(file, legacy ? trimmed : password, format);
    try {
      await decryptStr(validation, key.enc, key.mac);
    } catch (error) {
      if (error instanceof MacMismatchError) continue;
      throw new Error(t('txt_import_invalid_password_protected_file'));
    }

    try {
      return JSON.parse(await decryptStr(data, key.enc, key.mac));
    } catch {
      throw new Error(t('txt_import_decrypt_failed'));
    }
  }
  throw new Error(t('txt_invalid_file_password'));
}
