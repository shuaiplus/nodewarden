import { Env, Cipher, Folder, CipherType } from '../types';
import { notifyUserVaultSync } from '../durable/notifications-hub';
import { StorageService } from '../services/storage';
import { errorResponse, jsonResponse } from '../utils/response';
import { readActingDeviceIdentifier } from '../utils/device';
import { generateUUID } from '../utils/uuid';
import { LIMITS } from '../config/limits';
import { bumpOrganizationMembers } from '../utils/org-notify';
import { ORG_SELF_SERVICE_REGISTRATION_CONFIG_KEY, ORG_USER_STATUS, ORG_USER_TYPE } from '../config/org';
import { normalizeCipherLoginForStorage, normalizeCipherSshKeyForCompatibility, validateCipherEncryptedFieldsForCompatibility } from './ciphers';

// Bitwarden client import request format
interface CiphersImportRequest {
  ciphers: Array<{
    id?: string | null;
    type: number;
    name?: string | null;
    notes?: string | null;
    favorite?: boolean;
    reprompt?: number;
    sshKey?: any | null;
    bankAccount?: any | null;
    driversLicense?: any | null;
    passport?: any | null;
    key?: string | null;
    login?: {
      uris?: Array<{ uri: string | null; uriChecksum?: string | null; match?: number | null }> | null;
      username?: string | null;
      password?: string | null;
      totp?: string | null;
      autofillOnPageLoad?: boolean | null;
      uri?: string | null;
      passwordRevisionDate?: string | null;
      [key: string]: any;
    } | null;
    card?: {
      cardholderName?: string | null;
      brand?: string | null;
      number?: string | null;
      expMonth?: string | null;
      expYear?: string | null;
      code?: string | null;
    } | null;
    identity?: {
      title?: string | null;
      firstName?: string | null;
      middleName?: string | null;
      lastName?: string | null;
      address1?: string | null;
      address2?: string | null;
      address3?: string | null;
      city?: string | null;
      state?: string | null;
      postalCode?: string | null;
      country?: string | null;
      company?: string | null;
      email?: string | null;
      phone?: string | null;
      ssn?: string | null;
      username?: string | null;
      passportNumber?: string | null;
      licenseNumber?: string | null;
    } | null;
    secureNote?: { type: number } | null;
    fields?: Array<{
      name?: string | null;
      value?: string | null;
      type: number;
      linkedId?: number | null;
    }> | null;
    passwordHistory?: Array<{
      password: string;
      lastUsedDate: string;
    }> | null;
    [key: string]: any;
  }>;
  folders: Array<{
    name: string;
  }>;
  folderRelationships: Array<{
    key: number;   // cipher index
    value: number; // folder index
  }>;
}

function bindNull(v: any): any {
  return v === undefined ? null : v;
}

function readAliasedImportProp<T = unknown>(source: any, aliases: string[]): T | undefined {
  if (!source || typeof source !== 'object') return undefined;
  for (const key of aliases) {
    if (Object.prototype.hasOwnProperty.call(source, key)) {
      return source[key] as T;
    }
  }
  return undefined;
}

function normalizeOptionalId(value: unknown): string | null {
  if (value == null) return null;
  const normalized = String(value).trim();
  return normalized ? normalized : null;
}

async function runBatchInChunks(db: D1Database, statements: D1PreparedStatement[], chunkSize: number): Promise<void> {
  for (let i = 0; i < statements.length; i += chunkSize) {
    const chunk = statements.slice(i, i + chunkSize);
    await db.batch(chunk);
  }
}

// POST /api/ciphers/import - Bitwarden client import endpoint
export async function handleCiphersImport(request: Request, env: Env, userId: string): Promise<Response> {
  const storage = new StorageService(env.DB);
  const url = new URL(request.url);
  const returnCipherMap = url.searchParams.get('returnCipherMap') === '1';

  let importData: CiphersImportRequest;
  try {
    importData = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  const folders = Array.isArray(importData.folders) ? importData.folders : [];
  const ciphers = Array.isArray(importData.ciphers) ? importData.ciphers : [];
  const folderRelationships = Array.isArray(importData.folderRelationships) ? importData.folderRelationships : [];

  if (folders.length + ciphers.length > LIMITS.performance.importItemLimit) {
    return errorResponse(`Import exceeds maximum of ${LIMITS.performance.importItemLimit} items`, 400);
  }

  const now = new Date().toISOString();
  const batchChunkSize = LIMITS.performance.bulkMoveChunkSize;

  // Resolve existing folders up front so imported folders whose (encrypted)
  // name exactly matches an existing vault folder reuse that row instead of
  // creating a duplicate. Folder names are opaque ciphertext, so only exact
  // string matches dedupe here; the first-party webapp additionally matches
  // decrypted names client-side before sending the payload.
  const existingFolders = await storage.getAllFolders(userId);
  const existingFolderIds = new Set(existingFolders.map((folder) => folder.id));
  const existingFolderIdByName = new Map<string, string>();
  for (const folder of existingFolders) {
    if (folder.name && !existingFolderIdByName.has(folder.name)) {
      existingFolderIdByName.set(folder.name, folder.id);
    }
  }

  // Create folders and build index -> id mapping
  const folderIdMap = new Map<number, string>();
  const createdFolderIdByName = new Map<string, string>();
  const folderRows: Folder[] = [];
  
  for (let i = 0; i < folders.length; i++) {
    const importedFolder = folders[i] && typeof folders[i] === 'object' ? folders[i] : null;
    const name = typeof importedFolder?.name === 'string' && importedFolder.name ? importedFolder.name : 'Folder';

    // Reuse an existing vault folder — or an earlier folder in this payload
    // with the same name — rather than inserting a duplicate row.
    const reusedFolderId = existingFolderIdByName.get(name) ?? createdFolderIdByName.get(name);
    if (reusedFolderId) {
      folderIdMap.set(i, reusedFolderId);
      continue;
    }

    const folderId = generateUUID();
    createdFolderIdByName.set(name, folderId);
    folderIdMap.set(i, folderId);

    const folder: Folder = {
      id: folderId,
      userId: userId,
      name: name,
      createdAt: now,
      updatedAt: now,
    };

    folderRows.push(folder);
  }

  if (folderRows.length > 0) {
    const folderStatements = folderRows.map(folder =>
      env.DB
        .prepare(
          'INSERT INTO folders(id, user_id, name, created_at, updated_at) VALUES(?, ?, ?, ?, ?) ' +
          'ON CONFLICT(id) DO UPDATE SET user_id=excluded.user_id, name=excluded.name, updated_at=excluded.updated_at'
        )
        .bind(folder.id, folder.userId, folder.name, folder.createdAt, folder.updatedAt)
    );
    await runBatchInChunks(env.DB, folderStatements, batchChunkSize);
  }

  // Build cipher index -> folder id mapping from relationships
  const cipherFolderMap = new Map<number, string>();
  for (const rel of folderRelationships) {
    if (!rel || typeof rel !== 'object') continue;
    const folderId = folderIdMap.get(rel.value);
    if (folderId) {
      cipherFolderMap.set(rel.key, folderId);
    }
  }

  // Organization support: ciphers may carry organizationId + collectionIds
  // (the webapp import flow re-encrypts org items with the org key before
  // sending them here). Resolve membership and writable collections up front.
  const requestedOrganizationIds = Array.from(new Set(
    ciphers
      .map((c) => normalizeOptionalId((c as Record<string, unknown> as any)?.organizationId))
      .filter((id): id is string => !!id)
  ));
  const organizationMemberships = new Map<string, { accessAll: boolean; editableCollectionIds: Set<string>; validCollectionIds: Set<string> }>();
  for (const organizationId of requestedOrganizationIds) {
    const membership = await storage.getOrganizationUserForUser(organizationId, userId);
    if (!membership || membership.status !== ORG_USER_STATUS.CONFIRMED) {
      return errorResponse(`Organization ${organizationId} not found`, 404);
    }
    const orgCollections = await storage.listCollectionsForOrganization(organizationId);
    const validCollectionIds = new Set(orgCollections.map((collection) => collection.id));
    const editableCollectionIds = membership.accessAll
      ? new Set(orgCollections.map((collection) => collection.id))
      : new Set(
          (await storage.listCollectionUsersByOrganizationUser(membership.id))
            .filter((row) => !row.readOnly)
            .map((row) => row.collectionId)
        );
    organizationMemberships.set(organizationId, { accessAll: membership.accessAll, editableCollectionIds, validCollectionIds });
  }

  // Membership restriction (family/parental control): a member flagged
  // "organization items only" cannot import into the personal vault. The
  // whole import is rejected — a partial import would silently drop the
  // personal rows, and a password manager must fail loudly, not partially.
  // Personal FOLDERS are deliberately still imported when no personal cipher
  // blocks the file: they are the per-user filing targets for organization
  // items, so a restricted member needs them.
  const personalCipherCount = ciphers.filter(
    (c) => !normalizeOptionalId((c as Record<string, unknown> as any)?.organizationId)
  ).length;
  if (personalCipherCount > 0 && (await storage.userHasPersonalVaultRestriction(userId))) {
    return errorResponse('This account can only add items to an organization; personal imports are not allowed.', 403);
  }

  // Create ciphers
  const cipherRows: Cipher[] = [];
  const cipherCollectionRows: Array<{ cipherId: string; collectionId: string }> = [];
  const cipherMapRows: Array<{ index: number; sourceId: string | null; id: string }> = [];
  // Per-user filing of organization ciphers (mirrors the org create flow in
  // handlers/ciphers.ts): org rows never persist a personal folder id, so the
  // folder computed above is filed into cipher_user_folders for the acting
  // user and overlaid by sync/list responses.
  const orgFolderFilingRows: Array<{ cipherId: string; folderId: string }> = [];
  for (let i = 0; i < ciphers.length; i++) {
    const c = ciphers[i] && typeof ciphers[i] === 'object' ? ciphers[i] : {} as CiphersImportRequest['ciphers'][number];
    const importedFolderId = normalizeOptionalId(readAliasedImportProp<string | null>(c, ['folderId', 'FolderId']));
    const folderId = cipherFolderMap.get(i) || (importedFolderId && existingFolderIds.has(importedFolderId) ? importedFolderId : null);
    const sourceIdRaw = String(c?.id ?? '').trim();
    const sourceId = sourceIdRaw || null;
    const login = readAliasedImportProp<any | null>(c, ['login', 'Login']);
    const card = readAliasedImportProp<any | null>(c, ['card', 'Card']);
    const identity = readAliasedImportProp<any | null>(c, ['identity', 'Identity']);
    const secureNote = readAliasedImportProp<any | null>(c, ['secureNote', 'SecureNote']);
    const sshKey = readAliasedImportProp<any | null>(c, ['sshKey', 'SshKey']);
    const bankAccount = readAliasedImportProp<any | null>(c, ['bankAccount', 'BankAccount']);
    const driversLicense = readAliasedImportProp<any | null>(c, ['driversLicense', 'DriversLicense']);
    const passport = readAliasedImportProp<any | null>(c, ['passport', 'Passport']);
    const fields = readAliasedImportProp<any[] | null>(c, ['fields', 'Fields']);
    const passwordHistory = readAliasedImportProp<any[] | null>(c, ['passwordHistory', 'PasswordHistory']);
    const key = readAliasedImportProp<string | null>(c, ['key', 'Key']);

    const cipher: Cipher = {
      ...c,
      id: generateUUID(),
      userId: userId,
      type: c.type as CipherType,
      folderId: folderId,
      name: c.name ?? 'Untitled',
      notes: c.notes ?? null,
      favorite: c.favorite ?? false,
      login: login ? {
        ...login,
        username: login.username ?? null,
        password: login.password ?? null,
        uris: login.uris?.map((u: any) => ({
          ...u,
          uri: u.uri ?? null,
          uriChecksum: u.uriChecksum ?? null,
          match: u.match ?? null,
        })) || null,
        totp: login.totp ?? null,
        autofillOnPageLoad: login.autofillOnPageLoad ?? null,
        fido2Credentials: Array.isArray(login.fido2Credentials) ? login.fido2Credentials : null,
        uri: login.uri ?? null,
        passwordRevisionDate: login.passwordRevisionDate ?? null,
      } : null,
      card: card ? {
        ...card,
        cardholderName: card.cardholderName ?? null,
        brand: card.brand ?? null,
        number: card.number ?? null,
        expMonth: card.expMonth ?? null,
        expYear: card.expYear ?? null,
        code: card.code ?? null,
      } : null,
      identity: identity ? {
        ...identity,
        title: identity.title ?? null,
        firstName: identity.firstName ?? null,
        middleName: identity.middleName ?? null,
        lastName: identity.lastName ?? null,
        address1: identity.address1 ?? null,
        address2: identity.address2 ?? null,
        address3: identity.address3 ?? null,
        city: identity.city ?? null,
        state: identity.state ?? null,
        postalCode: identity.postalCode ?? null,
        country: identity.country ?? null,
        company: identity.company ?? null,
        email: identity.email ?? null,
        phone: identity.phone ?? null,
        ssn: identity.ssn ?? null,
        username: identity.username ?? null,
        passportNumber: identity.passportNumber ?? null,
        licenseNumber: identity.licenseNumber ?? null,
      } : null,
      secureNote: secureNote ?? null,
      fields: fields?.map((f: any) => ({
        ...f,
        name: f.name ?? null,
        value: f.value ?? null,
        type: f.type,
        linkedId: f.linkedId ?? null,
      })) || null,
      passwordHistory: passwordHistory ?? null,
      reprompt: c.reprompt ?? 0,
      sshKey: normalizeCipherSshKeyForCompatibility(sshKey ?? null),
      bankAccount: bankAccount ?? null,
      driversLicense: driversLicense ?? null,
      passport: passport ?? null,
      key: key ?? null,
      createdAt: now,
      updatedAt: now,
      archivedAt: null,
      deletedAt: null,
    };
    cipher.login = normalizeCipherLoginForStorage(cipher.login);
    const compatibilityError = validateCipherEncryptedFieldsForCompatibility(cipher);
    if (compatibilityError) {
      return errorResponse(`Cipher ${i + 1}: ${compatibilityError}`, 400);
    }

    // Organization ciphers: validate access, detach from the personal vault.
    const importOrganizationId = normalizeOptionalId((c as Record<string, unknown> as any)?.organizationId);
    const importCollectionIds = Array.isArray((c as Record<string, unknown> as any)?.collectionIds)
      ? Array.from(new Set(((c as Record<string, unknown> as any).collectionIds as unknown[])
          .map((collectionId) => String(collectionId || '').trim())
          .filter(Boolean)))
      : [];
    if (importOrganizationId) {
      const membership = organizationMemberships.get(importOrganizationId);
      if (!membership) {
        return errorResponse(`Cipher ${i + 1}: organization not found`, 404);
      }
      if (!importCollectionIds.length) {
        return errorResponse(`Cipher ${i + 1}: at least one collection is required for organization items`, 400);
      }
      for (const collectionId of importCollectionIds) {
        if (!membership.validCollectionIds.has(collectionId)) {
          return errorResponse(`Cipher ${i + 1}: collection ${collectionId} does not belong to this organization`, 400);
        }
        if (!membership.editableCollectionIds.has(collectionId)) {
          return errorResponse(`Cipher ${i + 1}: you do not have permission to add ciphers to collection ${collectionId}`, 403);
        }
      }
      cipher.userId = null;
      cipher.organizationId = importOrganizationId;
      // Keep the computed personal folder as a per-user filing; the shared row
      // itself never carries a personal folder id.
      if (folderId) orgFolderFilingRows.push({ cipherId: cipher.id, folderId });
      cipher.folderId = null;
      for (const collectionId of importCollectionIds) {
        cipherCollectionRows.push({ cipherId: cipher.id, collectionId });
      }
    }

    cipherRows.push(cipher);
    cipherMapRows.push({ index: i, sourceId, id: cipher.id });
  }

  if (cipherRows.length > 0) {
    const cipherStatements = cipherRows.map(cipher => {
      // Strip server-managed org fields so the data blob cannot leak stale
      // collection/organization associations into future passthroughs.
      const { organizationId: _orgId, collectionIds: _collIds, ...dataOnly } = cipher as Record<string, unknown>;
      const data = JSON.stringify(dataOnly);
      return env.DB
        .prepare(
          'INSERT INTO ciphers(id, user_id, organization_id, type, folder_id, name, notes, favorite, data, reprompt, key, created_at, updated_at, archived_at, deleted_at) ' +
          'VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ' +
          'ON CONFLICT(id) DO UPDATE SET ' +
          'user_id=excluded.user_id, organization_id=excluded.organization_id, type=excluded.type, folder_id=excluded.folder_id, name=excluded.name, notes=excluded.notes, favorite=excluded.favorite, data=excluded.data, reprompt=excluded.reprompt, key=excluded.key, updated_at=excluded.updated_at, archived_at=excluded.archived_at, deleted_at=excluded.deleted_at'
        )
        .bind(
          cipher.id,
          bindNull(cipher.userId),
          bindNull(cipher.organizationId ?? null),
          Number(cipher.type) || 1,
          bindNull(cipher.folderId),
          bindNull(cipher.name),
          bindNull(cipher.notes),
          cipher.favorite ? 1 : 0,
          data,
          bindNull(cipher.reprompt ?? 0),
          bindNull(cipher.key),
          cipher.createdAt,
          cipher.updatedAt,
          bindNull(cipher.archivedAt),
          bindNull(cipher.deletedAt)
        );
    });
    await runBatchInChunks(env.DB, cipherStatements, batchChunkSize);
  }

  if (orgFolderFilingRows.length > 0) {
    const now = new Date().toISOString();
    const filingStatements = orgFolderFilingRows.map((row) =>
      env.DB
        .prepare(
          'INSERT INTO cipher_user_folders(cipher_id, user_id, folder_id, created_at, updated_at) VALUES(?, ?, ?, ?, ?) ' +
          'ON CONFLICT(cipher_id, user_id) DO UPDATE SET folder_id=excluded.folder_id, updated_at=excluded.updated_at'
        )
        .bind(row.cipherId, userId, row.folderId, now, now)
    );
    await runBatchInChunks(env.DB, filingStatements, batchChunkSize);
  }

  if (cipherCollectionRows.length > 0) {
    const collectionStatements = cipherCollectionRows.map((row) =>
      env.DB
        .prepare('INSERT OR IGNORE INTO cipher_collections(cipher_id, collection_id) VALUES(?, ?)')
        .bind(row.cipherId, row.collectionId)
    );
    await runBatchInChunks(env.DB, collectionStatements, batchChunkSize);
  }

  // Update revision date
  const revisionDate = await storage.updateRevisionDate(userId);
  notifyUserVaultSync(env, userId, revisionDate, readActingDeviceIdentifier(request));
  if (requestedOrganizationIds.length > 0) {
    for (const organizationId of requestedOrganizationIds) {
      await bumpOrganizationMembers(request, env, storage, organizationId);
    }
  }

  if (returnCipherMap) {
    return jsonResponse({
      object: 'import-result',
      cipherMap: cipherMapRows,
    });
  }

  return new Response(null, { status: 200 });
}
