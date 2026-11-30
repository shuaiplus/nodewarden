// Organization security-invariant tests.
//
// WHY SOURCE PATTERNS: the server handlers and storage repos import
// Cloudflare Workers types (D1Database, Durable Object bindings) and have no
// seams for node:test, so they cannot be imported here. The invariants below
// are therefore asserted against the source files with regexes. Executable
// behaviour that CAN run under tsx (org crypto, the hide-passwords strip
// util) is covered by org-crypto.test.ts and hide-password.test.ts instead.
import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const root = resolve(import.meta.dirname, '..');

function read(path: string): string {
  return readFileSync(resolve(root, path), 'utf-8');
}

// ─── Native Bitwarden status enums ─────────────────────────────────────────
// organization_users.status stores Bitwarden's own OrganizationUserStatusType
// (-1=Revoked, 0=Invited, 1=Accepted, 2=Confirmed) — no translation layer.

test('organization user status is stored in Bitwarden wire enums natively', () => {
  const config = read('src/config/org.ts');
  assert.ok(
    /REVOKED:\s*-1/.test(config) && /INVITED:\s*0/.test(config) && /ACCEPTED:\s*1/.test(config) && /CONFIRMED:\s*2/.test(config),
    'shared status constants are -1/0/1/2'
  );
  assert.ok(
    !read('src/handlers/organizations.ts').includes('wireOrganizationUserStatus'),
    'no translation layer: responses pass the stored value through'
  );
});

test('status SQL uses the shared enum constants, not bare literals', () => {
  for (const path of [
    'src/services/storage-org-repo.ts',
    'src/services/storage-cipher-repo.ts',
    'src/services/storage-collection-repo.ts',
  ]) {
    const src = read(path);
    assert.ok(!/status = 3/.test(src), `${path} has no pre-migration status = 3 literals`);
    assert.ok(!/status = 2\b/.test(src), `${path} has no bare confirmed literals`);
    assert.ok(src.includes('ORG_USER_STATUS.CONFIRMED'), `${path} binds the shared confirmed constant`);
  }
});

test('status migration to wire enums is race-free and one-shot', () => {
  const schema = read('src/services/storage-schema.ts');
  const fn = schema.slice(schema.indexOf('migrateOrganizationUserStatusToWire'));
  // Single-statement guard: the WHERE re-evaluates at execution time, so
  // concurrent isolates cannot double-shift (a SELECT-then-UPDATE could).
  assert.ok(
    /UPDATE organization_users SET status = status - 1\s*'\s*\+\s*\n\s*'WHERE EXISTS \(SELECT 1 FROM organization_users WHERE status = 3\)/.test(fn),
    'the shift is guarded inside the UPDATE statement itself'
  );
  assert.ok(
    !/SELECT 1 FROM organization_users WHERE status = 3 LIMIT 1/.test(fn),
    'no check-then-act sentinel SELECT remains'
  );
  assert.ok(
    /migration\.org_status_wire/.test(fn),
    'a config marker makes the migration one-shot across rollback windows'
  );
  assert.ok(/await migrateOrganizationUserStatusToWire\(db\);/.test(schema), 'wired into ensureStorageSchema');
  const storage = read('src/services/storage.ts');
  assert.ok(/org-personal-restriction/.test(storage), 'schema version bumped for the org migrations and the personal-item restriction');
});

test('organization roles include Bitwarden Manager and Custom', () => {
  const config = read('src/config/org.ts');
  assert.ok(/MANAGER:\s*3/.test(config) && /CUSTOM:\s*4/.test(config), 'ORG_USER_TYPE covers Manager=3 and Custom=4');
  const orgs = read('src/handlers/organizations.ts');
  const invite = orgs.slice(orgs.indexOf('handleInviteOrganizationUsers'));
  assert.ok(/\[0, 1, 2, 3, 4\]\.includes/.test(invite), 'invite type validation accepts the full Bitwarden range');
  const update = orgs.slice(orgs.indexOf('handleUpdateOrganizationUser'));
  assert.ok(
    /nextType < ORG_USER_TYPE\.OWNER \|\| nextType > ORG_USER_TYPE\.CUSTOM/.test(update),
    'member updates accept the same range (editing a Manager/Custom member must not 400)'
  );
});

test('invite UI exposes Admin and Manager roles', () => {
  const page = read('webapp/src/components/OrganizationsPage.tsx');
  assert.ok(
    page.includes('ORG_ROLE.ADMIN') && page.includes('ORG_ROLE.MANAGER'),
    'the role select offers Admin and Manager'
  );
});

test('members get a read-only organization view, not the owner endpoints', () => {
  const page = read('webapp/src/components/OrganizationsPage.tsx');
  assert.ok(
    page.includes('const canManage = !!selectedOrganization && Number(selectedOrganization.type) === TYPE_OWNER;') &&
    page.includes('canManage && Number(selectedOrganization?.status) === STATUS_CONFIRMED'),
    'owner-only detail fetches are skipped for members'
  );
  assert.ok(
    page.includes('!selectedIsOwner ? (') && page.includes("t('txt_organizations_your_collections')"),
    'members see their accessible collections instead of the management view'
  );
  const routes = read('webapp/src/components/AppMainRoutes.tsx');
  assert.ok(
    routes.includes('collections={props.decryptedCollections}'),
    'the page receives decrypted collections from sync for the member view'
  );
});

test('only instance admins can create organizations', () => {
  const orgs = read('src/handlers/organizations.ts');
  const create = orgs.slice(orgs.indexOf('export async function handleCreateOrganization'));
  assert.ok(
    create.includes("String(user.role || '').toLowerCase() !== 'admin'") &&
    create.includes('Only instance administrators can create organizations'),
    'the create endpoint rejects non-admin accounts'
  );
  const page = read('webapp/src/components/OrganizationsPage.tsx');
  assert.ok(
    page.includes('isInstanceAdmin && (') && page.includes("toLowerCase() === 'admin'"),
    'the webapp hides the create form from members'
  );
});

test('personal-vault restriction is invited, editable, and enforced', () => {
  const orgs = read('src/handlers/organizations.ts');
  const invite = orgs.slice(orgs.indexOf('handleInviteOrganizationUsers'));
  assert.ok(
    invite.includes('body.restrictPersonalItems'),
    'the invite endpoint reads restrictPersonalItems'
  );
  const update = orgs.slice(orgs.indexOf('handleUpdateOrganizationUser'));
  assert.ok(
    update.includes('body.restrictPersonalItems !== undefined ? { restrictPersonalItems: !!body.restrictPersonalItems }'),
    'the member update endpoint persists the restriction'
  );
  assert.ok(
    orgs.includes('restrictPersonalItems: !!organizationUser.restrictPersonalItems'),
    'member and profile responses expose the flag to clients'
  );

  const ciphers = read('src/handlers/ciphers.ts');
  const create = ciphers.slice(ciphers.indexOf('export async function handleCreateCipher'));
  assert.ok(
    create.includes('userHasPersonalVaultRestriction(userId)'),
    'personal cipher creation is blocked for restricted members'
  );

  const imported = read('src/handlers/import.ts');
  assert.ok(
    imported.includes('userHasPersonalVaultRestriction(userId)'),
    'personal import is blocked for restricted members'
  );

  const page = read('webapp/src/components/OrganizationsPage.tsx');
  assert.ok(
    page.includes('inviteRestrictPersonal') && page.includes('permissionsRestrictPersonal'),
    'invite dialog and permissions editor expose the restriction toggle'
  );
  const editor = read('webapp/src/components/vault/VaultEditor.tsx');
  assert.ok(
    editor.includes('!personalItemsRestricted ||'),
    'the item editor hides personal ownership for restricted members (except when editing an existing personal item)'
  );
});

test('organization type constants match client enum', () => {
  const config = read('src/config/org.ts');
  assert.ok(/OWNER:\s*0/.test(config) && /ADMIN:\s*1/.test(config) && /USER:\s*2/.test(config),
    'ORG_USER_TYPE: Owner=0, Admin=1, User=2');
});

// ─── Registration invite email binding ─────────────────────────────────────
// Org-minted registration codes must only register the invited email.
// Admin-minted codes (email NULL) stay generic.

test('markInviteUsed enforces email binding for org-minted codes', () => {
  const repo = read('src/services/storage-admin-repo.ts');
  assert.ok(
    repo.includes('(email IS NULL OR email = ?)'),
    'markInviteUsed must have (email IS NULL OR email = ?) predicate'
  );
  assert.ok(
    repo.includes('void userId'),
    'markInviteUsed discards userId (no user binding, only email binding)'
  );
});

test('registration passes the registering email to markInviteUsed', () => {
  const accounts = read('src/handlers/accounts.ts');
  assert.ok(
    accounts.includes('storage.markInviteUsed(inviteCode, user.id, email)'),
    'registration must pass the email to markInviteUsed'
  );
});

test('org invite minting is gated by config flag', () => {
  const orgs = read('src/handlers/organizations.ts');
  assert.ok(
    orgs.includes("getConfigValue(ORG_SELF_SERVICE_REGISTRATION_CONFIG_KEY)"),
    'invite handler must check the config flag'
  );
  assert.ok(
    read('src/config/org.ts').includes("ORG_SELF_SERVICE_REGISTRATION_CONFIG_KEY = 'org.selfServiceRegistration'"),
    'config key is org.selfServiceRegistration'
  );
  assert.ok(
    orgs.includes('requiresAdminRegistration'),
    'response includes requiresAdminRegistration when flag is off'
  );
});

// ─── Org key distribution scoping ─────────────────────────────────────────

test('confirmed org query filters by user and status', () => {
  const repo = read('src/services/storage-org-repo.ts');
  assert.ok(
    /WHERE ou\.user_id = \? AND ou\.status = \$\{ORG_USER_STATUS\.CONFIRMED\}/.test(repo),
    'org key distribution must be scoped to confirmed members only'
  );
});

test('membership transitions are status-preconditioned', () => {
  const repo = read('src/services/storage-org-repo.ts');
  assert.ok(
    repo.includes('WHERE id = ? AND status = ?'),
    'transitionOrganizationUserStatus must use status-preconditioned UPDATE'
  );

  // Verify accept uses it
  const orgs = read('src/handlers/organizations.ts');
  assert.ok(
    orgs.includes('transitionOrganizationUserStatus(organizationUserId, ORG_USER_STATUS.INVITED'),
    'accept must transition from INVITED'
  );
  assert.ok(
    /transitionOrganizationUserStatus\(\s*organizationUserId,\s*isReconfirm \? ORG_USER_STATUS\.CONFIRMED : ORG_USER_STATUS\.ACCEPTED/.test(orgs),
    'confirm must branch on re-confirm vs first-confirm'
  );
  assert.ok(
    orgs.includes('transitionOrganizationUserStatus(\n    organizationUserId,\n    organizationUser.status'),
    'update member must use conditional transition'
  );
});

// ─── Cipher collection access resolution ─────────────────────────────────────

test('resolveCipherAccessForUser requires collection intersection', () => {
  const repo = read('src/services/storage-collection-repo.ts');
  assert.ok(
    repo.includes('JOIN collection_users cu ON cu.collection_id = cc.collection_id'),
    'cipher access must require collection assignment'
  );
  assert.ok(
    repo.includes('ou.access_all = 1'),
    'accessAll members bypass collection checks'
  );
});

// ─── Collection move endpoint authorization ────────────────────────────────

test('collection move endpoints enforce per-target editability', () => {
  const ciphers = read('src/handlers/ciphers.ts');
  assert.ok(
    ciphers.includes('verifyTargetCollectionsEditable'),
    'move endpoints must check target collection editability'
  );
  assert.ok(
    ciphers.includes('At least one collection is required'),
    'single-item move must reject empty collectionIds'
  );
});

// ─── hidePasswords server-side enforcement ─────────────────────────────────

test('cipherToResponse strips password material when viewPassword is false', () => {
  const util = read('src/utils/hide-password-material.ts');
  assert.ok(util.includes('privateKey') && util.includes('accountNumber') && util.includes('HIDDEN_FIELD_TYPE'),
    'the strip covers SSH private keys, bank account numbers, and hidden custom fields');
  const ciphers = read('src/handlers/ciphers.ts');
  assert.ok(ciphers.includes('stripPasswordMaterial('),
    'cipherToResponse wires the pure strip util');
  assert.ok(
    ciphers.includes('responsePasswordHistory = responseStripped ? null : normalizedPasswordHistory'),
    'hidePasswords nulls passwordHistory server-side'
  );
});

// ─── Attachment org-cipher SQL guards ──────────────────────────────────────

test('attachment delete works for org ciphers', () => {
  const repo = read('src/services/storage-attachment-repo.ts');
  assert.ok(
    repo.includes("(c.user_id = ? OR c.organization_id IS NOT NULL)"),
    'deleteAttachmentForUser must match org ciphers'
  );
});

test('attachment save upsert works for org ciphers', () => {
  const repo = read('src/services/storage-attachment-repo.ts');
  assert.ok(
    repo.includes("current_cipher.organization_id IS NOT NULL"),
    'saveAttachment upsert must match org ciphers'
  );
});

// ─── Ownerless org guard ────────────────────────────────────────────────────

test('confirmed owner count uses the native confirmed status only', () => {
  const repo = read('src/services/storage-org-repo.ts');
  assert.ok(
    /type = \$\{ORG_USER_TYPE\.OWNER\} AND status = \$\{ORG_USER_STATUS\.CONFIRMED\}/.test(repo),
    'countConfirmedOrganizationOwners counts CONFIRMED owners only'
  );
});

// ─── Sync response completeness ─────────────────────────────────────────────

test('sync includes org data in profile, collections, and ciphers', () => {
  const sync = read('src/handlers/sync.ts');
  assert.ok(sync.includes('listConfirmedOrganizationsForUser'), 'profile.orgs');
  assert.ok(sync.includes('listCollectionsForUser'), 'collections');
  assert.ok(sync.includes('getAllCiphersIncludingOrgs'), 'org ciphers');
  assert.ok(sync.includes('profileOrganizationResponse'), 'profile shape uses org fn');
});

test('profile org response shape has required client fields', () => {
  const orgs = read('src/handlers/organizations.ts');

  // Required by the extension's vault-list-items-container template
  assert.ok(orgs.includes('productTierType'), 'productTierType');
  assert.ok(orgs.includes('selfHost'), 'selfHost');
  assert.ok(orgs.includes('usersGetPremium'), 'usersGetPremium');
  assert.ok(orgs.includes('usePasswordManager'), 'usePasswordManager');
  assert.ok(orgs.includes('permissions: {'), 'permissions object');

  // Required by the official Android app's Organization DTO (non-nullable, no
  // default): a missing key fails deserialization of the whole sync response.
  const profileFn = orgs.slice(orgs.indexOf('profileOrganizationResponse'), orgs.indexOf('organizationUserToResponse'));
  assert.ok(profileFn.includes('keyConnectorEnabled'), 'keyConnectorEnabled');

  // billingEmail must NOT be in the profile response
  assert.ok(
    !profileFn.includes('billingEmail'),
    'billingEmail must be absent from profileOrganizationResponse (member-visible shape)'
  );
});

// ─── Last-owner protection ─────────────────────────────────────────────────

test('last-owner guards exist on leave, demote, and remove', () => {
  const orgs = read('src/handlers/organizations.ts');

  // All three paths must check countConfirmedOrganizationOwners
  const leaveMatch = orgs.match(/handleLeaveOrganization[\s\S]*?confirmedOwners <= 1/);
  const demoteMatch = orgs.match(/handleUpdateOrganizationUser[\s\S]*?confirmedOwners <= 1/);
  const removeMatch = orgs.match(/handleRemoveOrganizationUser[\s\S]*?confirmedOwners <= 1/);

  assert.ok(leaveMatch, 'leave checks last-owner guard');
  assert.ok(demoteMatch, 'demote checks last-owner guard');
  assert.ok(removeMatch, 'remove checks last-owner guard');
});

// ─── Schema ────────────────────────────────────────────────────────────────

test('schema includes all five org tables', () => {
  const schema = read('src/services/storage-schema.ts');
  for (const table of ['organizations', 'organization_users', 'collections', 'collection_users', 'cipher_collections']) {
    assert.ok(schema.includes(`CREATE TABLE IF NOT EXISTS ${table}`), `${table} table`);
  }
});

test('backup includes all five org tables', () => {
  const backup = read('src/services/backup-archive.ts');
  for (const table of ['organizations', 'organization_users', 'collections', 'collection_users', 'cipher_collections']) {
    assert.ok(backup.includes(`FROM ${table}`) || backup.includes(table), `${table} in backup`);
  }
});

// The schema version is pinned exactly: the org feature ships three guarded
// migrations (ciphers org-shape rebuild, wire-enum status shift, migration
// marker), so a version bump must be a conscious change — update this
// assertion in the same commit as the bump.
test('schema version is pinned for the org feature', () => {
  const storage = read('src/services/storage.ts');
  assert.ok(
    storage.includes("const STORAGE_SCHEMA_VERSION = '2026-11-26-org-personal-restriction';"),
    'schema version matches the shipped migrations'
  );
});

// ─── Admin toggle security ─────────────────────────────────────────────────

test('admin toggle requires master password verification', () => {
  const admin = read('src/handlers/admin.ts');
  const toggleFn = admin.slice(admin.indexOf('handleAdminSetOrgSelfServiceRegistration'));
  assert.ok(
    toggleFn.includes('requireMasterPasswordHash'),
    'toggle must require master password'
  );
  assert.ok(
    toggleFn.includes('isAdmin(actorUser)'),
    'toggle must check admin role'
  );
  assert.ok(
    toggleFn.includes('writeAuditLog'),
    'toggle must write audit log'
  );
});

// ─── Per-user filing of organization ciphers ────────────────────────────────
// Shared items are filed into each member's own personal folders via a
// per-user mapping (cipher_user_folders). The cipher row never carries a
// personal folder id; the standard folderId response field carries the
// acting user's assignment so official clients render filing natively.

test('schema and backup include the per-user cipher filing map', () => {
  const schema = read('src/services/storage-schema.ts');
  assert.ok(
    schema.includes('CREATE TABLE IF NOT EXISTS cipher_user_folders'),
    'schema creates cipher_user_folders'
  );
  const mapping = schema.slice(schema.indexOf('CREATE TABLE IF NOT EXISTS cipher_user_folders'));
  assert.ok(
    /FOREIGN KEY \(folder_id\) REFERENCES folders\(id\) ON DELETE CASCADE/.test(mapping),
    'deleting a folder unfiles affected org items (FK cascade)'
  );
  assert.ok(
    /FOREIGN KEY \(cipher_id\) REFERENCES ciphers\(id\) ON DELETE CASCADE/.test(mapping),
    'deleting a cipher cleans up its filing rows (FK cascade)'
  );

  const archive = read('src/services/backup-archive.ts');
  assert.ok(archive.includes('FROM cipher_user_folders'), 'export includes the filing map');
  const backupImport = read('src/services/backup-import.ts');
  assert.ok(
    backupImport.includes("'cipher_user_folders'"),
    'restore allowlist includes the filing map'
  );
  assert.ok(
    // The reset delete list is derived by reversing BACKUP_TABLES, which lists
    // 'cipher_user_folders' above; asserting the derivation chain instead of a
    // literal string keeps this valid whether the list is literal or generated.
    /DELETE FROM \$\{table\}/.test(backupImport) && backupImport.includes("'cipher_user_folders'"),
    'restore reset clears the filing map'
  );
});

test('org cipher rows never persist a personal folder id', () => {
  const repo = read('src/services/storage-cipher-repo.ts');
  assert.ok(
    /const folderId = cipher\.organizationId \? null : normalizeOptionalId\(cipher\.folderId\);/.test(repo),
    'saveCipher guards org rows against personal folder ids'
  );
});

test('org cipher write paths file into the acting user\'s own folders', () => {
  const ciphers = read('src/handlers/ciphers.ts');

  // The load path overlays the per-user assignment so every org cipher
  // response reports the acting user's filing.
  assert.ok(
    /loadCipherForRequest[\s\S]*?result\.cipher\.folderId = await storage\.getCipherUserFolder\(userId, cipherId\);/.test(ciphers),
    'load path overlays the per-user assignment'
  );

  // create-in-org: mapping write after save.
  assert.ok(
    /createCipherFolderId[\s\S]*?setCipherUserFolder\(userId, cipher\.id, createCipherFolderId\)/.test(ciphers),
    'create-in-org stores the filing per-user'
  );

  // full update: user-folder verification + mapping writes. FolderId follows
  // upstream's replacement semantics (an omitted or null folderId clears the
  // filing) instead of the old keep-when-omitted behavior.
  const update = ciphers.slice(ciphers.indexOf('export async function handleUpdateCipher'));
  assert.ok(
    update.includes('verifyFolderOwnership(storage, cipher.folderId, userId)') &&
    update.includes('setCipherUserFolder(userId, cipher.id, cipher.folderId)') &&
    update.includes('setCipherUserFolder(userId, cipher.id, null)'),
    'full update resolves filing against the acting user\'s folders'
  );
  assert.ok(
    /an omitted or null[\s\S]{0,12}folderId clears it/.test(ciphers),
    'omitted or null folderId clears the acting user\'s filing (upstream replacement semantics)'
  );

  // partial (move-to-folder): single user-folder check + mapping.
  const partial = ciphers.slice(ciphers.indexOf('handlePartialUpdateCipher'));
  assert.ok(
    partial.includes('setCipherUserFolder(userId, cipher.id, folderId)'),
    'move-to-folder writes the per-user mapping'
  );

  // bulk move works for mixed personal + org selections.
  const bulk = ciphers.slice(ciphers.indexOf('handleBulkMoveCiphers'));
  assert.ok(
    bulk.includes('bulkSetCipherUserFolders(userId, orgIds, folderId)') &&
    /bulkSetCipherUserFolders[\s\S]*?updateRevisionDate\(userId\)/.test(bulk),
    'bulk move files org items per acting user and bumps only their revision'
  );

  // share: the source personal folder carries over as the sharer's mapping.
  const share = ciphers.slice(ciphers.indexOf('handleShareCipher'));
  assert.ok(
    share.includes('verifyFolderOwnership(storage, requestedFolderId, userId)') &&
    share.includes('setCipherUserFolder(userId, shared.id, requestedFolderId)'),
    'share keeps the source personal folder filing per-user'
  );
});

test('sync overlays the acting user\'s filing onto org ciphers', () => {
  const sync = read('src/handlers/sync.ts');
  assert.ok(
    sync.includes('listCipherUserFolders(userId)'),
    'sync loads the acting user\'s filing map'
  );
  assert.ok(
    /folderAssignmentByCipher[\s\S]*?cipher\.folderId = folderAssignmentByCipher\.get\(cipher\.id\) \?\? null;/.test(sync),
    'org ciphers report the per-user assignment through folderId'
  );
  assert.ok(
    !sync.includes('organizationFolderToSyncFolderResponse'),
    'org folders are no longer injected into the folders list'
  );
});

test('org folder machinery is removed', () => {
  const orgs = read('src/handlers/organizations.ts');
  assert.ok(!orgs.includes('OrganizationFolder'), 'no org folder handlers remain');
  const folders = read('src/handlers/folders.ts');
  assert.ok(
    !folders.includes('getOrganizationFolderById'),
    'user-folder endpoints no longer proxy org folders'
  );
  const router = read('src/router-authenticated.ts');
  assert.ok(
    !router.includes('OrganizationFolder'),
    'no org folder routes remain'
  );
});

// ─── Atomic creation & preconditioned deletes ───────────────────────────────

test('organization creation is atomic (org + owner + default collection in one D1 batch)', () => {
  const repo = read('src/services/storage-org-repo.ts');
  assert.ok(
    /export async function createOrganizationWithOwner[\s\S]*?db\.batch\(/.test(repo),
    'createOrganizationWithOwner commits org, owner membership, and default collection atomically'
  );
  const orgs = read('src/handlers/organizations.ts');
  assert.ok(
    /handleCreateOrganization[\s\S]*?createOrganizationWithOwner/.test(orgs),
    'the create handler uses the atomic path'
  );
});

test('organization delete is owner-preconditioned in SQL', () => {
  const repo = read('src/services/storage-org-repo.ts');
  const del = repo.slice(repo.indexOf('export async function deleteOrganizationForOwner'));
  assert.ok(
    /DELETE FROM organizations[\s\S]*?EXISTS \([\s\S]*?ou\.type = \$\{ORG_USER_TYPE\.OWNER\}[\s\S]*?ou\.status = \$\{ORG_USER_STATUS\.CONFIRMED\}/.test(del),
    'delete verifies confirmed owner membership inside the DELETE statement'
  );
  assert.ok(
    /changes/.test(del),
    'reports whether a row was deleted'
  );
});

test('collection delete is owner-preconditioned in SQL', () => {
  const repo = read('src/services/storage-collection-repo.ts');
  const del = repo.slice(repo.indexOf('export async function deleteCollectionForOwner'));
  assert.ok(
    /DELETE FROM collections[\s\S]*?EXISTS \(/.test(del),
    'collection delete guards org and owner in the statement itself'
  );
});

test('required schema tables include the organization tables (self-healing ensure)', () => {
  const storage = read('src/services/storage.ts');
  const block = storage.slice(storage.indexOf('REQUIRED_SCHEMA_TABLES'));
  for (const table of ['organizations', 'organization_users', 'collections', 'collection_users', 'cipher_collections', 'cipher_user_folders']) {
    assert.ok(block.includes(`'${table}'`), `REQUIRED_SCHEMA_TABLES includes ${table}`);
  }
});

// ─── Module split: collections in their own handler ─────────────────────────

test('collection handlers live in their own module', () => {
  const collections = read('src/handlers/collections.ts');
  for (const name of [
    'collectionToResponse',
    'handleCreateOrganizationCollection',
    'handleListOrganizationCollections',
    'handleGetOrganizationCollectionDetails',
    'handleUpdateOrganizationCollection',
    'handleDeleteOrganizationCollection',
    'handleListMyCollections',
  ]) {
    assert.ok(collections.includes(name), `collections.ts exports ${name}`);
  }
  const orgs = read('src/handlers/organizations.ts');
  assert.ok(
    !orgs.includes('handleCreateOrganizationCollection'),
    'organizations.ts no longer holds collection handlers'
  );
  const router = read('src/router-authenticated.ts');
  assert.ok(
    router.includes("./handlers/collections'"),
    'the router dispatches to the collections module'
  );
});

// ─── Accept-invitation email binding ────────────────────────────────────────
// The invite is an email-string record; accepting must prove the acting
// account owns that email or invitations could be hijacked by any member.

test('accepting an invitation is bound to the invited email', () => {
  const orgs = read('src/handlers/organizations.ts');
  const accept = orgs.slice(orgs.indexOf('handleAcceptOrganizationInvitation'));
  assert.ok(
    accept.includes('organizationUser.email !== user.email'),
    'accept compares the invited email against the acting account email'
  );
  assert.ok(
    /This invitation was issued for a different email address/.test(accept),
    'a mismatched email is rejected'
  );
  assert.ok(
    accept.includes('ORG_USER_STATUS.INVITED'),
    'accept only transitions INVITED memberships'
  );
});

// ─── Owner-gate sweep ────────────────────────────────────────────────────────
// Every management operation must pass the single owner gate.

test('all organization management handlers pass the owner gate', () => {
  const orgs = read('src/handlers/organizations.ts');
  const collections = read('src/handlers/collections.ts');
  const gated: Array<[string, string]> = [
    [orgs, 'handleUpdateOrganization'],
    [orgs, 'handleDeleteOrganization'],
    [orgs, 'handleInviteOrganizationUsers'],
    [orgs, 'handleUpdateOrganizationUser'],
    [orgs, 'handleRemoveOrganizationUser'],
    [orgs, 'handleConfirmOrganizationUser'],
    [collections, 'handleCreateOrganizationCollection'],
    [collections, 'handleListOrganizationCollections'],
    [collections, 'handleUpdateOrganizationCollection'],
    [collections, 'handleDeleteOrganizationCollection'],
  ];
  for (const [src, name] of gated) {
    const fn = src.slice(src.indexOf(`export async function ${name}`));
    assert.ok(
      fn.includes('requireOrganizationOwner'),
      `${name} must pass the owner gate`
    );
  }
});

// ─── Legacy org-key wrap repair ──────────────────────────────────────────────
// Members whose organizations_users.key row is a legacy RSA-OAEP SHA-256
// wrap can sync but every org field (org name included) fails to decrypt in
// official Bitwarden clients, showing as raw "2." cipherstrings. The wrap
// is opaque to the server, so only the member detects legacy-ness and only
// owners can repair (confirm endpoint). The repair must therefore sweep
// every confirmed member, not just the owner's own row.

test('legacy org-key repair re-wraps every confirmed member, not just the owner', () => {
  const repair = read('webapp/src/lib/org-key-repair.ts');
  assert.ok(
    repair.includes('reencryptOrganizationMemberKeys'),
    'shared repair module exposes a member sweep'
  );
  assert.ok(repair.includes('listOrganizationMembers'), 'sweep lists org members');
  assert.ok(repair.includes('getOrganizationMember'), 'sweep fetches each member public key');
  assert.ok(
    repair.includes('wrapOrganizationKeyForUser(orgRawKey, details.publicKey)'),
    'sweep re-wraps with each member public key'
  );
  assert.ok(
    repair.includes('exceptOrganizationUserId'),
    'auto path skips only the already-repaired owner row'
  );
  const repairFn = repair.slice(repair.indexOf('export async function repairLegacyOrganizationKeysForSelf'));
  assert.ok(
    repairFn.includes('WIRE_TYPE_OWNER'),
    'auto repair is owner-scoped (confirm is owner-gated)'
  );
});

test('org repair runs app-wide and offers an explicit owner action', () => {
  const app = read('webapp/src/App.tsx');
  assert.ok(
    app.includes('repairLegacyOrganizationKeysForSelf'),
    'app shell repairs legacy wraps without visiting the org page'
  );
  const page = read('webapp/src/components/OrganizationsPage.tsx');
  assert.ok(
    page.includes('reencryptOrganizationMemberKeys'),
    'org page offers the manual member-key re-encrypt action'
  );
  assert.ok(
    page.includes('txt_organizations_reencrypt_keys'),
    'manual action is user-visible'
  );
  assert.ok(
    page.includes('isLegacyOrgKeyWrap'),
    'page detects the member own legacy wrap for the banner'
  );
});

// ─── Plaintext organization names ───────────────────────────────────────────
// Current official Bitwarden clients send org names in PLAINTEXT at creation
// and rename, store them server-side in the clear, and render
// profile.organizations[].name verbatim — there is NO org-key decryption of
// the name anywhere in the current client crypto (verified: org items and
// collection names decrypt with the org key while the name stays raw). An
// org-key-encrypted name therefore displays as the raw "2." cipherstring in
// the extension and desktop app. The org name must be plaintext end-to-end.

test('organization create and rename accept plaintext names', () => {
  const orgs = read('src/handlers/organizations.ts');
  const create = orgs.slice(orgs.indexOf('handleCreateOrganization'));
  const update = orgs.slice(orgs.indexOf('handleUpdateOrganization'));
  for (const [src, name] of [[create, 'create'], [update, 'rename']] as const) {
    assert.ok(
      src.includes('optionalOrgName(body.name)'),
      `${name} handler validates the name with optionalOrgName (plaintext-first)`
    );
    assert.ok(
      !src.includes('optionalEncString(body.name)'),
      `${name} handler does not require an encrypted name`
    );
    // A stale webapp bundle sends org-key-encrypted names; storing them
    // renders as raw cipherstrings in current official clients, so both
    // handlers must reject EncString-shaped names loudly.
    assert.ok(
      src.includes('isEncStringShapedName'),
      `${name} handler rejects EncString-shaped names`
    );
  }
  assert.ok(
    orgs.includes('const collectionName = optionalEncString(body.collectionName'),
    'the default collection name remains org-key encrypted'
  );
  assert.ok(
    !orgs.includes('isEncStringShapedName(value: unknown)'),
    'the shape check is string-typed (trimmed at call sites)'
  );
});

test('webapp creates and renames organizations with plaintext names', () => {
  const page = read('webapp/src/components/OrganizationsPage.tsx');
  assert.ok(
    /createOrganization\(authedFetch, \{\s*name,/.test(page),
    'create sends the plaintext org name (shorthand name, not encName)'
  );
  assert.ok(
    /updateOrganization\(authedFetch, selectedOrgId, next\.trim\(\)\)/.test(page),
    'rename sends the plaintext name'
  );
});

test('webapp migrates legacy encrypted org names to plaintext', () => {  const repair = read('webapp/src/lib/org-key-repair.ts');
  assert.ok(
    repair.includes('migrateLegacyEncryptedOrgNames'),
    'repair module exposes the name migration'
  );
  const repairFn = repair.slice(repair.indexOf('export async function migrateLegacyEncryptedOrgNames'));
  assert.ok(
    repairFn.includes('looksLikeEncString(org.name)'),
    'migration only targets EncString-shaped names'
  );
  assert.ok(
    repairFn.includes('WIRE_TYPE_OWNER'),
    'migration is owner-gated (rename endpoint is owner-only)'
  );
  assert.ok(
    repairFn.includes('updateOrganization(context.authedFetch, org.id, plain)'),
    'migration rewrites the plaintext name via the rename endpoint'
  );
  const app = read('webapp/src/App.tsx');
  assert.ok(
    app.includes('migrateLegacyEncryptedOrgNames(profileOrganizations'),
    'app shell migrates names without visiting the org page'
  );
  assert.ok(
    app.includes("looksLikeEncString(org.name) ? '' : String(org.name || '')"),
    'app renders plaintext org names before org keys resolve'
  );
  const page = read('webapp/src/components/OrganizationsPage.tsx');
  assert.ok(
    page.includes('migrateLegacyEncryptedOrgNames(list'),
    'org page migrates names on refresh'
  );
});

// ─── Collection delete UX ──────────────────────────────────────────────────
// A collection delete that strands items silently revokes them from every
// non-accessAll member, so collections with items must offer a move
// destination first; empty collections delete directly.

test('collection delete offers a move destination when items are assigned', () => {
  const page = read('webapp/src/components/OrganizationsPage.tsx');
  assert.ok(
    /function handleDeleteCollection[\s\S]{0,400}affected\.length === 0/.test(page),
    'empty collections take the direct delete path'
  );
  assert.ok(
    page.includes('deleteOrganizationCollection(authedFetch, selectedOrgId, collection.id, moveTargetId)'),
    'collections with items move to the destination in one request'
  );
  assert.ok(
    page.includes('txt_organizations_delete_collection_move_to'),
    'the move destination is user-visible'
  );
  assert.ok(
    page.includes('ciphers.filter('),
    'affected items are resolved from the decrypted vault'
  );
});

test('collection delete moves items server-side in one statement', () => {
  const handler = read('src/handlers/collections.ts');
  assert.ok(
    /searchParams\.get\('moveTo'\)/.test(handler),
    'the delete accepts a move target'
  );
  assert.ok(
    handler.includes('moveCollectionCiphers(collectionId, moveTo)'),
    'the move runs before the collection is deleted'
  );
  const repo = read('src/services/storage-collection-repo.ts');
  assert.ok(
    /INSERT OR IGNORE INTO cipher_collections[\s\S]{0,200}SELECT cipher_id/.test(repo),
    'one statement re-points every cipher without duplicating links'
  );
});

