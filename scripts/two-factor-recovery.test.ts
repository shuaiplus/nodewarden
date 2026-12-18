import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { handleRecoverTwoFactor } from '../src/handlers/accounts';
import { handleToken } from '../src/handlers/identity';
import { AuthService } from '../src/services/auth';
import { RateLimitService } from '../src/services/ratelimit';
import { StorageService } from '../src/services/storage';
import type { Device, Env, User } from '../src/types';

const recoveryCode = 'ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567';

for (const entry of ['account recovery', 'recovery-code login'] as const) {
  test(`${entry} revokes remembered devices for the recovering account only`, async (ctx) => {
    const sqlite = new DatabaseSync(':memory:');
    ctx.after(() => sqlite.close());
    sqlite.exec(`
      CREATE TABLE trusted_two_factor_device_tokens(token TEXT, user_id TEXT, device_identifier TEXT, expires_at INTEGER);
      INSERT INTO trusted_two_factor_device_tokens VALUES
        ('token-a', 'owner', 'device-a', 9999999999999),
        ('token-b', 'owner', 'device-b', 9999999999999),
        ('token-c', 'other', 'device-a', 9999999999999);
    `);
    const env = {
      DB: { prepare: (sql: string) => ({ bind: (userId: string) => ({
        run: async () => ({ meta: { changes: sqlite.prepare(sql).run(userId).changes } }),
      }) }) },
    } as unknown as Env;
    const user = {
      id: 'owner', email: 'owner@example.test', status: 'active', securityStamp: 'before-recovery',
      masterPasswordHash: 'stored-test-verifier', totpSecret: 'JBSWY3DPEHPK3PXP', totpRecoveryCode: recoveryCode,
    } as User;
    ctx.mock.method(StorageService.prototype, 'getUser', async () => user);
    ctx.mock.method(StorageService.prototype, 'getAccountPasskeyCredentialsByUserId', async () => []);
    ctx.mock.method(StorageService.prototype, 'saveUser', async () => {});
    ctx.mock.method(StorageService.prototype, 'deleteRefreshTokensByUserId', async () => 0);
    ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
    ctx.mock.method(StorageService.prototype, 'getConfigValue', async () => null);
    ctx.mock.method(RateLimitService.prototype, 'checkLoginAttempt', async () => ({ allowed: true }));
    ctx.mock.method(RateLimitService.prototype, 'recordFailedLogin', async () => ({ locked: false }));
    ctx.mock.method(RateLimitService.prototype, 'clearLoginAttempts', async () => {});
    ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
    ctx.mock.method(AuthService.prototype, 'upgradePasswordVerifier', async () => {});
    ctx.mock.method(AuthService.prototype, 'generateAccessToken', async () => 'access-token');
    ctx.mock.method(AuthService.prototype, 'generateRefreshToken', async () => 'refresh-token');

    const login = entry === 'recovery-code login';
    const device = { deviceIdentifier: 'device-a', sessionStamp: 'device-session' } as Device;
    ctx.mock.method(StorageService.prototype, 'getDevice', async () => device);
    ctx.mock.method(StorageService.prototype, 'upsertDevice', async () => {});
    const rememberDevice = ctx.mock.method(StorageService.prototype, 'saveTrustedTwoFactorDeviceToken', async () => {});
    const handler = login ? handleToken : handleRecoverTwoFactor;
    const path = login ? '/identity/connect/token' : '/api/two-factor/recover';
    const submit = (code: string) => handler(new Request(`http://localhost${path}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(login ? {
        grant_type: 'password', username: user.email, password: 'test-verifier',
        twoFactorProvider: '8', twoFactorToken: code, twoFactorRemember: '1', deviceIdentifier: device.deviceIdentifier,
      } : { email: user.email, masterPasswordHash: 'test-verifier', recoveryCode: code }),
    }), env);
    const tokens = () => sqlite.prepare('SELECT token FROM trusted_two_factor_device_tokens ORDER BY token').all().map((row) => row.token);

    assert.equal((await submit('WRONG')).status, 400);
    assert.deepEqual(tokens(), ['token-a', 'token-b', 'token-c']);
    const response = await submit(recoveryCode);
    assert.equal(response.status, 200);
    assert.deepEqual(tokens(), ['token-c']);
    assert.notEqual(user.securityStamp, 'before-recovery');
    assert.equal(user.totpSecret, null);
    assert.equal(rememberDevice.mock.callCount(), 0);
    if (login) assert.equal(Object.hasOwn(await response.json() as object, 'TwoFactorToken'), false);
  });
}
