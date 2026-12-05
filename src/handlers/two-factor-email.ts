import type { Env, User } from '../types';
import { AuthService } from '../services/auth';
import { RateLimitService, getClientIdentifier } from '../services/ratelimit';
import { StorageService } from '../services/storage';
import { auditRequestMetadata, writeAuditEvent } from '../services/audit-events';
import { generateEmailCode, hashEmailCode, verifyEmailCodeHash } from '../services/mail/codes';
import {
  getEmailAttemptsLimit,
  getEmailTokenSize,
  getEmailTokenTtlSeconds,
  isEmail2faEnabled,
} from '../services/mail/config';
import { sendTwoFactorCodeEmail } from '../services/mail';
import { isValidEmailAddress } from '../services/mail/mime';
import {
  createEmailTwoFactorVerificationToken,
  verifyEmailTwoFactorVerificationToken,
} from '../utils/email-user-verification-token';
import { createRecoveryCode } from '../utils/recovery-code';
import { errorResponse, jsonResponse } from '../utils/response';

const EMAIL_2FA_LOGIN_SCOPE = 'email-2fa-login';
const EMAIL_2FA_SETUP_SCOPE = 'email-2fa-setup';

async function readJsonBody(request: Request): Promise<Record<string, unknown>> {
  const contentType = request.headers.get('content-type') || '';
  if (contentType.includes('application/x-www-form-urlencoded')) {
    const formData = await request.formData();
    return Object.fromEntries(formData.entries()) as Record<string, unknown>;
  }
  return await request.json();
}

function bodyString(body: Record<string, unknown>, names: string[]): string {
  for (const name of names) {
    const value = body[name];
    if (typeof value === 'string') return value;
  }
  return '';
}

async function verifyMasterPassword(auth: AuthService, user: User, secret: string): Promise<boolean> {
  const value = String(secret || '').trim();
  if (!value) return false;
  return auth.verifyPassword(value, user.masterPasswordHash, user.email);
}

function emailTwoFactorResponse(input: {
  enabled: boolean;
  email: string | null;
  userVerificationToken: string | null;
}): Response {
  return jsonResponse({
    email: {
      enabled: input.enabled,
      email: input.email,
    },
    userVerificationToken: input.userVerificationToken,
    Enabled: input.enabled,
    Email: input.email,
    UserVerificationToken: input.userVerificationToken,
    object: 'twoFactorEmail',
  });
}

function codeExpired(sentAt: number | null, ttlSeconds: number): boolean {
  if (!sentAt) return true;
  return Date.now() > sentAt + ttlSeconds * 1000;
}

// POST /api/two-factor/get-email
export async function handleGetTwoFactorEmail(request: Request, env: Env, userId: string): Promise<Response> {
  const storage = new StorageService(env.DB);
  const auth = new AuthService(env);
  const user = await storage.getUserById(userId);
  if (!user) return errorResponse('User not found', 404);

  let body: Record<string, unknown>;
  try {
    body = await readJsonBody(request);
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  const verified = await verifyMasterPassword(
    auth,
    user,
    bodyString(body, ['masterPasswordHash', 'MasterPasswordHash', 'otp', 'OTP', 'secret', 'Secret'])
  );
  if (!verified) return errorResponse('User verification failed.', 400);

  const record = await storage.getEmailTwoFactor(user.id);
  const enabled = !!record?.enabled;
  const token = await createEmailTwoFactorVerificationToken(
    env,
    user.id,
    record?.email || user.email,
    enabled
  );

  return emailTwoFactorResponse({
    enabled,
    email: record?.email || user.email,
    userVerificationToken: token,
  });
}

// POST /api/two-factor/send-email
export async function handleSendTwoFactorEmailSetup(
  request: Request,
  env: Env,
  userId: string
): Promise<Response> {
  if (!isEmail2faEnabled(env)) {
    return errorResponse('Email two-step login is disabled on this server.', 400);
  }

  const storage = new StorageService(env.DB);
  const user = await storage.getUserById(userId);
  if (!user) return errorResponse('User not found', 404);

  let body: Record<string, unknown>;
  try {
    body = await readJsonBody(request);
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  const email = bodyString(body, ['email', 'Email']).trim().toLowerCase();
  if (!isValidEmailAddress(email)) {
    return errorResponse('A valid email address is required.', 400);
  }

  const verificationToken = bodyString(body, ['userVerificationToken', 'UserVerificationToken']);
  const claims = await verifyEmailTwoFactorVerificationToken(env, verificationToken, user.id, false);
  if (!claims) {
    return errorResponse('Invalid verification token.', 400);
  }

  const rateLimit = new RateLimitService(env.DB);
  const budget = await rateLimit.consumeBudget(`${user.id}:email-2fa-setup`, 5);
  if (!budget.allowed) {
    return errorResponse(
      `Too many verification emails requested. Try again in ${budget.retryAfterSeconds || 60} seconds.`,
      429
    );
  }

  const code = generateEmailCode(getEmailTokenSize(env));
  const tokenHash = await hashEmailCode(env.JWT_SECRET, {
    scope: EMAIL_2FA_SETUP_SCOPE,
    id: user.id,
    code,
  });
  await storage.setEmailTwoFactorPending(user.id, email, tokenHash, Date.now());

  try {
    await sendTwoFactorCodeEmail(env, { to: email, code, userId: user.id, request });
  } catch (error) {
    console.error('Failed to send email 2FA setup code:', error);
    await storage.clearEmailTwoFactorToken(user.id, { deletePending: true });
    return errorResponse('Could not send the verification email. Check the server email configuration.', 502);
  }

  return jsonResponse({}, 200);
}

// PUT/POST /api/two-factor/email
export async function handleEnableTwoFactorEmail(
  request: Request,
  env: Env,
  userId: string
): Promise<Response> {
  if (!isEmail2faEnabled(env)) {
    return errorResponse('Email two-step login is disabled on this server.', 400);
  }

  const storage = new StorageService(env.DB);
  const user = await storage.getUserById(userId);
  if (!user) return errorResponse('User not found', 404);

  let body: Record<string, unknown>;
  try {
    body = await readJsonBody(request);
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  const email = bodyString(body, ['email', 'Email']).trim().toLowerCase();
  const code = bodyString(body, ['token', 'Token']).trim();
  const verificationToken = bodyString(body, ['userVerificationToken', 'UserVerificationToken']);
  if (!email || !code) return errorResponse('Email and token are required.', 400);

  const claims = await verifyEmailTwoFactorVerificationToken(env, verificationToken, user.id, false);
  if (!claims) {
    return errorResponse('Invalid verification token.', 400);
  }

  const record = await storage.getEmailTwoFactor(user.id);
  if (!record || record.enabled || record.email !== email || !record.tokenHash) {
    return errorResponse('No pending email verification was found. Request a new code.', 400);
  }

  const ttlSeconds = getEmailTokenTtlSeconds(env);
  if (codeExpired(record.tokenSentAt, ttlSeconds)) {
    await storage.clearEmailTwoFactorToken(user.id, { deletePending: true });
    return errorResponse('The verification code has expired. Request a new code.', 400);
  }

  const valid = await verifyEmailCodeHash(
    env.JWT_SECRET,
    { scope: EMAIL_2FA_SETUP_SCOPE, id: user.id, code },
    record.tokenHash
  );
  if (!valid) {
    const attempts = await storage.incrementEmailTwoFactorAttempts(user.id);
    if (attempts >= getEmailAttemptsLimit(env)) {
      await storage.clearEmailTwoFactorToken(user.id, { deletePending: true });
    }
    return errorResponse('The verification code is invalid.', 400);
  }

  await storage.enableEmailTwoFactor(user.id, email);

  if (!user.totpRecoveryCode) {
    user.totpRecoveryCode = createRecoveryCode();
    user.updatedAt = new Date().toISOString();
    await storage.saveUser(user);
    AuthService.invalidateUserCache(user.id);
  }

  await writeAuditEvent(storage, {
    actorUserId: user.id,
    action: 'account.two_factor.email.enable',
    category: 'security',
    level: 'security',
    targetType: 'user',
    targetId: user.id,
    metadata: { email, ...auditRequestMetadata(request) },
  });

  const enabledToken = await createEmailTwoFactorVerificationToken(env, user.id, email, true);
  return jsonResponse({ userVerificationToken: enabledToken }, 200);
}

// DELETE /api/two-factor/email
export async function handleDisableTwoFactorEmail(
  request: Request,
  env: Env,
  userId: string
): Promise<Response> {
  const storage = new StorageService(env.DB);
  const user = await storage.getUserById(userId);
  if (!user) return errorResponse('User not found', 404);

  let body: Record<string, unknown> = {};
  try {
    body = await readJsonBody(request);
  } catch {
    body = {};
  }

  const record = await storage.getEmailTwoFactor(user.id);
  if (!record?.enabled) {
    return new Response(null, { status: 204 });
  }

  const verificationToken = bodyString(body, ['userVerificationToken', 'UserVerificationToken']);
  const claims = await verifyEmailTwoFactorVerificationToken(env, verificationToken, user.id, true);
  if (!claims || claims.email !== record.email) {
    return errorResponse('Invalid verification token.', 400);
  }

  await storage.deleteEmailTwoFactor(user.id);
  await writeAuditEvent(storage, {
    actorUserId: user.id,
    action: 'account.two_factor.email.disable',
    category: 'security',
    level: 'security',
    targetType: 'user',
    targetId: user.id,
    metadata: { email: record.email, ...auditRequestMetadata(request) },
  });

  return new Response(null, { status: 204 });
}

// POST /api/two-factor/send-email-login (public)
export async function handleSendTwoFactorEmailLogin(request: Request, env: Env): Promise<Response> {
  if (!isEmail2faEnabled(env)) {
    return errorResponse('Email two-step login is disabled on this server.', 400);
  }

  const storage = new StorageService(env.DB);
  const auth = new AuthService(env);
  const rateLimit = new RateLimitService(env.DB);

  let body: Record<string, unknown>;
  try {
    body = await readJsonBody(request);
  } catch {
    return errorResponse('Invalid request payload', 400);
  }

  const email = bodyString(body, ['email', 'Email']).trim().toLowerCase();
  const masterPasswordHash = bodyString(body, [
    'masterPasswordHash',
    'MasterPasswordHash',
    'password',
    'Password',
  ]);
  if (!email || !masterPasswordHash) {
    return errorResponse('Email and master password hash are required.', 400);
  }

  const clientIdentifier = getClientIdentifier(request);
  if (!clientIdentifier) {
    return errorResponse('Client IP is required', 403);
  }

  const limitKey = `${clientIdentifier}:email-2fa-send`;
  const attemptCheck = await rateLimit.checkLoginAttempt(limitKey);
  if (!attemptCheck.allowed) {
    return errorResponse(
      `Too many requests. Try again in ${attemptCheck.retryAfterSeconds || 60} seconds.`,
      429
    );
  }

  const user = await storage.getUser(email);
  if (!user || user.status !== 'active') {
    // Keep timing and response shape indistinguishable from a wrong password.
    await auth.performDummyPasswordWork(masterPasswordHash);
    await rateLimit.recordFailedLogin(limitKey);
    return errorResponse('Username or password is incorrect. Try again', 400);
  }

  const validPassword = await auth.verifyPassword(masterPasswordHash, user.masterPasswordHash, user.email);
  if (!validPassword) {
    await rateLimit.recordFailedLogin(limitKey);
    return errorResponse('Username or password is incorrect. Try again', 400);
  }

  const record = await storage.getEmailTwoFactor(user.id);
  if (!record?.enabled) {
    return errorResponse('Email two-step login is not enabled for this account.', 400);
  }

  const budget = await rateLimit.consumeBudget(`${user.id}:email-2fa-send`, 5);
  if (!budget.allowed) {
    return errorResponse(
      `Too many verification emails requested. Try again in ${budget.retryAfterSeconds || 60} seconds.`,
      429
    );
  }

  const code = generateEmailCode(getEmailTokenSize(env));
  const tokenHash = await hashEmailCode(env.JWT_SECRET, {
    scope: EMAIL_2FA_LOGIN_SCOPE,
    id: user.id,
    code,
  });
  await storage.setEmailTwoFactorLoginToken(user.id, record.email, tokenHash, Date.now());

  try {
    await sendTwoFactorCodeEmail(env, { to: record.email, code, userId: user.id, request });
  } catch (error) {
    console.error('Failed to send email 2FA login code:', error);
    await storage.clearEmailTwoFactorToken(user.id);
    return errorResponse('Could not send the verification email. Contact the server administrator.', 502);
  }

  await rateLimit.clearLoginAttempts(limitKey);
  return new Response(null, { status: 200 });
}

export async function validateEmailTwoFactorLoginCode(
  env: Env,
  user: User,
  code: string
): Promise<{ ok: true } | { ok: false; reason: 'not_enabled' | 'invalid' | 'expired' | 'too_many' }> {
  const storage = new StorageService(env.DB);
  const record = await storage.getEmailTwoFactor(user.id);
  if (!record?.enabled || !record.tokenHash) return { ok: false, reason: 'not_enabled' };

  if (codeExpired(record.tokenSentAt, getEmailTokenTtlSeconds(env))) {
    await storage.clearEmailTwoFactorToken(user.id);
    return { ok: false, reason: 'expired' };
  }

  const valid = await verifyEmailCodeHash(
    env.JWT_SECRET,
    { scope: EMAIL_2FA_LOGIN_SCOPE, id: user.id, code: code.trim() },
    record.tokenHash
  );
  if (!valid) {
    const attempts = await storage.incrementEmailTwoFactorAttempts(user.id);
    if (attempts >= getEmailAttemptsLimit(env)) {
      await storage.clearEmailTwoFactorToken(user.id);
      return { ok: false, reason: 'too_many' };
    }
    return { ok: false, reason: 'invalid' };
  }

  await storage.clearEmailTwoFactorToken(user.id);
  return { ok: true };
}
