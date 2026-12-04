import type { Env, User } from '../types';
import { StorageService } from '../services/storage';
import { auditRequestMetadata, writeAuditEvent } from '../services/audit-events';
import { inspectMailConfig } from '../services/mail/config';
import {
  sendChangeEmailCodeEmail,
  sendChangeEmailExistingEmail,
  sendChangeEmailInvitedEmail,
  sendDeleteAccountEmail,
  sendIncompleteTwoFactorLoginEmail,
  sendNewDeviceLoggedInEmail,
  sendPasswordHintEmail,
  sendRecoverTwoFactorEmail,
  sendRegisterVerifyEmail,
  sendSendsOtpEmail,
  sendSmtpTestEmail,
  sendTwoFactorCodeEmail,
  sendVerifyEmailEmail,
  sendWelcomeEmail,
  sendWelcomeMustVerifyEmail,
} from '../services/mail';
import { isValidEmailAddress } from '../services/mail/mime';
import { errorResponse, jsonResponse } from '../utils/response';

function isAdmin(user: User): boolean {
  return user.role === 'admin' && user.status === 'active';
}

// GET /api/admin/email
export async function handleAdminGetEmailStatus(
  request: Request,
  env: Env,
  actorUser: User
): Promise<Response> {
  void request;
  if (!isAdmin(actorUser)) return errorResponse('Forbidden', 403);
  return jsonResponse({
    object: 'adminEmailStatus',
    ...inspectMailConfig(env),
  });
}

// POST /api/admin/email/test
export async function handleAdminSendEmailTest(
  request: Request,
  env: Env,
  actorUser: User
): Promise<Response> {
  if (!isAdmin(actorUser)) return errorResponse('Forbidden', 403);

  let body: { to?: unknown };
  try {
    body = await request.json<{ to?: unknown }>();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  const to = String(body.to || '').trim().toLowerCase();
  if (!isValidEmailAddress(to)) {
    return errorResponse('A valid recipient email address is required.', 400);
  }

  const storage = new StorageService(env.DB);
  try {
    const providerMessageId = await sendSmtpTestEmail(env, { to, request });
    await writeAuditEvent(storage, {
      actorUserId: actorUser.id,
      action: 'admin.email.test',
      category: 'system',
      level: 'info',
      targetType: 'email',
      targetId: null,
      metadata: {
        to,
        transport: inspectMailConfig(env).transport,
        providerMessageId: providerMessageId || null,
        ...auditRequestMetadata(request),
      },
    });

    return jsonResponse({
      object: 'adminEmailTest',
      ok: true,
      to,
      providerMessageId: providerMessageId || null,
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Email test failed';
    console.error('Admin email test failed:', message);
    await writeAuditEvent(storage, {
      actorUserId: actorUser.id,
      action: 'admin.email.test.failed',
      category: 'system',
      level: 'error',
      targetType: 'email',
      targetId: null,
      metadata: {
        to,
        transport: inspectMailConfig(env).transport,
        error: message,
        ...auditRequestMetadata(request),
      },
    });
    return jsonResponse(
      {
        object: 'adminEmailTest',
        ok: false,
        error: message,
      },
      502
    );
  }
}

// POST /api/admin/email/previews
export async function handleAdminSendEmailPreviews(
  request: Request,
  env: Env,
  actorUser: User
): Promise<Response> {
  if (!isAdmin(actorUser)) return errorResponse('Forbidden', 403);

  let body: { to?: unknown };
  try {
    body = await request.json<{ to?: unknown }>();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }

  const to = String(body.to || '').trim().toLowerCase();
  if (!isValidEmailAddress(to)) {
    return errorResponse('A valid recipient email address is required.', 400);
  }

  const stamp = Date.now();
  const previewUserId = `preview-${stamp}`;
  const code = String(stamp).slice(-6);
  const jobs: Array<{ name: string; run: () => Promise<unknown> }> = [
    { name: 'welcome', run: () => sendWelcomeEmail(env, { to, userId: previewUserId, request }) },
    { name: 'welcome_must_verify', run: () => sendWelcomeMustVerifyEmail(env, { to, userId: previewUserId, request }) },
    { name: 'verify_email', run: () => sendVerifyEmailEmail(env, { to, userId: previewUserId, request }) },
    { name: 'register_verify_email', run: () => sendRegisterVerifyEmail(env, { to, request }) },
    { name: 'password_hint_some', run: () => sendPasswordHintEmail(env, { to, hint: 'A sample password hint', request }) },
    { name: 'password_hint_none', run: () => sendPasswordHintEmail(env, { to, hint: null, request }) },
    { name: 'twofactor_email', run: () => sendTwoFactorCodeEmail(env, { to, code, userId: previewUserId, request }) },
    { name: 'recover_twofactor', run: () => sendRecoverTwoFactorEmail(env, { to, ip: '203.0.113.10', request }) },
    {
      name: 'new_device_logged_in',
      run: () => sendNewDeviceLoggedInEmail(env, {
        to,
        ip: '203.0.113.10',
        deviceName: 'NodeWarden Preview Browser',
        deviceType: 14,
        request,
      }),
    },
    { name: 'sends_otp', run: () => sendSendsOtpEmail(env, { to, code, request }) },
    { name: 'change_email', run: () => sendChangeEmailCodeEmail(env, { to, code, request }) },
    {
      name: 'change_email_existing',
      run: () => sendChangeEmailExistingEmail(env, {
        to,
        existingAddress: to,
        actingAddress: 'old-address@example.com',
        request,
      }),
    },
    {
      name: 'change_email_invited',
      run: () => sendChangeEmailInvitedEmail(env, {
        to,
        existingAddress: to,
        actingAddress: 'old-address@example.com',
        request,
      }),
    },
    { name: 'delete_account', run: () => sendDeleteAccountEmail(env, { to, userId: previewUserId, request }) },
    {
      name: 'incomplete_2fa_login',
      run: () => sendIncompleteTwoFactorLoginEmail(env, {
        to,
        ip: '203.0.113.10',
        deviceName: 'NodeWarden Preview Browser',
        deviceType: 14,
        timeLimitMinutes: 5,
        request,
      }),
    },
    { name: 'smtp_test', run: () => sendSmtpTestEmail(env, { to, request }) },
  ];

  const errors: Array<{ name: string; error: string }> = [];
  let sent = 0;
  const concurrency = 3;
  // Keep the admin request below the platform request limit (30s) even when
  // the SMTP server is slow or unreachable.
  const deadline = Date.now() + 22_000;
  for (let index = 0; index < jobs.length; index += concurrency) {
    const batch = jobs.slice(index, index + concurrency);
    if (Date.now() > deadline) {
      for (const job of batch) {
        errors.push({ name: job.name, error: 'Preview deadline reached before this email was sent.' });
      }
      continue;
    }
    const results = await Promise.allSettled(batch.map((job) => job.run()));
    for (let offset = 0; offset < results.length; offset += 1) {
      const result = results[offset];
      if (result.status === 'fulfilled') {
        sent += 1;
      } else {
        errors.push({
          name: batch[offset].name,
          error: result.reason instanceof Error ? result.reason.message : String(result.reason),
        });
      }
    }
  }

  const storage = new StorageService(env.DB);
  await writeAuditEvent(storage, {
    actorUserId: actorUser.id,
    action: 'admin.email.previews',
    category: 'system',
    level: errors.length ? 'warn' : 'info',
    targetType: 'email',
    targetId: null,
    metadata: {
      to,
      sent,
      failed: errors.length,
      ...auditRequestMetadata(request),
    },
  });

  return jsonResponse({
    object: 'adminEmailPreviews',
    ok: errors.length === 0,
    to,
    sent,
    failed: errors.length,
    total: jobs.length,
    errors,
  });
}
