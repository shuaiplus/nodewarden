import type { Env, User } from '../types';
import { StorageService } from '../services/storage';
import { auditRequestMetadata, writeAuditEvent } from '../services/audit-events';
import { inspectMailConfig } from '../services/mail/config';
import { sendSmtpTestEmail } from '../services/mail';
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
