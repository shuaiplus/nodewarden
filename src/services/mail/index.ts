import { waitUntil } from 'cloudflare:workers';
import type { Env } from '../../types';
import { getAppUrl, getEmailTokenSize, inspectMailConfig, resolveMailConfig } from './config';
import { buildEmailLink, createEmailLinkToken } from './links';
import { sendResendMail } from './resend';
import { sendSmtpMail } from './smtp';
import {
  changeEmailExistingTemplate,
  changeEmailInvitedTemplate,
  changeEmailTemplate,
  deleteAccountTemplate,
  incompleteTwoFactorLoginTemplate,
  newDeviceLoggedInTemplate,
  passwordHintTemplate,
  recoverTwoFactorTemplate,
  registerVerifyEmailTemplate,
  sendsOtpTemplate,
  smtpTestTemplate,
  twoFactorEmailTemplate,
  verifyEmailTemplate,
  welcomeMustVerifyTemplate,
  welcomeTemplate,
  type EmailContent,
  type TemplateContext,
} from './templates';
import { MailError, type MailConfig, type MailMessage } from './types';

export { getEmailTokenSize, inspectMailConfig, isEmail2faEnabled, isMailConfigured, isPasswordHintsAllowed, isShowPasswordHint, isSignupsVerifyEnabled } from './config';
export { generateEmailCode, hashEmailCode, verifyEmailCodeHash } from './codes';
export { buildEmailLink, createEmailLinkToken, verifyEmailLinkToken } from './links';
export { MailError } from './types';
export type { MailStatus, MailTransportKind } from './types';

export function requireMailAppUrl(config: MailConfig, env: Env, request?: Request): string {
  const appUrl = config.appUrl || getAppUrl(env, request ?? undefined);
  if (!appUrl) {
    throw new MailError(
      'APP_URL (or DOMAIN) must be configured to build links in outgoing email.',
      { code: 'mail_app_url_missing' }
    );
  }
  return appUrl;
}

export async function sendMail(env: Env, message: MailMessage): Promise<string> {
  const resolved = resolveMailConfig(env);
  if (!resolved.config) {
    throw new MailError(
      resolved.error || 'Email is not configured on this server.',
      { code: 'mail_not_configured' }
    );
  }

  if (resolved.config.transport === 'resend') {
    return sendResendMail(resolved.config, message);
  }
  await sendSmtpMail(resolved.config, message);
  return '';
}

export function queueMail(promise: Promise<unknown>, label = 'email'): void {
  const guarded = promise.catch((error) => {
    console.error(`Background ${label} failed:`, error instanceof Error ? error.message : error);
  });
  try {
    waitUntil(guarded);
  } catch {
    // Outside a request/scheduled context: let the promise settle on its own.
    void guarded;
  }
}

function formatDateTime(date: Date = new Date()): string {
  try {
    return new Intl.DateTimeFormat('en-US', {
      weekday: 'long',
      year: 'numeric',
      month: 'long',
      day: 'numeric',
      hour: 'numeric',
      minute: '2-digit',
      second: '2-digit',
      timeZone: 'UTC',
      timeZoneName: 'short',
    }).format(date);
  } catch {
    return date.toUTCString();
  }
}

export function deviceTypeLabel(type: number | null | undefined): string {
  switch (Number(type)) {
    case 0: return 'Android';
    case 1: return 'iOS';
    case 2: return 'Chrome Extension';
    case 3: return 'Firefox Extension';
    case 4: return 'Opera Extension';
    case 5: return 'Edge Extension';
    case 6: return 'Windows Desktop';
    case 7: return 'macOS Desktop';
    case 8: return 'Linux Desktop';
    case 9: return 'Chrome';
    case 10: return 'Firefox';
    case 11: return 'Opera';
    case 12: return 'Edge';
    case 13: return 'Safari';
    case 14: return 'Vivaldi';
    case 15: return 'Vivaldi Extension';
    case 16: return 'Safari Extension';
    case 17: return 'SDK';
    case 18: return 'Server';
    case 19: return 'Windows CLI';
    case 20: return 'macOS CLI';
    case 21: return 'Linux CLI';
    default: return 'Unknown';
  }
}

export function clientIpFromRequest(request: Request): string {
  return String(
    request.headers.get('CF-Connecting-IP')
    || request.headers.get('X-Forwarded-For')?.split(',')[0]
    || request.headers.get('X-Real-IP')
    || ''
  ).trim();
}

async function sendTemplate(
  env: Env,
  to: string,
  content: EmailContent,
  options: { idempotencyKey?: string; tag?: string } = {}
): Promise<string> {
  return sendMail(env, {
    to,
    subject: content.subject,
    html: content.html,
    text: content.text,
    idempotencyKey: options.idempotencyKey,
    tag: options.tag,
  });
}

export async function sendWelcomeEmail(
  env: Env,
  input: { to: string; userId?: string; request?: Request }
): Promise<void> {
  const config = resolveMailConfig(env).config;
  if (!config) return;
  const ctx: TemplateContext = { appUrl: requireMailAppUrl(config, env, input.request) };
  await sendTemplate(env, input.to, welcomeTemplate(ctx), {
    idempotencyKey: `nodewarden/welcome/${input.userId || input.to.toLowerCase()}`,
    tag: 'welcome',
  });
}

export async function sendWelcomeMustVerifyEmail(
  env: Env,
  input: { to: string; userId: string; request?: Request }
): Promise<void> {
  const config = resolveMailConfig(env).config;
  if (!config) return;
  const appUrl = requireMailAppUrl(config, env, input.request);
  const token = await createEmailLinkToken(env, { purpose: 'verify-email', userId: input.userId, email: input.to });
  const verifyUrl = buildEmailLink(env, input.request ?? null, '/verify-email', {
    userId: input.userId,
    token,
  });
  await sendTemplate(env, input.to, welcomeMustVerifyTemplate({ appUrl }, verifyUrl), {
    idempotencyKey: `nodewarden/welcome-verify/${input.userId}/${token}`,
    tag: 'welcome_must_verify',
  });
}

export async function sendVerifyEmailEmail(
  env: Env,
  input: { to: string; userId: string; request?: Request }
): Promise<void> {
  const config = resolveMailConfig(env).config;
  if (!config) return;
  const appUrl = requireMailAppUrl(config, env, input.request);
  const token = await createEmailLinkToken(env, { purpose: 'verify-email', userId: input.userId, email: input.to });
  const verifyUrl = buildEmailLink(env, input.request ?? null, '/verify-email', {
    userId: input.userId,
    token,
  });
  await sendTemplate(env, input.to, verifyEmailTemplate({ appUrl }, verifyUrl), {
    idempotencyKey: `nodewarden/verify-email/${input.userId}/${token}`,
    tag: 'verify_email',
  });
}

export async function sendRegisterVerifyEmail(
  env: Env,
  input: { to: string; request?: Request }
): Promise<void> {
  const config = resolveMailConfig(env).config;
  if (!config) return;
  const appUrl = requireMailAppUrl(config, env, input.request);
  const token = await createEmailLinkToken(env, {
    purpose: 'register-verify',
    email: input.to,
  });
  const verifyUrl = buildEmailLink(env, input.request ?? null, '/register', {
    email: input.to,
    token,
    fromEmail: 'true',
  });
  await sendTemplate(env, input.to, registerVerifyEmailTemplate({ appUrl }, verifyUrl), {
    idempotencyKey: `nodewarden/register-verify/${input.to.toLowerCase()}/${token}`,
    tag: 'register_verify_email',
  });
}

export async function sendPasswordHintEmail(
  env: Env,
  input: { to: string; hint: string | null; request?: Request }
): Promise<void> {
  const config = resolveMailConfig(env).config;
  if (!config) return;
  const appUrl = requireMailAppUrl(config, env, input.request);
  await sendTemplate(env, input.to, passwordHintTemplate({ appUrl }, input.hint), {
    tag: 'password_hint',
  });
}

export async function sendTwoFactorCodeEmail(
  env: Env,
  input: { to: string; code: string; userId?: string; request?: Request }
): Promise<void> {
  const config = resolveMailConfig(env).config;
  if (!config) return;
  const appUrl = requireMailAppUrl(config, env, input.request);
  await sendTemplate(env, input.to, twoFactorEmailTemplate({ appUrl }, input.code), {
    idempotencyKey: input.userId ? `nodewarden/2fa/${input.userId}/${input.code}` : undefined,
    tag: 'two_factor_email',
  });
}

export async function sendRecoverTwoFactorEmail(
  env: Env,
  input: { to: string; ip: string; request?: Request; date?: Date }
): Promise<void> {
  const config = resolveMailConfig(env).config;
  if (!config) return;
  const appUrl = requireMailAppUrl(config, env, input.request);
  await sendTemplate(env, input.to, recoverTwoFactorTemplate({ appUrl }, input.ip, formatDateTime(input.date)), {
    tag: 'recover_twofactor',
  });
}

export async function sendNewDeviceLoggedInEmail(
  env: Env,
  input: {
    to: string;
    ip: string;
    deviceName: string;
    deviceType: number;
    request?: Request;
    date?: Date;
  }
): Promise<void> {
  const config = resolveMailConfig(env).config;
  if (!config) return;
  const appUrl = requireMailAppUrl(config, env, input.request);
  await sendTemplate(
    env,
    input.to,
    newDeviceLoggedInTemplate({ appUrl }, {
      ip: input.ip || 'unknown',
      datetime: formatDateTime(input.date),
      deviceName: input.deviceName,
      deviceType: deviceTypeLabel(input.deviceType),
    }),
    { tag: 'new_device_login' }
  );
}

export async function sendSendsOtpEmail(
  env: Env,
  input: { to: string; code: string; request?: Request }
): Promise<void> {
  const config = resolveMailConfig(env).config;
  if (!config) {
    throw new MailError('Email is not configured; Sends email verification is unavailable.', {
      code: 'mail_not_configured',
    });
  }
  const appUrl = requireMailAppUrl(config, env, input.request);
  await sendTemplate(env, input.to, sendsOtpTemplate({ appUrl }, input.code), {
    idempotencyKey: `nodewarden/send-otp/${input.to.toLowerCase()}/${input.code}`,
    tag: 'sends_otp',
  });
}

export async function sendSmtpTestEmail(
  env: Env,
  input: { to: string; request?: Request }
): Promise<string> {
  const config = resolveMailConfig(env).config;
  if (!config) {
    const status = inspectMailConfig(env);
    throw new MailError(status.error || 'Email is not configured on this server.', {
      code: 'mail_not_configured',
    });
  }
  const appUrl = requireMailAppUrl(config, env, input.request);
  return sendTemplate(
    env,
    input.to,
    smtpTestTemplate({ appUrl }, config.transport === 'resend' ? 'Resend' : 'SMTP'),
    { tag: 'smtp_test' }
  );
}

export async function sendChangeEmailCodeEmail(
  env: Env,
  input: { to: string; code: string; request?: Request }
): Promise<void> {
  const config = resolveMailConfig(env).config;
  if (!config) return;
  const appUrl = requireMailAppUrl(config, env, input.request);
  await sendTemplate(env, input.to, changeEmailTemplate({ appUrl }, input.code), {
    tag: 'change_email',
  });
}

export async function sendChangeEmailExistingEmail(
  env: Env,
  input: { to: string; existingAddress: string; actingAddress: string; request?: Request }
): Promise<void> {
  const config = resolveMailConfig(env).config;
  if (!config) return;
  const appUrl = requireMailAppUrl(config, env, input.request);
  await sendTemplate(
    env,
    input.to,
    changeEmailExistingTemplate({ appUrl }, input.existingAddress, input.actingAddress),
    { tag: 'change_email_existing' }
  );
}

export async function sendChangeEmailInvitedEmail(
  env: Env,
  input: { to: string; existingAddress: string; actingAddress: string; request?: Request }
): Promise<void> {
  const config = resolveMailConfig(env).config;
  if (!config) return;
  const appUrl = requireMailAppUrl(config, env, input.request);
  await sendTemplate(
    env,
    input.to,
    changeEmailInvitedTemplate({ appUrl }, input.existingAddress, input.actingAddress),
    { tag: 'change_email_invited' }
  );
}

export async function sendDeleteAccountEmail(
  env: Env,
  input: { to: string; userId: string; request?: Request }
): Promise<void> {
  const config = resolveMailConfig(env).config;
  if (!config) return;
  const appUrl = requireMailAppUrl(config, env, input.request);
  const token = await createEmailLinkToken(env, {
    purpose: 'delete-account',
    userId: input.userId,
    email: input.to,
  });
  const deleteUrl = buildEmailLink(env, input.request ?? null, '/verify-recover-delete', {
    userId: input.userId,
    token,
    email: input.to,
  });
  await sendTemplate(env, input.to, deleteAccountTemplate({ appUrl }, deleteUrl), {
    tag: 'delete_account',
  });
}

export async function sendIncompleteTwoFactorLoginEmail(
  env: Env,
  input: {
    to: string;
    ip: string;
    deviceName: string;
    deviceType: number;
    timeLimitMinutes: number;
    request?: Request;
    date?: Date;
  }
): Promise<void> {
  const config = resolveMailConfig(env).config;
  if (!config) return;
  const appUrl = requireMailAppUrl(config, env, input.request);
  await sendTemplate(
    env,
    input.to,
    incompleteTwoFactorLoginTemplate({ appUrl }, {
      ip: input.ip || 'unknown',
      datetime: formatDateTime(input.date),
      deviceName: input.deviceName,
      deviceType: deviceTypeLabel(input.deviceType),
      timeLimitMinutes: input.timeLimitMinutes,
    }),
    { tag: 'incomplete_2fa_login' }
  );
}
