import type { Env } from '../../types';
import { isValidEmailAddress, parseMailbox } from './mime';
import type {
  MailConfig,
  MailStatus,
  MailTransportKind,
  ResendTransportConfig,
  SmtpAuthMechanism,
  SmtpSecurity,
  SmtpTransportConfig,
} from './types';

const TRUE_VALUES = new Set(['1', 'true', 'yes', 'on']);
const FALSE_VALUES = new Set(['0', 'false', 'no', 'off']);
const DEFAULT_FROM_NAME = 'NodeWarden';
const DEFAULT_RESEND_API_URL = 'https://api.resend.com';
const DEFAULT_SMTP_TIMEOUT_SECONDS = 15;
const MIN_SMTP_TIMEOUT_SECONDS = 5;
const MAX_SMTP_TIMEOUT_SECONDS = 25;

export interface ResolvedMailConfig {
  config: MailConfig | null;
  requestedTransport: MailTransportKind | null;
  warnings: string[];
  error: string | null;
}

function envString(value: unknown): string {
  return String(value ?? '').trim();
}

export function envFlag(value: unknown, defaultValue = false): boolean {
  const normalized = envString(value).toLowerCase();
  if (!normalized) return defaultValue;
  if (TRUE_VALUES.has(normalized)) return true;
  if (FALSE_VALUES.has(normalized)) return false;
  return defaultValue;
}

export function parsePositiveInt(value: unknown, fallback: number, min: number, max: number): number {
  const parsed = Number.parseInt(envString(value), 10);
  if (!Number.isFinite(parsed) || parsed < min || parsed > max) return fallback;
  return parsed;
}

export function normalizeAppUrl(value: unknown): string | null {
  const raw = envString(value);
  if (!raw) return null;
  const withScheme = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
  try {
    const url = new URL(withScheme);
    if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
    const pathname = url.pathname.replace(/\/+$/, '');
    return `${url.origin}${pathname}`;
  } catch {
    return null;
  }
}

export function getAppUrl(env: Env, request?: Request): string | null {
  return normalizeAppUrl(env.APP_URL || env.DOMAIN) || (request ? new URL(request.url).origin : null);
}

function normalizeSmtpSecurity(env: Env, warnings: string[]): SmtpSecurity {
  const explicit = envString(env.SMTP_SECURITY).toLowerCase();
  if (explicit) {
    if (explicit === 'off' || explicit === 'starttls' || explicit === 'force_tls') {
      return explicit;
    }
    warnings.push(
      `SMTP_SECURITY "${explicit}" is invalid; expected "starttls", "force_tls", or "off". Using "starttls".`
    );
    return 'starttls';
  }

  // Backwards-compatible aliases used by some Vaultwarden deployments.
  if (envFlag(env.SMTP_SSL, false)) return 'force_tls';
  if (envFlag(env.SMTP_EXPLICIT_TLS, false)) return 'starttls';
  return 'starttls';
}

function defaultSmtpPort(security: SmtpSecurity): number {
  return security === 'force_tls' ? 465 : 587;
}

function parseAuthMechanisms(value: unknown, warnings: string[]): SmtpAuthMechanism[] | null {
  const raw = envString(value);
  if (!raw) return null;

  const mechanisms: SmtpAuthMechanism[] = [];
  for (const part of raw.split(',')) {
    const normalized = part.trim().toLowerCase();
    if (!normalized) continue;
    if (normalized === 'plain' || normalized === 'login' || normalized === 'xoauth2') {
      if (!mechanisms.includes(normalized)) mechanisms.push(normalized);
    } else {
      warnings.push(`Ignoring unsupported SMTP_AUTH_MECHANISM value "${part.trim()}".`);
    }
  }

  if (!mechanisms.length) {
    warnings.push('No valid SMTP_AUTH_MECHANISM values found; using server-negotiated authentication.');
    return null;
  }
  return mechanisms;
}

function resolveFrom(env: Env, transport: MailTransportKind): { email: string; name: string; error: string | null } {
  const rawFrom = transport === 'resend'
    ? envString(env.RESEND_FROM || env.MAIL_FROM || env.SMTP_FROM)
    : envString(env.SMTP_FROM || env.MAIL_FROM);
  const explicitName = envString(env.MAIL_FROM_NAME || env.RESEND_FROM_NAME || env.SMTP_FROM_NAME);

  if (!rawFrom) {
    return {
      email: '',
      name: explicitName || DEFAULT_FROM_NAME,
      error: transport === 'resend'
        ? 'RESEND_FROM (or MAIL_FROM / SMTP_FROM) must be set to send email with Resend.'
        : 'SMTP_FROM (or MAIL_FROM) must be set to send email over SMTP.',
    };
  }

  const parsed = parseMailbox(rawFrom);
  if (!parsed) {
    return { email: '', name: explicitName || DEFAULT_FROM_NAME, error: `Configured sender "${rawFrom}" is not a valid email address.` };
  }

  return {
    email: parsed.email,
    name: explicitName || parsed.name || DEFAULT_FROM_NAME,
    error: null,
  };
}

function resolveSmtp(env: Env, warnings: string[]): { config: SmtpTransportConfig | null; error: string | null } {
  const host = envString(env.SMTP_HOST);
  if (!host) {
    return { config: null, error: 'SMTP_HOST must be set to send email over SMTP.' };
  }
  if (/[\r\n]/.test(host) || host.includes(' ')) {
    return { config: null, error: 'SMTP_HOST is not a valid hostname.' };
  }

  const security = normalizeSmtpSecurity(env, warnings);
  const defaultPort = defaultSmtpPort(security);
  const port = parsePositiveInt(env.SMTP_PORT, defaultPort, 1, 65535);

  // Cloudflare Workers cannot open outbound TCP connections to port 25.
  if (port === 25) {
    return {
      config: null,
      error: 'SMTP_PORT 25 is blocked by Cloudflare Workers. Use port 587 with STARTTLS or port 465 with implicit TLS.',
    };
  }

  const username = envString(env.SMTP_USERNAME) || null;
  const password = env.SMTP_PASSWORD == null ? null : String(env.SMTP_PASSWORD);
  if (!!username !== !!password) {
    return { config: null, error: 'SMTP_USERNAME and SMTP_PASSWORD must be set together.' };
  }

  const timeoutSeconds = parsePositiveInt(
    env.SMTP_TIMEOUT,
    DEFAULT_SMTP_TIMEOUT_SECONDS,
    MIN_SMTP_TIMEOUT_SECONDS,
    MAX_SMTP_TIMEOUT_SECONDS
  );

  const heloName = envString(env.SMTP_HELO_NAME || env.HELO_NAME) || 'nodewarden';
  if (/[\r\n]/.test(heloName)) {
    return { config: null, error: 'SMTP_HELO_NAME must not contain line breaks.' };
  }

  if (envFlag(env.SMTP_ACCEPT_INVALID_CERTS, false) || envFlag(env.SMTP_ACCEPT_INVALID_HOSTNAMES, false)) {
    warnings.push(
      'SMTP_ACCEPT_INVALID_CERTS / SMTP_ACCEPT_INVALID_HOSTNAMES are not supported by Cloudflare Workers TLS; certificates are always validated.'
    );
  }

  return {
    config: {
      host,
      port,
      security,
      username,
      password,
      authMechanisms: parseAuthMechanisms(env.SMTP_AUTH_MECHANISM, warnings),
      timeoutMs: timeoutSeconds * 1000,
      heloName,
      debug: envFlag(env.SMTP_DEBUG, false),
    },
    error: null,
  };
}

function resolveResend(env: Env): { config: ResendTransportConfig | null; error: string | null } {
  const apiKey = envString(env.RESEND_API_KEY);
  if (!apiKey) {
    return { config: null, error: 'RESEND_API_KEY must be set to send email with Resend.' };
  }

  const rawApiUrl = envString(env.RESEND_API_URL) || DEFAULT_RESEND_API_URL;
  let apiUrl: string;
  try {
    const parsed = new URL(rawApiUrl);
    if (parsed.protocol !== 'https:') {
      return { config: null, error: 'RESEND_API_URL must use https://.' };
    }
    apiUrl = `${parsed.origin}${parsed.pathname.replace(/\/+$/, '')}`;
  } catch {
    return { config: null, error: 'RESEND_API_URL is not a valid URL.' };
  }

  const replyToRaw = envString(env.RESEND_REPLY_TO);
  if (replyToRaw && !isValidEmailAddress(replyToRaw)) {
    return { config: null, error: 'RESEND_REPLY_TO is not a valid email address.' };
  }

  return {
    config: {
      apiKey,
      apiUrl,
      replyTo: replyToRaw || null,
    },
    error: null,
  };
}

export function resolveMailConfig(env: Env): ResolvedMailConfig {
  const warnings: string[] = [];
  const requestedRaw = envString(env.MAIL_TRANSPORT || env.EMAIL_TRANSPORT).toLowerCase();
  let requestedTransport: MailTransportKind | null = null;
  if (requestedRaw) {
    if (requestedRaw === 'smtp' || requestedRaw === 'resend') {
      requestedTransport = requestedRaw;
    } else {
      warnings.push(`MAIL_TRANSPORT "${requestedRaw}" is invalid; expected "smtp" or "resend".`);
    }
  }

  const hasResendKey = !!envString(env.RESEND_API_KEY);
  const hasSmtpHost = !!envString(env.SMTP_HOST);
  const transport = requestedTransport || (hasResendKey ? 'resend' : hasSmtpHost ? 'smtp' : null);

  if (!transport) {
    return { config: null, requestedTransport, warnings, error: null };
  }

  const appUrl = normalizeAppUrl(env.APP_URL || env.DOMAIN);
  if (!appUrl) {
    warnings.push('APP_URL / DOMAIN is not configured; email links will use the current request origin when available.');
  }

  const fromInfo = resolveFrom(env, transport);
  if (fromInfo.error) {
    return { config: null, requestedTransport: transport, warnings, error: fromInfo.error };
  }

  if (transport === 'resend') {
    const resend = resolveResend(env);
    if (!resend.config) {
      return { config: null, requestedTransport: transport, warnings, error: resend.error };
    }
    return {
      config: {
        transport,
        fromEmail: fromInfo.email,
        fromName: fromInfo.name,
        appUrl,
        smtp: null,
        resend: resend.config,
      },
      requestedTransport: transport,
      warnings,
      error: null,
    };
  }

  const smtp = resolveSmtp(env, warnings);
  if (!smtp.config) {
    return { config: null, requestedTransport: transport, warnings, error: smtp.error };
  }
  return {
    config: {
      transport,
      fromEmail: fromInfo.email,
      fromName: fromInfo.name,
      appUrl,
      smtp: smtp.config,
      resend: null,
    },
    requestedTransport: transport,
    warnings,
    error: null,
  };
}

export function isMailConfigured(env: Env): boolean {
  return !!resolveMailConfig(env).config;
}

export function isEmail2faEnabled(env: Env): boolean {
  return isMailConfigured(env) && envFlag(env.EMAIL_2FA_ENABLED, true);
}

export function isSignupsVerifyEnabled(env: Env): boolean {
  return isMailConfigured(env) && envFlag(env.SIGNUPS_VERIFY, false);
}

export function isPasswordHintsAllowed(env: Env): boolean {
  return envFlag(env.PASSWORD_HINTS_ALLOWED, true);
}

export function isShowPasswordHint(env: Env): boolean {
  // NodeWarden historically returned the hint directly. Keep that behavior when
  // no mail transport is configured; mail takes precedence when it is available.
  return envFlag(env.SHOW_PASSWORD_HINT, true);
}

export function getEmailTokenSize(env: Env): number {
  return parsePositiveInt(env.EMAIL_TOKEN_SIZE, 6, 6, 12);
}

export function getEmailTokenTtlSeconds(env: Env): number {
  return parsePositiveInt(env.EMAIL_EXPIRATION_TIME, 600, 60, 60 * 60);
}

export function getEmailAttemptsLimit(env: Env): number {
  return parsePositiveInt(env.EMAIL_ATTEMPTS_LIMIT, 3, 1, 20);
}

export function inspectMailConfig(env: Env): MailStatus {
  const resolved = resolveMailConfig(env);
  const config = resolved.config;
  return {
    configured: !!config,
    transport: config?.transport ?? resolved.requestedTransport,
    fromEmail: config?.fromEmail ?? null,
    fromName: config?.fromName ?? null,
    appUrl: config?.appUrl ?? normalizeAppUrl(env.APP_URL || env.DOMAIN),
    smtpHost: config?.smtp?.host ?? (envString(env.SMTP_HOST) || null),
    smtpPort: config?.smtp?.port ?? null,
    smtpSecurity: config?.smtp?.security ?? null,
    smtpAuthConfigured: !!config?.smtp?.username,
    smtpAuthMechanisms: config?.smtp?.authMechanisms ?? null,
    resendConfigured: !!config?.resend,
    resendReplyTo: config?.resend?.replyTo ?? null,
    email2faEnabled: isEmail2faEnabled(env),
    signupsVerify: isSignupsVerifyEnabled(env),
    passwordHintsAllowed: isPasswordHintsAllowed(env),
    showPasswordHint: isShowPasswordHint(env),
    warnings: resolved.warnings,
    error: resolved.error,
  };
}
