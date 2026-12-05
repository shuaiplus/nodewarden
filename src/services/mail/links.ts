import type { Env } from '../../types';
import { getAppUrl } from './config';
import { requireMailSecret } from './codes';
import { MailError } from './types';

export type EmailLinkPurpose = 'verify-email' | 'register-verify' | 'delete-account';

const EMAIL_LINK_TYPE = 'nodewarden.email-link.v1';
const DEFAULT_LINK_TTL_SECONDS = 24 * 60 * 60;

export interface EmailLinkClaims {
  typ: typeof EMAIL_LINK_TYPE;
  purpose: EmailLinkPurpose;
  sub?: string;
  email?: string;
  name?: string;
  iat: number;
  exp: number;
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64UrlToBytes(value: string): Uint8Array {
  const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function encodeJson(value: unknown): string {
  return bytesToBase64Url(new TextEncoder().encode(JSON.stringify(value)));
}

function decodeJson<T>(value: string): T | null {
  try {
    return JSON.parse(new TextDecoder().decode(base64UrlToBytes(value))) as T;
  } catch {
    return null;
  }
}

async function sign(secret: string, data: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const signature = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(data));
  return bytesToBase64Url(new Uint8Array(signature));
}

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export async function createEmailLinkToken(
  env: Env,
  input: {
    purpose: EmailLinkPurpose;
    userId?: string;
    email?: string;
    name?: string;
    ttlSeconds?: number;
  }
): Promise<string> {
  const secret = requireMailSecret(env);
  const now = Math.floor(Date.now() / 1000);
  const ttl = Math.max(60, Math.min(7 * 24 * 60 * 60, Math.trunc(input.ttlSeconds || DEFAULT_LINK_TTL_SECONDS)));
  const claims: EmailLinkClaims = {
    typ: EMAIL_LINK_TYPE,
    purpose: input.purpose,
    ...(input.userId ? { sub: input.userId } : {}),
    ...(input.email ? { email: input.email } : {}),
    ...(input.name ? { name: input.name } : {}),
    iat: now,
    exp: now + ttl,
  };
  const data = `${encodeJson({ alg: 'HS256', typ: 'JWT' })}.${encodeJson(claims)}`;
  return `${data}.${await sign(secret, data)}`;
}

export async function verifyEmailLinkToken(
  env: Env,
  token: string,
  purpose: EmailLinkPurpose
): Promise<EmailLinkClaims | null> {
  try {
    const secret = requireMailSecret(env);
    const parts = String(token || '').split('.');
    if (parts.length !== 3) return null;

    const data = `${parts[0]}.${parts[1]}`;
    const expected = await sign(secret, data);
    if (!constantTimeEqual(expected, parts[2])) return null;

    const claims = decodeJson<EmailLinkClaims>(parts[1]);
    if (!claims || claims.typ !== EMAIL_LINK_TYPE || claims.purpose !== purpose) return null;
    const now = Math.floor(Date.now() / 1000);
    if (!Number.isFinite(claims.exp) || claims.exp < now) return null;
    if (!Number.isFinite(claims.iat) || claims.iat > now + 300) return null;
    return claims;
  } catch {
    return null;
  }
}

export function buildEmailLink(
  env: Env,
  request: Request | null,
  path: string,
  params: Record<string, string | null | undefined> = {}
): string {
  const base = getAppUrl(env, request ?? undefined);
  if (!base) {
    throw new MailError(
      'APP_URL (or DOMAIN) must be configured to build links in outgoing email.',
      { code: 'mail_app_url_missing' }
    );
  }

  const normalizedPath = path.startsWith('/') ? path : `/${path}`;
  const url = new URL(`${base.replace(/\/+$/, '')}${normalizedPath}`);
  for (const [key, value] of Object.entries(params)) {
    if (value !== null && value !== undefined && value !== '') url.searchParams.set(key, value);
  }
  return url.toString();
}
