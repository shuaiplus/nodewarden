import type { Env } from '../types';
import { base64UrlToBytes, bytesToBase64Url } from './passkey';

const TOKEN_TYPE = 'nodewarden.email-2fa-verification.v1';
const TOKEN_TTL_MS = 5 * 60 * 1000;

interface EmailTwoFactorVerificationPayload {
  typ: typeof TOKEN_TYPE;
  userId: string;
  email: string;
  enabled: boolean;
  iat: number;
  exp: number;
}

function textBytes(value: string): Uint8Array {
  return new TextEncoder().encode(value);
}

async function hmacSha256(secret: string, data: string): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey(
    'raw',
    textBytes(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, textBytes(data)));
}

function encodeJson(value: unknown): string {
  return bytesToBase64Url(textBytes(JSON.stringify(value)));
}

function decodeJson<T>(value: string): T | null {
  try {
    return JSON.parse(new TextDecoder().decode(base64UrlToBytes(value))) as T;
  } catch {
    return null;
  }
}

export async function createEmailTwoFactorVerificationToken(
  env: Env,
  userId: string,
  email: string,
  enabled: boolean
): Promise<string> {
  const now = Date.now();
  const payload: EmailTwoFactorVerificationPayload = {
    typ: TOKEN_TYPE,
    userId,
    email: email.toLowerCase(),
    enabled,
    iat: now,
    exp: now + TOKEN_TTL_MS,
  };
  const data = `${encodeJson({ alg: 'HS256', typ: 'JWT' })}.${encodeJson(payload)}`;
  return `${data}.${bytesToBase64Url(await hmacSha256(env.JWT_SECRET, data))}`;
}

export async function verifyEmailTwoFactorVerificationToken(
  env: Env,
  token: string,
  userId: string,
  enabled: boolean
): Promise<{ email: string } | null> {
  try {
    const parts = String(token || '').split('.');
    if (parts.length !== 3) return null;
    const data = `${parts[0]}.${parts[1]}`;
    const expected = await hmacSha256(env.JWT_SECRET, data);
    const actual = base64UrlToBytes(parts[2]);
    if (actual.length !== expected.length) return null;

    let diff = 0;
    for (let i = 0; i < actual.length; i += 1) diff |= actual[i] ^ expected[i];
    if (diff !== 0) return null;

    const payload = decodeJson<EmailTwoFactorVerificationPayload>(parts[1]);
    if (!payload || payload.typ !== TOKEN_TYPE) return null;
    if (payload.userId !== userId || payload.enabled !== enabled) return null;
    if (!Number.isFinite(payload.exp) || payload.exp < Date.now()) return null;
    return { email: String(payload.email || '').toLowerCase() };
  } catch {
    return null;
  }
}
