import type { Env } from '../../types';
import { MailError } from './types';

const CODE_DIGITS = '0123456789';

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function textToBytes(value: string): Uint8Array {
  return new TextEncoder().encode(value);
}

async function hmacSha256(secret: string, data: string): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey(
    'raw',
    textToBytes(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, textToBytes(data)));
}

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

/** Generate an unbiased numeric one-time code. */
export function generateEmailCode(length: number): string {
  const safeLength = Math.max(1, Math.min(32, Math.trunc(length)));
  let code = '';
  while (code.length < safeLength) {
    const bytes = crypto.getRandomValues(new Uint8Array(Math.max(8, safeLength)));
    for (const byte of bytes) {
      // Reject 250..255 so every digit has exactly equal probability.
      if (byte >= 250) continue;
      code += CODE_DIGITS[byte % 10];
      if (code.length === safeLength) break;
    }
  }
  return code;
}

export interface CodeHashInput {
  scope: string;
  id: string;
  code: string;
}

export async function hashEmailCode(secret: string, input: CodeHashInput): Promise<string> {
  const digest = await hmacSha256(
    secret,
    `${input.scope}\u0000${input.id}\u0000${input.code}`
  );
  return bytesToBase64Url(digest);
}

export async function verifyEmailCodeHash(
  secret: string,
  input: CodeHashInput,
  expectedHash: string | null | undefined
): Promise<boolean> {
  const expected = String(expectedHash || '').trim();
  if (!expected) return false;
  const actual = await hashEmailCode(secret, input);
  return constantTimeEqual(actual, expected);
}

export function requireMailSecret(env: Env): string {
  const secret = String(env.JWT_SECRET || '').trim();
  if (!secret) {
    throw new MailError('JWT_SECRET is not configured; email tokens cannot be signed.', {
      code: 'mail_secret_missing',
    });
  }
  return secret;
}
