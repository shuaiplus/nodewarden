import { parseErrorMessage, parseJson, type AuthedFetch } from './shared';

export interface TwoFactorEmailSettings {
  enabled: boolean;
  email: string | null;
  userVerificationToken: string | null;
}

function normalizeTwoFactorEmailResponse(body: unknown): TwoFactorEmailSettings {
  const source = body && typeof body === 'object' ? body as Record<string, unknown> : {};
  const email = source.email && typeof source.email === 'object'
    ? source.email as Record<string, unknown>
    : {};
  const enabled = typeof email.enabled === 'boolean' ? email.enabled : !!source.Enabled;
  const address = typeof email.email === 'string'
    ? email.email
    : typeof source.Email === 'string'
      ? source.Email
      : null;
  const token = typeof source.userVerificationToken === 'string'
    ? source.userVerificationToken
    : typeof source.UserVerificationToken === 'string'
      ? source.UserVerificationToken
      : null;
  return { enabled, email: address, userVerificationToken: token };
}

export async function getTwoFactorEmail(
  authedFetch: AuthedFetch,
  masterPasswordHash: string
): Promise<TwoFactorEmailSettings> {
  const resp = await authedFetch('/api/two-factor/get-email', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ masterPasswordHash }),
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, 'Failed to load email two-step login'));
  return normalizeTwoFactorEmailResponse(await parseJson<unknown>(resp));
}

export async function sendTwoFactorEmailSetupCode(
  authedFetch: AuthedFetch,
  email: string,
  userVerificationToken: string
): Promise<void> {
  const resp = await authedFetch('/api/two-factor/send-email', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, userVerificationToken }),
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, 'Failed to send verification code'));
}

export async function enableTwoFactorEmail(
  authedFetch: AuthedFetch,
  email: string,
  token: string,
  userVerificationToken: string
): Promise<string | null> {
  const resp = await authedFetch('/api/two-factor/email', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, token, userVerificationToken }),
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, 'Failed to enable email two-step login'));
  const body = await parseJson<{ userVerificationToken?: string; UserVerificationToken?: string }>(resp);
  return body?.userVerificationToken || body?.UserVerificationToken || null;
}

export async function disableTwoFactorEmail(
  authedFetch: AuthedFetch,
  userVerificationToken: string
): Promise<void> {
  const resp = await authedFetch('/api/two-factor/email', {
    method: 'DELETE',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ userVerificationToken }),
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, 'Failed to disable email two-step login'));
}

export async function sendTwoFactorEmailLoginCode(
  email: string,
  masterPasswordHash: string
): Promise<void> {
  const resp = await fetch('/api/two-factor/send-email-login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, masterPasswordHash }),
  });
  if (!resp.ok) throw new Error(await parseErrorMessage(resp, 'Failed to send the verification code'));
}
