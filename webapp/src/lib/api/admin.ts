import type { AdminInvite, AdminUser, AuditLogCategory, AuditLogEntry, AuditLogLevel, AuditLogListResult, AuditLogSettings, ListResponse } from '../types';
import { parseJson, type AuthedFetch } from './shared';

export async function listAdminUsers(authedFetch: AuthedFetch): Promise<AdminUser[]> {
  const resp = await authedFetch('/api/admin/users');
  if (!resp.ok) throw new Error('Failed to load users');
  const body = await parseJson<ListResponse<AdminUser>>(resp);
  return body?.data || [];
}

export async function listAdminInvites(authedFetch: AuthedFetch): Promise<AdminInvite[]> {
  const resp = await authedFetch('/api/admin/invites?includeInactive=true');
  if (!resp.ok) throw new Error('Failed to load invites');
  const body = await parseJson<ListResponse<AdminInvite>>(resp);
  return body?.data || [];
}

export async function createInvite(authedFetch: AuthedFetch, hours: number, masterPasswordHash: string): Promise<void> {
  const resp = await authedFetch('/api/admin/invites', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ expiresInHours: hours, masterPasswordHash }),
  });
  if (!resp.ok) throw new Error('Create invite failed');
}

export async function deleteInvite(authedFetch: AuthedFetch, code: string, masterPasswordHash: string): Promise<void> {
  const resp = await authedFetch(`/api/admin/invites/${encodeURIComponent(code)}`, {
    method: 'DELETE',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ masterPasswordHash }),
  });
  if (!resp.ok) throw new Error('Delete invite failed');
}

export async function deleteInvalidInvites(authedFetch: AuthedFetch, masterPasswordHash: string): Promise<void> {
  const resp = await authedFetch('/api/admin/invites?scope=invalid', {
    method: 'DELETE',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ masterPasswordHash }),
  });
  if (!resp.ok) throw new Error('Delete invalid invites failed');
}

export async function deleteAllInvites(authedFetch: AuthedFetch, masterPasswordHash: string): Promise<void> {
  const resp = await authedFetch('/api/admin/invites', {
    method: 'DELETE',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ masterPasswordHash }),
  });
  if (!resp.ok) throw new Error('Delete all invites failed');
}

export async function setUserStatus(
  authedFetch: AuthedFetch,
  userId: string,
  status: 'active' | 'banned',
  masterPasswordHash: string
): Promise<void> {
  const resp = await authedFetch(`/api/admin/users/${encodeURIComponent(userId)}/status`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ status, masterPasswordHash }),
  });
  if (!resp.ok) throw new Error('Update user status failed');
}

export async function deleteUser(authedFetch: AuthedFetch, userId: string, masterPasswordHash: string): Promise<void> {
  const resp = await authedFetch(`/api/admin/users/${encodeURIComponent(userId)}`, {
    method: 'DELETE',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ masterPasswordHash }),
  });
  if (!resp.ok) throw new Error('Delete user failed');
}

export interface AuditLogFilters {
  limit?: number;
  offset?: number;
  category?: AuditLogCategory | 'all';
  level?: AuditLogLevel | 'all';
  q?: string;
  from?: string;
  to?: string;
}

export async function listAuditLogs(authedFetch: AuthedFetch, filters: AuditLogFilters = {}): Promise<AuditLogListResult> {
  const params = new URLSearchParams();
  params.set('limit', String(filters.limit || 50));
  params.set('offset', String(filters.offset || 0));
  if (filters.category && filters.category !== 'all') params.set('category', filters.category);
  if (filters.level && filters.level !== 'all') params.set('level', filters.level);
  if (filters.q?.trim()) params.set('q', filters.q.trim());
  if (filters.from) params.set('from', filters.from);
  if (filters.to) params.set('to', filters.to);

  const resp = await authedFetch(`/api/admin/logs?${params.toString()}`);
  if (!resp.ok) throw new Error('Failed to load audit logs');
  const body = await parseJson<ListResponse<AuditLogEntry>>(resp);
  return {
    logs: body?.data || [],
    total: body?.total || 0,
    limit: body?.limit || filters.limit || 50,
    offset: body?.offset || filters.offset || 0,
    hasMore: !!body?.hasMore,
  };
}

export async function getAuditLogSettings(authedFetch: AuthedFetch): Promise<AuditLogSettings> {
  const resp = await authedFetch('/api/admin/logs/settings');
  if (!resp.ok) throw new Error('Failed to load audit log settings');
  const body = await parseJson<AuditLogSettings & { object?: string }>(resp);
  return {
    retentionDays: body?.retentionDays ?? null,
    maxEntries: body?.maxEntries ?? null,
  };
}

export async function saveAuditLogSettings(authedFetch: AuthedFetch, settings: AuditLogSettings): Promise<AuditLogSettings> {
  const resp = await authedFetch('/api/admin/logs/settings', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(settings),
  });
  if (!resp.ok) throw new Error('Failed to save audit log settings');
  const body = await parseJson<AuditLogSettings & { object?: string }>(resp);
  return {
    retentionDays: body?.retentionDays ?? null,
    maxEntries: body?.maxEntries ?? null,
  };
}

export async function clearAuditLogs(authedFetch: AuthedFetch): Promise<number> {
  const resp = await authedFetch('/api/admin/logs', { method: 'DELETE' });
  if (!resp.ok) throw new Error('Failed to clear audit logs');
  const body = await parseJson<{ deleted?: number }>(resp);
  return Number(body?.deleted || 0);
}

export interface AdminEmailStatus {
  configured: boolean;
  transport: 'smtp' | 'resend' | null;
  fromEmail: string | null;
  fromName: string | null;
  appUrl: string | null;
  smtpHost: string | null;
  smtpPort: number | null;
  smtpSecurity: string | null;
  smtpAuthConfigured: boolean;
  smtpAuthMechanisms: string[] | null;
  resendConfigured: boolean;
  resendReplyTo: string | null;
  email2faEnabled: boolean;
  signupsVerify: boolean;
  passwordHintsAllowed: boolean;
  showPasswordHint: boolean;
  warnings: string[];
  error: string | null;
}

export async function getAdminEmailStatus(authedFetch: AuthedFetch): Promise<AdminEmailStatus> {
  const resp = await authedFetch('/api/admin/email');
  if (!resp.ok) throw new Error('Failed to load email settings');
  const body = await parseJson<AdminEmailStatus & { object?: string }>(resp);
  return {
    configured: !!body?.configured,
    transport: body?.transport || null,
    fromEmail: body?.fromEmail || null,
    fromName: body?.fromName || null,
    appUrl: body?.appUrl || null,
    smtpHost: body?.smtpHost || null,
    smtpPort: body?.smtpPort ?? null,
    smtpSecurity: body?.smtpSecurity || null,
    smtpAuthConfigured: !!body?.smtpAuthConfigured,
    smtpAuthMechanisms: body?.smtpAuthMechanisms || null,
    resendConfigured: !!body?.resendConfigured,
    resendReplyTo: body?.resendReplyTo || null,
    email2faEnabled: !!body?.email2faEnabled,
    signupsVerify: !!body?.signupsVerify,
    passwordHintsAllowed: body?.passwordHintsAllowed !== false,
    showPasswordHint: !!body?.showPasswordHint,
    warnings: Array.isArray(body?.warnings) ? body.warnings : [],
    error: body?.error || null,
  };
}

export async function sendAdminTestEmail(
  authedFetch: AuthedFetch,
  to: string
): Promise<{ ok: boolean; error?: string; providerMessageId?: string | null }> {
  const resp = await authedFetch('/api/admin/email/test', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-NodeWarden-No-Retry': '1' },
    body: JSON.stringify({ to }),
  });
  const body = await parseJson<{ ok?: boolean; error?: string; providerMessageId?: string | null }>(resp);
  if (!resp.ok || !body?.ok) {
    return { ok: false, error: body?.error || 'Email test failed' };
  }
  return { ok: true, providerMessageId: body?.providerMessageId || null };
}

export interface AdminEmailPreviewsResult {
  ok: boolean;
  to: string;
  sent: number;
  failed: number;
  total: number;
  errors: Array<{ name: string; error: string }>;
}

export async function sendAdminEmailPreviews(
  authedFetch: AuthedFetch,
  to: string
): Promise<AdminEmailPreviewsResult> {
  const resp = await authedFetch('/api/admin/email/previews', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-NodeWarden-No-Retry': '1' },
    body: JSON.stringify({ to }),
  });
  const body = await parseJson<AdminEmailPreviewsResult>(resp);
  if (!body) throw new Error('Email preview request failed');
  return body;
}
