export interface EmailTwoFactorRecord {
  userId: string;
  email: string;
  enabled: boolean;
  tokenHash: string | null;
  tokenSentAt: number | null;
  attempts: number;
  createdAt: string;
  updatedAt: string;
}

export interface SendsOtpRecord {
  sendId: string;
  email: string;
  codeHash: string;
  attempts: number;
  expiresAt: number;
  createdAt: string;
}

interface EmailTwoFactorRow {
  user_id: string;
  email: string;
  enabled: number | null;
  token_hash: string | null;
  token_sent_at: number | null;
  attempts: number | null;
  created_at: string;
  updated_at: string;
}

interface SendsOtpRow {
  send_id: string;
  email: string;
  code_hash: string;
  attempts: number | null;
  expires_at: number;
  created_at: string;
}

function mapEmailTwoFactor(row: EmailTwoFactorRow | null): EmailTwoFactorRecord | null {
  if (!row) return null;
  return {
    userId: row.user_id,
    email: row.email,
    enabled: !!row.enabled,
    tokenHash: row.token_hash ?? null,
    tokenSentAt: row.token_sent_at == null ? null : Number(row.token_sent_at),
    attempts: Number(row.attempts || 0),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapSendsOtp(row: SendsOtpRow | null): SendsOtpRecord | null {
  if (!row) return null;
  return {
    sendId: row.send_id,
    email: row.email,
    codeHash: row.code_hash,
    attempts: Number(row.attempts || 0),
    expiresAt: Number(row.expires_at),
    createdAt: row.created_at,
  };
}

export async function getEmailTwoFactor(db: D1Database, userId: string): Promise<EmailTwoFactorRecord | null> {
  const row = await db
    .prepare(
      'SELECT user_id, email, enabled, token_hash, token_sent_at, attempts, created_at, updated_at FROM email_two_factor WHERE user_id = ?'
    )
    .bind(userId)
    .first<EmailTwoFactorRow>();
  return mapEmailTwoFactor(row);
}

export async function saveEmailTwoFactor(db: D1Database, record: EmailTwoFactorRecord): Promise<void> {
  await db
    .prepare(
      'INSERT INTO email_two_factor(user_id, email, enabled, token_hash, token_sent_at, attempts, created_at, updated_at) ' +
      'VALUES(?, ?, ?, ?, ?, ?, ?, ?) ' +
      'ON CONFLICT(user_id) DO UPDATE SET email=excluded.email, enabled=excluded.enabled, token_hash=excluded.token_hash, ' +
      'token_sent_at=excluded.token_sent_at, attempts=excluded.attempts, updated_at=excluded.updated_at'
    )
    .bind(
      record.userId,
      record.email.toLowerCase(),
      record.enabled ? 1 : 0,
      record.tokenHash,
      record.tokenSentAt,
      record.attempts,
      record.createdAt,
      record.updatedAt
    )
    .run();
}

export async function deleteEmailTwoFactor(db: D1Database, userId: string): Promise<boolean> {
  const result = await db.prepare('DELETE FROM email_two_factor WHERE user_id = ?').bind(userId).run();
  return (result.meta.changes ?? 0) > 0;
}

export async function setEmailTwoFactorPending(
  db: D1Database,
  userId: string,
  email: string,
  tokenHash: string,
  sentAt: number
): Promise<void> {
  const now = new Date().toISOString();
  await db
    .prepare(
      'INSERT INTO email_two_factor(user_id, email, enabled, token_hash, token_sent_at, attempts, created_at, updated_at) ' +
      'VALUES(?, ?, 0, ?, ?, 0, ?, ?) ' +
      'ON CONFLICT(user_id) DO UPDATE SET email=excluded.email, enabled=0, token_hash=excluded.token_hash, token_sent_at=excluded.token_sent_at, attempts=0, updated_at=excluded.updated_at'
    )
    .bind(userId, email.toLowerCase(), tokenHash, sentAt, now, now)
    .run();
}

export async function setEmailTwoFactorLoginToken(
  db: D1Database,
  userId: string,
  email: string,
  tokenHash: string,
  sentAt: number
): Promise<void> {
  await db
    .prepare(
      'UPDATE email_two_factor SET email = ?, token_hash = ?, token_sent_at = ?, attempts = 0, updated_at = ? WHERE user_id = ? AND enabled = 1'
    )
    .bind(email.toLowerCase(), tokenHash, sentAt, new Date().toISOString(), userId)
    .run();
}

export async function enableEmailTwoFactor(
  db: D1Database,
  userId: string,
  email: string
): Promise<void> {
  const now = new Date().toISOString();
  await db
    .prepare(
      'UPDATE email_two_factor SET email = ?, enabled = 1, token_hash = NULL, token_sent_at = NULL, attempts = 0, updated_at = ? WHERE user_id = ?'
    )
    .bind(email.toLowerCase(), now, userId)
    .run();
}

export async function clearEmailTwoFactorToken(
  db: D1Database,
  userId: string,
  options: { deletePending?: boolean } = {}
): Promise<void> {
  if (options.deletePending) {
    await db.prepare('DELETE FROM email_two_factor WHERE user_id = ? AND enabled = 0').bind(userId).run();
    return;
  }
  await db
    .prepare(
      'UPDATE email_two_factor SET token_hash = NULL, token_sent_at = NULL, attempts = 0, updated_at = ? WHERE user_id = ?'
    )
    .bind(new Date().toISOString(), userId)
    .run();
}

export async function incrementEmailTwoFactorAttempts(db: D1Database, userId: string): Promise<number> {
  const updatedAt = new Date().toISOString();
  await db
    .prepare('UPDATE email_two_factor SET attempts = attempts + 1, updated_at = ? WHERE user_id = ?')
    .bind(updatedAt, userId)
    .run();
  const row = await db
    .prepare('SELECT attempts FROM email_two_factor WHERE user_id = ?')
    .bind(userId)
    .first<{ attempts: number }>();
  return Number(row?.attempts || 0);
}

export async function getSendsOtp(db: D1Database, sendId: string, email: string): Promise<SendsOtpRecord | null> {
  const row = await db
    .prepare('SELECT send_id, email, code_hash, attempts, expires_at, created_at FROM sends_otp WHERE send_id = ? AND email = ?')
    .bind(sendId, email.toLowerCase())
    .first<SendsOtpRow>();
  return mapSendsOtp(row);
}

export async function saveSendsOtp(db: D1Database, record: SendsOtpRecord): Promise<void> {
  await db
    .prepare(
      'INSERT INTO sends_otp(send_id, email, code_hash, attempts, expires_at, created_at) VALUES(?, ?, ?, ?, ?, ?) ' +
      'ON CONFLICT(send_id, email) DO UPDATE SET code_hash=excluded.code_hash, attempts=excluded.attempts, expires_at=excluded.expires_at'
    )
    .bind(record.sendId, record.email.toLowerCase(), record.codeHash, record.attempts, record.expiresAt, record.createdAt)
    .run();
}

export async function deleteSendsOtp(db: D1Database, sendId: string, email: string): Promise<boolean> {
  const result = await db
    .prepare('DELETE FROM sends_otp WHERE send_id = ? AND email = ?')
    .bind(sendId, email.toLowerCase())
    .run();
  return (result.meta.changes ?? 0) > 0;
}

export async function deleteSendsOtpBySendId(db: D1Database, sendId: string): Promise<void> {
  await db.prepare('DELETE FROM sends_otp WHERE send_id = ?').bind(sendId).run();
}

export async function incrementSendsOtpAttempts(
  db: D1Database,
  sendId: string,
  email: string
): Promise<number> {
  await db
    .prepare('UPDATE sends_otp SET attempts = attempts + 1 WHERE send_id = ? AND email = ?')
    .bind(sendId, email.toLowerCase())
    .run();
  const row = await db
    .prepare('SELECT attempts FROM sends_otp WHERE send_id = ? AND email = ?')
    .bind(sendId, email.toLowerCase())
    .first<{ attempts: number }>();
  return Number(row?.attempts || 0);
}

export async function pruneExpiredSendsOtp(db: D1Database, now: number = Date.now()): Promise<void> {
  await db.prepare('DELETE FROM sends_otp WHERE expires_at < ?').bind(now).run();
}
