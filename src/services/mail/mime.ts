const MAX_SUBJECT_LENGTH = 512;
const BASE64_LINE_LENGTH = 76;
const SMTP_EMAIL_RE =
  /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/;

export interface ParsedMailbox {
  email: string;
  name: string | null;
}

function assertSingleLine(value: string, label: string): string {
  if (/[\r\n]/.test(value)) {
    throw new Error(`${label} must not contain line breaks`);
  }
  return value;
}

export function isValidEmailAddress(value: unknown): boolean {
  const email = String(value ?? '').trim();
  if (!email || email.length > 254) return false;
  if (/[\r\n]/.test(email)) return false;
  return SMTP_EMAIL_RE.test(email);
}

export function parseMailbox(value: unknown): ParsedMailbox | null {
  const raw = String(value ?? '').trim();
  if (!raw || /[\r\n]/.test(raw)) return null;

  const angleMatch = raw.match(/^(.*?)<([^<>]+)>$/);
  if (angleMatch) {
    const email = angleMatch[2].trim();
    if (!isValidEmailAddress(email)) return null;
    const name = angleMatch[1].trim().replace(/^"|"$/g, '').replace(/\\(["\\])/g, '$1');
    return { email, name: name || null };
  }

  return isValidEmailAddress(raw) ? { email: raw, name: null } : null;
}

export function encodeBase64Bytes(bytes: Uint8Array): string {
  let binary = '';
  const chunkSize = 0x2000;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + chunkSize));
  }
  return btoa(binary);
}

export function encodeBase64Utf8(value: string): string {
  return encodeBase64Bytes(new TextEncoder().encode(value));
}

function wrapBase64(value: string, width: number = BASE64_LINE_LENGTH): string {
  if (value.length <= width) return value;
  const lines: string[] = [];
  for (let offset = 0; offset < value.length; offset += width) {
    lines.push(value.slice(offset, offset + width));
  }
  return lines.join('\r\n');
}

function isPrintableAscii(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code > 0x7e) return false;
  }
  return true;
}

function encodeHeaderWord(value: string): string {
  const normalized = assertSingleLine(value, 'Header');
  return isPrintableAscii(normalized) ? normalized : `=?UTF-8?B?${encodeBase64Utf8(normalized)}?=`;
}

export function formatMailbox(email: string, name?: string | null): string {
  const normalizedEmail = String(email || '').trim();
  if (!isValidEmailAddress(normalizedEmail)) {
    throw new Error(`Invalid email address: ${normalizedEmail || '(empty)'}`);
  }

  const displayName = String(name ?? '').trim();
  if (!displayName) return `<${normalizedEmail}>`;

  const encodedName = encodeHeaderWord(displayName);
  if (!isPrintableAscii(displayName)) return `${encodedName} <${normalizedEmail}>`;

  const escaped = displayName.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
  return `"${escaped}" <${normalizedEmail}>`;
}

export function normalizeSubject(subject: string): string {
  const singleLine = assertSingleLine(String(subject || '').trim(), 'Subject');
  if (!singleLine) return 'NodeWarden';
  return singleLine.length > MAX_SUBJECT_LENGTH ? singleLine.slice(0, MAX_SUBJECT_LENGTH) : singleLine;
}

function buildBoundary(): string {
  const random = typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
    ? crypto.randomUUID()
    : `${Date.now().toString(36)}${Math.random().toString(36).slice(2)}`;
  return `nodewarden-${random}`;
}

export function buildMessageId(fromEmail: string): string {
  const domain = String(fromEmail || '').split('@').pop() || 'nodewarden.local';
  const random = typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
    ? crypto.randomUUID()
    : `${Date.now().toString(36)}${Math.random().toString(36).slice(2)}`;
  return `<${random}@${domain}>`;
}

export interface MimeMessageInput {
  fromEmail: string;
  fromName: string;
  to: string;
  subject: string;
  text: string;
  html: string;
  messageId?: string;
  date?: Date;
}

export function buildMimeMessage(input: MimeMessageInput): string {
  const boundary = buildBoundary();
  const subject = encodeHeaderWord(normalizeSubject(input.subject));
  const from = formatMailbox(input.fromEmail, input.fromName);
  const to = formatMailbox(input.to);
  const messageId = input.messageId || buildMessageId(input.fromEmail);
  const date = (input.date || new Date()).toUTCString();

  assertSingleLine(messageId, 'Message-ID');
  assertSingleLine(to, 'To');

  const textBody = wrapBase64(encodeBase64Utf8(input.text || ''));
  const htmlBody = wrapBase64(encodeBase64Utf8(input.html || ''));

  return [
    `From: ${from}`,
    `To: ${to}`,
    `Subject: ${subject}`,
    `Date: ${date}`,
    `Message-ID: ${messageId}`,
    'MIME-Version: 1.0',
    `Content-Type: multipart/alternative; boundary="${boundary}"`,
    '',
    `--${boundary}`,
    'Content-Type: text/plain; charset=UTF-8',
    'Content-Transfer-Encoding: base64',
    '',
    textBody,
    '',
    `--${boundary}`,
    'Content-Type: text/html; charset=UTF-8',
    'Content-Transfer-Encoding: base64',
    '',
    htmlBody,
    '',
    `--${boundary}--`,
    '',
  ].join('\r\n');
}

/** Dot-stuff a fully-built MIME message for SMTP DATA. */
export function dotStuffMessage(message: string): string {
  const normalized = message.replace(/\r\n/g, '\n').replace(/\n/g, '\r\n');
  const stuffed = normalized
    .split('\r\n')
    .map((line) => (line.startsWith('.') ? `.${line}` : line))
    .join('\r\n');
  return stuffed.endsWith('\r\n') ? stuffed : `${stuffed}\r\n`;
}
