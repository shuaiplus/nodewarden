import { formatMailbox, isValidEmailAddress } from './mime';
import { MailError, type MailConfig, type MailMessage } from './types';

const RESEND_TIMEOUT_MS = 15_000;
const RESEND_MAX_ATTEMPTS = 3;

interface ResendErrorBody {
  name?: unknown;
  message?: unknown;
  statusCode?: unknown;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function retryAfterMs(response: Response): number {
  const raw = String(response.headers.get('Retry-After') || '').trim();
  if (!raw) return 1000;
  const seconds = Number.parseFloat(raw);
  if (Number.isFinite(seconds) && seconds > 0) return Math.min(seconds * 1000, 5000);
  return 1000;
}

function buildIdempotencyKey(message: MailMessage): string {
  if (message.idempotencyKey) return message.idempotencyKey.slice(0, 256);
  const random = typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
    ? crypto.randomUUID()
    : `${Date.now().toString(36)}${Math.random().toString(36).slice(2)}`;
  return `nodewarden/${random}`;
}

function describeResendError(status: number, body: ResendErrorBody | null): string {
  const name = String(body?.name || '').trim();
  const detail = String(body?.message || '').trim();
  const suffix = detail || name || 'unknown error';

  if (status === 401) return `Resend rejected the API key (401). Check RESEND_API_KEY. (${suffix})`;
  if (status === 403) {
    return `Resend rejected the request (403). Verify the sender domain is verified in Resend. (${suffix})`;
  }
  if (status === 422) return `Resend rejected the message payload (422). (${suffix})`;
  if (status === 429) return `Resend rate limit exceeded (429). (${suffix})`;
  return `Resend request failed with HTTP ${status}: ${suffix}`;
}

export async function sendResendMail(
  config: MailConfig,
  message: MailMessage,
  fetchImpl: typeof fetch = fetch
): Promise<string> {
  if (!config.resend) {
    throw new MailError('Resend transport is not configured.', { code: 'mail_not_configured' });
  }
  if (!isValidEmailAddress(message.to)) {
    throw new MailError(`Invalid recipient email address: ${message.to}`, { code: 'invalid_recipient' });
  }

  const payload: Record<string, unknown> = {
    from: formatMailbox(config.fromEmail, config.fromName),
    to: [message.to],
    subject: message.subject,
    html: message.html,
    text: message.text,
  };
  if (config.resend.replyTo) payload.reply_to = config.resend.replyTo;
  if (message.tag) payload.tags = [{ name: 'type', value: message.tag.slice(0, 256) }];

  const idempotencyKey = buildIdempotencyKey(message);
  let lastError: MailError | null = null;

  for (let attempt = 1; attempt <= RESEND_MAX_ATTEMPTS; attempt += 1) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), RESEND_TIMEOUT_MS);

    try {
      const response = await fetchImpl(`${config.resend.apiUrl}/emails`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${config.resend.apiKey}`,
          'Content-Type': 'application/json',
          'Idempotency-Key': idempotencyKey,
        },
        body: JSON.stringify(payload),
        signal: controller.signal,
      });

      const raw = await response.text();
      let body: unknown = null;
      try {
        body = raw ? JSON.parse(raw) : null;
      } catch {
        body = null;
      }

      if (response.ok) {
        const id = body && typeof body === 'object' && typeof (body as { id?: unknown }).id === 'string'
          ? (body as { id: string }).id
          : '';
        return id;
      }

      const errorBody = body && typeof body === 'object' ? (body as ResendErrorBody) : null;
      const mailError = new MailError(describeResendError(response.status, errorBody), {
        code: `resend_http_${response.status}`,
        status: response.status,
        retryAfterSeconds: response.status === 429 ? Math.ceil(retryAfterMs(response) / 1000) : undefined,
      });
      lastError = mailError;

      const retryable = response.status === 429 || response.status === 500 || response.status === 502
        || response.status === 503 || response.status === 504;
      if (!retryable || attempt === RESEND_MAX_ATTEMPTS) throw mailError;

      await sleep(retryAfterMs(response) * attempt);
    } catch (error) {
      if (error instanceof MailError) throw error;

      const aborted = error instanceof Error && (error.name === 'AbortError' || /aborted/i.test(error.message));
      const mailError = new MailError(
        aborted
          ? 'Resend request timed out.'
          : `Resend network request failed: ${error instanceof Error ? error.message : String(error)}`,
        { code: aborted ? 'resend_timeout' : 'resend_network_error', cause: error }
      );
      lastError = mailError;
      if (attempt === RESEND_MAX_ATTEMPTS) throw mailError;
      await sleep(500 * attempt);
    } finally {
      clearTimeout(timer);
    }
  }

  throw lastError || new MailError('Resend send failed.', { code: 'resend_send_failed' });
}
