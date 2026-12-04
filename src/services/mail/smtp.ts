import { buildMimeMessage, dotStuffMessage, encodeBase64Utf8, isValidEmailAddress } from './mime';
import { MailError, type MailConfig, type MailMessage } from './types';

type SecureTransport = 'off' | 'on' | 'starttls';

export interface SmtpSocketLike {
  readable: ReadableStream<Uint8Array>;
  writable: WritableStream<Uint8Array>;
  opened?: Promise<unknown>;
  closed?: Promise<void>;
  close(): Promise<void>;
  startTls?: () => SmtpSocketLike;
}

export type SmtpConnect = (
  address: { hostname: string; port: number },
  options: { secureTransport: SecureTransport }
) => SmtpSocketLike | Promise<SmtpSocketLike>;

const MAX_LINE_BYTES = 16 * 1024;
const MAX_RESPONSE_LINES = 80;

async function defaultSmtpConnect(
  address: { hostname: string; port: number },
  options: { secureTransport: SecureTransport }
): Promise<SmtpSocketLike> {
  // Imported lazily so unit tests can inject a transport without loading the
  // Workers-only module.
  const { connect } = await import('cloudflare:sockets');
  return connect(address, { ...options, allowHalfOpen: false }) as unknown as SmtpSocketLike;
}

function withTimeout<T>(promise: Promise<T>, timeoutMs: number, message: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new MailError(message, { code: 'smtp_timeout' }));
    }, timeoutMs);
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (error) => {
        clearTimeout(timer);
        reject(error);
      }
    );
  });
}

interface SmtpResponse {
  code: number;
  lines: string[];
  text: string;
}

class LineReader {
  private readonly reader: ReadableStreamDefaultReader<Uint8Array>;
  private readonly decoder = new TextDecoder();
  private buffer = '';

  constructor(stream: ReadableStream<Uint8Array>) {
    this.reader = stream.getReader();
  }

  releaseLock(): void {
    try {
      this.reader.releaseLock();
    } catch {
      // A pending read keeps the lock; the socket is being replaced anyway.
    }
  }

  async readLine(timeoutMs: number): Promise<string> {
    while (true) {
      const newline = this.buffer.indexOf('\n');
      if (newline >= 0) {
        const raw = this.buffer.slice(0, newline + 1);
        this.buffer = this.buffer.slice(newline + 1);
        const line = raw.replace(/\r?\n$/, '');
        if (line.length > MAX_LINE_BYTES) {
          throw new MailError('SMTP server sent an oversized response line.', { code: 'smtp_protocol_error' });
        }
        return line;
      }

      const result = await withTimeout(
        this.reader.read(),
        timeoutMs,
        'Timed out waiting for the SMTP server to respond.'
      );
      if (result.done) {
        throw new MailError('SMTP connection closed unexpectedly.', { code: 'smtp_connection_closed' });
      }
      this.buffer += this.decoder.decode(result.value, { stream: true });
      if (this.buffer.length > MAX_LINE_BYTES * MAX_RESPONSE_LINES) {
        throw new MailError('SMTP response exceeded the maximum buffered size.', { code: 'smtp_protocol_error' });
      }
    }
  }
}

class SmtpSession {
  private socket: SmtpSocketLike;
  private reader: LineReader;
  private writer: WritableStreamDefaultWriter<Uint8Array>;
  private readonly encoder = new TextEncoder();
  private capabilities = {
    auth: new Set<string>(),
    starttls: false,
    size: null as number | null,
  };

  constructor(
    socket: SmtpSocketLike,
    private readonly config: NonNullable<MailConfig['smtp']>
  ) {
    this.socket = socket;
    this.reader = new LineReader(socket.readable);
    this.writer = socket.writable.getWriter();
  }

  private debug(direction: 'C' | 'S', line: string): void {
    if (this.config.debug) console.log(`SMTP ${direction}: ${line}`);
  }

  private async writeLine(line: string, options: { sensitive?: boolean } = {}): Promise<void> {
    if (/[\r\n]/.test(line)) {
      throw new MailError('Refusing to send an SMTP command containing line breaks.', { code: 'smtp_protocol_error' });
    }
    this.debug('C', options.sensitive ? '<redacted>' : line);
    await withTimeout(
      this.writer.write(this.encoder.encode(`${line}\r\n`)),
      this.config.timeoutMs,
      'Timed out writing to the SMTP server.'
    );
  }

  private async writeRaw(data: string): Promise<void> {
    await withTimeout(
      this.writer.write(this.encoder.encode(data)),
      this.config.timeoutMs,
      'Timed out writing message data to the SMTP server.'
    );
  }

  private async readResponse(): Promise<SmtpResponse> {
    const lines: string[] = [];
    let code = 0;

    for (let index = 0; index < MAX_RESPONSE_LINES; index += 1) {
      const line = await this.reader.readLine(this.config.timeoutMs);
      this.debug('S', line);
      lines.push(line);

      const match = line.match(/^(\d{3})([ -])(.*)$/);
      if (!match) {
        throw new MailError(`SMTP server sent an invalid response: ${line}`, {
          code: 'smtp_protocol_error',
        });
      }

      const lineCode = Number(match[1]);
      if (!code) code = lineCode;
      if (lineCode !== code) {
        throw new MailError('SMTP server sent a mismatched multiline response.', {
          code: 'smtp_protocol_error',
        });
      }
      if (match[2] === ' ') {
        return { code, lines, text: match[3] || '' };
      }
    }

    throw new MailError('SMTP server response contained too many lines.', { code: 'smtp_protocol_error' });
  }

  private responseError(response: SmtpResponse): MailError {
    const serverText = response.lines.join(' | ');
    const base = `SMTP server rejected the command with ${response.code}: ${serverText}`;
    if (response.code === 535) {
      return new MailError(`${base} - authentication credentials were rejected.`, {
        code: 'smtp_auth_failed',
      });
    }
    return new MailError(base, {
      code: response.code >= 500 ? 'smtp_permanent_error' : 'smtp_transient_error',
    });
  }

  private async command(line: string, expectedCodes: number[], options: { sensitive?: boolean } = {}): Promise<SmtpResponse> {
    await this.writeLine(line, options);
    const response = await this.readResponse();
    if (!expectedCodes.includes(response.code)) {
      throw this.responseError(response);
    }
    return response;
  }

  private parseEhlo(response: SmtpResponse): void {
    this.capabilities = { auth: new Set<string>(), starttls: false, size: null };

    for (const line of response.lines.slice(1)) {
      const text = line.slice(4).trim();
      if (!text) continue;
      const upper = text.toUpperCase();

      if (upper === 'STARTTLS') {
        this.capabilities.starttls = true;
        continue;
      }

      if (upper.startsWith('AUTH ') || upper.startsWith('AUTH=')) {
        const mechanisms = upper.replace(/^AUTH[ =]/, '').split(/\s+/).filter(Boolean);
        for (const mechanism of mechanisms) this.capabilities.auth.add(mechanism.toLowerCase());
        continue;
      }

      if (upper.startsWith('SIZE ')) {
        const size = Number.parseInt(text.slice(5), 10);
        if (Number.isFinite(size) && size > 0) this.capabilities.size = size;
      }
    }
  }

  private async ehlo(): Promise<void> {
    try {
      const response = await this.command(`EHLO ${this.config.heloName}`, [250]);
      this.parseEhlo(response);
    } catch (error) {
      // Some small servers only implement HELO.
      if (error instanceof MailError && error.code === 'smtp_permanent_error') {
        await this.command(`HELO ${this.config.heloName}`, [250]);
        this.capabilities = { auth: new Set<string>(), starttls: false, size: null };
        return;
      }
      throw error;
    }
  }

  private async upgradeToTls(): Promise<void> {
    if (!this.socket.startTls) {
      throw new MailError('The SMTP socket does not support STARTTLS.', { code: 'smtp_tls_unavailable' });
    }

    // The original readable/writable streams are locked by our reader/writer.
    // Release those locks before replacing the socket; otherwise the runtime
    // can stall waiting for the old stream locks during the TLS upgrade.
    this.reader.releaseLock();
    try {
      this.writer.releaseLock();
    } catch {
      // Ignore a pending write; startTls() closes the old socket anyway.
    }

    this.debug('C', '<starttls upgrade>');
    this.socket = this.socket.startTls();
    if (this.socket.opened) {
      await withTimeout(this.socket.opened, this.config.timeoutMs, 'Timed out negotiating SMTP TLS.');
    }
    this.reader = new LineReader(this.socket.readable);
    this.writer = this.socket.writable.getWriter();
    this.debug('S', '<tls established>');
  }

  private selectAuthMechanism(): 'plain' | 'login' | 'xoauth2' {
    const requested = this.config.authMechanisms;
    const available = this.capabilities.auth;

    if (requested && requested.length) {
      if (available.size > 0) {
        const match = requested.find((mechanism) => available.has(mechanism));
        if (!match) {
          throw new MailError(
            `SMTP server does not support the configured auth mechanism(s) (${requested.join(', ')}). ` +
              `Server advertises: ${Array.from(available).join(', ') || 'none'}.`,
            { code: 'smtp_auth_unsupported' }
          );
        }
        return match;
      }
      return requested[0];
    }

    if (available.has('plain')) return 'plain';
    if (available.has('login')) return 'login';
    if (available.has('xoauth2')) return 'xoauth2';
    return 'plain';
  }

  private async authenticate(): Promise<void> {
    const username = this.config.username;
    const password = this.config.password;
    if (!username || password == null) return;

    const mechanism = this.selectAuthMechanism();

    if (mechanism === 'plain') {
      const payload = encodeBase64Utf8(`\u0000${username}\u0000${password}`);
      const response = await this.command(`AUTH PLAIN ${payload}`, [235, 334], { sensitive: true });
      if (response.code === 334) {
        await this.command(payload, [235], { sensitive: true });
      }
      return;
    }

    if (mechanism === 'login') {
      const loginResponse = await this.command('AUTH LOGIN', [334, 235]);
      if (loginResponse.code === 235) return;
      await this.command(encodeBase64Utf8(username), [334]);
      await this.command(encodeBase64Utf8(password), [235], { sensitive: true });
      return;
    }

    const payload = encodeBase64Utf8(`user=${username}\u0001auth=Bearer ${password}\u0001\u0001`);
    try {
      await this.command(`AUTH XOAUTH2 ${payload}`, [235], { sensitive: true });
    } catch (error) {
      // XOAUTH2 error responses are base64 JSON and require an empty client
      // response to complete the failed exchange before the connection can close.
      try {
        await this.writeLine('');
      } catch {
        // Ignore: the original authentication error is more useful.
      }
      throw error;
    }
  }

  async send(fromEmail: string, recipient: string, message: string): Promise<void> {
    const greeting = await this.readResponse();
    if (greeting.code !== 220) throw this.responseError(greeting);

    await this.ehlo();

    if (this.config.security === 'starttls') {
      if (!this.capabilities.starttls) {
        throw new MailError(
          'The SMTP server did not advertise STARTTLS. Use SMTP_SECURITY=force_tls (port 465) or a server that supports STARTTLS.',
          { code: 'smtp_tls_unavailable' }
        );
      }
      await this.command('STARTTLS', [220]);
      await this.upgradeToTls();
      await this.ehlo();
    }

    await this.authenticate();

    await this.command(`MAIL FROM:<${fromEmail}>`, [250]);
    await this.command(`RCPT TO:<${recipient}>`, [250, 251]);
    await this.command('DATA', [354]);
    await this.writeRaw(`${dotStuffMessage(message)}.\r\n`);

    const dataResponse = await this.readResponse();
    if (dataResponse.code !== 250) throw this.responseError(dataResponse);

    try {
      await this.command('QUIT', [221]);
    } catch {
      // The message was accepted; a failed QUIT must not fail the send.
    }
  }

  async close(): Promise<void> {
    try {
      await withTimeout(this.socket.close(), 2_000, 'Timed out closing the SMTP socket.');
    } catch {
      // Best-effort close; never keep a request alive for a broken socket.
    }
  }
}

export interface SendSmtpOptions {
  connect?: SmtpConnect;
}

export async function sendSmtpMail(
  config: MailConfig,
  message: MailMessage,
  options: SendSmtpOptions = {}
): Promise<void> {
  if (!config.smtp) {
    throw new MailError('SMTP transport is not configured.', { code: 'mail_not_configured' });
  }
  if (!isValidEmailAddress(message.to)) {
    throw new MailError(`Invalid recipient email address: ${message.to}`, { code: 'invalid_recipient' });
  }

  const secureTransport: SecureTransport =
    config.smtp.security === 'force_tls' ? 'on' : config.smtp.security === 'starttls' ? 'starttls' : 'off';

  const mime = buildMimeMessage({
    fromEmail: config.fromEmail,
    fromName: config.fromName,
    to: message.to,
    subject: message.subject,
    text: message.text,
    html: message.html,
  });

  const connector = options.connect || defaultSmtpConnect;
  let socket: SmtpSocketLike | null = null;
  let session: SmtpSession | null = null;

  try {
    socket = await withTimeout(
      Promise.resolve(connector({ hostname: config.smtp.host, port: config.smtp.port }, { secureTransport })),
      config.smtp.timeoutMs,
      'Timed out connecting to the SMTP server.'
    );

    if (socket.opened) {
      await withTimeout(socket.opened, config.smtp.timeoutMs, 'Timed out opening the SMTP connection.');
    }

    session = new SmtpSession(socket, config.smtp);
    const overallTimeoutMs = Math.min(20_000, Math.max(5_000, config.smtp.timeoutMs));
    await withTimeout(
      session.send(config.fromEmail, message.to, mime),
      overallTimeoutMs,
      'SMTP send exceeded the overall timeout.'
    );
  } catch (error) {
    if (error instanceof MailError) throw error;
    const detail = error instanceof Error ? error.message : String(error);
    console.error('SMTP send failed:', detail);
    throw new MailError(`SMTP send failed: ${detail}`, { code: 'smtp_send_failed', cause: error });
  } finally {
    if (session) await session.close();
    else if (socket) {
      try {
        await socket.close();
      } catch {
        // Best-effort close.
      }
    }
  }
}
