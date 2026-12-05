import assert from 'node:assert/strict';
import test from 'node:test';

import { resolveMailConfig } from '../src/services/mail/config';
import { generateEmailCode, hashEmailCode, verifyEmailCodeHash } from '../src/services/mail/codes';
import { createEmailLinkToken, verifyEmailLinkToken } from '../src/services/mail/links';
import { buildMimeMessage, dotStuffMessage, formatMailbox, isValidEmailAddress } from '../src/services/mail/mime';
import { sendResendMail } from '../src/services/mail/resend';
import { sendSmtpMail, type SmtpSocketLike } from '../src/services/mail/smtp';
import { deviceTypeLabel } from '../src/utils/device';
import { newDeviceLoggedInTemplate, welcomeTemplate } from '../src/services/mail/templates';
import type { Env } from '../src/types';

const baseEnv = (overrides: Record<string, string> = {}): Env => ({
  DB: {} as D1Database,
  NOTIFICATIONS_HUB: {} as DurableObjectNamespace,
  BACKUP_TRANSFER_RUNNER: {} as DurableObjectNamespace,
  JWT_SECRET: '0123456789abcdef0123456789abcdef',
  ...overrides,
});

test('MIME builder emits multipart alternative with encoded headers', () => {
  const message = buildMimeMessage({
    fromEmail: 'noreply@example.com',
    fromName: 'NodeWarden',
    to: 'user@example.com',
    subject: 'Welcome to NodeWarden — ünïcode',
    text: 'Hello world',
    html: '<p>Hello world</p>',
    date: new Date('2026-12-04T12:00:00Z'),
  });

  assert.match(message, /^From: "NodeWarden" <noreply@example\.com>\r\n/m);
  assert.match(message, /^To: <user@example\.com>\r\n/m);
  assert.match(message, /^Subject: =\?UTF-8\?B\?/m);
  assert.match(message, /Content-Type: multipart\/alternative; boundary="/);
  assert.match(message, /Content-Type: text\/plain; charset=UTF-8/);
  assert.match(message, /Content-Type: text\/html; charset=UTF-8/);
  assert.ok(message.endsWith('--\r\n'));
});

test('MIME builder rejects header injection and invalid mailboxes', () => {
  assert.throws(() => buildMimeMessage({
    fromEmail: 'noreply@example.com',
    fromName: 'NodeWarden',
    to: 'user@example.com',
    subject: 'Hello\r\nBcc: victim@example.com',
    text: 'x',
    html: 'x',
  }));
  assert.equal(isValidEmailAddress('user@example.com'), true);
  assert.equal(isValidEmailAddress('not-an-email'), false);
  assert.throws(() => formatMailbox('not-an-email'));
});

test('dot stuffing only prefixes leading dots', () => {
  const stuffed = dotStuffMessage('Header: value\r\n\r\n.line\r\n..two\r\n');
  assert.equal(stuffed, 'Header: value\r\n\r\n..line\r\n...two\r\n');
});

test('device type labels follow the Bitwarden enum', () => {
  assert.equal(deviceTypeLabel(2), 'Chrome Extension');
  assert.equal(deviceTypeLabel(13), 'Internet Explorer');
  assert.equal(deviceTypeLabel(14), 'Unknown Browser');
  assert.equal(deviceTypeLabel(17), 'Safari');
  assert.equal(deviceTypeLabel(18), 'Vivaldi');
  assert.equal(deviceTypeLabel(22), 'Server');
  assert.equal(deviceTypeLabel(23), 'Windows CLI');
  assert.equal(deviceTypeLabel(26), 'DuckDuckGo');
  assert.equal(deviceTypeLabel(27), 'DuckDuckGo Extension');
  assert.equal(deviceTypeLabel(null), 'Unknown Browser');
  assert.equal(deviceTypeLabel(undefined), 'Unknown Browser');
  assert.equal(deviceTypeLabel(999), 'Unknown Browser');
  // Handlers can override the fallback (auth requests show a numeric label).
  assert.equal(deviceTypeLabel(999, 'Device 999'), 'Device 999');
  assert.equal(deviceTypeLabel(27, 'Device 27'), 'DuckDuckGo Extension');
});

test('security alerts never tell the recipient to ignore the message', () => {
  const content = newDeviceLoggedInTemplate(
    { appUrl: 'https://vault.example.com' },
    {
      ip: '203.0.113.7',
      datetime: 'Saturday, December 5, 2026 at 6:02:47 PM UTC',
      deviceName: 'Chrome on Linux',
      deviceType: deviceTypeLabel(14),
    }
  );

  assert.equal(content.subject, 'New Device Logged In From Chrome on Linux');
  assert.match(content.html, /<strong>Device Type:<\/strong> Unknown Browser/);
  assert.doesNotMatch(content.html, /safely ignore/i);
  assert.doesNotMatch(content.text, /safely ignore/i);
  assert.match(content.html, /deauthorize all devices/i);
  assert.match(content.html, /This email was sent by NodeWarden\./);
});

test('low-risk emails keep their own ignore guidance', () => {
  const content = welcomeTemplate({ appUrl: 'https://vault.example.com' });
  assert.match(content.html, /you can safely ignore this email/i);
});

test('mail config auto-selects Resend and validates sender', () => {
  const resend = resolveMailConfig(baseEnv({
    RESEND_API_KEY: 're_test',
    RESEND_FROM: 'NodeWarden <noreply@example.com>',
    APP_URL: 'https://vault.example.com/',
  }));
  assert.equal(resend.error, null);
  assert.equal(resend.config?.transport, 'resend');
  assert.equal(resend.config?.fromEmail, 'noreply@example.com');
  assert.equal(resend.config?.appUrl, 'https://vault.example.com');
  assert.equal(resend.config?.resend?.apiUrl, 'https://api.resend.com');

  const invalid = resolveMailConfig(baseEnv({ RESEND_API_KEY: 're_test', RESEND_FROM: 'nope' }));
  assert.equal(invalid.config, null);
  assert.match(invalid.error || '', /valid email/i);
});

test('SMTP config defaults to STARTTLS and rejects port 25', () => {
  const config = resolveMailConfig(baseEnv({
    SMTP_HOST: 'smtp.example.com',
    SMTP_FROM: 'noreply@example.com',
  }));
  assert.equal(config.error, null);
  assert.equal(config.config?.transport, 'smtp');
  assert.equal(config.config?.smtp?.port, 587);
  assert.equal(config.config?.smtp?.security, 'starttls');

  const blocked = resolveMailConfig(baseEnv({
    SMTP_HOST: 'smtp.example.com',
    SMTP_FROM: 'noreply@example.com',
    SMTP_PORT: '25',
  }));
  assert.equal(blocked.config, null);
  assert.match(blocked.error || '', /port 25/i);

  const partialAuth = resolveMailConfig(baseEnv({
    SMTP_HOST: 'smtp.example.com',
    SMTP_FROM: 'noreply@example.com',
    SMTP_USERNAME: 'user',
  }));
  assert.equal(partialAuth.config, null);
  assert.match(partialAuth.error || '', /together/i);
});

test('email codes are numeric, bound to their scope, and verify in constant time', async () => {
  const code = generateEmailCode(6);
  assert.match(code, /^\d{6}$/);

  const secret = 'test-secret';
  const hash = await hashEmailCode(secret, { scope: 'login', id: 'user-1', code });
  assert.equal(await verifyEmailCodeHash(secret, { scope: 'login', id: 'user-1', code }, hash), true);
  assert.equal(await verifyEmailCodeHash(secret, { scope: 'setup', id: 'user-1', code }, hash), false);
  assert.equal(await verifyEmailCodeHash(secret, { scope: 'login', id: 'user-2', code }, hash), false);
  assert.equal(await verifyEmailCodeHash(secret, { scope: 'login', id: 'user-1', code: '000000' }, hash), code === '000000');
});

test('email link tokens are signed and purpose-bound', async () => {
  const env = baseEnv();
  const token = await createEmailLinkToken(env, {
    purpose: 'verify-email',
    userId: 'user-1',
    email: 'user@example.com',
  });
  const claims = await verifyEmailLinkToken(env, token, 'verify-email');
  assert.equal(claims?.sub, 'user-1');
  assert.equal(claims?.email, 'user@example.com');
  assert.equal(await verifyEmailLinkToken(env, token, 'delete-account'), null);
  assert.equal(await verifyEmailLinkToken(env, `${token.slice(0, -2)}xx`, 'verify-email'), null);
});

interface MockServerState {
  commands: string[];
  data: string;
  channel: MockChannel | null;
  quit: boolean;
}

class MockChannel {
  readonly readable: ReadableStream<Uint8Array>;
  readonly writable: WritableStream<Uint8Array>;
  private controller!: ReadableStreamDefaultController<Uint8Array>;
  private decoder = new TextDecoder();
  private lineBuffer = '';
  private inData = false;
  private dataBuffer = '';
  private readonly encoder = new TextEncoder();

  constructor(private readonly state: MockServerState, private readonly sendGreeting: boolean = true) {
    this.readable = new ReadableStream<Uint8Array>({
      start: (controller) => {
        this.controller = controller;
        state.channel = this;
        if (this.sendGreeting) this.push('220 mock ESMTP ready\r\n');
      },
    });
    this.writable = new WritableStream<Uint8Array>({
      write: (chunk) => this.onWrite(chunk),
    });
  }

  push(text: string): void {
    this.controller.enqueue(this.encoder.encode(text));
  }

  private onWrite(chunk: Uint8Array): void {
    const text = this.decoder.decode(chunk, { stream: true });
    if (this.inData) {
      this.dataBuffer += text;
      const end = this.dataBuffer.indexOf('\r\n.\r\n');
      if (end >= 0) {
        this.state.data = this.dataBuffer.slice(0, end);
        this.inData = false;
        this.dataBuffer = '';
        this.push('250 2.0.0 queued\r\n');
      }
      return;
    }

    this.lineBuffer += text;
    while (true) {
      const newline = this.lineBuffer.indexOf('\r\n');
      if (newline < 0) break;
      const line = this.lineBuffer.slice(0, newline);
      this.lineBuffer = this.lineBuffer.slice(newline + 2);
      this.handleLine(line);
    }
  }

  private handleLine(line: string): void {
    this.state.commands.push(line);

    if (line.startsWith('EHLO ')) {
      this.push('250-mock\r\n250-STARTTLS\r\n250-AUTH PLAIN LOGIN\r\n250 SIZE 1000000\r\n');
      return;
    }
    if (line === 'STARTTLS') {
      this.push('220 2.0.0 ready for TLS\r\n');
      return;
    }
    if (line.startsWith('AUTH PLAIN ')) {
      this.push('235 2.7.0 authenticated\r\n');
      return;
    }
    if (line.startsWith('MAIL FROM:') || line.startsWith('RCPT TO:')) {
      this.push('250 2.1.0 OK\r\n');
      return;
    }
    if (line === 'DATA') {
      this.inData = true;
      this.dataBuffer = '';
      this.push('354 end with .\r\n');
      return;
    }
    if (line === 'QUIT') {
      this.state.quit = true;
      this.push('221 2.0.0 bye\r\n');
      return;
    }
    this.push('250 OK\r\n');
  }
}

function createMockSocket(state: MockServerState, sendGreeting: boolean = true): SmtpSocketLike {
  const channel = new MockChannel(state, sendGreeting);
  const socket: SmtpSocketLike = {
    readable: channel.readable,
    writable: channel.writable,
    opened: Promise.resolve({}),
    close: async () => undefined,
    startTls: () => {
      // Simulate an upgraded TLS transport: a fresh stream pair on the same
      // scripted server. All commands are still observable through state.commands.
      return createMockSocket(state, false);
    },
  };
  return socket;
}

test('SMTP client performs EHLO, STARTTLS, AUTH, MAIL, RCPT, DATA and QUIT', async () => {
  const state: MockServerState = { commands: [], data: '', channel: null, quit: false };
  const config = resolveMailConfig(baseEnv({
    SMTP_HOST: 'smtp.example.com',
    SMTP_FROM: 'NodeWarden <noreply@example.com>',
    SMTP_USERNAME: 'smtp-user',
    SMTP_PASSWORD: 'smtp-pass',
    SMTP_SECURITY: 'starttls',
    SMTP_TIMEOUT: '5',
  })).config;
  assert.ok(config);

  await sendSmtpMail(config!, {
    to: 'user@example.com',
    subject: 'Hello',
    text: 'Plain body',
    html: '<p>HTML body</p>',
  }, {
    connect: () => createMockSocket(state),
  });

  assert.ok(state.commands.some((line) => line.startsWith('EHLO ')));
  assert.equal(state.commands.filter((line) => line === 'STARTTLS').length, 1);
  assert.ok(state.commands.some((line) => line.startsWith('AUTH PLAIN ')));
  assert.ok(state.commands.some((line) => line === 'MAIL FROM:<noreply@example.com>'));
  assert.ok(state.commands.some((line) => line === 'RCPT TO:<user@example.com>'));
  assert.ok(state.commands.includes('DATA'));
  assert.ok(state.commands.includes('QUIT'));
  assert.equal(state.quit, true);
  assert.match(state.data, /Subject: Hello/);
  assert.match(state.data, /multipart\/alternative/);
});

test('Resend transport sends the expected payload and reports API errors', async () => {
  const config = resolveMailConfig(baseEnv({
    RESEND_API_KEY: 're_test',
    RESEND_FROM: 'noreply@example.com',
    RESEND_REPLY_TO: 'support@example.com',
  })).config;
  assert.ok(config);

  let captured: { url: string; init: RequestInit } | null = null;
  const fetchImpl = (async (url: string | URL | Request, init?: RequestInit) => {
    captured = { url: String(url), init: init || {} };
    return new Response(JSON.stringify({ id: 'email-123' }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;

  const id = await sendResendMail(config!, {
    to: 'user@example.com',
    subject: 'Hello',
    text: 'Plain body',
    html: '<p>HTML body</p>',
    idempotencyKey: 'welcome/user-1',
  }, fetchImpl);

  assert.equal(id, 'email-123');
  assert.ok(captured);
  const request = captured as { url: string; init: RequestInit };
  assert.equal(request.url, 'https://api.resend.com/emails');
  const headers = request.init.headers as Record<string, string>;
  assert.equal(headers.Authorization, 'Bearer re_test');
  assert.equal(headers['Idempotency-Key'], 'welcome/user-1');
  const body = JSON.parse(String(request.init.body));
  assert.deepEqual(body.to, ['user@example.com']);
  assert.equal(body.from, '"NodeWarden" <noreply@example.com>');
  assert.equal(body.reply_to, 'support@example.com');
  assert.equal(body.subject, 'Hello');
  assert.equal(body.text, 'Plain body');
  assert.equal(body.html, '<p>HTML body</p>');

  const failingFetch = (async () => new Response(JSON.stringify({ name: 'validation_error', message: 'from domain is not verified' }), {
    status: 403,
    headers: { 'Content-Type': 'application/json' },
  })) as typeof fetch;

  await assert.rejects(
    () => sendResendMail(config!, { to: 'user@example.com', subject: 'x', text: 'x', html: 'x' }, failingFetch),
    /Verify the sender domain/i
  );
});
