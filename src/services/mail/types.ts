export type MailTransportKind = 'smtp' | 'resend';

export type SmtpSecurity = 'off' | 'starttls' | 'force_tls';

export type SmtpAuthMechanism = 'plain' | 'login' | 'xoauth2';

export interface SmtpTransportConfig {
  host: string;
  port: number;
  security: SmtpSecurity;
  username: string | null;
  password: string | null;
  /** Explicit mechanisms requested by configuration. `null` means negotiate. */
  authMechanisms: SmtpAuthMechanism[] | null;
  timeoutMs: number;
  heloName: string;
  debug: boolean;
}

export interface ResendTransportConfig {
  apiKey: string;
  apiUrl: string;
  replyTo: string | null;
}

export interface MailConfig {
  transport: MailTransportKind;
  fromEmail: string;
  fromName: string;
  /** Absolute application URL used to build links in emails. May be null for request-scoped configuration. */
  appUrl: string | null;
  smtp: SmtpTransportConfig | null;
  resend: ResendTransportConfig | null;
}

export interface MailMessage {
  to: string;
  subject: string;
  html: string;
  text: string;
  /**
   * Optional stable idempotency key. Transports that support it (Resend) use this
   * to avoid duplicate deliveries when a send is retried.
   */
  idempotencyKey?: string;
  /** Optional analytics tag (Resend only). */
  tag?: string;
}

export class MailError extends Error {
  readonly code: string;
  readonly status?: number;
  readonly retryAfterSeconds?: number;

  constructor(
    message: string,
    options: { code?: string; status?: number; retryAfterSeconds?: number; cause?: unknown } = {}
  ) {
    super(message);
    this.name = 'MailError';
    this.code = options.code || 'mail_error';
    this.status = options.status;
    this.retryAfterSeconds = options.retryAfterSeconds;
    if (options.cause !== undefined) {
      // Keep the original error for server-side logging without changing the public message.
      (this as Error & { cause?: unknown }).cause = options.cause;
    }
  }
}

export interface MailStatus {
  configured: boolean;
  transport: MailTransportKind | null;
  fromEmail: string | null;
  fromName: string | null;
  appUrl: string | null;
  smtpHost: string | null;
  smtpPort: number | null;
  smtpSecurity: SmtpSecurity | null;
  smtpAuthConfigured: boolean;
  smtpAuthMechanisms: SmtpAuthMechanism[] | null;
  resendConfigured: boolean;
  resendReplyTo: string | null;
  email2faEnabled: boolean;
  signupsVerify: boolean;
  passwordHintsAllowed: boolean;
  showPasswordHint: boolean;
  warnings: string[];
  error: string | null;
}
