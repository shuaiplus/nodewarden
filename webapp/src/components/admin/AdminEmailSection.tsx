import { useEffect, useState } from 'preact/hooks';
import { Mail, RefreshCw, Send } from 'lucide-preact';
import { getAdminEmailStatus, sendAdminEmailPreviews, sendAdminTestEmail, type AdminEmailStatus } from '@/lib/api/admin';
import type { AuthedFetch } from '@/lib/api/shared';
import { t } from '@/lib/i18n';

interface AdminEmailSectionProps {
  authedFetch: AuthedFetch;
  onNotify: (type: 'success' | 'error' | 'warning', text: string) => void;
}

function statusValue(value: string | number | null | undefined): string {
  return value === null || value === undefined || value === '' ? '—' : String(value);
}

export default function AdminEmailSection(props: AdminEmailSectionProps) {
  const [status, setStatus] = useState<AdminEmailStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [to, setTo] = useState('');
  const [sending, setSending] = useState(false);
  const [sendingAll, setSendingAll] = useState(false);

  async function load(): Promise<void> {
    setLoading(true);
    setError('');
    try {
      setStatus(await getAdminEmailStatus(props.authedFetch));
    } catch (e) {
      setError(e instanceof Error ? e.message : t('txt_email_settings_load_failed'));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, [props.authedFetch]);

  async function sendTest(): Promise<void> {
    const recipient = to.trim();
    if (!recipient) return;
    setSending(true);
    try {
      const result = await sendAdminTestEmail(props.authedFetch, recipient);
      if (!result.ok) {
        props.onNotify('error', result.error || t('txt_email_test_failed'));
        return;
      }
      props.onNotify('success', t('txt_email_test_sent'));
    } finally {
      setSending(false);
    }
  }

  async function sendAll(): Promise<void> {
    const recipient = to.trim();
    if (!recipient) return;
    setSendingAll(true);
    try {
      const result = await sendAdminEmailPreviews(props.authedFetch, recipient);
      if (result.ok) {
        props.onNotify('success', t('txt_email_all_sent', { count: result.sent }));
      } else {
        props.onNotify('warning', t('txt_email_all_partial', { sent: result.sent, failed: result.failed }));
      }
    } catch (e) {
      props.onNotify('error', e instanceof Error ? e.message : t('txt_email_test_failed'));
    } finally {
      setSendingAll(false);
    }
  }

  return (
    <section className="card">
      <div className="section-head">
        <h3><Mail size={16} className="inline-icon" /> {t('txt_email_settings')}</h3>
        <button type="button" className="btn btn-secondary small" disabled={loading} onClick={() => void load()}>
          <RefreshCw size={14} className="btn-icon" /> {t('txt_refresh')}
        </button>
      </div>

      {loading && !status ? (
        <p className="muted">{t('txt_loading')}</p>
      ) : (
        <>
          {!!error && <p className="local-error">{error}</p>}
          {!!status?.error && <p className="local-error">{status.error}</p>}
          {!!status?.warnings?.length && (
            <div className="local-warning">
              {status.warnings.map((warning) => <div key={warning}>{warning}</div>)}
            </div>
          )}

          <div className="kv-grid">
            <div className="kv-line"><span>{t('txt_email_status')}</span><strong>{status?.configured ? t('txt_email_configured') : t('txt_email_not_configured')}</strong></div>
            <div className="kv-line"><span>{t('txt_email_transport')}</span><strong>{statusValue(status?.transport === 'smtp' ? 'SMTP' : status?.transport === 'resend' ? 'Resend' : null)}</strong></div>
            <div className="kv-line"><span>{t('txt_email_from')}</span><strong>{statusValue(status?.fromEmail)}</strong></div>
            {status?.transport === 'smtp' && (
              <>
                <div className="kv-line"><span>{t('txt_email_smtp_host')}</span><strong>{statusValue(status?.smtpHost)}:{statusValue(status?.smtpPort)}</strong></div>
                <div className="kv-line"><span>{t('txt_email_smtp_security')}</span><strong>{statusValue(status?.smtpSecurity)}</strong></div>
                <div className="kv-line"><span>{t('txt_email_smtp_auth')}</span><strong>{status?.smtpAuthConfigured ? t('txt_enabled') : t('txt_disabled')}</strong></div>
              </>
            )}
            {status?.transport === 'resend' && (
              <div className="kv-line"><span>{t('txt_email_reply_to')}</span><strong>{statusValue(status?.resendReplyTo)}</strong></div>
            )}
            <div className="kv-line"><span>{t('txt_email_app_url')}</span><strong>{statusValue(status?.appUrl)}</strong></div>
            <div className="kv-line"><span>{t('txt_email_two_factor')}</span><strong>{status?.email2faEnabled ? t('txt_enabled') : t('txt_disabled')}</strong></div>
            <div className="kv-line"><span>{t('txt_signups_verify')}</span><strong>{status?.signupsVerify ? t('txt_enabled') : t('txt_disabled')}</strong></div>
          </div>

          <div className="email-test-row">
            <label className="field">
              <span>{t('txt_email_test_recipient')}</span>
              <input
                className="input"
                type="email"
                value={to}
                placeholder="you@example.com"
                onInput={(e) => setTo((e.currentTarget as HTMLInputElement).value)}
              />
            </label>
            <button
              type="button"
              className="btn btn-primary"
              disabled={sending || sendingAll || !to.trim() || !status?.configured}
              onClick={() => void sendTest()}
            >
              <Send size={14} className="btn-icon" /> {sending ? t('txt_sending') : t('txt_email_send_test')}
            </button>
            <button
              type="button"
              className="btn btn-secondary"
              disabled={sending || sendingAll || !to.trim() || !status?.configured}
              onClick={() => void sendAll()}
            >
              <Mail size={14} className="btn-icon" /> {sendingAll ? t('txt_sending') : t('txt_email_send_all')}
            </button>
          </div>
        </>
      )}
    </section>
  );
}
