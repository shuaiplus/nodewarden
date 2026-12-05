import { useEffect, useState } from 'preact/hooks';
import { CheckCircle2, Mail, XCircle } from 'lucide-preact';
import StandalonePageFrame from '@/components/StandalonePageFrame';
import { t } from '@/lib/i18n';

type VerifyState = 'working' | 'success' | 'invalid' | 'missing' | 'error';

export default function VerifyEmailPage() {
  const [state, setState] = useState<VerifyState>('working');
  const [message, setMessage] = useState('');

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const userId = (params.get('userId') || params.get('UserId') || '').trim();
    const token = (params.get('token') || params.get('Token') || '').trim();
    if (!userId || !token) {
      setState('missing');
      return;
    }

    let cancelled = false;
    void (async () => {
      try {
        const resp = await fetch('/api/accounts/verify-email-token', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ userId, token }),
        });
        if (cancelled) return;
        if (resp.ok) {
          setState('success');
          return;
        }
        const body = await resp.json().catch(() => null) as { error_description?: string; error?: string } | null;
        setMessage(body?.error_description || body?.error || '');
        setState(resp.status === 400 ? 'invalid' : 'error');
      } catch {
        if (!cancelled) setState('error');
      }
    })();

    return () => {
      cancelled = true;
    };
  }, []);

  const tone = state === 'success' ? 'var(--success, #15803d)' : state === 'working' ? 'inherit' : 'var(--danger, #b91c1c)';
  const Icon = state === 'success' ? CheckCircle2 : state === 'working' ? Mail : XCircle;

  return (
    <div className="auth-page">
      <StandalonePageFrame title={t('txt_verify_email_title')} eyebrow={t('txt_email_verification')}>
        <div className="stack" style={{ textAlign: 'center', gap: '12px' }}>
          <Icon size={40} style={{ margin: '0 auto', color: tone }} />
          <p style={{ color: tone, margin: 0 }}>
            {state === 'working' && t('txt_verify_email_working')}
            {state === 'success' && t('txt_verify_email_success')}
            {state === 'invalid' && t('txt_verify_email_failed')}
            {state === 'missing' && t('txt_verify_email_missing')}
            {state === 'error' && (message || t('txt_verify_email_failed'))}
          </p>
          {state !== 'working' && (
            <a className="btn btn-primary full" href="/login">{t('txt_log_in')}</a>
          )}
        </div>
      </StandalonePageFrame>
    </div>
  );
}
