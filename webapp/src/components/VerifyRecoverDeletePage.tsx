import { useEffect, useState } from 'preact/hooks';
import { CheckCircle2, Trash2, XCircle } from 'lucide-preact';
import StandalonePageFrame from '@/components/StandalonePageFrame';
import { t } from '@/lib/i18n';

type DeleteState = 'confirm' | 'working' | 'success' | 'invalid' | 'missing' | 'error';

export default function VerifyRecoverDeletePage() {
  const [state, setState] = useState<DeleteState>('working');
  const [message, setMessage] = useState('');
  const [pending, setPending] = useState<{ userId: string; token: string } | null>(null);

  useEffect(() => {
    const search = new URLSearchParams(window.location.search);
    const userId = (search.get('userId') || search.get('UserId') || '').trim();
    const token = (search.get('token') || search.get('Token') || '').trim();
    if (!userId || !token) {
      setState('missing');
      return;
    }
    // Do not delete on load: request an explicit confirmation click first.
    setPending({ userId, token });
    setState('confirm');
  }, []);

  async function runDelete() {
    if (!pending) return;
    setState('working');
    try {
      const resp = await fetch('/api/accounts/delete-recover-token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(pending),
      });
      if (resp.ok) {
        setState('success');
        return;
      }
      const body = await resp.json().catch(() => null) as { error_description?: string; error?: string } | null;
      setMessage(body?.error_description || body?.error || '');
      setState(resp.status === 400 ? 'invalid' : 'error');
    } catch {
      setState('error');
    }
  }

  const tone = state === 'success' ? 'var(--success, #15803d)' : state === 'working' ? 'inherit' : 'var(--danger, #b91c1c)';
  const Icon = state === 'success' ? CheckCircle2 : state === 'working' ? Trash2 : XCircle;

  return (
    <div className="auth-page">
      <StandalonePageFrame title={t('txt_recover_delete_title')} eyebrow={t('txt_recover_delete_eyebrow')}>
        <div className="stack" style={{ textAlign: 'center', gap: '12px' }}>
          {state === 'confirm' ? (
            <>
              <Trash2 size={40} style={{ margin: '0 auto', color: tone }} />
              <p style={{ margin: 0 }}>{t('txt_recover_delete_confirm_prompt')}</p>
              <button type="button" className="btn btn-primary full" onClick={() => void runDelete()}>
                {t('txt_recover_delete_confirm')}
              </button>
            </>
          ) : (
            <>
              <Icon size={40} style={{ margin: '0 auto', color: tone }} />
              <p style={{ color: tone, margin: 0 }}>
                {state === 'working' && t('txt_recover_delete_working')}
                {state === 'success' && t('txt_recover_delete_success')}
                {state === 'invalid' && t('txt_recover_delete_failed')}
                {state === 'missing' && t('txt_recover_delete_missing')}
                {state === 'error' && (message || t('txt_recover_delete_failed'))}
              </p>
              {state !== 'working' && (
                <a className="btn btn-primary full" href="/login">{t('txt_log_in')}</a>
              )}
            </>
          )}
        </div>
      </StandalonePageFrame>
    </div>
  );
}
