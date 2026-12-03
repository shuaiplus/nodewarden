import { useState } from 'preact/hooks';
import { Mail, ShieldCheck } from 'lucide-preact';
import { deriveLoginHash } from '@/lib/api/auth';
import {
  disableTwoFactorEmail,
  enableTwoFactorEmail,
  getTwoFactorEmail,
  sendTwoFactorEmailSetupCode,
} from '@/lib/api/two-factor-email';
import type { AuthedFetch } from '@/lib/api/shared';
import { t } from '@/lib/i18n';

interface EmailTwoFactorCardProps {
  authedFetch: AuthedFetch;
  accountEmail: string;
  onNotify: (type: 'success' | 'error' | 'warning', text: string) => void;
}

type Step = 'password' | 'setup' | 'verify' | 'enabled';

export default function EmailTwoFactorCard(props: EmailTwoFactorCardProps) {
  const [step, setStep] = useState<Step>('password');
  const [masterPassword, setMasterPassword] = useState('');
  const [token, setToken] = useState<string | null>(null);
  const [email, setEmail] = useState(props.accountEmail);
  const [code, setCode] = useState('');
  const [busy, setBusy] = useState(false);

  async function loadSettings(): Promise<void> {
    if (busy) return;
    if (!masterPassword.trim()) {
      props.onNotify('error', t('txt_master_password_is_required'));
      return;
    }
    setBusy(true);
    try {
      const derived = await deriveLoginHash(props.accountEmail, masterPassword, 600000);
      const settings = await getTwoFactorEmail(props.authedFetch, derived.hash);
      setToken(settings.userVerificationToken);
      setEmail(settings.email || props.accountEmail);
      setCode('');
      setMasterPassword('');
      setStep(settings.enabled ? 'enabled' : 'setup');
    } catch (e) {
      props.onNotify('error', e instanceof Error ? e.message : t('txt_email_two_factor_load_failed'));
    } finally {
      setBusy(false);
    }
  }

  async function sendCode(): Promise<void> {
    if (busy || !token) return;
    const address = email.trim();
    if (!address) return;
    setBusy(true);
    try {
      await sendTwoFactorEmailSetupCode(props.authedFetch, address, token);
      setCode('');
      setStep('verify');
      props.onNotify('success', t('txt_email_two_factor_code_sent'));
    } catch (e) {
      props.onNotify('error', e instanceof Error ? e.message : t('txt_email_two_factor_send_failed'));
    } finally {
      setBusy(false);
    }
  }

  async function enable(): Promise<void> {
    if (busy || !token || !code.trim()) return;
    setBusy(true);
    try {
      const enabledToken = await enableTwoFactorEmail(props.authedFetch, email.trim(), code.trim(), token);
      if (enabledToken) setToken(enabledToken);
      setCode('');
      setStep('enabled');
      props.onNotify('success', t('txt_email_two_factor_enabled'));
    } catch (e) {
      props.onNotify('error', e instanceof Error ? e.message : t('txt_email_two_factor_enable_failed'));
    } finally {
      setBusy(false);
    }
  }

  async function disable(): Promise<void> {
    if (busy || !token) return;
    setBusy(true);
    try {
      await disableTwoFactorEmail(props.authedFetch, token);
      setStep('password');
      setToken(null);
      props.onNotify('success', t('txt_email_two_factor_disabled'));
    } catch (e) {
      props.onNotify('error', e instanceof Error ? e.message : t('txt_email_two_factor_disable_failed'));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="settings-submodule">
      <div className="section-head">
        <h3><Mail size={16} className="inline-icon" /> {t('txt_email_two_factor')}</h3>
      </div>
      <p className="muted">{t('txt_email_two_factor_description')}</p>

      {step === 'password' && (
        <div className="field-grid">
          <label className="field field-span-2">
            <span>{t('txt_master_password')}</span>
            <input
              className="input"
              type="password"
              value={masterPassword}
              autoComplete="current-password"
              onInput={(e) => setMasterPassword((e.currentTarget as HTMLInputElement).value)}
            />
          </label>
          <div className="actions field-span-2">
            <button type="button" className="btn btn-primary" disabled={busy || !masterPassword.trim()} onClick={() => void loadSettings()}>
              {busy ? t('txt_loading') : t('txt_email_two_factor_manage')}
            </button>
          </div>
        </div>
      )}

      {step === 'setup' && (
        <div className="field-grid">
          <label className="field field-span-2">
            <span>{t('txt_email_two_factor_address')}</span>
            <input
              className="input"
              type="email"
              value={email}
              onInput={(e) => setEmail((e.currentTarget as HTMLInputElement).value)}
            />
          </label>
          <div className="actions field-span-2">
            <button type="button" className="btn btn-primary" disabled={busy || !email.trim()} onClick={() => void sendCode()}>
              {busy ? t('txt_sending') : t('txt_email_two_factor_send_code')}
            </button>
            <button type="button" className="btn btn-secondary" disabled={busy} onClick={() => setStep('password')}>
              {t('txt_cancel')}
            </button>
          </div>
        </div>
      )}

      {step === 'verify' && (
        <div className="field-grid">
          <p className="muted field-span-2">{t('txt_email_two_factor_code_sent_to', { email })}</p>
          <label className="field field-span-2">
            <span>{t('txt_verification_code')}</span>
            <input
              className="input"
              inputMode="numeric"
              autoComplete="one-time-code"
              value={code}
              onInput={(e) => setCode((e.currentTarget as HTMLInputElement).value)}
            />
          </label>
          <div className="actions field-span-2">
            <button type="button" className="btn btn-primary" disabled={busy || !code.trim()} onClick={() => void enable()}>
              <ShieldCheck size={14} className="btn-icon" /> {busy ? t('txt_saving') : t('txt_email_two_factor_verify')}
            </button>
            <button type="button" className="btn btn-secondary" disabled={busy} onClick={() => void sendCode()}>
              {t('txt_email_two_factor_resend')}
            </button>
            <button type="button" className="btn btn-secondary" disabled={busy} onClick={() => setStep('setup')}>
              {t('txt_back')}
            </button>
          </div>
        </div>
      )}

      {step === 'enabled' && (
        <div className="field-grid">
          <div className="kv-line field-span-2"><span>{t('txt_email')}</span><strong>{email}</strong></div>
          <div className="actions field-span-2">
            <button type="button" className="btn btn-danger" disabled={busy} onClick={() => void disable()}>
              {busy ? t('txt_saving') : t('txt_email_two_factor_disable')}
            </button>
          </div>
        </div>
      )}
    </section>
  );
}
