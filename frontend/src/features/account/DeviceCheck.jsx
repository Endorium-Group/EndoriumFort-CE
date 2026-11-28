import React, { useEffect, useRef, useState } from 'react';
import { useI18n } from '../../shared/i18n.jsx';
import Dialog from '../../shared/ui/Dialog.jsx';
import { fetchDeviceCheckOptions, setDeviceCheckHandler, verifyDevice } from '../../shared/api.js';
import { getBrowserPasskeyAssertion, isWebAuthnSupported } from '../auth/passkeys.js';
import './devices.css';

// Known-device check (#122). Mounted once next to the app: when opening an
// office resource answers 428 (unknown browser, or an unusual context in EE),
// createSession() calls the handler registered here, which asks for a fresh
// MFA check and resolves true once it passed; the opening is then retried.

export default function DeviceCheckHost() {
  const [request, setRequest] = useState(null); // { reason, resolve }
  const pending = useRef(null);

  useEffect(() => {
    setDeviceCheckHandler((reason) => new Promise((resolve) => {
      if (pending.current) pending.current(false);
      pending.current = resolve;
      setRequest({ reason, resolve });
    }));
    return () => setDeviceCheckHandler(null);
  }, []);

  if (!request) return null;
  const finish = (ok) => {
    pending.current = null;
    setRequest(null);
    request.resolve(ok);
  };
  return <DeviceCheckDialog reason={request.reason} onDone={finish} />;
}

function DeviceCheckDialog({ reason, onDone }) {
  const { t } = useI18n();
  const [options, setOptions] = useState(null);
  const [code, setCode] = useState('');
  const [remember, setRemember] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const unusual = /additional/i.test(reason || '');

  useEffect(() => {
    fetchDeviceCheckOptions()
      .then(setOptions)
      .catch((err) => setError(err.message));
  }, []);

  const methods = options?.methods || [];
  const hasTotp = methods.includes('totp');
  const hasPasskey = methods.includes('webauthn') && options?.webauthn && isWebAuthnSupported();

  const submit = async (payload) => {
    setBusy(true);
    setError('');
    try {
      await verifyDevice({ ...payload, remember });
      onDone(true);
    } catch (err) {
      setError(err.message);
      setBusy(false);
    }
  };

  const onTotp = (event) => {
    event.preventDefault();
    if (code.length === 6) submit({ totpCode: code });
  };

  const onPasskey = async () => {
    try {
      const assertion = await getBrowserPasskeyAssertion(options.webauthn);
      await submit({
        webauthnRequestId: options.webauthn.requestId,
        webauthnCredentialId: assertion.credentialId,
        webauthnAuthenticatorData: assertion.authenticatorData,
        webauthnClientDataJSON: assertion.clientDataJSON,
        webauthnSignature: assertion.signature
      });
    } catch (err) {
      setError(err.message);
      setBusy(false);
    }
  };

  return (
    <Dialog
      kicker={t('devices.check.kicker')}
      title={unusual ? t('devices.check.unusualTitle') : t('devices.check.newTitle')}
      subtitle={unusual ? t('devices.check.unusualSub') : t('devices.check.newSub')}
      onClose={() => onDone(false)}
      width={440}
    >
      <form onSubmit={onTotp} className="ef-devcheck">
        {options && !hasTotp && !hasPasskey && (
          <div className="ef-alert ef-alert--warn">{t('devices.check.noMethod')}</div>
        )}
        {hasTotp && (
          <input
            className="ef-input ef-login__otp"
            type="text"
            inputMode="numeric"
            autoComplete="one-time-code"
            maxLength={6}
            value={code}
            onChange={(event) => setCode(event.target.value.replace(/\D/g, ''))}
            aria-label={t('auth.authenticatorCode6Digits')}
            placeholder="••••••"
            autoFocus
          />
        )}
        <label className="ef-check">
          <input type="checkbox" checked={remember} onChange={(event) => setRemember(event.target.checked)} />
          <span>{t('devices.check.remember')}</span>
        </label>
        {error && <div className="ef-alert ef-alert--danger" role="alert">{error}</div>}
        <div className="ef-devcheck__actions">
          {hasTotp && (
            <button type="submit" className="ef-btn ef-btn--primary" disabled={busy || code.length !== 6}>
              {busy ? t('common.loading') : t('devices.check.confirm')}
            </button>
          )}
          {hasPasskey && (
            <button type="button" className={hasTotp ? 'ef-btn' : 'ef-btn ef-btn--primary'} onClick={onPasskey} disabled={busy}>
              {t('auth.usePasskey')}
            </button>
          )}
          <button type="button" className="ef-btn ef-btn--link" onClick={() => onDone(false)}>{t('common.cancel')}</button>
        </div>
      </form>
    </Dialog>
  );
}
