import React, { Suspense, lazy, useCallback, useEffect, useState } from 'react';
import { useI18n } from '../../shared/i18n.jsx';
import ConfirmButton from '../../shared/ui/ConfirmButton.jsx';
import CopyButton from '../../shared/ui/CopyButton.jsx';
import SettingsGroup from '../../shared/ui/SettingsGroup.jsx';
import { fetchAppAccessStatus, fetchIntegrationSettings, importAppCertificate, removeAppCertificate } from '../../shared/api.js';

// Administration › Application access (#133): the applications domain, the DNS
// check, the certificate and the state of each published application. The
// bastion applies a change to its reverse proxy within a few seconds (the
// container entrypoint follows /internal/app-access/nginx).

// Enterprise overlay, loaded like App.jsx loads it (the CE stub renders nothing).
const AppAcmeCard = lazy(() => import('@pro').then((m) => ({ default: m.AppAcmeCard })));

const Dot = ({ ok }) => <span className="ef-dot" style={{ background: ok ? 'var(--ef-ok)' : 'var(--ef-danger)' }} />;

const readFile = (file) => new Promise((resolve, reject) => {
  const reader = new FileReader();
  reader.onload = () => resolve(String(reader.result || ''));
  reader.onerror = () => reject(reader.error);
  reader.readAsText(file);
});

export default function AppAccessAdmin({ acmeUnlocked = false, onUpsell }) {
  const { t, locale } = useI18n();
  const [settings, setSettings] = useState(null);
  const [status, setStatus] = useState(null);
  const [error, setError] = useState('');
  const [cert, setCert] = useState({ certificate: '', privateKey: '' });
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState('');

  const load = useCallback(async () => {
    try {
      const [s, st] = await Promise.all([fetchIntegrationSettings(), fetchAppAccessStatus()]);
      setSettings(Array.isArray(s?.items) ? s.items : []);
      setStatus(st);
      setError('');
    } catch (err) {
      setError(err.message);
    }
  }, []);
  useEffect(() => { load(); }, [load]);

  const pick = (field) => async (event) => {
    const file = event.target.files?.[0];
    if (file) {
      const text = await readFile(file);
      setCert((prev) => ({ ...prev, [field]: text }));
    }
  };

  const submitCert = async (event) => {
    event.preventDefault();
    setBusy(true);
    setNotice('');
    try {
      await importAppCertificate(cert.certificate, cert.privateKey);
      setCert({ certificate: '', privateKey: '' });
      setNotice(t('appAccess.cert.imported'));
      await load();
    } catch (err) {
      setError(err.message);
    }
    setBusy(false);
  };

  const date = (iso) => {
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? '—' : d.toLocaleDateString(locale === 'fr' ? 'fr-FR' : 'en-GB', { dateStyle: 'long' });
  };

  const domain = status?.domain || '';
  const dns = status?.dns || {};
  const certificate = status?.certificate || {};
  const upstream = status?.tlsMode === 'upstream';
  const apps = status?.apps || [];

  return (
    <div className="ef-appaccess">
      <section className="ef-card">
        <div className="ef-enroll__head">
          <h2 className="ef-sectitle">{t('appAccess.title')}</h2>
          <span className="ef-muted">{t('appAccess.subtitle')}</span>
        </div>
        <div style={{ padding: '12px 16px' }}>
          {error && <div className="ef-alert ef-alert--danger">{error}</div>}
          {status && !status.gateConfigured && <div className="ef-alert ef-alert--warn">{t('appAccess.gateMissing')}</div>}
          {settings && <SettingsGroup group="apps" items={settings} onSaved={load} />}
          <p className="ef-hint">{t('appAccess.applyHint')}</p>
        </div>
      </section>

      {domain && (
        <section className="ef-card" style={{ marginTop: 16 }}>
          <div className="ef-enroll__head"><h2 className="ef-sectitle">{t('appAccess.dns.title')}</h2></div>
          <div style={{ padding: '12px 16px' }}>
            <p className="ef-status">
              <Dot ok={dns.resolves && dns.pointsToConsole} />
              {!dns.resolves ? t('appAccess.dns.missing', { domain })
                : dns.pointsToConsole ? t('appAccess.dns.ok', { domain })
                  : t('appAccess.dns.elsewhere', { addresses: (dns.addresses || []).join(', ') })}
            </p>
            {!(dns.resolves && dns.pointsToConsole) && (
              <div className="ef-appaccess__record">
                <span>{t('appAccess.dns.create')}</span>
                <code className="ef-mono">{dns.record}</code>
                <CopyButton text={dns.record} />
              </div>
            )}
          </div>
        </section>
      )}

      {domain && (
        <section className="ef-card" style={{ marginTop: 16 }}>
          <div className="ef-enroll__head"><h2 className="ef-sectitle">{t('appAccess.cert.title')}</h2></div>
          <div style={{ padding: '12px 16px' }}>
            {upstream ? (
              <p className="ef-hint" style={{ marginTop: 0 }}>{t('appAccess.cert.upstream')}</p>
            ) : (
              <>
                <p className="ef-status">
                  <Dot ok={certificate.present && certificate.coversDomain && certificate.daysLeft > 21} />
                  {!certificate.present ? t('appAccess.cert.none')
                    : !certificate.coversDomain ? t('appAccess.cert.notCovering', { domain })
                      : t('appAccess.cert.ok', { source: t(`appAccess.cert.sources.${certificate.source}`), date: date(certificate.notAfter), days: certificate.daysLeft })}
                </p>
                {certificate.present && <p className="ef-hint ef-mono">{(certificate.names || []).join(', ') || certificate.subject}</p>}
                <form onSubmit={submitCert} className="ef-appaccess__cert">
                  <label>
                    <span>{t('appAccess.cert.file')}</span>
                    <input type="file" accept=".pem,.crt,.cer" onChange={pick('certificate')} />
                  </label>
                  <label>
                    <span>{t('appAccess.cert.key')}</span>
                    <input type="file" accept=".pem,.key" onChange={pick('privateKey')} />
                  </label>
                  <div className="ef-appaccess__actions">
                    <button type="submit" className="ef-btn ef-btn--primary" disabled={busy || !cert.certificate || !cert.privateKey}>
                      {t('appAccess.cert.import', { domain })}
                    </button>
                    {certificate.source === 'imported' && (
                      <ConfirmButton
                        className="ef-btn ef-btn--danger"
                        title={t('appAccess.cert.removeTitle')}
                        message={t('appAccess.cert.removeMsg')}
                        confirmLabel={t('appAccess.cert.remove')}
                        onConfirm={async () => { await removeAppCertificate(); await load(); }}
                      >
                        {t('appAccess.cert.remove')}
                      </ConfirmButton>
                    )}
                  </div>
                  {notice && <p className="ef-hint">{notice}</p>}
                </form>
              </>
            )}
          </div>
        </section>
      )}

      {domain && !upstream && (acmeUnlocked ? (
        <Suspense fallback={null}>
          <AppAcmeCard
            dnsRecord={dns.record}
            dnsOk={Boolean(dns.resolves && dns.pointsToConsole)}
            settings={settings}
            onSettingsSaved={load}
            onChanged={load}
          />
        </Suspense>
      ) : (
        <section className="ef-card ef-appaccess__locked" style={{ marginTop: 16 }}>
          <div className="ef-enroll__head"><h2 className="ef-sectitle">{t('appAccess.acme.title')}</h2></div>
          <div style={{ padding: '12px 16px' }}>
            <p className="ef-hint" style={{ marginTop: 0 }}>{t('appAccess.acme.locked', { domain })}</p>
            <button type="button" className="ef-btn" onClick={() => onUpsell?.(t('appAccess.acme.title'), 'enterprise')}>
              {t('appAccess.acme.unlock')}
            </button>
          </div>
        </section>
      ))}

      {domain && (
        <section className="ef-card" style={{ marginTop: 16 }}>
          <div className="ef-enroll__head"><h2 className="ef-sectitle">{t('appAccess.apps.title')}</h2></div>
          {apps.length === 0 ? (
            <p className="ef-hint" style={{ padding: '12px 16px', margin: 0 }}>{t('appAccess.apps.none')}</p>
          ) : (
            <table className="ef-table">
              <thead>
                <tr><th>{t('appAccess.apps.name')}</th><th>{t('appAccess.apps.url')}</th><th>{t('appAccess.apps.dns')}</th><th>{t('appAccess.apps.https')}</th></tr>
              </thead>
              <tbody>
                {apps.map((item) => (
                  <tr key={item.resourceId}>
                    <td>{item.name}</td>
                    <td className="ef-mono">{item.host ? <a href={`https://${item.host}`} target="_blank" rel="noreferrer">{item.host}</a> : '—'}</td>
                    <td><Dot ok={item.resolves} /> {item.resolves ? t('appAccess.apps.ok') : t('appAccess.apps.ko')}</td>
                    <td><Dot ok={item.covered} /> {item.covered ? t('appAccess.apps.ok') : t('appAccess.apps.ko')}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>
      )}
    </div>
  );
}
