import React, { useCallback, useEffect, useState } from 'react';
import { useI18n } from '../../shared/i18n.jsx';
import ConfirmButton from '../../shared/ui/ConfirmButton.jsx';
import { fetchMyDevices, fetchUserKnownDevices, revokeMyDevice, revokeUserKnownDevice } from '../../shared/api.js';
import './devices.css';

// Trusted browsers (#122): the caller's own (account page), or a user's
// (admin, with userId). Office resources open without a check only from one
// of these; revoking one makes the next opening ask for MFA again.
export default function DevicesCard({ userId = 0, canRevoke = true }) {
  const { t, locale } = useI18n();
  const [items, setItems] = useState(null);
  const [error, setError] = useState('');

  const load = useCallback(() => {
    (userId ? fetchUserKnownDevices(userId) : fetchMyDevices())
      .then((data) => { setItems(data.items || []); setError(''); })
      .catch((err) => setError(err.message));
  }, [userId]);
  useEffect(load, [load]);

  const revoke = async (device) => {
    try {
      await (userId ? revokeUserKnownDevice(userId, device.id) : revokeMyDevice(device.id));
      load();
    } catch (err) {
      setError(err.message);
    }
  };

  const when = (iso) => {
    const date = new Date(iso);
    return Number.isNaN(date.getTime()) ? '—' : date.toLocaleString(locale === 'fr' ? 'fr-FR' : 'en-GB', { dateStyle: 'medium', timeStyle: 'short' });
  };
  const active = (items || []).filter((d) => !d.revoked);
  const revoked = (items || []).filter((d) => d.revoked);

  return (
    <section className="ef-card ef-mfa">
      <div className="ef-enroll__head">
        <h2 className="ef-sectitle">{t('devices.title')}</h2>
        <span className="ef-muted">{userId ? t('devices.subtitleAdmin') : t('devices.subtitle')}</span>
      </div>
      {error && <div className="ef-alert ef-alert--danger" style={{ margin: '12px 16px 0' }}>{error}</div>}
      <div style={{ padding: '4px 16px 12px' }}>
        {items && !active.length && <p className="ef-hint">{t('devices.none')}</p>}
        <ul className="ef-devices">
          {[...active, ...revoked].map((device) => (
            <li key={device.id}>
              <div className="ef-devices__main">
                <strong>{device.label}</strong>{' '}
                {device.current && <span className="ef-devices__tag">{t('devices.current')}</span>}
                {device.revoked && <span className="ef-devices__tag ef-devices__tag--off">{t('devices.revoked')}</span>}
                <small>
                  {t('devices.added', { when: when(device.createdAt) })}
                  {device.lastSeenAt && ` · ${t('devices.lastSeen', { when: when(device.lastSeenAt) })}`}
                  {device.lastIp && ` · ${device.lastIp}`}
                </small>
              </div>
              {canRevoke && !device.revoked && (
                <ConfirmButton
                  className="ef-btn ef-btn--sm ef-btn--danger"
                  title={t('devices.revokeTitle', { label: device.label })}
                  message={t('devices.revokeMsg')}
                  confirmLabel={t('devices.revoke')}
                  onConfirm={() => revoke(device)}
                >
                  {t('devices.revoke')}
                </ConfirmButton>
              )}
            </li>
          ))}
        </ul>
      </div>
    </section>
  );
}
