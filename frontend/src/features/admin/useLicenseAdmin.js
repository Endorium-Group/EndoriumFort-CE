import { useState } from 'react';
import { applyLicense, fetchLicenseStatus, reloadLicense } from '../../shared/api.js';

// License status plus the admin upload/reload actions and their feedback state.
export function useLicenseAdmin({ locale }) {
  const [licenseStatus, setLicenseStatus] = useState(null);
  const [licenseBannerDismissed, setLicenseBannerDismissed] = useState(false);
  const [licenseUploadText, setLicenseUploadText] = useState('');
  const [licenseBusy, setLicenseBusy] = useState(false);
  const [licenseActionMsg, setLicenseActionMsg] = useState(null); // {error, message} | null

  const refreshLicenseStatus = async () => {
    try {
      const status = await fetchLicenseStatus();
      setLicenseStatus(status);
      return status;
    } catch (_) {
      return null;
    }
  };

  const onApplyLicense = async () => {
    const token = String(licenseUploadText || '').trim();
    if (!token) {
      setLicenseActionMsg({ error: true, message: locale === 'fr' ? 'Collez un jeton de licence.' : 'Paste a license token.' });
      return;
    }
    setLicenseBusy(true);
    setLicenseActionMsg(null);
    try {
      const res = await applyLicense(token);
      await refreshLicenseStatus();
      setLicenseUploadText('');
      setLicenseActionMsg({
        error: false,
        message: (locale === 'fr' ? 'Licence appliquée : ' : 'License applied: ') +
          `${res.tier || 'free'} / ${res.state}`
      });
    } catch (error) {
      setLicenseActionMsg({ error: true, message: error.message || (locale === 'fr' ? 'Licence invalide.' : 'Invalid license.') });
    } finally {
      setLicenseBusy(false);
    }
  };

  const onReloadLicense = async () => {
    setLicenseBusy(true);
    setLicenseActionMsg(null);
    try {
      await reloadLicense();
      const status = await refreshLicenseStatus();
      setLicenseActionMsg({
        error: false,
        message: (locale === 'fr' ? 'Rechargée depuis le disque : ' : 'Reloaded from disk: ') +
          `${status?.tier || 'free'} / ${status?.state || 'none'}`
      });
    } catch (error) {
      setLicenseActionMsg({ error: true, message: error.message || (locale === 'fr' ? 'Rechargement impossible.' : 'Reload failed.') });
    } finally {
      setLicenseBusy(false);
    }
  };

  return {
    licenseStatus, setLicenseStatus,
    licenseBannerDismissed, setLicenseBannerDismissed,
    licenseUploadText, setLicenseUploadText,
    licenseBusy, licenseActionMsg,
    refreshLicenseStatus, onApplyLicense, onReloadLicense
  };
}
