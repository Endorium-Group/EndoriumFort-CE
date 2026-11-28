import { useState } from 'react';
import { changePassword } from '../../shared/api.js';

// Change-password form state and submit handler. During bootstrap the current
// session is kept and the server's bootstrap status is mirrored back into the app.
export function useChangePassword({ t, bootstrapRequired, setBootstrapState, totpEnabled, webauthnEnabled }) {
  const [changePwCurrent, setChangePwCurrent] = useState('');
  const [changePwNew, setChangePwNew] = useState('');
  const [changePwConfirm, setChangePwConfirm] = useState('');
  const [changePwError, setChangePwError] = useState('');
  const [changePwSuccess, setChangePwSuccess] = useState('');

  const onChangePassword = async (event) => {
    event.preventDefault();
    setChangePwError('');
    setChangePwSuccess('');
    if (changePwNew !== changePwConfirm) {
      setChangePwError(t('feedback.passwordsDoNotMatch'));
      return;
    }
    try {
      const data = await changePassword(changePwCurrent, changePwNew, {
        keepCurrentSession: bootstrapRequired
      });
      setChangePwSuccess(
        bootstrapRequired
          ? t('feedback.passwordUpdatedContinueMfa')
          : t('feedback.passwordChanged')
      );
      setChangePwCurrent('');
      setChangePwNew('');
      setChangePwConfirm('');
      const bootstrap = data.bootstrap || {};
      setBootstrapState({
        required: !!bootstrap.required,
        passwordChangeRequired: !!bootstrap.passwordChangeRequired,
        mfaSetupRequired: !!bootstrap.mfaSetupRequired,
        totpEnabled,
        webauthnEnabled
      });
      if (!bootstrapRequired) {
        setBootstrapState({
          required: false,
          passwordChangeRequired: false,
          mfaSetupRequired: false,
          totpEnabled,
          webauthnEnabled
        });
      }
    } catch (error) {
      setChangePwError(error.message || t('feedback.failedChangePassword'));
    }
  };

  return {
    changePwCurrent, setChangePwCurrent,
    changePwNew, setChangePwNew,
    changePwConfirm, setChangePwConfirm,
    changePwError, changePwSuccess,
    setChangePwError, setChangePwSuccess,
    onChangePassword
  };
}
