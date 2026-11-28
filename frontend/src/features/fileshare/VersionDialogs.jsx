import React, { useEffect, useState } from 'react';
import { useI18n } from '../../shared/i18n.jsx';
import Dialog from '../../shared/ui/Dialog.jsx';
import { listTrash, listVersions, restoreFolder, restoreVersion } from './fileshareApi.js';
import { formatBytes } from './format.js';

// Dialogs over the drive's versions (Enterprise): what a file was before each
// change, the files deleted from a folder, and a folder as it was at a date.

const when = (iso, locale) => new Date(iso).toLocaleString(locale, { dateStyle: 'medium', timeStyle: 'medium' });

export function VersionsDialog({ resourceId, root, path, name, onClose, onRestored }) {
  const { t, locale } = useI18n();
  const [versions, setVersions] = useState(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState('');

  useEffect(() => {
    listVersions(resourceId, root, path)
      .then((data) => setVersions(data.versions || []))
      .catch((err) => setError(err.message));
  }, [resourceId, root, path]);

  const restore = async (id) => {
    setBusy(id);
    setError('');
    try {
      await restoreVersion(resourceId, root, path, id);
      onRestored();
      onClose();
    } catch (err) {
      setError(err.message);
      setBusy('');
    }
  };

  return (
    <Dialog kicker={t('files.versions')} title={name} subtitle={t('files.versionsSub')} onClose={onClose} width={560}>
      {error && <div className="ef-alert ef-alert--danger">{error}</div>}
      {versions === null && !error && <p className="ef-muted">{t('common.loading')}…</p>}
      {versions && !versions.length && <p className="ef-muted">{t('files.noVersions')}</p>}
      {versions && versions.length > 0 && (
        <ul className="ef-files__versions">
          {versions.map((v) => (
            <li key={v.id}>
              <span>
                <strong>{when(v.created, locale)}</strong>
                <small className="ef-muted">
                  {' · '}{t(v.op === 'delete' ? 'files.versionBeforeDelete' : 'files.versionBeforeChange')}
                  {' · '}{formatBytes(v.size, locale)}
                </small>
              </span>
              <button type="button" className="ef-btn ef-btn--sm" disabled={!!busy} onClick={() => restore(v.id)}>
                {busy === v.id ? `${t('files.restoring')}…` : t('files.restore')}
              </button>
            </li>
          ))}
        </ul>
      )}
    </Dialog>
  );
}

export function TrashDialog({ resourceId, root, path, onClose, onRestored }) {
  const { t, locale } = useI18n();
  const [items, setItems] = useState(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState('');

  const load = () =>
    listTrash(resourceId, root, path)
      .then((data) => setItems(data.items || []))
      .catch((err) => setError(err.message));
  useEffect(() => { load(); }, [resourceId, root, path]); // eslint-disable-line react-hooks/exhaustive-deps

  const restore = async (item) => {
    setBusy(item.path);
    setError('');
    try {
      await restoreVersion(resourceId, root, item.path, item.id);
      onRestored();
      await load();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy('');
    }
  };

  return (
    <Dialog kicker={t('files.trash')} title={path === '/' ? t('files.trashAll') : path} subtitle={t('files.trashSub')} onClose={onClose} width={600}>
      {error && <div className="ef-alert ef-alert--danger">{error}</div>}
      {items === null && !error && <p className="ef-muted">{t('common.loading')}…</p>}
      {items && !items.length && <p className="ef-muted">{t('files.trashEmpty')}</p>}
      {items && items.length > 0 && (
        <ul className="ef-files__versions">
          {items.map((item) => (
            <li key={item.path}>
              <span>
                <strong className="ef-mono">{item.path}</strong>
                <small className="ef-muted">
                  {' · '}{t('files.deletedOn', { date: when(item.deletedAt, locale) })}
                  {' · '}{formatBytes(item.size, locale)}
                </small>
              </span>
              <button type="button" className="ef-btn ef-btn--sm" disabled={!!busy} onClick={() => restore(item)}>
                {busy === item.path ? `${t('files.restoring')}…` : t('files.restore')}
              </button>
            </li>
          ))}
        </ul>
      )}
    </Dialog>
  );
}

// datetime-local value for a Date, in the browser's time zone.
const localInput = (date) => {
  const pad = (n) => String(n).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
};

export function RestoreFolderDialog({ resourceId, root, path, onClose, onRestored }) {
  const { t } = useI18n();
  const [at, setAt] = useState(() => localInput(new Date(Date.now() - 60 * 60 * 1000)));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);

  const submit = async (event) => {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      const data = await restoreFolder(resourceId, root, path, new Date(at).toISOString());
      setResult(data);
      onRestored();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog kicker={t('files.restoreFolder')} title={path} subtitle={t('files.restoreFolderSub')} onClose={onClose} width={480}>
      <form onSubmit={submit} className="ef-files__form">
        <label htmlFor="ef-files-at">{t('files.restoreFolderAt')}</label>
        <input id="ef-files-at" className="ef-input" type="datetime-local" value={at} onChange={(e) => setAt(e.target.value)} required />
        {error && <div className="ef-alert ef-alert--danger">{error}</div>}
        {result && (
          <div className={`ef-alert ${result.failed ? 'ef-alert--danger' : ''}`}>
            {t('files.restoreFolderDone', { restored: result.restored, failed: result.failed })}
          </div>
        )}
        <div className="ef-files__formfoot">
          <button type="button" className="ef-btn" onClick={onClose}>{result ? t('common.close') : t('common.cancel')}</button>
          {!result && <button type="submit" className="ef-btn ef-btn--primary" disabled={busy || !at}>{busy ? `${t('files.restoring')}…` : t('files.restore')}</button>}
        </div>
      </form>
    </Dialog>
  );
}

// Shown while the drive is locked after suspicious activity (ransomware.go):
// the user can bring the whole drive back to just before it started.
export function LockdownBanner({ resourceId, lockdown, onRestored }) {
  const { t, locale } = useI18n();
  const [state, setState] = useState('idle'); // idle | confirm | busy | done
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  const restore = async () => {
    setState('busy');
    setError('');
    try {
      const data = await restoreFolder(resourceId, 'home', '/', lockdown.since);
      setResult(data);
      setState('done');
      onRestored();
    } catch (err) {
      setError(err.message);
      setState('idle');
    }
  };
  return (
    <div className="ef-alert ef-alert--danger ef-files__lockdown" role="alert">
      <strong>{t('files.lockdownTitle')}</strong>
      <span>{t('files.lockdownText', { since: when(lockdown.since, locale), until: when(lockdown.until, locale) })}</span>
      {error && <span>{error}</span>}
      {state === 'done' && result && <span>{t('files.restoreFolderDone', { restored: result.restored, failed: result.failed })}</span>}
      {state === 'idle' && (
        <button type="button" className="ef-btn ef-btn--sm ef-btn--danger" onClick={() => setState('confirm')}>
          {t('files.lockdownRestore', { since: when(lockdown.since, locale) })}
        </button>
      )}
      {(state === 'confirm' || state === 'busy') && (
        <span className="ef-files__lockdownconfirm">
          {t('files.lockdownConfirm')}
          <button type="button" className="ef-btn ef-btn--sm ef-btn--danger" disabled={state === 'busy'} onClick={restore}>
            {state === 'busy' ? `${t('files.restoring')}…` : t('files.restore')}
          </button>
          <button type="button" className="ef-btn ef-btn--sm" disabled={state === 'busy'} onClick={() => setState('idle')}>{t('common.cancel')}</button>
        </span>
      )}
    </div>
  );
}
