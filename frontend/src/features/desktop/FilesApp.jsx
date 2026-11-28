import React, { useEffect, useRef, useState } from 'react';
import { useI18n } from '../../shared/i18n.jsx';
import DrivePane from './DrivePane.jsx';

// Files window of the jump host desktop (#182): the session folder on the
// bastion. Browser downloads land here; the operator moves files to their
// machine, sends files from it, renames and deletes them. The folder is
// destroyed with the session. Talks over the desktop's RBI connection.

export function formatSize(bytes, locale) {
  const n = Number(bytes) || 0;
  const units = locale === 'fr' ? ['o', 'Ko', 'Mo', 'Go'] : ['B', 'KB', 'MB', 'GB'];
  let v = n;
  let u = 0;
  while (v >= 1024 && u < units.length - 1) {
    v /= 1024;
    u += 1;
  }
  return `${u === 0 ? v : v.toFixed(v < 10 ? 1 : 0)} ${units[u]}`;
}

const Glyph = ({ d }) => (
  <svg className="ef-desk__icon" viewBox="0 0 24 24" aria-hidden="true"><path d={d} /></svg>
);

export default function FilesApp({ control, subscribe, connected }) {
  const { t, locale } = useI18n();
  const inputRef = useRef(null);
  const [items, setItems] = useState(null); // null = not loaded yet
  const [selected, setSelected] = useState('');
  const [renaming, setRenaming] = useState(null); // {name, value}
  const [dragging, setDragging] = useState(false);
  const [busy, setBusy] = useState('');

  const send = (msg) => control.current?.send(msg);

  useEffect(() => subscribe((msg) => {
    if (msg.type === 'files') {
      setItems(Array.isArray(msg.items) ? msg.items : []);
    }
  }), [subscribe]);

  useEffect(() => {
    if (connected) send({ type: 'files-list' });
  }, [connected]); // eslint-disable-line react-hooks/exhaustive-deps

  const uploadAll = async (files) => {
    const list = Array.from(files || []);
    for (const file of list) {
      setBusy(file.name);
      // One at a time: the bastion stages one upload per connection.
      // eslint-disable-next-line no-await-in-loop
      await control.current?.uploadFile(file, { toFolder: true });
    }
    setBusy('');
  };

  const fmtDate = (mtime) => new Date(Number(mtime) * 1000).toLocaleString(locale === 'fr' ? 'fr-FR' : 'en-GB', { dateStyle: 'short', timeStyle: 'short' });

  const startRename = (name) => setRenaming({ name, value: name });
  const commitRename = (event) => {
    event.preventDefault();
    const to = renaming.value.trim();
    if (to && to !== renaming.name) send({ type: 'files-rename', name: renaming.name, to });
    setRenaming(null);
  };

  const current = (items || []).find((item) => item.name === selected) || null;

  return (
    <div className="ef-files-split">
      <div
        className={`ef-files${dragging ? ' is-drop' : ''}`}
        onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
        onDragLeave={() => setDragging(false)}
        onDrop={(e) => { e.preventDefault(); setDragging(false); uploadAll(e.dataTransfer?.files); }}
      >
        <div className="ef-files__bar">
          <button type="button" className="ef-files__btn" onClick={() => inputRef.current?.click()} disabled={!connected}>
            <Glyph d="M12 16V4M7 9l5-5 5 5M4 20h16" />
            {t('desk.filesUpload')}
          </button>
          <button type="button" className="ef-files__btn" onClick={() => current && send({ type: 'files-get', name: current.name })} disabled={!current}>
            <Glyph d="M12 4v12M7 11l5 5 5-5M4 20h16" />
            {t('desk.filesDownload')}
          </button>
          <button type="button" className="ef-files__btn" onClick={() => current && startRename(current.name)} disabled={!current}>
            {t('desk.filesRename')}
          </button>
          <button type="button" className="ef-files__btn is-danger" onClick={() => current && window.confirm(t('desk.filesDeleteConfirm', { name: current.name })) && send({ type: 'files-delete', name: current.name })} disabled={!current}>
            {t('desk.filesDelete')}
          </button>
          <span className="ef-files__spacer" />
          <button type="button" className="ef-files__btn" onClick={() => send({ type: 'files-list' })} title={t('desk.reload')} aria-label={t('desk.reload')} disabled={!connected}>
            <Glyph d="M19 12a7 7 0 1 1-2.05-4.95M19 4v4h-4" />
          </button>
          <input ref={inputRef} type="file" multiple hidden onChange={(e) => { uploadAll(e.target.files); e.target.value = ''; }} />
        </div>
        <div className="ef-files__list" role="listbox" aria-label={t('desk.files')}>
          {!connected && <p className="ef-files__empty">{t('desk.filesWaiting')}</p>}
          {connected && items && items.length === 0 && <p className="ef-files__empty">{t('desk.filesEmpty')}</p>}
          {connected && items && items.length > 0 && (
            <table>
              <thead>
                <tr><th>{t('desk.filesName')}</th><th>{t('desk.filesSize')}</th><th>{t('desk.filesDate')}</th></tr>
              </thead>
              <tbody>
                {items.map((item) => (
                  <tr
                    key={item.name}
                    className={item.name === selected ? 'is-selected' : ''}
                    onClick={() => setSelected(item.name)}
                    onDoubleClick={() => send({ type: 'files-get', name: item.name })}
                    role="option"
                    aria-selected={item.name === selected}
                  >
                    <td className="ef-files__name">
                      {renaming?.name === item.name ? (
                        <form onSubmit={commitRename}>
                          <input autoFocus value={renaming.value} onChange={(e) => setRenaming({ ...renaming, value: e.target.value })} onBlur={commitRename} onKeyDown={(e) => { if (e.key === 'Escape') setRenaming(null); }} />
                        </form>
                      ) : item.name}
                    </td>
                    <td>{formatSize(item.size, locale)}</td>
                    <td>{fmtDate(item.mtime)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
        <div className="ef-files__foot">
          {busy ? t('desk.filesSending', { name: busy }) : t('desk.filesHint')}
        </div>
      </div>
      <DrivePane control={control} subscribe={subscribe} connected={connected} selectedLocal={current?.name || ''} />
    </div>
  );
}
