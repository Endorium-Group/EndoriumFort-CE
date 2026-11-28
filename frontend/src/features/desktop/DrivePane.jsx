import React, { useEffect, useRef, useState } from 'react';
import { useI18n } from '../../shared/i18n.jsx';
import { createSession, fetchResources, terminateSession } from '../../shared/api.js';
import { translateServerMessage } from '../../shared/serverMessages.js';
import { formatSize } from './FilesApp.jsx';

// Drive pane of the jump host Files window (#187): one of the user's file
// share drives, opened as an ordinary fileshare session (same rules as from
// the map). The bastion talks to the file service for it; files are copied
// between the drive and the session folder on the bastion, never through
// this browser.

const Glyph = ({ d }) => (
  <svg className="ef-desk__icon" viewBox="0 0 24 24" aria-hidden="true"><path d={d} /></svg>
);

function storedUser() {
  try {
    return (JSON.parse(localStorage.getItem('endoriumfort_auth') || '{}') || {}).user || '';
  } catch (_) {
    return '';
  }
}

const parentOf = (p) => {
  const parts = String(p || '/').split('/').filter(Boolean);
  parts.pop();
  return `/${parts.join('/')}`;
};
const join = (dir, name) => `${dir === '/' ? '' : dir}/${name}`;

export default function DrivePane({ control, subscribe, connected, selectedLocal }) {
  const { t, locale } = useI18n();
  const sessionRef = useRef(0);
  const [drives, setDrives] = useState(null);
  const [form, setForm] = useState({ id: '', reason: '' });
  const [open, setOpen] = useState(null); // {name, sessionId}
  const [listing, setListing] = useState(null);
  const [selected, setSelected] = useState('');
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');

  const send = (msg) => control.current?.send(msg);

  useEffect(() => {
    let cancelled = false;
    fetchResources()
      .then((res) => {
        const list = Array.isArray(res?.items) ? res.items : Array.isArray(res) ? res : [];
        const shares = list.filter((r) => String(r.protocol).toLowerCase() === 'fileshare');
        if (!cancelled) {
          setDrives(shares);
          if (shares.length === 1) setForm((f) => ({ ...f, id: String(shares[0].id) }));
        }
      })
      .catch(() => { if (!cancelled) setDrives([]); });
    return () => { cancelled = true; };
  }, []);

  useEffect(() => subscribe((msg) => {
    if (msg.type === 'drive-open') {
      setOpen({ name: msg.name, sessionId: msg.sessionId });
      setBusy(false);
      setMessage('');
    } else if (msg.type === 'drive-list') {
      setListing(msg.listing || null);
      setSelected('');
      setBusy(false);
    } else if (msg.type === 'drive-done') {
      setBusy(false);
      setMessage(t(msg.action === 'put' ? 'desk.driveCopiedTo' : 'desk.driveCopiedFrom', { name: msg.name }));
    } else if (msg.type === 'drive-error') {
      setBusy(false);
      setMessage(translateServerMessage(msg.message) || msg.message);
    } else if (msg.type === 'drive-closed') {
      setOpen(null);
      setListing(null);
    }
  }), [subscribe, t]);

  // Leaving the Files window closes the drive and its session.
  useEffect(() => () => {
    control.current?.send({ type: 'drive-close' });
    if (sessionRef.current) terminateSession(sessionRef.current).catch(() => {});
  }, [control]);

  const resource = (drives || []).find((r) => String(r.id) === String(form.id)) || null;

  const openDrive = async (event) => {
    event.preventDefault();
    if (!resource) return;
    setBusy(true);
    setMessage('');
    try {
      const session = await createSession({
        resourceId: resource.id,
        target: resource.target,
        user: storedUser(),
        protocol: 'fileshare',
        port: resource.port,
        justification: form.reason.trim(),
        ticketId: ''
      });
      if (sessionRef.current) terminateSession(sessionRef.current).catch(() => {});
      sessionRef.current = session.id;
      send({ type: 'drive-open', sessionId: session.id });
    } catch (err) {
      setBusy(false);
      setMessage(translateServerMessage(err.message) || err.message);
    }
  };

  const closeDrive = () => {
    send({ type: 'drive-close' });
    if (sessionRef.current) terminateSession(sessionRef.current).catch(() => {});
    sessionRef.current = 0;
    setOpen(null);
    setListing(null);
  };

  const path = listing?.path || '/';
  const entries = Array.isArray(listing?.entries) ? listing.entries : [];
  const current = entries.find((e) => e.name === selected && !e.dir) || null;
  const go = (p) => { setBusy(true); send({ type: 'drive-list', path: p }); };

  if (!open) {
    return (
      <div className="ef-drive">
        <div className="ef-drive__head">{t('desk.driveTitle')}</div>
        <form className="ef-drive__open" onSubmit={openDrive}>
          {drives === null && <p className="ef-files__empty">{t('desk.termLoading')}</p>}
          {drives && drives.length === 0 && <p className="ef-files__empty">{t('desk.driveNone')}</p>}
          {drives && drives.length > 0 && (
            <>
              <select className="ef-input" value={form.id} onChange={(e) => setForm({ ...form, id: e.target.value })} required>
                <option value="">—</option>
                {drives.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}
              </select>
              {resource?.requireAccessJustification && (
                <input className="ef-input" placeholder={t('desk.termReason')} value={form.reason} onChange={(e) => setForm({ ...form, reason: e.target.value })} required />
              )}
              <button type="submit" className="ef-files__btn is-primary" disabled={!resource || busy || !connected || resource.requireDualApproval}>
                {t('desk.driveOpen')}
              </button>
              {resource?.requireDualApproval && <p className="ef-term__warn">{t('desk.termApproval')}</p>}
            </>
          )}
          {message && <p className="ef-term__error" role="alert">{message}</p>}
        </form>
      </div>
    );
  }

  return (
    <div className="ef-drive">
      <div className="ef-drive__head">
        <Glyph d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z" />
        <span className="ef-drive__name">{open.name}</span>
        <span className="ef-drive__path ef-mono">{path}</span>
        <span className="ef-files__spacer" />
        <button type="button" className="ef-files__btn" onClick={closeDrive}>{t('desk.driveClose')}</button>
      </div>
      <div className="ef-files__bar">
        <button type="button" className="ef-files__btn" onClick={() => current && (setBusy(true), send({ type: 'drive-get', path: join(path, current.name) }))} disabled={!current || busy}>
          <Glyph d="M19 12H5M11 6l-6 6 6 6" />
          {t('desk.driveToSession')}
        </button>
        <button type="button" className="ef-files__btn" onClick={() => selectedLocal && (setBusy(true), send({ type: 'drive-put', name: selectedLocal, path }))} disabled={!selectedLocal || busy || listing?.writable === false}>
          {t('desk.driveFromSession')}
          <Glyph d="M5 12h14M13 6l6 6-6 6" />
        </button>
      </div>
      <div className="ef-files__list">
        <table>
          <tbody>
            {path !== '/' && (
              <tr onDoubleClick={() => go(parentOf(path))} onClick={() => go(parentOf(path))}>
                <td className="ef-files__name">..</td><td /><td />
              </tr>
            )}
            {entries.map((e) => (
              <tr
                key={e.name}
                className={e.name === selected ? 'is-selected' : ''}
                onClick={() => (e.dir ? go(join(path, e.name)) : setSelected(e.name))}
              >
                <td className="ef-files__name">{e.dir ? `${e.name}/` : e.name}</td>
                <td>{e.dir ? '' : formatSize(e.size, locale)}</td>
                <td />
              </tr>
            ))}
          </tbody>
        </table>
        {entries.length === 0 && <p className="ef-files__empty">{t('desk.driveEmpty')}</p>}
      </div>
      <div className="ef-files__foot">{busy ? t('desk.driveBusy') : message || t('desk.driveHint')}</div>
    </div>
  );
}
