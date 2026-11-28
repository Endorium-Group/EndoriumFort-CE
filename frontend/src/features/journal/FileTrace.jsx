import React, { useEffect, useMemo, useState } from 'react';
import { useI18n } from '../../shared/i18n.jsx';
import { fetchFileEvidencePack, fetchFileTrace } from '../../shared/api.js';

// Journal > Files: everything that happened to a file or a folder of a drive
// (fileshare resource), wherever it was reached from — the owner's drive or a
// share — read from the file service's own hash-chained journal (#107).

const ACTIONS = ['download', 'upload', 'list', 'mkdir', 'rename', 'delete', 'copy', 'share.create', 'share.revoke', 'versions.list', 'version.restore', 'trash.list', 'folder.restore', 'ransomware.suspected', 'view'];

const toneOf = (ev) => {
  if (ev.outcome && ev.outcome !== 'ok') return 'var(--ef-danger)';
  if (ev.action === 'ransomware.suspected') return 'var(--ef-danger)';
  if (ev.action === 'delete' || ev.action === 'share.revoke') return 'var(--ef-warn)';
  if (ev.action === 'download' || ev.action === 'view' || ev.action === 'share.create') return 'var(--ef-priv)';
  if (ev.action === 'upload' || ev.action === 'rename' || ev.action === 'mkdir') return 'var(--ef-ok)';
  return 'var(--ef-line-2)';
};

const csvCell = (value) => {
  const raw = String(value ?? '');
  const guarded = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  return `"${guarded.replace(/"/g, '""')}"`;
};

const download = (name, blob) => {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = name;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
};

export default function FileTrace({ resources, canExportEvidence, onUpsell, formatTime }) {
  const { t } = useI18n();
  const drives = useMemo(
    () => resources.filter((r) => String(r.protocol || '').toLowerCase() === 'fileshare'),
    [resources]
  );
  const [resourceId, setResourceId] = useState('');
  const [path, setPath] = useState('');
  const [owner, setOwner] = useState('');
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const [state, setState] = useState({ loading: false, error: '', result: null, asked: null });
  const [packing, setPacking] = useState(false);

  useEffect(() => {
    if (!resourceId && drives.length) setResourceId(String(drives[0].id));
  }, [drives, resourceId]);

  const params = { path: path.trim(), owner: owner.trim(), from, to };
  const run = (event) => {
    event?.preventDefault();
    if (!resourceId) return;
    const asked = { resourceId, ...params };
    setState((current) => ({ ...current, loading: true, error: '' }));
    fetchFileTrace(resourceId, params)
      .then((result) => setState({ loading: false, error: '', result, asked }))
      .catch((err) => setState({ loading: false, error: err.message || t('journal.files.error'), result: null, asked }));
  };

  const exportPack = () => {
    if (!canExportEvidence) {
      onUpsell?.('evidence.packs', 'enterprise');
      return;
    }
    const asked = state.asked;
    if (!asked) return;
    setPacking(true);
    const { resourceId: rid, ...rest } = asked;
    fetchFileEvidencePack(rid, rest)
      .then((pack) => {
        download(`endoriumfort-preuve-fichier-${rid}-${new Date().toISOString().replace(/[:.]/g, '-')}.json`,
          new Blob([JSON.stringify(pack, null, 2)], { type: 'application/json' }));
      })
      .catch((err) => setState((current) => ({ ...current, error: err.message || t('journal.files.packError') })))
      .finally(() => setPacking(false));
  };

  const exportCsv = () => {
    const events = state.result?.events || [];
    const header = ['ts', 'action', 'user', 'owner', 'file', 'fileTarget', 'scope', 'outcome', 'detail', 'ip', 'sessionId', 'line'];
    const lines = events.map((ev) => header.map((key) => ev[key]));
    const csv = `﻿${[header, ...lines].map((line) => line.map(csvCell).join(',')).join('\n')}`;
    download(`endoriumfort-fichier-${state.asked?.resourceId}-${new Date().toISOString().replace(/[:.]/g, '-')}.csv`,
      new Blob([csv], { type: 'text/csv;charset=utf-8;' }));
  };

  const actionLabel = (action) => (ACTIONS.includes(action) ? t(`journal.files.actions.${action.replace('.', '_')}`) : action);

  if (!drives.length) {
    return <div className="ef-sessempty"><p>{t('journal.files.noDrive')}</p></div>;
  }

  const result = state.result;
  const events = result?.events || [];
  return (
    <>
      <form className="ef-toolbar ef-journal__bar" onSubmit={run}>
        <select className="ef-input ef-journal__select" value={resourceId} onChange={(event) => setResourceId(event.target.value)} aria-label={t('journal.files.drive')}>
          {drives.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}
        </select>
        <label className="ef-search ef-filetrace__path">
          <svg className="ef-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 6h6l2 2h8v10H4z" /></svg>
          <input value={path} onChange={(event) => setPath(event.target.value)} placeholder={t('journal.files.pathPlaceholder')} aria-label={t('journal.files.path')} />
        </label>
        <input className="ef-input ef-journal__select" value={owner} onChange={(event) => setOwner(event.target.value)} placeholder={t('journal.files.ownerPlaceholder')} aria-label={t('journal.files.owner')} />
        <label className="ef-journal__date">
          <span>{t('journal.from')}</span>
          <input type="date" className="ef-input" value={from} max={to || undefined} onChange={(event) => setFrom(event.target.value)} />
        </label>
        <label className="ef-journal__date">
          <span>{t('journal.to')}</span>
          <input type="date" className="ef-input" value={to} min={from || undefined} onChange={(event) => setTo(event.target.value)} />
        </label>
        <button type="submit" className="ef-btn ef-btn--primary" disabled={state.loading}>{state.loading ? t('common.loading') : t('journal.files.search')}</button>
      </form>
      {state.error && <div className="ef-alert ef-alert--danger" style={{ margin: 12 }}>{state.error}</div>}
      {result && (
        <div className={`ef-filetrace__chain ${result.chainIntact ? 'is-ok' : 'is-broken'}`} role="status">
          <span className="ef-dot" style={{ background: result.chainIntact ? 'var(--ef-ok)' : 'var(--ef-danger)' }} />
          <span>
            {result.chainIntact
              ? t('journal.files.chainIntact', { count: result.scanned })
              : t('journal.files.chainBroken', { line: result.brokenAt })}
          </span>
          {result.head && <span className="ef-mono ef-muted" title={result.head}>{t('journal.files.head')} {result.head.slice(0, 16)}…</span>}
          <span style={{ flex: 1 }} />
          <button type="button" className="ef-btn ef-btn--sm" onClick={exportCsv} disabled={!events.length}>{t('journal.export')}</button>
          <button type="button" className="ef-btn ef-btn--sm" onClick={exportPack} disabled={packing || !events.length}>
            {!canExportEvidence && <svg className="ef-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="5" y="11" width="14" height="9" rx="2" /><path d="M8 11V8a4 4 0 0 1 8 0v3" /></svg>}
            {packing ? t('common.loading') : t('journal.files.pack')}
          </button>
        </div>
      )}
      <div style={{ overflowX: 'auto' }}>
        <table className="ef-table ef-journal">
          <thead>
            <tr>
              <th>{t('journal.time')}</th>
              <th>{t('journal.files.action')}</th>
              <th>{t('journal.actor')}</th>
              <th>{t('journal.files.item')}</th>
              <th>{t('journal.files.scope')}</th>
              <th>{t('journal.origin')}</th>
            </tr>
          </thead>
          <tbody>
            {events.map((ev) => (
              <tr key={ev.line}>
                <td className="ef-mono ef-text-2">{formatTime(ev.ts)}</td>
                <td>
                  <span className="ef-status"><span className="ef-dot" style={{ background: toneOf(ev) }} />{actionLabel(ev.action)}</span>
                  {ev.outcome && ev.outcome !== 'ok' && <span className="ef-chip ef-filetrace__denied" title={ev.detail}>{t('journal.files.refused')}</span>}
                </td>
                <td>
                  {ev.user || '—'}
                  {ev.sessionId > 0 && <span className="ef-muted"> · {t('journal.sessionNo', { id: ev.sessionId })}</span>}
                </td>
                <td className="ef-mono ef-journal__detail" title={ev.detail || undefined}>
                  {ev.file || ev.path || '—'}
                  {ev.fileTarget && <> → {ev.fileTarget}</>}
                  {ev.owner && ev.owner !== ev.user && <span className="ef-muted"> ({t('journal.files.ownedBy', { owner: ev.owner })})</span>}
                  {ev.action === 'share.create' && ev.target && <span className="ef-muted"> → {ev.target}</span>}
                </td>
                <td><span className="ef-chip">{t(`journal.files.scopes.${ev.scope}`)}</span></td>
                <td className="ef-mono ef-muted">{ev.ip || '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {!events.length && (
          <div className="ef-sessempty">
            <p>{state.loading ? t('common.loading') : result ? t('journal.files.none') : t('journal.files.hint')}</p>
          </div>
        )}
      </div>
      {result && (
        <div className="ef-workfoot">
          <span>{t(result.truncated ? 'journal.files.countMore' : 'journal.files.count', { count: events.length })}</span>
          <span style={{ flex: 1 }} />
          <span>{t('journal.files.source')}</span>
        </div>
      )}
    </>
  );
}
