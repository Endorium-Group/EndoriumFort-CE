import React, { useMemo, useState } from 'react';
import { useI18n } from '../../shared/i18n.jsx';
import { activeSessionFor, tileImage, workspaceGroups, workspaceKind } from './workspace.js';
import './workspace.css';

function KindIcon({ kind }) {
  if (kind === 'drive') {
    return <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3 6.5A1.5 1.5 0 0 1 4.5 5h4l2 2h9A1.5 1.5 0 0 1 21 8.5v9a1.5 1.5 0 0 1-1.5 1.5h-15A1.5 1.5 0 0 1 3 17.5z" /></svg>;
  }
  if (kind === 'web') {
    return <svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9" /><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18" /></svg>;
  }
  return <svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="4" width="18" height="13" rx="1.5" /><path d="M8 21h8M12 17v4" /></svg>;
}

function Tile({ resource, kind, open, busy, onOpen, driveLink }) {
  const { t } = useI18n();
  const image = tileImage(resource);
  return (
    <li>
      <button
        type="button"
        className={`ef-ws-tile${open ? ' ef-ws-tile--open' : ''}${driveLink ? ' ef-ws-tile--with-alt' : ''}`}
        onClick={() => onOpen(resource)}
        disabled={busy}
        aria-busy={busy || undefined}
      >
        <span className={`ef-ws-tile__pic ef-ws-tile__pic--${kind}`}>
          {image ? <img src={image} alt="" /> : <KindIcon kind={kind} />}
        </span>
        <span className="ef-ws-tile__name">{resource.name}</span>
        {resource.description && <span className="ef-ws-tile__desc">{resource.description}</span>}
        <span className="ef-ws-tile__state">
          {busy ? t('workspace.opening') : open ? t('workspace.inUse') : t(`workspace.action.${kind}`)}
        </span>
      </button>
      {driveLink && (
        <a className="ef-ws-tile__alt" href={driveLink} title={t('workspace.openAsDriveHint')}>
          {t('workspace.openAsDrive')}
        </a>
      )}
    </li>
  );
}

// The Workspace portal: one tile per resource the user may open, no console
// vocabulary. Opening goes through the same session path as the console
// (onOpen), so access rules, approvals and the audit trail are unchanged.
// `menu` is the account menu, provided by the app shell. `children`, when
// given, replaces the tiles (a Workspace user's account page); `onHome` then
// makes the brand lead back to them.
export default function WorkspacePage({
  user,
  resources,
  sessions,
  loading,
  error,
  onOpen,
  onHome = null,
  menu = null,
  banner = null,
  // (resource) => endoriumfort:// link mounting a drive natively, or null.
  driveLink = null,
  children = null
}) {
  const { t } = useI18n();
  const groups = useMemo(() => workspaceGroups(resources), [resources]);
  const [busyId, setBusyId] = useState(null);

  const openTile = async (resource) => {
    setBusyId(resource.id);
    try {
      await onOpen(resource, activeSessionFor(resource, sessions, user));
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="ef ef-ws">
      <header className="ef-ws__hdr">
        {onHome ? (
          <a
            className="ef-ws__brand"
            href="/workspace"
            onClick={(event) => {
              if (event.metaKey || event.ctrlKey || event.shiftKey || event.button === 1) return;
              event.preventDefault();
              onHome();
            }}
          >
            <img src="/assets/logo-mark.png" alt="" width="28" height="28" className="ef-logo" />
            {t('workspace.title')}
          </a>
        ) : (
          <span className="ef-ws__brand">
            <img src="/assets/logo-mark.png" alt="" width="28" height="28" className="ef-logo" />
            {t('workspace.title')}
          </span>
        )}
        {menu}
      </header>

      <main className="ef-ws__main">
        {banner}
        {children ? <div className="ef-legacy">{children}</div> : (
          <>
            <h1 className="ef-ws__hello">{t('workspace.hello', { user })}</h1>
            {error && <p className="ef-ws__error" role="alert">{error}</p>}
            {loading && !groups.length ? (
              <p className="ef-muted" role="status">{t('common.loading')}…</p>
            ) : !groups.length ? (
              <div className="ef-ws__empty">
                <h2>{t('workspace.emptyTitle')}</h2>
                <p className="ef-muted">{t('workspace.emptyText')}</p>
              </div>
            ) : (
              groups.map((group) => (
                <section key={group.id} className="ef-ws__group" aria-labelledby={`ws-${group.id}`}>
                  <h2 id={`ws-${group.id}`}>{group.label || t(`workspace.kind.${group.kind}`)}</h2>
                  <ul className="ef-ws__tiles">
                    {group.items.map((resource) => (
                      <Tile
                        key={resource.id}
                        resource={resource}
                        kind={workspaceKind(resource)}
                        open={!!activeSessionFor(resource, sessions, user)}
                        busy={busyId === resource.id}
                        onOpen={openTile}
                        driveLink={driveLink ? driveLink(resource) : null}
                      />
                    ))}
                  </ul>
                </section>
              ))
            )}
          </>
        )}
      </main>
    </div>
  );
}
