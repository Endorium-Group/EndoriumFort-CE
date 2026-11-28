import React, { lazy, Suspense, useCallback, useEffect, useRef, useState } from 'react';
import { useI18n } from '../../shared/i18n.jsx';
import { fetchResources, fetchSessions, terminateSession } from '../../shared/api.js';
import './desktop.css';

// ─── Native jump host desktop (issue #86) ────────────────────────────────────
// A lightweight desktop drawn by the console: a window manager, a taskbar and
// a few applications built on the bastion's existing building blocks. The
// browser is the Remote Browser Isolation engine (server-side Chromium, only
// pixels reach this page). Everything is disposable: closing the session
// destroys the browser profile, cookies and downloads on the bastion.

const BrowserApp = lazy(() => import('./BrowserApp.jsx'));
const FilesApp = lazy(() => import('./FilesApp.jsx'));
const TerminalApp = lazy(() => import('./TerminalApp.jsx'));

const TASKBAR_H = 44;
const MIN_W = 360;
const MIN_H = 240;

const Icon = ({ name }) => {
  const paths = {
    browser: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zm-9 9h18M12 3c2.5 2.6 3.8 5.6 3.8 9s-1.3 6.4-3.8 9c-2.5-2.6-3.8-5.6-3.8-9S9.5 5.6 12 3z',
    about: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zm0 8v6m0-9.5v.5',
    files: 'M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z',
    terminal: 'M4 5h16v14H4zM7 9l3 3-3 3m5 0h5',
    start: 'M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z',
    power: 'M12 3v8M7.5 6.2a7 7 0 1 0 9 0',
    min: 'M6 18h12',
    max: 'M6 6h12v12H6z',
    restore: 'M8 8h10v10H8zM6 16V6h10',
    close: 'M6 6l12 12M18 6L6 18'
  };
  return (
    <svg className="ef-desk__icon" viewBox="0 0 24 24" aria-hidden="true">
      <path d={paths[name] || paths.about} />
    </svg>
  );
};

// Applications of the desktop. `single`: at most one window (focused when
// launched again). `soon`: listed, not available yet (next steps of #86).
const APPS = [
  { id: 'browser', icon: 'browser', titleKey: 'desk.browser', descKey: 'desk.browserDesc', single: true, w: 1180, h: 760 },
  { id: 'files', icon: 'files', titleKey: 'desk.files', descKey: 'desk.filesDesc', single: true, w: 1040, h: 520 },
  { id: 'terminal', icon: 'terminal', titleKey: 'desk.terminal', descKey: 'desk.terminalDesc', w: 860, h: 520 },
  { id: 'about', icon: 'about', titleKey: 'desk.about', descKey: 'desk.aboutDesc', single: true, w: 460, h: 320 }
];
const appById = (id) => APPS.find((app) => app.id === id);

function useClock() {
  const [now, setNow] = useState(() => new Date());
  useEffect(() => {
    const id = setInterval(() => setNow(new Date()), 15000);
    return () => clearInterval(id);
  }, []);
  return now;
}

const STATUS_TONE = { connected: 'ok', connecting: 'busy', error: 'error', disconnected: 'idle' };

export default function JumpHostDesktop({ sessionId }) {
  const { t, locale } = useI18n();
  const deskRef = useRef(null);
  const nextIdRef = useRef(1);
  const zRef = useRef(10);
  const dragRef = useRef(null);
  const [windows, setWindowsState] = useState([]);
  // Mirror of `windows` readable synchronously (launch decides on it).
  const windowsRef = useRef([]);
  const setWindows = useCallback((update) => {
    const next = typeof update === 'function' ? update(windowsRef.current) : update;
    windowsRef.current = next;
    setWindowsState(next);
  }, []);
  const [dragging, setDragging] = useState(false);
  const [activeId, setActiveId] = useState(0);
  const [menuOpen, setMenuOpen] = useState(false);
  const [phase, setPhase] = useState('running'); // running | ended
  const [meta, setMeta] = useState({});
  const [browserStatus, setBrowserStatus] = useState({ status: 'connecting', message: '' });
  // One RBI connection for the whole desktop (opened by the browser window):
  // the Files window sends through it and listens to it (#182).
  const controlRef = useRef(null);
  const listenersRef = useRef(new Set());
  const subscribe = useCallback((fn) => {
    listenersRef.current.add(fn);
    return () => listenersRef.current.delete(fn);
  }, []);
  const dispatch = useCallback((msg) => { listenersRef.current.forEach((fn) => fn(msg)); }, []);
  // The page asked for a file: from the session folder or from this machine.
  const [picker, setPicker] = useState(null); // {seq, accept, multiple, chosen: Set}
  const [pickerFiles, setPickerFiles] = useState([]);
  useEffect(() => subscribe((msg) => { if (msg.type === 'files') setPickerFiles(Array.isArray(msg.items) ? msg.items : []); }), [subscribe]);
  const onFilePicker = useCallback((seq, accept, multiple) => {
    setPicker({ seq, accept, multiple, chosen: new Set() });
    controlRef.current?.send({ type: 'files-list' });
  }, []);
  const openedAt = useRef(new Date());
  const now = useClock();

  // Same theme as the main window.
  useEffect(() => {
    const dark = localStorage.getItem('endoriumfort_darkmode') === 'true';
    document.documentElement.setAttribute('data-theme', dark ? 'dark' : 'light');
  }, []);

  // Best-effort session details for the taskbar and the "Session" window.
  useEffect(() => {
    let cancelled = false;
    fetchSessions()
      .then((data) => {
        if (cancelled) return;
        const found = (Array.isArray(data?.items) ? data.items : []).find((s) => Number(s.id) === Number(sessionId));
        if (!found) return;
        setMeta(found);
        fetchResources()
          .then((res) => {
            const list = Array.isArray(res?.items) ? res.items : Array.isArray(res) ? res : [];
            const resource = list.find((r) => Number(r.id) === Number(found.resourceId));
            if (!cancelled && resource) setMeta((prev) => ({ ...prev, resourceName: resource.name }));
          })
          .catch(() => {});
      })
      .catch(() => {});
    return () => { cancelled = true; };
  }, [sessionId]);

  const deskSize = () => {
    const el = deskRef.current;
    return { w: el?.clientWidth || window.innerWidth, h: (el?.clientHeight || window.innerHeight) };
  };

  const focusWindow = useCallback((id) => {
    zRef.current += 1;
    const z = zRef.current;
    setWindows((prev) => prev.map((w) => (w.id === id ? { ...w, z, minimized: false } : w)));
    setActiveId(id);
  }, []);

  const launch = useCallback((appId, opts = {}) => {
    const app = appById(appId);
    if (!app || app.soon) return;
    setMenuOpen(false);
    const prev = windowsRef.current;
    const existing = app.single ? prev.find((w) => w.app === appId) : null;
    if (existing) {
      focusWindow(existing.id);
      return;
    }
    {
      const { w: dw, h: dh } = deskSize();
      const count = prev.length;
      const w = Math.min(app.w, dw - 24);
      const h = Math.min(app.h, dh - 24);
      const id = nextIdRef.current++;
      zRef.current += 1;
      const win = {
        id,
        app: appId,
        x: Math.max(8, Math.round((dw - w) / 2) + count * 24),
        y: Math.max(8, Math.round((dh - h) / 3) + count * 24),
        w,
        h,
        z: zRef.current,
        minimized: false,
        maximized: !!opts.maximized
      };
      setWindows([...prev, win]);
      setActiveId(id);
    }
  }, [focusWindow, setWindows]);

  // The desktop opens on the browser, maximised.
  useEffect(() => { launch('browser', { maximized: true }); }, [launch]);

  const closeWindow = (id) => {
    // The browser window holds the session's connection: closing it only
    // hides it (ending the session is the taskbar's job).
    if (windowsRef.current.find((w) => w.id === id)?.app === 'browser') {
      setWindows((prev) => prev.map((w) => (w.id === id ? { ...w, minimized: true } : w)));
      setActiveId((prev) => (prev === id ? 0 : prev));
      return;
    }
    setWindows((prev) => prev.filter((w) => w.id !== id));
    setActiveId((prev) => (prev === id ? 0 : prev));
  };
  const toggleMin = (id) => {
    setWindows((prev) => prev.map((w) => (w.id === id ? { ...w, minimized: !w.minimized } : w)));
    if (activeId === id) setActiveId(0);
  };
  const toggleMax = (id) => setWindows((prev) => prev.map((w) => (w.id === id ? { ...w, maximized: !w.maximized } : w)));

  const onTaskButton = (win) => {
    if (win.minimized || activeId !== win.id) focusWindow(win.id);
    else toggleMin(win.id);
  };

  // ── Move / resize with pointer capture on the desktop layer ──
  const beginDrag = (event, win, mode) => {
    if (event.button !== 0) return;
    if (mode === 'move' && win.maximized) return;
    event.preventDefault();
    focusWindow(win.id);
    dragRef.current = { id: win.id, mode, startX: event.clientX, startY: event.clientY, orig: { x: win.x, y: win.y, w: win.w, h: win.h } };
    deskRef.current?.setPointerCapture?.(event.pointerId);
    setDragging(true);
  };
  const onPointerMove = (event) => {
    const drag = dragRef.current;
    if (!drag) return;
    const dx = event.clientX - drag.startX;
    const dy = event.clientY - drag.startY;
    const { w: dw, h: dh } = deskSize();
    setWindows((prev) => prev.map((w) => {
      if (w.id !== drag.id) return w;
      const o = drag.orig;
      if (drag.mode === 'move') {
        return { ...w, x: Math.min(dw - 80, Math.max(-o.w + 80, o.x + dx)), y: Math.min(dh - 32, Math.max(0, o.y + dy)) };
      }
      const next = { ...w };
      if (drag.mode.includes('e')) next.w = Math.max(MIN_W, Math.min(dw - o.x, o.w + dx));
      if (drag.mode.includes('s')) next.h = Math.max(MIN_H, Math.min(dh - o.y, o.h + dy));
      return next;
    }));
  };
  const endDrag = (event) => {
    if (!dragRef.current) return;
    dragRef.current = null;
    setDragging(false);
    try { deskRef.current?.releasePointerCapture?.(event.pointerId); } catch (_) { /* noop */ }
  };

  const endSession = async () => {
    if (!window.confirm(t('desk.quitConfirm'))) return;
    setWindows([]);
    try { await terminateSession(Number(sessionId)); } catch (_) { /* already ended */ }
    setPhase('ended');
    setTimeout(() => window.close(), 400);
  };

  const fmtTime = (date) => date.toLocaleTimeString(locale === 'fr' ? 'fr-FR' : 'en-GB', { hour: '2-digit', minute: '2-digit' });
  const resourceLabel = meta.resourceName || meta.target || `#${sessionId}`;

  const renderApp = (win) => {
    if (win.app === 'browser') {
      return (
        <Suspense fallback={null}>
          <BrowserApp
            sessionId={sessionId}
            onStatus={(status, message) => setBrowserStatus({ status, message })}
            controlRef={controlRef}
            onMessage={dispatch}
            onFilePicker={onFilePicker}
          />
        </Suspense>
      );
    }
    if (win.app === 'files') {
      return (
        <Suspense fallback={null}>
          <FilesApp control={controlRef} subscribe={subscribe} connected={browserStatus.status === 'connected'} />
        </Suspense>
      );
    }
    if (win.app === 'terminal') {
      return (
        <Suspense fallback={null}>
          <TerminalApp onTitle={(title) => setWindows((prev) => prev.map((w) => (w.id === win.id ? { ...w, title } : w)))} />
        </Suspense>
      );
    }
    if (win.app === 'about') {
      return (
        <div className="ef-desk__about">
          <dl>
            <dt>{t('desk.session')}</dt><dd className="ef-mono">#{sessionId}</dd>
            <dt>{t('desk.resource')}</dt><dd>{meta.resourceName || '—'}</dd>
            <dt>{t('desk.home')}</dt><dd className="ef-mono">{meta.target || '—'}</dd>
            <dt>{t('desk.user')}</dt><dd>{meta.user || '—'}</dd>
            <dt>{t('desk.opened')}</dt><dd>{fmtTime(openedAt.current)}</dd>
          </dl>
          <p className="ef-desk__note">{t('desk.ephemeral')}</p>
        </div>
      );
    }
    return null;
  };

  if (phase === 'ended') {
    return (
      <div className="ef ef-desk ef-desk--ended">
        <div className="ef-desk__ended">{t('desk.ended')}</div>
      </div>
    );
  }

  const visible = windows.filter((w) => !w.minimized);

  return (
    <div className="ef ef-desk" onPointerDown={() => menuOpen && setMenuOpen(false)}>
      <div
        ref={deskRef}
        className="ef-desk__area"
        style={{ bottom: TASKBAR_H }}
        onPointerMove={onPointerMove}
        onPointerUp={endDrag}
        onPointerCancel={endDrag}
      >
        <div className="ef-desk__shortcuts">
          {APPS.map((app) => (
            <button
              key={app.id}
              type="button"
              className={`ef-desk__shortcut${app.soon ? ' is-soon' : ''}`}
              onDoubleClick={() => launch(app.id)}
              onKeyDown={(e) => { if (e.key === 'Enter') launch(app.id); }}
              title={app.soon ? t('desk.soon') : t(app.descKey || app.titleKey)}
              disabled={app.soon}
            >
              <Icon name={app.icon} />
              <span>{t(app.titleKey)}</span>
            </button>
          ))}
        </div>

        {!visible.length && <div className="ef-desk__empty">{t('desk.noWindows')}</div>}

        {windows.map((win) => {
          const app = appById(win.app);
          const style = win.maximized
            ? { left: 0, top: 0, width: '100%', height: '100%', zIndex: win.z }
            : { left: win.x, top: win.y, width: win.w, height: win.h, zIndex: win.z };
          const tone = win.app === 'browser' ? STATUS_TONE[browserStatus.status] || 'idle' : null;
          return (
            <section
              key={win.id}
              className={`ef-desk__win${activeId === win.id ? ' is-active' : ''}${win.maximized ? ' is-max' : ''}${win.minimized ? ' is-min' : ''}`}
              style={style}
              onPointerDown={() => activeId !== win.id && focusWindow(win.id)}
              aria-label={t(app.titleKey)}
              aria-hidden={win.minimized ? 'true' : undefined}
            >
              <header className="ef-desk__bar" onPointerDown={(e) => beginDrag(e, win, 'move')} onDoubleClick={() => toggleMax(win.id)}>
                <Icon name={app.icon} />
                <span className="ef-desk__title">{win.title ? `${t(app.titleKey)} — ${win.title}` : t(app.titleKey)}</span>
                {tone && (
                  <span className={`ef-desk__dot is-${tone}`} title={browserStatus.message || t(`viewer.${browserStatus.status}`)} />
                )}
                {win.app === 'browser' && browserStatus.message && (
                  <span className="ef-desk__msg">{browserStatus.message}</span>
                )}
                <span className="ef-desk__ctl" onPointerDown={(e) => e.stopPropagation()}>
                  <button type="button" onClick={() => toggleMin(win.id)} title={t('desk.minimize')} aria-label={t('desk.minimize')}><Icon name="min" /></button>
                  <button type="button" onClick={() => toggleMax(win.id)} title={win.maximized ? t('desk.restore') : t('desk.maximize')} aria-label={win.maximized ? t('desk.restore') : t('desk.maximize')}><Icon name={win.maximized ? 'restore' : 'max'} /></button>
                  <button type="button" className="is-close" onClick={() => closeWindow(win.id)} title={t('desk.close')} aria-label={t('desk.close')}><Icon name="close" /></button>
                </span>
              </header>
              <div className="ef-desk__body">{renderApp(win)}</div>
              {!win.maximized && (
                <>
                  <span className="ef-desk__grip is-e" onPointerDown={(e) => beginDrag(e, win, 'e')} />
                  <span className="ef-desk__grip is-s" onPointerDown={(e) => beginDrag(e, win, 's')} />
                  <span className="ef-desk__grip is-se" onPointerDown={(e) => beginDrag(e, win, 'se')} />
                </>
              )}
            </section>
          );
        })}
        {/* While a window is dragged, an overlay keeps the remote surface from
            swallowing pointer events. */}
        {dragging && <div className="ef-desk__shield" />}
      </div>

      {picker && (
        <div className="ef-desk__modal" role="dialog" aria-modal="true" aria-label={t('desk.pickTitle')}>
          <div className="ef-desk__modal-panel">
            <h3>{t('desk.pickTitle')}</h3>
            <p className="ef-desk__modal-hint">{t('desk.pickHint')}</p>
            <div className="ef-desk__pick-list">
              {pickerFiles.length === 0 && <p className="ef-files__empty">{t('desk.filesEmpty')}</p>}
              {pickerFiles.map((item) => (
                <label key={item.name} className="ef-desk__pick-item">
                  <input
                    type={picker.multiple ? 'checkbox' : 'radio'}
                    name="ef-pick"
                    checked={picker.chosen.has(item.name)}
                    onChange={(e) => {
                      const chosen = picker.multiple ? new Set(picker.chosen) : new Set();
                      if (e.target.checked) chosen.add(item.name); else chosen.delete(item.name);
                      setPicker({ ...picker, chosen });
                    }}
                  />
                  <span>{item.name}</span>
                </label>
              ))}
            </div>
            <div className="ef-desk__modal-actions">
              <button type="button" className="ef-files__btn" onClick={() => { controlRef.current?.pickLocal(picker.seq, picker.accept, picker.multiple); setPicker(null); }}>
                {t('desk.pickLocal')}
              </button>
              <span className="ef-files__spacer" />
              <button type="button" className="ef-files__btn" onClick={() => { controlRef.current?.send({ type: 'file-pick-cancel', dialogSeq: picker.seq }); setPicker(null); }}>
                {t('desk.pickCancel')}
              </button>
              <button type="button" className="ef-files__btn is-primary" disabled={picker.chosen.size === 0} onClick={() => { controlRef.current?.send({ type: 'files-pick', dialogSeq: picker.seq, names: [...picker.chosen] }); setPicker(null); controlRef.current?.focus(); }}>
                {t('desk.pickUse')}
              </button>
            </div>
          </div>
        </div>
      )}

      <footer className="ef-desk__taskbar" style={{ height: TASKBAR_H }} onPointerDown={(e) => e.stopPropagation()}>
        <button type="button" className={`ef-desk__start${menuOpen ? ' is-open' : ''}`} onClick={() => setMenuOpen((v) => !v)} aria-haspopup="menu" aria-expanded={menuOpen}>
          <Icon name="start" />
          <span>{t('desk.start')}</span>
        </button>
        {menuOpen && (
          <div className="ef-desk__menu" role="menu">
            <div className="ef-desk__menu-head">{t('desk.apps')}</div>
            {APPS.map((app) => (
              <button key={app.id} type="button" role="menuitem" disabled={app.soon} onClick={() => launch(app.id)}>
                <Icon name={app.icon} />
                <span className="ef-desk__menu-label">
                  {t(app.titleKey)}
                  <small>{app.soon ? t('desk.soon') : t(app.descKey || app.titleKey)}</small>
                </span>
              </button>
            ))}
            <div className="ef-desk__menu-sep" />
            <button type="button" role="menuitem" className="is-danger" onClick={endSession}>
              <Icon name="power" />
              <span className="ef-desk__menu-label">{t('desk.quit')}</span>
            </button>
          </div>
        )}
        <div className="ef-desk__tasks">
          {windows.map((win) => {
            const app = appById(win.app);
            return (
              <button
                key={win.id}
                type="button"
                className={`ef-desk__task${activeId === win.id && !win.minimized ? ' is-active' : ''}${win.minimized ? ' is-min' : ''}`}
                onClick={() => onTaskButton(win)}
              >
                <Icon name={app.icon} />
                <span>{win.title || t(app.titleKey)}</span>
              </button>
            );
          })}
        </div>
        <div className="ef-desk__tray">
          <span className="ef-desk__res" title={meta.target || ''}>{t('desk.title')} · {resourceLabel}</span>
          <span className="ef-desk__clock">{fmtTime(now)}</span>
          <button type="button" className="ef-desk__power" onClick={endSession} title={t('desk.quit')} aria-label={t('desk.quit')}>
            <Icon name="power" />
          </button>
        </div>
      </footer>
    </div>
  );
}
