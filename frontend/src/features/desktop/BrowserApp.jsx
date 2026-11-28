import React, { lazy, Suspense, useEffect, useRef, useState } from 'react';
import { useI18n } from '../../shared/i18n.jsx';

// Browser window of the jump host desktop: navigation and address bar drawn
// here, page rendered by the server-side Chromium (RBI surface). Pages the
// site opens (and "new page") are shown over the current one, which comes
// back when they close (the RBI page stack). Every address is checked by the
// bastion against the resource's allowlist; its egress proxy refuses the rest.

const RbiViewerModal = lazy(() => import('../rbi/RbiViewerModal.jsx'));

const NOTICES = {
  'Tab limit reached': 'desk.tabLimit',
  'Only http and https addresses are allowed': 'desk.httpOnly',
  'A file with this name already exists': 'desk.fileExists'
};

// What the operator typed → an absolute URL (https:// when no scheme).
export function normalizeAddress(raw) {
  const value = String(raw || '').trim();
  if (!value) return '';
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) return value;
  if (/^[a-z][a-z0-9+.-]*:/i.test(value) && !/^[^/]+:\d+(\/|$)/.test(value)) return value; // about:, file: … refused by the bastion
  return `https://${value}`;
}

const Glyph = ({ d }) => (
  <svg className="ef-desk__icon" viewBox="0 0 24 24" aria-hidden="true"><path d={d} /></svg>
);

// `controlRef` and `onMessage` come from the desktop, which shares the RBI
// connection with the Files window (#182); `onFilePicker` lets it ask where a
// file for the page comes from.
export default function BrowserApp({ sessionId, onStatus, controlRef: sharedControl, onMessage, onFilePicker }) {
  const { t } = useI18n();
  const ownControl = useRef(null);
  const controlRef = sharedControl || ownControl;
  const toastTimer = useRef(0);
  const [location, setLocation] = useState('');
  const [stacked, setStacked] = useState(0);
  const [address, setAddress] = useState('');
  const [editing, setEditing] = useState(false);
  const [toast, setToast] = useState(null); // {tone, text}

  useEffect(() => {
    if (!editing) setAddress(location && location !== 'about:blank' ? location : '');
  }, [location, editing]);

  useEffect(() => () => window.clearTimeout(toastTimer.current), []);

  const showToast = (tone, text) => {
    window.clearTimeout(toastTimer.current);
    setToast({ tone, text });
    toastTimer.current = window.setTimeout(() => setToast(null), 5000);
  };

  const send = (msg) => controlRef.current?.send(msg);

  const onServerMessage = (msg) => {
    onMessage?.(msg);
    if (msg.type === 'file-stored') {
      showToast('info', t('desk.fileStored', { name: msg.name }));
    } else if (msg.type === 'tabs') {
      setStacked(Number(msg.stacked) || 0);
    } else if (msg.type === 'location') {
      setLocation(String(msg.url || ''));
    } else if (msg.type === 'blocked') {
      const where = msg.port && msg.port !== 443 && msg.port !== 80 ? `${msg.host}:${msg.port}` : msg.host;
      const reason = String(msg.reason || '');
      const key = reason === 'unsafe-address' ? 'desk.blockedUnsafe'
        : reason.startsWith('relay-') ? 'desk.blockedRelay'
          : reason === 'unresolved' || reason === 'connect-failed' ? 'desk.unreachable'
            : 'desk.blocked';
      showToast('error', t(key, { host: where }));
    } else if (msg.type === 'notice') {
      showToast('info', NOTICES[msg.message] ? t(NOTICES[msg.message]) : msg.message);
    }
  };

  const submit = (event) => {
    event.preventDefault();
    const url = normalizeAddress(address);
    if (!url) return;
    send({ type: 'navigate', url });
    setEditing(false);
    event.currentTarget.querySelector('input')?.blur();
    controlRef.current?.focus();
  };

  const navButton = (type, title, d, disabled = false) => (
    <button type="button" className="ef-br__btn" onClick={() => send({ type })} title={title} aria-label={title} disabled={disabled}>
      <Glyph d={d} />
    </button>
  );

  return (
    <div className="ef-br">
      <div className="ef-br__nav">
        {navButton('back', t('desk.back'), 'M15 5l-7 7 7 7')}
        {navButton('forward', t('desk.forward'), 'M9 5l7 7-7 7')}
        {navButton('reload', t('desk.reload'), 'M19 12a7 7 0 1 1-2.05-4.95M19 4v4h-4')}
        {navButton('home', t('desk.home'), 'M4 11l8-7 8 7M6 9.5V20h12V9.5')}
        <form className="ef-br__address" onSubmit={submit}>
          <Glyph d="M7 11V8a5 5 0 0 1 10 0v3M6 11h12v9H6z" />
          <input
            value={address}
            onChange={(e) => setAddress(e.target.value)}
            onFocus={(e) => { setEditing(true); e.target.select(); }}
            onBlur={() => setEditing(false)}
            onKeyDown={(e) => { if (e.key === 'Escape') { setEditing(false); e.currentTarget.blur(); } }}
            placeholder={t('desk.addressPlaceholder')}
            spellCheck={false}
            autoComplete="off"
            aria-label={t('desk.address')}
          />
        </form>
        {stacked > 0 && <span className="ef-br__pages" title={t('desk.pagesHint')}>{t('desk.pages', { n: stacked + 1 })}</span>}
        <button type="button" className="ef-br__btn" onClick={() => send({ type: 'tab-new' })} title={t('desk.newTab')} aria-label={t('desk.newTab')} disabled={stacked >= 7}>
          <Glyph d="M12 5v14M5 12h14" />
        </button>
      </div>
      <div className="ef-br__view">
        <Suspense fallback={null}>
          <RbiViewerModal
            session={{ id: Number(sessionId) }}
            embedded
            onStatus={onStatus}
            onServerMessage={onServerMessage}
            controlRef={controlRef}
            onFilePicker={onFilePicker}
          />
        </Suspense>
        {toast && <div className={`ef-br__toast is-${toast.tone}`} role="status">{toast.text}</div>}
      </div>
    </div>
  );
}
