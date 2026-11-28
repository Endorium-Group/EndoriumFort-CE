import React, { useEffect, useRef, useState } from 'react';
import { useI18n } from '../../shared/i18n.jsx';
import { createSession, fetchResources, terminateSession } from '../../shared/api.js';
import { translateServerMessage } from '../../shared/serverMessages.js';

// Terminal window of the jump host desktop (#183): an ordinary SSH session
// on a resource the user may reach (same creation, justification, recording
// and audit as from the map), shown in xterm. Closing the window ends it.

const SSH_ERRORS = {
  'Unable to resolve host': 'feedback.sshHostUnknown',
  'Unable to connect': 'feedback.sshUnreachable',
  'SSH handshake failed': 'feedback.sshHandshake',
  'SSH authentication failed': 'feedback.sshAuthFailed',
  'No SSH credential available for this session': 'feedback.sshNoCredential'
};

function storedUser() {
  try {
    return (JSON.parse(localStorage.getItem('endoriumfort_auth') || '{}') || {}).user || '';
  } catch (_) {
    return '';
  }
}

function wsUrl(path) {
  const url = new URL(path, window.location.origin);
  url.protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  return url.toString();
}

// The bastion holds the credential (vaulted secret, broker, temporary
// account): nothing to type.
export const bastionInjects = (resource) =>
  !!resource?.hasCredentials || (resource?.credentialSource || 'vaulted') !== 'vaulted';

export default function TerminalApp({ onTitle }) {
  const { t } = useI18n();
  const hostRef = useRef(null);
  const termRef = useRef(null);
  const fitRef = useRef(null);
  const socketRef = useRef(null);
  const sessionRef = useRef(null);
  const [resources, setResources] = useState(null);
  const [form, setForm] = useState({ id: '', reason: '', ticket: '', password: '' });
  const [phase, setPhase] = useState('pick'); // pick | connecting | live | closed | error
  const [error, setError] = useState('');

  useEffect(() => {
    let cancelled = false;
    fetchResources()
      .then((res) => {
        const list = Array.isArray(res?.items) ? res.items : Array.isArray(res) ? res : [];
        const ssh = list.filter((r) => String(r.protocol).toLowerCase() === 'ssh');
        if (!cancelled) {
          setResources(ssh);
          if (ssh.length === 1) setForm((f) => ({ ...f, id: String(ssh[0].id) }));
        }
      })
      .catch(() => { if (!cancelled) setResources([]); });
    return () => { cancelled = true; };
  }, []);

  // Closing the window ends the SSH session.
  useEffect(() => () => {
    try { socketRef.current?.close(1000); } catch (_) { /* noop */ }
    if (sessionRef.current) terminateSession(sessionRef.current).catch(() => {});
    termRef.current?.dispose();
  }, []);

  // Refit on window resize / maximise.
  useEffect(() => {
    if (!hostRef.current) return undefined;
    const observer = new ResizeObserver(() => {
      const term = termRef.current;
      if (!term || !fitRef.current) return;
      try { fitRef.current.fit(); } catch (_) { return; }
      const ws = socketRef.current;
      if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }));
    });
    observer.observe(hostRef.current);
    return () => observer.disconnect();
  }, [phase]);

  const resource = (resources || []).find((r) => String(r.id) === String(form.id)) || null;
  const needsPassword = resource && !bastionInjects(resource);
  const needsReason = !!resource?.requireAccessJustification;
  const needsApproval = !!resource?.requireDualApproval;

  const connect = async (event) => {
    event.preventDefault();
    if (!resource) return;
    setError('');
    setPhase('connecting');
    let session;
    try {
      session = await createSession({
        resourceId: resource.id,
        target: resource.target,
        user: resource.sshUsername || storedUser(),
        protocol: 'ssh',
        port: resource.port,
        justification: form.reason.trim(),
        ticketId: form.ticket.trim()
      });
    } catch (err) {
      setPhase('pick');
      setError(translateServerMessage(err.message) || err.message || t('feedback.sshError'));
      return;
    }
    sessionRef.current = session.id;
    onTitle?.(resource.name);
    const [{ Terminal }, { FitAddon }] = await Promise.all([import('@xterm/xterm'), import('@xterm/addon-fit')]);
    const term = new Terminal({
      fontFamily: '"Cascadia Mono", Consolas, "IBM Plex Mono", monospace',
      fontSize: 13,
      lineHeight: 1.2,
      cursorBlink: true,
      theme: { background: '#101216', foreground: '#d4d7dc', cursor: '#d4d7dc', selectionBackground: '#3a64f055' }
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(hostRef.current);
    try { fit.fit(); } catch (_) { /* measured on the next resize */ }
    termRef.current = term;
    fitRef.current = fit;

    const ws = new WebSocket(wsUrl('/api/ws/ssh'));
    ws.binaryType = 'arraybuffer';
    socketRef.current = ws;
    let opened = false;
    ws.addEventListener('open', () => {
      opened = true;
      setPhase('live');
      ws.send(JSON.stringify({ type: 'start', sessionId: session.id, password: needsPassword ? form.password : '', cols: term.cols, rows: term.rows }));
      setForm((f) => ({ ...f, password: '' }));
      term.onData((data) => {
        if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: 'input', data: data.replace(/\x7f/g, '\b') }));
      });
      term.focus();
    });
    ws.addEventListener('message', (e) => {
      if (typeof e.data === 'string') {
        try {
          const msg = JSON.parse(e.data);
          if (msg.type === 'error') {
            setPhase('error');
            setError(SSH_ERRORS[msg.message] ? t(SSH_ERRORS[msg.message]) : translateServerMessage(msg.message) || t('feedback.sshError'));
          } else if (msg.type === 'status' && msg.message === 'SSH closed') {
            setPhase('closed');
          }
        } catch (_) {
          term.write(e.data);
        }
        return;
      }
      term.write(new TextDecoder().decode(e.data));
    });
    ws.addEventListener('close', () => {
      setPhase((p) => (p === 'error' ? p : opened ? 'closed' : 'error'));
      if (!opened) setError(t('feedback.sshRejected'));
    });
  };

  if (phase === 'pick') {
    return (
      <div className="ef-term">
        <form className="ef-term__form" onSubmit={connect}>
          <h3>{t('desk.termTitle')}</h3>
          {resources === null && <p className="ef-files__empty">{t('desk.termLoading')}</p>}
          {resources && resources.length === 0 && <p className="ef-files__empty">{t('desk.termNone')}</p>}
          {resources && resources.length > 0 && (
            <>
              <label>
                {t('desk.termResource')}
                <select className="ef-input" value={form.id} onChange={(e) => setForm({ ...form, id: e.target.value })} required>
                  <option value="">—</option>
                  {resources.map((r) => <option key={r.id} value={r.id}>{r.name} ({r.target})</option>)}
                </select>
              </label>
              {needsApproval && <p className="ef-term__warn">{t('desk.termApproval')}</p>}
              {needsReason && (
                <>
                  <label>
                    {t('desk.termReason')}
                    <input className="ef-input" value={form.reason} onChange={(e) => setForm({ ...form, reason: e.target.value })} required />
                  </label>
                  <label>
                    {t('desk.termTicket')}
                    <input className="ef-input" value={form.ticket} onChange={(e) => setForm({ ...form, ticket: e.target.value })} />
                  </label>
                </>
              )}
              {needsPassword && (
                <label>
                  {t('desk.termPassword', { user: resource.sshUsername || storedUser() })}
                  <input className="ef-input" type="password" autoComplete="off" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} required />
                </label>
              )}
              {error && <p className="ef-term__error" role="alert">{error}</p>}
              <div className="ef-term__actions">
                <button type="submit" className="ef-files__btn is-primary" disabled={!resource || needsApproval}>{t('desk.termConnect')}</button>
              </div>
            </>
          )}
        </form>
      </div>
    );
  }

  return (
    <div className="ef-term is-live">
      {(phase === 'connecting' || phase === 'closed' || phase === 'error') && (
        <div className={`ef-term__status${phase === 'error' ? ' is-error' : ''}`}>
          {phase === 'connecting' ? t('desk.termConnecting') : phase === 'closed' ? t('desk.termClosed') : error}
        </div>
      )}
      <div ref={hostRef} className="ef-term__screen" />
    </div>
  );
}
