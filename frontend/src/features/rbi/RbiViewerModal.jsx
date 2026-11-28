import React, { useEffect, useRef, useState } from 'react';
import { useI18n } from '../../shared/i18n.jsx';
import ViewerFrame from '../../shared/ui/ViewerFrame.jsx';
import { translateServerMessage } from '../../shared/serverMessages.js';

// Remote Browser Isolation viewer (core / CE). Streams a server-side headless
// Chromium as JPEG frames over /api/ws/rbi and forwards mouse/keyboard back as
// normalized events. The target site never reaches the operator's browser —
// only pixels do.

function buildRbiWebSocketUrl() {
  const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const url = new URL('/api/ws/rbi', window.location.origin);
  url.protocol = protocol;
  return url.toString();
}

// CSS -> CDP modifier bitmask (Alt=1, Ctrl=2, Meta=4, Shift=8).
function modifiersOf(e) {
  return (e.altKey ? 1 : 0) | (e.ctrlKey ? 2 : 0) | (e.metaKey ? 4 : 0) | (e.shiftKey ? 8 : 0);
}

function cdpButton(button) {
  if (button === 0) return 'left';
  if (button === 1) return 'middle';
  if (button === 2) return 'right';
  return 'none';
}

// The primary button held during a move, from the MouseEvent `buttons` bitmask
// (1 = left, 2 = right, 4 = middle). Reported on every move so the remote can
// tell a drag from a hover.
function heldButton(buttons) {
  if (buttons & 1) return 'left';
  if (buttons & 2) return 'right';
  if (buttons & 4) return 'middle';
  return 'none';
}

// Keys forwarded as key events (navigation / editing / function keys). Everything
// else that produces text is captured as composed text via the hidden input's
// `input`/composition events — robust to layouts (AZERTY), AltGr, dead keys, IME.
const CONTROL_KEYS = new Set([
  'Enter', 'Tab', 'Backspace', 'Delete', 'Escape', 'Insert',
  'ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight',
  'Home', 'End', 'PageUp', 'PageDown',
  'F1', 'F2', 'F3', 'F4', 'F5', 'F6', 'F7', 'F8', 'F9', 'F10', 'F11', 'F12',
]);

// Server messages (rbi.cc) shown to the operator in the interface language.
const SERVER_MESSAGES = {
  'browser closed': 'viewer.msg.browserClosed',
  'Server at RBI capacity, retry shortly': 'viewer.msg.capacity',
  'Session not found': 'viewer.msg.sessionNotFound',
  'Forbidden': 'viewer.msg.forbidden',
  'RBI only applies to http/https resources': 'viewer.msg.httpOnly',
  'download blocked by policy': 'viewer.msg.downloadBlocked',
  'Upload blocked by policy': 'viewer.msg.uploadBlocked',
  'Paste blocked by policy': 'viewer.msg.pasteBlocked',
  'copy blocked by policy': 'viewer.msg.copyBlocked',
  'Upload exceeds size limit': 'viewer.msg.uploadTooBig',
  'File upload requires the tiles engine': 'viewer.msg.uploadEngine',
  'upload complete': 'viewer.msg.uploadDone'
};

// `embedded`: render only the remote surface, filling its parent (used by the
// jump host desktop, which draws its own window chrome). `onStatus` reports
// connection changes to that host, `onServerMessage` gets the jump host
// messages (tabs, blocked, notice) and `controlRef.current.send` sends its
// commands (navigate, tab-new, …).
// `onFilePicker(seq, accept, multiple)`: the host asks where the file comes
// from (jump host session folder, #182) instead of opening the local picker
// at once; it calls `controlRef.current.pickLocal` for a local file.
export default function RbiViewerModal({ session, onClose, fullscreen = false, embedded = false, onStatus, onServerMessage, controlRef, onFilePicker }) {
  const { t } = useI18n();
  const canvasRef = useRef(null);
  const shellRef = useRef(null);
  const wsRef = useRef(null);
  const clickCountRef = useRef(0);
  const lastMoveRef = useRef(0);
  const uploadIdRef = useRef(1);
  const downloadsRef = useRef(new Map());
  const fileInputRef = useRef(null);
  const pendingDialogRef = useRef(0);
  const handlersRef = useRef({});
  const keyInputRef = useRef(null);   // hidden textarea capturing composed text
  const composingRef = useRef(false); // IME composition in progress
  const [status, setStatus] = useState('connecting');
  const [statusMessage, setStatusMessage] = useState('');
  const [caps, setCaps] = useState({ fileTransfer: !session?.viewToken, clipboardPaste: !session?.viewToken });
  const [transfer, setTransfer] = useState(null);  // {dir:'up'|'down', name, pct} | null
  // A JavaScript dialog of the isolated page (alert/confirm/prompt), answered
  // here: the page waits for it (#110).
  const [jsDialog, setJsDialog] = useState(null);  // {kind, message, value} | null
  // Pages waiting under the one shown (popups, new tabs the page opened).
  const [stacked, setStacked] = useState(0);
  // Text copied in the isolated page (#181): written to the local clipboard;
  // `pending` when the browser wants a click first.
  const [clip, setClip] = useState(null); // {text, pending}
  const clipTimer = useRef(0);

  useEffect(() => { onStatus?.(status, statusMessage); }, [status, statusMessage]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (!session?.id) return undefined;
    const ws = new WebSocket(buildRbiWebSocketUrl());
    ws.binaryType = 'arraybuffer';
    wsRef.current = ws;

    const sizeOf = () => {
      const el = shellRef.current;
      const w = Math.max(320, Math.min(1920, Math.round(el?.clientWidth || 1280)));
      const h = Math.max(240, Math.min(1200, Math.round(el?.clientHeight || 800)));
      return { width: w, height: h };
    };

    ws.onopen = () => {
      const { width, height } = sizeOf();
      // A view-only document (#106) starts from its one-time view token.
      ws.send(JSON.stringify(session.viewToken
        ? { type: 'start', view: session.viewToken, width, height }
        : { type: 'start', sessionId: session.id, width, height }));
    };

    ws.onmessage = (event) => {
      if (typeof event.data === 'string') {
        try {
          const msg = JSON.parse(event.data);
          if (msg.type === 'error') {
            setStatus('error');
            setStatusMessage(SERVER_MESSAGES[msg.message] ? t(SERVER_MESSAGES[msg.message]) : translateServerMessage(msg.message) || t('viewer.error'));
          } else if (msg.type === 'tabs') {
            setStacked(Number(msg.stacked) || 0);
            handlersRef.current.onServerMessage?.(msg);
          } else if (msg.type === 'blocked' || msg.type === 'notice' || msg.type === 'location' || msg.type === 'files' || msg.type === 'file-stored' || String(msg.type).startsWith('drive-')) {
            handlersRef.current.onServerMessage?.(msg);
          } else if (msg.type === 'dialog') {
            setJsDialog({ kind: msg.kind || 'alert', message: msg.message || '', value: msg.default || '' });
          } else if (msg.type === 'clipboard') {
            handlersRef.current.receiveCopy?.(String(msg.text || ''));
          } else if (msg.type === 'status') {
            if (msg.message === 'connected') {
              setStatus('connected');
              setStatusMessage('');
            } else {
              setStatusMessage(SERVER_MESSAGES[msg.message] ? t(SERVER_MESSAGES[msg.message]) : translateServerMessage(msg.message) || '');
            }
          }
        } catch (_) {
          /* ignore */
        }
        return;
      }
      // Binary frame. Two engines share this channel, discriminated by the first
      // byte: a full JPEG starts with 0xFF (MJPEG/CDP engine); the "tiles" engine
      // sends [u8 type][payload] where type is 1 (tile) or 2 (surface-info).
      const bytes = new Uint8Array(event.data);
      if (bytes.length === 0) return;
      if (status !== 'connected') setStatus('connected');

      // Transfer frames (not pixels): 4=file-dialog, 5/6/7=download begin/chunk/end.
      const t0 = bytes[0];
      if (t0 === 4 || t0 === 5 || t0 === 6 || t0 === 7) {
        const d = new DataView(event.data, 1);
        if (t0 === 4) {
          // [u32 seq][u8 mode][u8 multiple][u16 acceptLen][accept]
          if (d.byteLength < 8) return;
          const seq = d.getUint32(0);
          const multiple = d.getUint8(5) === 1;
          const acceptLen = d.getUint16(6);
          let accept = '';
          if (d.byteLength >= 8 + acceptLen) {
            accept = new TextDecoder().decode(new Uint8Array(event.data, 1 + 8, acceptLen));
          }
          if (handlersRef.current.onFilePicker) handlersRef.current.onFilePicker(seq, accept, multiple);
          else handlersRef.current.triggerFilePicker?.(seq, accept, multiple);
          return;
        }
        if (d.byteLength < 4) return;
        const id = d.getUint32(0);
        if (t0 === 5) {
          const size = Number(d.getBigUint64(4));
          const nameLen = d.getUint16(12);
          const name = new TextDecoder().decode(new Uint8Array(event.data, 1 + 14, nameLen));
          downloadsRef.current.set(id, { name, size, chunks: [], got: 0 });
          setTransfer({ dir: 'down', name, pct: size ? 0 : null });
        } else if (t0 === 6) {
          const entry = downloadsRef.current.get(id);
          if (!entry) return;
          const chunk = new Uint8Array(event.data.slice(1 + 4));
          entry.chunks.push(chunk);
          entry.got += chunk.byteLength;
          if (entry.size) setTransfer({ dir: 'down', name: entry.name, pct: Math.round((entry.got / entry.size) * 100) });
        } else if (t0 === 7) {
          const entry = downloadsRef.current.get(id);
          downloadsRef.current.delete(id);
          if (!entry) return;
          const blob = new Blob(entry.chunks, { type: 'application/octet-stream' });
          const url = URL.createObjectURL(blob);
          const a = document.createElement('a');
          a.href = url;
          a.download = entry.name || 'download.bin';
          document.body.appendChild(a);
          a.click();
          a.remove();
          setTimeout(() => URL.revokeObjectURL(url), 10000);
          setTransfer(null);
        }
        return;
      }

      const ctx = canvasRef.current?.getContext('2d');
      if (!ctx) return;

      if (bytes[0] === 0xff) {
        // Full-frame JPEG (CDP engine): draw scaled to fill the canvas.
        createImageBitmap(new Blob([bytes], { type: 'image/jpeg' })).then((bmp) => {
          const cv = canvasRef.current;
          if (!cv) return;
          if (cv.width !== bmp.width || cv.height !== bmp.height) {
            cv.width = bmp.width; cv.height = bmp.height;
          }
          ctx.drawImage(bmp, 0, 0);
          bmp.close && bmp.close();
        }).catch(() => {});
        return;
      }

      const type = bytes[0];
      const dv = new DataView(event.data, 1);
      if (type === 2) {
        // surface-info: [u16 w][u16 h]
        if (dv.byteLength < 4) return;
        const w = dv.getUint16(0), h = dv.getUint16(1 * 2);
        const cv = canvasRef.current;
        if (cv && (cv.width !== w || cv.height !== h)) { cv.width = w; cv.height = h; }
        return;
      }
      if (type === 1) {
        // tile: [u16 x][u16 y][u16 w][u16 h][u8 format][image bytes]
        if (dv.byteLength < 9) return;
        const x = dv.getUint16(0), y = dv.getUint16(2);
        const w = dv.getUint16(4), h = dv.getUint16(6);
        const format = dv.getUint8(8);
        const imgBytes = new Uint8Array(event.data, 1 + 9);
        if (format === 2) {
          // raw RGBA
          if (imgBytes.length < w * h * 4) return;
          const data = new Uint8ClampedArray(imgBytes.buffer, imgBytes.byteOffset, w * h * 4);
          ctx.putImageData(new ImageData(data, w, h), x, y);
        } else {
          const mime = format === 1 ? 'image/webp' : 'image/jpeg';
          createImageBitmap(new Blob([imgBytes], { type: mime })).then((bmp) => {
            const c = canvasRef.current?.getContext('2d');
            if (c) c.drawImage(bmp, x, y);
            bmp.close && bmp.close();
          }).catch(() => {});
        }
      }
    };

    ws.onclose = () => {
      setStatus((prev) => (prev === 'error' ? prev : 'disconnected'));
    };
    ws.onerror = () => {
      setStatus('error');
    };

    // Resize → re-issue device metrics + screencast, debounced.
    let resizeTimer = null;
    const observer = new ResizeObserver(() => {
      if (resizeTimer) clearTimeout(resizeTimer);
      resizeTimer = setTimeout(() => {
        if (ws.readyState === WebSocket.OPEN) {
          const { width, height } = sizeOf();
          ws.send(JSON.stringify({ type: 'resize', width, height }));
        }
      }, 250);
    });
    if (shellRef.current) observer.observe(shellRef.current);

    return () => {
      observer.disconnect();
      if (resizeTimer) clearTimeout(resizeTimer);
      try { ws.close(1000); } catch (_) { /* noop */ }
      wsRef.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [session?.id]);

  // Best-effort capability probe: gate the drag-drop / paste UI to what this
  // deployment's engine supports (file transfer needs the tiles engine). The
  // backend is the real gate; defaults stay permissive if the probe fails.
  useEffect(() => {
    let token = '';
    try {
      const saved = localStorage.getItem('endoriumfort_auth');
      if (saved) token = (JSON.parse(saved) || {}).token || '';
    } catch (_) { /* ignore */ }
    let cancelled = false;
    fetch('/api/rbi/capabilities', {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      credentials: 'same-origin',
    })
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (cancelled || !data) return;
        setCaps({
          fileTransfer: data.fileTransfer !== false && !session?.viewToken,
          clipboardPaste: data.clipboardPaste !== false && !session?.viewToken,
        });
      })
      .catch(() => { /* keep permissive defaults */ });
    return () => { cancelled = true; };
  }, []);

  // Grab keyboard focus once connected so typing works without a click first.
  useEffect(() => {
    if (status !== 'connected') return undefined;
    const id = setTimeout(() => { try { keyInputRef.current?.focus({ preventScroll: true }); } catch (_) { keyInputRef.current?.focus(); } }, 60);
    return () => clearTimeout(id);
  }, [status]);

  const send = (obj) => {
    const ws = wsRef.current;
    if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(obj));
  };
  handlersRef.current.onServerMessage = onServerMessage;
  handlersRef.current.onFilePicker = onFilePicker;

  // ── Clipboard, page → operator (#181) ──
  const showClip = (next, ms) => {
    window.clearTimeout(clipTimer.current);
    setClip(next);
    if (ms) clipTimer.current = window.setTimeout(() => setClip(null), ms);
  };
  const writeClip = (text) => {
    if (!navigator.clipboard?.writeText) return Promise.reject(new Error('no clipboard'));
    return navigator.clipboard.writeText(text);
  };
  handlersRef.current.receiveCopy = (text) => {
    if (!text) return;
    writeClip(text)
      .then(() => showClip({ text, pending: false }, 1800))
      .catch(() => showClip({ text, pending: true }, 15000));
  };
  const copyPending = () => {
    if (!clip) return;
    writeClip(clip.text).then(() => showClip({ text: clip.text, pending: false }, 1500)).catch(() => {});
    focusKeyInput();
  };
  if (controlRef) {
    controlRef.current = {
      send,
      focus: () => focusKeyInput(),
      uploadFile: (file, opts) => handlersRef.current.uploadFile?.(file, opts),
      pickLocal: (seq, accept, multiple) => handlersRef.current.triggerFilePicker?.(seq, accept, multiple),
    };
  }

  // ── File transfer (upload hôte → cible) ──
  // Stream a File to the isolated browser as binary chunks over the same WS:
  // begin (JSON) → [u8 0x10][u32 id][bytes] chunks (with backpressure) → end.
  async function uploadFile(file, opts = {}) {
    const ws = wsRef.current;
    if (!ws || ws.readyState !== WebSocket.OPEN) return;
    const id = (uploadIdRef.current++) >>> 0;
    send({ type: 'upload-begin', id, name: file.name, size: file.size, ...opts });
    const CHUNK = 256 * 1024;
    let off = 0;
    setTransfer({ dir: 'up', name: file.name, pct: 0 });
    try {
      while (off < file.size) {
        while (ws.bufferedAmount > 8 * 1024 * 1024) {
          // eslint-disable-next-line no-await-in-loop
          await new Promise((r) => setTimeout(r, 15));
          if (ws.readyState !== WebSocket.OPEN) return;
        }
        // eslint-disable-next-line no-await-in-loop
        const slice = await file.slice(off, off + CHUNK).arrayBuffer();
        const frame = new Uint8Array(5 + slice.byteLength);
        frame[0] = 0x10;
        new DataView(frame.buffer).setUint32(1, id);
        frame.set(new Uint8Array(slice), 5);
        ws.send(frame);
        off += slice.byteLength;
        setTransfer({ dir: 'up', name: file.name, pct: Math.round((off / Math.max(1, file.size)) * 100) });
      }
      send({ type: 'upload-end', id });
    } catch (_) {
      send({ type: 'upload-cancel', id });
    } finally {
      setTimeout(() => setTransfer(null), 1200);
    }
  }
  handlersRef.current.uploadFile = uploadFile;

  // The isolated page opened a file picker (e.g. ESXi "Upload"): open a local
  // picker and stream the chosen file back as the dialog's completion.
  function triggerFilePicker(seq, accept, multiple) {
    pendingDialogRef.current = seq;
    const input = fileInputRef.current;
    if (!input) { send({ type: 'file-pick-cancel', dialogSeq: seq }); return; }
    input.value = '';
    input.accept = accept || '';
    input.multiple = !!multiple;
    input.click();
  }
  handlersRef.current.triggerFilePicker = triggerFilePicker;

  const onFileInputChange = (e) => {
    const seq = pendingDialogRef.current;
    pendingDialogRef.current = 0;
    const files = Array.from(e.target.files || []);
    if (!files.length) { send({ type: 'file-pick-cancel', dialogSeq: seq }); return; }
    // One after the other: the page gets them all once the last is in.
    (async () => {
      for (const f of files) {
        // eslint-disable-next-line no-await-in-loop
        await uploadFile(f, { dialogSeq: seq, count: files.length });
      }
    })();
  };

  const answerDialog = (accept) => {
    const d = jsDialog;
    setJsDialog(null);
    if (!d) return;
    send({ type: 'dialog-answer', accept, text: d.kind === 'prompt' ? d.value : '' });
    setTimeout(() => keyInputRef.current?.focus({ preventScroll: true }), 0);
  };
  const onFileInputCancel = () => {
    const seq = pendingDialogRef.current;
    pendingDialogRef.current = 0;
    if (seq) send({ type: 'file-pick-cancel', dialogSeq: seq });
  };

  // ── Keyboard text capture (hidden textarea) ──
  // The textarea is kept empty: we read what the browser *composed* — which
  // already accounts for layout (AZERTY), Shift, AltGr, dead keys/accents and
  // IME — forward it as `text`, then reset. Control keys go through onKeyDown.
  const focusKeyInput = () => {
    const el = keyInputRef.current;
    if (el && document.activeElement !== el) {
      try { el.focus({ preventScroll: true }); } catch (_) { el.focus(); }
    }
  };
  const flushText = () => {
    const el = keyInputRef.current;
    if (!el) return;
    const text = el.value;
    el.value = '';
    if (text) send({ type: 'text', text });
  };
  const onTextInput = () => { if (!composingRef.current) flushText(); };
  const onCompositionStart = () => { composingRef.current = true; };
  const onCompositionEnd = () => { composingRef.current = false; flushText(); };
  const onKbPaste = (e) => {
    e.preventDefault();
    if (!caps.clipboardPaste) return;
    const text = e.clipboardData?.getData('text') || '';
    if (text) send({ type: 'paste', text });
  };

  const onDragOver = (e) => {
    if (!caps.fileTransfer) return;
    e.preventDefault();
    if (e.dataTransfer) e.dataTransfer.dropEffect = 'copy';
  };
  const onDrop = (e) => {
    if (!caps.fileTransfer) return;
    e.preventDefault();
    const files = Array.from(e.dataTransfer?.files || []);
    if (!files.length) return;
    const { x, y } = normPoint(e);
    files.forEach((f) => uploadFile(f, { drop: true, x, y }));
  };

  const normPoint = (e) => {
    const rect = canvasRef.current?.getBoundingClientRect();
    if (!rect || rect.width === 0 || rect.height === 0) return { x: 0, y: 0 };
    return {
      x: Math.min(1, Math.max(0, (e.clientX - rect.left) / rect.width)),
      y: Math.min(1, Math.max(0, (e.clientY - rect.top) / rect.height)),
    };
  };

  const onMouseMove = (e) => {
    // Throttle pointer moves to ~60 Hz: raw mousemove can fire hundreds of times
    // per second, and each becomes a server-side CDP Input dispatch. Coalescing
    // cuts WS traffic + server CPU without perceptible loss.
    const now = performance.now();
    if (now - lastMoveRef.current < 16) return;
    lastMoveRef.current = now;
    const { x, y } = normPoint(e);
    // The held buttons have to travel with the move. Without them the remote
    // browser reads every move as a hover, so a press-drag-release never
    // becomes a selection — it just moves the cursor.
    send({ type: 'mouse', event: 'move', x, y, button: heldButton(e.buttons), buttons: e.buttons });
  };
  const onMouseDown = (e) => {
    focusKeyInput();
    clickCountRef.current = e.detail || 1;
    // Keep receiving moves when the drag runs past the edge of the canvas,
    // and the release even if it happens outside: otherwise the remote is
    // left believing the button is still down.
    try { e.currentTarget.setPointerCapture?.(e.nativeEvent?.pointerId ?? 1); } catch (_) { /* not a pointer event */ }
    const { x, y } = normPoint(e);
    send({ type: 'mouse', event: 'down', x, y, button: cdpButton(e.button), buttons: e.buttons, clickCount: clickCountRef.current });
  };
  const onMouseUp = (e) => {
    try { e.currentTarget.releasePointerCapture?.(e.nativeEvent?.pointerId ?? 1); } catch (_) { /* not a pointer event */ }
    // The click's default action gives the focus to the surface, after
    // onMouseDown: the hidden field takes it back, or shortcuts (Ctrl+S,
    // Ctrl+F…) would not reach the page (#110).
    focusKeyInput();
    const { x, y } = normPoint(e);
    send({ type: 'mouse', event: 'up', x, y, button: cdpButton(e.button), buttons: e.buttons, clickCount: clickCountRef.current });
  };
  const onWheel = (e) => {
    const { x, y } = normPoint(e);
    send({ type: 'mouse', event: 'wheel', x, y, button: 'none', deltaX: e.deltaX, deltaY: e.deltaY });
  };
  const onContextMenu = (e) => e.preventDefault();

  // Only control/navigation/shortcut keys are forwarded as key events; printable
  // text is handled by the hidden textarea (onTextInput). AltGr (Ctrl+Alt) is NOT
  // treated as a shortcut so AZERTY symbols (@ # [ ] { } € \\ …) type normally.
  const classifyKey = (e) => {
    const altGr = typeof e.getModifierState === 'function' && e.getModifierState('AltGraph');
    const shortcut = (e.ctrlKey || e.metaKey) && !altGr;
    const pasteCombo = shortcut && caps.clipboardPaste && (e.key === 'v' || e.key === 'V');
    return { shortcut, pasteCombo, forward: CONTROL_KEYS.has(e.key) || shortcut };
  };
  const onKeyDown = (e) => {
    const { forward, pasteCombo } = classifyKey(e);
    if (pasteCombo) return;  // let the native paste event fire (onKbPaste)
    if (forward) {
      e.preventDefault();
      send({ type: 'key', event: 'down', key: e.key, code: e.code, keyCode: e.keyCode || 0, modifiers: modifiersOf(e) });
    }
    // else: text key → the textarea receives it; onTextInput forwards the text.
  };
  const onKeyUp = (e) => {
    const { forward, pasteCombo } = classifyKey(e);
    if (pasteCombo) return;
    if (forward) {
      e.preventDefault();
      send({ type: 'key', event: 'up', key: e.key, code: e.code, keyCode: e.keyCode || 0, modifiers: modifiersOf(e) });
    }
  };

  const statusLabel =
    status === 'connected' ? t('viewer.connected')
    : status === 'disconnected' ? t('viewer.disconnected')
    : status === 'error' ? t('viewer.error')
    : t('viewer.connecting');
  const tone = status === 'connected' ? 'ok' : status === 'error' ? 'error' : status === 'connecting' ? 'busy' : 'idle';

  const surface = (
    <div
      ref={shellRef}
      className="ef-viewer__surface"
      tabIndex={-1}
      onMouseMove={onMouseMove}
      onMouseDown={onMouseDown}
      onMouseUp={onMouseUp}
      onWheel={onWheel}
      onContextMenu={onContextMenu}
      onDragOver={onDragOver}
      onDrop={onDrop}
      style={fullscreen || embedded ? { position: 'relative', width: '100%', height: '100%', flex: 1 } : undefined}
    >
      <canvas
        ref={canvasRef}
        style={{ width: '100%', height: '100%', objectFit: 'contain', display: 'block', userSelect: 'none' }}
      />
      {/* Hidden, always-empty capture field: owns keyboard focus so the browser
          composes text (layout/AltGr/dead keys/IME) for us. pointer-events:none
          lets clicks reach the canvas; we focus it programmatically on mousedown. */}
      <textarea
        ref={keyInputRef}
        onKeyDown={onKeyDown}
        onKeyUp={onKeyUp}
        onInput={onTextInput}
        onCompositionStart={onCompositionStart}
        onCompositionEnd={onCompositionEnd}
        onPaste={onKbPaste}
        autoCapitalize="none"
        autoCorrect="off"
        autoComplete="off"
        spellCheck={false}
        aria-hidden="true"
        tabIndex={-1}
        style={{
          position: 'absolute', inset: 0, width: '100%', height: '100%',
          opacity: 0, border: 'none', resize: 'none', padding: 0, margin: 0,
          pointerEvents: 'none', caretColor: 'transparent', color: 'transparent',
          background: 'transparent', overflow: 'hidden', whiteSpace: 'pre',
        }}
      />
    </div>
  );

  // Decoration-free transfer affordances: a hidden picker (driven by the isolated
  // page's file dialog) + a transient progress toast for up/downloads.
  const transferUi = (
    <>
      <input
        ref={fileInputRef}
        type="file"
        style={{ display: 'none' }}
        onChange={onFileInputChange}
        onCancel={onFileInputCancel}
      />
      {clip && (
        clip.pending ? (
          <button type="button" className="ef-viewer__toast ef-viewer__toast--action" onClick={copyPending}>
            {t('viewer.clipPending', { n: clip.text.length })}
          </button>
        ) : (
          <div className="ef-viewer__toast" role="status">{t('viewer.clipCopied')}</div>
        )
      )}
      {stacked > 0 && (
        <button
          type="button"
          className="ef-viewer__closetab"
          onClick={() => send({ type: 'close-tab' })}
          title={t('viewer.closeTabHint')}
        >
          {t('viewer.closeTab')}
        </button>
      )}
      {jsDialog && (
        <div className="ef ef-viewer__jsdialog" role="alertdialog" aria-modal="true" aria-label={t('viewer.dialog.title')}>
          <form
            className="ef-viewer__jsdialog-panel"
            onSubmit={(e) => { e.preventDefault(); answerDialog(true); }}
            onKeyDown={(e) => { if (e.key === 'Escape' && jsDialog.kind !== 'alert') { e.preventDefault(); answerDialog(false); } }}
          >
            <div className="ef-viewer__jsdialog-kicker">{t('viewer.dialog.title')}</div>
            <p className="ef-viewer__jsdialog-msg">{jsDialog.message}</p>
            {jsDialog.kind === 'prompt' && (
              <input
                className="ef-input"
                value={jsDialog.value}
                onChange={(e) => setJsDialog({ ...jsDialog, value: e.target.value })}
                aria-label={t('viewer.dialog.answer')}
                autoFocus
              />
            )}
            <div className="ef-viewer__jsdialog-acts">
              {jsDialog.kind !== 'alert' && (
                <button type="button" className="ef-btn" onClick={() => answerDialog(false)}>{t('common.cancel')}</button>
              )}
              <button type="submit" className="ef-btn ef-btn--primary" autoFocus={jsDialog.kind !== 'prompt'}>
                {jsDialog.kind === 'beforeunload' ? t('viewer.dialog.leave') : t('viewer.dialog.ok')}
              </button>
            </div>
          </form>
        </div>
      )}
      {transfer && (
        <div className="ef-viewer__toast" role="status">
          {transfer.dir === 'up' ? t('viewer.uploading', { name: transfer.name }) : t('viewer.downloading', { name: transfer.name })}
          {typeof transfer.pct === 'number' ? ` · ${transfer.pct} %` : '…'}
        </div>
      )}
    </>
  );

  // Fullscreen: a decoration-free page (own tab) — just the remote surface, with
  // a transient status overlay while connecting and a minimal floating close.
  if (fullscreen || embedded) {
    return (
      <div
        style={{
          position: embedded ? 'absolute' : 'fixed', inset: 0,
          width: embedded ? '100%' : '100vw', height: embedded ? '100%' : '100vh',
          background: '#000', display: 'flex', flexDirection: 'column', overflow: 'hidden'
        }}
      >
        {surface}
        {transferUi}
        {status !== 'connected' && (
          <div style={{
            position: embedded ? 'absolute' : 'fixed', top: '50%', left: '50%', transform: 'translate(-50%, -50%)',
            color: '#fff', fontFamily: 'system-ui, sans-serif', textAlign: 'center', pointerEvents: 'none'
          }}>
            <div style={{ fontSize: '15px', opacity: 0.85 }}>{statusLabel}</div>
            {statusMessage ? <div style={{ fontSize: '13px', opacity: 0.6, marginTop: '6px' }}>{statusMessage}</div> : null}
          </div>
        )}
      </div>
    );
  }

  return (
    <ViewerFrame
      kicker={session?.viewToken ? t('viewer.docKicker') : t('viewer.rbiKicker', { id: session?.id })}
      title={session?.resourceName || session?.target || t('viewer.rbiTitle')}
      subtitle={session?.viewToken
        ? <span>{t('viewer.docSubtitle')}</span>
        : <span className="ef-mono">{session?.protocol}://{session?.target}{session?.port ? `:${session.port}` : ''}</span>}
      status={{ tone, label: statusLabel }}
      message={statusMessage}
      onClose={onClose}
    >
      {surface}
      {transferUi}
    </ViewerFrame>
  );
}
