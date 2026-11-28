import React from 'react';
import { createRoot } from 'react-dom/client';
import App from './App.jsx';
import DeviceCheckHost from '../features/account/DeviceCheck.jsx';
import { terminateSession } from '../shared/api.js';
import { I18nProvider } from '../shared/i18n.jsx';
import '@xterm/xterm/css/xterm.css';
import './styles.css';
import '../shared/theme.css';
import '../features/map/map.css';
import '../features/sessions/sessions.css';
import '../features/requests/requests.css';
import '../features/journal/journal.css';
import '../features/reports/reports.css';
import '../features/journal/evidence.css';
import '../features/zones/zones.css';
import '../features/admin/admin.css';
import '../shared/ui/dialogs.css';

const root = document.getElementById('root');

// Dedicated Remote Browser Isolation tab: opened with ?rbi=<sessionId>, it renders
// only the full-screen, decoration-free remote surface (no app chrome). Auth rides
// the session cookie (WS) + the persisted token (terminate on close). The session
// itself is created by the opener tab before this one is opened.
const rbiSessionId = new URLSearchParams(window.location.search).get('rbi');
// Same for a file share drive (?files=<sessionId>): the opener tab creates the
// session, this tab trades it for a drive session with the file share service.
const filesSessionId = Number(new URLSearchParams(window.location.search).get('files')) || 0;
// Native jump host desktop (?desk=<sessionId>), same pattern: the opener tab
// creates the "jumphost" session, this tab draws the desktop around it.
const deskSessionId = Number(new URLSearchParams(window.location.search).get('desk')) || 0;

if (deskSessionId) {
  document.title = 'EndoriumFort — Bureau de rebond';
  import('../features/desktop/JumpHostDesktop.jsx').then(({ default: JumpHostDesktop }) => {
    createRoot(root).render(
      <I18nProvider>
        <JumpHostDesktop sessionId={deskSessionId} />
      </I18nProvider>
    );
  });
} else if (filesSessionId) {
  document.title = 'EndoriumFort — Drive';
  import('../features/fileshare/FileShareApp.jsx').then(({ default: FileShareApp }) => {
    createRoot(root).render(
      <I18nProvider>
        <FileShareApp sessionId={filesSessionId} />
      </I18nProvider>
    );
  });
} else if (rbiSessionId) {
  document.title = 'EndoriumFort — RBI';
  const closeRbiTab = () => {
    const id = Number(rbiSessionId);
    if (id) terminateSession(id).catch(() => {});
    window.close();
  };
  // Loaded only in this tab: the main app does not need it up front.
  import('../features/rbi/RbiViewerModal.jsx').then(({ default: RbiViewerModal }) => {
    createRoot(root).render(
      <I18nProvider>
        <RbiViewerModal session={{ id: Number(rbiSessionId) }} fullscreen onClose={closeRbiTab} />
      </I18nProvider>
    );
  });
} else {
  createRoot(root).render(
    <I18nProvider>
      <App />
      <DeviceCheckHost />
    </I18nProvider>
  );
}
