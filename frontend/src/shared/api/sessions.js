import { ensureResponseOk, runDeviceCheck, withAuthHeaders } from './core.js';

export async function fetchSessions() {
  const response = await fetch('/api/sessions', {
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to fetch sessions');
  return response.json();
}

export async function createSession(payload) {
  const open = () => fetch('/api/sessions', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...withAuthHeaders()
    },
    body: JSON.stringify(payload)
  });
  let response = await open();
  // Office resource from an unknown device (or an unusual context, EE): a
  // fresh MFA check, then one retry.
  if (response.status === 428) {
    const reason = await response.clone().text().catch(() => '');
    if (await runDeviceCheck(reason)) response = await open();
  }
  await ensureResponseOk(response, 'Failed to create session');
  return response.json();
}

export async function previewSessionRisk(payload) {
  const response = await fetch('/api/sessions/risk-preview', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...withAuthHeaders()
    },
    body: JSON.stringify(payload)
  });
  await ensureResponseOk(response, 'Failed to preview session risk');
  return response.json();
}

export async function fetchSessionDna(sessionId) {
  const response = await fetch(`/api/sessions/${sessionId}/dna`, {
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to fetch session DNA');
  return response.json();
}

export async function fetchSessionEvidencePack(sessionId) {
  const response = await fetch(`/api/evidence-packs/sessions/${sessionId}`, {
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to fetch evidence pack');
  return response.json();
}

export async function terminateSession(sessionId) {
  const response = await fetch(`/api/sessions/${sessionId}/terminate`, {
    method: 'POST',
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to terminate session');
  return response.json();
}

// ── Direct web access (#132) ──
// The URL that opens a direct-access web resource on its subdomain (a
// single-use ticket for the application access gate, valid a minute).
export async function fetchAppTicket(sessionId) {
  const response = await fetch(`/api/sessions/${sessionId}/app-ticket`, {
    method: 'POST',
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to open the application');
  return response.json();
}

// {enabled, domain}: whether direct web access is configured.
export async function fetchAppAccessConfig() {
  const response = await fetch('/api/app-access/config', { headers: withAuthHeaders() });
  await ensureResponseOk(response, 'Failed to read the application access settings');
  return response.json();
}

// ── File share resources (core) ──
// Single-use ticket for the drive service, for the owner of an active
// "fileshare" session. Asked again to renew the drive session.
export async function fetchFileshareTicket(sessionId) {
  const response = await fetch(`/api/sessions/${sessionId}/fileshare-ticket`, {
    method: 'POST',
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to open the drive');
  return response.json();
}

// Opens a document of the drive in the isolated browser (Enterprise,
// fileshare.view): answers { viewToken, kind, name }; the token starts an RBI
// viewer ({type:"start", view}) once, within a minute.
export async function openFileshareDocument(sessionId, root, path) {
  const response = await fetch(`/api/fileshare-view/sessions/${sessionId}/open`, {
    method: 'POST',
    headers: withAuthHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({ root, path })
  });
  await ensureResponseOk(response, 'Failed to open the document');
  return response.json();
}

// People who may open the same drive (and so can be given a share).
export async function fetchFileshareDirectory(resourceId) {
  const response = await fetch(`/api/resources/${resourceId}/fileshare/directory`, {
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to fetch the directory');
  return response.json();
}

export async function startSessionElevation(sessionId, payload = {}) {
  const response = await fetch(`/api/sessions/${sessionId}/elevation/start`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...withAuthHeaders()
    },
    body: JSON.stringify(payload || {})
  });
  await ensureResponseOk(response, 'Failed to start session elevation');
  return response.json();
}

export async function endSessionElevation(sessionId, payload = {}) {
  const response = await fetch(`/api/sessions/${sessionId}/elevation/end`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...withAuthHeaders()
    },
    body: JSON.stringify(payload || {})
  });
  await ensureResponseOk(response, 'Failed to end session elevation');
  return response.json();
}

export async function reviewSessionGoal(sessionId, payload = {}) {
  const response = await fetch(`/api/sessions/${sessionId}/goal-review`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...withAuthHeaders()
    },
    body: JSON.stringify(payload || {})
  });
  await ensureResponseOk(response, 'Failed to review session goal');
  return response.json();
}

// Download a graphical RBI recording (.efr) as an ArrayBuffer (EE feature).
export async function fetchRbiRecording(recId) {
  const response = await fetch(`/api/recordings/${recId}/rbi`, {
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to fetch RBI recording');
  return response.arrayBuffer();
}

// ── Session Recordings ───────────────────────────────────────────────

export async function fetchRecordings(sessionId = null) {
  const params = sessionId ? `?sessionId=${sessionId}` : '';
  const response = await fetch(`/api/recordings${params}`, {
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to fetch recordings');
  return response.json();
}

// Full-text search in terminal recordings (Enterprise: recordings.search).
export async function searchRecordings(params = {}) {
  const query = new URLSearchParams();
  Object.entries(params).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== '') query.set(key, String(value));
  });
  const response = await fetch(`/api/recordings/search?${query}`, { headers: withAuthHeaders() });
  await ensureResponseOk(response, 'Failed to search the recordings');
  return response.json();
}

export async function fetchRecordingCast(recordingId) {
  const response = await fetch(`/api/recordings/${recordingId}/cast`, {
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to fetch recording data');
  return response.text();
}

// ── SSH file transfer (Pro/EE): browse, download, upload on a session's target ──
export async function listSessionFiles(sessionId, path = '') {
  const query = path ? `?path=${encodeURIComponent(path)}` : '';
  const response = await fetch(`/api/sessions/${sessionId}/files${query}`, {
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to list files');
  return response.json();
}

// Downloads go through the browser's own download manager (streamed to disk,
// authenticated by the session cookie), so large files never sit in memory.
export function sessionFileDownloadUrl(sessionId, path) {
  return `/api/sessions/${sessionId}/files/download?path=${encodeURIComponent(path)}`;
}

// One chunk of an upload. A 409 is returned (not thrown) so the caller can ask
// before replacing an existing file ({ error: 'exists' }) or resync its offset.
export async function uploadSessionFileChunk(sessionId, { path, uploadId, offset, chunk, final, overwrite }) {
  const params = new URLSearchParams({
    path,
    uploadId,
    offset: String(offset),
    final: final ? '1' : '0',
    overwrite: overwrite ? '1' : '0'
  });
  const response = await fetch(`/api/sessions/${sessionId}/files/upload?${params.toString()}`, {
    method: 'POST',
    headers: withAuthHeaders({ 'Content-Type': 'application/octet-stream' }),
    body: chunk
  });
  if (response.status === 409) {
    const body = await response.clone().json().catch(() => null);
    if (body && body.error) return { conflict: body };
  }
  await ensureResponseOk(response, 'Failed to send the file');
  return response.json();
}

// Administration › Application access (#133).
export async function fetchAppAccessStatus() {
  const response = await fetch('/api/app-access/status', { headers: withAuthHeaders() });
  await ensureResponseOk(response, 'Failed to read the application access status');
  return response.json();
}

// certificate / privateKey: PEM text (a wildcard for the applications domain).
export async function importAppCertificate(certificate, privateKey) {
  const response = await fetch('/api/app-access/certificate', {
    method: 'PUT',
    headers: withAuthHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({ certificate, privateKey })
  });
  await ensureResponseOk(response, 'Failed to import the certificate');
  return response.json();
}

export async function removeAppCertificate() {
  const response = await fetch('/api/app-access/certificate', { method: 'DELETE', headers: withAuthHeaders() });
  await ensureResponseOk(response, 'Failed to remove the certificate');
  return response.json();
}

// Enterprise (feature apps.acme): automatic certificate with ACME DNS-01.
export async function fetchAcmeStatus() {
  const response = await fetch('/api/app-access-acme/status', { headers: withAuthHeaders() });
  await ensureResponseOk(response, 'Failed to read the ACME status');
  return response.json();
}

export async function startAcmeIssue() {
  const response = await fetch('/api/app-access-acme/issue', { method: 'POST', headers: withAuthHeaders() });
  await ensureResponseOk(response, 'Failed to start the certificate request');
  return response.json();
}

// Creates *.<applications domain> at the DNS provider: type CNAME or A.
export async function createAppDnsRecord(type, value) {
  const response = await fetch('/api/app-access-acme/dns-record', {
    method: 'POST',
    headers: withAuthHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({ type, value })
  });
  await ensureResponseOk(response, 'Failed to create the DNS record');
  return response.json();
}
