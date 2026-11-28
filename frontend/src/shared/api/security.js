import { ensureResponseOk, withAuthHeaders } from './core.js';

// ── Dynamic per-session PostgreSQL roles (Enterprise: database.proxy) ──
export async function fetchDbDynamic(resourceId) {
  const response = await fetch(`/api/db-proxy/dynamic/${encodeURIComponent(resourceId)}`, { headers: withAuthHeaders() });
  await ensureResponseOk(response, 'Failed to fetch the dynamic role settings');
  return response.json();
}

export async function saveDbDynamic(resourceId, payload) {
  const response = await fetch(`/api/db-proxy/dynamic/${encodeURIComponent(resourceId)}`, {
    method: 'PUT',
    headers: withAuthHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify(payload)
  });
  await ensureResponseOk(response, 'Failed to save the dynamic role settings');
  return response.json();
}

// ── SQL guard of the database proxy (Enterprise: database.proxy) ──
export async function fetchDbGuardRules() {
  const response = await fetch('/api/db-guard/rules', { headers: withAuthHeaders() });
  await ensureResponseOk(response, 'Failed to fetch SQL guard rules');
  return response.json();
}

export async function saveDbGuardRule(name, payload) {
  const response = await fetch(`/api/db-guard/rules/${encodeURIComponent(name)}`, {
    method: 'PUT',
    headers: withAuthHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify(payload)
  });
  await ensureResponseOk(response, 'Failed to save the SQL guard rule');
  return response.json();
}

export async function deleteDbGuardRule(name) {
  const response = await fetch(`/api/db-guard/rules/${encodeURIComponent(name)}`, {
    method: 'DELETE',
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to delete the SQL guard rule');
  return response.json();
}

// ── SSH command guard (core: the guard has no license feature) ──
export async function fetchSshGuardRules() {
  const response = await fetch('/api/ssh-guard/rules', { headers: withAuthHeaders() });
  await ensureResponseOk(response, 'Failed to fetch SSH guard rules');
  return response.json();
}

export async function saveSshGuardRule(name, payload) {
  const response = await fetch(`/api/ssh-guard/rules/${encodeURIComponent(name)}`, {
    method: 'PUT',
    headers: withAuthHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify(payload)
  });
  await ensureResponseOk(response, 'Failed to save the SSH guard rule');
  return response.json();
}

export async function deleteSshGuardRule(name) {
  const response = await fetch(`/api/ssh-guard/rules/${encodeURIComponent(name)}`, {
    method: 'DELETE',
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to delete the SSH guard rule');
  return response.json();
}

// ── ITDR: identity threat detection & response (premium) ──
export async function fetchItdrRules() {
  const response = await fetch('/api/itdr/rules', { headers: withAuthHeaders() });
  await ensureResponseOk(response, 'Failed to fetch ITDR rules');
  return response.json();
}

export async function updateItdrRule(rule, payload) {
  const response = await fetch(`/api/itdr/rules/${encodeURIComponent(rule)}`, {
    method: 'PUT',
    headers: withAuthHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify(payload)
  });
  await ensureResponseOk(response, 'Failed to update ITDR rule');
  return response.json();
}

export async function fetchItdrDetections() {
  const response = await fetch('/api/itdr/detections', { headers: withAuthHeaders() });
  await ensureResponseOk(response, 'Failed to fetch ITDR detections');
  return response.json();
}

export async function ackItdrDetection(id) {
  const response = await fetch(`/api/itdr/detections/${id}/ack`, {
    method: 'POST',
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to acknowledge detection');
  return response.json();
}

export async function fetchSecurityAlerts(sinceId = 0) {
  const response = await fetch(`/api/security/alerts?sinceId=${Number(sinceId) || 0}`, {
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to fetch security alerts');
  return response.json();
}

export async function reportSecurityIncidentEscalation(payload) {
  const response = await fetch('/api/security/incidents/escalate', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...withAuthHeaders()
    },
    body: JSON.stringify(payload || {})
  });
  await ensureResponseOk(response, 'Failed to report security incident escalation');
  return response.json();
}

export async function fetchContainmentStatus() {
  const response = await fetch('/api/security/containment', {
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to fetch containment status');
  return response.json();
}

export async function setContainmentMode(payload) {
  const response = await fetch('/api/security/containment', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...withAuthHeaders()
    },
    body: JSON.stringify(payload || {})
  });
  await ensureResponseOk(response, 'Failed to update containment mode');
  return response.json();
}

export async function fetchActiveSecurityIncident() {
  const response = await fetch('/api/security/incidents/active', {
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to fetch active incident');
  return response.json();
}

export async function openSecurityIncident(payload) {
  const response = await fetch('/api/security/incidents/open', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...withAuthHeaders()
    },
    body: JSON.stringify(payload || {})
  });
  await ensureResponseOk(response, 'Failed to open security incident');
  return response.json();
}

export async function closeSecurityIncident(payload) {
  const response = await fetch('/api/security/incidents/close', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...withAuthHeaders()
    },
    body: JSON.stringify(payload || {})
  });
  await ensureResponseOk(response, 'Failed to close security incident');
  return response.json();
}
