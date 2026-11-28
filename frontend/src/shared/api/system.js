import { serverError, ensureResponseOk, withAuthHeaders } from './core.js';

export async function fetchHealth() {
  const response = await fetch('/api/health');
  if (!response.ok) {
    throw serverError('Health check failed', response.status);
  }
  return response.json();
}

// Appearance (Pro): public read used before sign-in. Community builds have no
// such route, so any failure means "stock look".
export async function fetchBranding() {
  const response = await fetch('/api/branding');
  if (!response.ok) return null;
  return response.json();
}

export async function saveBranding(settings) {
  const response = await fetch('/api/branding', {
    method: 'PUT',
    headers: withAuthHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify(settings)
  });
  await ensureResponseOk(response, 'Failed to save the appearance');
  return response.json();
}

// kind: 'favicon' | 'background'; file: a File/Blob sent as the raw body.
export async function uploadBrandingImage(kind, file) {
  const response = await fetch(`/api/branding/${kind}`, {
    method: 'PUT',
    headers: withAuthHeaders({ 'Content-Type': file.type || 'application/octet-stream' }),
    body: file
  });
  await ensureResponseOk(response, 'Failed to upload the image');
  return response.json();
}

export async function deleteBrandingImage(kind) {
  const response = await fetch(`/api/branding/${kind}`, {
    method: 'DELETE',
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to remove the image');
  return response.json();
}

// ── Dashboard Stats ──────────────────────────────────────────────────

export async function fetchStats() {
  const response = await fetch('/api/stats', {
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to fetch stats');
  return response.json();
}

// ── Relay Control Plane ───────────────────────────────────────────────

export async function fetchRelays() {
  const response = await fetch('/api/relays', {
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to fetch relays');
  return response.json();
}

export async function fetchRelayConfig() {
  const response = await fetch('/api/relays/config', {
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to fetch relay config');
  return response.json();
}

export async function createRelayEnrollmentToken(payload = {}) {
  const response = await fetch('/api/relays/enrollment-token', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...withAuthHeaders()
    },
    body: JSON.stringify(payload || {})
  });
  await ensureResponseOk(response, 'Failed to create relay enrollment token');
  return response.json();
}

// Enrollment by one-time code (#161).
export async function createRelayEnrollmentCode(payload = {}) {
  const response = await fetch('/api/relays/enrollment-code', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...withAuthHeaders() },
    body: JSON.stringify(payload || {})
  });
  await ensureResponseOk(response, 'Failed to create relay enrollment code');
  return response.json();
}

export async function fetchRelayEnrollmentCode(code) {
  const response = await fetch(`/api/relays/enrollment-code/${encodeURIComponent(code)}`, {
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to fetch relay enrollment code');
  return response.json();
}

export async function renameRelay(relayId, label) {
  const response = await fetch(`/api/relays/manage/${encodeURIComponent(relayId)}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', ...withAuthHeaders() },
    body: JSON.stringify({ label })
  });
  await ensureResponseOk(response, 'Failed to rename relay');
  return response.json();
}

export async function revokeRelay(relayId) {
  const response = await fetch(`/api/relays/manage/${encodeURIComponent(relayId)}`, {
    method: 'DELETE',
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to revoke relay');
  return response.json();
}

export async function createRelayCertificate(payload = {}) {
  const response = await fetch('/api/relays/certificate', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...withAuthHeaders()
    },
    body: JSON.stringify(payload || {})
  });
  await ensureResponseOk(response, 'Failed to create relay certificate');
  return response.json();
}

export async function assignRelayToResource(resourceId, relayId) {
  const response = await fetch('/api/relays/assign', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...withAuthHeaders()
    },
    body: JSON.stringify({ resourceId, relayId })
  });
  await ensureResponseOk(response, 'Failed to assign relay');
  return response.json();
}

export async function clearRelayForResource(resourceId) {
  const response = await fetch('/api/relays/assign', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...withAuthHeaders()
    },
    body: JSON.stringify({ resourceId })
  });
  await ensureResponseOk(response, 'Failed to clear relay assignment');
  return response.json();
}

export async function fetchRelayResolution(resourceId) {
  const response = await fetch(`/api/relays/resolve/${resourceId}`, {
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to resolve relay route');
  return response.json();
}

// ── Cluster / HA Control Plane ──────────────────────────────────────

export async function fetchClusterStatus() {
  const response = await fetch('/api/cluster/status', {
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to fetch cluster status');
  return response.json();
}

export async function fetchClusterConfig() {
  const response = await fetch('/api/cluster/config', {
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to fetch cluster config');
  return response.json();
}

export async function removeClusterPeer(nodeId) {
  const response = await fetch(`/api/cluster/peers/${encodeURIComponent(String(nodeId))}`, {
    method: 'DELETE',
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to remove cluster peer');
  return response.json();
}

export async function fetchDirectoryProviders() {
  const response = await fetch('/api/auth/directory/providers', {
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to fetch directory providers');
  return response.json();
}

export async function fetchLdapConfig() {
  const response = await fetch('/api/auth/directory/ldap/config', {
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to fetch LDAP config');
  return response.json();
}

export async function testLdapBind(payload) {
  const response = await fetch('/api/auth/directory/ldap/test-bind', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...withAuthHeaders()
    },
    body: JSON.stringify(payload || {})
  });
  // A refused test account comes back as 401 (or 503 if the directory is down)
  // with the test result in the body. That is not our session expiring: return
  // the result instead of signing the administrator out.
  if (response.status === 401 || response.status === 503) {
    try {
      const result = await response.clone().json();
      if (result && Object.prototype.hasOwnProperty.call(result, 'authenticated')) return result;
    } catch (_) {
      // Not a test result: fall through to the usual handling.
    }
  }
  await ensureResponseOk(response, 'Failed to test LDAP bind');
  return response.json();
}

export async function fetchItsmProviders() {
  const response = await fetch('/api/integrations/itsm/providers', {
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to fetch ITSM providers');
  return response.json();
}

export async function verifyItsmTicket(payload) {
  const response = await fetch('/api/integrations/itsm/verify-ticket', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...withAuthHeaders()
    },
    body: JSON.stringify(payload || {})
  });
  await ensureResponseOk(response, 'Failed to verify ITSM ticket');
  return response.json();
}

// ── Integration settings (admin-console configuration) ─────────────────────

export async function fetchIntegrationSettings() {
  const response = await fetch('/api/settings/integrations', {
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to fetch integration settings');
  return response.json();
}

// A refused form comes back as 400 with a per-key reason, which the form needs
// to show next to the offending field — so that case is returned, not thrown.
export async function saveIntegrationSettings(values) {
  const response = await fetch('/api/settings/integrations', {
    method: 'PUT',
    headers: {
      'Content-Type': 'application/json',
      ...withAuthHeaders()
    },
    body: JSON.stringify({ values: values || {} })
  });
  if (response.status === 400 || response.status === 500) {
    const body = await response.clone().json().catch(() => null);
    if (body && Array.isArray(body.rejected)) return body;
  }
  await ensureResponseOk(response, 'Failed to save integration settings');
  return response.json();
}

export async function fetchSiemChannels() {
  const response = await fetch('/api/integrations/siem/channels', {
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to fetch SIEM channels');
  return response.json();
}

export async function forwardSiemEvent(payload) {
  const response = await fetch('/api/integrations/siem/events', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...withAuthHeaders()
    },
    body: JSON.stringify(payload || {})
  });
  await ensureResponseOk(response, 'Failed to forward SIEM event');
  return response.json();
}
