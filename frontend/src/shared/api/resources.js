import { ensureResponseOk, withAuthHeaders } from './core.js';

export async function fetchAgents() {
  const response = await fetch('/api/agents', {
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to fetch agents');
  return response.json();
}

// Mint a short-lived token to embed in an endoriumfort:// deep link (deep links
// leak via history/logs, so we never put the long-lived session token there).
// The token is bound to `sessionId`, the session the tunnel runs under: the
// server refuses agent tunnels that are not tied to one.
export async function mintAgentToken(sessionId) {
  const response = await fetch('/api/auth/agent-token', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...withAuthHeaders()
    },
    body: JSON.stringify({ sessionId })
  });
  await ensureResponseOk(response, 'Failed to mint agent token');
  return response.json();
}

// ── Secrets vault: rotation (premium) ──
export async function fetchVaultRotation() {
  const response = await fetch('/api/vault/rotation', { headers: withAuthHeaders() });
  await ensureResponseOk(response, 'Failed to fetch rotation policies');
  return response.json();
}

export async function configureVaultRotation(resourceId, payload) {
  const response = await fetch(`/api/vault/rotation/${resourceId}`, {
    method: 'PUT',
    headers: withAuthHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify(payload)
  });
  await ensureResponseOk(response, 'Failed to configure rotation');
  return response.json();
}

export async function rotateVaultNow(resourceId) {
  const response = await fetch(`/api/vault/rotation/${resourceId}/rotate`, {
    method: 'POST',
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to rotate credential');
  return response.json();
}

// ── Secrets vault: dynamic ephemeral accounts (premium) ──
export async function fetchVaultDynamic() {
  const response = await fetch('/api/vault/dynamic', { headers: withAuthHeaders() });
  await ensureResponseOk(response, 'Failed to fetch dynamic secrets');
  return response.json();
}

export async function configureVaultDynamic(resourceId, payload) {
  const response = await fetch(`/api/vault/dynamic/${resourceId}`, {
    method: 'PUT',
    headers: withAuthHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify(payload)
  });
  await ensureResponseOk(response, 'Failed to configure dynamic secrets');
  return response.json();
}

// ── Kubernetes resources (premium) ──
export async function fetchK8sResources() {
  const response = await fetch('/api/k8s/resources', { headers: withAuthHeaders() });
  await ensureResponseOk(response, 'Failed to fetch Kubernetes resources');
  return response.json();
}

export async function configureK8sResource(resourceId, payload) {
  const response = await fetch(`/api/k8s/resources/${resourceId}`, {
    method: 'PUT',
    headers: withAuthHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify(payload)
  });
  await ensureResponseOk(response, 'Failed to configure Kubernetes resource');
  return response.json();
}

export async function fetchK8sPods(resourceId) {
  const response = await fetch(`/api/k8s/resources/${resourceId}/pods`, {
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to list pods');
  return response.json();
}

export async function fetchResources() {
  const response = await fetch('/api/resources', {
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to fetch resources');
  return response.json();
}

export async function createResource(payload) {
  const response = await fetch('/api/resources', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...withAuthHeaders()
    },
    body: JSON.stringify(payload)
  });
  await ensureResponseOk(response, 'Failed to create resource');
  return response.json();
}

export async function updateResource(resourceId, payload) {
  const response = await fetch(`/api/resources/${resourceId}`, {
    method: 'PUT',
    headers: {
      'Content-Type': 'application/json',
      ...withAuthHeaders()
    },
    body: JSON.stringify(payload)
  });
  await ensureResponseOk(response, 'Failed to update resource');
  return response.json();
}

export async function deleteResource(resourceId) {
  const response = await fetch(`/api/resources/${resourceId}`, {
    method: 'DELETE',
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to delete resource');
  return response.json();
}

// ── Resource Credentials (Vault) ─────────────────────────────────────

export async function fetchResourceCredentials(resourceId) {
  const response = await fetch(`/api/resources/${resourceId}/credentials`, {
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to fetch credentials');
  return response.json();
}

export async function issueEphemeralCredential(resourceId) {
  const response = await fetch(`/api/resources/${resourceId}/ephemeral-credentials`, {
    method: 'POST',
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to issue ephemeral credential lease');
  return response.json();
}

export async function consumeEphemeralCredential(leaseId) {
  const response = await fetch(`/api/ephemeral-credentials/${leaseId}/consume`, {
    method: 'POST',
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to consume ephemeral credential lease');
  return response.json();
}
