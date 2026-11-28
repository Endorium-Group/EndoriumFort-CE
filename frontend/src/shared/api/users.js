import { ensureResponseOk, withAuthHeaders } from './core.js';

export async function fetchUsers() {
  const response = await fetch('/api/users', {
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to fetch users');
  return response.json();
}

export async function createUser(payload) {
  const response = await fetch('/api/users', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...withAuthHeaders()
    },
    body: JSON.stringify(payload)
  });
  await ensureResponseOk(response, 'Failed to create user');
  return response.json();
}

export async function updateUser(userId, payload) {
  const response = await fetch(`/api/users/${userId}`, {
    method: 'PUT',
    headers: {
      'Content-Type': 'application/json',
      ...withAuthHeaders()
    },
    body: JSON.stringify(payload)
  });
  await ensureResponseOk(response, 'Failed to update user');
  return response.json();
}

export async function deleteUser(userId) {
  const response = await fetch(`/api/users/${userId}`, {
    method: 'DELETE',
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to delete user');
  return response.json();
}

export async function fetchScimServiceProviderConfig() {
  const response = await fetch('/api/scim/v2/ServiceProviderConfig', {
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to fetch SCIM service provider config');
  return response.json();
}

function buildScimListQuery(params = {}) {
  const query = new URLSearchParams();
  if (typeof params.startIndex === 'number' && Number.isFinite(params.startIndex)) {
    query.set('startIndex', String(Math.trunc(params.startIndex)));
  }
  if (typeof params.count === 'number' && Number.isFinite(params.count)) {
    query.set('count', String(Math.trunc(params.count)));
  }
  if (params.filter) {
    query.set('filter', String(params.filter));
  }
  const queryString = query.toString();
  return queryString ? `?${queryString}` : '';
}

export async function fetchScimUsers(params = {}) {
  const response = await fetch(`/api/scim/v2/Users${buildScimListQuery(params)}`, {
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to fetch SCIM users');
  return response.json();
}

export async function fetchScimUser(userIdOrName) {
  const response = await fetch(`/api/scim/v2/Users/${encodeURIComponent(String(userIdOrName))}`, {
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to fetch SCIM user');
  return response.json();
}

export async function createScimUser(payload) {
  const response = await fetch('/api/scim/v2/Users', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...withAuthHeaders()
    },
    body: JSON.stringify(payload || {})
  });
  await ensureResponseOk(response, 'Failed to create SCIM user');
  return response.json();
}

export async function updateScimUser(userIdOrName, payload) {
  const response = await fetch(`/api/scim/v2/Users/${encodeURIComponent(String(userIdOrName))}`, {
    method: 'PUT',
    headers: {
      'Content-Type': 'application/json',
      ...withAuthHeaders()
    },
    body: JSON.stringify(payload || {})
  });
  await ensureResponseOk(response, 'Failed to update SCIM user');
  return response.json();
}

export async function patchScimUser(userIdOrName, operations) {
  const response = await fetch(`/api/scim/v2/Users/${encodeURIComponent(String(userIdOrName))}`, {
    method: 'PATCH',
    headers: {
      'Content-Type': 'application/json',
      ...withAuthHeaders()
    },
    body: JSON.stringify({
      schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
      Operations: Array.isArray(operations) ? operations : []
    })
  });
  await ensureResponseOk(response, 'Failed to patch SCIM user');
  if (response.status === 204) {
    return null;
  }
  return response.json();
}

export async function deleteScimUser(userIdOrName) {
  const response = await fetch(`/api/scim/v2/Users/${encodeURIComponent(String(userIdOrName))}`, {
    method: 'DELETE',
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to delete SCIM user');
}

export async function fetchScimGroups(params = {}) {
  const response = await fetch(`/api/scim/v2/Groups${buildScimListQuery(params)}`, {
    headers: withAuthHeaders()
  });
  await ensureResponseOk(response, 'Failed to fetch SCIM groups');
  return response.json();
}
