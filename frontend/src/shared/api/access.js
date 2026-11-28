import { ensureResponseOk, withAuthHeaders } from "./core.js";

export async function getUserResourcePermissions(userId) {
  const response = await fetch(`/api/users/${userId}/resources`, {
    headers: withAuthHeaders(),
  });
  await ensureResponseOk(response, "Failed to fetch permissions");
  return response.json();
}

export async function grantResourcePermission(userId, resourceId) {
  const response = await fetch(`/api/users/${userId}/resources/${resourceId}`, {
    method: "POST",
    headers: withAuthHeaders(),
  });
  await ensureResponseOk(response, "Failed to grant permission");
  return response.json();
}

// Users granted a resource directly (not through an access profile).
export async function fetchResourceAssignees(resourceId) {
  const response = await fetch(`/api/resources/${resourceId}/assignees`, {
    headers: withAuthHeaders(),
  });
  await ensureResponseOk(response, "Failed to load who can open this resource");
  return response.json();
}

export async function revokeResourcePermission(userId, resourceId) {
  const response = await fetch(`/api/users/${userId}/resources/${resourceId}`, {
    method: "DELETE",
    headers: withAuthHeaders(),
  });
  await ensureResponseOk(response, "Failed to revoke permission");
  return response.json();
}

export async function getUserAccessProfiles(userId) {
  const response = await fetch(`/api/users/${userId}/access-profiles`, {
    headers: withAuthHeaders(),
  });
  await ensureResponseOk(response, "Failed to fetch access profiles");
  return response.json();
}

export async function grantAccessProfile(userId, profileId) {
  const response = await fetch(
    `/api/users/${userId}/access-profiles/${profileId}`,
    {
      method: "POST",
      headers: withAuthHeaders(),
    },
  );
  await ensureResponseOk(response, "Failed to assign access profile");
  return response.json();
}

export async function revokeAccessProfile(userId, profileId) {
  const response = await fetch(
    `/api/users/${userId}/access-profiles/${profileId}`,
    {
      method: "DELETE",
      headers: withAuthHeaders(),
    },
  );
  await ensureResponseOk(response, "Failed to revoke access profile");
  return response.json();
}

export async function fetchAccessPolicies() {
  const response = await fetch("/api/access-policies", {
    headers: withAuthHeaders(),
  });
  await ensureResponseOk(response, "Failed to fetch access policies");
  return response.json();
}

export async function createAccessPolicy(payload) {
  const response = await fetch("/api/access-policies", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...withAuthHeaders(),
    },
    body: JSON.stringify(payload),
  });
  await ensureResponseOk(response, "Failed to create access policy");
  return response.json();
}

export async function updateAccessPolicy(policyId, payload) {
  const response = await fetch(`/api/access-policies/${policyId}`, {
    method: "PUT",
    headers: {
      "Content-Type": "application/json",
      ...withAuthHeaders(),
    },
    body: JSON.stringify(payload),
  });
  await ensureResponseOk(response, "Failed to update access policy");
  return response.json();
}

export async function deleteAccessPolicy(policyId) {
  const response = await fetch(`/api/access-policies/${policyId}`, {
    method: "DELETE",
    headers: withAuthHeaders(),
  });
  await ensureResponseOk(response, "Failed to delete access policy");
  return response.json();
}

export async function fetchAccessProfiles() {
  const response = await fetch("/api/access-profiles", {
    headers: withAuthHeaders(),
  });
  await ensureResponseOk(response, "Failed to fetch access profiles");
  return response.json();
}

export async function createAccessProfile(payload) {
  const response = await fetch("/api/access-profiles", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...withAuthHeaders(),
    },
    body: JSON.stringify(payload),
  });
  await ensureResponseOk(response, "Failed to create access profile");
  return response.json();
}

export async function updateAccessProfile(profileId, payload) {
  const response = await fetch(`/api/access-profiles/${profileId}`, {
    method: "PUT",
    headers: {
      "Content-Type": "application/json",
      ...withAuthHeaders(),
    },
    body: JSON.stringify(payload),
  });
  await ensureResponseOk(response, "Failed to update access profile");
  return response.json();
}

export async function deleteAccessProfile(profileId) {
  const response = await fetch(`/api/access-profiles/${profileId}`, {
    method: "DELETE",
    headers: withAuthHeaders(),
  });
  await ensureResponseOk(response, "Failed to delete access profile");
  return response.json();
}

export async function fetchAccessGrants() {
  const response = await fetch("/api/access-grants", {
    headers: withAuthHeaders(),
  });
  await ensureResponseOk(response, "Failed to fetch access grants");
  return response.json();
}

// ── Access Requests (Dual Control) ────────────────────────────────────

export async function fetchAccessRequests() {
  const response = await fetch("/api/access-requests", {
    headers: withAuthHeaders(),
  });
  await ensureResponseOk(response, "Failed to fetch access requests");
  return response.json();
}

export async function createAccessRequest(payload) {
  const response = await fetch("/api/access-requests", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...withAuthHeaders(),
    },
    body: JSON.stringify(payload),
  });
  await ensureResponseOk(response, "Failed to create access request");
  return response.json();
}

export async function approveAccessRequest(requestId) {
  const response = await fetch(`/api/access-requests/${requestId}/approve`, {
    method: "POST",
    headers: withAuthHeaders(),
  });
  await ensureResponseOk(response, "Failed to approve access request");
  return response.json();
}

export async function denyAccessRequest(requestId) {
  const response = await fetch(`/api/access-requests/${requestId}/deny`, {
    method: "POST",
    headers: withAuthHeaders(),
  });
  await ensureResponseOk(response, "Failed to deny access request");
  return response.json();
}
