import { readError, ensureResponseOk, withAuthHeaders } from "./core.js";

// ── Personal API tokens (core) ──
export async function fetchApiTokenScopes() {
  const response = await fetch("/api/tokens/scopes", {
    headers: withAuthHeaders(),
  });
  await ensureResponseOk(response, "Failed to fetch API token scopes");
  return response.json();
}

export async function fetchApiTokens(all = false) {
  const response = await fetch(all ? "/api/tokens?all=1" : "/api/tokens", {
    headers: withAuthHeaders(),
  });
  await ensureResponseOk(response, "Failed to fetch API tokens");
  return response.json();
}

export async function createApiToken(payload) {
  const response = await fetch("/api/tokens", {
    method: "POST",
    headers: withAuthHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify(payload),
  });
  await ensureResponseOk(response, "Failed to create the API token");
  return response.json();
}

export async function revokeApiToken(id) {
  const response = await fetch(`/api/tokens/${encodeURIComponent(id)}`, {
    method: "DELETE",
    headers: withAuthHeaders(),
  });
  await ensureResponseOk(response, "Failed to revoke the API token");
  return response.json();
}

export async function login(payload) {
  const response = await fetch("/api/auth/login", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify(payload),
  });
  if (!response.ok) {
    throw await readError(response, "Login failed");
  }
  return response.json();
}

export async function logout() {
  const response = await fetch("/api/auth/logout", {
    method: "POST",
    headers: withAuthHeaders(),
  });
  await ensureResponseOk(response, "Logout failed");
  return response.json();
}

export async function changePassword(
  currentPassword,
  newPassword,
  options = {},
) {
  const response = await fetch("/api/auth/change-password", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...withAuthHeaders(),
    },
    body: JSON.stringify({
      currentPassword,
      newPassword,
      keepCurrentSession: !!options.keepCurrentSession,
    }),
  });
  await ensureResponseOk(response, "Failed to change password");
  return response.json();
}

export async function fetchBootstrapStatus() {
  const response = await fetch("/api/auth/bootstrap-status", {
    headers: withAuthHeaders(),
  });
  await ensureResponseOk(response, "Failed to fetch bootstrap status");
  return response.json();
}

// ── 2FA / TOTP ───────────────────────────────────────────────────────

export async function setup2FA() {
  const response = await fetch("/api/auth/setup-2fa", {
    method: "POST",
    headers: withAuthHeaders(),
  });
  await ensureResponseOk(response, "Failed to setup 2FA");
  return response.json();
}

export async function verify2FA(code) {
  const response = await fetch("/api/auth/verify-2fa", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...withAuthHeaders(),
    },
    body: JSON.stringify({ code }),
  });
  await ensureResponseOk(response, "Failed to verify 2FA");
  return response.json();
}

export async function disable2FA(code) {
  const response = await fetch("/api/auth/disable-2fa", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...withAuthHeaders(),
    },
    body: JSON.stringify({ code }),
  });
  await ensureResponseOk(response, "Failed to disable 2FA");
  return response.json();
}

export async function get2FAStatus() {
  const response = await fetch("/api/auth/2fa-status", {
    headers: withAuthHeaders(),
  });
  await ensureResponseOk(response, "Failed to fetch 2FA status");
  return response.json();
}

export async function beginWebAuthnRegistration(payload = {}) {
  const response = await fetch("/api/auth/webauthn/register/options", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...withAuthHeaders(),
    },
    body: JSON.stringify(payload || {}),
  });
  await ensureResponseOk(response, "Failed to start passkey registration");
  return response.json();
}

export async function verifyWebAuthnRegistration(payload) {
  const response = await fetch("/api/auth/webauthn/register/verify", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...withAuthHeaders(),
    },
    body: JSON.stringify(payload || {}),
  });
  await ensureResponseOk(response, "Failed to verify passkey registration");
  return response.json();
}

export async function deleteWebAuthnCredential(credentialId) {
  const response = await fetch(
    `/api/auth/webauthn/credentials/${credentialId}`,
    {
      method: "DELETE",
      headers: withAuthHeaders(),
    },
  );
  await ensureResponseOk(response, "Failed to remove passkey");
  return response.json();
}

export async function setMfaPreference(method) {
  const response = await fetch("/api/auth/mfa-preference", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...withAuthHeaders(),
    },
    body: JSON.stringify({ method }),
  });
  await ensureResponseOk(response, "Failed to save MFA preference");
  return response.json();
}

// ── Enterprise Foundations ───────────────────────────────────────────

export function startOidcSso(options = {}) {
  if (typeof window === "undefined") {
    return;
  }
  const params = new URLSearchParams();
  if (options.provider) {
    params.set("provider", String(options.provider));
  }
  if (options.postLoginRedirect) {
    params.set("postLoginRedirect", String(options.postLoginRedirect));
  }
  const query = params.toString();
  window.location.assign(`/api/auth/sso/oidc/start${query ? `?${query}` : ""}`);
}

// Public (pre-login). Any failure — community build (404), no SSO license (403),
// network — means SSO is not offered.
export async function fetchSsoLoginOptions() {
  try {
    const response = await fetch("/api/auth/sso/login-options");
    if (!response.ok) return { available: false };
    const payload = await response.json();
    return {
      available: payload?.available === true,
      provider: payload?.provider || "",
    };
  } catch {
    return { available: false };
  }
}

export async function fetchSsoProviders() {
  const response = await fetch("/api/auth/sso/providers", {
    headers: withAuthHeaders(),
  });
  await ensureResponseOk(response, "Failed to fetch SSO providers");
  return response.json();
}

export async function fetchSsoConfig() {
  const response = await fetch("/api/auth/sso/config", {
    headers: withAuthHeaders(),
  });
  await ensureResponseOk(response, "Failed to fetch SSO config");
  return response.json();
}

// ── Known devices (#122) ──
// The caller's trusted browsers (current: this one).
export async function fetchMyDevices() {
  const response = await fetch("/api/auth/devices", {
    headers: withAuthHeaders(),
  });
  await ensureResponseOk(response, "Failed to fetch trusted devices");
  return response.json();
}

export async function revokeMyDevice(deviceId) {
  const response = await fetch(`/api/auth/devices/${deviceId}`, {
    method: "DELETE",
    headers: withAuthHeaders(),
  });
  await ensureResponseOk(response, "Failed to revoke the device");
  return response.json();
}

// Methods available for a device check ({methods, webauthn}).
export async function fetchDeviceCheckOptions() {
  const response = await fetch("/api/auth/devices/verify/options", {
    method: "POST",
    headers: withAuthHeaders(),
  });
  await ensureResponseOk(response, "Failed to prepare the verification");
  return response.json();
}

// payload: {totpCode} or the WebAuthn assertion fields, plus remember.
export async function verifyDevice(payload) {
  const response = await fetch("/api/auth/devices/verify", {
    method: "POST",
    headers: withAuthHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify(payload),
  });
  await ensureResponseOk(response, "Verification failed");
  return response.json();
}

export async function fetchUserKnownDevices(userId) {
  const response = await fetch(`/api/users/${userId}/known-devices`, {
    headers: withAuthHeaders(),
  });
  await ensureResponseOk(response, "Failed to fetch trusted devices");
  return response.json();
}

export async function revokeUserKnownDevice(userId, deviceId) {
  const response = await fetch(
    `/api/users/${userId}/known-devices/${deviceId}`,
    { method: "DELETE", headers: withAuthHeaders() },
  );
  await ensureResponseOk(response, "Failed to revoke the device");
  return response.json();
}
