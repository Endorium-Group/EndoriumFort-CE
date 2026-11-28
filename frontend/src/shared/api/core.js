import { translateServerMessage } from "../serverMessages.js";

let authToken = (() => {
  try {
    const saved = localStorage.getItem("endoriumfort_auth");
    if (saved) {
      const parsed = JSON.parse(saved);
      return parsed.token || "";
    }
  } catch (_) {}
  return "";
})();

let lastUnauthorizedAt = 0;

export function notifyUnauthorized() {
  const now = Date.now();
  if (now - lastUnauthorizedAt < 1500) {
    return;
  }
  lastUnauthorizedAt = now;
  authToken = "";
  try {
    localStorage.removeItem("endoriumfort_auth");
  } catch (_) {}
  try {
    window.dispatchEvent(new CustomEvent("endoriumfort:unauthorized"));
  } catch (_) {}
}

let lastLicenseRequiredAt = 0;

// Premium routes reply 403 + `X-EndoriumFort-License-Required: 1` when the current
// license does not entitle the feature (Crow 1.2 has no 402). Discriminate that
// from an ordinary permission-denied 403 via the header, and surface an upsell.
export function notifyLicenseRequired(detail) {
  const now = Date.now();
  if (now - lastLicenseRequiredAt < 1000) return;
  lastLicenseRequiredAt = now;
  try {
    window.dispatchEvent(
      new CustomEvent("endoriumfort:license-required", { detail }),
    );
  } catch (_) {}
}

// The error shown to the user: the server's message (or a JSON body's error /
// message field) in the interface language. The original text stays on
// err.serverMessage for code that needs to recognise it.
export function serverError(message, status) {
  let text = String(message || "").trim();
  if (text.startsWith("{")) {
    try {
      const body = JSON.parse(text);
      text = String(body.error || body.message || text);
    } catch (_) {}
  }
  const error = new Error(translateServerMessage(text));
  error.serverMessage = text;
  if (status) error.status = status;
  return error;
}

export async function readError(response, fallbackMessage) {
  return serverError(
    (await response.text()) || fallbackMessage,
    response.status,
  );
}

export async function ensureResponseOk(response, fallbackMessage) {
  if (response.status === 401) {
    notifyUnauthorized();
    throw serverError("Session expired. Please login again.", 401);
  }
  if (
    response.status === 403 &&
    response.headers.get("X-EndoriumFort-License-Required") === "1"
  ) {
    let detail = {};
    try {
      detail = await response.clone().json();
    } catch (_) {}
    notifyLicenseRequired(detail);
    throw serverError(
      detail.feature
        ? `License required for ${detail.feature}`
        : "License required",
      403,
    );
  }
  if (!response.ok) {
    throw await readError(response, fallbackMessage);
  }
}

export function setAuthToken(token) {
  authToken = token || "";
}

export function withAuthHeaders(headers = {}) {
  if (!authToken) {
    return headers;
  }
  return {
    ...headers,
    Authorization: `Bearer ${authToken}`,
  };
}

// ── Known-device check (#122) ──
// Opening an office resource from an unknown browser, or in an unusual
// context, answers 428: the app's handler asks for a fresh MFA check and
// resolves true once it passed (the caller then retries once).
let deviceCheckHandler = null;

export function setDeviceCheckHandler(handler) {
  deviceCheckHandler = handler;
}

export async function runDeviceCheck(reason) {
  if (!deviceCheckHandler) return false;
  try {
    return !!(await deviceCheckHandler(reason));
  } catch (_) {
    return false;
  }
}
