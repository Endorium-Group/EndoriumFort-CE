
// Page to come back to after signing in again (token expired or the user chose
// to sign in again before it did). Per tab, consumed by the next sign-in.
export const RETURN_TO_KEY = 'endoriumfort_return_to';
export const rememberReturnTo = (path) => {
  try {
    if (path && path.startsWith('/') && !path.startsWith('/login')) sessionStorage.setItem(RETURN_TO_KEY, path);
  } catch (_) {}
};
export const takeReturnTo = () => {
  try {
    const path = sessionStorage.getItem(RETURN_TO_KEY) || '';
    sessionStorage.removeItem(RETURN_TO_KEY);
    // Same-origin app paths only (never //host or a full URL).
    if (path.startsWith('/') && !path.startsWith('//')) return path;
  } catch (_) {}
  return '/';
};

// SSH session whose terminal this tab has open, so a reload can resume it.
// Per tab (sessionStorage): another tab must not grab the same shell.
export const OPEN_TERMINAL_KEY = 'endoriumfort_open_terminal';
export const readOpenTerminal = () => {
  try { return Number(sessionStorage.getItem(OPEN_TERMINAL_KEY)) || 0; } catch (_) { return 0; }
};
export const rememberOpenTerminal = (sessionId) => {
  try { sessionStorage.setItem(OPEN_TERMINAL_KEY, String(sessionId)); } catch (_) { /* storage unavailable */ }
};
export const forgetOpenTerminal = () => {
  try { sessionStorage.removeItem(OPEN_TERMINAL_KEY); } catch (_) { /* storage unavailable */ }
};
