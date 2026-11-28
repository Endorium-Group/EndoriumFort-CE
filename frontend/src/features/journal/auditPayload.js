export const extractSessionIdFromAuditItem = (item) => {
  if (!item?.payloadIsJson || !item?.payloadRaw) return null;
  try {
    const payload = JSON.parse(item.payloadRaw);
    const sessionId = Number(payload?.sessionId || 0);
    return Number.isFinite(sessionId) && sessionId > 0 ? sessionId : null;
  } catch (_) {
    return null;
  }
};
