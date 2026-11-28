export const LIVE_ALERT_SEVERITY_WEIGHT = {
  critical: 3,
  warning: 2,
  ok: 1
};

export const LIVE_ALERT_COOLDOWN_MS = {
  critical: 0,
  warning: 45000,
  ok: 120000
};

export const LIVE_ALERT_PROFILES = {
  strict: {
    cooldownMultiplier: 1.8,
    maxVisible: { critical: 2, warning: 2, ok: 1, total: 4 }
  },
  normal: {
    cooldownMultiplier: 1,
    maxVisible: { critical: 2, warning: 3, ok: 1, total: 5 }
  },
  permissive: {
    cooldownMultiplier: 0.55,
    maxVisible: { critical: 3, warning: 4, ok: 2, total: 7 }
  }
};

export const compareLiveAlertPriority = (left, right) => {
  const severityDelta =
    (LIVE_ALERT_SEVERITY_WEIGHT[right.severity] || 0) -
    (LIVE_ALERT_SEVERITY_WEIGHT[left.severity] || 0);
  if (severityDelta !== 0) return severityDelta;
  const rightTime = Date.parse(right.createdAt || '') || 0;
  const leftTime = Date.parse(left.createdAt || '') || 0;
  return rightTime - leftTime;
};

export const capLiveAlertsBySeverity = (alerts, maxVisible) => {
  const capped = [];
  const counts = { critical: 0, warning: 0, ok: 0 };
  for (const item of alerts) {
    const severity = item.severity === 'critical' || item.severity === 'ok'
      ? item.severity
      : 'warning';
    const severityLimit = maxVisible[severity] ?? 1;
    if (counts[severity] >= severityLimit) {
      continue;
    }
    if (capped.length >= (maxVisible.total ?? 5)) {
      break;
    }
    counts[severity] += 1;
    capped.push({ ...item, severity });
  }
  return capped;
};
