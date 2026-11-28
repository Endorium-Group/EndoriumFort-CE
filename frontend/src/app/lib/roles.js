export const normalizeRole = (role) => {
  const value = String(role || '').toLowerCase();
  if (value === 'platform_admin' || value === 'access_admin') return 'admin';
  if (value === 'session_operator') return 'operator';
  if (value === 'security_auditor' || value === 'security_analyst') return 'auditor';
  return value || 'operator';
};

export const roleLabel = (role, t) => {
  const mapped = normalizeRole(role);
  if (!t) return mapped;
  const label = t(`roles.${mapped}.label`);
  return label !== `roles.${mapped}.label` ? label : mapped;
};

export const CAPABILITY_PERMISSION_MAP = {
  manageResources: ['resources.manage'],
  viewAudit: ['audit.read'],
  viewRecordings: ['recordings.read'],
  operateSessions: ['sessions.create', 'sessions.read'],
  viewStats: ['stats.read']
};

export const hasRoleCapabilityFallback = (role, capability) => {
  const mapped = normalizeRole(role);
  if (mapped === 'admin') return true;
  if (mapped === 'operator') {
    return ['operateSessions', 'viewStats'].includes(capability);
  }
  if (mapped === 'auditor') {
    return ['viewAudit', 'viewRecordings', 'viewStats'].includes(capability);
  }
  if (mapped === 'workspace') {
    return capability === 'operateSessions';
  }
  return false;
};

export const hasCapability = (role, permissions, capability) => {
  const required = CAPABILITY_PERMISSION_MAP[capability] || [];
  if (Array.isArray(permissions) && permissions.length) {
    return required.some((permission) => permissions.includes(permission) || permissions.includes('*'));
  }
  return hasRoleCapabilityFallback(role, capability);
};
