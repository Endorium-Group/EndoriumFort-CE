// Roles an account can hold, in display order. Mirrors
// assignable_user_roles() in backend/src/user_roles.h.
export const ASSIGNABLE_ROLES = ['operator', 'admin', 'auditor', 'workspace'];

// The Workspace role: non-technical users who only ever see the Workspace
// portal (features/workspace), never the console.
export const WORKSPACE_ROLE = 'workspace';

export const isWorkspaceRole = (role) => String(role || '').toLowerCase() === WORKSPACE_ROLE;
