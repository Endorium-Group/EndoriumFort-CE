// Workspace portal: which resources become tiles, and of what kind.
//
// The portal is for people who open a drive, a web application or a Windows
// desktop, not for administration: protocols that need the console (SSH
// terminal, Kubernetes shells, databases) are left out and stay reachable
// from the console only.

export const WORKSPACE_KINDS = ['drive', 'web', 'desktop'];

const protocolOf = (resource) => String(resource?.protocol || '').toLowerCase();

// The tile kind of a resource, or null when it does not belong in the portal.
export function workspaceKind(resource) {
  const protocol = protocolOf(resource);
  if (protocol === 'fileshare') return 'drive';
  if (protocol === 'http' || protocol === 'https') return 'web';
  if (protocol === 'rdp' || protocol === 'vnc') return 'desktop';
  if (protocol === 'agent') {
    const carried = String(resource?.agentProtocol || '').toLowerCase();
    if (carried === 'rdp' || carried === 'vnc') return 'desktop';
    if (carried === 'http' || carried === 'https') return 'web';
  }
  return null;
}

const collator = new Intl.Collator(undefined, { sensitivity: 'base', numeric: true });

const orderOf = (resource) => Number(resource?.workspaceOrder) || 0;
const byOrderThenName = (a, b) => orderOf(a) - orderOf(b) || collator.compare(String(a.name || ''), String(b.name || ''));

// The tiles of the portal: resources the admin published there, that are
// office resources. Named sections (workspaceGroup) come first, ordered by
// their lowest workspaceOrder then name; the rest is grouped by kind, in
// WORKSPACE_KINDS order. Tiles are ordered by workspaceOrder then name.
// Each group is { id, label, kind, items }: `label` for a named section,
// `kind` for a group by kind. Empty groups are omitted.
export function workspaceGroups(resources) {
  const named = new Map();
  const byKind = new Map(WORKSPACE_KINDS.map((kind) => [kind, []]));
  for (const resource of resources || []) {
    const kind = workspaceKind(resource);
    if (!kind || !resource.workspacePublished) continue;
    const label = String(resource.workspaceGroup || '').trim();
    if (label) {
      const key = label.toLocaleLowerCase();
      if (!named.has(key)) named.set(key, { id: `group:${key}`, label, kind: null, items: [] });
      named.get(key).items.push(resource);
    } else {
      byKind.get(kind).push(resource);
    }
  }
  const sections = [...named.values()]
    .map((group) => ({ ...group, items: group.items.sort(byOrderThenName) }))
    .sort((a, b) => Math.min(...a.items.map(orderOf)) - Math.min(...b.items.map(orderOf))
      || collator.compare(a.label, b.label));
  const kinds = WORKSPACE_KINDS
    .map((kind) => ({ id: `kind:${kind}`, label: null, kind, items: byKind.get(kind).sort(byOrderThenName) }))
    .filter((group) => group.items.length > 0);
  return [...sections, ...kinds];
}

// The signed-in user's active session on a resource, newest first, if any.
export function activeSessionFor(resource, sessions, username) {
  const id = Number(resource?.id);
  return (sessions || [])
    .filter((s) => s.status === 'active' && Number(s.resourceId) === id && (s.operator || s.user) === username)
    .sort((a, b) => String(b.createdAt || '').localeCompare(String(a.createdAt || '')))[0] || null;
}

// Whether opening a tile should go back to an active session rather than open
// a new one: drives and agent launches can be resumed; the isolated browser and
// the VNC viewer always start fresh.
export function resumable(resource) {
  const protocol = protocolOf(resource);
  return protocol === 'fileshare' || protocol === 'rdp' || protocol === 'agent';
}

// What a tile shows as its picture: the admin's image, if any.
export function tileImage(resource) {
  return resource?.imageData || resource?.imageUrl || '';
}

// The agent link that mounts a drive tile as a native drive (Enterprise,
// agent/drive.go): endoriumfort://drive?server=<origin>&resource=<id>.
export function driveDeepLink(resource, origin) {
  if (String(resource?.protocol || '').toLowerCase() !== 'fileshare' || !resource?.id) return null;
  const params = new URLSearchParams({ server: String(origin || '').replace(/\/$/, ''), resource: String(resource.id) });
  return `endoriumfort://drive?${params.toString()}`;
}
