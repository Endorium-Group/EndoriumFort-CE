import test from 'node:test';
import assert from 'node:assert/strict';

import { activeSessionFor, driveDeepLink, resumable, tileImage, workspaceGroups, workspaceKind } from '../src/features/workspace/workspace.js';

test('workspaceKind keeps office resources and leaves console ones out', () => {
  assert.equal(workspaceKind({ protocol: 'fileshare' }), 'drive');
  assert.equal(workspaceKind({ protocol: 'HTTPS' }), 'web');
  assert.equal(workspaceKind({ protocol: 'http' }), 'web');
  assert.equal(workspaceKind({ protocol: 'rdp' }), 'desktop');
  assert.equal(workspaceKind({ protocol: 'vnc' }), 'desktop');
  assert.equal(workspaceKind({ protocol: 'agent', agentProtocol: 'rdp' }), 'desktop');
  assert.equal(workspaceKind({ protocol: 'agent', agentProtocol: 'https' }), 'web');
  for (const resource of [
    { protocol: 'ssh' },
    { protocol: 'k8s' },
    { protocol: 'postgres' },
    { protocol: 'agent', agentProtocol: 'ssh' },
    { protocol: 'agent', agentProtocol: 'tcp' },
    { protocol: 'agent' },
    {},
    null
  ]) {
    assert.equal(workspaceKind(resource), null, JSON.stringify(resource));
  }
});

test('workspaceGroups keeps published office resources, sections first', () => {
  const pub = (r) => ({ workspacePublished: true, ...r });
  const groups = workspaceGroups([
    pub({ id: 1, name: 'Sage', protocol: 'rdp' }),
    pub({ id: 2, name: 'web-10', protocol: 'https' }),
    pub({ id: 3, name: 'prod-db', protocol: 'postgres' }),
    pub({ id: 4, name: 'web-9', protocol: 'http' }),
    { id: 5, name: 'Hidden', protocol: 'fileshare' },
    pub({ id: 6, name: 'Archives', protocol: 'fileshare' }),
    pub({ id: 7, name: 'Dossiers', protocol: 'fileshare', workspaceGroup: 'Comptabilité', workspaceOrder: 2 }),
    pub({ id: 8, name: 'Cegid', protocol: 'rdp', workspaceGroup: 'comptabilité ', workspaceOrder: 1 }),
    pub({ id: 9, name: 'Intranet', protocol: 'https', workspaceGroup: 'Cabinet', workspaceOrder: 5 }),
    pub({ id: 10, name: 'Zeta', protocol: 'rdp', workspaceOrder: -1 })
  ]);
  assert.deepEqual(groups.map((g) => g.label || g.kind), ['Comptabilité', 'Cabinet', 'drive', 'web', 'desktop']);
  assert.deepEqual(groups[0].items.map((r) => r.name), ['Cegid', 'Dossiers'], 'same section whatever the case, by order');
  assert.deepEqual(groups[2].items.map((r) => r.name), ['Archives'], 'unpublished resources are not tiles');
  assert.deepEqual(groups[3].items.map((r) => r.name), ['web-9', 'web-10']);
  assert.deepEqual(groups[4].items.map((r) => r.name), ['Zeta', 'Sage'], 'order before name');
  assert.deepEqual(workspaceGroups([pub({ protocol: 'ssh' })]), []);
  assert.deepEqual(workspaceGroups(undefined), []);
});

test('activeSessionFor returns the newest active session of the user only', () => {
  const resource = { id: 7 };
  const sessions = [
    { id: 1, resourceId: 7, status: 'active', user: 'alice', createdAt: '2026-11-15T08:00:00Z' },
    { id: 2, resourceId: 7, status: 'active', user: 'alice', createdAt: '2026-11-15T09:00:00Z' },
    { id: 3, resourceId: 7, status: 'active', user: 'bob', createdAt: '2026-11-15T10:00:00Z' },
    { id: 4, resourceId: 7, status: 'terminated', user: 'alice', createdAt: '2026-11-15T11:00:00Z' },
    { id: 5, resourceId: 8, status: 'active', user: 'alice', createdAt: '2026-11-15T12:00:00Z' },
    { id: 6, resourceId: '7', status: 'active', operator: 'carol', user: 'alice', createdAt: '2026-11-15T13:00:00Z' }
  ];
  assert.equal(activeSessionFor(resource, sessions, 'alice')?.id, 2);
  assert.equal(activeSessionFor(resource, sessions, 'carol')?.id, 6);
  assert.equal(activeSessionFor(resource, sessions, 'dave'), null);
  assert.equal(activeSessionFor(resource, undefined, 'alice'), null);
});

test('resumable and tileImage', () => {
  assert.equal(resumable({ protocol: 'fileshare' }), true);
  assert.equal(resumable({ protocol: 'rdp' }), true);
  assert.equal(resumable({ protocol: 'https' }), false);
  assert.equal(resumable({ protocol: 'vnc' }), false);
  assert.equal(tileImage({ imageData: 'data:x', imageUrl: 'https://a' }), 'data:x');
  assert.equal(tileImage({ imageUrl: 'https://a' }), 'https://a');
  assert.equal(tileImage({}), '');
});

test('the Workspace role is assignable and recognised in any case', async () => {
  const { ASSIGNABLE_ROLES, isWorkspaceRole } = await import('../src/shared/userRoles.js');
  assert.deepEqual(ASSIGNABLE_ROLES, ['operator', 'admin', 'auditor', 'workspace']);
  assert.equal(isWorkspaceRole('workspace'), true);
  assert.equal(isWorkspaceRole('Workspace'), true);
  assert.equal(isWorkspaceRole('operator'), false);
  assert.equal(isWorkspaceRole(undefined), false);
});

test('driveDeepLink points the agent at drive tiles only', () => {
  assert.equal(
    driveDeepLink({ id: 5, protocol: 'fileshare' }, 'https://bastion.example/'),
    'endoriumfort://drive?server=https%3A%2F%2Fbastion.example&resource=5'
  );
  assert.equal(driveDeepLink({ id: 3, protocol: 'rdp' }, 'https://bastion.example'), null);
  assert.equal(driveDeepLink({ protocol: 'fileshare' }, 'https://bastion.example'), null);
});
