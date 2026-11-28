// Native jump host desktop (#86): the desktop of the `desk-e2e` resource,
// whose home page is fake-lob.mjs and whose allowlist holds nothing else.
// Checks the egress filter, the session folder (#182), the clipboard (#181)
// and a Terminal window (#183), as the operator.
// Needs a Chromium for the bastion: E2E_RBI=1, and the bastion started with
// E2E_RBI_CHROMIUM (see e2e/README.md).
import { test, expect } from '@playwright/test';
import fs from 'node:fs';
import { api, readState, signedIn } from './support.mjs';

test.skip(!process.env.E2E_RBI, 'needs E2E_RBI=1 and a bastion started with E2E_RBI_CHROMIUM');
test.describe.configure({ timeout: 180_000 });

test('the jump host desktop: allowlist, files, clipboard and terminal', async ({ page, context }) => {
  const { op1, resources, lobUrl } = readState();
  const token = op1.login.token;
  const all = await api(token, '/api/resources');
  const desk = (all.items || all).find((r) => r.id === resources.desk);
  const session = await api(token, '/api/sessions', {
    method: 'POST',
    body: { resourceId: desk.id, target: desk.target, user: 'op1', protocol: 'jumphost', port: desk.port }
  });
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await signedIn(page, op1.login, `/?desk=${session.id}`);

  const address = page.locator('.ef-br__address input');
  await expect(address).toHaveValue(/2224|\/$/, { timeout: 30_000 });
  await expect(page.locator('.ef-desk__dot.is-ok')).toBeVisible();
  const canvas = page.locator('.ef-br__view canvas');
  await page.waitForTimeout(2000); // first frames
  const box = await canvas.boundingBox();

  // The remote page's layout, measured in a page of the same size.
  const probe = await context.browser().newPage({ viewport: { width: Math.round(box.width), height: Math.round(box.height) } });
  await probe.goto(lobUrl);
  const at = await probe.evaluate(() => Object.fromEntries(['t', 'small'].map((id) => {
    const r = document.getElementById(id).getBoundingClientRect();
    return [id, { x: r.x + Math.min(r.width / 2, 30), y: r.y + r.height / 2 }];
  })));
  await probe.close();
  const click = (id) => page.mouse.click(box.x + at[id].x, box.y + at[id].y);

  await test.step('a site outside the allowlist is refused', async () => {
    await address.click();
    await address.fill('http://outside.example.invalid/');
    await address.press('Enter');
    await expect(page.locator('.ef-br__toast.is-error')).toContainText('outside.example.invalid');
    await expect(address).not.toHaveValue(/outside/);
  });

  await test.step('a download lands in the session folder, then on this computer', async () => {
    await click('small');
    await expect(page.locator('.ef-br__toast')).toContainText('export.csv');
    await page.click('.ef-desk__start');
    await page.locator('.ef-desk__menu button', { hasText: 'Fichiers' }).click();
    const row = page.locator('.ef-files-split > .ef-files tbody tr', { hasText: 'export.csv' });
    await expect(row).toBeVisible();
    await row.click();
    const [download] = await Promise.all([
      page.waitForEvent('download'),
      page.locator('.ef-files__btn', { hasText: 'Enregistrer sur ce poste' }).click()
    ]);
    expect(download.suggestedFilename()).toBe('export.csv');
    expect(fs.readFileSync(await download.path(), 'utf8')).toContain('411000;Dupont;1200,00');
  });

  await test.step('Ctrl+C in the page reaches the local clipboard', async () => {
    await page.locator('.ef-desk__task', { hasText: 'Navigateur' }).click();
    await page.evaluate(() => navigator.clipboard.writeText('(vide)'));
    await click('t');
    await page.keyboard.type('Facture 2026-117');
    await page.keyboard.press('Control+a');
    await page.keyboard.press('Control+c');
    await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toBe('Facture 2026-117');
  });

  await test.step('a Terminal window opens an SSH shell, and closing it ends the session', async () => {
    await page.click('.ef-desk__start');
    await page.locator('.ef-desk__menu button', { hasText: 'Terminal' }).click();
    const select = page.locator('.ef-term__form select');
    const value = await select.locator('option', { hasText: 'ssh-e2e' }).getAttribute('value');
    await select.selectOption(value);
    await page.locator('.ef-term__form button[type=submit]').click();
    const rows = page.locator('.xterm-rows').last();
    await expect(rows).toContainText('toy shell', { timeout: 20_000 });
    await page.keyboard.type('who');
    await page.keyboard.press('Enter');
    await expect(rows).toContainText('shell-id=');
    const before = await api(token, '/api/sessions');
    const ssh = (before.items || []).find((s) => s.protocol === 'ssh' && s.status === 'active');
    expect(ssh).toBeTruthy();
    await page.locator('.ef-desk__win.is-active .ef-desk__ctl .is-close').click();
    await expect.poll(async () => {
      const after = await api(token, '/api/sessions');
      return (after.items || []).find((s) => s.id === ssh.id)?.status;
    }).toBe('terminated');
  });

  // The desktop's own session ends from the taskbar.
  page.on('dialog', (d) => d.accept());
  await page.click('.ef-desk__power');
  await expect(page.locator('.ef-desk__ended')).toBeVisible();
});
