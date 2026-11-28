// Isolated browser compatibility (#110): a line-of-business application
// (fake-lob.mjs) opened from a Workspace tile, every behaviour checked on the
// application's side (/log, /uploads) and on the user's (dialogs, files).
// Needs a Chromium for the bastion: E2E_RBI=1, and the bastion started with
// E2E_RBI_CHROMIUM (see e2e/README.md).
import { test, expect } from '@playwright/test';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { readState, signedIn } from './support.mjs';

test.skip(!process.env.E2E_RBI, 'needs E2E_RBI=1 and a bastion started with E2E_RBI_CHROMIUM');
test.describe.configure({ timeout: 300_000 });

const BIG_MB = Number(process.env.E2E_LOB_BIG_MB) || 100;

test('a business application works in the isolated browser, from a Workspace tile', async ({ page, context }) => {
  const { op1, lobUrl } = readState();
  const lob = async (what) => (await (await fetch(`${lobUrl}/${what}`)).text()).split('\n');
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ef-rbi-'));

  await signedIn(page, op1.login, '/workspace');
  const [rbi] = await Promise.all([context.waitForEvent('page'), page.getByText('lob-e2e').first().click()]);
  const canvas = rbi.locator('canvas').first();
  await canvas.waitFor({ timeout: 30_000 });
  await rbi.waitForTimeout(3000); // first frames
  const box = await canvas.boundingBox();

  // The remote page's layout, measured in a page of the same size.
  const probe = await context.browser().newPage({ viewport: { width: Math.round(box.width), height: Math.round(box.height) } });
  await probe.goto(lobUrl);
  const at = await probe.evaluate(() => Object.fromEntries(
    ['t', 'alert', 'confirm', 'prompt', 'popup', 'tab', 'print', 'file', 'files', 'drop', 'small', 'big'].map((id) => {
      const r = document.getElementById(id).getBoundingClientRect();
      return [id, { x: r.x + Math.min(r.width / 2, 30), y: r.y + r.height / 2 }];
    })));
  await probe.close();
  const click = (id) => rbi.mouse.click(box.x + at[id].x, box.y + at[id].y);

  await test.step('typing: accents, euro, @, dash; a shortcut the page handles', async () => {
    await click('t');
    await rbi.keyboard.type('Écriture n°42 : 1 200,50 € @dupont — à régler');
    await rbi.keyboard.press('Tab');
    await expect.poll(() => lob('log')).toContain('saisie: Écriture n°42 : 1 200,50 € @dupont — à régler');
    await click('t');
    await rbi.keyboard.press('Control+s');
    await expect.poll(() => lob('log')).toContain('raccourci Ctrl+S');
  });

  await test.step('JavaScript dialogs are answered by the user', async () => {
    const dialog = rbi.locator('.ef-viewer__jsdialog');
    await click('alert');
    await expect(dialog).toContainText('Écriture enregistrée');
    await dialog.getByRole('button', { name: 'OK' }).click();
    await click('confirm');
    await dialog.getByRole('button', { name: 'Annuler' }).click();
    await expect.poll(() => lob('log')).toContain('confirm: false');
    await click('prompt');
    await dialog.locator('input').fill('2026-117');
    await dialog.getByRole('button', { name: 'OK' }).click();
    await expect.poll(() => lob('log')).toContain('prompt: 2026-117');
  });

  await test.step('a popup and a new tab are shown, then closed', async () => {
    const close = rbi.locator('.ef-viewer__closetab');
    await click('popup');
    await expect(close).toBeVisible();
    await close.click();
    await expect(close).toBeHidden();
    await click('tab');
    await expect(close).toBeVisible();
    await close.click();
    await expect(close).toBeHidden();
  });

  await test.step('printing gives a PDF', async () => {
    const [pdf] = await Promise.all([rbi.waitForEvent('download'), click('print')]);
    const file = path.join(tmp, 'print.pdf');
    await pdf.saveAs(file);
    expect(fs.readFileSync(file).subarray(0, 5).toString()).toBe('%PDF-');
  });

  await test.step(`uploads: ${BIG_MB} MB through the page's picker, several files, a drop`, async () => {
    const big = path.join(tmp, 'piece.bin');
    fs.writeFileSync(big, crypto.randomBytes(BIG_MB * 1024 * 1024));
    const [chooser] = await Promise.all([rbi.waitForEvent('filechooser'), click('file')]);
    await chooser.setFiles(big);
    await expect.poll(() => lob('uploads'), { timeout: 120_000 }).toContain(`piece.bin ${BIG_MB * 1024 * 1024}`);
    const a = path.join(tmp, 'facture-a.pdf');
    const b = path.join(tmp, 'facture-b.pdf');
    fs.writeFileSync(a, 'A'.repeat(1000));
    fs.writeFileSync(b, 'B'.repeat(2000));
    const [several] = await Promise.all([rbi.waitForEvent('filechooser'), click('files')]);
    await several.setFiles([a, b]);
    await expect.poll(() => lob('uploads')).toEqual(expect.arrayContaining(['facture-a.pdf 1000', 'facture-b.pdf 2000']));
    await rbi.evaluate(({ x, y }) => {
      const target = document.elementFromPoint(x, y);
      const dt = new DataTransfer();
      dt.items.add(new File(['déposé'.repeat(100)], 'note-depot.txt', { type: 'text/plain' }));
      for (const type of ['dragover', 'drop'])
        target.dispatchEvent(new DragEvent(type, { dataTransfer: dt, clientX: x, clientY: y, bubbles: true, cancelable: true }));
    }, { x: box.x + at.drop.x, y: box.y + at.drop.y });
    await expect.poll(() => lob('uploads')).toContain('note-depot.txt 800');
  });

  await test.step(`downloads: a CSV and ${BIG_MB} MB`, async () => {
    const [csv] = await Promise.all([rbi.waitForEvent('download'), click('small')]);
    const csvFile = path.join(tmp, 'export.csv');
    await csv.saveAs(csvFile);
    expect(fs.readFileSync(csvFile, 'utf8')).toContain('Dupont');
    const [archive] = await Promise.all([rbi.waitForEvent('download', { timeout: 120_000 }), click('big')]);
    const file = path.join(tmp, 'archive.bin');
    await archive.saveAs(file);
    const data = fs.readFileSync(file);
    expect(data.length).toBe(BIG_MB * 1024 * 1024);
    expect([data[0], data[257], data[data.length - 1]]).toEqual([0, 1, 255]);
  });

  fs.rmSync(tmp, { recursive: true, force: true });
});
