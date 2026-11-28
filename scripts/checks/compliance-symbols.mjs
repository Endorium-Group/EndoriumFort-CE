// compliance/compliance-mapping.md cites code as `file.ext symbol`; auditors
// follow those references, so a rename must fail here instead of silently
// breaking the matrix. Cited premium files (pro/...) are skipped when the
// overlay is absent (Community tree).
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const doc = fs.readFileSync('compliance/compliance-mapping.md', 'utf8');
const refs = [
  ...new Set(
    [...doc.matchAll(/`([A-Za-z0-9_./-]+\.(?:h|cc))(?: ([A-Za-z_][A-Za-z0-9_]*))?`/g)].map((m) =>
      `${m[1]} ${m[2] ?? ''}`.trim(),
    ),
  ),
];
// Known drift, tracked on purpose: "<file> <symbol>  # reason" per line.
const allowFile = 'scripts/checks/compliance-symbols.allow';
const allowed = new Set(
  fs.existsSync(allowFile)
    ? fs
        .readFileSync(allowFile, 'utf8')
        .split('\n')
        .map((l) => l.replace(/#.*/, '').trim())
        .filter(Boolean)
    : [],
);
const tracked = execFileSync('git', ['ls-files', 'backend/src'], { encoding: 'utf8' }).split('\n').filter(Boolean);

let bad = 0;
for (const ref of refs) {
  if (allowed.has(ref)) continue;
  const [file, symbol] = ref.split(' ');
  const target = tracked.find((f) => f === path.posix.join('backend/src', file));
  if (!target) {
    if (file.startsWith('pro/') && !fs.existsSync('backend/src/pro')) continue;
    console.error(`compliance: ${file} (cited in compliance-mapping.md) does not exist`);
    bad++;
    continue;
  }
  if (symbol && !new RegExp(`\\b${symbol}\\b`).test(fs.readFileSync(target, 'utf8'))) {
    console.error(`compliance: ${symbol} not found in ${target}`);
    bad++;
  }
}
if (bad) process.exit(1);
console.log(`compliance: ${refs.length} cited code references resolve`);
