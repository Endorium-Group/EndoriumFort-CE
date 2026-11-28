// Same rule as the Release Gate's "Enforce changelog updates": runtime changes
// (backend/src, frontend/src, agent Go files) need a CHANGELOG.md entry.
// Compares HEAD with the merge base of the target branch (default
// origin/master; pass another ref as the first argument). Skips quietly when
// the ref is unknown or HEAD is that branch.
import { execFileSync } from 'node:child_process';

const git = (...a) => execFileSync('git', a, { encoding: 'utf8' }).trim();
const base = process.argv[2] ?? 'origin/master';
let mergeBase;
try {
  mergeBase = git('merge-base', base, 'HEAD');
} catch {
  console.log(`changelog: ${base} not found, skipped`);
  process.exit(0);
}
if (mergeBase === git('rev-parse', 'HEAD')) {
  console.log(`changelog: no commits beyond ${base}, skipped`);
  process.exit(0);
}
const changed = git('diff', '--name-only', mergeBase, 'HEAD').split('\n').filter(Boolean);
const runtime = changed.filter((f) => /^(backend\/src\/|frontend\/src\/)/.test(f) || /^agent\/.*\.go$/.test(f));
if (runtime.length && !changed.includes('CHANGELOG.md')) {
  console.error('changelog: CHANGELOG.md must be updated for backend/frontend/agent runtime changes:');
  for (const f of runtime.slice(0, 10)) console.error(`  ${f}`);
  if (runtime.length > 10) console.error(`  … and ${runtime.length - 10} more`);
  process.exit(1);
}
console.log('changelog: ok');
