// Open-core boundary (docs/OPEN-CORE.md): premium code is reachable only
// through register_pro_features(), so Community code must never include or
// import from the pro/ overlay. Tests are EE-only targets and are not checked.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';

const files = execFileSync('git', ['ls-files', 'backend/src', 'frontend/src'], { encoding: 'utf8' })
  .split('\n')
  .filter(Boolean)
  .filter((f) => fs.existsSync(f));

const rules = [
  // C++ outside the overlay: no #include of pro/ headers.
  {
    when: (f) => f.startsWith('backend/src/') && !f.startsWith('backend/src/pro/') && /\.(cc|h)$/.test(f),
    re: /^\s*#\s*include\s*[<"]pro\//,
    what: 'includes a pro/ header',
  },
  // Frontend outside the overlay: reach premium UI only through the @pro alias.
  {
    when: (f) =>
      f.startsWith('frontend/src/') &&
      !f.startsWith('frontend/src/pro/') &&
      !f.startsWith('frontend/src/pro-stub/') &&
      /\.(js|jsx)$/.test(f),
    re: /(?:from|import)\s*\(?\s*['"](?:\.{1,2}\/)+(?:[\w-]+\/)*pro\//,
    what: 'imports pro/ by relative path (use the @pro alias)',
  },
];

let bad = 0;
for (const f of files) {
  for (const rule of rules) {
    if (!rule.when(f)) continue;
    fs.readFileSync(f, 'utf8')
      .split('\n')
      .forEach((line, i) => {
        if (rule.re.test(line)) {
          console.error(`open-core: ${f}:${i + 1} ${rule.what}`);
          bad++;
        }
      });
  }
}
if (bad) process.exit(1);
console.log(`open-core: no boundary violations in ${files.length} files`);
