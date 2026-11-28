// Fails when frontend/src/shared/i18n/en.js and fr.js do not define the same
// keys (a missing key renders the raw key or a fallback in one language).
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const dir = path.resolve(import.meta.dirname, '../../frontend/src/shared/i18n');

function flatten(obj, prefix = '', out = new Set()) {
  for (const [k, v] of Object.entries(obj)) {
    const key = prefix ? `${prefix}.${k}` : k;
    if (v && typeof v === 'object' && !Array.isArray(v)) flatten(v, key, out);
    else out.add(key);
  }
  return out;
}

const load = async (name) => flatten((await import(pathToFileURL(path.join(dir, `${name}.js`)))).default);
const [en, fr] = [await load('en'), await load('fr')];
const missingInFr = [...en].filter((k) => !fr.has(k)).sort();
const missingInEn = [...fr].filter((k) => !en.has(k)).sort();

for (const k of missingInFr) console.error(`i18n: "${k}" is in en.js but missing from fr.js`);
for (const k of missingInEn) console.error(`i18n: "${k}" is in fr.js but missing from en.js`);
if (missingInFr.length || missingInEn.length) process.exit(1);
console.log(`i18n: en.js and fr.js agree (${en.size} keys)`);
