// Sizes in the drive's language (French units in French).
export function formatBytes(bytes, locale) {
  const value = Number(bytes) || 0;
  if (value < 1024) return `${value} ${locale === 'fr' ? 'o' : 'B'}`;
  const units = locale === 'fr' ? ['Ko', 'Mo', 'Go', 'To'] : ['KB', 'MB', 'GB', 'TB'];
  let n = value / 1024;
  let i = 0;
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024;
    i += 1;
  }
  return `${n.toLocaleString(locale, { maximumFractionDigits: n < 10 ? 1 : 0 })} ${units[i]}`;
}
