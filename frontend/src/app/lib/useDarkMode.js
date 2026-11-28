import { useEffect, useState } from 'react';

const STORAGE_KEY = 'endoriumfort_darkmode';

// Persisted light/dark preference; mirrors it on <html data-theme>.
export function useDarkMode() {
  const [darkMode, setDarkMode] = useState(() => {
    try { return localStorage.getItem(STORAGE_KEY) === 'true'; } catch (_) { return false; }
  });

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', darkMode ? 'dark' : 'light');
    try { localStorage.setItem(STORAGE_KEY, darkMode ? 'true' : 'false'); } catch (_) {}
  }, [darkMode]);

  const toggleDarkMode = () => setDarkMode((prev) => !prev);

  return { darkMode, setDarkMode, toggleDarkMode };
}
