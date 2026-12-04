// Applies the saved light/dark mode before the first paint. Served as a file
// (not inline) so the strict CSP needs no 'unsafe-inline'. Mirrors
// mode-watcher's setInitialMode with defaultMode "system", defaultTheme "dark".
(function () {
  var root = document.documentElement;
  var mode = 'system', theme = 'dark';
  try { mode = localStorage.getItem('mode-watcher-mode') || mode; theme = localStorage.getItem('mode-watcher-theme') || theme; } catch (e) {}
  var light = mode === 'light' || (mode === 'system' && window.matchMedia('(prefers-color-scheme: light)').matches);
  root.classList.toggle('dark', !light);
  root.style.colorScheme = light ? 'light' : 'dark';
  if (theme) root.setAttribute('data-theme', theme);
})();
