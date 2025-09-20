(function () {
  const btn = document.getElementById('themeToggle');

  // Load saved preference
  const saved = localStorage.getItem('theme'); // 'light' | 'dark'
  if (saved === 'dark') document.body.setAttribute('data-theme','dark');
  if (saved === 'light') document.body.removeAttribute('data-theme'); // light = default

  const syncIcon = () => {
    const isDark = document.body.getAttribute('data-theme') === 'dark';
    if (btn) btn.textContent = isDark ? '🌞' : '🌙'; // show opposite mode icon
  };
  syncIcon();

  btn?.addEventListener('click', () => {
    const isDark = document.body.getAttribute('data-theme') === 'dark';
    if (isDark) {
      // switch to light (default: remove attribute)
      document.body.removeAttribute('data-theme');
      localStorage.setItem('theme', 'light');
    } else {
      // switch to dark
      document.body.setAttribute('data-theme','dark');
      localStorage.setItem('theme', 'dark');
    }
    syncIcon();
  });
})();
