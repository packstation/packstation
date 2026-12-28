// Runs before the page is drawn, so the wrong colours never flash up.
try {
  const theme = localStorage.getItem('theme');
  if (theme === 'light' || theme === 'dark') document.documentElement.dataset.theme = theme;
} catch { /* without storage, the setting of the system counts */ }
