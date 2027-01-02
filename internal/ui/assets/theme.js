// Runs before the page is drawn, so the wrong colours never flash up.
try {
  const theme = localStorage.getItem('theme');
  if (theme === 'light' || theme === 'dark') document.documentElement.dataset.theme = theme;
} catch { /* without storage, the setting of the system counts */ }

// In a low window, the menu of the administration scrolls. It stays where it was on the page before, and only moves as far as the
// current entry needs to be in view. It already has its place when the page is drawn for the first time.
const startSide = () => {
  const side = document.querySelector('.side'), here = side?.querySelector('[aria-current]');
  try { side?.scrollTo(0, sessionStorage.getItem('side')); } catch { /* no storage: only the current entry decides */ }
  if (!here) return;
  const all = side.getBoundingClientRect(), { top, bottom } = here.getBoundingClientRect();
  side.scrollTop += Math.min(top - all.top, 0) || Math.max(Math.ceil(bottom - Math.min(all.bottom, innerHeight)), 0); // scrollIntoView would also move the page
};
const beforeItIsDrawn = () => {
  if (document.querySelector('.side + *')) startSide(); // all entries are there
  else if (document.readyState === 'loading') requestAnimationFrame(beforeItIsDrawn);
};
requestAnimationFrame(beforeItIsDrawn);
document.addEventListener('scroll', ({ target }) => {
  if (target.matches?.('.side')) try { sessionStorage.setItem('side', target.scrollTop); } catch { /* see above */ }
}, { capture: true, passive: true });
addEventListener('pageshow', (e) => { if (e.persisted) startSide(); }); // the browser brings a page back from its memory
