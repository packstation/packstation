// The pages work without this file. It makes them nicer to use.

// Appearance
const looks = document.querySelectorAll('[name=theme]');
for (const look of looks) {
  look.closest('fieldset').hidden = false;
  look.checked = look.value === (document.documentElement.dataset.theme ?? '');
  look.addEventListener('change', () => {
    if (look.value) document.documentElement.dataset.theme = look.value;
    else delete document.documentElement.dataset.theme;
    try { localStorage.setItem('theme', look.value); } catch { /* the choice then lasts for this page */ }
  });
}

// The menu closes like any other menu.
const menu = document.querySelector('.menu');
if (menu) {
  menu.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && menu.open) { menu.open = false; menu.querySelector('summary').focus(); }
  });
  menu.addEventListener('focusout', (e) => { if (e.relatedTarget && !menu.contains(e.relatedTarget)) menu.open = false; });
  document.addEventListener('pointerdown', (e) => { if (!menu.contains(e.target)) menu.open = false; });
}

// A question that the server has put on the page becomes a dialog over it.
const question = document.getElementById('question');
if (question) {
  const row = document.getElementById(question.dataset.from);
  question.removeAttribute('open');
  row?.scrollIntoView({ block: 'center' });
  question.showModal();
  question.querySelector('[data-close]').addEventListener('click', (e) => { e.preventDefault(); question.close(); });
  question.addEventListener('close', () => {
    history.replaceState(null, '', location.pathname); // so a reload does not ask again
    row?.querySelector('.btn')?.focus();
  });
}

// One click, one request.
document.addEventListener('submit', (e) => {
  if (e.target.dataset.sent) e.preventDefault();
  e.target.dataset.sent = 'yes';
});
addEventListener('pageshow', () => document.querySelectorAll('form').forEach((f) => delete f.dataset.sent));
