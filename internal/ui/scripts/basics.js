// What is the same on all pages: the appearance, the menus, the copy buttons and the bars of a chart.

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

// The menus close like any other menu.
const openMenu = (within) => within.closest?.(':is(.menu, .pick)[open]');
document.addEventListener('keydown', (e) => {
  const menu = openMenu(e.target);
  if (e.key === 'Escape' && menu) { menu.open = false; menu.querySelector('summary').focus(); }
});
document.addEventListener('focusout', (e) => {
  const menu = openMenu(e.target);
  if (menu && e.relatedTarget && !menu.contains(e.relatedTarget)) menu.open = false;
});
document.addEventListener('pointerdown', (e) => document.querySelectorAll(':is(.menu, .pick)[open]').forEach((menu) => { if (!menu.contains(e.target)) menu.open = false; }));

// In a low window, the navigation of the administration scrolls. The current place is in view.
const startSide = () => {
  const side = document.querySelector('.side'), here = side?.querySelector('[aria-current]');
  if (here) side.scrollTop = here.offsetTop + 2 * here.offsetHeight - side.clientHeight;
};
startSide();

// The address can name a field. Firefox only scrolls there, and takes the focus away if it is set before the page has loaded.
if (location.hash) addEventListener('load', () => document.querySelector(`input#${CSS.escape(location.hash.slice(1))}`)?.focus());

// A copy button says that it has copied. One with an icon does so for a moment, and stands before the text for screen readers.
document.addEventListener('click', async (e) => {
  const button = e.target.closest('[data-copies]');
  if (!button) return;
  const what = document.getElementById(button.dataset.copies), small = button.matches('.copy'), said = small ? button.nextElementSibling : button.firstElementChild;
  try { await navigator.clipboard.writeText(what.textContent); } catch { getSelection().selectAllChildren(what); return; }
  said.textContent = 'Copied';
  if (!small) return;
  button.classList.add('copied');
  setTimeout(() => { button.classList.remove('copied'); said.textContent = ''; }, 2000);
});

const startCopyButtons = (part) => {
  part.querySelectorAll('[data-copies]').forEach((b) => { b.hidden = false; }); // before a dialog looks where the focus goes
};

const startCharts = (part) => {
  // The value of a bar stands above it. Without scripts, the browser shows the title of the bar.
  for (const chart of part.querySelectorAll('.chart')) {
    const tip = document.createElement('span'), says = new Map([...chart.querySelectorAll('g')].map((g) => [g, g.querySelector('title').textContent]));
    let on;
    tip.className = 'tip';
    for (const title of chart.querySelectorAll('title')) title.remove();
    const show = (g) => {
      on?.classList.remove('on'); on = g; tip.remove();
      if (!g) return;
      g.classList.add('on'); tip.textContent = says.get(g); chart.append(tip);
      const all = chart.getBoundingClientRect(), at = g.getBoundingClientRect(), half = tip.offsetWidth / 2;
      tip.style.left = `${Math.min(Math.max(at.left + at.width / 2 - all.left, half), all.width - half)}px`;
    };
    chart.addEventListener('pointerover', (e) => show(e.target.closest('g')));
    chart.addEventListener('pointerleave', () => show());
  }
};
