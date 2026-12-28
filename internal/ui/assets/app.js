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
  question.querySelectorAll('[data-copies]').forEach((b) => { b.hidden = false; }); // before the dialog looks where the focus goes
  row?.scrollIntoView({ block: 'center' });
  question.showModal();
  question.querySelector('[data-close]').addEventListener('click', (e) => { e.preventDefault(); question.close(); });
  // A reload must neither ask for a new secret nor show this one again.
  if ('secret' in question.dataset) history.replaceState(null, '', question.querySelector('[data-close]').href);
  question.addEventListener('close', () => {
    history.replaceState(null, '', question.querySelector('[data-close]').href); // so a reload does not ask again
    (row?.matches('.btn') ? row : row?.querySelector('.btn'))?.focus();
  });
}

// The address can name a field. Firefox only scrolls there, and takes the focus away if it is set before the page has loaded.
if (location.hash) addEventListener('load', () => document.querySelector(`input#${CSS.escape(location.hash.slice(1))}`)?.focus());

for (const button of document.querySelectorAll('[data-copies]')) {
  const what = document.getElementById(button.dataset.copies), said = button.firstElementChild;
  button.addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(what.textContent); said.textContent = 'Copied'; } catch { getSelection().selectAllChildren(what); }
  });
}

// The code is asked for after the password, but everything is sent at once: the answer never says which part was wrong.
const steps = document.querySelector('[data-at]');
if (steps) {
  const form = steps.querySelector('form'), { username, password, code } = form.elements;
  const back = form.querySelector('[type=button]'), button = form.querySelector('[type=submit]'), quiet = !button.matches('.btn-primary');
  const go = (step, field) => {
    steps.dataset.at = step;
    if (quiet) button.classList.toggle('btn-primary', step === '2');
    field.focus();
  };
  back.hidden = false;
  back.addEventListener('click', () => go('1', password));
  form.addEventListener('submit', (e) => {
    const first = steps.dataset.at === '1', complete = (first ? [username, password] : [code]).every((field) => field.reportValidity());
    if (complete && !first) return;
    e.preventDefault();
    e.stopPropagation(); // nothing is sent yet
    if (complete) go('2', code);
  });
}

// One click, one request.
document.addEventListener('submit', (e) => {
  if (e.target.dataset.sent) e.preventDefault();
  e.target.dataset.sent = 'yes';
});
addEventListener('pageshow', () => document.querySelectorAll('form').forEach((f) => delete f.dataset.sent));

// A new password can be checked before it is saved.
for (const box of document.querySelectorAll('[data-shows]')) {
  const field = document.getElementById(box.dataset.shows);
  box.closest('label').hidden = false;
  box.addEventListener('change', () => { field.type = box.checked ? 'text' : 'password'; });
  field.form.addEventListener('submit', () => { field.type = 'password'; }); // browsers may keep what stands in a text field
}

// A search box shows what matches while somebody types. The server draws the options, see /access/find.
function startPicker(picker) {
  const box = picker.querySelector('input'), picked = picker.querySelector('.picked'), one = 'single' in picker.dataset;
  const find = document.createElement('div'), list = document.createElement('ul'), said = document.createElement('span');
  find.className = 'find'; list.className = 'options'; said.className = 'vh';
  list.id = `${box.id}-options`; list.hidden = true;
  list.setAttribute('role', 'listbox'); list.setAttribute('aria-label', `${picker.querySelector('label').textContent}, found`); said.setAttribute('role', 'status');
  for (const [k, v] of Object.entries({ role: 'combobox', 'aria-autocomplete': 'list', 'aria-expanded': 'false', 'aria-controls': list.id })) box.setAttribute(k, v);
  box.replaceWith(find); find.append(box, list); picker.append(said);

  const active = () => list.querySelector('[aria-selected=true]');
  const mark = (option) => {
    active()?.setAttribute('aria-selected', 'false');
    option?.setAttribute('aria-selected', 'true');
    option?.scrollIntoView({ block: 'nearest' });
    if (option) box.setAttribute('aria-activedescendant', option.id); else box.removeAttribute('aria-activedescendant');
  };
  const open = (yes) => { list.hidden = !yes; box.setAttribute('aria-expanded', String(yes)); if (!yes) mark(null); };

  let asked = 0, timer;
  const search = async () => {
    const mine = ++asked, q = box.value.trim();
    if (!q) return open(false);
    try {
      const answer = await fetch(`/access/find?${new URLSearchParams({ in: picker.dataset.in, q })}`);
      const html = await answer.text();
      if (mine !== asked) return; // somebody has typed on
      if (!answer.ok) throw new Error(String(answer.status));
      list.innerHTML = html;
    } catch {
      if (mine === asked) { open(false); said.textContent = 'The search did not work'; }
      return;
    }
    const chosen = [...picked.querySelectorAll('input')].map((i) => i.value);
    [...list.children].forEach((o, i) => { o.id = `${list.id}-${i}`; if (chosen.includes(o.dataset.value)) o.remove(); });
    open(list.children.length > 0);
    // With an unknown name in the list, only a full match is marked: Enter must not choose another group by accident.
    const same = [...list.children].find((o) => !o.querySelector('.typed') && o.dataset.title.toLowerCase() === q.toLowerCase());
    mark(same ?? (list.querySelector('.typed') ? null : list.firstElementChild));
  };

  const tidy = () => { box.hidden = one && picked.children.length > 0; picker.dispatchEvent(new Event('picked', { bubbles: true })); };
  const addRemove = (li) => {
    const b = document.createElement('button');
    b.type = 'button'; b.setAttribute('aria-label', `Remove ${li.dataset.title}`);
    b.innerHTML = '<svg class="icon" viewBox="0 0 16 16" aria-hidden="true"><path d="m4.5 4.5 7 7m0-7-7 7"/></svg>';
    b.addEventListener('click', () => { li.remove(); tidy(); said.textContent = `${li.dataset.title} removed`; box.focus(); });
    li.append(b);
  };
  const choose = (option) => {
    const li = document.createElement('li'), value = document.createElement('input');
    for (const k of ['title', 'own', 'service']) if (k in option.dataset) li.dataset[k] = option.dataset[k];
    value.type = 'hidden'; value.name = `${box.name}_chosen`; value.value = option.dataset.value;
    li.append(option.firstElementChild, value); addRemove(li); picked.append(li);
    asked++; box.value = ''; box.removeAttribute('aria-invalid'); picker.querySelector('.error')?.remove(); open(false); tidy();
    said.textContent = `${li.dataset.title} added`; (one ? li.querySelector('button') : box).focus();
    const form = picker.closest('form');
    if ('atOnce' in form.dataset) form.requestSubmit();
  };

  box.addEventListener('input', () => { clearTimeout(timer); asked++; timer = setTimeout(search, 150); });
  box.addEventListener('blur', () => open(false));
  list.addEventListener('pointerdown', (e) => e.preventDefault()); // the box keeps the focus
  list.addEventListener('click', (e) => { const o = e.target.closest('[role=option]'); if (o) choose(o); });
  box.addEventListener('keydown', (e) => {
    const all = [...list.children], at = all.indexOf(active());
    if (e.key === 'Enter') { e.preventDefault(); if (at >= 0) choose(all[at]); else search(); }
    if (e.key === 'Escape' && !list.hidden) { e.preventDefault(); open(false); }
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      if (list.hidden) search();
      else mark(all[at < 0 ? (e.key === 'ArrowDown' ? 0 : all.length - 1) : (at + (e.key === 'ArrowDown' ? 1 : all.length - 1)) % all.length]);
    }
  });
  [...picked.children].forEach(addRemove);
  box.hidden = one && picked.children.length > 0;
}
document.querySelectorAll('.picker').forEach(startPicker);

// Who already can release own uploads starts with the tick. Taking it out revokes the right.
const kinds = document.querySelectorAll('[name=kind]');
const tick = () => {
  const chosen = document.querySelector(`.for-${[...kinds].find((k) => k.checked).value} .picked li`);
  document.querySelectorAll('[name=own]').forEach((own) => { own.checked = !!chosen && 'own' in chosen.dataset; });
  // A last day in this form does not change the right that exists.
  document.querySelectorAll('[data-given]').forEach((note) => { note.hidden = !(chosen && 'own' in chosen.dataset); note.textContent = note.hidden ? '' : `Already given, ${chosen.dataset.own}`; });
};
if (kinds.length) {
  kinds.forEach((k) => k.addEventListener('change', tick));
  document.querySelectorAll('.for-group, .for-user').forEach((p) => p.addEventListener('picked', tick));
}
