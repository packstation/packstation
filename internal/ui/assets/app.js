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

// The menus close like any other menu.
for (const menu of document.querySelectorAll('.menu, .pick')) {
  menu.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && menu.open) { menu.open = false; menu.querySelector('summary').focus(); }
  });
  menu.addEventListener('focusout', (e) => { if (e.relatedTarget && !menu.contains(e.relatedTarget)) menu.open = false; });
  document.addEventListener('pointerdown', (e) => { if (!menu.contains(e.target)) menu.open = false; });
}

// In a low window, the navigation of the administration scrolls. The current place is in view.
{
  const side = document.querySelector('.side'), here = side?.querySelector('[aria-current]');
  if (here) side.scrollTop = here.offsetTop + 2 * here.offsetHeight - side.clientHeight;
}

// The Back link of a file, a user, a group, a service account or a worker leads to the list that the person came from, with its search. If that is not known, it stays as it is.
// It also stays on a page below, such as Add to Group, where it leads to the user.
const backLink = document.querySelector('a.back'), fileOf = location.pathname.match(/^\/(files\/sub|received\/[a-z]{3}|access\/(users|groups|accounts)\/[a-z]{3}|workers\/cmp)_[^/]+/)?.[0];
const lists = [[/^\/queue(\/(retry|paused|all|scans))?$/, 'Shipments'], [/^\/(files|downloads)$/, 'My Parcels'], [/^\/audit$/, 'Audit'], [/^\/access\/users$/, 'Users'], [/^\/access\/groups$/, 'Groups'], [/^\/access\/accounts$/, 'Service accounts'], [/^\/workers$/, 'Workers'], [/^\/workers\/cmp_[^/]+$/, 'Worker']];
const listAt = (address) => {
  const to = address && new URL(address), name = to && to.origin === location.origin && lists.find(([path]) => path.test(to.pathname))?.[1];
  if (!name) return null;
  to.searchParams.delete('again'); // the note about a retry is over
  return { file: fileOf, name, to: to.pathname + to.search, events: to.searchParams.has('submission') }; // the events of one file are no list to go back to
};
try {
  if (backLink && fileOf) {
    const page = listAt(document.referrer), last = page?.to.startsWith(fileOf) ? null : page, before = JSON.parse(sessionStorage.getItem('list')), known = before?.file === fileOf && before;
    const from = known && (!last || last.events) ? known : last; // after a button, the page before is the file itself
    if (from) sessionStorage.setItem('list', JSON.stringify(from));
    if (from && backLink.getAttribute('href') !== fileOf) {
      backLink.href = from.to;
      backLink.lastChild.data = from.name;
      const places = [...document.querySelectorAll('.nav a')]; // the place in the head is that of the list
      if (!document.querySelector('.side') && places.some((a) => a.textContent === from.name)) for (const a of places) { if (a.textContent === from.name) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current'); }
    }
  } else if (!document.querySelector('.topbar') || listAt(location.href)?.events === false) sessionStorage.removeItem('list'); // another person may sign in, or this one looks elsewhere
} catch { /* no storage: the link stays as it is */ }

// It also leads to the same place in that list: the link that was used is again where it was, also if there are new entries above it.
try {
  const list = () => { const at = listAt(location.href); return at && !at.events ? at.to : null; };
  const same = (href) => [...document.querySelectorAll('main a[href]')].filter((a) => a.getAttribute('href') === href);
  const row = JSON.parse(sessionStorage.getItem('row')), keep = (r) => sessionStorage.setItem('row', JSON.stringify(r));
  if (backLink && fileOf) backLink.addEventListener('click', (e) => { if (row?.list === backLink.getAttribute('href') && !e.ctrlKey && !e.metaKey && !e.shiftKey) keep({ ...row, back: true }); });
  if (list()) { // the page of a worker is both
    sessionStorage.removeItem('row');
    if (row?.back && row.list === list()) {
      scrollTo(0, row.y);
      const link = same(row.href).at(-row.last);
      if (link) scrollBy(0, link.getBoundingClientRect().top - row.top);
      if (row.keys) link?.focus({ preventScroll: true });
    }
    document.addEventListener('click', (e) => {
      const link = e.target.closest('main a[href]:not(.back)'), href = link?.getAttribute('href'), all = link && same(href);
      if (link) keep({ list: list(), href, last: all.length - all.indexOf(link), top: link.getBoundingClientRect().top, y: scrollY, keys: !e.detail });
    });
  }
} catch { /* no storage: the list starts at the top */ }

// The address can name a field. Firefox only scrolls there, and takes the focus away if it is set before the page has loaded.
if (location.hash) addEventListener('load', () => document.querySelector(`input#${CSS.escape(location.hash.slice(1))}`)?.focus());

// A mistake that has been corrected no longer looks like one. The list at the top stays.
const corrected = (e) => {
  const field = e.target;
  if (field.getAttribute?.('aria-invalid') === 'true' && field.value) { field.removeAttribute('aria-invalid'); document.getElementById(`${field.id}-error`)?.remove(); }
};
for (const type of ['input', 'change', 'picked']) document.addEventListener(type, corrected);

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

// Back may show a page from the memory of the browser. If this tab has sent a form since, the page is out of date and loads again.
// It stays if something was typed, or if it shows what a new load would not: a mistake, an answer or a secret.
let seen, touched;
const count = (more = 0) => { // of the forms that this tab has sent. Not a time, because a clock can go back.
  try {
    const n = Number(sessionStorage.getItem('sent')) + more;
    if (more) sessionStorage.setItem('sent', n);
    return n;
  } catch { return 0; } // no storage: only the page of the form loads again
};
const fresh = () => { seen = count(); touched = !!document.querySelector('[data-unsaved], [data-answered], [data-secret], main .error, .blank h1'); };
for (const type of ['input', 'picked']) document.addEventListener(type, (e) => { if (!e.target.closest('[role=search]')) touched = true; });

// The value of a bar stands above it. Without scripts, the browser shows the title of the bar.
for (const chart of document.querySelectorAll('.chart')) {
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

// One click, one request.
document.addEventListener('submit', (e) => {
  const form = e.target;
  if ('inPlace' in form.dataset && !e.defaultPrevented) {
    e.preventDefault();
    visit(`${form.getAttribute('action')}?${new URLSearchParams(new FormData(form))}`, e.submitter ?? form.querySelector('[type=submit]'));
    return;
  }
  halt();
  if (form.dataset.sent) { e.preventDefault(); return; }
  form.dataset.sent = 'yes';
  if ((e.submitter?.formMethod || form.method) === 'post') count(1);
  if (e.defaultPrevented) return;
  if ('stays' in form.dataset || form.closest('#question')) { e.preventDefault(); send(form, e.submitter); }
  else if (form.id === 'draft' && e.submitter?.name === 'ask') { e.preventDefault(); askFirst(form, e.submitter); }
  else if (form.id === 'draft') ask(false);
  if (!e.defaultPrevented && !form.hasAttribute('data-long')) e.submitter?.setAttribute('aria-busy', 'true');
});
addEventListener('pageshow', (e) => { // also when the browser brings a page back from its memory
  if (e.persisted && (document.querySelector('form[method=post][data-sent]') || !touched && seen !== count())) location.reload();
  document.querySelectorAll('form').forEach((f) => { delete f.dataset.sent; f.inert = false; });
  document.querySelectorAll('[aria-busy]').forEach((e) => e.removeAttribute('aria-busy'));
});

// A click in a navigation marks the new place at once and not only on the next page. Between the two, no entry goes on and off.
let unmark = () => {}, unmarks;
document.addEventListener('click', (e) => {
  const link = e.target.closest('.side a, .nav a, .tabs a');
  if (!link || e.defaultPrevented || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
  unmark(); // of several quick clicks, only the last one counts
  const was = link.closest('nav').querySelector('[aria-current]');
  if (link === was) return;
  const value = was?.getAttribute('aria-current');
  unmark = () => { link.removeAttribute('aria-current'); was?.setAttribute('aria-current', value); unmark = () => {}; };
  was?.removeAttribute('aria-current');
  link.setAttribute('aria-current', 'page');
  clearTimeout(unmarks);
  const later = () => { if (visiting) unmarks = setTimeout(later, 10000); else unmark(); };
  unmarks = setTimeout(later, 10000); // browsers don't say that a load was stopped
});
addEventListener('keydown', (e) => { if (e.key === 'Escape' && !e.defaultPrevented) { halt(); unmark(); } }); // it stops a load
addEventListener('pageshow', () => unmark());

// ask says whether the browser asks before a draft is lost.
const leaving = (e) => { e.preventDefault(); unmark(); }; // the person may stay
const ask = (yes) => (yes ? addEventListener : removeEventListener)('beforeunload', leaving);

// askFirst puts the question about a draft over the form. Only the question has an entry in the history: Back closes it, and the
// draft stays. After Save, Back leads to the form as it is saved.
const askFirst = async (form, button) => {
  const to = new URL(form.action);
  to.search = new URLSearchParams([...new FormData(form), [button.name, button.value]]);
  button.setAttribute('aria-busy', 'true');
  form.inert = true;
  let page;
  try {
    const answer = await fetch(to, { headers: { Accept: 'text/html' } });
    if (!answer.redirected) page = new DOMParser().parseFromString(await answer.text(), 'text/html');
  } catch { /* the browser shows what is wrong */ }
  if (!page?.getElementById('draft')) { ask(false); location.assign(to); return; } // the sign-in, an error, or nothing to save
  renew(page, button);
  if (!document.querySelector('dialog:modal')) closed();
  else if (!history.state?.question) { history.replaceState(history.state, '', location.pathname); history.pushState({ question: true }, ''); }
};
const aboutDraft = () => document.querySelector(':is(#draft, :has(#draft)) ~ #question:modal');
const closed = () => { if (history.state?.question) history.back(); };

// send gives a form with data-stays, or that of a question, to the server and puts the answer in the place of this page. If
// the answer is anything else, such as an error, the page stays as it is, with all that was typed, and says so. Nothing is
// ever sent again by itself.
const send = async (form, button) => {
  const body = new URLSearchParams(new FormData(form)), used = button?.matches('.vh') ? document.activeElement : button, question = form.closest('#question');
  if (button?.name) body.append(button.name, button.value);
  document.querySelector('.notice[data-trouble]')?.remove();
  used?.setAttribute('aria-busy', 'true');
  form.inert = true; // what is typed now would be lost
  let answer, page;
  try {
    answer = await fetch(form.action, { method: 'POST', body });
    page = new DOMParser().parseFromString(await answer.text(), 'text/html');
  } catch { /* nobody knows how far it got */ }
  const ours = page?.querySelector('link[href^="/assets/"]') && page.querySelector('main');
  if (ours && answer.redirected && page.querySelector('.topbar')) { // saved
    const to = new URL(answer.url);
    ask(false);
    if (history.state?.question) { location.replace(to); return; }
    if (question && document.getElementById('draft')) history.replaceState(history.state, '', location.pathname); // Back leads to the form as it is saved, not to the draft
    // The page of a file always loads as a whole: its state decides what is on it.
    if (question && to.pathname === location.pathname && !to.pathname.startsWith('/files/')) { history.replaceState(history.state, '', to); renew(page, used); } else location.assign(to);
    return;
  }
  const next = ours && !answer.redirected && page.getElementById('question');
  if (question && next && !('secret' in next.dataset) && !('renews' in next.dataset)) { // a mistake, and nothing else on the page has changed
    if (question.isConnected) question.replaceWith(next); else document.querySelector('main').append(next); // it was closed in the meantime
    startPage(next);
    return;
  }
  // A secret that is shown once, or a page that says what has happened. An error has its heading in .blank.
  if (question && (next || ours && !answer.redirected && page.querySelector('.topbar') && !page.querySelector('.blank h1'))) {
    const to = new URL((next || question).querySelector('[data-close]').href); // a reload must not send the form again
    if (to.pathname === location.pathname) history.replaceState(history.state, '', to);
    else { history.replaceState({ loads: true }, ''); history.pushState({ loads: true }, '', to); } // Back has to load the page before
    ask(false);
    renew(page, used, true);
    if (!next) closed();
    return;
  }
  if (ours && !answer.redirected && page.getElementById(form.id)) {
    renew(page, used);
    if (!aboutDraft()) closed(); // Back closes a question about a draft, as in askFirst
    else if (!history.state?.question) history.pushState({ question: true }, '');
    return;
  }
  form.inert = false;
  form.dispatchEvent(new Event('answered'));
  used?.removeAttribute('aria-busy');
  delete form.dataset.sent;
  trouble(form, used, !answer?.redirected && ours, question || button && 'saves' in button.dataset);
};

// trouble says next to the button what went wrong. page is the answer, if it comes from Packstation.
const trouble = (form, used, page, saves) => {
  const notice = document.createElement('div'), text = document.createElement('div'), heading = document.createElement('strong');
  const add = (tag, words) => { const e = document.createElement(tag); e.textContent = words; text.append(e); return e; };
  notice.className = 'notice t-stop'; notice.dataset.trouble = ''; notice.tabIndex = -1;
  notice.setAttribute('role', 'alert');
  notice.innerHTML = '<svg class="icon" viewBox="0 0 16 16" aria-hidden="true"><rect x="2.25" y="2.25" width="11.5" height="11.5"/><path d="M8 4.8v4M8 10.4v1.2"/></svg>';
  notice.append(text); text.append(heading);
  heading.textContent = page ? page.querySelector('h1').textContent : 'No answer from Packstation';
  if (page) page.querySelectorAll('.blank > p').forEach((p) => { add('p', p.textContent).className = p.className; });
  else if (saves) add('p', `It may be ${form.closest('#question') ? 'done' : 'saved'} already`);
  const to = page ? page.querySelector('.blank > a.btn[href^="/sign-in"]') : saves && { textContent: 'Check', href: form.dataset.stays ?? form.querySelector('[data-close]').href };
  if (page && to) add('p', 'What you typed stays in this tab');
  if (to) { const a = add('a', to.textContent); a.className = 'btn'; a.href = to.getAttribute?.('href') ?? to.href; a.target = '_blank'; }
  const by = used?.closest('li, .row, .field') ?? (used?.matches('button, input') ? used : form.lastElementChild);
  if (!form.isConnected) document.querySelector('main').prepend(notice); // the question was closed in the meantime
  else if (by.matches('li')) by.append(notice); else by.after(notice);
  notice.focus();
};

// The second click of a double click must not press what has come under the pointer in the meantime, or remove the next one.
let renewed = -Infinity, last, clicked = {};
const verb = (button) => button?.value?.split('.')[0]; // up of up.2
document.addEventListener('click', (e) => {
  const same = e.detail && Math.hypot(e.clientX - clicked.clientX, e.clientY - clicked.clientY) < 5; // not from the keyboard
  clicked = e;
  if (same && performance.now() - renewed < 500 && (last === 'remove' || verb(e.target.closest('button')) !== last)) { e.preventDefault(); e.stopPropagation(); }
}, true);

// renew puts another page in the place of this one. The place on the page stays, and so does what is open. With tells, the page
// says what has happened, and that gets the focus. find names what gets it instead.
const renew = (page, used, tells, find) => {
  const main = document.querySelector('main'), row = (e) => e?.closest('li')?.getBoundingClientRect().top, at = row(used), y = scrollY;
  const boxes = [...main.querySelectorAll('textarea[id]')].map((e) => [e.id, e.selectionStart, e.selectionEnd, e.scrollTop, e.scrollLeft]);
  const open = [...main.querySelectorAll('details[open] > summary')].map((e) => e.textContent);
  const alike = () => [...main.querySelectorAll('[data-asks]')].filter((a) => a.className === opener?.className), place = alike().indexOf(opener);
  document.title = page.title;
  renewed = performance.now(); last = verb(used); asking = false;
  pageEnds.abort(); pageEnds = new AbortController();
  main.replaceChildren(...page.querySelector('main').childNodes);
  if (backLink && location.pathname.startsWith(fileOf)) main.querySelector('a.back')?.replaceWith(backLink); // it knows the list and the place
  for (const e of main.querySelectorAll('summary')) if (open.includes(e.textContent)) e.parentElement.open = true;
  for (const [id, from, to, top, left] of boxes) {
    const box = document.getElementById(id);
    box?.setSelectionRange(from, to); box?.scrollTo(left, top);
  }
  main.style.minHeight = ''; // of the page before, see steady
  scrollTo(scrollX, y);
  startPage();
  fresh();
  if (document.querySelector('dialog:modal')) return;
  const same = (e) => used?.name && e.name === used.name && (e.type !== 'submit' || e.value === used.value);
  const next = find ? find() : main.querySelector('[autofocus]') ?? (tells ? main.querySelector('.notice[role]') : null) ?? [...main.querySelectorAll('button, input, select, textarea')].find(same) ?? [...main.querySelectorAll('[data-asks]')].find((a) => a.href === opener?.href) ?? (place < 0 ? null : alike()[place] ?? alike().at(-1)) ?? main.querySelector('h1'); // the next one in the list, if this one is gone
  if (next?.matches('h1, .notice')) next.tabIndex = -1; // what was used is gone
  next?.focus({ preventScroll: true });
  if (next && same(next) && used.selectionEnd > 0) next.setSelectionRange(used.selectionStart, used.selectionEnd);
  const now = row(next);
  if (at !== undefined && now !== undefined && verb(used) !== 'remove') scrollBy(0, now - at); // the question stays where it was used
  if (!find && !next?.matches('li, h1')) next?.scrollIntoView({ block: 'nearest' }); // a whole question can be higher than the window
};

// visit shows another list in the place of this one: a search, a tab, a filter or the next files. The old one stays until then. If the
// answer is anything else, such as the sign-in page, an error or a page of another version, the browser loads the address as a whole.
let visiting; // the one that is on its way
let settles, steps = false, stepped; // a state that is about to apply, one chosen with the arrow keys, and its address
const halt = () => { clearTimeout(settles); visiting?.stop.abort(); visiting?.button.removeAttribute('aria-busy'); visiting = null; };
const said = document.createElement('p');
said.className = 'vh'; said.setAttribute('role', 'status');
if (document.querySelector('[data-in-place]')) document.body.append(said);

const visit = async (address, button) => {
  const to = new URL(address, location.href), main = document.querySelector('main'), form = main.querySelector('form[data-in-place]');
  const passes = steps; steps = false;
  if (visiting?.to === to.href) return;
  halt();
  const mine = visiting = { to: to.href, button, stop: new AbortController() };
  const sent = form && new FormData(form), was = document.activeElement;
  let page;
  button.setAttribute('aria-busy', 'true');
  said.textContent = '';
  try {
    const answer = await fetch(to, { headers: { Accept: 'text/html' }, signal: mine.stop.signal });
    if (!answer.redirected) page = new DOMParser().parseFromString(await answer.text(), 'text/html'); // also if a list takes too long. Another error has no list, see below
  } catch { /* the browser shows what is wrong */ }
  while (visiting === mine && main.querySelector('[aria-expanded=true]')) await new Promise((done) => { setTimeout(done, 100); }); // somebody is choosing
  if (visiting !== mine) return;
  halt();
  // What is around the list has to be the same: the person, their rights, the restore banner, and the version of the scripts and styles.
  const around = (d) => [...d.querySelectorAll('link[rel=stylesheet], script[src], .menu-who, .nav a, .restoring a')].map((e) => e.getAttribute('href') ?? e.getAttribute('src') ?? e.textContent).join('\n');
  if (!page?.querySelector('main [data-in-place]') || around(page) !== around(document)) { location.assign(to); return; }

  // What was typed in the meantime stays. A name and the person who was chosen for it belong together.
  const now = form && new FormData(form), next = page.querySelector('form[data-in-place]');
  let typed = false;
  for (const field of next ? form?.querySelectorAll('.input') ?? [] : []) {
    const extra = [`${field.name}_id`, `${field.name}_name`], hidden = extra.map((n) => `[name=${n}]`).join(), twin = next.elements[field.name];
    if (!twin || [field.name, ...extra].every((n) => now.get(n) === sent.get(n))) continue;
    typed = true;
    twin.value = field.value;
    next.querySelectorAll(hidden).forEach((e) => e.remove());
    next.append(...form.querySelectorAll(hidden));
  }

  // The focus follows what was used, or where it went in the meantime. Not every browser gives it to a link that is clicked.
  const at = document.activeElement, start = main.contains(was) && !button.matches('a') ? was : button;
  const used = at === was || at === document.body ? start : main.contains(at) ? at : null, tab = [...main.querySelectorAll('.tabs a')].indexOf(used);
  const touch = matchMedia('(pointer: coarse)').matches; // the keyboard of a phone would cover the list
  const quiet = touch && used === start && !typed && used.matches('[type=search]');
  const find = () => {
    const one = (s) => main.querySelector(s);
    if (!used) return null; // the focus is outside, such as in the menu
    if (quiet || used.matches('.foot a')) return one('h1');
    if (tab >= 0) return main.querySelectorAll('.tabs a')[tab] ?? one('h1');
    if (used.matches('[data-in-place] [type=submit]')) return one('[data-in-place] [type=submit]') ?? one('h1');
    if (used.matches('.filters a, .blank a')) return (touch ? null : one('.filters .input')) ?? one('h1');
    return (used.id ? document.getElementById(used.id) : [...main.querySelectorAll('a[href]')].find((a) => a.href === used.href)) ?? one('h1');
  };
  const open = form?.querySelector('.fold')?.open;
  const from = location.href.split('#')[0];
  if (passes && stepped === from) history.replaceState(history.state, '', to); // Back skips the states that somebody passed
  else if (to.href !== from) { history.replaceState({ loads: true, y: scrollY }, ''); history.pushState({ loads: true }, '', to); } // Back loads the page before
  stepped = passes ? to.href : null;
  renew(page, used, false, find);
  last = 'visit'; // the second click of a double click presses nothing in the new list
  if (open) main.querySelectorAll('.fold').forEach((fold) => { fold.open = true; });
  if (button.matches('.foot a')) scrollTo(0, 0);
  const rows = main.querySelectorAll('.rows tbody tr').length, what = to.pathname.endsWith('/scans') ? 'scan' : 'file';
  said.textContent = rows ? `${rows} ${what}${rows === 1 ? '' : 's'}${main.querySelector('.foot a:not(.older)') ? ' on this page' : ''}${main.querySelector('.foot .older') ? ', more below' : ''}` : main.querySelector('.blank h2')?.textContent ?? '';
};
document.addEventListener('click', (e) => {
  const link = e.target.closest?.('a[href]');
  if (!link || e.defaultPrevented || e.button || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
  if (!link.closest('[data-in-place]')) { halt(); return; }
  e.preventDefault();
  visit(link.href, link);
});
// A state applies at once. With the arrow keys, somebody passes others on the way to it.
let keys;
for (const type of ['keydown', 'pointerdown']) document.addEventListener(type, () => { keys = type === 'keydown'; }, true);
document.addEventListener('change', ({ target }) => {
  if (!target.matches('[data-in-place] select')) return;
  halt(); // the answer for an older choice is of no use
  settles = setTimeout(() => { if (target.isConnected) { steps = keys; target.form.requestSubmit(); steps = false; } }, keys ? 400 : 0);
});
addEventListener('pagehide', halt);

// A link with data-asks opens a question. It comes from the server at that moment, and only the question is put on this page.
let opener, asked = 0;
document.addEventListener('click', async (e) => {
  const link = e.target.closest?.('a[data-asks]');
  if (!link || e.defaultPrevented || e.button || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
  e.preventDefault();
  if (link.matches('[aria-busy]')) return;
  const mine = ++asked;
  let next;
  link.setAttribute('aria-busy', 'true');
  try {
    const answer = await fetch(link.href, { headers: { Accept: 'text/html' } });
    next = new DOMParser().parseFromString(await answer.text(), 'text/html').getElementById('question');
  } catch { /* the browser shows what is wrong */ }
  link.removeAttribute('aria-busy');
  if (mine !== asked || document.querySelector('dialog:modal')) return; // something else was opened in the meantime
  if (!next || !link.isConnected) { location.assign(link.href); return; } // the sign-in, an error, or the page has changed
  opener = link;
  document.querySelector('main').append(next);
  startPage(next);
});
addEventListener('popstate', ({ state }) => {
  halt();
  if (!state?.loads) { if (!state?.question) aboutDraft()?.close(); return; } // see askFirst
  if ('y' in state) { history.replaceState({ ...state, back: true }, ''); history.scrollRestoration = 'manual'; }
  location.reload();
});
if (history.state?.back) addEventListener('pageshow', () => { // the browser only knows the place on the list that was left
  const { back, ...state } = history.state;
  scrollTo(0, state.y); history.replaceState(state, '');
  setTimeout(() => { history.scrollRestoration = 'auto'; }); // not before the browser has decided about this load
}, { once: true });
// Escape would look as if it had stopped what is on its way.
document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && document.querySelector('dialog:modal form[inert]')) e.preventDefault(); });

// The name for a sentence, with what tells it from the same name of somebody else.
const full = ({ dataset }) => dataset.full ?? dataset.title;

// Letters that match are marked with elements made here, never by writing a name into HTML.
const underline = (part, q) => {
  const texts = document.createTreeWalker(part, NodeFilter.SHOW_TEXT), found = [];
  while (texts.nextNode()) {
    const text = texts.currentNode, small = text.data.toLowerCase(), at = small.indexOf(q.toLowerCase());
    if (at >= 0 && small.length === text.data.length && !text.parentElement.closest('.tag, .typed, .state')) found.push([text, at]);
  }
  for (const [text, at] of found) {
    const m = document.createElement('mark'), hit = text.splitText(at);
    hit.splitText(q.length); hit.replaceWith(m); m.append(hit);
  }
};
const plain = (part) => { part.querySelectorAll('mark').forEach((m) => m.replaceWith(...m.childNodes)); part.normalize(); return part; };

// What a search box shows while somebody types. The server draws the options, see /access/find.
// finds: what to search. offers: shows options before something is typed. free: other text is fine too, so nothing is marked and Enter sends it.
function suggest(box, { label, finds, file, offers, free, chosen = () => [], choose }) {
  const typing = document.activeElement === box, find = document.createElement('div'), found = document.createElement('div');
  const list = document.createElement('ul'), note = document.createElement('p'), said = document.createElement('span');
  find.className = 'find'; found.className = 'found'; list.className = 'options'; note.className = 'note-line'; said.className = 'vh';
  list.id = `${box.id}-options`; list.hidden = note.hidden = found.hidden = true;
  list.tabIndex = -1; list.setAttribute('role', 'listbox'); list.setAttribute('aria-label', `${label}, found`); said.setAttribute('role', 'status');
  for (const [k, v] of Object.entries({ role: 'combobox', 'aria-autocomplete': 'list', 'aria-expanded': 'false', 'aria-controls': list.id })) box.setAttribute(k, v);
  box.replaceWith(find); found.append(list, note); find.append(box, found, said);
  if (typing) box.focus(); // it was taken off the page for a moment

  const active = () => list.querySelector('[aria-selected=true]');
  const mark = (option) => {
    active()?.setAttribute('aria-selected', 'false');
    option?.setAttribute('aria-selected', 'true');
    option?.scrollIntoView({ block: 'nearest' });
    if (option) box.setAttribute('aria-activedescendant', option.id); else box.removeAttribute('aria-activedescendant');
  };
  const show = (options, text = '') => {
    list.hidden = !options; note.hidden = !text; note.textContent = text; found.hidden = !options && !text;
    box.setAttribute('aria-expanded', String(options));
    if (!options) mark(null);
    place();
  };
  // A question would cut the list off, or its buttons would have to move. So the list lies over it, where there is room.
  const over = 'popover' in found && box.closest('dialog');
  if (over) found.popover = 'manual';
  const place = () => {
    if (!over || !found.isConnected) return;
    found.togglePopover(!found.hidden);
    if (found.hidden) return;
    const { left, top, bottom, width } = box.getBoundingClientRect(), view = visualViewport, end = view.offsetTop + view.height; // without the keyboard of a phone
    const below = end - bottom - 8, above = top - view.offsetTop - 8, up = below < 160 && above > below;
    Object.assign(found.style, { left: `${left}px`, width: `${width}px`, top: up ? 'auto' : `${bottom - 1}px`, bottom: up ? `${innerHeight - top - 1}px` : 'auto' });
    list.style.maxHeight = `${Math.min(272, (up ? above : below) - note.offsetHeight)}px`;
  };
  if (over) {
    over.addEventListener('scroll', place);
    for (const e of ['resize', 'scroll']) visualViewport.addEventListener(e, place);
  }
  const wait = (yes) => find.classList.toggle('waits', yes);
  const close = () => { wait(false); show(false); };

  let asked = 0, timer, old = false; // the list belongs to the text before
  const search = async (entered) => {
    clearTimeout(timer); // Enter does not wait for it
    const mine = ++asked, q = box.value.trim(), short = [...q].length < 2;
    if (!q && !offers) return close();
    if (q && short && finds !== 'groups') { wait(false); list.replaceChildren(); return show(false, said.textContent = 'Type 2 characters'); }
    wait(true);
    try {
      const answer = await fetch(`/access/find?${new URLSearchParams({ in: finds, ...(file && { file }), q })}`, { cache: 'no-store' });
      const html = await answer.text();
      if (mine !== asked) return; // somebody has typed on
      if (!answer.ok || answer.redirected) throw new Error(String(answer.status)); // redirected: to the sign-in page
      const kept = active()?.dataset.value; // marked with the arrows while Enter searched for the same text again
      list.innerHTML = html; old = false;
      wait(false);
      const all = [...list.children].filter((o) => !o.querySelector('.typed')).length, more = !!list.querySelector('[data-more]'), have = chosen();
      // A username that fits is the person. If it is also a name of somebody else, nobody is marked.
      const named = (o) => !o.querySelector('.typed') && [o.dataset.title, o.dataset.called].some((name) => name?.toLowerCase() === q.toLowerCase());
      const users = [...list.children].filter((o) => o.dataset.signs?.toLowerCase() === q.toLowerCase()), others = [...list.children].some((o) => !users.includes(o) && named(o));
      [...list.children].forEach((o, i) => { o.id = `${list.id}-${i}`; if (have.includes(o.dataset.value)) o.remove(); else if (q) underline(o.firstElementChild, q); });
      const options = [...list.children], typed = list.querySelector('.typed'), left = options.length - (typed ? 1 : 0);
      const text = q && short ? 'Type 2 characters' : more ? `Type ${q ? 'more ' : ''}to find others` : left ? '' : all ? 'Already chosen' : finds === 'groups' ? 'No group found' : 'Nothing found';
      found.classList.toggle('first', !left);
      show(options.length > 0, text);
      said.textContent = text || (options.length === 1 && options[0].matches('[aria-disabled]') ? options[0].innerText.replace(/\s*\n\s*/g, ', ') : options.length ? `${options.length} found` : '');
      // Enter chooses what is marked: the only option, or a full name that nobody else has. Of several, nobody is chosen by accident.
      const called = options.filter(named);
      const sure = users.length ? (users.length === 1 && !others && users[0].isConnected ? users[0] : null) : called.length === 1 ? called[0] : options.length === 1 && !typed ? options[0] : null;
      if (kept) mark(options.find((o) => o.dataset.value === kept));
      else mark(free || !q || sure?.matches('[aria-disabled]') ? null : sure);
      if (entered && active() && (users.length || called.length)) pick(active()); // Enter came before the list, after a full name
    } catch {
      if (mine === asked) { wait(false); list.replaceChildren(); show(false, said.textContent = 'The search did not work'); }
    }
  };
  const pick = (option) => {
    if (option.matches('[aria-disabled]')) return; // it says why
    asked++; clearTimeout(timer); close(); plain(option); said.textContent = choose(option) ?? '';
  };

  box.addEventListener('input', () => {
    clearTimeout(timer); asked++;
    old = true; mark(null); // Enter must not choose from the old list
    said.textContent = '';
    if (box.value.trim()) wait(!found.hidden && !list.hidden); else if (!offers) close();
    timer = setTimeout(search, 150);
  });
  box.addEventListener('blur', () => { asked++; clearTimeout(timer); close(); });
  if (!free) box.addEventListener('click', () => { if ((box.value || offers) && list.hidden) search(); }); // not when it only gets the focus: the list would cover what is below
  found.addEventListener('pointerdown', (e) => e.preventDefault()); // the box keeps the focus
  list.addEventListener('click', (e) => { const o = e.target.closest('[role=option]'); if (o) { if (old && o.querySelector('.typed')) search(); else pick(o); } }); // "Use exactly" is about the text before
  box.addEventListener('keydown', (e) => {
    const all = [...list.children], at = all.indexOf(active());
    if (e.key === 'Enter') {
      if (at >= 0) { e.preventDefault(); pick(all[at]); } else if (free) { asked++; clearTimeout(timer); close(); } else { e.preventDefault(); search(true); }
    }
    if (e.key === 'Escape' && (!found.hidden || box.value && !free)) { // a question closes only after that
      e.preventDefault(); asked++; clearTimeout(timer);
      if (found.hidden) box.value = ''; else close();
    }
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      if (list.hidden) search();
      else if (!old) mark(all[at < 0 ? (e.key === 'ArrowDown' ? 0 : all.length - 1) : (at + (e.key === 'ArrowDown' ? 1 : all.length - 1)) % all.length]);
    }
  });
  return (text) => { said.textContent = text; };
}

// A search box of a form. What was chosen stands in a list below it.
function startPicker(picker) {
  const box = picker.querySelector('input'), picked = picker.querySelector('.picked'), one = 'single' in picker.dataset;
  const links = document.querySelectorAll(`.notice a[href="#${box.id}"]`);
  // A link to a mistake cannot lead to a hidden field, so it leads to the button that removes what is chosen.
  const hide = () => {
    box.hidden = one && picked.children.length > 0;
    if (box.hidden) picked.querySelector('button').id = `${box.id}-remove`;
    for (const a of links) a.hash = box.hidden ? `${box.id}-remove` : box.id;
  };
  const tidy = () => { hide(); picker.dispatchEvent(new Event('picked', { bubbles: true })); };
  const mended = () => { box.removeAttribute('aria-invalid'); picker.querySelector('.error')?.remove(); };
  const addRemove = (li) => {
    li.querySelector('input').type = 'hidden'; // without scripts, it is a check box to take the entry out
    const b = document.createElement('button');
    b.type = 'button'; b.setAttribute('aria-label', `Remove ${full(li)}`);
    b.innerHTML = '<svg class="icon" viewBox="0 0 16 16" aria-hidden="true"><path d="m4.5 4.5 7 7m0-7-7 7"/></svg>';
    b.addEventListener('click', () => { li.remove(); mended(); tidy(); say(`${full(li)} removed`); box.focus(); });
    li.append(b);
  };
  const say = suggest(box, {
    label: picker.querySelector('label').textContent, finds: picker.dataset.in, file: picker.dataset.file, offers: 'offers' in picker.dataset,
    chosen: () => [...picked.querySelectorAll('input')].map((i) => i.value),
    choose: (option) => {
      box.value = '';
      const li = document.createElement('li'), value = document.createElement('input');
      for (const k of ['title', 'full', 'service', 'uploader']) if (k in option.dataset) li.dataset[k] = option.dataset[k];
      value.type = 'hidden'; value.name = `${box.name}_chosen`; value.value = option.dataset.value;
      li.append(option.firstElementChild, value); addRemove(li); picked.append(li);
      mended(); tidy();
      (one ? li.querySelector('button') : box).focus();
      const note = 'notByGroup' in picker.dataset && li.querySelector('.not-by-group');
      return `${full(li)} added${note ? `. ${note.textContent}` : ''}`;
    },
  });
  [...picked.children].forEach(addRemove);
  hide();
}

// fill puts the name that was chosen into the box of a filter, and searches.
const fill = (box, then) => suggest(box, { label: box.closest('.field').querySelector('label').textContent, finds: box.dataset.suggests, free: true, choose: (o) => {
  box.value = o.dataset.signs ?? o.dataset.title;
  const { id, group } = JSON.parse(o.dataset.value), names = [`${box.name}_id`, `${box.name}_name`];
  box.form.querySelectorAll(names.map((n) => `[name=${n}]`).join()).forEach((i) => i.remove());
  if (!group) { // two people can have the same name
    for (const [name, value] of [[names[0], id], [names[1], box.value]]) { const i = document.createElement('input'); i.type = 'hidden'; i.name = name; i.value = value; box.form.append(i); }
  }
  then();
} });

// What belongs to one page. It runs again when a form has put another page in its place, and for a question that was put on the page.
let asking = !!document.getElementById('question'); // the address is that of a question
let pageEnds = new AbortController(); // ends what listens for a page that is gone
function startPage(part = document) {
  part.querySelectorAll('[data-copies]').forEach((b) => { b.hidden = false; }); // before a dialog looks where the focus goes

  // A question that the server has put on the page becomes a dialog over it.
  const question = part === document ? document.getElementById('question') : part;
  if (question) {
    const row = document.getElementById(question.dataset.from), close = question.querySelector('[data-close]');
    if (part === document) opener = row?.matches('.btn') ? row : [...row?.querySelectorAll('a.btn') ?? []].find((a) => a.href === location.href) ?? row?.querySelector('.btn');
    question.removeAttribute('open');
    if (asking) row?.scrollIntoView({ block: 'center' });
    question.showModal();
    close.addEventListener('click', (e) => { e.preventDefault(); question.close(); });
    const plain = () => { if (asking) history.replaceState(history.state, '', close.href); asking = false; };
    // A reload must neither ask for a new secret nor show this one again.
    if ('secret' in question.dataset) {
      plain();
      question.addEventListener('keydown', (e) => { if (e.key === 'Escape') e.preventDefault(); }); // only its button closes it, also in browsers without closedby
    }
    question.addEventListener('close', () => {
      plain(); // so a reload does not ask again
      opener?.focus({ preventScroll: true });
      if ('secret' in question.dataset) opener?.scrollIntoView({ block: 'nearest' }); // what is new can be far down
      question.remove();
      closed();
    });
  }

  // A question that is on the page already opens without a request.
  for (const b of document.querySelectorAll('[data-opens]')) {
    const asks = document.getElementById(b.dataset.opens);
    b.addEventListener('click', (e) => { e.preventDefault(); b.focus({ preventScroll: true }); asks.showModal(); }); // Safari doesn't focus a button on a click, and the focus comes back to it
    asks.querySelector('[data-close]').addEventListener('click', (e) => { e.preventDefault(); asks.close(); });
  }

  // While Packstation works on a file or will do so later, the page keeps up with it.
  const live = [...part.querySelectorAll('[data-live]')];
  const working = () => live.some((part) => part.querySelector('.busy, .soon'));
  if (working()) {
    // The answer to a form has the address of the form. Asking there again would send it again.
    const page = live[0].dataset.live || location.href.split('#')[0], first = 2000, longest = 15000;
    const said = document.createElement('p');
    let shown = live.map((part) => part.innerHTML), pause = first, soonest = 0, timer;
    said.className = 'vh'; said.setAttribute('role', 'status');
    document.querySelector('main').append(said);

    const show = (parts) => {
      const at = document.activeElement?.getAttribute('href'), open = live.flatMap((part) => [...part.querySelectorAll('details[open] > summary')].map((s) => s.textContent));
      const inside = live.some((part) => part.contains(document.activeElement));
      live.forEach((part, i) => { part.innerHTML = parts[i].innerHTML; });
      for (const part of live) {
        for (const s of part.querySelectorAll('summary')) if (open.includes(s.textContent)) s.parentElement.open = true;
        if (inside && at) part.querySelector(`a[href="${CSS.escape(at)}"]`)?.focus({ preventScroll: true });
      }
      if (live[0].matches('header')) said.textContent = live[0].querySelector('.state').textContent; // the page of one file
    };
    // take returns whether to ask again.
    const take = async (answer) => {
      const { status } = answer;
      if (status === 429 || status >= 500) return true;
      let parts = [];
      if (answer.ok && !answer.redirected) parts = [...new DOMParser().parseFromString(await answer.text(), 'text/html').querySelectorAll('[data-live]')];
      if (!live[0].isConnected) return false; // another page is in its place
      if (document.querySelector('dialog:modal')) return true; // a question was opened in the meantime, and something may be typed there
      const now = parts.map((part) => part.innerHTML), changed = now.join() !== shown.join();
      // Another page, such as the sign-in or an error, or a new form, which needs its scripts: the browser opens it anew.
      if (parts.length !== live.length || changed && parts.some((part) => part.querySelector('form'))) { location.replace(page); return false; }
      if (changed) { show(parts); shown = now; pause = first; }
      return working();
    };
    const look = async () => {
      timer = clearTimeout(timer);
      let wait = pause, more = true, after = 0;
      if (!live[0].isConnected) return; // another page is in its place
      if (!document.hidden && !document.querySelector('dialog:modal')) {
        pause = Math.min(pause * 1.5, longest); // also if nothing answers
        try {
          const answer = await fetch(page, { headers: { Accept: 'text/html', 'X-Packstation-Background': 'true' } });
          after = answer.headers.get('Retry-After') * 1000 || 0;
          more = await take(answer);
        } catch { /* no network: the next try may work */ }
        wait = Math.max(pause, after);
        soonest = performance.now() + Math.max(first, after); // also when the person comes back to this tab
      }
      if (more) timer = setTimeout(look, wait);
    };
    timer = setTimeout(look, pause);
    document.addEventListener('visibilitychange', () => { if (!document.hidden && timer && performance.now() >= soonest) look(); }, { signal: pageEnds.signal });
  }

  // After a mistake, the sign-in page is the answer to its form. A reload must not send the password again: that counts as another attempt.
  const signIn = part.querySelector('form[action="/sign-in/local"]');
  if (signIn?.querySelector('.notice')) history.replaceState(null, '', `/sign-in/local?${new URLSearchParams({ return_to: signIn.elements.return_to.value })}`);

  // The same for a test of the directory: a reload or Back shows the page without the answer, and does not ask to send it again.
  const answered = document.querySelector('[data-answered]');
  if (answered) {
    history.replaceState(null, '', answered.action);
    if (answered.elements.username.autofocus) answered.elements.username.select(); // for the next one
  }

  // The code is asked for after the password, but everything is sent at once: the answer never says which part was wrong.
  const steps = part.querySelector('[data-at]');
  if (steps) {
    const form = steps.querySelector('form'), { username, password, code } = form.elements;
    const local = () => form.elements.source.value === 'local'; // the others have no code
    const choice = form.querySelector('[type=radio][value=local]'), whose = form.querySelector('[data-whose]');
    const back = form.querySelector('[type=button]'), button = form.querySelector('[type=submit]'), quiet = !button.matches('.btn-primary');
    const go = (step, field) => {
      steps.dataset.at = step;
      if (quiet) button.classList.toggle('btn-primary', step === '2');
      if (whose) whose.querySelector('strong').textContent = username.value;
      field.focus();
    };
    back.hidden = false;
    if (choice) {
      whose.hidden = false;
      // Local users find their choice again, also after a reload.
      try { if (!location.search.includes('source=') && localStorage.getItem('source') === 'local') choice.checked = true; } catch { /* no storage */ }
      form.addEventListener('submit', () => { try { localStorage.setItem('source', local() ? 'local' : ''); } catch { /* no storage */ } });
      form.addEventListener('change', (e) => { if (e.target.name === 'source') form.querySelectorAll('.notice').forEach((n) => n.remove()); });
    }
    back.addEventListener('click', () => go('1', password));
    form.addEventListener('submit', (e) => {
      const first = steps.dataset.at === '1', complete = (first ? [username, password] : [code]).every((field) => field.reportValidity());
      if (complete && !(first && local())) return;
      e.preventDefault();
      e.stopImmediatePropagation(); // nothing is sent yet
      if (complete) go('2', code);
    });
  }

  // The button says that a long request is at work.
  for (const form of part.querySelectorAll('[data-long]')) {
    const [name, busy] = form.querySelectorAll('[type=submit] > span');
    const say = (working) => { name.hidden = working; busy.hidden = !working; form.querySelector('[role=status]').textContent = working ? busy.textContent : ''; };
    form.addEventListener('submit', () => say(true));
    form.addEventListener('answered', () => say(false));
    addEventListener('pageshow', () => say(false));
  }

  // A new password can be checked before it is saved.
  for (const box of part.querySelectorAll('[data-shows]')) {
    const field = document.getElementById(box.dataset.shows);
    box.closest('label').hidden = false;
    box.addEventListener('change', () => { field.type = box.checked ? 'text' : 'password'; });
    field.form.addEventListener('submit', () => { field.type = 'password'; }); // browsers may keep what stands in a text field
  }

  part.querySelectorAll('.picker').forEach(startPicker);
  part.querySelectorAll('[data-suggests]').forEach((box) => fill(box, () => box.form.requestSubmit()));

  // On a phone, the filters that are not in use are folded, below the button.
  part.querySelectorAll('.fold').forEach((fold) => {
    fold.addEventListener('invalid', () => { fold.open = true; }, true); // the browser cannot show its message in a closed one
    const phone = matchMedia('(max-width: 40rem)'), row = fold.nextElementSibling;
    const fit = () => { fold.open = !phone.matches || 'used' in fold.dataset; if (phone.matches) row.after(fold); else row.before(fold); };
    phone.addEventListener('change', fit, { signal: pageEnds.signal }); fit();
  });

  // One line that says what the button will do.
  const release = part.querySelector('form.release');
  if (release) {
    const sum = release.querySelector('.sum'), until = release.elements.until, late = document.querySelector('#until-late .again'), longer = document.querySelector('#until-late .longer'), when = document.getElementById('until-when');
    const say = () => {
      const names = [...release.querySelectorAll('.picked > li')].map(full), typed = release.querySelector('.picker .input').value.trim();
      // The server also takes a username or a group that was not chosen from the list. It comes first, so that it is never one of "2 more".
      if (typed && !names.some((name) => name.toLowerCase() === typed.toLowerCase())) names.unshift(`"${typed}"`);
      const some = names.length > 3 ? [...names.slice(0, 2), `${names.length - 2} more`] : names;
      const filled = !until.value || until.value === until.dataset.filled; // the server decides it in the same way
      // The release does not end on a day that is not possible, or that was refused.
      const wrong = !until.validity.valid || until.getAttribute('aria-invalid') === 'true' && until.value === until.defaultValue;
      const day = !filled && !wrong && new Date(`${until.value}T12:00`).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' });
      sum.textContent = !names.length ? 'No audience yet' : [some.length > 1 ? `${some.slice(0, -1).join(', ')} and ${some.at(-1)}` : some[0], ...(day ? [`until ${day}`] : filled && until.dataset.lasts ? [until.dataset.lasts] : [])].join(', ');
      late.hidden = filled ? !('filledLate' in until.dataset) : wrong || until.value < until.dataset.late;
      if (longer) longer.hidden = filled || wrong || until.value < until.dataset.default;
      if (when.querySelector('.by-filled')) when.dataset.ends = filled ? 'filled' : 'day';
    };
    for (const type of ['input', 'change', 'picked']) release.addEventListener(type, say);
    // The answer of the policy is over when nobody that it blocks is chosen anymore.
    const changed = () => {
      const no = release.querySelector('[data-blocks]'), now = [...release.querySelectorAll('.picked > li')].map(full);
      if (release.querySelector('.picked > [data-uploader]')) now.push('the uploader');
      if (no && !no.dataset.blocks.split('\n').some((name) => now.includes(name))) no.remove();
    };
    for (const type of ['change', 'picked']) release.addEventListener(type, changed);
    addEventListener('pageshow', say); // the browser may have filled in the form again
    sum.hidden = false;
    say();
  }

  // Whether to revoke the tokens is only a question when somebody is taken out who was responsible.
  const revoke = part.querySelector('[data-was]');
  if (revoke) {
    const was = JSON.parse(revoke.dataset.was), form = revoke.closest('form'), tick = revoke.querySelector('input');
    const out = () => {
      const now = [...form.querySelectorAll('.picked input')].map((i) => JSON.parse(i.value));
      revoke.hidden = tick.disabled = was.every((a) => now.some((b) => a.id === b.id && a.group === b.group));
      if (revoke.hidden) tick.checked = false;
    };
    form.addEventListener('picked', out); out();
  }

  // What a limit does not change depends on the roles, and the last day counts for all of them.
  const limits = part.querySelector('#not-limited');
  if (limits) {
    const form = limits.closest('form'), lines = limits.querySelector('ul');
    form.querySelectorAll('.if-limited').forEach((note) => note.remove()); // they say it without scripts
    const say = () => {
      const boxes = [...form.querySelectorAll('[name=role]:checked')];
      const now = boxes.map((box) => box.dataset.unlimited).filter(Boolean);
      document.getElementById('for-all').hidden = boxes.length < 2;
      if (now.join('\n') === [...lines.children].map((line) => line.textContent).join('\n')) return; // a screen reader would say it again
      lines.replaceChildren(...now.map((name) => Object.assign(document.createElement('li'), { textContent: name })));
      limits.hidden = !now.length;
    };
    for (const type of ['change', 'picked']) form.addEventListener(type, say);
    addEventListener('pageshow', say); // the browser may have filled in the form again
    say();
  }

  // The numbers of a preview are only true for the text that was previewed.
  const draft = part.querySelector('form#draft');
  if (part.querySelector('[data-previewed]')) for (const type of ['input', 'picked']) draft.addEventListener(type, () => {
    document.getElementById('preview').hidden = false;
    document.querySelectorAll('[data-previewed]').forEach((e) => e.remove());
  });

  // The preview of a form has fields too. One that somebody is in keeps the focus and its answer.
  const showPreview = (now) => {
    const was = part.querySelector('[data-preview]'), at = document.activeElement;
    if (was.isEqualNode(now)) return;
    const before = [...was.querySelectorAll('.input')], fields = now.querySelectorAll('.input'), same = before.length === fields.length && fields[before.indexOf(at)];
    was.replaceWith(now);
    if (same && same.type === at.type) { same.value = at.value; same.focus({ preventScroll: true }); }
  };

  // A tick opens what belongs to it. The list of the changes and the preview follow every other change, and the form stays as it is.
  if (part.querySelector('[data-changes]')) {
    let mine = 0, held = false; // whether the space key is down on a button. In Firefox that is not :active
    for (const type of ['keydown', 'keyup', 'focusout']) draft.parentElement.addEventListener(type, (e) => { held = type === 'keydown' && e.key === ' ' && e.target.matches('button'); });
    const follow = async (e) => {
      const now = ++mine;
      if (e.target.matches('[data-acts]')) { draft.requestSubmit(draft.querySelector('.vh')); return; }
      const body = new URLSearchParams(new FormData(draft));
      body.set('do', 'changes');
      try {
        const answer = await fetch(draft.action, { method: 'POST', body, cache: 'no-store' }), list = await answer.text();
        // While a button is pressed, the list would push it away, or Save would count it as read.
        if (answer.ok && !answer.redirected && now === mine && draft.isConnected && !draft.dataset.sent && !held && !document.querySelector('button:active')) {
          const all = Object.assign(document.createElement('template'), { innerHTML: list }).content, preview = all.querySelector('[data-preview]');
          if (preview) { preview.remove(); showPreview(preview); }
          part.querySelector('[data-changes]').replaceChildren(all);
        }
      } catch { /* the next button shows them */ }
    };
    for (const type of ['change', 'picked']) draft.addEventListener(type, follow);
  }

  // A form with questions. The kind of answer decides which fields a question has.
  part.querySelectorAll('[data-kind]').forEach((select) => select.addEventListener('change', () => {
    select.closest('.edit').querySelectorAll('[data-for]').forEach((e) => { e.hidden = e.dataset.for !== select.value; });
  }));
  // A download that was refused draws the list again. It then stands where it was.
  try {
    const refused = part.querySelector('[data-refused]'), place = sessionStorage.getItem('place');
    if (refused && place) scrollTo(0, place);
    refused?.scrollIntoView({ block: 'nearest' });
    part.querySelectorAll('a[href^="/downloads/"]').forEach((a) => a.addEventListener('click', () => sessionStorage.setItem('place', location.pathname.startsWith('/downloads') ? scrollY : '')));
  } catch { /* no storage: the button has the focus, so it can be seen */ }

  // A permission brings those that it needs. They stay ticked as long as it is, and are then as before.
  const can = [...part.querySelectorAll('[data-needs]')];
  if (can.length) {
    const form = can[0].form, from = form.querySelector('#from'), wish = new Set(can.filter((c) => c.checked).map((c) => c.value));
    const needs = (c) => c.dataset.needs.split(' ').filter(Boolean);
    const fit = () => {
      const on = new Set(wish);
      for (const id of on) can.filter((c) => c.value === id).flatMap(needs).forEach((n) => on.add(n));
      for (const c of can) {
        const by = can.filter((o) => on.has(o.value) && needs(o).includes(c.value)).map((o) => o.nextElementSibling.textContent), note = c.closest('label').querySelector('[data-for]');
        c.checked = on.has(c.value);
        c.setAttribute('aria-disabled', by.length > 0);
        note.hidden = !by.length;
        note.style.minHeight = '';
        note.textContent = by.length ? `Needed for: ${by.join(', ')}` : '';
      }
    };
    fit();
    // The lines "Needed for" come and go, also above the box that was clicked. It stays under the pointer, so that a second click
    // takes back the first one.
    const main = form.closest('main'), notes = [...form.querySelectorAll('.check [data-for]')];
    const steady = (box, change) => {
      const place = () => box.getBoundingClientRect().top, before = place(), heights = notes.map((n) => n.offsetHeight);
      main.style.minHeight = `${main.offsetHeight + innerHeight}px`; // a short page can scroll too, and one that gets shorter does not
      change();
      // At the top of the page nothing can scroll up, so the lines leave their space.
      if (scrollY + place() < before) notes.forEach((n, i) => { n.hidden &&= !heights[i]; n.style.minHeight = `${heights[i]}px`; });
      scrollBy({ top: Math.round(place() - before), behavior: 'instant' });
      main.style.minHeight = `${innerHeight - main.getBoundingClientRect().top}px`;
    };
    can.forEach((c) => c.addEventListener('change', () => { if (c.ariaDisabled !== 'true') wish[c.checked ? 'add' : 'delete'](c.value); steady(c, fit); }));
    from?.removeAttribute('name'); // the ticks say everything
    from?.addEventListener('change', () => { wish.clear(); from.selectedOptions[0].dataset.can.split(' ').filter((id) => can.some((c) => c.value === id)).forEach((id) => wish.add(id)); fit(); });
    // Enter saves, although a button for the list below comes first.
    form.querySelectorAll('#name, #what').forEach((e) => e.addEventListener('keydown', (k) => { if (k.key === 'Enter' && !k.isComposing) { k.preventDefault(); form.requestSubmit(form.querySelector('.btn-primary')); } }));
  }

  const unsaved = part.querySelector('form#draft, form#role');
  if (unsaved) {
    ask('unsaved' in unsaved.dataset);
    unsaved.addEventListener('input', () => ask(true));
  }
}
startPage();
fresh();
