// What changes on a page without loading it again: the answer to a form, another list, and questions.

// A click in a navigation marks the new place at once and not only on the next page. Between the two, no entry goes on and off.
let unmark = () => {}, unmarks, marked;
document.addEventListener('click', (e) => {
  const link = e.target.closest('.side a, .nav a, .tabs a');
  if (!link || e.defaultPrevented || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
  unmark(); // of several quick clicks, only the last one counts
  const was = link.closest('nav').querySelector('[aria-current]');
  if (link === was) return;
  const value = was?.getAttribute('aria-current');
  unmark = () => { link.removeAttribute('aria-current'); was?.setAttribute('aria-current', value); marked = null; unmark = () => {}; };
  marked = link;
  was?.removeAttribute('aria-current');
  link.setAttribute('aria-current', 'page');
  clearTimeout(unmarks);
  const later = () => { if (visiting) unmarks = setTimeout(later, 10000); else unmark(); };
  unmarks = setTimeout(later, 10000); // browsers don't say that a load was stopped
});
addEventListener('keydown', (e) => { if (e.key === 'Escape' && !e.defaultPrevented) { halt(); unmark(); } }); // it stops a load
addEventListener('pageshow', () => unmark());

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

let visiting; // the address that is on its way
let settles, steps = false, stepped; // a state that is about to apply, one chosen with the arrow keys, and its address
// halt stops what is on its way, because something newer was used. Its entry in a navigation loses the mark, but not one that was clicked since.
const halt = () => {
  clearTimeout(settles);
  const button = visiting?.button;
  visiting?.stop.abort(); visiting = null;
  button?.removeAttribute('aria-busy');
  if (button && button === marked) unmark();
};
const said = document.createElement('p');
said.className = 'vh'; said.setAttribute('role', 'status');

// load returns the page with an address, or nothing if something else was clicked in the meantime. If the answer does not have what is
// wanted, such as the sign-in page, an error or a page of another version, the browser loads the address as a whole.
const load = async (to, button, wanted) => {
  if (visiting?.to === to.href) return null;
  halt();
  const mine = visiting = { to: to.href, button, stop: new AbortController() };
  let page, at = to;
  button.setAttribute('aria-busy', 'true');
  try {
    const answer = await fetch(to, { headers: { Accept: 'text/html' }, signal: mine.stop.signal });
    if (answer.redirected) at = answer.url;
    page = new DOMParser().parseFromString(await answer.text(), 'text/html'); // also if a list takes too long. Another error has no list, see below
  } catch { /* the browser shows what is wrong */ }
  while (visiting === mine && document.querySelector('main [role=combobox][aria-expanded=true]')) await new Promise((done) => { setTimeout(done, 100); }); // somebody is choosing
  if (visiting !== mine) return null;
  visiting = null; // the mark stays, also if the browser loads the page
  button.removeAttribute('aria-busy');
  // What is around the list has to be the same: the person, their rights, the restore banner, and the version of the scripts and styles.
  const around = (d) => [...d.querySelectorAll('link[rel=stylesheet], script[src], .menu-who, .nav a, .restoring a')].map((e) => e.getAttribute('href') ?? e.getAttribute('src') ?? e.textContent).join('\n');
  if (!page?.querySelector(wanted) || around(page) !== around(document)) { location.assign(to); return null; }
  to.href = at; // My Parcels opens one of two lists
  return page;
};

// visit shows another list in the place of this one: a search, a tab, a filter or the next files. The old one stays until then.
const visit = async (address, button) => {
  const to = new URL(address, location.href), main = document.querySelector('main'), form = main.querySelector('form[data-in-place]');
  const passes = steps; steps = false;
  const sent = form && new FormData(form), was = document.activeElement;
  said.textContent = '';
  const page = await load(to, button, 'main [data-in-place]');
  if (!page) return;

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

// go shows the page of an entry in the menus in the place of this one. The menu at the side comes with it, and the bar at the top stays.
// A page of a file, a draft and anything that was typed or sent are left to the browser.
const stays = () => touched || /^\/(files\/sub|received\/)/.test(location.pathname) || document.querySelector('#draft, form[data-sent]');
const go = async (link) => {
  const to = new URL(link.href), content = (d) => d.querySelector('.admin') ?? d.querySelector('main');
  asked++; // a question that is on its way belongs to this page
  const page = await load(to, link, 'main h1:not(.blank h1)');
  if (!page) return;
  if (stays()) { location.assign(to); return; } // in the meantime
  if (to.href !== location.href.split('#')[0]) { history.replaceState({ loads: true, y: scrollY }, ''); history.pushState({ loads: true }, '', to); } // Back loads the page before
  document.title = page.title;
  renewed = performance.now(); last = 'visit'; asking = false; opener = null; stepped = null;
  pageEnds.abort(); pageEnds = new AbortController();
  document.querySelector('.nav').replaceChildren(...page.querySelector('.nav').childNodes);
  content(document).replaceWith(content(page));
  unmark(); // the new entries have their own mark
  scrollTo(0, 0);
  startBack();
  startSide(); // see theme.js
  startPage();
  fresh();
  const heading = document.querySelector('main h1');
  heading.tabIndex = -1;
  heading.focus({ preventScroll: true }); // a screen reader says it
};

// unfold opens or closes a row of Audit. Nothing else on the page changes, so other events stay open. The address names the last one.
const unfold = async (link) => {
  const to = new URL(link.href), next = new URL(to), row = link.closest('tr'), opens = link.getAttribute('aria-expanded') === 'false';
  if (opens) {
    const event = (await load(to, link, `tr[id="${row.id}"] + .event`))?.querySelector(`tr[id="${row.id}"] + .event`);
    if (!event) return;
    row.after(event);
    startCopyButtons(event);
    next.searchParams.delete('event');
  } else {
    const main = document.querySelector('main'), { top } = row.getBoundingClientRect();
    row.nextElementSibling.remove();
    main.style.minHeight = '';
    const short = row.getBoundingClientRect().top - top; // at the end of the page, the row would move down
    if (short > 0) { main.style.minHeight = `${main.offsetHeight + short}px`; scrollBy(0, short); }
    next.searchParams.set('event', row.id);
  }
  link.href = next;
  link.setAttribute('aria-expanded', opens);
  row.classList.toggle('opened', opens);
  if (opens || new URLSearchParams(location.search).get('event') === row.id) history.replaceState(history.state, '', to);
  renewed = performance.now(); last = 'visit'; // a double click opens it once
};
document.addEventListener('click', (e) => {
  const link = e.target.closest?.('a[href]');
  if (!link || e.defaultPrevented || e.button || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
  if (link.matches('.row-link[aria-expanded]')) { e.preventDefault(); unfold(link); return; }
  if (link.closest('.nav, .side, .pick') && !stays()) { e.preventDefault(); go(link); return; }
  if (!link.closest('[data-in-place]')) { halt(); return; }
  e.preventDefault();
  visit(link.href, link);
});
// A state or a check box applies at once. With the arrow keys, somebody passes other states on the way to one.
let keys;
for (const type of ['keydown', 'pointerdown']) document.addEventListener(type, () => { keys = type === 'keydown'; }, true);
document.addEventListener('change', ({ target }) => {
  if (!target.matches('[data-in-place] :is(select, [type=checkbox])')) return;
  halt(); // the answer for an older choice is of no use
  const passes = keys && target.matches('select');
  settles = setTimeout(() => { if (target.isConnected) { steps = passes; target.form.requestSubmit(); steps = false; } }, passes ? 400 : 0);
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

let asking = !!document.getElementById('question'); // the address is that of a question
let pageEnds = new AbortController(); // ends what listens for a page that is gone

const startLists = () => {
  said.textContent = '';
  if (!said.isConnected && document.querySelector('[data-in-place]')) document.body.append(said);
};

const startQuestion = (part) => {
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
};
