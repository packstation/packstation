// Search boxes that suggest people and groups, and the filters of a list.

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
    for (const e of ['resize', 'scroll']) visualViewport.addEventListener(e, place, { signal: pageEnds.signal });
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

const startSearch = (part) => {
  part.querySelectorAll('.picker').forEach(startPicker);
  part.querySelectorAll('[data-suggests]').forEach((box) => fill(box, () => box.form.requestSubmit()));

  // On a phone, the filters that are not in use are folded, below the button.
  part.querySelectorAll('.fold').forEach((fold) => {
    fold.addEventListener('invalid', () => { fold.open = true; }, true); // the browser cannot show its message in a closed one
    const phone = matchMedia('(max-width: 40rem)'), row = fold.nextElementSibling;
    const fit = () => { fold.open = !phone.matches || 'used' in fold.dataset; if (phone.matches) row.after(fold); else row.before(fold); };
    phone.addEventListener('change', fit, { signal: pageEnds.signal }); fit();
  });
};
