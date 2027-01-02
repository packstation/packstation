// Who has which role, and what a role allows.

const startResponsible = (part) => {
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
};

const startLimits = (part) => {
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
    addEventListener('pageshow', say, { signal: pageEnds.signal }); // the browser may have filled in the form again
    say();
  }
};

const startPermissions = (part) => {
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
};
