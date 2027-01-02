// Forms with a draft: the policy, the Parcel Form, the Approval Form and a role.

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

const startDraft = (part) => {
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
};

const startUnsaved = (part) => {
  const unsaved = part.querySelector('form#draft, form#role');
  if (unsaved) {
    ask('unsaved' in unsaved.dataset);
    unsaved.addEventListener('input', () => ask(true));
  }
};
