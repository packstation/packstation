// What happens when a form is sent.

// A mistake that has been corrected no longer looks like one. The list at the top stays.
const corrected = (e) => {
  const field = e.target;
  if (field.getAttribute?.('aria-invalid') === 'true' && field.value) { field.removeAttribute('aria-invalid'); document.getElementById(`${field.id}-error`)?.remove(); }
};
for (const type of ['input', 'change', 'picked']) document.addEventListener(type, corrected);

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

const startLongForms = (part) => {
  // The button says that a long request is at work.
  for (const form of part.querySelectorAll('[data-long]')) {
    const [name, busy] = form.querySelectorAll('[type=submit] > span');
    const say = (working) => { name.hidden = working; busy.hidden = !working; form.querySelector('[role=status]').textContent = working ? busy.textContent : ''; };
    form.addEventListener('submit', () => say(true));
    form.addEventListener('answered', () => say(false));
    addEventListener('pageshow', () => say(false), { signal: pageEnds.signal });
  }
};
