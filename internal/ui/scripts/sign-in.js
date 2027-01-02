// The sign-in page, the test of a directory, and new passwords.

const startSignIn = (part) => {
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
};

const startPasswords = (part) => {
  // A new password can be checked before it is saved.
  for (const box of part.querySelectorAll('[data-shows]')) {
    const field = document.getElementById(box.dataset.shows);
    box.closest('label').hidden = false;
    box.addEventListener('change', () => { field.type = box.checked ? 'text' : 'password'; });
    field.form.addEventListener('submit', () => { field.type = 'password'; }); // browsers may keep what stands in a text field
  }
};
