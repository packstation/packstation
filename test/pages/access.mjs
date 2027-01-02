// The pages under Administration for people, groups, service accounts, roles and workers.
import { address, back, click, clickAt, loads, must, open, problem, run, submit, until } from './browser.mjs';
import { look } from './look.mjs';
import { chooseInTheQuestion, takeOutInTheQuestion } from './search-boxes.mjs';
import { openQuestion, questionIsGone, questionIsOpen, save, send } from './steps.mjs';

export const emptyFormsNameTheirMistakes = async () => {
  for (const path of ['/access/users/usr_robert/groups', '/access/new', '/access/groups?add', '/access/users/new', '/access/accounts/new', '/workers/new']) await send('ada', path);
  await send('ada', '/workers/new', { scanner: 'custom' });
};

// Returns the setup code of the user lena, for firstSignIn.
export const createOneOfEach = async () => {
  await save('/access/groups?add', { name: 'night-shift', display_name: 'Night shift' });
  await save('/workers/new', { name: 'scan-5' }); // shows the join token
  await save('/access/users/new', { username: 'lena', name: 'Lena Local' }); // shows the setup code
  const setupCode = await run(() => document.getElementById('secret').textContent);
  await save('/access/accounts/new', { name: 'build-server', responsible: 'research' });
  return setupCode;
};

// --- Roles

export const clickBesideACheckBoxDoesNothing = async () => {
  await open('/access/new');
  await clickAt(await run(() => {
    const box = document.querySelector('[name=role][value=releaser]').getBoundingClientRect();
    return { x: document.getElementById('role').getBoundingClientRect().right - 20, y: box.top + box.height / 2 };
  }));
  if (await run(() => document.querySelector('[name=role][value=releaser]').checked)) problem('a click next to a check box ticks it');
};

// A tick can add a line above the box. A second click on the same spot takes the tick back, and does not hit another box.
export const secondClickTakesTheTickBack = async () => {
  for (const from of ['', '?from=releaser']) {
    for (const block of ['nearest', 'center']) {
      await open(`/access/roles/new${from}`);
      const place = await run((block) => {
        const box = document.querySelector('[name=can][value="submissions:retry"]');
        box.scrollIntoView({ block });
        const { x, y, width, height } = box.getBoundingClientRect();
        return { x: x + width / 2, y: y + height / 2 };
      }, block);
      const state = () => run(() => {
        const box = document.querySelector('[name=can][value="submissions:retry"]');
        return { ticked: [...document.querySelectorAll('[name=can]:checked')].map((c) => c.value).join(' '), y: box.getBoundingClientRect().top + box.offsetHeight / 2 };
      });
      const first = await state();
      for (const time of [1, 2]) {
        await clickAt(place);
        const now = await state();
        if (Math.abs(now.y - first.y) > 1) problem(`the box moves by ${now.y - first.y} px with click ${time}`);
        if ((now.ticked === first.ticked) !== (time === 2)) problem(`click ${time} leads to "${now.ticked}"`);
      }
      await run(() => ask(false)); // the browser would ask before it leaves the draft
    }
  }
};

export const changeOfABuiltInRole = async () => {
  await open('/access/roles/admin/edit');
  await click('.undo input');
  await look('ada: an entry to revoke');
  await openQuestion('#save');
  await look('ada: question before a role changes', 'dialog');
};

// Back closes the question, and the draft stays. After Save, it leads to the form as it is saved.
export const changeOfACustomRole = async () => {
  await open('/access/roles/rol_night');
  await open('/access/roles/rol_night/edit');
  await run(() => {
    for (const p of ['releases:confirm-all', 'submissions:release-own', 'submissions:release', 'components:manage']) {
      const box = document.querySelector(`[name=can][value="${p}"]`);
      if (box.checked === (p !== 'components:manage')) box.click(); // only the last one is added
    }
  });
  await openQuestion('#save');
  await look('ada: question before a custom role changes', 'dialog');
  must(await run(() => /Permissions removed[^]*Release own uploads/.test(document.querySelector('dialog').innerText)), 'the question does not say that nobody releases own uploads any more');

  await run(() => history.back());
  await questionIsGone();
  must(await run(() => document.querySelector('[name=can][value="components:manage"]')?.checked && document.activeElement.id === 'save'), 'Back from the question loses the draft or the focus');

  await openQuestion('#save');
  await loads(() => submit('dialog form'));
  must(await run(() => /changes saved/.test(document.querySelector('main').textContent)), 'Save does not say what it has saved');

  await loads(() => run(() => history.back()));
  const isSaved = await run(() => location.pathname.endsWith('/edit') && !location.search && document.querySelector('[name=can][value="components:manage"]')?.checked
    && !document.querySelector('dialog') && !('unsaved' in document.getElementById('draft').dataset));
  if (!isSaved) problem('Back after Save does not show the role as it is saved', await address());
  if (!await back(() => location.pathname === '/access/roles/rol_night' && document.querySelector('main').textContent.includes('Manage workers'))) problem('Back twice after Save does not show the page of the role as it is saved', await address());
};

// --- Service accounts

// Whether to revoke the tokens is only a question while somebody is taken out, and only then it is sent.
export const revokingTokensIsOnlyAskedInTime = async () => {
  await open('/access/accounts');
  const account = await run(() => [...document.querySelectorAll('main tbody a')].find((a) => a.textContent.trim() === 'build-server').getAttribute('href'));
  await save(`${account}?new`, { name: 'nightly' });
  await open(`${account}/edit`);
  for (const [what, act, right] of [
    ['nothing has changed', () => {}, 'hidden'],
    ['somebody is added', () => chooseInTheQuestion('finance'), 'hidden'],
    ['somebody else is taken out', () => takeOutInTheQuestion('research'), 'shown'],
    ['it is ticked', () => click('dialog [name=revoke]'), 'shown ticked sent'],
    ['the group is back', () => chooseInTheQuestion('research'), 'hidden'],
    ['the group is taken out again', () => takeOutInTheQuestion('research'), 'shown'],
  ]) {
    await act();
    const now = await run(() => {
      const form = document.querySelector('dialog form'), box = form.elements.revoke;
      return [box.getClientRects().length ? 'shown' : 'hidden', box.checked && 'ticked', new FormData(form).has('revoke') && 'sent'].filter(Boolean).join(' ');
    });
    if (now !== right) problem(`Revoke all tokens is ${now}, not ${right}, when ${what}`);
  }
  await look('ada: somebody is taken out of a service account', 'dialog');
};

// --- Users and groups

// Back after a secret on a page with another address, also when that page was loaded again.
export const backAfterASecret = async () => {
  await open('/access/users');
  await openQuestion('#add');
  await run(() => {
    const form = document.querySelector('dialog form');
    form.elements.username.value = 'mira';
    form.elements.name.value = 'Mira Local';
    document.getElementById('alone')?.click();
    form.requestSubmit();
  });
  await until(() => document.querySelector('dialog[data-secret]'));
  await click('[data-close]');
  await loads(() => run(() => location.reload()));
  await loads(() => run(() => history.back()));
  must(await run(() => document.querySelector('h1').textContent) === 'Users', 'Back shows the page of the new user');
};

// What is removed far down in a list leaves the focus there.
export const focusStaysInTheListAfterRemove = async () => {
  await open('/access/groups/grp_site');
  const { removed, next } = await run(() => {
    window.stays = true;
    const all = [...document.querySelectorAll('td a[data-asks]')], a = all.at(-2);
    a.scrollIntoView({ block: 'center' });
    a.click();
    return { removed: a.href, next: all.at(-1).href };
  });
  await questionIsOpen();
  await submit('dialog form');
  await until((removed) => !document.querySelector('dialog') && ![...document.querySelectorAll('td a[data-asks]')].some((a) => a.href === removed), removed);
  must(await run((next) => !!window.stays && document.activeElement.href === next, next), 'the focus leaves a list after Remove');
};

export const menuOfTheHead = async () => {
  await open('/access');
  await run(() => { document.querySelector('.menu').open = true; });
  await look('ada: menu', 'header'); // it covers a part of the page
};
