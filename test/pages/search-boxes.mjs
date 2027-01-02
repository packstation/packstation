// The search boxes for people and groups, with a list of what was found.
import { clickAt, escape, here, keys, middleOf, normalSize, open, pause, problem, resize, run, tab, typeText, until } from './browser.mjs';
import { openQuestion } from './steps.mjs';

// box is the ID of a search box. The one for a role is only there after a choice between user and group.
const focusOn = (box) => run((box) => {
  window.stays = true;
  document.querySelector(`[name=kind][value=${box}]`)?.click();
  document.getElementById(box).focus();
}, box);

// Somebody types on and presses Enter before the search has an answer. The list still shows what matches the text before, and
// nothing of it may be chosen. The page holds the answers back, so this does not depend on how fast they are.
export const enterWaitsForTheAnswer = async (path, box, first, rest, right) => {
  await open(path);
  const chosen = () => run((box) => [...document.getElementById(box).closest('.picker').querySelectorAll('.picked li')].map((li) => li.dataset.title).join(', '), box);
  const list = () => run((box) => { const e = document.getElementById(`${box}-options`); return e.hidden + e.innerHTML; }, box);
  await focusOn(box);
  const before = await chosen();
  const choosesFromTheOldList = async (when) => {
    const now = await chosen();
    if (now !== before) problem(`Enter chooses from an old list ${when}`, `${path}: "${now}" for "${first}${rest}"`);
    return now !== before;
  };
  await keys(...first);
  await until((box) => document.getElementById(`${box}-options`).children.length, box);
  await run(() => {
    const send = fetch;
    window.held = [];
    window.hold = true;
    window.fetch = (...what) => (hold ? new Promise((done) => { held.push({ url: what[0], pass: () => send(...what).then(done) }); }) : send(...what));
  });
  await keys(...rest, 'Enter');
  if (await choosesFromTheOldList('before the search has started')) return;
  await until(() => held.length);
  await keys('Enter');
  if (await choosesFromTheOldList('while the search is running')) return;
  await keys('ArrowDown', 'Enter');
  if (await choosesFromTheOldList('after an arrow key')) return;

  // The answer for a text that is no longer there comes last.
  await keys('q');
  await until(() => held.at(-1).url.endsWith('q'));
  await run(() => held.at(-1).pass().then(() => new Promise((done) => { setTimeout(done, 100); })));
  const newest = await list();
  await run(() => { hold = false; return Promise.all(held.slice(0, -1).map((h) => h.pass())).then(() => new Promise((done) => { setTimeout(done, 100); })); });
  if (await list() !== newest) problem('a late answer replaces a newer one', `${path}, ${box}`);

  await keys('Backspace');
  await until((box, right) => document.getElementById(`${box}-options`).querySelector('[aria-selected=true]')?.dataset.title === right, box, right);
  await keys('Enter');
  if (await chosen() !== [before, right].filter(Boolean).join(', ')) problem(`Enter does not choose "${right}"`, `${path}, ${box}`);
};

// Types text into a box and presses Enter. finds is one or several.
const typeAndEnter = async (path, box, text, { finds, chooses }) => {
  await open(path);
  await focusOn(box);
  const count = () => run((box) => document.querySelectorAll(`[name=${box}_chosen]:not([type=checkbox]:not(:checked))`).length, box); // an own group has a checkbox
  const before = await count(), what = `${path}, ${box}: "${text}"`;
  await keys(...text);
  // On a busy computer, the list for the text before can look the same. Only that of the whole text has a mark.
  await until((box, text, marked) => {
    const list = document.getElementById(`${box}-options`);
    return !list.hidden && [...list.children].every((o) => o.textContent.toLowerCase().includes(text)) && (!marked || list.querySelector('[aria-selected=true]'));
  }, box, text, chooses);
  const found = await run((box) => document.getElementById(`${box}-options`).children.length, box);
  if (finds === 'one' ? found !== 1 : found < 2) problem(`the search finds ${found}`, what);
  await keys('Enter');
  const taken = await count() - before;
  if (taken !== (chooses ? 1 : 0)) problem(`Enter chooses ${taken} of ${found}`, what);
  return { what, newlyChosen: async () => await count() - before - taken };
};

export const enterChoosesTheOnlyOne = (path, box, text) => typeAndEnter(path, box, text, { finds: 'one', chooses: true });

// Of several, and of a name that is not known, Enter chooses none. Then the list stays open, the form is not sent, and the arrow key
// chooses.
export const enterChoosesNone = async (path, box, text, finds = 'several') => {
  const { what, newlyChosen } = await typeAndEnter(path, box, text, { finds, chooses: false });
  await pause(300); // Enter has searched again
  if (!await run((box) => window.stays && !document.getElementById(`${box}-options`).hidden, box)) problem('Enter closes the list or sends the form', what);
  await keys('ArrowDown', 'Enter');
  if (await newlyChosen() !== 1) problem('the arrow key and Enter do not choose', what);
};

// The own groups are offered after a click into the empty box. Of several, Enter chooses none here too.
export const emptyBoxOffersOwnGroups = async (path, box) => {
  await open(path);
  await run((box) => { window.stays = true; const e = document.getElementById(box); e.focus(); e.click(); }, box);
  const state = () => run((box) => {
    const list = document.getElementById(`${box}-options`), picker = list.closest('.picker');
    return {
      stays: !!window.stays, open: !list.hidden, options: list.children.length, marked: list.querySelectorAll('[aria-selected=true]').length,
      chosen: picker.querySelectorAll('.picked li').length, says: picker.querySelector('[role=status]').textContent,
    };
  }, box);
  const before = await state();
  const offers = async (when) => {
    await pause(300);
    const now = await state();
    if (!now.stays || !now.open || now.options < 2 || now.marked || now.chosen !== before.chosen || now.says !== 'Type to find others') problem(`an empty box does not offer the groups ${when}`, `${path}, ${box}: ${JSON.stringify(now)}`);
  };
  await until((box) => document.getElementById(`${box}-options`).children.length, box);
  await offers('after a click');
  await keys('Enter');
  await offers('after Enter');
};

// After the end of the session, the answer to a search is the sign-in page. It must not come into the list.
export const searchAfterTheSession = async () => {
  await open('/access/new');
  await run(() => {
    const real = window.fetch, box = document.getElementById('group');
    window.fetch = (address, options) => real(address, { ...options, credentials: 'omit' });
    box.focus();
    box.click();
  });
  await until(() => document.querySelector('#group-options').parentElement.checkVisibility());
  const says = await run(() => document.querySelector('#group-options').parentElement.innerText.trim());
  if (says !== 'The search did not work') problem('a search after the end of the session', `${here}: ${says.slice(0, 80)}`);
};

// --- A search box in a question

const typeIntoTheQuestion = async (text) => {
  await run(() => document.querySelector('dialog [role=combobox]').focus());
  await typeText(text);
};
const listIsOpen = () => until(() => document.querySelector('dialog [role=option]'));

export const chooseInTheQuestion = async (name) => {
  await typeIntoTheQuestion(name);
  await until((name) => [...document.querySelectorAll('dialog [role=option]')].some((o) => o.dataset.title === name), name);
  await run((name) => [...document.querySelectorAll('dialog [role=option]')].find((o) => o.dataset.title === name).click(), name);
};
export const takeOutInTheQuestion = (name) => run((name) => [...document.querySelectorAll('dialog .picked li')].find((li) => li.dataset.title === name).querySelector('button').click(), name);

// Escape first closes the list of a search box, then empties the box, then closes the question.
export const escapeClosesOneAfterTheOther = async () => {
  await open('/access/accounts');
  await openQuestion('#add');
  await typeIntoTheQuestion('resea');
  await listIsOpen();
  for (const [left, what] of [['resea', 'list'], ['', 'text'], [undefined, 'question']]) {
    await escape();
    await pause(100);
    if (await run(() => document.querySelector('dialog [role=combobox]')?.value) !== left) problem(`Escape does not take the ${what} next`);
  }
};

// The list lies over the question. Its buttons stay where they are, and one click on them does what it says.
export const buttonsWorkBesideAnOpenList = async () => {
  for (const [button, works] of [['[type=submit]', () => !!document.querySelector('dialog .error')], ['[data-close]', () => !document.querySelector('dialog')]]) {
    await open('/access/accounts');
    await openQuestion('#add');
    const place = await middleOf(`dialog ${button}`);
    await typeIntoTheQuestion('leads'); // one option, so the buttons are free
    await listIsOpen();
    if ((await middleOf(`dialog ${button}`)).y !== place.y) problem('a list moves the buttons of a question', button);
    await clickAt(place);
    await pause(500);
    if (!await run(works)) problem('a click next to an open list is lost', button);
  }
};

// A long list scrolls and stays inside the window, also in a small one.
export const longListFits = async () => {
  for (const [width, height] of [[1280, 700], [320, 568]]) {
    await open('/access/accounts');
    await resize(width, height);
    await openQuestion('#add');
    await run(() => { const box = document.querySelector('dialog [role=combobox]'); box.focus(); box.scrollIntoView({ block: 'nearest' }); box.click(); });
    await until(() => document.querySelectorAll('dialog [role=option]').length > 5);
    const list = await run(() => {
      const e = document.querySelector('dialog [role=listbox]'), { left, top, right, bottom, height } = e.getBoundingClientRect();
      e.scrollTop = 1e6;
      return { left, top, right, bottom, height, scrolls: e.scrollTop > 0, hit: e.contains(document.elementFromPoint((left + right) / 2, bottom - 8)) };
    });
    if (list.left < 0 || list.top < 0 || list.right > width || list.bottom > height || list.height < 100 || !list.scrolls || !list.hit) problem('a long list does not fit', `${width}x${height}: ${JSON.stringify(list)}`);
    await tab(); // some browsers stop at everything that scrolls
    if (!await run(() => document.activeElement.matches('input, button, textarea, select, a'))) problem('Tab from an open list loses the focus', `${width}x${height}`);
  }
  await normalSize();
};
