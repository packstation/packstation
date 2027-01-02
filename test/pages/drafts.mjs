// The forms for the policy, the Parcel Form and the Approval Form. Their buttons change the draft in its place, and Save asks first.
import { address, back, click, clickAt, cmd, exists, here, loads, mouse, must, open, pause, problem, run, sleep, until } from './browser.mjs';
import { look } from './look.mjs';
import { press } from './steps.mjs';

// --- Ada tries the forms, and saves nothing.

export const policyWithFields = async () => {
  await open('/policy/edit');
  await press('scanner.0');
  await look('ada: a scanner of the policy');
  await press('add');
  await press('preview'); // the new rule is empty
  await look('ada: mistakes in a new rule of the policy');
  await press('remove.0');
  await click('[name=default][value=deny]'); // rejects the files that wait
  await press('preview');
  await press('save');
  await look('ada: a policy that rejects files, with fields', 'dialog');
  const draftIsThere = () => !document.querySelector('#question') && document.querySelector('[name=default][value=deny]').checked;
  if (!await back(draftIsThere)) problem('Back from the question loses the draft', await address());
};

export const policyAsText = async () => {
  const replace = (from, to) => run((from, to) => { const e = document.getElementById('document'); e.value = e.value.replace(from, to); }, from, to);
  await open('/policy/edit');
  await press('yaml');
  await replace('suspicious: deny', 'suspicious: allow');
  await press('preview');
  await look('ada: mistakes in the policy');
  await replace('suspicious: allow', 'suspicious: review');

  const sandbox = 'scanners:\n  sandbox:\n    maxSignatureAge: any\n    maxResultAge: 3d\n    suspicious: review\n    unknown: deny\n';
  await replace('scanners:\n', sandbox);
  await press('preview');
  await look('ada: a policy with a scanner that no worker has');
  await replace(sandbox, 'scanners:\n');

  await replace('default: review', 'default: deny'); // rejects the files that wait
  await press('preview');
  await look('ada: preview of a policy');
  await press('save');
  await look('ada: a policy that rejects files', 'dialog');
};

export const parcelForm = async () => {
  await open('/approval/edit');
  await open('/compliance/edit');
  for (const button of ['edit.0', 'add', 'save']) await press(button); // the new question is empty
  await look('ada: mistakes in the Parcel Form');
  await press('remove.1');
  await look('ada: a change that breaks automation');
};

// Whatever comes instead of the page, the draft stays, the page says what is known, and nothing is sent a second time.
export const draftSurvivesTrouble = async () => {
  await open('/compliance/edit');
  await press('edit.0');
  await run(() => { document.getElementById('label.0').value = 'A long question'; window.real = window.fetch; });
  for (const [what, button, answer, says] of [
    ['no network', 'add', () => Promise.reject(new TypeError('no network')), 'No answer from Packstation'],
    ['a page of a proxy', 'add', () => Promise.resolve(new Response('<h1>Sign in to the company</h1>')), 'No answer from Packstation'],
    ['a lost answer', 'save', () => real('/healthz').then(() => { throw new TypeError('no network'); }), 'No answer from PackstationIt may be saved alreadyCheck'],
    ['the end of the session', 'save', (address, options) => real(address, { ...options, credentials: 'omit' }), 'Not saved, your session has endedWhat you typed stays in this tabSign in'],
  ]) {
    await run(`window.sent = 0; window.fetch = (address, options) => { sent++; return (${answer})(address, options); }; 0`);
    await press(button);
    await pause(300); // time for a second attempt
    const now = await run(() => ({
      sent, says: document.querySelector('[data-trouble]')?.textContent, draft: document.getElementById('label.0')?.value, inert: !!document.querySelector('main [inert]'),
    }));
    if (now.sent !== 1 || now.says !== says || now.draft !== 'A long question' || now.inert) problem(`the draft after ${what}`, JSON.stringify(now));
  }
  await look('ada: a draft after the end of the session');
};

// The draft of draftSurvivesTrouble has to be open.
export const twoClicksCountOnce = async () => {
  await run(() => { window.fetch = real; window.sent = 0; window.fetch = (...what) => { sent++; return real(...what); }; });
  await press('add', 2);
  if (await run(() => sent) !== 1) problem('two clicks add two questions');

  await press('add');
  const questions = () => run(() => document.querySelectorAll('button[value^="remove."]').length);
  const place = await run(() => {
    const button = document.querySelector('button[value="remove.0"]');
    button.scrollIntoView({ block: 'center' });
    const { left, top, width, height } = button.getBoundingClientRect();
    sent = 0;
    return { x: left + width / 2, y: top + height / 2 };
  });
  const before = await questions();
  await clickAt(place);
  await until((before) => document.querySelectorAll('button[value^="remove."]').length < before, before); // the next question is under the pointer now
  await clickAt(place, 2);
  await pause(300);
  if (await run(() => sent) !== 1) problem('a double click removes two questions');
  await run(() => ask(false)); // after a real click the browser would ask before it leaves the draft
};

// --- A security officer saves a new version of all three. This comes at the end, because it changes what other pages show.

const LAST_QUESTION = 'Checked to the end';

// The list of the changes arrives while a button is held down. It waits then: Save would count a line as read that nobody could
// read, and a longer list pushes the button away. change runs in the page and ends with a change event. how is mouse or space.
const listWaitsWhileHeld = async (button, how, change, ...args) => {
  const place = await run((button) => {
    const b = document.querySelector(`button[value="${button}"]`), real = window.fetch;
    b.scrollIntoView({ block: 'center' });
    b.focus();
    window.fetch = async (address, options) => {
      const answer = await real(address, options);
      if (new URLSearchParams(options?.body).get('do') === 'changes') {
        window.fetch = real;
        setTimeout(() => { window.came = true; }, 100);
      }
      return answer;
    };
    window.came = false;
    const { left, top, width, height } = b.getBoundingClientRect();
    return { x: left + width / 2, y: top + height / 2 };
  }, button);
  const space = { key: ' ', code: 'Space', windowsVirtualKeyCode: 32 };
  const hold = () => (how === 'mouse' ? mouse('mousePressed', place) : cmd('Input.dispatchKeyEvent', { type: 'keyDown', ...space, text: ' ' }));
  const release = () => (how === 'mouse' ? mouse('mouseReleased', place) : cmd('Input.dispatchKeyEvent', { type: 'keyUp', ...space }));
  const list = () => run(() => document.querySelector('[data-changes]').innerHTML);

  const before = await list();
  await hold();
  await run(change, ...args);
  await until(() => window.came);
  if (await list() !== before) problem('the list of the changes moves while a button is held down', `${here}: ${button}, ${how}`);
  await release();
  await sleep(500); // a wrong Save opens another page
};

const nextVersion = () => run(() => document.querySelector('button[value=save]').textContent.replace('Save as ', ''));
const isStored = async (form, path, version, text) => {
  await open(path);
  const shown = await run((version, text) => { const { textContent } = document.querySelector('main'); return textContent.includes(version) && textContent.includes(text); }, version, text);
  if (!shown) problem('Save does not store a new version', `${form}: ${version}`);
};

export const savesThePolicy = async () => {
  await open('/policy/edit');
  await listWaitsWhileHeld('preview', 'mouse', () => document.querySelector('[name=default][value=deny]').click());
  await until(() => !!document.querySelector('button[value=save]'));
  const version = await nextVersion();
  await press('save');
  must(await exists('dialog .affected a'), 'Save does not name the files that it rejects');
  await sleep(600); // a click right after the question came does not count
  await loads(() => click('dialog button[value=sure]'));
  await isStored('/policy', '/policy?as=yaml', version, 'default: deny');
};

// Writes into the last question of the form.
const writeQuestion = (text, leave, tell) => {
  const label = [...document.querySelectorAll('[name^="label."]')].at(-1), choices = document.getElementsByName(label.name.replace('label', 'choices'))[0];
  label.value = text;
  choices.value = 'Yes';
  if (leave) document.activeElement.blur();
  if (tell) choices.dispatchEvent(new Event('change', { bubbles: true }));
};
const saysNotSavedYet = () => document.activeElement.matches('[data-changes] .notice') && document.activeElement.textContent.includes('Not saved yet');

const saveWaitsWhileHeld = async (path, how) => {
  await press('add');
  await listWaitsWhileHeld('save', how, writeQuestion, `Held with ${how}`, false, true);
  await until(`location.pathname !== '${path}/edit' || (${saysNotSavedYet})()`)
    .catch(() => problem('Save does not come back when the list of the changes arrives while it is held down', `${path}, ${how}`));
  if (await run(() => location.pathname) === `${path}/edit`) return;
  problem('Save counts what nobody could read', `${path}, ${how}`);
  await open(`${path}/edit`);
};

// A new required question stops automation. The list says so after a change, and otherwise Save comes back with it once.
const savesAForm = async (path, sayWhatItStops) => {
  await open(`${path}/edit`);
  for (const how of ['mouse', 'space']) await saveWaitsWhileHeld(path, how);
  await press('add');
  await sayWhatItStops();
  const version = await nextVersion();
  await loads(() => click('button[value=save]'));
  await isStored(path, path, version, LAST_QUESTION);
};
export const savesTheParcelForm = () => savesAForm('/compliance', async () => {
  await run(writeQuestion, LAST_QUESTION, true, false);
  await press('save');
  must(await run(saysNotSavedYet), 'Save does not say first what automation has to follow');
  await look('uma: not saved yet, /compliance');
});
export const savesTheApprovalForm = () => savesAForm('/approval', async () => {
  await run(writeQuestion, LAST_QUESTION, true, true);
  await until(() => document.querySelector('[data-changes]').textContent.includes('checked_to_the_end') && document.querySelector('[data-preview]').textContent.includes('Checked to the end'));
});
