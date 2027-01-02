// Steps that several subjects need: sign in, send a form, press a button that changes the page in its place, open a question.
import { base, click, exists, forgetSignIn, here, loads, open, problem, run, sleep, until } from './browser.mjs';
import { look } from './look.mjs';

export const signIn = async (name) => {
  await forgetSignIn();
  await open('/');
  await loads(() => run(() => [...document.querySelectorAll('main a')].find((a) => a.pathname === '/sign-in').click()));
  await loads(() => run((name) => {
    document.querySelector('[name=login]').value = `${name}@example.org`;
    document.querySelector('[name=password]').value = 'password';
    document.querySelector('form').submit();
  }, name));
  if (await run(() => location.origin) !== base) throw new Error(`${name} is not signed in`);
};

// send sends the form of a page, or of the question on it, and looks at the answer. That is a new page, or the script puts it into
// this one. A field with the value true is ticked.
export const send = async (who, path, fields = {}) => {
  await open(path);
  await run((fields) => {
    const form = window.before = document.querySelector('dialog form') ?? document.querySelector('main form[method=post]');
    for (const [name, value] of Object.entries(fields)) form.elements[name][value === true ? 'checked' : 'value'] = value;
    form.requestSubmit();
  }, fields);
  const answered = () => run(() => document.readyState === 'complete' && !window.before?.isConnected).catch(() => false); // between two pages there is nothing to ask
  for (const end = Date.now() + 15000; !await answered(); await sleep(20)) {
    if (Date.now() > end) throw new Error(`no answer to ${path}: ${await run(() => document.querySelector('[data-trouble]')?.textContent)}`);
  }
  await look(`${who}: answer to ${path}`);
};

// save is send, and the answer must not be a mistake.
export const save = async (path, fields) => {
  await send('ada', path, fields);
  if (await exists('main .notice.t-stop')) throw new Error(`${path} refuses ${JSON.stringify(fields)}`);
};

export const isInState = async (state) => {
  if (!await run((state) => document.querySelector('main header .state').textContent.includes(state), state)) throw new Error(`${here} is not in the state ${state}`);
};

// A page that loads again loses this mark.
export const markPage = () => run(() => { window.stays = true; });
const isSamePage = () => run(() => !!window.stays);

// press presses a button whose answer takes the place of the page, without loading another one. Several clicks come before any answer.
export const press = async (button, clicks = 1) => {
  await run((button, clicks) => new Promise((done, fail) => {
    window.stays = true;
    new MutationObserver((_, all) => { if (!document.querySelector('[aria-busy=true]')) { all.disconnect(); done(0); } })
      .observe(document.querySelector('main'), { childList: true, subtree: true, attributes: true });
    setTimeout(() => fail(new Error(`no answer to ${button}`)), 10000);
    const pressed = document.querySelector(`button[value="${button}"]`);
    for (let i = 0; i < clicks; i++) pressed.click();
  }), button, clicks);
  if (!await isSamePage()) problem(`${button} loads another page`);
};

// --- Questions, which open over the page

export const questionIsOpen = () => until(() => document.querySelector('dialog:modal'));
export const questionIsGone = () => until(() => !document.querySelector('dialog'));
export const openQuestion = async (selector) => {
  await click(selector);
  await questionIsOpen();
};

// The answer to a question can be a normal page that says what has happened. It comes in the place of this one, and its address is
// not that of the form. Before the question, markPage has to run.
export const answerIsThePage = async (path) => {
  await until(() => !document.querySelector('dialog:modal') || document.querySelector('[data-trouble], dialog:modal .notice[role=alert], dialog:modal .error:not(#reset-error)'));
  const now = await run(() => ({
    place: location.pathname + location.search, stays: !!window.stays,
    trouble: document.querySelector('[data-trouble], dialog:modal .notice[role=alert], dialog:modal .error:not(#reset-error)')?.textContent,
    busy: !!document.querySelector('main [inert], main [aria-busy]'),
  }));
  if (now.place !== path || !now.stays || now.trouble || now.busy) problem('a normal page as the answer to a question', `${path}: ${JSON.stringify(now)}`);
};
