// Chrome, driven through a pipe: opens pages, runs functions in them, and uses the keyboard and the mouse.
// It also collects the problems, because a page can report one at any time.
import { spawn } from 'node:child_process';
import { setTimeout as sleep } from 'node:timers/promises';

const { CHROME, PROFILE, URL: base } = process.env;

export { base, sleep };
export let here = ''; // the path that was opened last

// --- Problems. The test goes on after one, and lists them at the end.

export const problems = new Map(); // what: where
export const problem = (what, where = here) => { problems.set(what, [...problems.get(what) ?? [], where]); };
export const must = (ok, otherwise, where = here) => { if (!ok) problem(otherwise, where); };

// --- Commands and events

// After a second sign-in in the same profile, Chrome stops passing keys to the page.
const chrome = spawn(CHROME, ['--headless=new', '--incognito', '--remote-debugging-pipe', '--ignore-certificate-errors', '--hide-scrollbars',
  '--no-first-run', '--disable-background-networking', '--disable-gpu', `--user-data-dir=${PROFILE}`, 'about:blank'],
{ stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe'] });
process.on('exit', () => chrome.kill());
chrome.on('exit', (code) => { console.error(`Chrome has stopped (${code})`); process.exit(1); });
chrome.on('error', (e) => { console.error(`Chrome does not start: ${e.message}`); process.exit(1); });

const answers = new Map(); // ID of a command: takes its answer
let session, lastID = 0;
let arrived = false, loaded = () => {}, asked = () => {}; // for loads
let whyForgotten = []; // why Chrome had no page in its memory for Back
let restoring = false;

const TELLING = /^Page\.(?!frameResized)|^Network\.(requestWillBeSent|responseReceived|loadingFailed)$/;
let lastEvents = []; // those that say how a page loads

const isExpected = (status) => (status === 503 && restoring) || (status === 404 && here.startsWith('/no-such-')) || (status < 500 && status !== 404);

const onEvent = {
  'Page.javascriptDialogOpening': ({ type }) => asked(type),
  'Page.backForwardCacheNotUsed': ({ notRestoredExplanations }) => { whyForgotten = notRestoredExplanations.map((e) => e.reason); },
  'Page.frameNavigated': ({ frame }) => { arrived ||= !frame.parentId; },
  'Page.loadEventFired': () => { if (arrived) loaded(); }, // not the late one of the page before
  'Runtime.exceptionThrown': ({ exceptionDetails: e }) => problem(`script: ${e.exception?.description ?? e.text}`),
  'Network.responseReceived': ({ response: { status, url } }) => must(isExpected(status), `status ${status}`, url),
};

const receive = ({ id, method, params, result, error }) => {
  if (id) return answers.get(id)(error ? Promise.reject(new Error(error.message)) : result);
  if (TELLING.test(method)) lastEvents = [...lastEvents.slice(-7), [method, params.request?.url ?? params.response?.url].filter(Boolean).join(' ')];
  onEvent[method]?.(params);
};

let unfinished = '';
chrome.stdio[4].setEncoding('utf8').on('data', (text) => {
  const messages = (unfinished + text).split('\0');
  unfinished = messages.pop();
  for (const m of messages) receive(JSON.parse(m));
});

// If Chrome hangs, it does not answer at all. Every wait of the test ends before this time limit.
const TIME_LIMIT = 30; // seconds

export const cmd = (method, params = {}) => new Promise((resolve, reject) => {
  const timer = setTimeout(() => {
    const what = [method, params.expression?.slice(0, 200)].filter(Boolean).join(': ');
    reject(new Error(`${here || 'before the first page'}: Chrome has not answered in ${TIME_LIMIT} s: ${what}`));
  }, TIME_LIMIT * 1000);
  answers.set(++lastID, (answer) => { clearTimeout(timer); resolve(answer); });
  chrome.stdio[3].write(`${JSON.stringify({ id: lastID, method, params, sessionId: session })}\0`);
});

const { targetInfos } = await cmd('Target.getTargets');
session = (await cmd('Target.attachToTarget', { targetId: targetInfos.find((t) => t.type === 'page').targetId, flatten: true })).sessionId;
for (const domain of ['Page', 'Runtime', 'Network']) await cmd(`${domain}.enable`);
await cmd('Emulation.setFocusEmulationEnabled', { enabled: true }); // without it, a page gets no focus event

export const restoreModeBegins = () => { restoring = true; }; // from now on, 503 is a normal answer
export const forgetSignIn = () => cmd('Network.clearBrowserCookies');

// --- Functions in the page

const call = (what, args) => (typeof what === 'string' ? what : `(${what})(${args.map((a) => JSON.stringify(a) ?? 'undefined').join(', ')})`);

// run runs a function in the page and returns its result. The function sees only the page and its arguments, nothing of these files.
export const run = async (what, ...args) => {
  const { result, exceptionDetails: e } = await cmd('Runtime.evaluate', { expression: call(what, args), awaitPromise: true, returnByValue: true });
  if (e) throw new Error(`${here}: ${e.exception?.description ?? e.text}`);
  return result.value;
};

// until waits until a function in the page returns something true.
export const until = (what, ...args) => run(`new Promise((done, fail) => {
  const end = Date.now() + 10000, look = () => { if (${call(what, args)}) done(true); else if (Date.now() > end) fail(new Error(${JSON.stringify(`never: ${call(what, args)}`)})); else setTimeout(look, 20); };
  look();
})`);

// pause waits in the page, so it fails if another page opens. sleep does not.
export const pause = (ms) => run((ms) => new Promise((done) => { setTimeout(done, ms); }), ms);

export const exists = (selector) => run((selector) => !!document.querySelector(selector), selector);
export const address = () => run(() => location.href);
export const click = (selector) => run((selector) => document.querySelector(selector).click(), selector);
const clickText = (selector, text) => run((selector, text) => [...document.querySelectorAll(selector)].find((e) => e.textContent.includes(text)).click(), selector, text);
export const submit = (selector) => run((selector) => document.querySelector(selector).requestSubmit(), selector);

// --- Pages

const whatItShows = () => Promise.race([ // A page that hangs does not answer.
  run(() => `${location.href} "${document.title}", ${document.readyState}`).catch((e) => e.message),
  sleep(2000, 'a page that does not answer'),
]);

// loads runs start and waits for the page that it opens.
export const loads = async (start) => {
  let timer, started = false;
  arrived = false;
  const done = new Promise((resolve, reject) => {
    loaded = resolve;
    asked = (type) => reject(new Error(`${here}: the browser asks a question (${type}) before it opens the next page`));
    timer = setTimeout(async () => {
      const before = lastEvents; // whatItShows adds its own
      reject(new Error(`${here}: no page has loaded in 15 s. ${started ? 'The browser has accepted the step' : 'The browser has not answered the step'}, and shows ${await whatItShows()}. Its last events:\n  ${before.join('\n  ')}`));
    }, 15000);
  });
  try {
    await Promise.all([start().then(() => { started = true; }), done]);
  } finally {
    clearTimeout(timer);
  }
};
export const open = (path) => {
  here = path;
  return loads(async () => {
    const { errorText } = await cmd('Page.navigate', { url: base + path });
    if (errorText) throw new Error(`${path}: ${errorText}`);
  });
};
export const follow = (selector) => loads(() => click(selector));
export const followText = (selector, text) => loads(() => clickText(selector, text));
export const openAgain = () => loads(() => run(() => location.assign(`${location.pathname}?again`))); // as after a button

// back goes back and waits until what is true. The browser may bring the page from its memory, so no page has to load.
export const back = async (what, ...args) => {
  whyForgotten = [];
  await run(() => { setTimeout(() => history.back()); });
  for (const end = Date.now() + 10000; Date.now() < end;) {
    await sleep(100);
    if (await run(what, ...args).catch(() => false)) return true; // the page may be on its way
  }
  return false;
};

// Chrome also forgets pages by itself, for example when the computer is short of memory. IgnoreEventAndEvict comes in up to one of
// three tries, also on a plain page that does nothing. A page that causes it itself fails each time.
const BY_ITSELF = ['IgnoreEventAndEvict', 'CacheLimit', 'CacheFlushed', 'Timeout', 'RendererProcessKilled', 'RendererProcessCrashed'];

// backFindsItAsItWas goes back to a page that must still be as it was. Only if Chrome has forgotten the page by itself, it tries
// again, up to five times in all: prepare leads to the same place.
export const backFindsItAsItWas = async (otherwise, asItWas, prepare) => {
  for (let left = 4; ; left--) {
    if (await back(asItWas)) return;
    const reloaded = await run(() => performance.getEntriesByType('navigation')[0].type) === 'reload';
    const why = reloaded ? 'the page has loaded itself again' : whyForgotten.join(', ') || 'Chrome had the page';
    const byItself = whyForgotten.length && whyForgotten.every((reason) => BY_ITSELF.includes(reason));
    if (!left || reloaded || !byItself) return problem(`${otherwise} (${why})`, await address());
    console.log(`${otherwise} (${why}). Chrome has forgotten the page by itself, again.`);
    await prepare();
  }
};

// --- The window. The scripts of the page react to a new width in the next frame, and resize waits for it.

export const setSize = (width, height) => cmd('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false });
export const normalSize = () => setSize(1280, 900);
export const resize = async (width, height) => {
  await setSize(width, height);
  await run(() => new Promise((done) => { requestAnimationFrame(() => requestAnimationFrame(() => done(true))); }));
};

// --- Keyboard and mouse. Unlike click, the page can't tell them from those of a person.

const pressAndRelease = async (key) => { for (const type of ['keyDown', 'keyUp']) await cmd('Input.dispatchKeyEvent', { type, ...key }); };
export const escape = () => pressAndRelease({ key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
export const tab = () => pressAndRelease({ key: 'Tab', code: 'Tab', windowsVirtualKeyCode: 9 });
export const keys = async (...list) => { // single characters, Enter, Backspace or ArrowDown
  for (const key of list) {
    const text = key === 'Enter' ? '\r' : key.length === 1 ? key : undefined, code = { Enter: 13, Backspace: 8, ArrowDown: 40 }[key];
    await cmd('Input.dispatchKeyEvent', { type: 'keyDown', key, windowsVirtualKeyCode: code, text });
    await cmd('Input.dispatchKeyEvent', { type: 'keyUp', key, windowsVirtualKeyCode: code });
  }
};
export const typeText = (text) => cmd('Input.insertText', { text });

export const mouse = (type, { x, y }, clickCount = 1) => cmd('Input.dispatchMouseEvent', { type, x, y, button: 'left', clickCount });
export const clickAt = async (place, clickCount) => {
  await mouse('mousePressed', place, clickCount);
  await mouse('mouseReleased', place, clickCount);
};
export const middleOf = (selector) => run((selector) => {
  const { left, top, width, height } = document.querySelector(selector).getBoundingClientRect();
  return { x: left + width / 2, y: top + height / 2 };
}, selector);
