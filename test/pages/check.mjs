// Opens every page that a link leads to, as an administrator, a releaser, a submitter and signed out, and the answers to
// forms. Fails if axe-core finds a violation, if something is cut off or covered, if a word is broken or if a page
// scrolls sideways. scripts/test-pages.sh starts it.
import { execSync, spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';

const { CHROME, PROFILE, URL: base, AXE, RESTORE } = process.env; // PROFILE is an empty folder, RESTORE a command that turns on restore mode
const LOOKS = ['light', 'dark'].flatMap((theme) => [[theme, 1280, 900], [theme, 320, 640]]);
const NARROW = 721; // the smallest width where a table still has columns. Only the layout is checked there.
const PER_KIND = 2; // pages that differ only in an ID
const AT_LEAST = 60; // pages. Fewer mean that the check has lost its way.

// --- Chrome, driven through a pipe

// After a second sign-in in the same profile, Chrome stops passing keys to the page.
const chrome = spawn(CHROME, ['--headless=new', '--incognito', '--remote-debugging-pipe', '--ignore-certificate-errors', '--hide-scrollbars',
  '--no-first-run', '--disable-background-networking', '--disable-gpu', `--user-data-dir=${PROFILE}`, 'about:blank'],
{ stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe'] });
process.on('exit', () => chrome.kill());
chrome.on('exit', (code) => { console.error(`Chrome has stopped (${code})`); process.exit(1); });
chrome.on('error', (e) => { console.error(`Chrome does not start: ${e.message}`); process.exit(1); });

const answers = new Map();
let session, arrived = false, loaded = () => {}, asked = () => {}, last = 0, rest = '';
const TELLING = /^Page\.(?!frameResized)|^Network\.(requestWillBeSent|responseReceived|loadingFailed)$/;
let events = []; // the last ones of Chrome that say how a page loads
const problems = new Map(); // what: where
const problem = (what, where) => problems.set(what, [...problems.get(what) ?? [], where]);
let here = '', restoring = false, lost = []; // lost: why Chrome had no page in its memory for Back

chrome.stdio[4].setEncoding('utf8').on('data', (text) => {
  const parts = (rest + text).split('\0');
  rest = parts.pop();
  for (const { id, method, params, result, error } of parts.map((p) => JSON.parse(p))) {
    if (TELLING.test(method)) events = [...events.slice(-7), [method, params.request?.url ?? params.response?.url].filter(Boolean).join(' ')];
    if (id) answers.get(id)(error ? Promise.reject(new Error(error.message)) : result);
    else if (method === 'Page.javascriptDialogOpening') asked(params.type);
    else if (method === 'Page.backForwardCacheNotUsed') lost = params.notRestoredExplanations.map((e) => e.reason);
    else if (method === 'Page.frameNavigated') arrived ||= !params.frame.parentId;
    else if (method === 'Page.loadEventFired') { if (arrived) loaded(); } // not the late one of the page before
    else if (method === 'Runtime.exceptionThrown') problem(`script: ${params.exceptionDetails.exception?.description ?? params.exceptionDetails.text}`, here);
    else if (method === 'Network.responseReceived' && ((params.response.status >= 500 && !(restoring && params.response.status === 503)) || (params.response.status === 404 && !here.startsWith('/no-such-')))) problem(`status ${params.response.status}`, params.response.url);
  }
});
const cmd = (method, params = {}) => new Promise((resolve) => {
  answers.set(++last, resolve);
  chrome.stdio[3].write(`${JSON.stringify({ id: last, method, params, sessionId: session })}\0`);
});
const run = async (expression) => {
  const { result, exceptionDetails: e } = await cmd('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
  if (e) throw new Error(`${here}: ${e.exception?.description ?? e.text}`);
  return result.value;
};
const shown = () => Promise.race([ // what the browser shows now. A page that hangs does not answer.
  run('`${location.href} "${document.title}", ${document.readyState}`').catch((e) => e.message),
  new Promise((resolve) => { setTimeout(resolve, 2000, 'a page that does not answer'); }),
]);
const loads = async (start) => { // runs start and waits for the page that it opens
  let timer, started = false;
  arrived = false;
  const done = new Promise((resolve, reject) => {
    loaded = resolve;
    asked = (type) => reject(new Error(`${here}: the browser asks a question (${type}) before it opens the next page`));
    timer = setTimeout(async () => {
      const before = events; // shown adds its own
      reject(new Error(`${here}: no page has loaded in 15 s. ${started ? 'The browser has accepted the step' : 'The browser has not answered the step'}, and shows ${await shown()}. Its last events:\n  ${before.join('\n  ')}`));
    }, 15000);
  });
  try {
    await Promise.all([start().then(() => { started = true; }), done]);
  } finally {
    clearTimeout(timer);
  }
};
const open = (path) => {
  here = path;
  return loads(async () => {
    const { errorText } = await cmd('Page.navigate', { url: base + path });
    if (errorText) throw new Error(`${path}: ${errorText}`);
  });
};

const page = (await cmd('Target.getTargets')).targetInfos.find((t) => t.type === 'page');
session = (await cmd('Target.attachToTarget', { targetId: page.targetId, flatten: true })).sessionId;
for (const domain of ['Page', 'Runtime', 'Network']) await cmd(`${domain}.enable`);
await cmd('Emulation.setFocusEmulationEnabled', { enabled: true }); // without it, a page gets no focus event

// --- The checks

const axe = readFileSync(AXE, 'utf8');
let pages = 0;

// Fields and the policy scroll by themselves.
const cutOff = () => {
  const root = document.querySelector('dialog:modal') ?? document.body;
  const found = document.documentElement.scrollWidth > innerWidth ? ['the page scrolls sideways'] : [];
  for (const e of root.querySelectorAll('*')) {
    const box = e.getBoundingClientRect(), style = getComputedStyle(e);
    if (!e.getClientRects().length || e.closest('svg, .vh, thead') || style.visibility === 'hidden') continue;
    const inside = !e.matches('input, select, .code') && style.display !== 'inline' && e.scrollWidth > e.clientWidth + 1;
    if (inside || box.right > innerWidth + 1 || box.left < -1) found.push(`cut off: ${e.localName}.${e.className} "${e.textContent.trim().slice(0, 40)}"`);
  }
  return found;
};
// A long name can break anywhere, but a state or a heading never inside a word.
const broken = () => [...document.querySelectorAll('.state, th')].flatMap((e) => {
  const words = [], texts = document.createTreeWalker(e, NodeFilter.SHOW_TEXT), range = document.createRange();
  for (let text; (text = texts.nextNode());) {
    for (const { 0: word, index } of text.data.matchAll(/\S+/g)) {
      range.setStart(text, index);
      range.setEnd(text, index + word.length);
      if (new Set([...range.getClientRects()].map((r) => r.top)).size > 1) words.push(`broken word: "${word}"`);
    }
  }
  return words;
});
// The middle of a button or link has to belong to it, or something else gets the click.
const covered = (part) => [...document.querySelector(part ?? 'dialog:modal, body:not(:has(dialog:modal))').querySelectorAll('a[href], button, summary, input, select, textarea')].flatMap((e) => {
  if (!e.checkVisibility({ visibilityProperty: true }) || !e.getClientRects().length || e.matches('.vh, .skip, [type=hidden]')) return [];
  e.scrollIntoView({ block: 'center', behavior: 'instant' });
  const { left, top, width, height } = e.getClientRects()[0], hit = document.elementFromPoint(left + width / 2, top + height / 2);
  if (!hit || e.contains(hit) || [...e.labels ?? []].some((l) => l.contains(hit))) return [];
  if (hit.matches(':is(.menu, .pick)[open] > summary') && !e.closest(':is(.menu, .pick)[open]')) return []; // without a mouse, a tap beside an open menu closes it
  return [`covered by ${hit.localName}.${hit.className}: ${e.localName}.${e.className} "${(e.textContent || e.name).trim().slice(0, 40)}"`];
});
const violations = async (part) => (await axe.run(part ?? document, {
  resultTypes: ['violations'],
  runOnly: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice'],
})).violations.flatMap((v) => v.nodes.map((n) => `axe ${v.id}: ${n.target.join(' ')}: ${n.failureSummary.split('\n').slice(1).join(' ').trim()}`));

// The scripts of the page react to a new width in the next frame.
const resize = async (width, height) => {
  await cmd('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false });
  await run('new Promise((done) => { requestAnimationFrame(() => requestAnimationFrame(() => done(true))); })');
};

const look = async (name, part) => {
  pages++;
  await run(`${axe}; 0`);
  for (const [theme, width, height] of LOOKS) {
    await cmd('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: theme }, { name: 'prefers-reduced-motion', value: 'reduce' }] });
    await resize(width, height);
    await run('scrollTo(0, 0)'); // further down, the bar covers a part of the page
    for (const what of [...await run(`(${cutOff})()`), ...await run(`(${violations})(${JSON.stringify(part)})`)]) problem(what, `${name} (${theme}, ${width} px)`);
  }
  await resize(NARROW, 900);
  for (const what of [...await run(`(${cutOff})()`), ...await run(`(${broken})()`), ...await run(`(${covered})(${JSON.stringify(part)})`)]) problem(what, `${name} (${NARROW} px)`);
  await cmd('Emulation.setDeviceMetricsOverride', { width: 1280, height: 900, deviceScaleFactor: 1, mobile: false });
};

const kind = (path) => {
  const url = new URL(path, base);
  return url.pathname.replace(/\/[a-z]{3}_\w+/g, '/ID').replace(/(\/roles\/)\w+/, '$1ID') + [...url.searchParams.keys()].sort().map((k) => `?${k}`).join('');
};
const walk = async (who, ...paths) => {
  const seen = new Set(), kinds = {};
  while (paths.length) {
    const path = paths.shift(), k = kind(path);
    // Every file is in another state.
    if (seen.has(path) || (kinds[k] = (kinds[k] ?? 0) + 1) > (k === '/files/ID' ? 30 : PER_KIND)) continue;
    seen.add(path);
    await open(path);
    // A download is a file and not a page.
    paths.push(...await run(`[...document.querySelectorAll('a[href]')].filter((a) => a.origin === location.origin && !a.pathname.startsWith('/sign-in') && !a.pathname.startsWith('/downloads/')).map((a) => a.pathname + a.search)`));
    await look(`${who}: ${path}`);
    if (!await run(`!!document.querySelector('dialog:modal:not([data-secret])')`)) continue;
    for (const type of ['keyDown', 'keyUp']) await cmd('Input.dispatchKeyEvent', { type, key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
    const at = await run(`new Promise((done) => { setTimeout(() => done(document.querySelector('dialog:modal') ? 'the dialog' : document.activeElement.getAttribute('href') ?? document.activeElement.localName), 100); })`);
    if (at !== path) problem(`Escape leads to ${at}, not to the link that opened the dialog`, `${who}: ${path}`);
  }
};

// Sends the form of a page, or of the question on it, and looks at the answer. That is a new page, or the script puts it into this one.
const send = async (who, path, fields = {}) => {
  await open(path);
  await run(`{
    const form = window.before = document.querySelector('dialog form') ?? document.querySelector('main form[method=post]');
    for (const [name, value] of Object.entries(${JSON.stringify(fields)})) form.elements[name][value === true ? 'checked' : 'value'] = value;
    form.requestSubmit();
  }`);
  const end = Date.now() + 15000;
  while (!await run(`document.readyState === 'complete' && !window.before?.isConnected`).catch(() => false)) { // between two pages there is nothing to ask
    if (Date.now() > end) throw new Error(`no answer to ${path}: ${await run(`document.querySelector('[data-trouble]')?.textContent`)}`);
    await new Promise((done) => { setTimeout(done, 20); });
  }
  await look(`${who}: answer to ${path}`);
};
const says = async (state) => {
  if (!await run(`document.querySelector('main header .state').textContent.includes('${state}')`)) throw new Error(`${here} is not in the state ${state}`);
};
const save = async (path, fields) => {
  await send('ada', path, fields);
  if (await run(`!!document.querySelector('main .notice.t-stop')`)) throw new Error(`${path} refuses ${JSON.stringify(fields)}`);
};
const signIn = async (name) => {
  await cmd('Network.clearBrowserCookies');
  await open('/');
  await loads(() => run(`[...document.querySelectorAll('main a')].find((a) => a.pathname === '/sign-in').click()`));
  await loads(() => run(`{
    document.querySelector('[name=login]').value = '${name}@example.org';
    document.querySelector('[name=password]').value = 'password';
    document.querySelector('form').submit();
  }`));
  if (!await run(`location.origin === '${base}'`)) throw new Error(`${name} is not signed in`);
};

const keys = async (...list) => {
  for (const key of list) {
    const text = key === 'Enter' ? '\r' : key.length === 1 ? key : undefined;
    for (const type of ['keyDown', 'keyUp']) await cmd('Input.dispatchKeyEvent', { type, key, windowsVirtualKeyCode: { Enter: 13, Backspace: 8, ArrowDown: 40 }[key], ...(type === 'keyDown' && { text }) });
  }
};
const until = (what) => run(`new Promise((done, fail) => {
  const end = Date.now() + 10000, look = () => { if (${what}) done(true); else if (Date.now() > end) fail(new Error(${JSON.stringify(`never: ${what}`)})); else setTimeout(look, 20); };
  look();
})`);
// Back goes back and waits for this. The browser may bring the page from its memory, so no page has to load.
const back = async (what) => {
  lost = [];
  await run(`setTimeout(() => history.back()); 0`);
  for (const end = Date.now() + 10000; Date.now() < end;) {
    await new Promise((done) => { setTimeout(done, 100); });
    if (await run(what).catch(() => false)) return true; // the page may be on its way
  }
  return false;
};
// The page before must still be as it was. Chrome also forgets pages by itself, for example when the computer is short of memory. Only
// then the check tries again, up to five times in all: again leads to the same place. IgnoreEventAndEvict comes in up to one of three
// tries, also on a plain page that does nothing. A page that causes it itself fails each time.
const BY_ITSELF = ['IgnoreEventAndEvict', 'CacheLimit', 'CacheFlushed', 'Timeout', 'RendererProcessKilled', 'RendererProcessCrashed'];
const stays = async (what, want, again) => {
  for (let left = 4; ; left--) {
    if (await back(want)) return;
    const type = await run(`performance.getEntriesByType('navigation')[0].type`);
    const why = type === 'reload' ? 'the page has loaded itself again' : lost.join(', ') || 'Chrome had the page';
    if (!left || type === 'reload' || !lost.length || !lost.every((reason) => BY_ITSELF.includes(reason))) return problem(`${what} (${why})`, await run(`location.href`));
    console.log(`${what} (${why}). Chrome has forgotten the page by itself, again.`);
    await again();
  }
};
// Somebody types on and presses Enter before the search has an answer. The list still shows what matches the text before,
// and nothing of it may be chosen. The page holds the answers back, so this does not depend on how fast they are.
const typesOn = async (path, box, first, rest, right) => {
  await open(path);
  const list = `document.getElementById('${box}-options')`, marked = `${list}.querySelector('[aria-selected=true]')`;
  const chosen = () => run(`[...document.getElementById('${box}').closest('.picker').querySelectorAll('.picked li')].map((li) => li.dataset.title).join(', ')`);
  const wrong = async (when) => {
    const now = await chosen();
    if (now !== before) problem(`Enter chooses from an old list ${when}`, `${path}: "${now}" for "${first}${rest}"`);
    return now !== before;
  };
  await run(`{ document.querySelector('[name=kind][value=${box}]')?.click(); document.getElementById('${box}').focus(); }`);
  const before = await chosen();
  await keys(...first);
  await until(`${list}.children.length`);
  await run(`{
    const send = fetch;
    window.held = [];
    window.hold = true;
    window.fetch = (...what) => (hold ? new Promise((done) => { held.push({ url: what[0], pass: () => send(...what).then(done) }); }) : send(...what));
  }`);
  await keys(...rest, 'Enter');
  if (await wrong('before the search has started')) return;
  await until('held.length');
  await keys('Enter');
  if (await wrong('while the search is running')) return;
  await keys('ArrowDown', 'Enter');
  if (await wrong('after an arrow key')) return;
  // The answer for a text that is no longer there comes last.
  await keys('q');
  await until(`held.at(-1).url.endsWith('q')`);
  await run(`held.at(-1).pass().then(() => new Promise((done) => { setTimeout(done, 100); }))`);
  const shown = await run(`${list}.hidden + ${list}.innerHTML`);
  await run(`hold = false; Promise.all(held.slice(0, -1).map((h) => h.pass())).then(() => new Promise((done) => { setTimeout(done, 100); }))`);
  if (await run(`${list}.hidden + ${list}.innerHTML`) !== shown) problem('a late answer replaces a newer one', `${path}, ${box}`);
  await keys('Backspace');
  await until(`${marked}?.dataset.title === ${JSON.stringify(right)}`);
  await keys('Enter');
  if (await chosen() !== [before, right].filter(Boolean).join(', ')) problem(`Enter does not choose "${right}"`, `${path}, ${box}`);
};

// Enter chooses the only option. Of several, and of a name that is not known, it chooses none. Then the list stays open,
// the form is not sent, and the arrow key chooses.
const enters = async (path, box, text, options, sure = false) => { // options: 1, or more
  await open(path);
  const list = `document.getElementById('${box}-options')`, picked = `document.querySelectorAll('[name=${box}_chosen]:not([type=checkbox]:not(:checked))')`; // an own group has a checkbox
  await run(`{ window.stays = true; document.querySelector('[name=kind][value=${box}]')?.click(); document.getElementById('${box}').focus(); }`);
  const before = await run(`${picked}.length`), more = async () => await run(`${picked}.length`) - before;
  await keys(...text);
  // On a busy computer, the list for the text before can look the same. Only that of the whole text has a mark.
  await until(`!${list}.hidden && [...${list}.children].every((o) => o.textContent.toLowerCase().includes('${text}'))${sure ? ` && ${list}.querySelector('[aria-selected=true]')` : ''}`);
  const found = await run(`${list}.children.length`), what = `${path}, ${box}: "${text}"`;
  if (options === 1 ? found !== 1 : found < 2) problem(`the search finds ${found}`, what);
  await keys('Enter');
  const taken = await more();
  if (taken !== (sure ? 1 : 0)) problem(`Enter chooses ${taken} of ${found}`, what);
  if (sure) return;
  await run(`new Promise((done) => { setTimeout(done, 300); })`); // Enter has searched again
  if (!await run(`window.stays && !${list}.hidden`)) problem('Enter closes the list or sends the form', what);
  await keys('ArrowDown', 'Enter');
  if (await more() - taken !== 1) problem('the arrow key and Enter do not choose', what);
};

// The own groups are offered after a click into the empty box. Of several, Enter chooses none here too.
const offers = async (path, box) => {
  await open(path);
  await run(`{ window.stays = true; const box = document.getElementById('${box}'); box.focus(); box.click(); }`);
  const list = `document.getElementById('${box}-options')`, picker = `${list}.closest('.picker')`;
  const before = await run(`${picker}.querySelectorAll('.picked li').length`);
  const opened = async (when) => {
    await run(`new Promise((done) => { setTimeout(done, 300); })`);
    const now = await run(`({ stays: !!window.stays, open: !${list}.hidden, options: ${list}.children.length, marked: ${list}.querySelectorAll('[aria-selected=true]').length, chosen: ${picker}.querySelectorAll('.picked li').length, says: ${picker}.querySelector('[role=status]').textContent })`);
    if (!now.stays || !now.open || now.options < 2 || now.marked || now.chosen !== before || now.says !== 'Type to find others') problem(`an empty box does not offer the groups ${when}`, `${path}, ${box}: ${JSON.stringify(now)}`);
  };
  await until(`${list}.children.length`);
  await opened('after a click');
  await keys('Enter');
  await opened('after Enter');
};

// presses a button whose answer takes the place of the page, without loading another one. Several clicks come before any answer.
const stay = async (button, clicks = 1) => {
  await run(`new Promise((done, fail) => {
    window.stays = true;
    new MutationObserver((_, all) => { if (!document.querySelector('[aria-busy=true]')) { all.disconnect(); done(0); } }).observe(document.querySelector('main'), { childList: true, subtree: true, attributes: true });
    setTimeout(() => fail(new Error('no answer to ${button}')), 10000);
    const pressed = document.querySelector('button[value="${button}"]');
    for (let i = 0; i < ${clicks}; i++) pressed.click();
  })`);
  if (!await run('!!window.stays')) problem(`${button} loads another page`, here);
};
// Whatever comes instead of the page, the draft stays, the page says what is known, and nothing is sent a second time.
const troubles = async () => {
  await open('/compliance/edit');
  await stay('edit.0');
  await run(`document.getElementById('label.0').value = 'A long question'`);
  const real = 'window.real ??= window.fetch';
  for (const [what, button, answer, says] of [
    ['no network', 'add', `Promise.reject(new TypeError('no network'))`, 'No answer from Packstation'],
    ['a page of a proxy', 'add', `Promise.resolve(new Response('<h1>Sign in to the company</h1>'))`, 'No answer from Packstation'],
    ['a lost answer', 'save', `real('/healthz').then(() => { throw new TypeError('no network'); })`, 'No answer from PackstationIt may be saved alreadyCheck'],
    ['the end of the session', 'save', `real(address, { ...options, credentials: 'omit' })`, 'Not saved, your session has endedWhat you typed stays in this tabSign in'],
  ]) {
    await run(`${real}; window.sent = 0; window.fetch = (address, options) => { sent++; return ${answer}; }; 0`);
    await stay(button);
    await run(`new Promise((done) => { setTimeout(done, 300); })`); // time for a second attempt
    const now = await run(`({ sent, says: document.querySelector('[data-trouble]')?.textContent, draft: document.getElementById('label.0')?.value, inert: !!document.querySelector('main [inert]') })`);
    if (now.sent !== 1 || now.says !== says || now.draft !== 'A long question' || now.inert) problem(`the draft after ${what}`, JSON.stringify(now));
  }
  await look('ada: a draft after the end of the session');
  await run(`window.fetch = real; window.sent = 0; window.fetch = (...what) => { sent++; return real(...what); }; 0`);
  await stay('add', 2);
  if (await run('sent') !== 1) problem('two clicks add two questions', here);
  await stay('add');
  const { x, y, before } = await run(`(() => { const b = document.querySelector('button[value="remove.0"]'); b.scrollIntoView({ block: 'center' }); const { left, top, width, height } = b.getBoundingClientRect(); sent = 0; return { x: left + width / 2, y: top + height / 2, before: document.querySelectorAll('button[value^="remove."]').length }; })()`);
  const click = async (clickCount) => { for (const type of ['mousePressed', 'mouseReleased']) await cmd('Input.dispatchMouseEvent', { type, x, y, button: 'left', clickCount }); };
  await click(1);
  await until(`document.querySelectorAll('button[value^="remove."]').length < ${before}`); // the next question is under the pointer now
  await click(2);
  await run(`new Promise((done) => { setTimeout(done, 300); })`);
  if (await run('sent') !== 1) problem('a double click removes two questions', here);
  await run(`ask(false)`); // after a real click the browser would ask before it leaves the draft
};

// A question opens over the page, and the page stays as it is, also after a mistake, without a network and after an answer that nobody expects.
const questions = async (path, link) => {
  await open(path);
  const at = await run(`(() => { window.stays = true; window.real = window.fetch; window.sent = 0; const a = document.querySelector('${link}'); a.focus(); a.scrollIntoView(); a.click(); return location.href + scrollY; })()`);
  const now = async (when, says, open = true) => {
    const { place, stays, dialogs, text, busy } = await run(`({ place: location.href + scrollY, stays: !!window.stays, dialogs: document.querySelectorAll('dialog:modal').length, text: document.querySelector('dialog [data-trouble]')?.textContent, busy: !!document.querySelector('main [inert], main [aria-busy]') })`);
    if (place !== at || !stays || dialogs !== +open || text !== says || busy) problem(`a question ${when}`, `${path}: ${JSON.stringify({ place, stays, dialogs, text, busy })}`);
  };
  await until(`document.querySelector('dialog:modal')`);
  await now('opens');
  for (const [what, answer, says] of [
    ['no network', `Promise.reject(new TypeError('no network'))`, 'No answer from PackstationIt may be done alreadyCheck'],
    ['a page of a proxy', `Promise.resolve(new Response('<h1>Sign in to the company</h1>'))`, 'No answer from PackstationIt may be done alreadyCheck'],
    ['the end of the session', `real(address, { ...options, credentials: 'omit' })`, 'Not saved, your session has endedWhat you typed stays in this tabSign in'],
  ]) {
    await run(`document.querySelector('[data-trouble]')?.remove(); sent = 0; window.fetch = (address, options) => { sent++; return ${answer}; }; for (let i = 0; i < 2; i++) document.querySelector('dialog form').requestSubmit(); 0`);
    await until(`document.querySelector('[data-trouble]')`);
    await now(`after ${what}`, says);
    if (await run('sent') !== 1) problem(`${what}: sent more than once`, path);
  }
  const escape = async () => { for (const type of ['keyDown', 'keyUp']) await cmd('Input.dispatchKeyEvent', { type, key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 }); };
  await run(`document.querySelector('[data-trouble]').remove(); window.fetch = () => new Promise((_, fail) => { window.stop = () => fail(new TypeError('no network')); }); document.querySelector('dialog form').requestSubmit(); 0`);
  await escape();
  if (!await run(`!!document.querySelector('dialog:modal')`)) problem('Escape closes a question that is on its way', path);
  await run(`stop(); window.fetch = real; 0`);
  await until(`document.querySelector('[data-trouble]')`);
  await escape();
  await until(`!document.querySelector('dialog')`);
  await now('after Escape', undefined, false);
  if (!await run(`document.activeElement.matches('${link}')`)) problem('Escape does not lead back to the link', path);
};

// The answer to a question can be a normal page that says what has happened. It comes in the place of this one, and its address
// is not that of the form.
const told = async (path) => {
  const refused = `document.querySelector('[data-trouble], dialog:modal .notice[role=alert], dialog:modal .error:not(#reset-error)')`;
  await until(`!document.querySelector('dialog:modal') || ${refused}`);
  const now = await run(`({ place: location.pathname + location.search, stays: !!window.stays, trouble: ${refused}?.textContent, busy: !!document.querySelector('main [inert], main [aria-busy]') })`);
  if (now.place !== path || !now.stays || now.trouble || now.busy) problem('a normal page as the answer to a question', `${path}: ${JSON.stringify(now)}`);
};

// --- The way through

await signIn('ada');
for (const path of ['/access/users/usr_robert/groups', '/access/new', '/access/groups?add', '/access/users/new', '/access/accounts/new', '/workers/new']) await send('ada', path); // mistakes
await send('ada', '/workers/new', { scanner: 'custom' });
await save('/access/groups?add', { name: 'night-shift', display_name: 'Night shift' });
await save('/workers/new', { name: 'scan-5' }); // shows the join token
await save('/access/users/new', { username: 'lena', name: 'Lena Local' }); // shows the setup code
const code = await run(`document.getElementById('secret').textContent`);
await save('/access/accounts/new', { name: 'build-server', responsible: 'research' });
await typesOn('/access/new', 'user', 'rob', 'ert', 'Robert Klein');
await typesOn('/access/new', 'group', 'research', '/admins', 'research/admins');
await typesOn('/files/new', 'for', 'fi', 'nance', 'finance');
await typesOn('/files/sub_pendingrelease?release', 'audience', 'rob', 'ert', 'Robert Klein');
await enters('/access/new', 'user', 'example', 3);
await enters('/access/new', 'user', 'robert', 1, true);
await enters('/access/new', 'user', 'tomas', 2); // the username of one and the name of another
await enters('/access/new', 'group', 'nobody-has-seen-it', 1); // "Use exactly ..."
await enters('/files/new', 'for', 'res', 2);
await enters('/files/new', 'for', 'staf', 1, true);
// After the end of the session, the answer to a search is the sign-in page. It must not come into the list.
await open('/access/new');
await run(`{ const real = window.fetch; window.fetch = (address, options) => real(address, { ...options, credentials: 'omit' }); const box = document.getElementById('group'); box.focus(); box.click(); }`);
await until(`document.querySelector('#group-options').parentElement.checkVisibility()`);
const ended = await run(`document.querySelector('#group-options').parentElement.innerText.trim()`);
if (ended !== 'The search did not work') problem('a search after the end of the session', `${here}: ${ended.slice(0, 80)}`);
// The line beside the button names everybody who gets the file, also a full name that was not chosen from the list.
await open('/files/sub_pendingrelease?release');
await run(`{ const box = document.getElementById('audience'); box.value = 'finance'; box.dispatchEvent(new Event('input', { bubbles: true })); }`);
if (!await run(`document.querySelector('.sum').textContent.includes('"finance"')`)) problem('the line beside Release File leaves out a name', here);
// It says for how long, but only if the release can last until that day.
const lasts = await run(`(() => {
  const day = document.getElementById('until'), after = new Date(day.max), says = (value) => { day.value = value; day.dispatchEvent(new Event('input', { bubbles: true })); return document.querySelector('.sum').textContent.match(/, (for|until) [^,]*$/)?.[1] ?? 'nothing'; };
  after.setUTCDate(after.getUTCDate() + 1);
  return [day.value, '', day.max, after.toISOString().slice(0, 10)].map(says).join(' ');
})()`);
if (lasts !== 'for for until nothing') problem('the line beside Release File says a wrong end', `${here}: ${lasts}`);
await enters('/files/sub_pendingrelease?release', 'audience', 'example', 3);
const tab = async () => { for (const type of ['keyDown', 'keyUp']) await cmd('Input.dispatchKeyEvent', { type, key: 'Tab', code: 'Tab', windowsVirtualKeyCode: 9 }); };
// The first Tab leads to a link past the head and the menu.
for (const path of ['/queue', '/access/new']) {
  await open(path);
  await tab();
  if (!await run(`(() => { const a = document.activeElement, { left, top, width, height } = a.getBoundingClientRect(); return a.matches('.skip') && document.elementFromPoint(left + width / 2, top + height / 2) === a; })()`)) problem('the first Tab does not show "Skip to content"', path);
  await keys('Enter');
  await tab();
  if (!await run(`!!document.activeElement.closest('main')`)) problem('"Skip to content" does not lead to the content', path);
}
// The search field is hidden while somebody is chosen. A mistake about them leads to the button that removes them, and then to the field.
await send('ada', '/access/new?user=usr_robert&role=submitter', { user_chosen: '{"id":"usr_nobody","title":"Nobody"}' });
for (const [name, target] of [['what is chosen', 'user-remove'], ['the empty field', 'user']]) {
  await run(`document.querySelector('.notice li a')?.click()`);
  await until(`document.activeElement.id === '${target}' && document.activeElement.checkVisibility()`).catch(() => problem(`the link of a mistake does not lead to ${name}`, here));
  await run(`document.querySelector('.picked button')?.click()`);
  await run(`document.activeElement.blur()`);
}
await open('/access/new');
const right = await run(`(() => { const box = document.querySelector('[name=role][value=releaser]').getBoundingClientRect(); return { x: document.getElementById('role').getBoundingClientRect().right - 20, y: box.top + box.height / 2 }; })()`);
for (const type of ['mousePressed', 'mouseReleased']) await cmd('Input.dispatchMouseEvent', { type, ...right, button: 'left', clickCount: 1 });
if (await run(`document.querySelector('[name=role][value=releaser]').checked`)) problem('a click next to a check box ticks it', here);
await offers('/files/new', 'for');
// A tick can add a line above the box. A second click on the same spot takes the tick back, and does not hit another box.
for (const from of ['', '?from=releaser']) for (const block of ['nearest', 'center']) {
  await open(`/access/roles/new${from}`);
  const spot = await run(`(() => { const box = document.querySelector('[name=can][value="submissions:retry"]'); box.scrollIntoView({ block: '${block}' }); const { x, y, width, height } = box.getBoundingClientRect(); return { x: x + width / 2, y: y + height / 2 }; })()`);
  const state = `(() => { const box = document.querySelector('[name=can][value="submissions:retry"]'); return { ticked: [...document.querySelectorAll('[name=can]:checked')].map((c) => c.value).join(' '), y: box.getBoundingClientRect().top + box.offsetHeight / 2 }; })()`, first = await run(state);
  for (const time of [1, 2]) {
    for (const type of ['mousePressed', 'mouseReleased']) await cmd('Input.dispatchMouseEvent', { type, ...spot, button: 'left', clickCount: 1 });
    const now = await run(state);
    if (Math.abs(now.y - first.y) > 1) problem(`the box moves by ${now.y - first.y} px with click ${time}`, here);
    if ((now.ticked === first.ticked) !== (time === 2)) problem(`click ${time} leads to "${now.ticked}"`, here);
  }
  await run(`ask(false)`);
}
await send('ada', '/access/roles/new'); // mistakes
await walk('ada', '/access/roles/new?from=releaser', '/access/roles/rol_night/edit', '/access/roles/rol_free', '/access/roles/rol_free?delete', '/', '/queue', '/queue/retry', '/queue/all', '/queue/scans', '/workers/cmp_1', '/workers/cmp_1?failed=1', '/workers/cmp_1?remove', '/workers/cmp_4', '/statistics', '/statistics?period=24h', '/statistics?period=30d', '/queue/scans?verdict=UNSUPPORTED&until=2020-01-01', '/queue?by=fin', '/queue?file=nothing', '/access', '/access/groups', '/access/users', '/access/accounts', '/audit', '/policy', '/policy/edit', '/compliance', '/approval', '/workers', '/access/users?q=nobody', '/no-such-page');
// The Back link of a file leads to the list with its search, also when the page has loaded again after a button.
const backTo = async (want, when) => {
  const link = await run(`(({ href, textContent }) => \`\${textContent} \${href.replace(location.origin, '')}\`)(document.querySelector('a.back'))`);
  if (link !== want) problem(`the Back link leads to "${link}" instead of "${want}"`, when);
  const place = await run(`document.querySelector('.nav [aria-current]')?.textContent`);
  if (/^(Shipments|My Parcels) /.test(want) && !want.startsWith(place)) problem(`the head marks "${place}"`, `${want}, ${when}`);
};
await open('/queue/all?by=fin');
await loads(() => run(`document.querySelector('.row-link').click()`));
await backTo('Shipments /queue/all?by=fin', 'from a search');
await loads(() => run(`location.assign(location.pathname + '?again')`));
await backTo('Shipments /queue/all?by=fin', 'after a button');
const itsEvents = await run(`'/audit?submission=' + location.pathname.split('/').pop()`);
await open(itsEvents);
await loads(() => run(`document.querySelector('.only a.btn').click()`));
await backTo('Shipments /queue/all?by=fin', 'after a look at its events');
// Every scan in the list has its place on the page of the file, and the link leads there.
await open('/queue/scans');
const lostScans = await run(`(async () => {
  const lost = [], links = [...document.querySelectorAll('.row-link')];
  for (const a of links) {
    const page = new DOMParser().parseFromString(await (await fetch(a.href, { headers: { Accept: 'text/html' } })).text(), 'text/html'), here = page.querySelectorAll('.path [aria-current=true]');
    if (here.length !== 1 || here[0].id !== a.hash.slice(1) || here[0].closest('details:not([open])')) lost.push(a.pathname + a.hash);
  }
  return links.length ? lost : ['no scans in the list'];
})()`);
for (const scan of lostScans) problem('the link from the list of scans does not lead to the scan', scan);
for (const [path, name] of [['/access/groups?q=fin', 'Groups'], ['/access/users?q=ro', 'Users']]) {
  await open(path);
  await loads(() => run(`document.querySelector('td a.name, td a').click()`));
  await backTo(`${name} ${path}`, 'from a search');
}
// On a page below, it leads to the user, and from there still to the list.
await loads(() => run(`document.querySelector('.page-head a[href$="/groups"]').click()`));
await backTo(await run(`document.querySelector('.part p').firstChild.data.trim() + ' ' + location.pathname.replace('/groups', '')`), 'in Add to Group');
await loads(() => run(`document.querySelector('a.back').click()`));
await backTo('Users /access/users?q=ro', 'after Add to Group');
// It also leads to the same place in the list, with the event that was open.
await cmd('Emulation.setDeviceMetricsOverride', { width: 1280, height: 500, deviceScaleFactor: 1, mobile: false });
const samePlace = async (path, link, before, question) => {
  await open(path);
  const last = (what) => `[...document.querySelectorAll('main ${what}')].at(-1)`;
  if (before) await loads(() => run(`${last(before)}.click()`));
  const top = await run(`(() => { const a = ${last(link)}; a.scrollIntoView({ block: 'center' }); window.old = true; return a.getBoundingClientRect().top; })()`), from = await run('location.pathname + location.search');
  await loads(() => run(`${last(link)}.click()`));
  await loads(() => run(`location.assign(location.pathname + '?again')`)); // as after a button
  if (question) { // its answer replaces what is on the page
    await run(`document.querySelector('${question}').click()`);
    await until(`document.querySelector('dialog:modal')`);
    await run(`document.querySelector('dialog form').requestSubmit()`);
    await until(`!document.querySelector('dialog')`);
  }
  await loads(() => run(`document.querySelector('a.back').click()`));
  const now = await run(`({ top: ${last(link)}?.getBoundingClientRect().top, at: location.pathname + location.search, y: scrollY })`);
  if (now.at !== from || !(Math.abs(now.top - top) < 2)) problem('the Back link does not lead to the same place in the list', `${path}, ${link}: ${top} ${JSON.stringify(now)}`);
};
for (const [path, link, before, question] of [['/audit', '.event a[href^="/files/"]', '.table tr[id]:has(a.fn) .row-link'], ['/audit', 'a.fn'], ['/queue/all', '.row-link'], ['/queue/scans', '.row-link'], ['/access/users', 'td a.row-link', '', '#edit'], ['/access/groups', 'td a.row-link', '', '#rename']]) await samePlace(path, link, before, question);
await cmd('Emulation.setDeviceMetricsOverride', { width: 1280, height: 900, deviceScaleFactor: 1, mobile: false });
// The bar stays, and what a link leads to is not under it. In a low window, the current place in the navigation is in view.
await resize(1280, 700);
await open('/audit');
if (!await run(`new Promise((done) => { const row = document.querySelectorAll('main tr[id]')[2]; location.hash = row.id; setTimeout(() => { const { left, top } = row.getBoundingClientRect(); done(scrollY > 0 && document.querySelector('.topbar').getBoundingClientRect().top === 0 && row.contains(document.elementFromPoint(left + 5, top + 5))); }, 100); })`)) problem('the bar does not stay, or it covers what a link leads to', here);
await resize(1280, 500);
await open('/audit');
if (!await run(`(() => { const { top, bottom } = document.querySelector('.side [aria-current=page]').getBoundingClientRect(); return top >= 0 && bottom <= innerHeight; })()`)) problem('the current place in the navigation is not in view', here);
await resize(1280, 900);
// A click in a navigation marks the new place at once, and Escape takes that back.
await open('/access/users');
await run(`addEventListener('click', (e) => e.preventDefault()); [...document.querySelectorAll('.side a')].find((a) => a.pathname === '/access/groups').click()`);
const marked = () => run(`[...document.querySelectorAll('.side [aria-current=page]')].map((a) => a.pathname).join()`);
if (await marked() !== '/access/groups') problem('a click in the navigation does not mark the new place', here);
await run(`document.body.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))`);
if (await marked() !== '/access/users') problem('Escape does not mark the old place again', here);
// A copy button takes the SHA-256 without the gaps, and says so.
for (const path of ['/files/sub_pendingrelease', '/downloads']) {
  await open(path);
  await run(`{ navigator.clipboard.writeText = async (text) => { window.copied = text; }; const b = document.querySelector('.copy'); b.closest('details')?.setAttribute('open', ''); b.click(); }`);
  if (!await run(`/^[0-9a-f]{64}$/.test(window.copied) && document.querySelector('.copied + [role=status]')?.textContent === 'Copied'`)) problem('a copy button does not copy the SHA-256', path);
}
await open('/audit');
await open(itsEvents);
await loads(() => run(`document.querySelector('.only a.btn').click()`));
await backTo(`Audit ${itsEvents}`, 'from Audit, after an older search in Shipments');
await open('/files/sub_rejected');
await backTo('Shipments /queue', 'from nowhere');
await open('/access/users');
await loads(() => run(`[...document.querySelectorAll('main td a')].find((a) => a.textContent.includes('Robert Klein')).click()`));
const user = await run('location.pathname');
await loads(() => run(`document.querySelector('a[href^="/access/new"]').click()`));
await backTo(`Robert Klein ${user}`, 'in Assign Role, from a user');
await loads(() => run(`document.querySelector('main form').requestSubmit()`));
await backTo(`Robert Klein ${user}`, 'in Assign Role, after a mistake');
await open('/policy/edit');
await stay('scanner.0');
await look('ada: a scanner of the policy');
await stay('add');
await stay('preview'); // the new rule is empty
await look('ada: mistakes in a new rule of the policy');
await stay('remove.0');
await run(`document.querySelector('[name=default][value=deny]').click()`); // rejects the files that wait
await stay('preview');
await stay('save');
await look('ada: a policy that rejects files, with fields', 'dialog');
// Back closes the question, and the draft is still there.
if (!await back(`!document.querySelector('#question') && document.querySelector('[name=default][value=deny]').checked`)) problem('Back from the question loses the draft', await run('location.href'));
await open('/policy/edit');
await stay('yaml');
const write = (from, to) => run(`(() => { const e = document.getElementById('document'); e.value = e.value.replace(${JSON.stringify(from)}, ${JSON.stringify(to)}); })()`);
await write('suspicious: deny', 'suspicious: allow');
await stay('preview');
await look('ada: mistakes in the policy');
await write('suspicious: allow', 'suspicious: review');
const sandbox = 'scanners:\n  sandbox:\n    maxSignatureAge: any\n    maxResultAge: 3d\n    suspicious: review\n    unknown: deny\n'; // no worker has it
await write('scanners:\n', sandbox);
await stay('preview');
await look('ada: a policy with a scanner that no worker has');
await write(sandbox, 'scanners:\n');
await write('default: review', 'default: deny'); // rejects the files that wait
await stay('preview');
await look('ada: preview of a policy');
await stay('save');
await look('ada: a policy that rejects files', 'dialog');
await open('/approval/edit');
await open('/compliance/edit');
for (const button of ['edit.0', 'add', 'save']) await stay(button); // the new question is empty
await look('ada: mistakes in the Parcel Form');
await stay('remove.1');
await look('ada: a change that breaks automation');
await troubles();
await questions('/access/groups', '#add');
// Escape first closes the list of a search box, then empties the box, then closes the question.
await open('/access/accounts');
await run(`document.getElementById('add').click()`);
await until(`document.querySelector('dialog:modal')`);
await run(`document.querySelector('dialog [role=combobox]').focus()`);
await cmd('Input.insertText', { text: 'resea' });
await until(`document.querySelector('dialog [role=option]')`);
for (const [left, text] of [['resea', 'list'], ['', 'text'], [undefined, 'question']]) {
  for (const type of ['keyDown', 'keyUp']) await cmd('Input.dispatchKeyEvent', { type, key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
  await run(`new Promise((done) => { setTimeout(done, 100); })`);
  if (await run(`document.querySelector('dialog [role=combobox]')?.value`) !== left) problem(`Escape does not take the ${text} next`, here);
}
// The list of a search box lies over a question. Its buttons stay where they are, and one click on them does what it says.
for (const [button, then] of [['[type=submit]', `document.querySelector('dialog .error')`], ['[data-close]', `!document.querySelector('dialog')`]]) {
  await open('/access/accounts');
  await run(`document.getElementById('add').click()`);
  await until(`document.querySelector('dialog:modal')`);
  const middle = () => run(`(() => { const { left, top, width, height } = document.querySelector('dialog ${button}').getBoundingClientRect(); return { x: left + width / 2, y: top + height / 2 }; })()`);
  const { x, y } = await middle();
  await run(`document.querySelector('dialog [role=combobox]').focus()`);
  await cmd('Input.insertText', { text: 'leads' }); // one option, so the buttons are free
  await until(`document.querySelector('dialog [role=option]')`);
  if ((await middle()).y !== y) problem('a list moves the buttons of a question', button);
  for (const type of ['mousePressed', 'mouseReleased']) await cmd('Input.dispatchMouseEvent', { type, x, y, button: 'left', clickCount: 1 });
  await run(`new Promise((done) => { setTimeout(done, 500); })`);
  if (!await run(`!!(${then})`)) problem('a click next to an open list is lost', button);
}
// A long list scrolls and stays inside the window, also in a small one.
for (const [width, height] of [[1280, 700], [320, 568]]) {
  await open('/access/accounts');
  await resize(width, height);
  await run(`document.getElementById('add').click()`);
  await until(`document.querySelector('dialog:modal')`);
  await run(`{ const box = document.querySelector('dialog [role=combobox]'); box.focus(); box.scrollIntoView({ block: 'nearest' }); box.click(); }`);
  await until(`document.querySelectorAll('dialog [role=option]').length > 5`);
  const list = await run(`(() => { const list = document.querySelector('dialog [role=listbox]'), { left, top, right, bottom, height } = list.getBoundingClientRect(); list.scrollTop = 1e6; return { left, top, right, bottom, height, scrolls: list.scrollTop > 0, hit: list.contains(document.elementFromPoint((left + right) / 2, bottom - 8)) }; })()`);
  if (list.left < 0 || list.top < 0 || list.right > width || list.bottom > height || list.height < 100 || !list.scrolls || !list.hit) problem('a long list does not fit', `${width}x${height}: ${JSON.stringify(list)}`);
  await tab(); // some browsers stop at everything that scrolls
  if (!await run(`document.activeElement.matches('input, button, textarea, select, a')`)) problem('Tab from an open list loses the focus', `${width}x${height}`);
}
await cmd('Emulation.setDeviceMetricsOverride', { width: 1280, height: 900, deviceScaleFactor: 1, mobile: false });
// Whether to revoke the tokens is only a question while somebody is taken out, and only then it is sent.
await open('/access/accounts');
const account = await run(`[...document.querySelectorAll('main tbody a')].find((a) => a.textContent.trim() === 'build-server').getAttribute('href')`);
await save(`${account}?new`, { name: 'nightly' });
await open(`${account}/edit`);
const pick = async (name) => {
  await run(`document.querySelector('dialog [role=combobox]').focus()`);
  await cmd('Input.insertText', { text: name });
  await until(`[...document.querySelectorAll('dialog [role=option]')].some((o) => o.dataset.title === '${name}')`);
  await run(`[...document.querySelectorAll('dialog [role=option]')].find((o) => o.dataset.title === '${name}').click()`);
};
const drop = (name) => run(`[...document.querySelectorAll('dialog .picked li')].find((li) => li.dataset.title === '${name}').querySelector('button').click()`);
for (const [what, act, right] of [
  ['nothing has changed', () => {}, 'hidden'],
  ['somebody is added', () => pick('finance'), 'hidden'],
  ['somebody else is taken out', () => drop('research'), 'shown'],
  ['it is ticked', () => run(`document.querySelector('dialog [name=revoke]').click()`), 'shown ticked sent'],
  ['the group is back', () => pick('research'), 'hidden'],
  ['the group is taken out again', () => drop('research'), 'shown'],
]) {
  await act();
  const now = await run(`(() => { const form = document.querySelector('dialog form'), box = form.elements.revoke; return [box.getClientRects().length ? 'shown' : 'hidden', box.checked && 'ticked', new FormData(form).has('revoke') && 'sent'].filter(Boolean).join(' '); })()`);
  if (now !== right) problem(`Revoke all tokens is ${now}, not ${right}, when ${what}`, here);
}
await look('ada: somebody is taken out of a service account', 'dialog');
await questions('/workers/cmp_1', '#token');
// Back after a secret on a page with another address, also when that page was loaded again.
await open('/access/users');
await run(`document.getElementById('add').click()`);
await until(`document.querySelector('dialog:modal')`);
await run(`{ const { username, name } = document.querySelector('dialog form').elements; username.value = 'mira'; name.value = 'Mira Local'; document.getElementById('alone')?.click(); document.querySelector('dialog form').requestSubmit(); }`);
await until(`document.querySelector('dialog[data-secret]')`);
await run(`document.querySelector('[data-close]').click()`);
await loads(() => run(`location.reload()`));
await loads(() => run(`history.back()`));
if (await run(`document.querySelector('h1').textContent`) !== 'Users') problem('Back shows the page of the new user', here);
// What is removed far down in a list leaves the focus there.
await open('/access/groups/grp_site');
const removed = await run(`(() => { window.stays = true; const all = [...document.querySelectorAll('td a[data-asks]')], a = all.at(-2); a.scrollIntoView({ block: 'center' }); a.click(); return { goes: a.href, next: all.at(-1).href }; })()`);
await until(`document.querySelector('dialog:modal')`);
await run(`document.querySelector('dialog form').requestSubmit()`);
await until(`!document.querySelector('dialog') && ![...document.querySelectorAll('td a[data-asks]')].some((a) => a.href === '${removed.goes}')`);
if (!await run(`!!window.stays && document.activeElement.href === '${removed.next}'`)) problem('the focus leaves a list after Remove', here);
await open('/access/users/usr_james');
await run(`window.stays = true; document.getElementById('reset').click()`);
await until(`document.querySelector('dialog:modal')`);
await run(`document.querySelector('dialog form').requestSubmit()`);
await until(`document.querySelector('dialog:modal #reset-error')`); // a sign-in is running
await run(`window.real = fetch; window.fetch = async () => new Response(await (await real(location.href)).text()); document.querySelector('dialog form').requestSubmit()`);
await told('/access/users/usr_james');
// A question that is on the page already. Only a user of a directory has one, and there is no directory here. A click by script does
// not focus the button, just as a click in Safari.
await run(`document.querySelector('main').innerHTML = '<form><button class="btn" id="opens" type="submit" data-opens="asks">Reset</button></form><dialog id="asks" aria-label="Reset"><a class="btn" href="/" data-close>Cancel</a></dialog>'; startPage(); document.activeElement.blur(); document.getElementById('opens').click()`);
await until(`document.querySelector('dialog:modal')`);
for (const type of ['keyDown', 'keyUp']) await cmd('Input.dispatchKeyEvent', { type, key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
await until(`!document.querySelector('dialog:modal')`);
if (await run('document.activeElement.id') !== 'opens') problem('Escape does not lead back to the button of a question on the page', here);
await open('/access/roles/admin/edit');
await run(`document.querySelector('.undo input').click()`);
await look('ada: an entry to revoke');
await run(`document.getElementById('save').click()`);
await until(`document.querySelector('dialog:modal')`);
await look('ada: question before a role changes', 'dialog');
await open('/access/roles/rol_night');
await open('/access/roles/rol_night/edit');
await run(`for (const p of ['releases:confirm-all', 'submissions:release-own', 'submissions:release', 'components:manage']) { const box = document.querySelector('[name=can][value="' + p + '"]'); if (box.checked === (p !== 'components:manage')) box.click(); }`);
await run(`document.getElementById('save').click()`);
await until(`document.querySelector('dialog:modal')`);
await look('ada: question before a custom role changes', 'dialog');
if (!await run(`/Permissions removed[^]*Release own uploads/.test(document.querySelector('dialog').innerText)`)) problem('the question does not say that nobody releases own uploads any more', here);
// Back closes the question, and the draft stays. After Save, it leads to the form as it is saved.
const drafted = `document.querySelector('[name=can][value="components:manage"]')?.checked`;
await run(`history.back()`);
await until(`!document.querySelector('dialog')`);
if (!await run(`${drafted} && document.activeElement.id === 'save'`)) problem('Back from the question loses the draft or the focus', here);
await run(`document.getElementById('save').click()`);
await until(`document.querySelector('dialog:modal')`);
await loads(() => run(`document.querySelector('dialog form').requestSubmit()`));
if (!await run(`/changes saved/.test(document.querySelector('main').textContent)`)) problem('Save does not say what it has saved', here);
await loads(() => run(`history.back()`));
if (!await run(`location.pathname.endsWith('/edit') && !location.search && ${drafted} && !document.querySelector('dialog') && !('unsaved' in document.getElementById('draft').dataset)`)) problem('Back after Save does not show the role as it is saved', await run(`location.href`));
if (!await back(`location.pathname === '/access/roles/rol_night' && document.querySelector('main').textContent.includes('Manage workers')`)) problem('Back twice after Save does not show the page of the role as it is saved', await run(`location.href`));
await open('/access');
await run(`document.querySelector('.menu').open = true`);
await look('ada: menu', 'header'); // it covers a part of the page

await signIn('rob');
await walk('rob', '/', '/queue/retry', '/queue/scans', '/access');
await open('/queue');
for (const [name, by] of Object.entries({ 'calibration-tables.csv': 'You Someone else has to release it', 'badge-photos.zip': 'Someone else has to release it, same email address as yours', 'driver-package': 'Someone else has to release it, an email address is missing', 'audit-evidence.zip': 'Someone with the permission Release own uploads has to release it' })) {
  const cell = await run(`[...document.querySelectorAll('main tbody tr')].find((r) => r.textContent.includes('${name}'))?.querySelector('[data-label="Uploaded by"]').innerText.replace(/\\s+/g, ' ')`);
  if (!cell?.includes(by)) problem('Shipments does not say why somebody cannot release a file', `${name}: ${cell}`);
}
await loads(() => run(`[...document.querySelectorAll('.row-link')].find((a) => a.textContent.includes('calibration-tables.csv')).click()`));
await backTo('Shipments /queue', 'on the page of an own file');
await open('/files/sub_more7');
await run(`fetch(document.querySelector('main form').action, { method: 'POST' }).then(() => 0)`); // somebody else is faster
await loads(() => run(`document.querySelector('main form').requestSubmit()`));
await look('rob: a scan that has started already');
await send('rob', '/files/sub_more9'); // scans it again
await send('rob', '/files/sub_more5'); // copies it again
await says('Releasing');
for (const [id, why] of Object.entries({ sub_more0: 'with your email address', sub_more1: 'email address is missing', sub_more2: '', sub_more3: 'permission Release own uploads' })) {
  await open(`/files/${id}`);
  if (!await run(`document.querySelector('main').textContent.includes('${why}')`)) problem(`does not say: ${why}`, here); // why rob cannot release it
  await run(`document.querySelectorAll('main details').forEach((d) => { d.open = true; })`);
  await look(`rob: everything unfolded in ${id}`);
}

await send('rob', '/files/sub_more2?release'); // mistakes
await send('rob', '/files/sub_more1?reject');
await open('/files/sub_more4?release');
await run(`document.getElementById('audience').click()`); // the focus alone does not open the list
await until(`document.querySelector('#audience-options li')`);
if (!await run(`'uploader' in document.querySelector('#audience-options li').dataset`)) problem('does not offer the uploader first', here);
await send('rob', '/files/sub_more4?release', { audience: 'james.okafor', reason: 'Checked' });
await says('Releasing');
await loads(() => run(`history.back()`)); // the page of the form comes from the server again
if (await run(`!!document.querySelector('[name=reason]')`)) problem('Back shows a release form that was sent', here);
await send('rob', '/files/sub_more1?reject', { reason: 'Wrong version' });
await says('Rejected');

await signIn('uma');
await open('/files/new');
await run(`new Promise((done) => {
  new MutationObserver(() => done(0)).observe(document.getElementById('upload'), { childList: true });
  document.querySelector('main form').requestSubmit(); // the script puts the answer into this page
})`);
if (!await run(`document.querySelectorAll('main .notice li').length`)) problem('does not name the mistakes', here);
await look('uma: mistakes in /files/new');
// A list from the memory of the browser is only shown if nothing was sent since. What was typed always stays.
const fromList = async () => {
  await open('/files');
  await run(`window.stays = true`);
  await open('/files/new');
};
await fromList();
await stays('Back loads a list again, although nothing has changed', `location.pathname === '/files' && window.stays`, fromList);
await open('/files/new');
await run(`{ const box = document.getElementById('for'); box.focus(); box.value = 'nobody at all'; box.dispatchEvent(new Event('input', { bubbles: true })); }`);
await until(`document.querySelector('.find .note-line').textContent === 'Nothing found'`);
const typed = async () => {
  await open('/files/new');
  await run(`{
    const box = document.getElementById('for'), file = document.querySelector('main form [type=file]'), files = new DataTransfer();
    files.items.add(new File(['once'], 'once.txt'));
    file.files = files.files;
    file.dispatchEvent(new Event('change', { bubbles: true }));
    document.querySelector('main form select').selectedIndex = 1;
    box.focus();
    box.value = 'rob e';
    box.dispatchEvent(new Event('input', { bubbles: true }));
  }`);
  await until(`document.querySelector('#for-options li')`);
  await run(`document.querySelector('#for-options li').click(); { const box = document.getElementById('for'); box.value = 'robert'; box.dispatchEvent(new Event('input', { bubbles: true })); }`);
  await until(`document.querySelector('#for-options li')`);
};
const kept = `(() => { const form = document.querySelector('main form'); return form.elements.for.value === 'robert' && form.querySelectorAll('.picked li').length === 2 && form.querySelector('[type=file]').files[0]?.name === 'once.txt' && form.querySelector('select').selectedIndex === 1; })()`;
await typed();
await open('/files?q=twice.txt'); // empty: a list with files that are being scanned loads itself again
// Two clicks in a row send a file once, also after an attempt that has failed.
await open('/files/new');
await run(`{
  const send = fetch, form = document.querySelector('main form'), box = form.querySelector('[type=file]'), files = new DataTransfer();
  window.sent = 0;
  window.fetch = (...what) => (sent++ ? send(...what) : Promise.reject(new TypeError('no network')));
  files.items.add(new File(['twice'], 'twice.txt'));
  box.files = files.files;
  box.dispatchEvent(new Event('change'));
  form.querySelectorAll('select').forEach((s) => { s.selectedIndex = 1; });
}`);
const twice = `for (let i = 0; i < 2; i++) document.querySelector('main form').requestSubmit();`;
const tried = await run(`new Promise((done) => {
  new MutationObserver(() => done(sent)).observe(document.getElementById('silent'), { attributes: true });
  ${twice}
})`);
if (tried !== 1) problem(`two clicks send ${tried} requests`, here);
await loads(() => run(twice)); // opens the page of the file
const uploads = await run(`fetch('/files?q=twice.txt').then((a) => a.text()).then((t) => t.split('<bdi>twice.txt</bdi>').length - 1)`);
if (uploads !== 1) problem(`two clicks upload a file ${uploads} times`, '/files/new');
if (!await back(`location.pathname === '/files' && document.querySelector('main .row-link')?.textContent.includes('twice.txt')`)) problem('Back after an upload does not show the new file', await run(`location.href`));
await stays('Back loses what was typed', `location.pathname === '/files/new' && ${kept}`, async () => {
  await typed();
  await open('/files');
  await run(`count(1); 0`); // as if a form was sent
});
// After Sign out, Back shows no page of this person and no name that a search has found.
await typed();
await open('/files');
await loads(() => run(`document.querySelector('form[action="/sign-out"] button').click()`));
for (const page of ['/files', '/files/new']) {
  await back(`location.pathname.startsWith('/sign-in') && document.readyState === 'complete' && location.search.endsWith(encodeURIComponent('${page}'))`);
  const now = await run(`({ place: location.pathname + location.search, name: /Rob Example|Uma Example/.test(document.documentElement.outerHTML) })`);
  if (!now.place.startsWith('/sign-in') || now.name) problem('Back shows a page after Sign out', `${page}: ${JSON.stringify(now)}`);
}
await signIn('uma');
// Whoever received a file that was not clean reads that before the download.
for (const [name, warning] of Object.entries({ 'field-notes.docm': 'Suspicious', 'field-photos': 'Not fully scanned', 'measurements-january.csv': '' })) {
  await open('/downloads');
  const row = await run(`(() => { const r = [...document.querySelectorAll('main tbody tr')].find((r) => r.textContent.includes('${name}')); return { says: r?.querySelector('.state')?.textContent ?? '', page: r?.querySelector('.row-link').getAttribute('href') }; })()`);
  await open(row.page);
  const facts = await run(`document.querySelector('main .request .facts .state')?.textContent ?? ''`);
  if (row.says !== warning || warning && facts !== warning) problem(`the scan of a received file: "${row.says}" in the list, "${facts}" on its page`, name);
}
await walk('uma', '/', '/queue/retry', '/queue/all', '/parcels', '/downloads', '/files', '/files/new', '/files/sub_receiving/upload');

await cmd('Network.clearBrowserCookies');
await walk('signed out', '/sign-in/local', '/setup', '/setup/done');
await open('/sign-in/local');
const signInLocal = (fields) => run(`{
  const form = document.querySelector('main form');
  for (const [name, value] of Object.entries(${JSON.stringify(fields)})) form.elements[name].value = value;
  form.requestSubmit();
}`);
await signInLocal({ username: 'lena', password: 'wrong' });
if (!await run(`document.activeElement.id === 'code'`)) problem('does not ask for the code', here);
await look('signed out: code after the password');
await loads(() => signInLocal({ code: '123456' }));
if (!await run(`location.search.startsWith('?return_to=')`)) problem('a reload sends the password again', here);
await look('signed out: answer to /sign-in/local');
await send('signed out', '/setup', { setup_code: 'wrong' });
await send('signed out', '/setup', { setup_code: code }); // asks for the password and the app

await signIn('uma');
await cmd('Emulation.setDeviceMetricsOverride', { width: 1280, height: 500, deviceScaleFactor: 1, mobile: false });
await samePlace('/files', '.row-link');
await cmd('Emulation.setDeviceMetricsOverride', { width: 1280, height: 900, deviceScaleFactor: 1, mobile: false });
execSync(RESTORE);
restoring = true;
await open('/files');
if (await run(`!!document.querySelector('.topbar')`)) problem('works in restore mode', here);
await look('uma: restore mode');
await loads(() => run(`document.querySelector('form[action="/sign-out"] button').click()`));
await open('/files');
if (!await run(`location.pathname.startsWith('/sign-in')`)) problem('still signed in after signing out in restore mode', here);
await signIn('ada');
for (const path of ['/access', '/files', '/files/new', '/files/sub_pendingrelease', '/restore']) {
  await open(path);
  await look(`ada: restore mode, ${path}`);
}
await send('ada', '/restore?from=/workers');
if (await run(`location.pathname !== '/workers' || !!document.querySelector('.restoring')`)) problem('restore mode does not end', here);
// Confirm Release asks first. Until somebody answers, the release stays paused.
await open('/files/sub_released');
await run(`document.getElementById('confirm').click()`);
await until(`document.querySelector('dialog:modal [data-close]') === document.activeElement`);
await look('ada: confirm a paused release?');
await open('/files/sub_released');
await says('Paused after a restore');
await open('/queue/paused');
await run(`window.stays = true; document.getElementById('all').click()`);
await until(`document.querySelector('dialog:modal')`);
await run(`document.getElementById('why').value = 'Checked'; document.querySelector('dialog form').requestSubmit()`);
await told('/queue/paused');
if (!await run(`document.activeElement.matches('.notice') && /^\\d+ confirmed/.test(document.activeElement.textContent.trim())`)) problem('does not say what was confirmed', here);
await look('ada: all releases confirmed');

// A security officer is a releaser who can also change the policy and both forms, and nothing else in Administration.
await open('/access/users');
await loads(() => run(`[...document.querySelectorAll('main td a')].find((a) => a.textContent.includes('Uma Example')).click()`));
await loads(() => run(`document.querySelector('a[href^="/access/new"]').click()`));
await run(`document.querySelector('[name=role][value=security_officer]').click()`);
await loads(() => run(`document.querySelector('main form').requestSubmit()`));
await signIn('uma');
await open('/policy');
const officers = await run(`[...document.querySelectorAll('nav.side a')].map((a) => a.textContent.trim()).join(', ')`);
if (officers !== 'Policy, Parcel Form, Approval Form') problem('Administration of a security officer', officers);
await open('/queue');
if (!await run(`!!document.querySelector('.row-link')`)) problem('a security officer sees no shipments', here);
// Whether a group of one's own counts depends on the policy. The note is always there, and only the styles hide it.
await open('/files/sub_moreown?release');
const notes = await run(`(() => {
  const note = document.querySelector('.picked .not-by-group'), seen = () => note?.checkVisibility(), first = seen();
  note?.closest('.picker').toggleAttribute('data-not-by-group');
  return [first, seen()].join(' ');
})()`);
if (notes !== 'true false') problem('the note about a group of your own does not follow the policy', `${here}: ${notes}`);
for (const path of ['/policy', '/policy/edit', '/compliance/edit', '/approval/edit', '/access', '/workers']) {
  await open(path);
  await look(`uma as security officer: ${path}`);
}

// The list of the changes arrives while a button is held down. It waits then: Save would count a line as read that nobody could
// read, and a longer list pushes the button away. change ends with a change event, how is mouse or space.
const held = async (button, how, change) => {
  const [x, y] = await run(`(() => {
    const b = document.querySelector('button[value="${button}"]'), real = window.fetch;
    b.scrollIntoView({ block: 'center' });
    b.focus();
    window.fetch = async (address, options) => {
      const answer = await real(address, options);
      if (new URLSearchParams(options?.body).get('do') === 'changes') { window.fetch = real; setTimeout(() => { window.came = true; }, 100); }
      return answer;
    };
    window.came = false;
    const { left, top, width, height } = b.getBoundingClientRect();
    return [left + width / 2, top + height / 2];
  })()`);
  const press = (down) => how === 'mouse' ? cmd('Input.dispatchMouseEvent', { type: down ? 'mousePressed' : 'mouseReleased', x, y, button: 'left', clickCount: 1 })
    : cmd('Input.dispatchKeyEvent', { type: down ? 'keyDown' : 'keyUp', key: ' ', code: 'Space', windowsVirtualKeyCode: 32, ...(down && { text: ' ' }) });
  const list = `document.querySelector('[data-changes]').innerHTML`, before = await run(list);
  await press(true);
  await run(`{ ${change} } 0`);
  await until('window.came');
  if (await run(list) !== before) problem('the list of the changes moves while a button is held down', `${here}: ${button}, ${how}`);
  await press(false);
  await new Promise((done) => setTimeout(done, 500)); // a wrong Save opens another page
};

// The last Save stores a new version, also behind a question. The officer does it, at the end, because it changes what the pages above show.
for (const path of ['/policy', '/compliance', '/approval']) {
  await open(`${path}/edit`);
  if (path === '/policy') {
    await held('preview', 'mouse', `document.querySelector('[name=default][value=deny]').click();`);
    await until(`!!document.querySelector('button[value=save]')`);
  } else {
    for (const how of ['mouse', 'space']) {
      await stay('add');
      await held('save', how, `
        const label = [...document.querySelectorAll('[name^="label."]')].at(-1), choices = document.getElementsByName(label.name.replace('label', 'choices'))[0];
        label.value = 'Held with ${how}'; choices.value = 'Yes';
        choices.dispatchEvent(new Event('change', { bubbles: true }));`);
      await until(`location.pathname !== '${path}/edit' || document.activeElement.matches('[data-changes] .notice') && document.activeElement.textContent.includes('Not saved yet')`)
        .catch(() => problem('Save does not come back when the list of the changes arrives while it is held down', `${path}, ${how}`));
      if (await run('location.pathname') !== `${path}/edit`) { problem('Save counts what nobody could read', `${path}, ${how}`); await open(`${path}/edit`); }
    }
    await stay('add');
    await run(`{
      const label = [...document.querySelectorAll('[name^="label."]')].at(-1), choices = document.getElementsByName(label.name.replace('label', 'choices'))[0];
      label.value = 'Checked to the end'; choices.value = 'Yes';
      document.activeElement.blur();
      if (${path === '/approval'}) choices.dispatchEvent(new Event('change', { bubbles: true }));
    }`);
    // A new required question stops automation. The list says so after a change, and otherwise Save comes back with it once.
    if (path === '/approval') await until(`document.querySelector('[data-changes]').textContent.includes('checked_to_the_end') && document.querySelector('[data-preview]').textContent.includes('Checked to the end')`);
    else {
      await stay('save');
      if (!await run(`document.activeElement.matches('[data-changes] .notice') && document.activeElement.textContent.includes('Not saved yet')`)) problem('Save does not say first what automation has to follow', here);
      await look(`uma: not saved yet, ${path}`);
    }
  }
  const next = await run(`document.querySelector('button[value=save]').textContent.replace('Save as ', '')`);
  if (path === '/policy') {
    await stay('save');
    if (!await run(`!!document.querySelector('dialog .affected a')`)) problem('Save does not name the files that it rejects', here);
    await new Promise((done) => setTimeout(done, 600)); // a click right after the question came does not count
  }
  await loads(() => run(`document.querySelector('${path === '/policy' ? 'dialog button[value=sure]' : 'button[value=save]'}').click()`));
  await open(path === '/policy' ? '/policy?as=yaml' : path);
  if (!await run(`(({ textContent }) => textContent.includes('${next}') && textContent.includes('${path === '/policy' ? 'default: deny' : 'Checked to the end'}'))(document.querySelector('main'))`)) problem('Save does not store a new version', `${path}: ${next}`);
}

for (const [what, where] of [...problems].sort()) console.log(`${what}\n  ${where.length} times, for example ${where[0]}\n`);
console.log(`${pages} pages, ${pages * LOOKS.length} looks, ${problems.size} problems`);
if (pages < AT_LEAST) console.log(`Expected at least ${AT_LEAST} pages`);
process.exit(problems.size || pages < AT_LEAST ? 1 : 0);
