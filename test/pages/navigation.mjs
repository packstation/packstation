// How people find their way: the Back links, the navigation at the side, the bar at the top and "Skip to content".
import { back, click, clickAt, cmd, exists, follow, followText, forgetSignIn, keys, loads, middleOf, must, normalSize, open, openAgain, problem, resize, run, setSize, sleep, submit, tab, until } from './browser.mjs';
import { markPage, openQuestion, questionIsGone, signIn } from './steps.mjs';

const pathname = () => run(() => location.pathname);

// --- The Back link

// want is the text and the address of the link, such as "Users /access/users?q=ro".
export const backLeadsTo = async (want, when) => {
  const link = await run(() => {
    const { href, textContent } = document.querySelector('a.back');
    return `${textContent} ${href.replace(location.origin, '')}`;
  });
  if (link !== want) problem(`the Back link leads to "${link}" instead of "${want}"`, when);
  const marked = await run(() => document.querySelector('.nav [aria-current]')?.textContent);
  if (/^(Shipments|My Parcels) /.test(want) && !want.startsWith(marked)) problem(`the head marks "${marked}"`, `${want}, ${when}`);
};

// The Back link of a file leads to the list with its search, also when the page has loaded again after a button.
export const backFromAFile = async () => {
  await open('/queue/all?by=fin');
  await follow('.row-link');
  await backLeadsTo('Shipments /queue/all?by=fin', 'from a search');
  await openAgain();
  await backLeadsTo('Shipments /queue/all?by=fin', 'after a button');
  const events = `/audit?submission=${(await pathname()).split('/').pop()}`;
  await open(events);
  await follow('.only a.btn');
  await backLeadsTo('Shipments /queue/all?by=fin', 'after a look at its events');
  return events; // of this file, for backFromAuditAndFromNowhere
};
export const backFromAuditAndFromNowhere = async (events) => {
  await open('/audit');
  await open(events);
  await follow('.only a.btn');
  await backLeadsTo(`Audit ${events}`, 'from Audit, after an older search in Shipments');
  await open('/files/sub_rejected');
  await backLeadsTo('Shipments /queue', 'from nowhere');
};
export const backFromGroupsAndUsers = async () => {
  for (const [path, name] of [['/access/groups?q=fin', 'Groups'], ['/access/users?q=ro', 'Users']]) {
    await open(path);
    await follow('td a.name, td a');
    await backLeadsTo(`${name} ${path}`, 'from a search');
  }
  // On a page below, it leads to the user, and from there still to the list.
  await follow('.page-head a[href$="/groups"]');
  const user = await run(() => `${document.querySelector('.part p').firstChild.data.trim()} ${location.pathname.replace('/groups', '')}`);
  await backLeadsTo(user, 'in Add to Group');
  await follow('a.back');
  await backLeadsTo('Users /access/users?q=ro', 'after Add to Group');
};
export const backFromAssignRole = async () => {
  await open('/access/users');
  await followText('main td a', 'Robert Klein');
  const robert = `Robert Klein ${await pathname()}`;
  await follow('a[href^="/access/new"]');
  await backLeadsTo(robert, 'in Assign Role, from a user');
  await loads(() => submit('main form'));
  await backLeadsTo(robert, 'in Assign Role, after a mistake');
};

// The Back link also leads to the same place in the list. The last link of each list is used. opens is a selector: what is opened in
// the list first. searches is a filename to search for first, which changes the list in its place. question is the button of a question whose answer replaces what is on the page.
export const backToTheSamePlace = async (...lists) => {
  await setSize(1280, 500);
  for (const { path, link, opens, searches, question } of lists) {
    await open(path);
    if (opens) {
      await run((opens) => [...document.querySelectorAll(`main ${opens}`)].at(-1).click(), opens);
      await until((link) => document.querySelector(`main ${link}`), link);
    }
    if (searches) {
      await markPage();
      await run((searches) => { document.getElementById('file').value = searches; }, searches);
      await submit('.filters');
      await until((searches) => window.stays && new URLSearchParams(location.search).get('file') === searches, searches);
    }
    const top = await run((link) => {
      const a = [...document.querySelectorAll(`main ${link}`)].at(-1);
      a.scrollIntoView({ block: 'center' });
      return a.getBoundingClientRect().top;
    }, link);
    const from = await run(() => location.pathname + location.search);
    await loads(() => run((link) => [...document.querySelectorAll(`main ${link}`)].at(-1).click(), link));
    await openAgain();
    if (question) {
      await openQuestion(question);
      await submit('dialog form');
      await questionIsGone();
    }
    await follow('a.back');
    const now = await run((link) => ({ top: [...document.querySelectorAll(`main ${link}`)].at(-1)?.getBoundingClientRect().top, at: location.pathname + location.search, y: scrollY }), link);
    if (now.at !== from || !(Math.abs(now.top - top) < 2)) problem('the Back link does not lead to the same place in the list', `${path}, ${link}: ${top} ${JSON.stringify(now)}`);
  }
  await normalSize();
};

// --- Other links

// Every scan in the list has its place on the page of the file, and the link leads there.
export const scansLeadToTheirPlace = async () => {
  await open('/queue/scans');
  const lost = await run(async () => {
    const lost = [], links = [...document.querySelectorAll('.row-link')];
    for (const a of links) {
      const answer = await fetch(a.href, { headers: { Accept: 'text/html' } });
      const marked = new DOMParser().parseFromString(await answer.text(), 'text/html').querySelectorAll('.path [aria-current=true]');
      if (marked.length !== 1 || marked[0].id !== a.hash.slice(1) || marked[0].closest('details:not([open])')) lost.push(a.pathname + a.hash);
    }
    return links.length ? lost : ['no scans in the list'];
  });
  for (const scan of lost) problem('the link from the list of scans does not lead to the scan', scan);
};

// The first Tab leads to a link past the head and the menu.
export const firstTabSkipsToTheContent = async () => {
  for (const path of ['/queue', '/access/new']) {
    await open(path);
    await tab();
    must(await run(() => {
      const a = document.activeElement, { left, top, width, height } = a.getBoundingClientRect();
      return a.matches('.skip') && document.elementFromPoint(left + width / 2, top + height / 2) === a;
    }), 'the first Tab does not show "Skip to content"');
    await keys('Enter');
    await tab();
    must(await run(() => !!document.activeElement.closest('main')), '"Skip to content" does not lead to the content');
  }
};

// The search field is hidden while somebody is chosen. A mistake about them leads to the button that removes them, and then to the
// field. The page with the mistake has to be open.
export const mistakeLeadsToItsField = async () => {
  for (const [name, target] of [['what is chosen', 'user-remove'], ['the empty field', 'user']]) {
    await run(() => document.querySelector('.notice li a')?.click());
    await until((target) => document.activeElement.id === target && document.activeElement.checkVisibility(), target)
      .catch(() => problem(`the link of a mistake does not lead to ${name}`));
    await run(() => document.querySelector('.picked button')?.click());
    await run(() => document.activeElement.blur());
  }
};

// --- The bar and the navigation at the side

// The bar stays, and what a link leads to is not under it. In a low window, the current place in the navigation is in view.
export const barAndNavigationStayInView = async () => {
  await resize(1280, 700);
  await open('/audit');
  must(await run(() => new Promise((done) => {
    const row = document.querySelectorAll('main tr[id]')[2];
    location.hash = row.id;
    setTimeout(() => {
      const { left, top } = row.getBoundingClientRect();
      done(scrollY > 0 && document.querySelector('.topbar').getBoundingClientRect().top === 0 && row.contains(document.elementFromPoint(left + 5, top + 5)));
    }, 100);
  })), 'the bar does not stay, or it covers what a link leads to');

  await resize(1280, 500);
  await open('/audit');
  must(await run(() => {
    const { top, bottom } = document.querySelector('.side [aria-current=page]').getBoundingClientRect();
    return top >= 0 && bottom <= innerHeight;
  }), 'the current place in the navigation is not in view');
  await resize(1280, 900);
};

// --- Lists that change in their place

// The first answer that the page asks for is held back for longer than the others, so that it comes last if nothing stops it.
const openWithSlowAnswers = async (path) => {
  await open(path);
  await markPage();
  await run(() => {
    const real = fetch;
    window.requests = 0;
    window.fetch = async (to, options) => {
      if (options?.headers?.['X-Packstation-Background']) return real(to, options);
      const wait = window.requests++ ? 100 : 400;
      const answer = await real(to, options);
      await new Promise((done) => { setTimeout(done, wait); });
      return answer;
    };
    window.enter = (path) => document.querySelector(`:is(.nav, .side) a[href="${path}"]`).click();
    window.openTab = (path) => document.querySelector(`.tabs a[href^="${path}"]`).click();
    window.escape = () => document.body.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    window.choose = (id, index, key) => {
      const select = document.getElementById(id);
      select.focus();
      if (key) select.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true }));
      select.selectedIndex = index;
      select.dispatchEvent(new Event('change', { bubbles: true }));
    };
  });
};
// In Shipments, a tab, a search, a filter or the next files change the list without loading the page.
const openShipments = () => openWithSlowAnswers('/queue');
// isNow compares what the page shows with want, after every answer has come.
const isNow = async (want, when) => {
  await sleep(1200);
  const now = await run(() => ({
    path: location.pathname,
    search: [...new URLSearchParams(location.search)].filter(([name, value]) => value && name !== 'since').map((pair) => pair.join('=')).join('&'),
    stays: !!window.stays,
    tab: new URL(document.querySelector('.tabs [aria-current]').href).pathname,
    focus: document.activeElement.id,
    requests: window.requests,
    says: document.querySelector('body > [role=status]')?.textContent,
  }));
  for (const [name, value] of Object.entries(want)) {
    if (value instanceof RegExp ? !value.test(now[name]) : now[name] !== value) problem(`the list does not change in its place: ${when}`, `${name} is not ${value}: ${JSON.stringify(now)}`);
  }
};
export const listsChangeInTheirPlace = async () => {
  await openShipments();
  await run(() => {
    const file = document.getElementById('file');
    file.focus();
    file.value = 'pla';
    file.form.requestSubmit();
    file.value = 'plate';
  });
  await isNow({ path: '/queue', search: 'file=pla', stays: true, focus: 'file', says: /^\d+ files?|^No file/ }, 'a search');
  must(await run(() => document.getElementById('file').value) === 'plate', 'a search loses what was typed after it');

  // A check box applies at once, and only its own tab has it.
  const tick = () => run(() => { const box = document.getElementById('releasable'); box.focus(); box.click(); });
  await openShipments();
  await tick();
  await isNow({ path: '/queue', search: 'releasable=true', stays: true, focus: 'releasable', requests: 1 }, 'only files that somebody can release');
  await tick();
  await isNow({ search: '', stays: true, focus: 'releasable', requests: 2 }, 'all files again');

  await openShipments();
  await run(() => { window.openTab('/queue/retry'); window.openTab('/queue/all'); window.openTab('/queue/all'); });
  await isNow({ path: '/queue/all', tab: '/queue/all', stays: true, requests: 2 }, 'three quick clicks on tabs');

  await openShipments();
  await run(() => { window.openTab('/queue/retry'); window.openTab('/queue/all'); window.escape(); });
  await isNow({ path: '/queue', tab: '/queue', stays: true }, 'Escape');

  await openShipments();
  await run(() => window.openTab('/queue/scans'));
  await isNow({ path: '/queue/scans', tab: '/queue/scans', stays: true, says: /^\d+ scans?/ }, 'the tab Scans');
  await run(() => window.choose('verdict', 1));
  await isNow({ path: '/queue/scans', search: 'verdict=CLEAN', stays: true, focus: 'verdict' }, 'a result in Scans');
  await run(() => [...document.querySelectorAll('.filters a')].find((a) => a.textContent === 'Clear').click());
  await isNow({ path: '/queue/scans', search: '', stays: true, focus: 'verdict' }, 'Clear in Scans');
};
// With the arrow keys, somebody passes other states on the way to one.
export const stateAppliesAtOnce = async () => {
  const state = (index) => run((index) => document.getElementById('state').options[index].value, index);

  await openShipments();
  await run(() => window.openTab('/queue/all'));
  await isNow({ path: '/queue/all', stays: true }, 'the tab All');
  await run(() => window.choose('state', 1));
  await isNow({ search: `state=${await state(1)}`, stays: true, focus: 'state' }, 'a state');

  await run(() => window.choose('state', 2, 'ArrowDown'));
  await sleep(450); // its request is on its way
  await run(() => window.choose('state', 3, 'ArrowDown'));
  await isNow({ search: `state=${await state(3)}`, stays: true, focus: 'state' }, 'two states with the arrow keys');

  const before = await run(() => window.requests);
  await run(() => { window.choose('state', 1, 'ArrowDown'); window.escape(); });
  await isNow({ search: `state=${await state(3)}`, stays: true, requests: before }, 'Escape after a state');
  await run(() => window.choose('state', 2, 'ArrowUp'));
  await sleep(100);
  await run(() => window.choose('state', 1, 'ArrowUp'));
  await isNow({ search: `state=${await state(1)}`, stays: true, requests: before + 1 }, 'a state that is only passed');
};
// An answer that is not the same page with another list: the browser loads the address.
const otherAnswers = [
  ['another version of the script', (html) => new Response(html.replace('/app.js', '/new.js'))],
  ['an error', () => new Response('<main><div class="blank"><h1>Error</h1></div></main>', { status: 500 })],
  ['no answer', () => { throw new TypeError('no network'); }],
];
const changeAnswers = (change) => {
  const real = fetch;
  window.fetch = async (...request) => change(await (await real(...request)).text());
};
export const otherAnswersLoadThePage = async () => {
  for (const [what, change] of otherAnswers) {
    await openShipments();
    await loads(() => run(`{ (${changeAnswers})(${change}); window.openTab('/queue/all'); }`));
    await isNow({ path: '/queue/all', stays: false }, what);
  }
};
// An event in Audit opens and closes without a new page. Its row stays where it is, and so does everything else.
export const eventsOpenInTheirPlace = async () => {
  const press = async (index) => {
    const before = await run((index) => {
      const row = document.querySelectorAll('.rows tr[id]')[index], link = row.querySelector('.row-link'), { top, left } = link.getBoundingClientRect();
      link.focus({ preventScroll: true });
      return { top, x: left + 20, y: top + 5, open: link.ariaExpanded, entries: history.length };
    }, index);
    await clickAt(before);
    await until((index, open) => document.querySelectorAll('.rows tr[id]')[index].querySelector('.row-link').ariaExpanded !== open, index, before.open)
      .catch(() => problem('an event does not open or close', `event ${index}`));
    await sleep(600); // longer than a double click
    const now = await run((index) => {
      const row = document.querySelectorAll('.rows tr[id]')[index], link = row.querySelector('.row-link'), named = new URLSearchParams(location.search).get('event');
      return {
        top: link.getBoundingClientRect().top, entries: history.length, stays: !!window.stays, typed: document.getElementById('file').value, focus: document.activeElement === link,
        open: link.ariaExpanded === 'true' && row.nextElementSibling.matches('.event') && named === row.id,
        closed: link.ariaExpanded === 'false' && !row.nextElementSibling?.matches('.event') && named !== row.id,
      };
    }, index);
    if (Math.abs(now.top - before.top) > 1 || now.entries !== before.entries || !now.stays || !now.focus || now.typed !== 'typed' || !(before.open === 'true' ? now.closed : now.open)) problem('an event does not open or close in its place', `event ${index}: ${JSON.stringify([before, now])}`);
  };
  await normalSize();
  await open('/audit');
  await markPage();
  const last = await run(() => { document.getElementById('file').value = 'typed'; return document.querySelectorAll('.rows tr[id]').length - 1; });
  await press(0);
  await press(2); // the first one is above it, near the start of the page
  await press(0);
  await press(2);
  await run(() => scrollTo(0, document.body.scrollHeight));
  await press(last);
  await run(() => scrollTo(0, document.body.scrollHeight));
  await press(last); // the page gets shorter
  await press(last);
  // The address opens the same event, and two quick clicks open it once.
  const event = await run(() => location.pathname + location.search + location.hash);
  await open('/queue'); // the browser does not load the address that it shows already
  await open(event);
  must(await run(() => document.querySelector('.opened').id === location.hash.slice(1) && document.querySelectorAll('.event').length === 1), 'the address of an event does not open it');
  await open('/audit');
  const first = await middleOf('.row-link');
  await clickAt(first);
  await until(() => document.querySelector('.opened + .event'));
  await clickAt(first, 2);
  await sleep(300);
  must(await exists('.opened + .event'), 'a double click on an event does not leave it open');
};
// Back loads the page before, and leads to the same place in it.
export const backAfterAChangeInItsPlace = async () => {
  await setSize(1280, 300);
  for (const [from, link, to] of [['/queue/all', '.tabs a[href^="/queue/retry"]', '/queue/retry'], ['/access/users', '.side a[href="/access/groups"]', '/access/groups']]) {
    await open(from);
    const place = await run(() => { scrollTo(0, 200); return scrollY; });
    await markPage();
    await click(link);
    await until((to) => window.stays && location.pathname === to, to);
    await loads(() => run(() => { setTimeout(() => history.back()); }));
    await sleep(200);
    const now = await run(() => ({ path: location.pathname, marked: new URL(document.querySelector('.tabs [aria-current], .side [aria-current]').href).pathname, y: scrollY }));
    if (!place || now.path !== from || now.marked !== from || now.y !== place) problem('Back does not lead to the same place on the page before', `${place} ${JSON.stringify(now)}`);
  }
  await normalSize();
};

// --- The menus change the page in its place

// shown is the whole page as a text, without what differs between two loads of it: times, the space on the disk, and what the scripts add for screen readers.
const shown = () => run(() => {
  const copy = document.documentElement.cloneNode(true);
  copy.querySelectorAll('script, .meter, body > [role=status]').forEach((e) => e.remove());
  copy.querySelectorAll('h1').forEach((e) => e.removeAttribute('tabindex'));
  copy.querySelectorAll('[class=""]').forEach((e) => e.removeAttribute('class'));
  return copy.innerHTML.replace(/\d\d:\d\d(:\d\d)?|\d+ (days?|hours?|minutes?|seconds?|d|h|min|s)\b/g, 'time').replace(/[\d.]+ [KMGT]?B of [\d.]+ [KMGT]?B/g, 'space').replace(/\s+/g, ' ');
});
// Every entry of the menus leads to the same page as a load of its address, from every other entry. Nothing of the pages before is left.
export const menusLeadToTheSamePages = async () => {
  await normalSize();
  // Counts what listens on the document and the window.
  const { identifier } = await cmd('Page.addScriptToEvaluateOnNewDocument', { source: `{
    const add = EventTarget.prototype.addEventListener;
    window.listeners = 0;
    EventTarget.prototype.addEventListener = function (type, listener, options) {
      if ([window, document, visualViewport].includes(this ?? window) && !options?.once) {
        window.listeners++;
        if (options?.signal) add.call(options.signal, 'abort', () => { window.listeners--; });
      }
      return add.call(this ?? window, type, listener, options);
    };
  }` });
  await open('/access/users');
  const entries = await run(() => [...new Set([...document.querySelectorAll('.nav a, .side a')].map((a) => a.pathname))]);
  must(entries.length > 10, 'the menus have only a few entries', entries.join(' '));
  const loaded = {};
  let lost = false; // the other pairs would only wait as long again
  for (const entry of entries) {
    await open(entry);
    loaded[entry] = { path: await pathname(), html: await shown(), listeners: await run(() => window.listeners) };
  }
  const enter = async (entry, from) => {
    if (!await exists(`:is(.nav, .side) a[href="${entry}"]`)) await enter('/access/users', from); // the menu at the side comes with the administration
    const want = loaded[entry];
    await sleep(100); // Chrome ignores more than 200 changes of the address in ten seconds
    await click(`:is(.nav, .side) a[href="${entry}"]`);
    await until((path) => location.pathname === path && document.activeElement.matches('h1'), want.path)
      .catch(() => { lost = true; problem('an entry of a menu does not lead to the heading of its page', `${from} to ${entry}`); });
    if (lost) return;
    const html = await shown(), now = await run(() => ({ stays: !!window.stays, y: scrollY, listeners: window.listeners }));
    if (!now.stays || now.y) problem('an entry of a menu does not change the page in its place', `${from} to ${entry}: ${JSON.stringify(now)}`);
    if (now.listeners !== want.listeners) problem('something of the page before still listens', `${from} to ${entry}: ${now.listeners} instead of ${want.listeners}`);
    if (html === want.html) return;
    const at = [...html].findIndex((c, i) => c !== want.html[i]);
    problem('an entry of a menu leads to another page than its address', `${from} to ${entry}: ${html.slice(at - 40, at + 60)} instead of ${want.html.slice(at - 40, at + 60)}`);
  };
  await markPage();
  for (const [i, from] of entries.entries()) {
    for (const to of entries.slice(i + 1)) {
      if (!lost) await enter(from, to);
      if (!lost) await enter(to, from);
    }
  }
  await cmd('Page.removeScriptToEvaluateOnNewDocument', { identifier });
};

const place = () => run(() => ({ path: location.pathname, stays: !!window.stays, marked: [...document.querySelectorAll('.side [aria-current]')].map((a) => a.pathname).join(), title: document.title.split(',')[0], heading: document.querySelector('h1').textContent }));
const isAt = async (path, name, when) => {
  const now = await place();
  if (now.path !== path || now.marked !== path || !now.stays || now.title !== name || now.heading !== name) problem(`the menus do not change the page in its place: ${when}`, JSON.stringify(now));
};
// A click marks the new place at once. The last click wins, and Escape stops it.
export const menusFollowTheLastClick = async () => {
  await openWithSlowAnswers('/access/users');
  await run(() => window.enter('/access/groups'));
  must((await place()).marked === '/access/groups', 'a click in the navigation does not mark the new place');
  await run(() => window.escape());
  await sleep(600);
  await isAt('/access/users', 'Users', 'Escape');

  await openWithSlowAnswers('/access/users');
  await run(() => window.enter('/access/groups'));
  await sleep(50);
  await run(() => window.enter('/policy'));
  await sleep(600);
  await isAt('/policy', 'Policy', 'a second click while the first page is on its way');

  // What is used in the list after that also stops the page, and the bar marks the list again.
  const inTheBar = () => run(() => [...document.querySelectorAll('.nav [aria-current]')].map((a) => a.textContent).join());
  await openWithSlowAnswers('/queue/all');
  for (const [what, use] of [
    ['a filter', () => window.choose('state', 1)],
    ['a link in the list', () => [...document.querySelectorAll('.filters a')].find((a) => a.textContent === 'Clear').click()],
  ]) {
    await run(() => window.enter('/access/users'));
    must(await inTheBar() === 'Administration', 'a click in the bar does not mark the new place', what);
    await run(use);
    const marked = await inTheBar();
    await sleep(600);
    if (marked !== 'Shipments' || await inTheBar() !== marked || !await run(() => window.stays && location.pathname === '/queue/all')) problem('the bar marks a page that was stopped', `${what}: ${marked}`);
  }

  // A click with a key, such as for a new tab, is left to the browser.
  await openWithSlowAnswers('/access/users');
  must(await run(() => ['ctrlKey', 'metaKey', 'shiftKey'].every((key) => {
    let left;
    addEventListener('click', (e) => { left = !e.defaultPrevented; e.preventDefault(); }, { once: true });
    document.querySelector('.side a[href="/policy"]').dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true, [key]: true }));
    return left && window.requests === 0;
  })), 'a click with Ctrl in the navigation does not open a new tab');
};
// In a low window, the menu at the side scrolls. It keeps its place, also over a load, and is never drawn in another one. It only
// moves as far as the current entry needs to be in view.
export const menuKeepsItsPlace = async () => {
  const { identifier } = await cmd('Page.addScriptToEvaluateOnNewDocument', { source: `{
    window.tops = [];
    const look = () => {
      requestAnimationFrame(look);
      new ResizeObserver((_, drawn) => { // comes after everything else in a frame, right before it is drawn
        drawn.disconnect();
        const top = document.querySelector('.side a[href="/policy"]')?.getBoundingClientRect().top;
        if (top !== undefined && top !== window.tops.at(-1)) window.tops.push(top);
      }).observe(document.documentElement);
    };
    requestAnimationFrame(look);
  }` });
  const entries = () => run(() => {
    const [side, here] = ['.side', '.side [aria-current]'].map((e) => document.querySelector(e).getBoundingClientRect());
    return { tops: window.tops, scrolled: document.querySelector('.side').scrollTop, inView: here.top >= side.top - 1 && here.bottom <= side.bottom + 1 };
  });
  for (const zoom of [1, 1.1]) {
    await cmd('Emulation.setDeviceMetricsOverride', { width: Math.round(1280 / zoom), height: Math.round(500 / zoom), deviceScaleFactor: zoom, mobile: false });
    await open('/access/users');
    await run(() => { document.querySelector('.side').scrollTop = 60; window.tops = []; });
    await sleep(200);
    const before = (await entries()).tops;
    const enter = (path) => async () => {
      await click(`.side a[href="${path}"]`);
      await until((path) => location.pathname === path && document.activeElement.matches('h1'), path);
    };
    for (const [what, step] of [
      ['an entry in the middle', enter('/policy')],
      ['an entry further up', enter('/access/users')],
      ['a reload', openAgain],
      ['the page of a user', () => follow('td a.row-link')],
      ['the Back link', () => follow('a.back')],
      ['an entry that loads the page', () => loads(() => run(() => {
        document.querySelector('main').dispatchEvent(new Event('input', { bubbles: true }));
        document.querySelector('.side a[href="/policy"]').click();
      }))],
      ['Back', () => back(() => location.pathname === '/access/users' && document.readyState === 'complete')],
    ]) {
      await step();
      await sleep(150);
      const now = await entries();
      if (before.length !== 1 || now.tops.some((top) => Math.abs(top - before[0]) >= 1) || !now.tops.length || !now.inView) problem('the menu at the side does not keep its place', `${what}, zoom ${zoom}: ${before} ${JSON.stringify(now)}`);
    }
    for (const [path, moves] of [['/audit', (to) => to > 60], ['/statistics', null], ['/access/users', (to) => to < 80]]) { // by its address
      const { scrolled } = await entries();
      await open(path);
      await sleep(150);
      const now = await entries();
      if (!now.inView || now.tops.length !== 1 || (moves ? !moves(now.scrolled) : now.scrolled !== scrolled)) problem('the current entry of the menu at the side is not in view, or the menu moves too far', `${path}, zoom ${zoom}: ${scrolled} ${JSON.stringify(now)}`);
    }
  }
  await cmd('Page.removeScriptToEvaluateOnNewDocument', { identifier });
  await normalSize();
};
// The browser loads the page if something would be lost, if the page of a file is left, or if the answer does not fit this page.
export const menusLoadThePage = async () => {
  const load = async (what, start) => {
    await loads(start);
    const now = await place();
    if (now.path !== '/policy' || now.stays || now.marked !== '/policy') problem(`the menus do not load the page: ${what}`, JSON.stringify(now));
  };
  for (const [what, change] of [...otherAnswers, ['other rights', (html) => new Response(html.replace('<a href="/queue"', '<a href="/other"'))]]) {
    await openWithSlowAnswers('/access/users');
    await load(what, () => run(`{ (${changeAnswers})(${change}); window.enter('/policy'); }`));
  }
  await openWithSlowAnswers('/access/new');
  await load('something was typed', () => run(() => {
    document.querySelector('main form').dispatchEvent(new Event('input', { bubbles: true }));
    window.enter('/policy');
  }));
  await openWithSlowAnswers('/access/new');
  await load('something was typed in the meantime', () => run(() => {
    window.enter('/policy');
    document.querySelector('main form').dispatchEvent(new Event('input', { bubbles: true }));
  }));
  for (const path of ['/files/sub_rejected', '/policy/edit']) {
    await open(path);
    await markPage();
    await follow('.nav a[href="/queue"]');
    must(await run(() => !window.stays && location.pathname === '/queue'), 'the menus do not load the page', `from ${path}`);
  }
  await openWithSlowAnswers('/access/users');
  await forgetSignIn();
  await loads(() => run(() => window.enter('/policy')));
  must(!await exists('.topbar'), 'an entry of a menu does not lead to the sign-in after the session', await pathname());
  await signIn('ada');
};
