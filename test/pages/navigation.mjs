// How people find their way: the Back links, the navigation at the side, the bar at the top and "Skip to content".
import { follow, followText, keys, loads, must, normalSize, open, openAgain, problem, resize, run, setSize, submit, tab, until } from './browser.mjs';
import { openQuestion, questionIsGone } from './steps.mjs';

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
// the list first. question is the button of a question whose answer replaces what is on the page.
export const backToTheSamePlace = async (...lists) => {
  await setSize(1280, 500);
  for (const { path, link, opens, question } of lists) {
    await open(path);
    if (opens) await loads(() => run((opens) => [...document.querySelectorAll(`main ${opens}`)].at(-1).click(), opens));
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

// A click in a navigation marks the new place at once, and Escape takes that back.
export const navigationMarksAClick = async () => {
  const marked = () => run(() => [...document.querySelectorAll('.side [aria-current=page]')].map((a) => a.pathname).join());
  await open('/access/users');
  await run(() => {
    addEventListener('click', (e) => e.preventDefault()); // so this page stays
    [...document.querySelectorAll('.side a')].find((a) => a.pathname === '/access/groups').click();
  });
  must(await marked() === '/access/groups', 'a click in the navigation does not mark the new place');
  await run(() => { document.body.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true })); });
  must(await marked() === '/access/users', 'Escape does not mark the old place again');
};
