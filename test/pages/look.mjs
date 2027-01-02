// The checks for every page: axe-core finds no violation, nothing is cut off or covered, no word is broken, and the page does not
// scroll sideways.
import { readFileSync } from 'node:fs';
import { base, cmd, escape, exists, normalSize, open, problem, resize, run } from './browser.mjs';

export const LOOKS = ['light', 'dark'].flatMap((theme) => [[theme, 1280, 900], [theme, 320, 640]]);
const NARROW = 721; // the smallest width where a table still has columns. Only the layout is checked there.
const PER_KIND = 2; // pages that differ only in an ID
const FILES = 30; // the same for files, because every one is in another state

const axeCore = readFileSync(process.env.AXE, 'utf8');
export let pages = 0; // that were checked

// --- These run in the page, and return a text for each problem.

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

// A state or the heading of a column never breaks inside a word. The title of a page can, because it can be a long name.
const brokenWords = () => [...document.querySelectorAll('.state, th')].flatMap((e) => {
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
const covered = (part) => {
  const root = document.querySelector(part ?? 'dialog:modal, body:not(:has(dialog:modal))');
  return [...root.querySelectorAll('a[href], button, summary, input, select, textarea')].flatMap((e) => {
    if (!e.checkVisibility({ visibilityProperty: true }) || !e.getClientRects().length || e.matches('.vh, .skip, [type=hidden]')) return [];
    e.scrollIntoView({ block: 'center', behavior: 'instant' });
    const { left, top, width, height } = e.getClientRects()[0], hit = document.elementFromPoint(left + width / 2, top + height / 2);
    if (!hit || e.contains(hit) || [...e.labels ?? []].some((l) => l.contains(hit))) return [];
    if (hit.matches(':is(.menu, .pick)[open] > summary') && !e.closest(':is(.menu, .pick)[open]')) return []; // without a mouse, a tap beside an open menu closes it
    return [`covered by ${hit.localName}.${hit.className}: ${e.localName}.${e.className} "${(e.textContent || e.name).trim().slice(0, 40)}"`];
  });
};

const axeViolations = async (part) => {
  const { violations } = await axe.run(part ?? document, {
    resultTypes: ['violations'],
    runOnly: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice'],
  });
  return violations.flatMap((v) => v.nodes.map((n) => `axe ${v.id}: ${n.target.join(' ')}: ${n.failureSummary.split('\n').slice(1).join(' ').trim()}`));
};

// --- These open pages and check them.

// look checks the page that is open, in both themes and in three widths. part is a selector, if only that part counts.
export const look = async (name, part) => {
  pages++;
  await run(`${axeCore}; 0`);
  for (const [theme, width, height] of LOOKS) {
    await cmd('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: theme }, { name: 'prefers-reduced-motion', value: 'reduce' }] });
    await resize(width, height);
    await run(() => scrollTo(0, 0)); // further down, the bar covers a part of the page
    for (const what of [...await run(cutOff), ...await run(axeViolations, part)]) problem(what, `${name} (${theme}, ${width} px)`);
  }
  await resize(NARROW, 900);
  for (const what of [...await run(cutOff), ...await run(brokenWords), ...await run(covered, part)]) problem(what, `${name} (${NARROW} px)`);
  await normalSize();
};

// kindOf returns the same text for pages that differ only in an ID or in the value of a parameter.
const kindOf = (path) => {
  const { pathname, searchParams } = new URL(path, base);
  return pathname.replace(/\/[a-z]{3}_\w+/g, '/ID').replace(/(\/roles\/)\w+/, '$1ID') + [...searchParams.keys()].sort().map((k) => `?${k}`).join('');
};

const linksOfThePage = async () => {
  const links = await run(() => [...document.querySelectorAll('a[href]')]
    .filter((a) => a.origin === location.origin && !a.pathname.startsWith('/sign-in') && !a.pathname.startsWith('/downloads/')) // a download is a file and not a page
    .map((a) => a.pathname + a.search));
  // The roles of a user are in the order of a random ID. Sorted by role, walk chooses the same ones in every run.
  const ofRoles = (link) => link.includes('?entry=');
  return [...links.filter((link) => !ofRoles(link)), ...links.filter(ofRoles).sort()];
};

const escapeLeadsBack = async (who, path) => {
  await escape();
  const at = await run(() => new Promise((done) => {
    setTimeout(() => done(document.querySelector('dialog:modal') ? 'the dialog' : document.activeElement.getAttribute('href') ?? document.activeElement.localName), 100);
  }));
  if (at !== path) problem(`Escape leads to ${at}, not to the link that opened the dialog`, `${who}: ${path}`);
};

// walk looks at these pages and at every page that a link on them leads to.
export const walk = async (who, ...paths) => {
  const seen = new Set(), kinds = {};
  while (paths.length) {
    const path = paths.shift(), kind = kindOf(path);
    if (seen.has(path)) continue;
    kinds[kind] = (kinds[kind] ?? 0) + 1;
    if (kinds[kind] > (kind === '/files/ID' ? FILES : PER_KIND)) continue;
    seen.add(path);
    await open(path);
    paths.push(...await linksOfThePage());
    await look(`${who}: ${path}`);
    if (await exists('dialog:modal:not([data-secret])')) await escapeLeadsBack(who, path);
  }
};
