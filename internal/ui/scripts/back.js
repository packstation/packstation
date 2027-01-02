// The Back link of a page, and the place in the list that it leads to.

let backLink, fileOf;
const lists = [[/^\/queue(\/(retry|paused|all|scans))?$/, 'Shipments'], [/^\/(files|downloads)$/, 'My Parcels'], [/^\/audit$/, 'Audit'], [/^\/access\/users$/, 'Users'], [/^\/access\/groups$/, 'Groups'], [/^\/access\/accounts$/, 'Service accounts'], [/^\/workers$/, 'Workers'], [/^\/workers\/cmp_[^/]+$/, 'Worker']];
const listAt = (address) => {
  const to = address && new URL(address), name = to && to.origin === location.origin && lists.find(([path]) => path.test(to.pathname))?.[1];
  if (!name) return null;
  to.searchParams.delete('again'); // the note about a retry is over
  return { file: fileOf, name, to: to.pathname + to.search, events: to.searchParams.has('submission') }; // the events of one file are no list to go back to
};
const listHere = () => { const at = listAt(location.href); return at && !at.events ? at.to : null; };
const linksTo = (href) => [...document.querySelectorAll('main a[href]')].filter((a) => a.getAttribute('href') === href);
const keepRow = (row) => sessionStorage.setItem('row', JSON.stringify(row));

// startBack is for a page that was loaded, or that a menu has put in the place of another one.
const startBack = () => {
  // The Back link of a file, a user, a group, a service account or a worker leads to the list that the person came from, with its search. If that is not known, it stays as it is.
  // It also stays on a page below, such as Add to Group, where it leads to the user.
  backLink = document.querySelector('a.back');
  fileOf = location.pathname.match(/^\/(files\/sub|received\/[a-z]{3}|access\/(users|groups|accounts)\/[a-z]{3}|workers\/cmp)_[^/]+/)?.[0];
  try {
    if (backLink && fileOf) {
      const page = listAt(document.referrer), last = page?.to.startsWith(fileOf) ? null : page, before = JSON.parse(sessionStorage.getItem('list')), known = before?.file === fileOf && before;
      const from = known && (!last || last.events) ? known : last; // after a button, the page before is the file itself
      if (from) sessionStorage.setItem('list', JSON.stringify(from));
      if (from && backLink.getAttribute('href') !== fileOf) {
        backLink.href = from.to;
        backLink.lastChild.data = from.name;
        const places = [...document.querySelectorAll('.nav a')]; // the place in the head is that of the list
        if (!document.querySelector('.side') && places.some((a) => a.textContent === from.name)) for (const a of places) { if (a.textContent === from.name) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current'); }
      }
    } else if (!document.querySelector('.topbar') || listAt(location.href)?.events === false) sessionStorage.removeItem('list'); // another person may sign in, or this one looks elsewhere
  } catch { /* no storage: the link stays as it is */ }

  // It also leads to the same place in that list: the link that was used is again where it was, also if there are new entries above it.
  try {
    const row = JSON.parse(sessionStorage.getItem('row'));
    if (backLink && fileOf) backLink.addEventListener('click', (e) => { if (row?.list === backLink.getAttribute('href') && !e.ctrlKey && !e.metaKey && !e.shiftKey) keepRow({ ...row, back: true }); });
    if (listHere()) { // the page of a worker is both
      sessionStorage.removeItem('row');
      if (row?.back && row.list === listHere()) {
        scrollTo(0, row.y);
        const link = linksTo(row.href).at(-row.last);
        if (link) scrollBy(0, link.getBoundingClientRect().top - row.top);
        if (row.keys) link?.focus({ preventScroll: true });
      }
    }
  } catch { /* no storage: the list starts at the top */ }
};
startBack();
document.addEventListener('click', (e) => {
  const link = listHere() && e.target.closest('main a[href]:not(.back)'), href = link?.getAttribute('href'), all = link && linksTo(href);
  try {
    if (link) keepRow({ list: listHere(), href, last: all.length - all.indexOf(link), top: link.getBoundingClientRect().top, y: scrollY, keys: !e.detail });
  } catch { /* no storage: the list starts at the top */ }
});

const startDownloads = (part) => {
  // A download that was refused draws the list again. It then stands where it was.
  try {
    const refused = part.querySelector('[data-refused]'), place = sessionStorage.getItem('place');
    if (refused && place) scrollTo(0, place);
    refused?.scrollIntoView({ block: 'nearest' });
    part.querySelectorAll('a[href^="/downloads/"]').forEach((a) => a.addEventListener('click', () => sessionStorage.setItem('place', location.pathname.startsWith('/downloads') ? scrollY : '')));
  } catch { /* no storage: the button has the focus, so it can be seen */ }
};
