// Uma uploads files and downloads what she received. Also the copy buttons, the list of her files, and what Back shows after it.
import { address, back, backFindsItAsItWas, follow, loads, must, open, problem, run, until } from './browser.mjs';
import { look } from './look.mjs';
import { markPage } from './steps.mjs';

// A copy button takes the SHA-256 without the gaps, and says so.
export const copyButtons = async () => {
  for (const path of ['/files/sub_pendingrelease', '/downloads']) {
    await open(path);
    await run(() => {
      navigator.clipboard.writeText = async (text) => { window.copied = text; };
      const button = document.querySelector('.copy');
      button.closest('details')?.setAttribute('open', '');
      button.click();
    });
    must(await run(() => /^[0-9a-f]{64}$/.test(window.copied) && document.querySelector('.copied + [role=status]')?.textContent === 'Copied'), 'a copy button does not copy the SHA-256');
  }
};

export const emptyUploadNamesItsMistakes = async () => {
  await open('/files/new');
  await run(() => new Promise((done) => {
    new MutationObserver(() => done(0)).observe(document.getElementById('upload'), { childList: true });
    document.querySelector('main form').requestSubmit(); // the script puts the answer into this page
  }));
  must(await run(() => document.querySelectorAll('main .notice li').length), 'does not name the mistakes');
  await look('uma: mistakes in /files/new');
};

// A list from the memory of the browser is only shown if nothing was sent since.
export const backShowsTheListFromMemory = async () => {
  const fromTheList = async () => {
    await open('/files');
    await markPage();
    await open('/files/new');
  };
  await fromTheList();
  await backFindsItAsItWas('Back loads a list again, although nothing has changed', () => location.pathname === '/files' && window.stays, fromTheList);
};

export const searchFindsNobody = async () => {
  await open('/files/new');
  await run(() => {
    const box = document.getElementById('for');
    box.focus();
    box.value = 'nobody at all';
    box.dispatchEvent(new Event('input', { bubbles: true }));
  });
  await until(() => document.querySelector('.find .note-line').textContent === 'Nothing found');
};

// Fills in the form: a file, the second choice of the first list, one person, and the start of another name.
const fillIn = async () => {
  await open('/files/new');
  await run(() => {
    const box = document.getElementById('for'), file = document.querySelector('main form [type=file]'), files = new DataTransfer();
    files.items.add(new File(['once'], 'once.txt'));
    file.files = files.files;
    file.dispatchEvent(new Event('change', { bubbles: true }));
    document.querySelector('main form select').selectedIndex = 1;
    box.focus();
    box.value = 'rob e';
    box.dispatchEvent(new Event('input', { bubbles: true }));
  });
  await until(() => document.querySelector('#for-options li'));
  await run(() => {
    document.querySelector('#for-options li').click();
    const box = document.getElementById('for');
    box.value = 'robert';
    box.dispatchEvent(new Event('input', { bubbles: true }));
  });
  await until(() => document.querySelector('#for-options li'));
};
const isFilledIn = () => {
  const form = document.querySelector('main form');
  return location.pathname === '/files/new' && form.elements.for.value === 'robert' && form.querySelectorAll('.picked li').length === 2
    && form.querySelector('[type=file]').files[0]?.name === 'once.txt' && form.querySelector('select').selectedIndex === 1;
};

// Two clicks in a row send a file once, also after an attempt that has failed.
const twoClicksUploadOnce = async () => {
  await open('/files/new');
  await run(() => {
    const send = fetch, form = document.querySelector('main form'), box = form.querySelector('[type=file]'), files = new DataTransfer();
    window.sent = 0;
    window.fetch = (...what) => (sent++ ? send(...what) : Promise.reject(new TypeError('no network')));
    files.items.add(new File(['twice'], 'twice.txt', { lastModified: Date.UTC(2024, 5, 15, 13, 45) }));
    box.files = files.files;
    box.dispatchEvent(new Event('change'));
    form.querySelectorAll('select').forEach((s) => { s.selectedIndex = 1; });
  });
  const tried = await run(() => new Promise((done) => {
    new MutationObserver(() => done(sent)).observe(document.getElementById('silent'), { attributes: true });
    for (let i = 0; i < 2; i++) document.querySelector('main form').requestSubmit();
  }));
  if (tried !== 1) problem(`two clicks send ${tried} requests`);
  await loads(() => run(() => { for (let i = 0; i < 2; i++) document.querySelector('main form').requestSubmit(); })); // opens the page of the file
  const date = await run(() => {
    const row = [...document.querySelectorAll('main .facts div')].find((d) => d.querySelector('dt')?.textContent === 'File date');
    return { value: row?.querySelector('.value')?.textContent, small: row?.querySelector('small')?.textContent };
  });
  if (date.value !== '15 Jun 2024, 13:45' || date.small !== "From the uploader's computer") problem(`file date on the page of the file: ${JSON.stringify(date)}`);
  const uploads = await run(async () => (await (await fetch('/files?q=twice.txt')).text()).split('<bdi>twice.txt</bdi>').length - 1);
  if (uploads !== 1) problem(`two clicks upload a file ${uploads} times`);
};

// What was typed always stays, also if something was sent since. A list shows the new file then.
export const backAfterAnUpload = async () => {
  await fillIn();
  await open('/files?q=twice.txt'); // empty: a list with files that are being scanned loads itself again
  await twoClicksUploadOnce();
  if (!await back(() => location.pathname === '/files' && document.querySelector('main .row-link')?.textContent.includes('twice.txt'))) problem('Back after an upload does not show the new file', await address());
  await backFindsItAsItWas('Back loses what was typed', isFilledIn, async () => {
    await fillIn();
    await open('/files');
    await run(() => { count(1); }); // as if a form was sent
  });
};

// After Sign out, Back shows no page of this person and no name that a search has found.
export const backAfterSignOut = async () => {
  await fillIn();
  await open('/files');
  await follow('form[action="/sign-out"] button');
  for (const page of ['/files', '/files/new']) {
    await back((page) => location.pathname.startsWith('/sign-in') && document.readyState === 'complete' && location.search.endsWith(encodeURIComponent(page)), page);
    const now = await run(() => ({ place: location.pathname + location.search, name: /Rob Example|Uma Example/.test(document.documentElement.outerHTML) }));
    if (!now.place.startsWith('/sign-in') || now.name) problem('Back shows a page after Sign out', `${page}: ${JSON.stringify(now)}`);
  }
};

// Whoever received a file that was not clean reads that before the download. A clean file has no warning.
export const receivedFilesShowTheirScan = async () => {
  for (const [name, warning] of Object.entries({ 'field-notes.docm': 'Suspicious', 'field-photos': 'Not fully scanned', 'measurements-january.csv': '' })) {
    await open('/downloads');
    const row = await run((name) => {
      const r = [...document.querySelectorAll('main tbody tr')].find((r) => r.textContent.includes(name));
      return { says: r?.querySelector('.state')?.textContent ?? '', page: r?.querySelector('.row-link').getAttribute('href') };
    }, name);
    await open(row.page);
    const facts = await run(() => document.querySelector('main .request .facts .state:not(.t-ok)')?.textContent ?? '');
    if (row.says !== warning || facts !== warning) problem(`the scan of a received file: "${row.says}" in the list, "${facts}" on its page`, name);
  }
};
