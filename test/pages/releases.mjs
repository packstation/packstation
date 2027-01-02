// Shipments and the page of a file, for somebody who releases or rejects it.
import { click, exists, followText, loads, must, open, problem, run, submit, until } from './browser.mjs';
import { look } from './look.mjs';
import { backLeadsTo } from './navigation.mjs';
import { isInState, send } from './steps.mjs';

// The line beside Release File names everybody who gets the file, also a full name that was not chosen from the list. It says for how
// long, but only if the release can last until that day.
export const lineBesideRelease = async () => {
  await open('/files/sub_pendingrelease?release');
  await run(() => { const box = document.getElementById('audience'); box.value = 'finance'; box.dispatchEvent(new Event('input', { bubbles: true })); });
  must(await run(() => document.querySelector('.sum').textContent.includes('"finance"')), 'the line beside Release File leaves out a name');

  const lasts = await run(() => {
    const day = document.getElementById('until'), tooLate = new Date(day.max);
    tooLate.setUTCDate(tooLate.getUTCDate() + 1);
    const says = (value) => {
      day.value = value;
      day.dispatchEvent(new Event('input', { bubbles: true }));
      return document.querySelector('.sum').textContent.match(/, (for|until) [^,]*$/)?.[1] ?? 'nothing';
    };
    return [day.value, '', day.max, tooLate.toISOString().slice(0, 10)].map(says).join(' ');
  });
  if (lasts !== 'for for until nothing') problem('the line beside Release File says a wrong end', `/files/sub_pendingrelease?release: ${lasts}`);
};

export const shipmentsSayWhyNot = async () => {
  await open('/queue');
  for (const [name, by] of Object.entries({
    'calibration-tables.csv': 'You Someone else has to release it',
    'badge-photos.zip': 'Someone else has to release it, same email address as yours',
    'driver-package': 'Someone else has to release it, an email address is missing',
    'audit-evidence.zip': 'Someone with the permission Release own uploads has to release it',
  })) {
    const cell = await run((name) => [...document.querySelectorAll('main tbody tr')].find((r) => r.textContent.includes(name))
      ?.querySelector('[data-label="Uploaded by"]').innerText.replace(/\s+/g, ' '), name);
    if (!cell?.includes(by)) problem('Shipments does not say why somebody cannot release a file', `${name}: ${cell}`);
  }
  await followText('.row-link', 'calibration-tables.csv');
  await backLeadsTo('Shipments /queue', 'on the page of an own file');
};

export const scansAndCopiesAgain = async () => {
  await open('/files/sub_more7');
  await run(() => fetch(document.querySelector('main form').action, { method: 'POST' }).then(() => 0)); // somebody else is faster
  await loads(() => submit('main form'));
  await look('rob: a scan that has started already');
  await send('rob', '/files/sub_more9'); // scans it again
  await send('rob', '/files/sub_more5'); // copies it again
  await isInState('Releasing');
};

// Why rob cannot release a file, or should not: sub_more2 can be released, in spite of its name.
export const filesSayWhyNot = async () => {
  for (const [id, why] of Object.entries({ sub_more0: 'with your email address', sub_more1: 'email address is missing', sub_more2: 'Misleading name', sub_more3: 'permission Release own uploads' })) {
    await open(`/files/${id}`);
    must(await run((why) => document.querySelector('main').textContent.includes(why), why), `does not say: ${why}`);
    must(await exists('main a[href*="?release"]') === (id === 'sub_more2'), 'offers to release a file to somebody who cannot, or not to somebody who can');
    await run(() => document.querySelectorAll('main details').forEach((d) => { d.open = true; }));
    await look(`rob: everything unfolded in ${id}`);
  }
};

export const releaseAndReject = async () => {
  await send('rob', '/files/sub_more2?release'); // mistakes
  await send('rob', '/files/sub_more1?reject');

  await open('/files/sub_more4?release');
  await click('#audience'); // the focus alone does not open the list
  await until(() => document.querySelector('#audience-options li'));
  must(await run(() => 'uploader' in document.querySelector('#audience-options li').dataset), 'does not offer the uploader first');

  await send('rob', '/files/sub_more4?release', { audience: 'james.okafor', reason: 'Checked' });
  await isInState('Releasing');
  await loads(() => run(() => history.back())); // the page of the form comes from the server again
  if (await exists('[name=reason]')) problem('Back shows a release form that was sent');

  await send('rob', '/files/sub_more1?reject', { reason: 'Wrong version' });
  await isInState('Rejected');
};
