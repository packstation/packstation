// A security officer is a releaser who can also change the policy and both forms, and nothing else in Administration.
import { click, exists, follow, followText, here, loads, must, open, problem, run, submit } from './browser.mjs';
import { look } from './look.mjs';

// Ada has to be signed in.
export const assignToUma = async () => {
  await open('/access/users');
  await followText('main td a', 'Uma Example');
  await follow('a[href^="/access/new"]');
  await click('[name=role][value=security_officer]');
  await loads(() => submit('main form'));
};

export const seesOnlyPolicyAndForms = async () => {
  await open('/policy');
  const places = await run(() => [...document.querySelectorAll('nav.side a')].map((a) => a.textContent.trim()).join(', '));
  if (places !== 'Policy, Parcel Form, Approval Form') problem('Administration of a security officer', places);
  await open('/queue');
  must(await exists('.row-link'), 'a security officer sees no shipments');
};

// Whether a group of one's own counts depends on the policy. The note is always there, and only the styles hide it.
export const noteAboutOwnGroups = async () => {
  await open('/files/sub_moreown?release');
  const notes = await run(() => {
    const note = document.querySelector('.picked .not-by-group'), isSeen = () => note?.checkVisibility(), before = isSeen();
    note?.closest('.picker').toggleAttribute('data-not-by-group');
    return `${before} ${isSeen()}`;
  });
  if (notes !== 'true false') problem('the note about a group of your own does not follow the policy', `${here}: ${notes}`);
};

export const pagesOfAnOfficer = async () => {
  for (const path of ['/policy', '/policy/edit', '/compliance/edit', '/approval/edit', '/access', '/workers']) {
    await open(path);
    await look(`uma as security officer: ${path}`);
  }
};
