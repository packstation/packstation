// Restore mode, which begins after a database was restored, and the releases that it has paused.
import { execSync } from 'node:child_process';
import { click, exists, follow, must, open, problem, restoreModeBegins, run, until } from './browser.mjs';
import { look } from './look.mjs';
import { answerIsThePage, isInState, markPage, openQuestion, send, signIn } from './steps.mjs';

// Uma has to be signed in.
export const restoreMode = async () => {
  execSync(process.env.RESTORE);
  restoreModeBegins();
  await open('/files');
  if (await exists('.topbar')) problem('works in restore mode');
  await look('uma: restore mode');
  await follow('form[action="/sign-out"] button');
  await open('/files');
  must(await run(() => location.pathname.startsWith('/sign-in')), 'still signed in after signing out in restore mode');

  await signIn('ada');
  for (const path of ['/access', '/files', '/files/new', '/files/sub_pendingrelease', '/restore']) {
    await open(path);
    await look(`ada: restore mode, ${path}`);
  }
  await send('ada', '/restore?from=/workers');
  if (await run(() => location.pathname !== '/workers' || !!document.querySelector('.restoring'))) problem('restore mode does not end');
};

// Confirm Release asks first. Until somebody answers, the release stays paused.
export const pausedReleases = async () => {
  await open('/files/sub_released');
  await click('#confirm');
  await until(() => document.querySelector('dialog:modal [data-close]') === document.activeElement);
  await look('ada: confirm a paused release?');
  await open('/files/sub_released');
  await isInState('Paused after a restore');

  await open('/queue/paused');
  await markPage();
  await openQuestion('#all');
  await run(() => { document.getElementById('why').value = 'Checked'; document.querySelector('dialog form').requestSubmit(); });
  await answerIsThePage('/queue/paused');
  must(await run(() => document.activeElement.matches('.notice') && /^\d+ confirmed/.test(document.activeElement.textContent.trim())), 'does not say what was confirmed');
  await look('ada: all releases confirmed');
};
