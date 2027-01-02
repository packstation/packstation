// Questions open over the page, and the page stays as it is, also after a mistake, without a network and after an answer that nobody
// expects.
import { escape, exists, must, open, problem, run, submit, until } from './browser.mjs';
import { answerIsThePage, questionIsGone, questionIsOpen } from './steps.mjs';

// link is a selector: what opens the question on the page.
export const questionSurvivesTrouble = async (path, link) => {
  await open(path);
  const place = await run((link) => {
    window.stays = true;
    window.real = window.fetch;
    window.sent = 0;
    const a = document.querySelector(link);
    a.focus();
    a.scrollIntoView();
    a.click();
    return location.href + scrollY;
  }, link);
  const pageIsAsBefore = async (when, { says, dialogs }) => {
    const now = await run(() => ({
      place: location.href + scrollY, stays: !!window.stays, dialogs: document.querySelectorAll('dialog:modal').length,
      text: document.querySelector('dialog [data-trouble]')?.textContent, busy: !!document.querySelector('main [inert], main [aria-busy]'),
    }));
    if (now.place !== place || !now.stays || now.dialogs !== dialogs || now.text !== says || now.busy) problem(`a question ${when}`, `${path}: ${JSON.stringify(now)}`);
  };
  await questionIsOpen();
  await pageIsAsBefore('opens', { dialogs: 1 });

  // Each answer comes instead of the real one, and the form is sent twice before it.
  for (const [what, answer, says] of [
    ['no network', () => Promise.reject(new TypeError('no network')), 'No answer from PackstationIt may be done alreadyCheck'],
    ['a page of a proxy', () => Promise.resolve(new Response('<h1>Sign in to the company</h1>')), 'No answer from PackstationIt may be done alreadyCheck'],
    ['the end of the session', (address, options) => real(address, { ...options, credentials: 'omit' }), 'Not saved, your session has endedWhat you typed stays in this tabSign in'],
  ]) {
    await run(`{
      document.querySelector('[data-trouble]')?.remove();
      sent = 0;
      window.fetch = (address, options) => { sent++; return (${answer})(address, options); };
      for (let i = 0; i < 2; i++) document.querySelector('dialog form').requestSubmit();
    } 0`);
    await until(() => document.querySelector('[data-trouble]'));
    await pageIsAsBefore(`after ${what}`, { says, dialogs: 1 });
    if (await run(() => sent) !== 1) problem(`${what}: sent more than once`);
  }

  // While a question is on its way, Escape does nothing. Afterwards, it leads back to the link.
  await run(() => {
    document.querySelector('[data-trouble]').remove();
    window.fetch = () => new Promise((_, fail) => { window.stop = () => fail(new TypeError('no network')); });
    document.querySelector('dialog form').requestSubmit();
  });
  await escape();
  must(await exists('dialog:modal'), 'Escape closes a question that is on its way');
  await run(() => { stop(); window.fetch = real; });
  await until(() => document.querySelector('[data-trouble]'));
  await escape();
  await questionIsGone();
  await pageIsAsBefore('after Escape', { dialogs: 0 });
  must(await run((link) => document.activeElement.matches(link), link), 'Escape does not lead back to the link');
};

// The answer to a question can be the page itself, here after somebody else was faster.
export const answerCanBeTheNormalPage = async () => {
  await open('/access/users/usr_james');
  await run(() => { window.stays = true; document.getElementById('reset').click(); });
  await questionIsOpen();
  await submit('dialog form');
  await until(() => document.querySelector('dialog:modal #reset-error')); // a sign-in is running
  await run(() => {
    window.real = fetch;
    window.fetch = async () => new Response(await (await real(location.href)).text());
    document.querySelector('dialog form').requestSubmit();
  });
  await answerIsThePage('/access/users/usr_james');
};

// A question that is on the page already. Only a user of a directory has one, and there is no directory here. A click by script does
// not focus the button, just as a click in Safari. The page of a user has to be open.
export const questionThatIsOnThePage = async () => {
  await run(() => {
    document.querySelector('main').innerHTML = '<form><button class="btn" id="opens" type="submit" data-opens="asks">Reset</button></form><dialog id="asks" aria-label="Reset"><a class="btn" href="/" data-close>Cancel</a></dialog>';
    startPage();
    document.activeElement.blur();
    document.getElementById('opens').click();
  });
  await questionIsOpen();
  await escape();
  await until(() => !document.querySelector('dialog:modal'));
  must(await run(() => document.activeElement.id) === 'opens', 'Escape does not lead back to the button of a question on the page');
};
