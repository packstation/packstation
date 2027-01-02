// The sign-in with an account of Packstation itself, and the first one with a setup code.
import { loads, must, open, run } from './browser.mjs';
import { look } from './look.mjs';
import { send } from './steps.mjs';

// The user lena is from createOneOfEach.
export const signInWithACode = async () => {
  const fillInAndSend = (fields) => run((fields) => {
    const form = document.querySelector('main form');
    for (const [name, value] of Object.entries(fields)) form.elements[name].value = value;
    form.requestSubmit();
  }, fields);
  await open('/sign-in/local');
  await fillInAndSend({ username: 'lena', password: 'wrong' });
  must(await run(() => document.activeElement.id === 'code'), 'does not ask for the code');
  await look('signed out: code after the password');
  await loads(() => fillInAndSend({ code: '123456' }));
  must(await run(() => location.search.startsWith('?return_to=')), 'a reload sends the password again');
  await look('signed out: answer to /sign-in/local');
};

export const firstSignIn = async (setupCode) => {
  await send('signed out', '/setup', { setup_code: 'wrong' });
  await send('signed out', '/setup', { setup_code: setupCode }); // asks for the password and the app
};
