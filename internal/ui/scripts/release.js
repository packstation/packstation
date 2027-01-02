// The form of a release.

const startRelease = (part) => {
  // One line that says what the button will do.
  const release = part.querySelector('form.release');
  if (release) {
    const sum = release.querySelector('.sum'), until = release.elements.until, late = document.querySelector('#until-late .again'), longer = document.querySelector('#until-late .longer'), when = document.getElementById('until-when');
    const say = () => {
      const names = [...release.querySelectorAll('.picked > li')].map(full), typed = release.querySelector('.picker .input').value.trim();
      // The server also takes a username or a group that was not chosen from the list. It comes first, so that it is never one of "2 more".
      if (typed && !names.some((name) => name.toLowerCase() === typed.toLowerCase())) names.unshift(`"${typed}"`);
      const some = names.length > 3 ? [...names.slice(0, 2), `${names.length - 2} more`] : names;
      const filled = !until.value || until.value === until.dataset.filled; // the server decides it in the same way
      // The release does not end on a day that is not possible, or that was refused.
      const wrong = !until.validity.valid || until.getAttribute('aria-invalid') === 'true' && until.value === until.defaultValue;
      const day = !filled && !wrong && new Date(`${until.value}T12:00`).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' });
      sum.textContent = !names.length ? 'No audience yet' : [some.length > 1 ? `${some.slice(0, -1).join(', ')} and ${some.at(-1)}` : some[0], ...(day ? [`until ${day}`] : filled && until.dataset.lasts ? [until.dataset.lasts] : [])].join(', ');
      late.hidden = filled ? !('filledLate' in until.dataset) : wrong || until.value < until.dataset.late;
      if (longer) longer.hidden = filled || wrong || until.value < until.dataset.default;
      if (when.querySelector('.by-filled')) when.dataset.ends = filled ? 'filled' : 'day';
    };
    for (const type of ['input', 'change', 'picked']) release.addEventListener(type, say);
    // The answer of the policy is over when nobody that it blocks is chosen anymore.
    const changed = () => {
      const no = release.querySelector('[data-blocks]'), now = [...release.querySelectorAll('.picked > li')].map(full);
      if (release.querySelector('.picked > [data-uploader]')) now.push('the uploader');
      if (no && !no.dataset.blocks.split('\n').some((name) => now.includes(name))) no.remove();
    };
    for (const type of ['change', 'picked']) release.addEventListener(type, changed);
    addEventListener('pageshow', say, { signal: pageEnds.signal }); // the browser may have filled in the form again
    sum.hidden = false;
    say();
  }
};
