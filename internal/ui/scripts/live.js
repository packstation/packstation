// Keeps a page up to date.

const startLive = (part) => {
  // While Packstation works on a file or will do so later, the page keeps up with it.
  const live = [...part.querySelectorAll('[data-live]')];
  const working = () => live.some((part) => part.querySelector('.busy, .soon'));
  if (working()) {
    // The answer to a form has the address of the form. Asking there again would send it again.
    const page = live[0].dataset.live || location.href.split('#')[0], first = 2000, longest = 15000;
    const said = document.createElement('p');
    let shown = live.map((part) => part.innerHTML), pause = first, soonest = 0, timer;
    said.className = 'vh'; said.setAttribute('role', 'status');
    document.querySelector('main').append(said);

    const show = (parts) => {
      const at = document.activeElement?.getAttribute('href'), open = live.flatMap((part) => [...part.querySelectorAll('details[open] > summary')].map((s) => s.textContent));
      const inside = live.some((part) => part.contains(document.activeElement));
      live.forEach((part, i) => { part.innerHTML = parts[i].innerHTML; });
      for (const part of live) {
        for (const s of part.querySelectorAll('summary')) if (open.includes(s.textContent)) s.parentElement.open = true;
        if (inside && at) part.querySelector(`a[href="${CSS.escape(at)}"]`)?.focus({ preventScroll: true });
      }
      if (live[0].matches('header')) said.textContent = live[0].querySelector('.state').textContent; // the page of one file
    };
    // take returns whether to ask again.
    const take = async (answer) => {
      const { status } = answer;
      if (status === 429 || status >= 500) return true;
      let parts = [];
      if (answer.ok && !answer.redirected) parts = [...new DOMParser().parseFromString(await answer.text(), 'text/html').querySelectorAll('[data-live]')];
      if (!live[0].isConnected) return false; // another page is in its place
      if (document.querySelector('dialog:modal')) return true; // a question was opened in the meantime, and something may be typed there
      const now = parts.map((part) => part.innerHTML), changed = now.join() !== shown.join();
      // Another page, such as the sign-in or an error, or a new form, which needs its scripts: the browser opens it anew.
      if (parts.length !== live.length || changed && parts.some((part) => part.querySelector('form'))) { location.replace(page); return false; }
      if (changed) { show(parts); shown = now; pause = first; }
      return working();
    };
    const look = async () => {
      timer = clearTimeout(timer);
      let wait = pause, more = true, after = 0;
      if (!live[0].isConnected) return; // another page is in its place
      if (!document.hidden && !document.querySelector('dialog:modal')) {
        pause = Math.min(pause * 1.5, longest); // also if nothing answers
        try {
          const answer = await fetch(page, { headers: { Accept: 'text/html', 'X-Packstation-Background': 'true' } });
          after = answer.headers.get('Retry-After') * 1000 || 0;
          more = await take(answer);
        } catch { /* no network: the next try may work */ }
        wait = Math.max(pause, after);
        soonest = performance.now() + Math.max(first, after); // also when the person comes back to this tab
      }
      if (more) timer = setTimeout(look, wait);
    };
    timer = setTimeout(look, pause);
    document.addEventListener('visibilitychange', () => { if (!document.hidden && timer && performance.now() >= soonest) look(); }, { signal: pageEnds.signal });
  }
};
