// Sends a file. The form creates the submission first. Its answer, the page of the upload, takes the place of the form,
// so that the chosen file is still there.
const area = document.getElementById('upload');
let file, sending;

// The same as size in files.go.
const size = (n) => (n < 1000 ? `${n} bytes` : n < 999500 ? `${Math.round(n / 1e3)} kB` : n < 999950000 ? `${(n / 1e6).toFixed(1)} MB` : `${(n / 1e9).toFixed(2)} GB`);
const part = (done, all) => {
  const unit = all < 1000 ? 1 : all < 999500 ? 1e3 : all < 999950000 ? 1e6 : 1e9;
  return `${(done / unit).toFixed({ 1: 0, 1e3: 0, 1e6: 1, 1e9: 2 }[unit])} of ${size(all)}`;
};

const modified = (f) => { const d = new Date(f?.lastModified); return d.getUTCFullYear() >= 1 && d.getUTCFullYear() <= 9999 ? d.toISOString() : ''; };

const startForm = (form) => {
  const box = form.querySelector('[type=file]'), field = (name) => form.querySelector(`[name=${name}]`);
  const chosen = () => {
    file = box.files[0];
    field('filename').value = file?.name ?? '';
    field('size').value = file?.size ?? '';
    document.getElementById('file-name').textContent = file?.name ?? '';
    document.getElementById('file-pick').textContent = file ? 'Choose another file' : 'Choose a file';
    if (file) document.getElementById('file-help').textContent = size(file.size);
  };
  if (file) { // after a mistake
    const again = new DataTransfer();
    again.items.add(file);
    box.files = again.files;
  }
  if (box.files.length) chosen();
  box.addEventListener('change', chosen);
  form.querySelector('[type=submit]').hidden = false;
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (form.dataset.sent) return; // app.js sets it, but only after this
    field('file_modified_at').value = modified(box.files[0]);
    const button = form.querySelector('[type=submit]'), silent = document.getElementById('silent');
    button.setAttribute('aria-busy', 'true');
    try {
      const answer = await fetch(form.action, { method: 'POST', body: new URLSearchParams(new FormData(form)) });
      show(answer, new DOMParser().parseFromString(await answer.text(), 'text/html'));
    } catch {
      silent.hidden = false;
      silent.focus();
      button.removeAttribute('aria-busy');
      delete form.dataset.sent;
    }
  });
};

const show = (answer, page) => {
  const next = page.getElementById('upload');
  if (!next) { // an error page, or the sign-in
    if (answer.redirected) location.reload();
    else document.querySelector('main').replaceWith(page.querySelector('main'));
    return;
  }
  area.replaceChildren(...next.childNodes);
  if (answer.redirected) history.replaceState(null, '', answer.url); // a reload then offers to continue
  area.querySelectorAll('.picker').forEach(startPicker);
  start();
  area.querySelector('[autofocus], .transfer h2')?.focus();
};

const startTransfer = (transfer) => {
  const at = (id) => document.getElementById(id), bar = transfer.querySelector('progress');
  const be = (what) => {
    transfer.hidden = false;
    transfer.classList.toggle('stopped', what !== 'running');
    transfer.querySelectorAll('[data-when]').forEach((e) => { e.hidden = !e.dataset.when.split(' ').includes(what); });
    area.querySelector('.notice[data-shown]')?.remove();
  };

  // Opens the page of the file if the upload is complete or cancelled. Its answer may have been lost.
  const over = async () => {
    const now = await fetch(transfer.dataset.to.replace(/\/content$/, '')).then((r) => r.json()).catch(() => ({}));
    if (!now.state || now.state === 'RECEIVING') return false;
    location.replace(transfer.dataset.file);
    return true;
  };

  const refused = async (request) => {
    let body = {};
    try { body = JSON.parse(request.responseText); } catch { /* not from Packstation, such as a proxy */ }
    const code = { 401: 'signed_out', 413: 'too_large' }[request.status] ?? body.limit?.name ?? body.code;
    if (code === 'state_conflict' && await over()) return; // else its time is over
    const known = area.querySelector(`[data-answer="${CSS.escape(code ?? '')}"]`) ?? area.querySelector(`[data-answer=${request.status === 503 ? 'busy' : 'failed'}]`);
    const notice = known.content.firstElementChild.cloneNode(true);
    const fill = (name, text) => notice.querySelectorAll(`[data-${name}]`).forEach((e) => { e.textContent = text; });
    const short = (n) => size(n ?? 0).replace(/(\.\d*?)0+ /, '$1 ').replace('. ', ' ');
    fill('used', short(body.limit?.used));
    fill('max', short(body.limit?.max));
    fill('message', body.message);
    if (body.correlation_id) fill('request', body.correlation_id);
    else notice.querySelector('[data-request]')?.parentElement.remove();
    notice.dataset.shown = '';
    notice.querySelector('[data-again]')?.addEventListener('click', send);
    transfer.hidden = true;
    transfer.after(notice);
    notice.focus();
  };

  const send = () => {
    const request = new XMLHttpRequest(), began = performance.now();
    let sent = 0, drawn = -Infinity;
    const draw = () => {
      const now = performance.now(), share = file.size ? sent / file.size : 1, seconds = (now - began) / 1000;
      bar.value = Math.floor(share * 100);
      at('percent').textContent = `${bar.value}%`;
      if (now - drawn < 1000 && sent < file.size) return; // the time would jump
      drawn = now;
      const left = seconds * (1 / share - 1) / 60;
      at('amount').textContent = part(sent, file.size) + (seconds < 3 || !sent || sent === file.size ? '' : left < 1 ? ', less than a minute left' : `, about ${Math.round(left)} min left`);
    };
    be('running');
    draw();
    request.open('PUT', transfer.dataset.to);
    request.setRequestHeader('Content-Type', 'application/octet-stream');
    request.upload.addEventListener('progress', (e) => { sent = Math.min(e.loaded, file.size); draw(); });
    request.addEventListener('load', () => {
      sending = null;
      if (request.status === 200) location.replace(transfer.dataset.file);
      else if (request.status === 400) stopped(sent);
      else refused(request);
    });
    request.addEventListener('error', () => { sending = null; stopped(sent); });
    sending = request;
    request.send(file);
  };

  const stopped = async (sent) => {
    if (await over()) return;
    be('stopped');
    at('stopped').textContent = `Stopped at ${size(sent)}`;
    transfer.querySelector('[data-again]').focus();
  };

  transfer.querySelector('[data-again]').addEventListener('click', send);
  at('file').addEventListener('change', (e) => {
    const picked = e.target.files[0];
    at('other').hidden = !picked || picked.name === transfer.dataset.name;
    if (picked?.name === transfer.dataset.name) { file = picked; send(); }
  });
  transfer.querySelector('form').addEventListener('submit', () => { sending?.abort(); sending = null; });
  if (file) send();
  else be('choose');
};

const start = () => {
  const form = area.querySelector('.form'), transfer = area.querySelector('.transfer');
  if (form) startForm(form);
  if (transfer) startTransfer(transfer);
};
start();
const over = (e, yes) => e.target.closest?.('.drop')?.classList.toggle('over', yes);
addEventListener('dragenter', (e) => { if (e.dataTransfer.types.includes('Files')) over(e, true); });
for (const type of ['dragleave', 'drop']) addEventListener(type, (e) => over(e, false));
// The browser would open a file that is dropped next to the area, and the form would be gone.
for (const type of ['dragover', 'drop']) addEventListener(type, (e) => {
  if (e.target.matches?.('[type=file]') || !e.dataTransfer.types.includes('Files')) return;
  e.preventDefault();
  e.dataTransfer.dropEffect = 'none';
});
addEventListener('beforeunload', (e) => { if (sending) e.preventDefault(); });
