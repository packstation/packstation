// The pages work without these files. They make them nicer to use. Each file is about one subject, and this one starts them. They reach the browser as one file, app.js.

// What belongs to one page. It runs again when a form has put another page in its place, and for a question that was put on the page.
function startPage(part = document) {
  startCopyButtons(part);
  startCharts(part);
  startLists();
  startQuestion(part);
  startLive(part);
  startSignIn(part);
  startLongForms(part);
  startPasswords(part);
  startSearch(part);
  startRelease(part);
  startResponsible(part);
  startLimits(part);
  startDraft(part);
  startDownloads(part);
  startPermissions(part);
  startUnsaved(part);
}
startPage();
fresh();
