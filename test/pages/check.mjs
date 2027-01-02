// Opens every page that a link leads to, as an administrator, a releaser, a submitter and signed out, and the answers to forms.
// look.mjs says what is checked on each of them, and the other files have the checks for one subject each.
//
// scripts/test-pages.sh starts it with these variables: CHROME is the browser, PROFILE an empty folder for it, URL the address of
// Packstation, AXE the file of axe-core, and RESTORE a command that turns on restore mode.
//
// The order counts, because the steps change what later pages show. Each step opens the page that it needs, unless it says so.
import { forgetSignIn, problems } from './browser.mjs';
import { LOOKS, pages, walk } from './look.mjs';
import { send, signIn } from './steps.mjs';
import * as access from './access.mjs';
import * as drafts from './drafts.mjs';
import * as navigation from './navigation.mjs';
import * as officer from './security-officer.mjs';
import * as questions from './questions.mjs';
import * as releases from './releases.mjs';
import * as restore from './restore.mjs';
import * as search from './search-boxes.mjs';
import * as signInPages from './sign-in.mjs';
import * as uploads from './uploads.mjs';

const AT_LEAST = 250; // pages. Fewer mean that the test has lost its way.

// Lists the problems at the end, and also if an error ends the test before.
let finished = false;
process.on('exit', () => {
  for (const [what, where] of [...problems].sort()) console.log(`${what}\n  ${where.length} times, for example ${where[0]}\n`);
  console.log(`${pages} pages, ${pages * LOOKS.length} looks, ${problems.size} problems${finished ? '' : ' until an error ended the test'}`);
});

// --- Ada, an administrator

await signIn('ada');
await access.emptyFormsNameTheirMistakes();
const setupCode = await access.createOneOfEach();

await search.enterWaitsForTheAnswer('/access/new', 'user', 'rob', 'ert', 'Robert Klein');
await search.enterWaitsForTheAnswer('/access/new', 'group', 'research', '/admins', 'research/admins');
await search.enterWaitsForTheAnswer('/files/new', 'for', 'fi', 'nance', 'finance');
await search.enterWaitsForTheAnswer('/files/sub_pendingrelease?release', 'audience', 'rob', 'ert', 'Robert Klein');
await search.enterChoosesNone('/access/new', 'user', 'example');
await search.enterChoosesTheOnlyOne('/access/new', 'user', 'robert');
await search.enterChoosesNone('/access/new', 'user', 'tomas'); // the username of one and the name of another
await search.enterChoosesNone('/access/new', 'group', 'nobody-has-seen-it', 'one'); // "Use exactly ..."
await search.enterChoosesNone('/files/new', 'for', 'res');
await search.enterChoosesTheOnlyOne('/files/new', 'for', 'staf');
await search.searchAfterTheSession();
await releases.lineBesideRelease();
await search.enterChoosesNone('/files/sub_pendingrelease?release', 'audience', 'example');

await navigation.firstTabSkipsToTheContent();
await send('ada', '/access/new?user=usr_robert&role=submitter', { user_chosen: '{"id":"usr_nobody","title":"Nobody"}' });
await navigation.mistakeLeadsToItsField();
await access.clickBesideACheckBoxDoesNothing();
await search.emptyBoxOffersOwnGroups('/files/new', 'for');
await access.secondClickTakesTheTickBack();
await send('ada', '/access/roles/new'); // mistakes

await walk('ada', '/access/roles/new?from=releaser', '/access/roles/rol_night/edit', '/access/roles/rol_free', '/access/roles/rol_free?delete',
  '/', '/queue', '/queue/retry', '/queue/all', '/queue/scans', '/workers/cmp_1', '/workers/cmp_1?failed=1', '/workers/cmp_1?remove', '/workers/cmp_4',
  '/statistics', '/statistics?period=24h', '/statistics?period=30d', '/queue/scans?verdict=UNSUPPORTED&until=2020-01-01', '/queue?by=fin', '/queue?file=nothing',
  '/access', '/access/groups', '/access/users', '/access/accounts', '/audit', '/policy', '/policy/edit', '/compliance', '/approval', '/workers',
  '/access/users?q=nobody', '/no-such-page');

const eventsOfAFile = await navigation.backFromAFile();
await navigation.scansLeadToTheirPlace();
await navigation.backFromGroupsAndUsers();
await navigation.backToTheSamePlace(
  { path: '/audit', link: '.event a[href^="/files/"]', opens: '.table tr[id]:has(a.fn) .row-link' },
  { path: '/audit', link: 'a.fn' },
  { path: '/queue/all', link: '.row-link' },
  { path: '/queue/all', link: '.row-link', searches: 'a' },
  { path: '/queue/scans', link: '.row-link' },
  { path: '/access/users', link: 'td a.row-link', question: '#edit' },
  { path: '/access/groups', link: 'td a.row-link', question: '#rename' },
);
await navigation.barAndNavigationStayInView();
await navigation.menusLeadToTheSamePages();
await navigation.menusFollowTheLastClick();
await navigation.menusLoadThePage();
await navigation.menuKeepsItsPlace();
await navigation.listsChangeInTheirPlace();
await navigation.stateAppliesAtOnce();
await navigation.otherAnswersLoadThePage();
await navigation.eventsOpenInTheirPlace();
await navigation.backAfterAChangeInItsPlace();
await uploads.copyButtons();
await navigation.backFromAuditAndFromNowhere(eventsOfAFile);
await navigation.backFromAssignRole();

await drafts.policyWithFields();
await drafts.policyAsText();
await drafts.parcelForm();
await drafts.draftSurvivesTrouble();
await drafts.twoClicksCountOnce();

await questions.questionSurvivesTrouble('/access/groups', '#add');
await search.escapeClosesOneAfterTheOther();
await search.buttonsWorkBesideAnOpenList();
await search.longListFits();
await access.revokingTokensIsOnlyAskedInTime();
await questions.questionSurvivesTrouble('/workers/cmp_1', '#token');
await access.backAfterASecret();
await access.focusStaysInTheListAfterRemove();
await questions.answerCanBeTheNormalPage();
await questions.questionThatIsOnThePage();
await access.changeOfABuiltInRole();
await access.changeOfACustomRole();
await access.menuOfTheHead();

// --- Rob, a releaser

await signIn('rob');
await walk('rob', '/', '/queue/retry', '/queue/scans', '/access');
await releases.shipmentsSayWhyNot();
await releases.scansAndCopiesAgain();
await releases.filesSayWhyNot();
await releases.releaseAndReject();

// --- Uma, who uploads files

await signIn('uma');
await uploads.emptyUploadNamesItsMistakes();
await uploads.backShowsTheListFromMemory();
await uploads.searchFindsNobody();
await uploads.backAfterAnUpload();
await uploads.backAfterSignOut();
await signIn('uma');
await uploads.receivedFilesShowTheirScan();
await walk('uma', '/', '/queue/retry', '/queue/all', '/parcels', '/downloads', '/files', '/files/new', '/files/sub_receiving/upload');

// --- Nobody is signed in

await forgetSignIn();
await walk('signed out', '/sign-in/local', '/setup', '/setup/done');
await signInPages.signInWithACode();
await signInPages.firstSignIn(setupCode);

// --- After a restore

await signIn('uma');
await navigation.backToTheSamePlace({ path: '/files', link: '.row-link' });
await restore.restoreMode(); // Ada is signed in afterwards
await restore.pausedReleases();

// --- Uma, now a security officer. What she saves changes the pages above, so this comes last.

await officer.assignToUma();
await signIn('uma');
await officer.seesOnlyPolicyAndForms();
await officer.noteAboutOwnGroups();
await officer.pagesOfAnOfficer();
await drafts.savesThePolicy();
await drafts.savesTheParcelForm();
await drafts.savesTheApprovalForm();

finished = true;
if (pages < AT_LEAST) console.log(`Expected at least ${AT_LEAST} pages`);
process.exit(problems.size || pages < AT_LEAST ? 1 : 0);
