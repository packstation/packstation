-- What the pages show and what cannot be made through them: files in every state, and workers that have joined.
SET session_replication_role = replica; -- without foreign keys: some references lead nowhere

INSERT INTO components (id, kind, name, scanners, created_at, joined_at, certificate_expires_at, used_at, used_from) VALUES
  ('cmp_1', 'worker', 'scan-1', '{clamav}', now() - interval '30 days', now() - interval '29 days', now() + interval '20 days', now(), '192.0.2.10'),
  ('cmp_2', 'worker', 'scan-2', '{clamav,yara}', now() - interval '60 days', now() - interval '40 days', now() - interval '2 days', now() - interval '4 days', '192.0.2.11'),
  ('cmp_3', 'worker', 'scan-3', '{macros}', now() - interval '30 days', now() - interval '25 days', now() + interval '4 days', now() - interval '26 hours', '2001:db8:85a3:12:34:8a2e:370:7334'),
  ('cmp_4', 'worker', 'scan-host-with-a-very-long-name-in-the-second-building.example', '{clamav,yara,macros,archive-depth,secrets.scan_v2}', now() - interval '5 hours', NULL, NULL, NULL, NULL),
  ('cmp_5', 'worker', 'scan-5', '{clamav,yara,secrets.scan_v2}', now() - interval '30 days', now() - interval '25 days', now() + interval '20 days', now(), '192.0.2.15');
UPDATE components SET said = jsonb_build_object('clamav', jsonb_build_object('works', true, 'signature_time', now() - CASE id WHEN 'cmp_1' THEN interval '6 hours' ELSE interval '9 days' END),
  'yara', jsonb_build_object('works', false, 'signature_time', now() - interval '1 day'), 'secrets.scan_v2', '{"works": true, "signature_time": null}'::jsonb) WHERE id IN ('cmp_1', 'cmp_2', 'cmp_5');

-- Uma may also release what the group finance uploads, and nothing else.
INSERT INTO sources (issuer, prefix, claim) VALUES ('https://sso.example.org', 'sso:', '');
INSERT INTO users (id, issuer, subject, username, name, email) VALUES
  ('usr_lena', 'https://old.example.org', 'lena', NULL, 'Lena Vogt', NULL), -- this provider is not configured any more
  ('usr_james', 'https://sso.example.org', 'james', 'james.okafor', 'James Okafor', 'james.okafor@finance.example'),
  ('usr_robert', 'https://sso.example.org', 'robert', 'robert.klein', 'Robert Klein', 'Rob@example.org'), -- the same person as the releaser
  ('usr_ruiz', 'https://sso.example.org', 'ruiz', 'm.ruiz', 'tomas', 'm.ruiz@lab.invalid'), -- called like the username of somebody else
  ('usr_tomas', 'local', 'tomas', 'tomas', 'Tomás Oliveira', NULL); -- without an address, this can be the releaser
INSERT INTO local_users (user_id, password, secret) VALUES ('usr_tomas', 'x', 'x');
INSERT INTO user_addresses (address, user_id) SELECT a, id FROM users, LATERAL (VALUES (lower(email)), ('an-earlier-address-that-is-very-long.' || lower(email))) v (a) WHERE email IS NOT NULL ON CONFLICT DO NOTHING;
INSERT INTO groups (name, id, display_name, seen) VALUES
  ('finance', 'grp_finance', NULL, true), ('finance-leads', 'grp_leads', 'Finance leads', true),
  ('staff', 'grp_staff', NULL, true), ('auditors', 'grp_auditors', NULL, true),
  ('company/departments/very-long-department-name/platform-engineering-and-operations', 'grp_long', NULL, true);
INSERT INTO groups (name, id, display_name, seen) VALUES ('local:site-team', 'grp_site', 'Site team', false);
INSERT INTO group_members (id, group_name, user_id) SELECT 'mem_' || subject, 'local:site-team', id FROM users WHERE id IN ('usr_james', 'usr_robert', 'usr_tomas');
INSERT INTO roles (id, name, description, permissions) VALUES
  ('rol_night', 'Night shift and weekends of the laboratories in the north', 'Releases files on weekends and on public holidays, and confirms them after a restore of the server', '{audit:read,releases:confirm-all,releases:read,submissions:read,submissions:release,submissions:release-own}'),
  ('rol_free', 'Scanner operator', '', '{components:manage}'); -- nobody has it
INSERT INTO grants (id, role, group_name) VALUES ('grt_night', 'rol_night', 'finance-leads');
INSERT INTO grants (id, role, user_id, from_groups, from_users)
SELECT 'grt_limited', 'releaser', id, '{finance}', '{}' FROM users WHERE email = 'uma@example.org';

-- James has no sign-in left, and one is running, so that a reset is refused.
INSERT INTO directory_attempts (directory, entry, used, strangers, until, allowed, quiet) VALUES ('https://sso.example.org', 'james', 6, 6, now() + interval '1 day', 5, '1 hour');

CREATE TEMP TABLE files AS
SELECT 'sub_' || lower(replace(state, '_', '')) AS id, u.id AS uploader, f.name, f.state, f.reason, now() - age::interval AS created_at
FROM users u, (VALUES
  ('RECEIVING', 'notes.txt', NULL, '10 minutes'),
  ('QUARANTINED', 'data set.zip', NULL, '20 minutes'),
  ('INSPECTING', 'site-export.zip', NULL, '30 minutes'),
  ('INSPECTION_FAILED', 'driver.msi', 'clamav could not scan the file.', '2 hours'),
  ('PENDING_RELEASE', 'human-genome-assembly_T2T-CHM13v2.0_research-cologne_2026-12-27_final_v3.tar.zst', NULL, '26 hours'),
  ('RELEASING', 'firmware.bin', NULL, '1 day'),
  ('RELEASED', 'measurements-january.csv', NULL, '3 days'),
  ('REJECTED', 'budget.xlsx', 'The sheet has personal data. Remove column C and upload it again.', '4 days'),
  ('CANCELLED', 'photos.tar', 'The upload was not complete in time.', '5 days'),
  ('REVOKED', 'old-firmware.bin', 'A newer version is out', '9 days'),
  ('EXPIRED', 'invitation.pdf', NULL, '90 days')
) AS f (state, name, reason, age)
WHERE u.email = 'uma@example.org';

INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_audience, requested_destinations, created_at, state, state_reason, state_changed_at)
SELECT id, uploader, '{research}', name, '{"uploader": true, "groups": ["research"]}', '{central}', created_at, state, reason, created_at + interval '9 minutes'
FROM files;

INSERT INTO objects (id, submission_id, digest, bytes, storage_key)
SELECT 'obj_' || id, id, encode(sha256(id::bytea), 'hex'), 1420000000, id FROM files WHERE state NOT IN ('RECEIVING', 'CANCELLED');

-- More for Shipments: other uploaders, a misleading name, no audience, many groups, every result of a scan.
INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_audience, requested_destinations, created_at, state, state_reason, state_changed_at) VALUES
  ('sub_more0', 'usr_robert', '{staff}', 'badge-photos.zip', '{"groups": ["staff"]}', '{central}', now() - interval '9 hours', 'PENDING_RELEASE', NULL, now()),
  ('sub_more1', 'usr_tomas', '{staff}', 'driver-package-signed.exe', '{"groups": ["staff"]}', '{central}', now() - interval '28 hours', 'PENDING_RELEASE', NULL, now()),
  ('sub_more2', 'usr_james', '{finance}', U&'invoice\202Efdp.exe', '{"groups": ["finance"]}', '{central}', now() - interval '55 minutes', 'PENDING_RELEASE', NULL, now()),
  ('sub_more3', 'usr_lena', '{finance,finance-leads,staff,auditors,company/departments/very-long-department-name/platform-engineering-and-operations}', 'audit-evidence.zip', '{"uploader": true, "groups": ["auditors", "finance", "finance-leads", "research", "staff"]}', '{central}', now() - interval '3 hours', 'PENDING_RELEASE', NULL, now()),
  ('sub_more4', 'usr_james', '{staff}', 'nightly-build-4412.tar.zst', NULL, '{central}', now() - interval '8 minutes', 'PENDING_RELEASE', NULL, now()),
  ('sub_more5', 'usr_james', '{staff}', 'terrain-maps-north.tar', '{"groups": ["research"]}', '{central}', now() - interval '6 hours', 'RELEASE_FAILED', 'The copy did not match.', now()),
  ('sub_more6', 'usr_james', '{finance}', 'helper.exe', '{"groups": ["finance"]}', '{central}', now() - interval '2 days', 'REJECTED', 'clamav found malware. The policy does not allow the release.', now()),
  ('sub_more7', 'usr_james', '{finance}', 'sensor-logs-2026-12.tar.gz', '{"groups": ["finance"]}', '{central}', now() - interval '4 hours', 'INSPECTION_FAILED', 'clamav could not scan the file.', now()),
  ('sub_more8', 'usr_james', '{finance}', 'plate-scans.zip', '{"groups": ["finance"]}', '{central}', now() - interval '5 hours', 'INSPECTING', NULL, now()),
  ('sub_morefound', 'usr_tomas', '{staff}', 'field-notes.docm', '{"groups": ["research"]}', '{central}', now() - interval '30 hours', 'RELEASED', NULL, now()), -- for the submitter, not clean
  ('sub_moregap', 'usr_tomas', '{staff}', 'field-photos-and-videos_north-station_2026-12_with-a-long-name-for-the-list.zip', '{"groups": ["research"]}', '{central}', now() - interval '31 hours', 'RELEASED', NULL, now()),
  ('sub_more9', 'usr_james', '{finance}', 'ledger.ods', '{"groups": ["finance"]}', '{central}', now() - interval '7 hours', 'INSPECTION_FAILED', 'clamav scanned the file with signatures that are too old.', now());
INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_audience, requested_destinations, created_at, state, state_changed_at) -- the releaser's own
SELECT 'sub_moreown', id, '{research}', 'calibration-tables.csv', '{"groups": ["research"]}', '{central}', now() - interval '2 hours', 'PENDING_RELEASE', now() FROM users WHERE email = 'rob@example.org' AND id <> 'usr_robert';
INSERT INTO objects (id, submission_id, digest, bytes, storage_key)
SELECT 'obj_' || id, id, encode(sha256(id::bytea), 'hex'), 48210932, id FROM submissions WHERE id LIKE 'sub_more%';

-- The way of each file, one minute for each step, and the scans on it. A round is the minute when its scans started.
CREATE TEMP TABLE ways AS
SELECT s.id, s.created_at, s.state_reason AS reason, string_to_array(CASE
  WHEN s.id IN ('sub_more1', 'sub_pendingrelease', 'sub_more8') THEN 'RECEIVING QUARANTINED INSPECTING INSPECTION_FAILED QUARANTINED INSPECTING'
    || CASE s.state WHEN 'INSPECTING' THEN '' ELSE ' EVALUATING PENDING_RELEASE' END
  WHEN s.state = 'RECEIVING' THEN 'RECEIVING'
  WHEN s.state = 'CANCELLED' THEN 'RECEIVING CANCELLED'
  WHEN s.state = 'QUARANTINED' THEN 'RECEIVING QUARANTINED'
  WHEN s.state = 'INSPECTING' THEN 'RECEIVING QUARANTINED INSPECTING'
  WHEN s.id IN ('sub_inspectionfailed', 'sub_more7') THEN 'RECEIVING QUARANTINED INSPECTING INSPECTION_FAILED'
  WHEN s.id = 'sub_rejected' THEN 'RECEIVING QUARANTINED INSPECTING EVALUATING PENDING_RELEASE REJECTED'
  WHEN s.state = 'RELEASING' THEN 'RECEIVING QUARANTINED INSPECTING EVALUATING PENDING_RELEASE RELEASING'
  WHEN s.state = 'RELEASE_FAILED' THEN 'RECEIVING QUARANTINED INSPECTING EVALUATING PENDING_RELEASE RELEASING RELEASE_FAILED'
  WHEN s.id IN ('sub_morefound', 'sub_moregap') THEN 'RECEIVING QUARANTINED INSPECTING EVALUATING PENDING_RELEASE RELEASING RELEASED'
  WHEN s.state = 'RELEASED' THEN 'RECEIVING QUARANTINED INSPECTING EVALUATING RELEASING RELEASED'
  WHEN s.state IN ('REVOKED', 'EXPIRED') THEN 'RECEIVING QUARANTINED INSPECTING EVALUATING RELEASING RELEASED ' || s.state
  ELSE 'RECEIVING QUARANTINED INSPECTING EVALUATING ' || s.state END, ' ') AS states
FROM submissions s;

CREATE TEMP TABLE scans (submission text, round int, scanner text, status text, error text, verdict text, finding text, gap text);
INSERT INTO scans VALUES
  ('sub_inspectionfailed', 1, 'clamav', 'failed', 'There was no answer in time.', NULL, NULL, NULL),
  ('sub_inspecting', 1, 'clamav', 'waiting', 'There was no answer in time.', NULL, NULL, NULL),
  ('sub_quarantined', 1, 'clamav', 'waiting', NULL, NULL, NULL, NULL),
  ('sub_pendingrelease', 1, 'clamav', 'failed', 'There was no answer in time.', NULL, NULL, NULL),
  ('sub_pendingrelease', 4, 'clamav', 'finished', NULL, 'CLEAN', NULL, NULL),
  ('sub_more1', 1, 'clamav', 'finished', NULL, 'SUSPICIOUS', 'Heuristics.PE.PackedSection', NULL),
  ('sub_more1', 1, 'yara', 'failed', 'The connection was lost.', NULL, NULL, NULL),
  ('sub_more1', 4, 'clamav', 'finished', NULL, 'CLEAN', NULL, NULL),
  ('sub_more1', 4, 'yara', 'finished', NULL, 'CLEAN', NULL, NULL),
  ('sub_more2', 1, 'clamav', 'finished', NULL, 'SUSPICIOUS', 'Heuristics.Phishing.Email.SpoofedDomain.With.A.Very.Long.Name.And-No-Spaces-To-Break-It-Between-Lines', NULL),
  ('sub_more3', 1, 'clamav', 'finished', NULL, 'UNKNOWN', 'Heuristics.Encrypted.Zip', 'Encrypted content'),
  ('sub_more3', 1, 'yara', 'finished', NULL, 'CLEAN', NULL, NULL),
  ('sub_morefound', 1, 'clamav', 'finished', NULL, 'SUSPICIOUS', 'Heuristics.OLE2.ContainsMacros', NULL),
  ('sub_moregap', 1, 'clamav', 'finished', NULL, 'UNKNOWN', NULL, 'Content above 2 GB'),
  ('sub_more6', 1, 'clamav', 'finished', NULL, 'MALICIOUS', 'Win.Trojan.Sample-1024', NULL),
  ('sub_more7', 1, 'clamav', 'failed', 'The stored file has changed.', NULL, NULL, NULL),
  ('sub_more7', 1, 'yara', 'finished', NULL, 'CLEAN', NULL, NULL),
  ('sub_more8', 1, 'clamav', 'failed', 'There was no answer in time.', NULL, NULL, NULL),
  ('sub_more8', 4, 'clamav', 'running', 'The connection was lost.', NULL, NULL, NULL),
  ('sub_more8', 4, 'yara', 'finished', NULL, 'CLEAN', NULL, NULL);
INSERT INTO scans SELECT id, 1, 'clamav', 'finished', NULL, 'CLEAN', NULL, NULL FROM ways WHERE 'EVALUATING' = ANY (states) AND id NOT IN (SELECT submission FROM scans);

INSERT INTO jobs (id, submission_id, uploader, kind, scanner, status, attempts, error, holder, taken_at, held_until, run_after, created_at)
SELECT 'job_' || submission || round || scanner, submission, (SELECT uploader FROM submissions s WHERE s.id = submission), 'scan', scanner, status, CASE status WHEN 'failed' THEN 3 WHEN 'running' THEN 2 ELSE 1 END, error,
  CASE scanner WHEN 'clamav' THEN 'cmp_1' ELSE 'cmp_2' END, now(), now() + interval '1 day', now() + interval '1 day', created_at + round * interval '1 minute'
FROM scans JOIN ways ON id = submission;
-- The last attempt has the state of the scan. Before it, the worker stopped responding, then was restarted.
INSERT INTO scan_attempts (job_id, attempt, worker, started_at, ended_at, outcome, error)
SELECT id, n, holder, created_at + n * interval '1 minute', CASE WHEN n < attempts OR status <> 'running' THEN created_at + (n + 1) * interval '1 minute' END,
  CASE WHEN n < attempts THEN (ARRAY['lost', 'returned'])[n] WHEN status = 'waiting' THEN CASE WHEN error IS NULL THEN 'returned' ELSE 'failed' END WHEN status <> 'running' THEN status END,
  CASE WHEN n = 1 AND attempts > 1 THEN 'There was no answer in time.' WHEN n = attempts AND status <> 'running' THEN error END
FROM jobs, generate_series(1, attempts) n WHERE kind = 'scan';
INSERT INTO evidence (id, job_id, verdict, findings, coverage_gaps, digest, bytes, adapter_version, engine_version, signature_version, signature_time, started_at, finished_at)
SELECT 'evd_' || submission || round || scanner, 'job_' || submission || round || scanner, verdict,
  CASE WHEN finding IS NULL THEN '[]' ELSE jsonb_build_array(jsonb_build_object('code', finding, 'summary', finding)) END,
  CASE WHEN gap IS NULL THEN '{}' ELSE ARRAY[gap] END, o.digest, o.bytes, '1.0.0', '1.4.3', '27861',
  w.created_at - CASE submission WHEN 'sub_more9' THEN interval '9 days' ELSE interval '5 hours' END,
  w.created_at + (round + 1) * interval '1 minute', w.created_at + (round + 2) * interval '1 minute'
FROM scans JOIN ways w ON w.id = submission JOIN objects o ON o.submission_id = submission WHERE verdict IS NOT NULL;

-- As many findings as a result can have.
UPDATE evidence SET findings = findings || (SELECT jsonb_agg(jsonb_build_object('code', 'Heuristics.Archive.Member-' || n || '.Suspicious', 'summary', n::text)) FROM generate_series(1, 99) n)
WHERE job_id IN ('job_sub_more21clamav', 'job_sub_more31clamav');
INSERT INTO evaluations (id, submission_id, for_release, policy_version, digest, uploader_groups, group_members, audience, destinations, outcome, reason_code, reason_scanner, reason_rule, valid_until, evaluated_at, expire_after)
SELECT 'evl_' || s.id, s.id, false, 1, o.digest, s.uploader_groups, '{}', s.requested_audience, s.requested_destinations,
  CASE WHEN s.id = 'sub_more6' THEN 'DENY' WHEN s.id = 'sub_more9' THEN 'INDETERMINATE' WHEN s.state IN ('RELEASED', 'REVOKED', 'EXPIRED') AND s.id NOT LIKE 'sub_more%' THEN 'ALLOW_AUTOMATIC' ELSE 'REQUIRE_APPROVAL' END,
  CASE WHEN s.id = 'sub_more6' THEN 'malicious' WHEN s.id = 'sub_more9' THEN 'signatures_too_old' WHEN s.id IN ('sub_more1', 'sub_more2', 'sub_morefound') THEN 'suspicious' WHEN s.id IN ('sub_more3', 'sub_moregap') THEN 'unknown'
    WHEN s.id IN ('sub_more4', 'sub_pendingrelease') THEN 'default' ELSE 'rule' END,
  CASE WHEN s.id IN ('sub_more1', 'sub_more2', 'sub_more3', 'sub_more6', 'sub_more9', 'sub_morefound', 'sub_moregap') THEN 'clamav' END,
  CASE WHEN s.id NOT IN ('sub_more1', 'sub_more2', 'sub_more3', 'sub_more4', 'sub_more6', 'sub_more9', 'sub_morefound', 'sub_moregap', 'sub_pendingrelease') THEN 'research-to-itself' END,
  s.created_at + interval '7 days', s.created_at + interval '6 minutes', 86400
FROM submissions s JOIN ways w ON w.id = s.id JOIN objects o ON o.submission_id = s.id WHERE 'EVALUATING' = ANY (w.states);
INSERT INTO evaluation_evidence (evaluation_id, evidence_id)
SELECT 'evl_' || submission, 'evd_' || submission || round || scanner FROM scans JOIN ways ON id = submission WHERE verdict IS NOT NULL AND 'EVALUATING' = ANY (states);

INSERT INTO authorizations (id, evaluation_id, releaser, expires_at)
SELECT 'aut_' || id, 'evl_' || id, 'usr_james', now() + interval '30 days' FROM submissions WHERE state IN ('RELEASING', 'RELEASE_FAILED');
INSERT INTO jobs (id, submission_id, uploader, kind, authorization_id, status, attempts, error, holder, taken_at, held_until, created_at)
SELECT 'job_' || id || 'copy', id, uploader, 'release', 'aut_' || id, CASE state WHEN 'RELEASING' THEN 'running' ELSE 'failed' END, CASE state WHEN 'RELEASING' THEN 1 ELSE 3 END, state_reason,
  'cmp_2', now(), now() + interval '1 day', created_at + interval '7 minutes'
FROM submissions WHERE state IN ('RELEASING', 'RELEASE_FAILED');
SET session_replication_role = origin; -- a trigger lists the releases for each recipient
INSERT INTO authorizations (id, evaluation_id, releaser, policy_rule, reason, expires_at)
SELECT 'aut_' || id, 'evl_' || id, CASE WHEN id LIKE 'sub_more%' THEN 'usr_james' END, CASE WHEN id NOT LIKE 'sub_more%' THEN 'research-to-itself' END, CASE WHEN id LIKE 'sub_more%' THEN 'Checked by hand' END, CASE state WHEN 'EXPIRED' THEN created_at ELSE now() END + interval '30 days' FROM submissions WHERE state IN ('RELEASED', 'REVOKED', 'EXPIRED');
-- The store has none of these files. For the active one it looks, and that needs a possible key: 26 characters of A-Z and 2-7.
INSERT INTO releases (id, submission_id, authorization_id, storage_key, released_at, status, status_changed_at, expires_at)
SELECT 'rel_' || replace(s.id, '_', ''), s.id, a.id, CASE s.state WHEN 'RELEASED' THEN translate(upper(left(md5(s.id), 26)), '0189', 'GHIJ') ELSE 'none/' || s.id END, s.created_at + interval '8 minutes', CASE s.state WHEN 'RELEASED' THEN 'active' ELSE lower(s.state) END, s.state_changed_at, a.expires_at
FROM submissions s JOIN authorizations a ON a.id = 'aut_' || s.id WHERE s.state IN ('RELEASED', 'REVOKED', 'EXPIRED');
SET session_replication_role = replica;

-- The last change is by a person if only a person can make it, and so is a new scan.
INSERT INTO audit_events (id, time, actor_type, actor_id, actor_name, actor_source, action, result, submission_id, old_state, new_state, evaluation_id, reason, correlation_id)
SELECT 'evt_' || w.id || n, w.created_at + (n - 1) * interval '1 minute', CASE WHEN by_person THEN 'user' ELSE 'system' END,
  CASE WHEN by_person THEN 'usr_james' END, CASE WHEN by_person THEN 'James Okafor' END, CASE WHEN by_person THEN 'https://sso.example.org' END,
  CASE WHEN n = 1 THEN 'submission.create'
    WHEN states[n - 1] = 'RECEIVING' AND states[n] = 'QUARANTINED' THEN 'submission.store' WHEN states[n - 1] IN ('INSPECTION_FAILED', 'RELEASE_FAILED') AND states[n] IN ('QUARANTINED', 'RELEASING') THEN 'submission.retry'
    WHEN states[n] = 'QUARANTINED' THEN 'submission.inspect_again'
    WHEN states[n] = 'INSPECTING' THEN 'submission.inspect' WHEN states[n] = 'INSPECTION_FAILED' THEN 'submission.fail_inspection'
    WHEN states[n] = 'EVALUATING' THEN 'submission.evaluate' WHEN states[n] = 'PENDING_RELEASE' THEN 'submission.hold'
    WHEN states[n] = 'RELEASING' THEN 'submission.release' WHEN states[n] = 'RELEASE_FAILED' THEN 'submission.fail_release'
    WHEN states[n] = 'REJECTED' THEN 'submission.reject' WHEN states[n] = 'CANCELLED' THEN 'submission.cancel'
    WHEN states[n] = 'REVOKED' THEN 'release.revoke' WHEN states[n] = 'EXPIRED' THEN 'release.expire' ELSE 'release.create' END,
  'ok', w.id, states[n - 1], states[n], CASE WHEN states[n - 1] = 'EVALUATING' THEN 'evl_' || w.id END,
  CASE WHEN n = cardinality(states) THEN reason END, 'pages'
FROM ways w, LATERAL generate_subscripts(states, 1) n,
  LATERAL (SELECT states[n] = 'REVOKED' OR coalesce(states[n - 1] = 'PENDING_RELEASE' OR states[n - 1] = 'INSPECTION_FAILED', false) AS by_person) p
ORDER BY w.created_at, w.id, n;

-- More than one page of the audit log.
INSERT INTO audit_events (id, time, actor_type, actor_id, actor_name, actor_source, action, result, reason, correlation_id)
SELECT 'evt_' || i, now() - i * interval '1 hour', 'user', 'usr_gone', 'Eve Example', 'https://sso.example.org', 'session.create', 'refused', 'The account is blocked', 'pages'
FROM generate_series(1, 60) i;

-- A question of every type, and answers to them.
INSERT INTO form_versions (version, created_by, fields) SELECT 2, id, '[
  {"id": "classification", "label": "Classification", "help": "As in the information security policy", "type": "choice", "choices": ["Public", "Internal", "Confidential, only for people who have a contract with the research department"], "required": true},
  {"id": "personal_data", "label": "Does the file contain personal data, or anything that can identify a person together with other data?", "help": null, "type": "yes_no", "choices": null, "required": true},
  {"id": "ticket", "label": "Change ticket", "help": "For example CHG-12345", "type": "text", "choices": null, "required": false},
  {"id": "delete_on", "label": "Delete on", "help": null, "type": "date", "choices": null, "required": false}]'
FROM users WHERE email = 'ada@example.org';
UPDATE submissions SET form_version = 2, answers = '{"classification": "Internal", "personal_data": false, "ticket": "https://tickets.example.org/browse/A-VERY-LONG-PROJECT-NAME-12345?focusedCommentId=1234567890"}'
WHERE id IN ('sub_pendingrelease', 'sub_more1');
