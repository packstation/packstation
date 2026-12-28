-- What the pages show and what cannot be made through them: files in every state, and workers that have joined.
SET session_replication_role = replica; -- without foreign keys: some references lead nowhere

INSERT INTO components (id, kind, name, scanners, created_at, joined_at, certificate_expires_at, used_at, used_from) VALUES
  ('cmp_1', 'worker', 'scan-1', '{clamav}', now() - interval '30 days', now() - interval '29 days', now() + interval '20 days', now(), '192.0.2.10'),
  ('cmp_2', 'worker', 'scan-2', '{clamav,yara}', now() - interval '60 days', now() - interval '40 days', now() - interval '2 days', now() - interval '4 days', '192.0.2.11'),
  ('cmp_3', 'worker', 'scan-3', '{macros}', now() - interval '30 days', now() - interval '25 days', now() + interval '4 days', now() - interval '26 hours', '2001:db8:85a3:12:34:8a2e:370:7334'),
  ('cmp_4', 'worker', 'scan-host-with-a-very-long-name-in-the-second-building.example', '{clamav,yara,macros,archive-depth,secrets.scan_v2}', now() - interval '5 hours', NULL, NULL, NULL, NULL);

-- Uma may also release what the group finance uploads, and nothing else.
INSERT INTO users (id, issuer, subject, name, email) VALUES
  ('usr_james', 'https://sso.example.org', 'james', 'James Okafor', 'james.okafor@finance.example'),
  ('usr_tomas', 'https://sso.example.org', 'tomas', 'Tomás Oliveira', NULL);
INSERT INTO groups (name, id, display_name, seen) VALUES
  ('finance', 'grp_finance', NULL, true), ('finance-leads', 'grp_leads', 'Finance leads', true),
  ('staff', 'grp_staff', NULL, true), ('auditors', 'grp_auditors', NULL, true),
  ('company/departments/very-long-department-name/platform-engineering-and-operations', 'grp_long', NULL, true);
INSERT INTO grants (id, role, user_id, from_groups, from_users)
SELECT 'grt_limited', 'releaser', id, '{finance}', '{}' FROM users WHERE email = 'uma@example.org';

CREATE TEMP TABLE files AS
SELECT 'sub_' || lower(state) AS id, u.id AS uploader, f.name, f.state, f.reason, now() - age::interval AS created_at
FROM users u, (VALUES
  ('RECEIVING', 'notes.txt', NULL, '10 minutes'),
  ('QUARANTINED', 'data set.zip', NULL, '20 minutes'),
  ('INSPECTING', 'site-export.zip', NULL, '30 minutes'),
  ('INSPECTION_FAILED', 'driver.msi', 'A scanner did not answer', '2 hours'),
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
SELECT id, uploader, '{research}', name, '{"uploader": true, "groups": ["research"]}', '{main}', created_at, state, reason, created_at + interval '9 minutes'
FROM files;

INSERT INTO objects (id, submission_id, digest, bytes, storage_key)
SELECT 'obj_' || id, id, encode(sha256(id::bytea), 'hex'), 1420000000, id FROM files WHERE state NOT IN ('RECEIVING', 'CANCELLED');

-- More for the release queue: other uploaders, a misleading name, nobody named, many groups.
INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_audience, requested_destinations, created_at, state, state_reason, state_changed_at) VALUES
  ('sub_more1', 'usr_tomas', '{staff}', 'driver-package-signed.exe', '{"groups": ["staff"]}', '{main}', now() - interval '28 hours', 'PENDING_RELEASE', NULL, now()),
  ('sub_more2', 'usr_james', '{finance}', U&'invoice\202Efdp.exe', '{"groups": ["finance"]}', '{main}', now() - interval '55 minutes', 'PENDING_RELEASE', NULL, now()),
  ('sub_more3', 'usr_james', '{finance,finance-leads,staff,auditors,company/departments/very-long-department-name/platform-engineering-and-operations}', 'audit-evidence.zip', '{"uploader": true, "groups": ["auditors", "finance", "finance-leads", "research", "staff"]}', '{main}', now() - interval '3 hours', 'PENDING_RELEASE', NULL, now()),
  ('sub_more4', 'usr_tomas', '{staff}', 'nightly-build-4412.tar.zst', NULL, '{main}', now() - interval '8 minutes', 'PENDING_RELEASE', NULL, now()),
  ('sub_more5', 'usr_tomas', '{staff}', 'terrain-maps-north.tar', '{"groups": ["research"]}', '{main}', now() - interval '6 hours', 'RELEASE_FAILED', 'The copy did not match', now());
INSERT INTO objects (id, submission_id, digest, bytes, storage_key)
SELECT 'obj_' || id, id, encode(sha256(id::bytea), 'hex'), 48210932, id FROM submissions WHERE id LIKE 'sub_more%';

INSERT INTO audit_events (id, time, actor_type, actor_id, actor_name, actor_source, action, result, submission_id, old_state, new_state, reason, correlation_id)
SELECT 'evt_' || id, created_at + interval '9 minutes', 'user', uploader, 'Uma Example', 'https://sso.example.org', 'submission.state_changed', 'ok', id, 'RECEIVING', state, reason, 'pages'
FROM files;
INSERT INTO audit_events (id, time, actor_type, action, result, submission_id, old_state, new_state, reason, correlation_id)
SELECT 'evt_' || id || step, created_at + minutes * interval '1 minute', 'system', 'submission.state_changed', 'ok', id, old, new, CASE new WHEN state THEN state_reason END, 'pages'
FROM submissions, (VALUES (1, 0, NULL, 'RECEIVING'), (2, 1, 'RECEIVING', 'QUARANTINED'), (3, 2, 'QUARANTINED', 'INSPECTING'), (4, 4, 'INSPECTING', 'EVALUATING'), (5, 4, 'EVALUATING', 'PENDING_RELEASE')) AS way (step, minutes, old, new)
WHERE id LIKE 'sub_more%';

-- More than one page of the audit log.
INSERT INTO audit_events (id, time, actor_type, actor_id, actor_name, actor_source, action, result, reason, correlation_id)
SELECT 'evt_' || i, now() - i * interval '1 hour', 'user', 'usr_gone', 'Eve Example', 'https://sso.example.org', 'session.create', 'refused', 'The account is blocked', 'pages'
FROM generate_series(1, 60) i;
