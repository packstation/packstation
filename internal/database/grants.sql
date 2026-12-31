-- What the server may do. {{user}} is its database user. Everything not listed here is refused.
-- Applied after every migration, in one transaction.

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {{user}};

GRANT SELECT ON ALL TABLES IN SCHEMA public TO {{user}};

GRANT INSERT ON
    sources, users, user_addresses, groups, group_members, roles, grants, policy_versions, form_versions, approval_form_versions, submissions, objects, jobs, scan_attempts, evidence, evaluations,
    evaluation_evidence, authorizations, releases, audit_events, audit_export, idempotency_keys,
    sessions, service_accounts, service_tokens, former_responsible, local_users, components, join_tokens,
    directory_attempts, directory_users, search_accounts, refused_contents
TO {{user}};

GRANT UPDATE (cluster_id, database_id, table_id, restored_at, finished_at, several_sources) ON instance TO {{user}};
GRANT UPDATE (issuer, prefix, former_prefix, since, claim, separate, everyone, moved_at, configured_name, successor) ON sources TO {{user}};
GRANT UPDATE (issuer, moved_at, name, username, email, token_groups, token_at, blocked_at, blocked_by, blocked_for, used_at) ON users TO {{user}};
GRANT UPDATE (display_name, seen, orphaned, added, deleted_at) ON groups TO {{user}};
GRANT UPDATE (name, description, permissions, version, updated_at, updated_by) ON roles TO {{user}};
GRANT UPDATE (expires_at) ON grants TO {{user}};
GRANT UPDATE (state, state_reason, state_changed_at, before_restore) ON submissions TO {{user}};
GRANT UPDATE (removed_at) ON objects TO {{user}};
GRANT UPDATE (status, attempts, returned, stops, error, holder, taken_at, held_until, run_after, later) ON jobs TO {{user}};
GRANT UPDATE (ended_at, outcome, error) ON scan_attempts TO {{user}};
GRANT UPDATE (status, status_changed_at, downloads, removed_at) ON releases TO {{user}};
GRANT UPDATE (client_id, token_groups, token_at, token_expires_at, refresh_token, seen_at) ON sessions TO {{user}};

GRANT UPDATE (setup_hash, setup_expires_at, setup_secret, password, secret, setups, used_step) ON local_users TO {{user}};
GRANT UPDATE (used, strangers, until, allowed, quiet) ON directory_attempts TO {{user}};
GRANT UPDATE (quiet, refused_at, salt, hash_byte) ON search_accounts TO {{user}};
GRANT UPDATE (looked_at, state, password_changed_at) ON directory_users TO {{user}};
GRANT UPDATE (description, responsible_groups, responsible_users, disabled_at, confirmed_at, move_confirmed_at) ON service_accounts TO {{user}};
GRANT UPDATE (revoked_at, used_at, used_from) ON service_tokens TO {{user}};
GRANT UPDATE (removed_at) ON former_responsible TO {{user}};
GRANT UPDATE (removed_at, joined_at, certificates, certificate_expires_at, refused_at, used_at, used_from, said) ON components TO {{user}};
GRANT UPDATE (used_at, replaced_at) ON join_tokens TO {{user}};

GRANT DELETE ON sources, roles, grants, group_members, audit_export, idempotency_keys, sessions, directory_users, scan_attempts TO {{user}};
