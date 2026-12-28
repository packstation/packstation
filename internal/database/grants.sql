-- What the server may do. {{user}} is its database user. Everything not listed here is refused.
-- Applied after every migration, in one transaction.

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {{user}};

GRANT SELECT ON ALL TABLES IN SCHEMA public TO {{user}};

GRANT INSERT ON
    users, groups, grants, policy_versions, submissions, objects, jobs, evidence, evaluations,
    evaluation_evidence, authorizations, releases, audit_events, audit_export, idempotency_keys
TO {{user}};

GRANT UPDATE (name, email, blocked_at) ON users TO {{user}};
GRANT UPDATE (display_name, seen) ON groups TO {{user}};
GRANT UPDATE (expires_at) ON grants TO {{user}};
GRANT UPDATE (state, state_reason, state_changed_at) ON submissions TO {{user}};
GRANT UPDATE (status, attempts, error, holder, taken_at, held_until, run_after) ON jobs TO {{user}};
GRANT UPDATE (status, status_changed_at) ON releases TO {{user}};

GRANT DELETE ON grants, audit_export, idempotency_keys TO {{user}};
