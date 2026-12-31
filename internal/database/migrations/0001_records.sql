-- Records are never edited, except for the columns that grants.sql lists.

-- One row about this database. A dump carries the first three values with it, and in the restored database they do not
-- fit any more. So Packstation notices a restore by itself.
CREATE TABLE instance (
    one         boolean PRIMARY KEY DEFAULT true CHECK (one),
    cluster_id  bigint NOT NULL, -- of the PostgreSQL server
    database_id oid NOT NULL,
    table_id    oid NOT NULL,    -- of this table
    restored_at timestamptz,     -- the last time
    finished_at timestamptz,     -- when an admin ended restore mode
    several_sources boolean NOT NULL DEFAULT false, -- several identity providers are configured, also if one of them is not in use because of a mistake
    known_key   bytea NOT NULL DEFAULT sha256(uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid())), -- signs the cookie of a browser that somebody from the directory has used before. It protects no secret.
    restoring   boolean NOT NULL GENERATED ALWAYS AS (restored_at IS NOT NULL AND finished_at IS NULL) STORED
);
INSERT INTO instance (cluster_id, database_id, table_id)
SELECT system_identifier, (SELECT oid FROM pg_database WHERE datname = current_database()), 'instance'::regclass FROM pg_control_system();

-- Identity providers. The start of the server writes which ones are configured now, and adds those of a list. Another one is
-- added at the first sign-in.
CREATE TABLE sources (
    issuer text PRIMARY KEY,
    prefix text UNIQUE,  -- of the names of its groups. Null: a command gave it to another provider.
    former_prefix text,  -- the one that it had before that. It never gets another one.
    since  timestamptz,  -- when it got the prefix from another one. Before that, the groups with these names were not its own.
    claim  text,         -- the user ID claim that is configured now, null if the source is not in use
    separate boolean NOT NULL DEFAULT false, -- its people without an email address have no account of another source
    everyone boolean,    -- its people are in local:everyone. Null: not set, so they are unless there are several sources.
    moved_at timestamptz, -- set: its address was changed, and none of its users has signed in at the new one since
    directory boolean NOT NULL DEFAULT false, -- it is an LDAP directory, and issuer is its permanent ID
    configured_name text, -- the last one, for people. Null: it had none, or the server has not started since the first sign-in. Not "name": queries about groups would read it.
    successor text,      -- the directory that the last start has found instead of this one. Only that one can take over the prefix.
    CHECK (prefix IS NOT NULL OR claim IS NULL),
    CHECK ((prefix IS NULL) = (former_prefix IS NOT NULL)),
    CHECK (successor IS NULL OR directory AND prefix IS NOT NULL AND claim IS NULL)
);

CREATE TABLE users (
    id         text PRIMARY KEY,
    issuer     text NOT NULL,
    claim      text NOT NULL DEFAULT '', -- the name of the user ID claim. Another claim is another user.
    subject    text NOT NULL, -- the value of the user ID claim
    name       text,          -- name, username and email are for display and search only: they can change or be given to somebody else.
    username   text,          -- No right, group, rule or link between accounts may use them. Only for email, see user_addresses.
    email      text,          -- A username is not unique here. Null: not known, or a service account.
    token_groups text[],      -- in the newest token that named them, null if none did. Rights come only from the token of a request.
    token_at     timestamptz, -- when that token was issued
    moved_at     timestamptz, -- set: the address of the provider was changed, and no token has come from the new one since
    blocked_at timestamptz,   -- set: every request is refused
    blocked_by text REFERENCES users, -- null: a command on the host, and only there it can be undone. Or blocked_for is set.
    blocked_for text REFERENCES users, -- set: nobody did it, but this blocked account has the same email address
    used_at    timestamptz,   -- last request, exact to a minute. Without an index: it is written often and the list is read rarely.
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (issuer, claim, subject)
);

-- Every email address that a user has ever had here, in lower case. Accounts with the same one count as one person for own
-- uploads.
CREATE TABLE user_addresses (
    address text NOT NULL,
    user_id text NOT NULL REFERENCES users,
    PRIMARY KEY (address, user_id)
);
CREATE INDEX ON user_addresses (user_id);
CREATE INDEX ON users USING gin (token_groups); -- the known members of a group

-- Groups of the identity provider: seen in a token, granted a role, or registered by an admin. And groups of
-- Packstation, whose names start with local:.
CREATE TABLE groups (
    name         text PRIMARY KEY,     -- the exact value in the token. Grants, audiences and the policy use only this.
    id           text NOT NULL UNIQUE, -- for paths, because a name can contain a slash
    display_name text,                 -- for display only
    seen         boolean NOT NULL,     -- false: registered or granted a role, but never in a token
    orphaned     boolean NOT NULL DEFAULT false, -- another provider has got the prefix since, and nobody from there was in it yet
    directory    text REFERENCES sources ON UPDATE CASCADE, -- the one that it belongs to for ever. Null: it is not from a directory.
    added        boolean NOT NULL DEFAULT true, -- false: known only from a sign-in at a directory, which has too many groups to show all
    deleted_at   timestamptz,          -- only a group of Packstation. The row stays, so the name cannot be used again.
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX ON groups (lower(normalize(display_name, NFKC)));

-- Every user is in this one. It has no rows in group_members.
INSERT INTO groups (name, id, seen) VALUES ('local:everyone', 'grp_everyone', true);

-- Who is in a group of Packstation. A member is a user or a group of the identity provider.
CREATE TABLE group_members (
    seq          bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    id           text PRIMARY KEY,
    group_name   text NOT NULL REFERENCES groups CHECK (starts_with(group_name, 'local:')),
    user_id      text REFERENCES users,
    member_group text REFERENCES groups CHECK (NOT starts_with(member_group, 'local:')),
    CHECK ((user_id IS NULL) <> (member_group IS NULL)),
    UNIQUE (group_name, user_id),
    UNIQUE (group_name, member_group)
);
CREATE INDEX ON group_members (user_id);
CREATE INDEX ON group_members (member_group);

-- The roles that admins make. The default ones are in the code. What is allowed in permissions is checked there too, except for
-- access:manage: whoever has it is an admin, and restore mode and the last admin depend on that.
CREATE TABLE roles (
    id          text PRIMARY KEY CHECK (starts_with(id, 'rol_')),
    name        text NOT NULL,
    description text NOT NULL,
    permissions text[] NOT NULL CHECK (cardinality(permissions) > 0 AND NOT 'access:manage' = ANY (permissions)), -- sorted, without duplicates
    version     int NOT NULL DEFAULT 1, -- the page of an admin names it, so that nobody saves over the change of somebody else
    created_at  timestamptz NOT NULL DEFAULT now(),
    created_by  text REFERENCES users, -- null: a command on the host
    updated_at  timestamptz NOT NULL DEFAULT now(),
    updated_by  text REFERENCES users
);
CREATE UNIQUE INDEX ON roles (lower(normalize(name, NFKC)));

CREATE TABLE grants (
    id         text PRIMARY KEY,
    role       text NOT NULL, -- of a default role, or the ID of a custom one
    group_name text,
    user_id    text REFERENCES users,
    expires_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    created_by text REFERENCES users, -- null: a command on the host
    custom_role text GENERATED ALWAYS AS (CASE WHEN starts_with(role, 'rol_') THEN role END) STORED REFERENCES roles,
    -- Whose uploads the grant is for. Sorted and without duplicates. Null: all.
    from_groups text[],
    from_users  text[],
    CHECK ((group_name IS NULL) <> (user_id IS NULL)),
    CHECK ((from_groups IS NULL) = (from_users IS NULL)),
    CHECK (from_groups IS NULL OR cardinality(from_groups) + cardinality(from_users) > 0
        AND role NOT IN ('submitter', 'auditor', 'admin'))
);
CREATE INDEX ON grants (group_name);
CREATE INDEX ON grants (user_id);

-- Browsers that are signed in.
CREATE TABLE sessions (
    id_hash          bytea PRIMARY KEY, -- SHA-256 of the ID, which only the browser has
    user_id          text NOT NULL REFERENCES users,
    client_id        text NOT NULL,
    token_groups     text[], -- null: the token does not name them
    token_at         timestamptz NOT NULL,
    token_expires_at timestamptz NOT NULL,
    refresh_token    bytea, -- encrypted with a key made from the ID. Null: the provider gave none.
    created_at       timestamptz NOT NULL,
    seen_at          timestamptz NOT NULL, -- last request, exact to a minute
    password_changed_at timestamptz -- of a user of a directory: what it said at the sign-in, null if it did not say it
);
CREATE INDEX ON sessions (user_id);

-- Users of a directory. Their groups are in users.token_groups, and token_at is the start of the lookup that found them.
CREATE TABLE directory_users (
    user_id   text PRIMARY KEY REFERENCES users,
    looked_at timestamptz NOT NULL, -- start of the last lookup with an answer. An earlier one never replaces it.
    state     text NOT NULL CHECK (state IN ('active', 'not_found', 'disabled', 'expired', 'must_change')),
    password_changed_at timestamptz -- as the last lookup saw it. A sign-in with an earlier password has ended. NULL: not known.
);

-- Successful answers to requests with an Idempotency-Key, to answer a repeat the same way. Kept for 24 hours.
CREATE TABLE idempotency_keys (
    user_id    text NOT NULL REFERENCES users,
    key        text NOT NULL,
    request    bytea NOT NULL, -- SHA-256 of method, path and body
    status     integer NOT NULL,
    response   bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, key)
);
CREATE INDEX ON idempotency_keys (created_at);

-- People who sign in with a password, on Central Packstation only. Their issuer is "local", and the subject is their username.
CREATE TABLE local_users (
    user_id          text PRIMARY KEY REFERENCES users,
    setup_hash       bytea UNIQUE,         -- SHA-256 of the setup code. Null: it was used.
    setup_expires_at timestamptz,
    setup_secret     bytea,                -- the second factor that is being set up
    password         text,                 -- Argon2id, with its parameters and salt. Null: not set up.
    secret           bytea,                -- of the second factor. Both are encrypted with a key that is not in the database.
    setups           integer NOT NULL DEFAULT 0, -- how often there was a new setup code. It ends the requests from before, too.
    used_step        bigint NOT NULL DEFAULT 0, -- time step of the newest code that was used, so that each works once
    CHECK ((password IS NULL) = (secret IS NULL)),
    CHECK ((setup_hash IS NULL) = (setup_expires_at IS NULL)),
    CHECK ((setup_hash IS NULL) = (password IS NOT NULL))
);

-- Passwords that were sent to an LDAP directory, for each entry. A row can be there before the user, and stays.
CREATE TABLE directory_attempts (
    directory text NOT NULL, -- permanent IDs
    entry     text NOT NULL,
    used      integer NOT NULL DEFAULT 0, -- wrong ones since the last quiet time, with the one that is running
    strangers integer NOT NULL DEFAULT 0, -- of these, from browsers that are not known
    until     timestamptz NOT NULL DEFAULT clock_timestamp(), -- one can reach the directory until then. In the future: it is running.
    allowed   integer NOT NULL DEFAULT 0, -- the rules of the last attempt
    quiet     interval NOT NULL DEFAULT '0',
    PRIMARY KEY (directory, entry)
);

-- The search account of an LDAP directory, for each of its servers.
CREATE TABLE search_accounts (
    server     text NOT NULL, -- host:port
    account    text NOT NULL,
    quiet      interval NOT NULL DEFAULT '24 hours', -- between wrong passwords, from the lockout settings that the directory had last. The default is for not known.
    refused_at timestamptz, -- null: the server has not refused the password
    salt       bytea,
    hash_byte  bytea CHECK (length(hash_byte) = 1), -- of the refused password, to notice another one
    CHECK ((refused_at IS NULL) = (salt IS NULL) AND (salt IS NULL) = (hash_byte IS NULL)),
    PRIMARY KEY (server, account)
);

-- Users for automation. Their issuer is "service", and the subject is their name.
CREATE TABLE service_accounts (
    user_id            text PRIMARY KEY REFERENCES users,
    description        text,
    responsible_groups text[] NOT NULL,
    responsible_users  text[] NOT NULL,
    disabled_at        timestamptz, -- set: turned off by an admin
    -- What it uploaded before this time counts as an own upload of everybody. Infinity: an admin has to confirm who is
    -- responsible. Null: that was never needed.
    confirmed_at       timestamptz,
    move_confirmed_at  timestamptz, -- when an admin confirmed that after a change of the address, see moved_at of the source. Never infinity.
    CHECK (cardinality(responsible_groups) + cardinality(responsible_users) > 0)
);

CREATE TABLE service_tokens (
    id          text PRIMARY KEY,
    user_id     text NOT NULL REFERENCES service_accounts,
    name        text NOT NULL,
    hash        bytea NOT NULL UNIQUE, -- SHA-256 of the value, which is random and shown once
    destination text NOT NULL,         -- the only place where it works
    networks    text[] NOT NULL,       -- empty: from everywhere
    created_at  timestamptz NOT NULL,
    expires_at  timestamptz NOT NULL,
    revoked_at  timestamptz,
    used_at     timestamptz,           -- last request, exact to a minute
    used_from   text
);
CREATE INDEX ON service_tokens (user_id, created_at, id);

-- Who is no longer responsible for a service account, directly or through a group of Packstation. They can still know a token from
-- before that. A row stays, because a file from that time can be released later.
CREATE TABLE former_responsible (
    account    text NOT NULL REFERENCES service_accounts,
    user_id    text REFERENCES users,
    group_name text REFERENCES groups,
    removed_at timestamptz NOT NULL, -- the last time, and not before the newest token that the account had then
    CHECK ((user_id IS NULL) <> (group_name IS NULL)),
    UNIQUE NULLS NOT DISTINCT (account, user_id, group_name)
);

-- Workers and Substations. The record stays after a removal, because events and evidence name it.
CREATE TABLE components (
    id                     text PRIMARY KEY,
    kind                   text NOT NULL CHECK (kind IN ('worker', 'substation')),
    name                   text NOT NULL,
    scanners               text[] NOT NULL, -- whose jobs a worker gets
    said                   jsonb NOT NULL DEFAULT '{}', -- by scanner: whether it works, how old its signatures are and whether it finds malware, in the last question for a job
    created_at             timestamptz NOT NULL,
    removed_at             timestamptz,
    joined_at              timestamptz, -- the last time
    certificates           jsonb NOT NULL DEFAULT '{}', -- which ones the component can use: the package component has the rules
    certificate_expires_at timestamptz,
    refused_at             timestamptz, -- when a replaced certificate was recorded the last time
    used_at                timestamptz, -- last request, exact to a minute
    used_from              text,
    CHECK ((kind = 'worker') = (cardinality(scanners) > 0)),
    CHECK ((joined_at IS NULL) = (certificate_expires_at IS NULL))
);
CREATE UNIQUE INDEX ON components (name) WHERE removed_at IS NULL;
CREATE INDEX ON components (created_at, id) WHERE removed_at IS NULL;

-- Old ones stay, so that the log can say which component a token was for when it shows up again.
CREATE TABLE join_tokens (
    hash         bytea PRIMARY KEY, -- SHA-256 of the value, which is random and shown once
    component_id text NOT NULL REFERENCES components,
    created_at   timestamptz NOT NULL,
    expires_at   timestamptz NOT NULL,
    used_at      timestamptz,
    replaced_at  timestamptz -- by a newer token, before it was used
);
CREATE UNIQUE INDEX ON join_tokens (component_id) WHERE used_at IS NULL AND replaced_at IS NULL;

-- A save adds the version after the one it replaces. Of two saves that replace the same one, the key lets one through.
CREATE TABLE policy_versions (
    version    integer PRIMARY KEY CHECK (version > 0),
    document   text NOT NULL,
    same_as    integer REFERENCES policy_versions, -- the first version with the same settings, if only comments or the layout differ. Not after a restore.
    created_at timestamptz NOT NULL DEFAULT now(),
    created_by text REFERENCES users -- null: the first policy of a new installation, or the same one again after a restore
);

-- The compliance form. A version never changes: submissions point to the one that was answered.
CREATE TABLE form_versions (
    version    integer PRIMARY KEY CHECK (version > 0),
    fields     jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    created_by text REFERENCES users -- null: the first form, which asks nothing, or the same one again after a restore
);
INSERT INTO form_versions (version, fields) VALUES (1, '[]');

-- What a person answers who releases a file.
CREATE TABLE approval_form_versions (
    version         integer PRIMARY KEY CHECK (version > 0),
    reason_required boolean NOT NULL DEFAULT true,
    fields          jsonb NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    created_by      text REFERENCES users -- null: as for form_versions
);
INSERT INTO approval_form_versions (version, fields) VALUES (1, '[]');

CREATE TABLE submissions (
    id                     text PRIMARY KEY,
    uploader               text NOT NULL REFERENCES users,
    uploader_groups        text[] NOT NULL, -- at the time of the upload
    uploader_groups_unknown boolean NOT NULL DEFAULT false, -- true: the token did not name those of the identity provider
    responsible_groups     text[] NOT NULL DEFAULT '{}', -- for a service account that uploads, at the time of the upload
    responsible_users      text[] NOT NULL DEFAULT '{}',
    filename               text NOT NULL,
    requested_audience     jsonb,
    requested_destinations text[] NOT NULL,
    requested_expires_at   timestamptz, -- until when the uploader needs the release. Null: they did not say.
    form_version           integer NOT NULL DEFAULT 1 REFERENCES form_versions,
    answers                jsonb NOT NULL DEFAULT '{}', -- to the form, by field ID
    created_at             timestamptz NOT NULL,
    state                  text NOT NULL,
    state_reason           text,
    state_changed_at       timestamptz NOT NULL,
    before_restore         boolean NOT NULL DEFAULT false -- true: it was open in a restored database, so no rule releases it
);
CREATE INDEX ON submissions (created_at, id);
CREATE INDEX ON submissions (uploader, created_at, id) INCLUDE (state, state_changed_at); -- finds the current ones without reading the others
CREATE INDEX ON submissions (state, state_changed_at); -- the time finds the ones that have waited for too long
CREATE INDEX ON submissions (uploader) WHERE state NOT IN ('RELEASED', 'REJECTED', 'CANCELLED', 'REVOKED', 'EXPIRED'); -- to count open ones
CREATE INDEX ON submissions (created_at, id) WHERE state NOT IN ('RELEASED', 'REJECTED', 'CANCELLED', 'REVOKED', 'EXPIRED'); -- to list open ones
CREATE INDEX ON submissions USING gin (uploader_groups) WITH (fastupdate = off); -- for a releaser with a limit. With fastupdate, one upload in thousands waits for seconds.
CREATE EXTENSION IF NOT EXISTS pg_trgm; -- finds part of a filename with an index
CREATE INDEX ON submissions USING gin (filename gin_trgm_ops);

-- The bytes of a submission. Identical bytes in two submissions are two objects.
CREATE TABLE objects (
    id            text PRIMARY KEY,
    submission_id text NOT NULL UNIQUE REFERENCES submissions,
    digest        text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'), -- SHA-256
    bytes         bigint NOT NULL CHECK (bytes >= 0),
    storage_key   text NOT NULL UNIQUE,
    created_at    timestamptz NOT NULL DEFAULT now(),
    removed_at    timestamptz -- set: the bytes are gone, some time after the submission ended
);
CREATE INDEX ON objects (digest);
CREATE INDEX ON objects (submission_id) INCLUDE (bytes) WHERE removed_at IS NULL; -- to count the bytes in quarantine

-- Content that a person has rejected or revoked, or in which a scanner found malware. No rule releases it. One row for each,
-- because a lookup through all files with the same content is slow for an empty file.
CREATE TABLE refused_contents (
    digest text PRIMARY KEY CHECK (digest ~ '^[0-9a-f]{64}$')
);

CREATE TABLE jobs (
    id            text PRIMARY KEY,
    submission_id text NOT NULL REFERENCES submissions,
    seq           bigint GENERATED ALWAYS AS IDENTITY, -- order of the jobs of a submission; a clock can step back
    uploader      text NOT NULL REFERENCES users, -- of the submission, to share the scans between uploaders
    kind          text NOT NULL CHECK (kind IN ('scan', 'release')),
    scanner       text CHECK ((kind = 'scan') = (scanner IS NOT NULL)),
    authorization_id text CHECK ((kind = 'release') = (authorization_id IS NOT NULL)), -- what a release job carries out
    status        text NOT NULL DEFAULT 'waiting' CHECK (status IN ('waiting', 'running', 'finished', 'failed', 'cancelled')),
    attempts      integer NOT NULL DEFAULT 0, -- started ones; together with the holder it says who may finish the job
    returned      integer NOT NULL DEFAULT 0, -- attempts whose holder gave the job back. They do not count as failed.
    stops         integer NOT NULL DEFAULT 0, -- how often the scanner stopped during the scan. After the first time, the file is scanned alone.
    error         text,                       -- of the last failed attempt
    holder        text,                       -- who works on it, or did so last
    taken_at      timestamptz,
    held_until    timestamptz,                -- after this, somebody else can take it
    run_after     timestamptz NOT NULL DEFAULT now(), -- after stops, also of a scan that has ended: when a retry can start
    created_at    timestamptz NOT NULL DEFAULT now(),
    later         boolean NOT NULL DEFAULT false, -- a scan because the policy has changed, or of somebody whose files stop the scanner. It waits until there is no other one.
    CHECK (status <> 'running' OR (holder IS NOT NULL AND taken_at IS NOT NULL AND held_until IS NOT NULL))
);
CREATE INDEX ON jobs (submission_id);
CREATE INDEX ON jobs (created_at, id) WHERE status = 'waiting' AND kind = 'release';
CREATE INDEX ON jobs (scanner, later, uploader, created_at, id) WHERE status = 'waiting' AND kind = 'scan';
CREATE INDEX ON jobs (submission_id) WHERE later AND status IN ('waiting', 'running');
CREATE INDEX ON jobs (scanner, uploader, taken_at) WHERE kind = 'scan'; -- whose turn it is
CREATE INDEX ON jobs (held_until) WHERE status = 'running';
CREATE INDEX ON jobs (uploader, taken_at) WHERE stops > 0; -- who has files that stop the scanner
CREATE INDEX ON jobs (run_after) WHERE status = 'waiting' AND stops > 0; -- who has waited for too long to be scanned alone
-- The same work is never waiting twice.
CREATE UNIQUE INDEX ON jobs (submission_id, kind, coalesce(scanner, '')) WHERE status IN ('waiting', 'running');

-- The result of one scan.
CREATE TABLE evidence (
    id                text PRIMARY KEY,
    job_id            text NOT NULL UNIQUE REFERENCES jobs,
    verdict           text NOT NULL CHECK (verdict IN ('CLEAN', 'MALICIOUS', 'SUSPICIOUS', 'UNKNOWN', 'UNSUPPORTED')),
    findings          jsonb NOT NULL,
    coverage_gaps     text[] NOT NULL,
    digest            text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'), -- of the bytes the scanner read
    bytes             bigint NOT NULL CHECK (bytes >= 0),
    adapter_version   text NOT NULL,
    engine_version    text,
    signature_version text,
    signature_time    timestamptz,
    started_at        timestamptz NOT NULL,
    finished_at       timestamptz NOT NULL,
    created_at        timestamptz NOT NULL DEFAULT now()
);

-- One application of the policy, with everything it was applied to.
CREATE TABLE evaluations (
    id              text PRIMARY KEY,
    submission_id   text NOT NULL REFERENCES submissions,
    seq             bigint GENERATED ALWAYS AS IDENTITY, -- order of the evaluations of a submission, as in jobs
    for_release     boolean NOT NULL, -- true: checked the audience of a release request, never the current evaluation
    policy_version  integer NOT NULL REFERENCES policy_versions,
    digest          text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    uploader_groups text[] NOT NULL,
    uploader_groups_unknown boolean NOT NULL DEFAULT false,
    group_members   jsonb NOT NULL, -- of the groups in the request and in the rules, as they were then
    audience        jsonb,
    destinations    text[] NOT NULL,
    outcome         text NOT NULL CHECK (outcome IN ('ALLOW_AUTOMATIC', 'REQUIRE_APPROVAL', 'DENY', 'INDETERMINATE')),
    reason_code     text NOT NULL,
    reason_scanner  text,
    reason_rule     text,
    valid_until     timestamptz,
    evaluated_at    timestamptz NOT NULL,
    expire_after    bigint NOT NULL, -- seconds until a release ends if its releaser does not say when, from the policy
    max_expire_after bigint CHECK (max_expire_after >= expire_after) -- until the latest end that a releaser can choose. Null: the policy has no limit.
);
CREATE INDEX ON evaluations (submission_id, seq);
CREATE INDEX ON evaluations (submission_id) WHERE reason_code = 'malicious'; -- to delete these files

-- The evidence set of an evaluation.
CREATE TABLE evaluation_evidence (
    evaluation_id text NOT NULL REFERENCES evaluations,
    evidence_id   text NOT NULL REFERENCES evidence,
    PRIMARY KEY (evaluation_id, evidence_id)
);

-- The permission to release, given by a person or by a policy rule.
CREATE TABLE authorizations (
    id            text PRIMARY KEY,
    evaluation_id text NOT NULL REFERENCES evaluations, -- names the submission, audience and destinations
    releaser      text REFERENCES users,
    policy_rule   text,
    own_upload    boolean NOT NULL DEFAULT false, -- whether it was an own upload of the releaser
    not_by_group  boolean NOT NULL DEFAULT false, -- whether a group in the audience does not count for the releaser, from the policy at the release
    reason        text,
    form_version  integer REFERENCES approval_form_versions, -- null: a rule of the policy, so nobody was asked
    answers       jsonb NOT NULL DEFAULT '{}', -- to that form, by field ID
    expires_at    timestamptz NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    CHECK ((releaser IS NULL) <> (policy_rule IS NULL)),
    CHECK (releaser IS NOT NULL OR NOT not_by_group),
    UNIQUE (id, expires_at) -- for the copy in releases
);
CREATE INDEX ON authorizations (evaluation_id);
ALTER TABLE jobs ADD FOREIGN KEY (authorization_id) REFERENCES authorizations;

CREATE TABLE releases (
    id                text PRIMARY KEY,
    seq               bigint GENERATED ALWAYS AS IDENTITY, -- order of the releases of a submission, as in jobs
    submission_id     text NOT NULL REFERENCES submissions,
    authorization_id  text NOT NULL UNIQUE,
    storage_key       text NOT NULL UNIQUE,
    released_at       timestamptz NOT NULL DEFAULT now(),
    expires_at        timestamptz NOT NULL, -- a copy from the authorization, so that one index finds what is over. The server never changes it, and the foreign key keeps the two the same
    status            text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'paused', 'revoked', 'expired')), -- paused: waits for a confirmation after a restore
    status_changed_at timestamptz NOT NULL DEFAULT now(),
    downloads         bigint NOT NULL DEFAULT 0, -- complete ones
    removed_at        timestamptz,               -- when the bytes were deleted, some time after the end of the release
    FOREIGN KEY (authorization_id, expires_at) REFERENCES authorizations (id, expires_at) ON UPDATE CASCADE
);
CREATE INDEX ON releases (expires_at) WHERE status IN ('active', 'paused');
CREATE INDEX ON releases (released_at, id);
CREATE INDEX ON releases (submission_id, seq);
CREATE UNIQUE INDEX ON releases (submission_id) WHERE status NOT IN ('revoked', 'expired'); -- one that has expired can be followed by another

-- An index for the list of what somebody received: each release once for everybody in its audience. The audience is in
-- evaluations, and reading it for every release takes too long. It never decides about a download.
CREATE TABLE release_recipients (
    recipient   text NOT NULL,        -- user: with the ID of a user, or group: with the name of a group
    released_at timestamptz NOT NULL,
    release_id  text NOT NULL REFERENCES releases,
    destination text NOT NULL,
    status      text NOT NULL,        -- of the release
    ends_at     timestamptz NOT NULL, -- when it was revoked, or else when it expires
    filename    text NOT NULL,
    not_for     text,                 -- the releaser, if this group does not count for them
    PRIMARY KEY (recipient, released_at, release_id) INCLUDE (destination, status, ends_at, filename, not_for)
);
-- Nearly all are expired. The list shows the others first, and finds them here. By the end, it finds the current ones.
CREATE INDEX ON release_recipients (recipient, status, released_at, release_id) INCLUDE (ends_at, destination, filename, not_for) WHERE status <> 'expired';
CREATE INDEX ON release_recipients (recipient, ends_at) INCLUDE (released_at, release_id, status, not_for);
-- It has the rights of the owner, so that only this function can write to the table.
CREATE FUNCTION list_release() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
    INSERT INTO release_recipients (recipient, released_at, release_id, destination, status, ends_at, filename, not_for)
    SELECT DISTINCT who, NEW.released_at, NEW.id, v.destinations[1], NEW.status, CASE NEW.status WHEN 'revoked' THEN NEW.status_changed_at ELSE NEW.expires_at END, s.filename, CASE WHEN z.not_by_group AND starts_with(who, 'group:') THEN z.releaser END
    FROM authorizations z JOIN evaluations v ON v.id = z.evaluation_id JOIN submissions s ON s.id = NEW.submission_id, LATERAL (
        SELECT 'user:' || s.uploader AS who WHERE v.audience->'uploader' = 'true'
        UNION ALL SELECT 'user:' || jsonb_array_elements_text(v.audience->'users') WHERE jsonb_typeof(v.audience->'users') = 'array'
        UNION ALL SELECT 'group:' || jsonb_array_elements_text(v.audience->'groups') WHERE jsonb_typeof(v.audience->'groups') = 'array'
    ) a
    WHERE z.id = NEW.authorization_id
    ON CONFLICT (recipient, released_at, release_id) DO UPDATE SET status = excluded.status, ends_at = excluded.ends_at;
    RETURN NULL;
END $$;
CREATE TRIGGER list_release AFTER INSERT OR UPDATE OF status, status_changed_at, expires_at ON releases FOR EACH ROW EXECUTE FUNCTION list_release();

-- No foreign keys: a refused attempt can name something that does not exist. An event about a release also names its
-- submission, which has the filename.
CREATE TABLE audit_events (
    seq            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    id             text NOT NULL UNIQUE,
    time           timestamptz NOT NULL,
    actor_type     text NOT NULL CHECK (actor_type IN ('user', 'worker', 'substation', 'system', 'operator')),
    actor_id       text,
    actor_name     text,
    actor_username text, -- of a user, as it was at the time. Null: not known.
    actor_source   text, -- where a user signed in
    action         text NOT NULL,
    result         text NOT NULL CHECK (result IN ('ok', 'refused', 'failed')),
    submission_id  text,
    release_id     text,
    digest         text,
    old_state      text,
    new_state      text,
    evaluation_id  text,
    details        jsonb, -- what else the action was about, such as the role and group of a grant
    compliance     jsonb, -- the answers of the uploader with the questions, on the event of a new submission
    reason         text,
    correlation_id text NOT NULL CHECK (correlation_id <> ''),
    source_ip      text,
    client_id      text, -- the application the token was issued to
    CHECK ((actor_type = 'user') = (actor_source IS NOT NULL))
);
CREATE INDEX ON audit_events (time, seq);
CREATE INDEX ON audit_events (actor_id, time, seq);
CREATE INDEX ON audit_events (action, time, seq);
CREATE INDEX ON audit_events (time, seq) WHERE result <> 'ok'; -- only a few of all events
CREATE INDEX ON audit_events (submission_id, seq);
CREATE INDEX ON audit_events (release_id) WHERE release_id IS NOT NULL;

-- Events that still have to be exported. A row is added together with its event and removed after the export, so
-- an event whose transaction ends late is not skipped, and the export continues after a restore.
CREATE TABLE audit_export (
    seq bigint PRIMARY KEY REFERENCES audit_events
);
