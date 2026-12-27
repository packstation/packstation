-- Records are never edited, except for the columns that grants.sql lists.

CREATE TABLE users (
    id         text PRIMARY KEY,
    issuer     text NOT NULL,
    subject    text NOT NULL, -- the user ID claim
    name       text,          -- name and email are for display only: they can change or be reused
    email      text,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (issuer, subject)
);

-- Groups seen in a token.
CREATE TABLE groups (
    name       text PRIMARY KEY,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE grants (
    id         text PRIMARY KEY,
    role       text NOT NULL,
    group_name text NOT NULL,
    expires_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    created_by text REFERENCES users -- null: a command on the host
);

-- A save adds the version after the one it replaces. Of two saves that replace the same one, the key lets one through.
CREATE TABLE policy_versions (
    version    integer PRIMARY KEY CHECK (version > 0),
    document   text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    created_by text REFERENCES users -- null: the first policy of a new installation
);

CREATE TABLE submissions (
    id                     text PRIMARY KEY,
    uploader               text NOT NULL REFERENCES users,
    uploader_groups        text[] NOT NULL, -- at the time of the upload
    filename               text NOT NULL,
    requested_audience     jsonb,
    requested_destinations text[] NOT NULL,
    created_at             timestamptz NOT NULL,
    state                  text NOT NULL,
    state_reason           text,
    state_changed_at       timestamptz NOT NULL
);
CREATE INDEX ON submissions (created_at, id);
CREATE INDEX ON submissions (uploader, created_at, id);
CREATE INDEX ON submissions (state);

-- The bytes of a submission. Identical bytes in two submissions are two objects.
CREATE TABLE objects (
    id            text PRIMARY KEY,
    submission_id text NOT NULL UNIQUE REFERENCES submissions,
    digest        text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'), -- SHA-256
    bytes         bigint NOT NULL CHECK (bytes >= 0),
    storage_key   text NOT NULL UNIQUE,
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON objects (digest);

CREATE TABLE jobs (
    id            text PRIMARY KEY,
    submission_id text NOT NULL REFERENCES submissions,
    kind          text NOT NULL CHECK (kind IN ('scan', 'release')),
    scanner       text CHECK ((kind = 'scan') = (scanner IS NOT NULL)),
    status        text NOT NULL DEFAULT 'waiting' CHECK (status IN ('waiting', 'running', 'finished', 'failed', 'cancelled')),
    attempts      integer NOT NULL DEFAULT 0,
    error         text,
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON jobs (submission_id);

-- The result of one scan.
CREATE TABLE evidence (
    id                text PRIMARY KEY,
    job_id            text NOT NULL UNIQUE REFERENCES jobs,
    verdict           text NOT NULL CHECK (verdict IN ('CLEAN', 'MALICIOUS', 'SUSPICIOUS', 'UNKNOWN')),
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
    for_release     boolean NOT NULL, -- true: checked the audience of a release request, never the current evaluation
    policy_version  integer NOT NULL REFERENCES policy_versions,
    digest          text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    uploader_groups text[] NOT NULL,
    audience        jsonb,
    destinations    text[] NOT NULL,
    outcome         text NOT NULL CHECK (outcome IN ('ALLOW_AUTOMATIC', 'REQUIRE_APPROVAL', 'DENY', 'INDETERMINATE')),
    reason_code     text NOT NULL,
    reason_scanner  text,
    reason_rule     text,
    valid_until     timestamptz,
    evaluated_at    timestamptz NOT NULL
);
CREATE INDEX ON evaluations (submission_id, evaluated_at);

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
    reason        text,
    expires_at    timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now(),
    CHECK ((releaser IS NULL) <> (policy_rule IS NULL))
);

CREATE TABLE releases (
    id                text PRIMARY KEY,
    submission_id     text NOT NULL UNIQUE REFERENCES submissions, -- at most one release
    authorization_id  text NOT NULL UNIQUE REFERENCES authorizations,
    storage_key       text NOT NULL UNIQUE,
    released_at       timestamptz NOT NULL DEFAULT now(),
    status            text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked', 'expired')),
    status_changed_at timestamptz NOT NULL DEFAULT now()
);

-- No foreign keys: a refused attempt can name something that does not exist.
CREATE TABLE audit_events (
    seq            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    id             text NOT NULL UNIQUE,
    time           timestamptz NOT NULL,
    actor_type     text NOT NULL CHECK (actor_type IN ('user', 'worker', 'mirror', 'system', 'operator')),
    actor_id       text,
    actor_name     text,
    action         text NOT NULL,
    result         text NOT NULL CHECK (result IN ('ok', 'refused', 'failed')),
    submission_id  text,
    release_id     text,
    digest         text,
    old_state      text,
    new_state      text,
    evaluation_id  text,
    details        jsonb, -- what else the action was about, such as the role and group of a grant
    reason         text,
    correlation_id text NOT NULL CHECK (correlation_id <> '')
);
CREATE INDEX ON audit_events (time, seq);
CREATE INDEX ON audit_events (submission_id, seq);

-- Events that still have to be exported. A row is added together with its event and removed after the export, so
-- an event whose transaction ends late is not skipped, and the export continues after a restore.
CREATE TABLE audit_export (
    seq bigint PRIMARY KEY REFERENCES audit_events
);
