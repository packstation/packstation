-- One row for each attempt at a scan, to find faults. Ended ones are deleted after some time: the result and the events stay.
CREATE TABLE scan_attempts (
    job_id     text NOT NULL REFERENCES jobs,
    attempt    integer NOT NULL, -- as in jobs.attempts
    worker     text NOT NULL REFERENCES components,
    started_at timestamptz NOT NULL,
    ended_at   timestamptz,
    outcome    text CHECK (outcome IN ('finished', 'failed', 'returned', 'lost', 'cancelled')),
    error      text, -- why it failed or was lost, or that the scanner has stopped
    PRIMARY KEY (job_id, attempt),
    CHECK ((ended_at IS NULL) = (outcome IS NULL))
);
CREATE INDEX ON scan_attempts (worker, started_at, job_id, attempt);
CREATE INDEX ON scan_attempts (worker, started_at, job_id, attempt) WHERE outcome IN ('failed', 'lost');
CREATE INDEX ON scan_attempts (worker) WHERE ended_at IS NULL;
CREATE INDEX ON scan_attempts (ended_at) WHERE ended_at IS NOT NULL;

-- To add up the uploads of a period.
CREATE INDEX ON objects (created_at) INCLUDE (bytes);

-- The scans that run at the time of the update.
INSERT INTO scan_attempts (job_id, attempt, worker, started_at) SELECT id, attempts, holder, taken_at FROM jobs WHERE kind = 'scan' AND status = 'running';
