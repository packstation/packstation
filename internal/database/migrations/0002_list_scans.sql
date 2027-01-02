-- The list of all scans: newest first, also for one result. job_id decides between equal times.
CREATE INDEX ON evidence (finished_at, job_id);
CREATE INDEX ON evidence (verdict, finished_at, job_id);
