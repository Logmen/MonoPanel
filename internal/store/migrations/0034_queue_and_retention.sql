-- The queue, what is kept of finished jobs, and the audit log.
--
-- The requesters of jobs take turns (store.ClaimJob): when one was served
-- last is the end of its part of this index, not a walk through every job it
-- ever asked for.
CREATE INDEX IF NOT EXISTS jobs_served ON jobs(requested_by, started_at);
-- Finished jobs and audit entries go once they are old enough (the hourly
-- tick): found here, without a scan of the tables and the logs in them.
CREATE INDEX IF NOT EXISTS jobs_finished ON jobs(finished_at);
CREATE INDEX IF NOT EXISTS audit_ts ON audit_log(ts);
-- An account's page of the audit log is its own entries, newest first.
CREATE INDEX IF NOT EXISTS audit_actor ON audit_log(actor, id);
-- Of the refused requests — anybody can add a refused sign-in — only the
-- newest of each action stay.
CREATE INDEX IF NOT EXISTS audit_denied ON audit_log(action, id) WHERE result = 'denied';
