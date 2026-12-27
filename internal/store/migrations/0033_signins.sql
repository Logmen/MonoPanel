-- Session ids are kept hashed, as the API tokens are: a copy of the database
-- signs nobody in. mp_sha256 is the panel's own function (functions.go). The
-- tokens of console commands refer to a session by its id and are over by
-- now: the API was stopped for the update. old_cookie marks the sessions
-- there are: over HTTPS the cookie has a new name (__Host-mp_session), and
-- the old one is taken only for these.
DELETE FROM api_tokens WHERE console = 1;
ALTER TABLE sessions ADD COLUMN old_cookie INTEGER NOT NULL DEFAULT 0;
UPDATE sessions SET id = mp_sha256(id), old_cookie = 1;
-- Wrong one-time codes of an account, counted here so that neither another
-- address nor a restart starts them afresh, and until when (Unix time) its
-- code step is closed. The places the account is known from count apart:
-- somebody else who has the password must not close the step to its owner.
ALTER TABLE users ADD COLUMN totp_misses INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN totp_closed_until INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN totp_known_misses INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN totp_known_closed_until INTEGER NOT NULL DEFAULT 0;
-- A two-factor secret nobody confirmed was given out without the password;
-- it asks for it from now on. Whoever was in the middle starts again.
UPDATE users SET totp_secret_enc = '' WHERE totp_enabled = 0 AND totp_secret_enc <> '';
-- The jobs and the audit entries of an account go by its login, and the next
-- account of that login would read them as its own. A removal gives them a
-- name no login can have, <login>#<id> (DeleteUser). Here the same for the
-- accounts removed before: the id is in the removal's job. What is older
-- than the account that has the login now, and no removal explains, was not
-- its own either (somebody typed the name at the sign-in form): #0.
CREATE TABLE removed_accounts AS
    SELECT json_extract(p.payload, '$.login') AS login, json_extract(p.payload, '$.user_id') AS id, p.at AS at, p.status AS status
    FROM (SELECT CASE WHEN json_valid(payload) THEN payload ELSE '{}' END AS payload, julianday(COALESCE(finished_at, started_at, created_at)) AS at, status
        FROM jobs WHERE type = 'user.delete') AS p;
DELETE FROM removed_accounts WHERE login IS NULL OR id IS NULL OR (status <> 'done' AND login IN (SELECT login FROM users));
CREATE INDEX removed_accounts_login ON removed_accounts(login, at);
UPDATE jobs SET requested_by = requested_by || '#' || COALESCE((SELECT r.id FROM removed_accounts AS r WHERE r.login = jobs.requested_by AND r.at >= julianday(jobs.created_at) ORDER BY r.at LIMIT 1), 0)
    WHERE requested_by IN (SELECT login FROM removed_accounts UNION SELECT login FROM users)
    AND NOT EXISTS (SELECT 1 FROM users AS u WHERE u.login = jobs.requested_by AND julianday(u.created_at) <= julianday(jobs.created_at))
    AND (requested_by IN (SELECT login FROM users) OR EXISTS (SELECT 1 FROM removed_accounts AS r WHERE r.login = jobs.requested_by AND r.at >= julianday(jobs.created_at)));
UPDATE audit_log SET actor = actor || '#' || COALESCE((SELECT r.id FROM removed_accounts AS r WHERE r.login = audit_log.actor AND r.at >= julianday(audit_log.ts) ORDER BY r.at LIMIT 1), 0)
    WHERE actor IN (SELECT login FROM removed_accounts UNION SELECT login FROM users)
    AND NOT EXISTS (SELECT 1 FROM users AS u WHERE u.login = audit_log.actor AND julianday(u.created_at) <= julianday(audit_log.ts))
    AND (actor IN (SELECT login FROM users) OR EXISTS (SELECT 1 FROM removed_accounts AS r WHERE r.login = audit_log.actor AND r.at >= julianday(audit_log.ts)));
DROP TABLE removed_accounts;
-- Where an account signed in from lately: past the limit of wrong passwords
-- for an account these networks still get their tries, or anybody could keep
-- its owner out. The audit log knows the ones so far.
CREATE TABLE signin_networks (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    network TEXT NOT NULL,
    last_at TEXT NOT NULL,
    PRIMARY KEY (user_id, network)
) WITHOUT ROWID;
INSERT INTO signin_networks(user_id, network, last_at)
    SELECT u.id, mp_network(a.ip), MAX(a.ts) FROM audit_log AS a JOIN users AS u ON u.login = a.actor
    WHERE a.action = 'auth.login' AND a.result = 'ok' AND mp_network(a.ip) <> ''
    GROUP BY u.id, mp_network(a.ip);
