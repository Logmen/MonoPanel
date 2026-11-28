-- totp_last_step is the time step (unix time / 30) of the last one-time code
-- an account signed in or confirmed 2FA with: a code is good for about 90 s
-- (one step either side for clock skew), and without it the same code
-- signed in again and again within that time (RFC 6238 §5.2).
ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0;
-- API token ids are never given again: with a plain INTEGER PRIMARY KEY,
-- SQLite handed the id of the newest token revoked to the next one, and the
-- id in an audit entry or a script named whichever token held it last.
-- AUTOINCREMENT needs the table rebuilt; nothing refers to its ids.
CREATE TABLE api_tokens_new (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    hash         TEXT NOT NULL UNIQUE,
    scopes       TEXT NOT NULL DEFAULT '[]',
    last_used_at TEXT,
    expires_at   TEXT,
    created_at   TEXT NOT NULL
);
INSERT INTO api_tokens_new(id, user_id, name, hash, scopes, last_used_at, expires_at, created_at)
    SELECT id, user_id, name, hash, scopes, last_used_at, expires_at, created_at FROM api_tokens;
DROP TABLE api_tokens;
ALTER TABLE api_tokens_new RENAME TO api_tokens;
