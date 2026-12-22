-- The token the console gives the command it runs (POST /system/console) is
-- bound to what started it: the browser session (session_id) or the API
-- token (parent_id). Whichever way that one ends — a sign-out, a new
-- password, a suspension, a revoke — the row goes with it. console marks
-- these tokens: the API deletes at its start those an earlier run left.
ALTER TABLE api_tokens ADD COLUMN console INTEGER NOT NULL DEFAULT 0;
ALTER TABLE api_tokens ADD COLUMN session_id TEXT REFERENCES sessions(id) ON DELETE CASCADE;
ALTER TABLE api_tokens ADD COLUMN parent_id INTEGER REFERENCES api_tokens(id) ON DELETE CASCADE;
-- Those an older panel left when it was killed during a command carry no
-- mark. They are told by their name and a term of half an hour: POST /tokens
-- gives a day at least, and a migration grant has another name.
DELETE FROM api_tokens WHERE name GLOB 'console [0-9][0-9]:[0-9][0-9]:[0-9][0-9]'
    AND expires_at IS NOT NULL AND julianday(expires_at) - julianday(created_at) < 0.5;
-- A grant to hand an account over goes with the account from now on
-- (DeleteUser). One whose account an older panel removed would open the next
-- account of that login. The scope is compared whole, as the handlers do.
DELETE FROM api_tokens WHERE json_valid(scopes)
    AND EXISTS (SELECT 1 FROM json_each(api_tokens.scopes) AS s WHERE s.value GLOB 'migrate:user:*')
    AND NOT EXISTS (SELECT 1 FROM json_each(api_tokens.scopes) AS s JOIN users ON s.value = 'migrate:user:' || users.login);
