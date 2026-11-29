-- 0025 rebuilt api_tokens with AUTOINCREMENT, which counts on from the
-- largest id the copied rows have: the id of the newest token revoked under
-- 0.9.13 (mp token revoke, or a console's token, gone as its command ended)
-- was given once more after the upgrade, and a script or an audit entry
-- that named it named the new token. Every token came from an action the
-- audit log lists — token.create, a console.run (one token for its
-- command) or a migrate.grant — and a plain INTEGER PRIMARY KEY gave the
-- largest id plus one: no id was larger than their number. The count starts
-- above that, above every id the audit log names from 0.9.14 on (details.id
-- of token.create and token.revoke), above the tokens there are and above
-- what it reached already; a gap in the ids is all it may cost.
INSERT INTO sqlite_sequence(name, seq)
    SELECT 'api_tokens', 0 WHERE NOT EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = 'api_tokens');
UPDATE sqlite_sequence SET seq = max(
    seq,
    coalesce((SELECT max(id) FROM api_tokens), 0),
    coalesce((SELECT max(CASE WHEN json_valid(details) THEN CAST(json_extract(details, '$.id') AS INTEGER) END) FROM audit_log WHERE action IN ('token.create', 'token.revoke')), 0),
    (SELECT count(*) FROM audit_log WHERE action IN ('token.create', 'console.run', 'migrate.grant'))
) WHERE name = 'api_tokens';
