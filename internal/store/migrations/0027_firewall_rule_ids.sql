-- Firewall rule ids are never given again: with a plain INTEGER PRIMARY KEY,
-- SQLite handed the id of the newest rule deleted to the next one, and an
-- audit entry "firewall.rule.delete 2" or a script's "mp firewall rm 2"
-- named whichever rule held #2 last. AUTOINCREMENT needs the table rebuilt,
-- every row kept with its id; nothing refers to the ids.
CREATE TABLE firewall_rules_new (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    kind       TEXT NOT NULL,              -- allow | deny
    proto      TEXT NOT NULL DEFAULT 'tcp', -- tcp | udp | any
    port       TEXT NOT NULL DEFAULT '',    -- 22, 8000-8100, '' = any
    source     TEXT NOT NULL DEFAULT '',    -- ip or cidr, '' = any
    comment    TEXT NOT NULL DEFAULT '',
    enabled    INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);
INSERT INTO firewall_rules_new(id, kind, proto, port, source, comment, enabled, created_at)
    SELECT id, kind, proto, port, source, comment, enabled, created_at FROM firewall_rules;
DROP TABLE firewall_rules;
ALTER TABLE firewall_rules_new RENAME TO firewall_rules;
-- AUTOINCREMENT counts on from the largest id there is now; a rule deleted
-- before the upgrade with a larger id than every rule left would have its
-- id given once more. The audit log names the ids of deleted rules
-- (firewall.rule.delete, target) and, from 0.9.14 on, of added ones
-- (firewall.rule, details.id). A ban that an unban took away under 0.9.13
-- is named by its address alone (firewall.ban, firewall.unban). Each rule
-- came from an add or a ban, which the audit log lists (all but an add of
-- 0.9.13 whose table then failed to load), and a plain INTEGER PRIMARY KEY
-- gave the largest id plus one: no id was larger than their number. The
-- count starts above all of these; a gap in the ids is all it may cost.
DELETE FROM sqlite_sequence WHERE name = 'firewall_rules';
INSERT INTO sqlite_sequence(name, seq) VALUES('firewall_rules', max(
    coalesce((SELECT max(id) FROM firewall_rules), 0),
    coalesce((SELECT max(CAST(target AS INTEGER)) FROM audit_log WHERE action = 'firewall.rule.delete'), 0),
    coalesce((SELECT max(CASE WHEN json_valid(details) THEN CAST(json_extract(details, '$.id') AS INTEGER) END) FROM audit_log WHERE action = 'firewall.rule'), 0),
    (SELECT count(*) FROM audit_log WHERE action IN ('firewall.rule', 'firewall.ban'))
));
