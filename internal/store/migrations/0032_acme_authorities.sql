-- Certificate authorities that take orders with the keys of a subscription
-- (ACME external account binding), Sectigo and others that sell their
-- certificates. eab_hmac_enc is encrypted like the credentials of the DNS
-- providers.
CREATE TABLE acme_authorities (
    id            INTEGER PRIMARY KEY,
    name          TEXT NOT NULL UNIQUE,
    directory_url TEXT NOT NULL,
    eab_kid       TEXT NOT NULL,
    eab_hmac_enc  TEXT NOT NULL,
    account_url   TEXT NOT NULL DEFAULT '',
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    UNIQUE (directory_url, eab_kid)
);
-- The authority a certificate is ordered from and renewed at; '' is a CA
-- without such keys, the one of directory_url (Let's Encrypt).
ALTER TABLE certificates ADD COLUMN ca TEXT NOT NULL DEFAULT '';
