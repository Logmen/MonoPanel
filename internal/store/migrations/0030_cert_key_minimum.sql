-- The certificate minimum (ECDSA P-384 / RSA-3072) is applied when a
-- certificate is ordered, not here. Up to 0.9.16 this migration moved the
-- stored key type of every ACME record up (ec256 -> ec384, rsa2048 ->
-- rsa3072), but a panel up to 0.9.15 knows no such type and refuses to
-- renew it, and going back to it after an upgrade restores its binary, not
-- the database: the records keep the type they have, and the order moves it
-- up (acme.NormalizeKeyType). The version row stays, so that every database
-- has the same list of migrations.
SELECT 1;
