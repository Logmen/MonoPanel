-- The certificate minimum (ECDSA P-384 / RSA-3072): the key an ACME
-- certificate is ordered with next moves up. The key it has now stays until
-- that order; the renewal loop renews the ACME certificates below the
-- minimum ahead of time, a few at a time. Imported (custom) and self-signed
-- rows keep the type of the key they really have.
UPDATE certificates SET key_type = 'ec384' WHERE kind = 'acme' AND key_type IN ('ec256', '');
UPDATE certificates SET key_type = 'rsa3072' WHERE kind = 'acme' AND key_type = 'rsa2048';
