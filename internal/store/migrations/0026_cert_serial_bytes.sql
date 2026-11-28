-- A certificate's serial is written as openssl, browsers and CA portals
-- write it: upper-case hex of whole bytes. It used to be the shortest
-- lower-case hex of the number (big.Int.Text(16)), which drops the leading
-- zero of a serial whose first byte is below 0x10 (092AAD... became 92aad...).
-- The number is the same; padding the odd-length ones with a zero and
-- upper-casing gives exactly what acme.ParseCertificatePEM writes now.
UPDATE certificates SET serial = upper(CASE WHEN length(serial) % 2 = 1 THEN '0' || serial ELSE serial END) WHERE serial <> '';
