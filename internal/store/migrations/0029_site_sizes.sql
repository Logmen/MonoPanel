-- What a site's tree (<home>/data/www/<domain>) takes on disk, as du -sb
-- measured it last, and when: the API measures it in the background
-- (internal/api/site_sizes.go). NULL until the first measuring: a site never
-- measured shows that it was not, never 0.
ALTER TABLE sites ADD COLUMN files_bytes INTEGER;
ALTER TABLE sites ADD COLUMN files_measured_at TEXT;

-- The site a database belongs to, for the sizes of a site: NULL is none.
-- A database goes with a site of its own account only (the API checks it).
-- The site's removal leaves the database, unlinked.
ALTER TABLE databases ADD COLUMN site_id INTEGER REFERENCES sites(id) ON DELETE SET NULL;
CREATE INDEX databases_site ON databases(site_id);

-- The databases the CMS installer made for a site (sites.cms_database) go
-- with their site, when it is a site of the database's own account. Nothing
-- else is linked by itself: which site uses a database made by hand only
-- its owner can say (mp db set --site).
UPDATE databases SET site_id = (
    SELECT s.id FROM sites s WHERE s.user_id = databases.user_id AND s.cms_database = databases.name ORDER BY s.id LIMIT 1
) WHERE site_id IS NULL AND EXISTS (
    SELECT 1 FROM sites s WHERE s.user_id = databases.user_id AND s.cms_database = databases.name
);
