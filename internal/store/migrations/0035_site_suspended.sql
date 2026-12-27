-- A suspension is an administrator's, and only an administrator's word lifts
-- it. Up to 0.9.17 it was the site's status alone, and an apply writes the
-- status it ends with: one that failed made a suspended site a failed one,
-- and the next that went through made it live. suspended is the fact itself,
-- and the status follows it, however an apply ends (store/sites.go).
ALTER TABLE sites ADD COLUMN suspended INTEGER NOT NULL DEFAULT 0;
UPDATE sites SET suspended=1 WHERE status='suspended';
-- A site that failed after its suspension is suspended again, and so is one
-- whose removal is under way, should the removal fail: the last word of the
-- administrators on it, by the audit log since the site was made, is the
-- suspension. A failed site without one stays failed. One that is live
-- against that word is left as it is, since it has visitors, and so is one
-- that failed only after an apply had brought it back — an administrator's
-- mp site apply may have been the word that did: mp doctor names both (the
-- "suspensions" line).
UPDATE sites SET suspended=1 WHERE status IN ('error','deleting') AND 'site.suspend' = (
    SELECT a.action FROM audit_log AS a
    WHERE a.target=sites.domain AND a.action IN ('site.suspend','site.unsuspend') AND a.result='ok'
        AND julianday(a.ts) >= julianday(sites.created_at)
    ORDER BY a.id DESC LIMIT 1)
    AND NOT EXISTS (
    SELECT 1 FROM jobs AS j
    WHERE j.lock_key='site:' || sites.domain AND j.type='site.apply' AND j.status='done' AND j.message LIKE '% is live (%'
        AND julianday(j.created_at) > (
            SELECT max(julianday(a.ts)) FROM audit_log AS a
            WHERE a.target=sites.domain AND a.action='site.suspend' AND a.result='ok'));
UPDATE sites SET status='suspended' WHERE suspended=1 AND status='error';
-- A shared folder given without PHP lies below its site's docroot, and is
-- another one once the docroot changes. former are the ones it was before,
-- from the site's root (a JSON list): the guest's files are there still, and
-- PHP in them stays denied (store/shares.go).
ALTER TABLE user_shares ADD COLUMN former TEXT NOT NULL DEFAULT '[]';
-- An install of a CMS puts the CMS's files into the docroot before its
-- installer has run, and whoever opens the site in between can finish the
-- installer as the CMS's administrator. cms_install names such an install
-- until it has finished, or has gone without a trace (a JSON object, '' for
-- none), and the site is closed to visitors meanwhile (store/sites.go).
ALTER TABLE sites ADD COLUMN cms_install TEXT NOT NULL DEFAULT '';
