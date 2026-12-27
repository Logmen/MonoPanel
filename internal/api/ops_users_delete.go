package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/jobs"
	"monopanel/internal/osprofile"
	"monopanel/internal/store"
)

type userDeleteInput struct {
	Login string `path:"login" pattern:"^[a-z_][a-z0-9_-]{0,31}$"`
	Purge bool   `query:"purge" doc:"Also delete the home directory with every site and file; the mail of the account's domains goes without it too"`
}

type userDeletePayload struct {
	UserID int64  `json:"user_id"`
	Login  string `json:"login"`
	Purge  bool   `json:"purge"`
	// Sites are the domains of the account's sites when the delete was
	// queued. The job removes them inline, without a site.delete of their
	// own, and once it went through the doctor's jobs line forgets their
	// failures (site:<domain>) as it forgets the account's (jobFixes). A
	// payload of an older panel has none: their failures count until they
	// are a day old, as they did.
	Sites []string `json:"sites,omitempty"`
	// Was is the account's status before its removal was asked for: one
	// cancelled in the queue gives it back (undoCancelled).
	Was string `json:"was,omitempty"`
}

func (s *Server) registerUserDelete() {
	huma.Register(s.api, huma.Operation{
		OperationID: "users-delete", Method: http.MethodDelete, Path: "/users/{login}", Summary: "Delete a user (async): sites, databases, mail domains with their mailboxes, stored mail and DKIM keys, cron, app services, Valkey instances, certificates and the unix account; purge=true removes the home too",
		Tags: []string{"users"}, Security: secured, Metadata: adminOnly, DefaultStatus: http.StatusAccepted,
	}, func(ctx context.Context, in *userDeleteInput) (*jobRefOutput, error) {
		p := principalFrom(ctx)
		u, err := s.db.GetUserByLogin(ctx, in.Login)
		if errors.Is(err, store.ErrNotFound) {
			return nil, huma.Error404NotFound("user not found")
		}
		if err != nil {
			return nil, err
		}
		if u.Login == p.Login || (p.UserID != 0 && u.ID == p.UserID) {
			return nil, huma.Error422UnprocessableEntity("you cannot delete your own account")
		}
		if u.Role == store.RoleAdmin {
			counts, _ := s.db.CountUsers(ctx)
			if counts[store.RoleAdmin] <= 1 {
				return nil, huma.Error422UnprocessableEntity("the last administrator cannot be deleted")
			}
		}
		if err := s.webmailOnItsWay(ctx, u); err != nil {
			return nil, err
		}
		sites, err := s.db.ListSites(ctx, u.ID)
		if err != nil {
			return nil, err
		}
		payload := userDeletePayload{UserID: u.ID, Login: u.Login, Purge: in.Purge}
		for _, site := range sites {
			payload.Sites = append(payload.Sites, site.Domain)
		}
		// Not beside an in-place restore into the home (restoreRefused says
		// why): refused while one is queued or runs, marked otherwise, and a
		// restore asked for or starting from then on is refused
		// (markRemoval). The home of an account without a unix user yet
		// counts too: a provision under way may still make it, for the
		// removal to purge. Marked and queued in one: a cancel of an earlier
		// removal of the account meanwhile would find neither (cancelJob).
		var job *store.Job
		if err := s.markRemoval(ctx, "the account", s.homeOf(u), func() error {
			key := "user:" + u.Login
			was, err := s.db.MarkUserRemoval(ctx, u.ID)
			if err != nil {
				return err
			}
			payload.Was = s.statusBefore(ctx, was, "user.delete", key)
			job, err = s.jobs.Enqueue(ctx, "user.delete", payload, jobs.WithLockKey(key), jobs.WithRequestedBy(p.Login))
			return err
		}); err != nil {
			return nil, err
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "user.delete", Target: u.Login, IP: requestInfo(ctx).IP, Details: map[string]any{"purge": in.Purge}})
		return &jobRefOutput{Status: http.StatusAccepted, Body: apitypes.JobRef{JobID: job.ID}}, nil
	})
}

// jobUserDelete tears down everything a user owns, then the account itself.
func (s *Server) jobUserDelete(ctx context.Context, jc *jobs.Context) error {
	var p userDeletePayload
	if err := jc.Unmarshal(&p); err != nil {
		return err
	}
	// The account may be gone already: its removal asked for twice, while
	// the first still waited behind another job of the account, runs after
	// the first under the same key. Done then, as for a site removed twice.
	// An account by another login under the row id is not this one: SQLite
	// gives the id of the newest row to the next once that row is gone.
	u, err := s.db.GetUserByID(ctx, p.UserID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && p.Login != "" && u.Login != p.Login) {
		jc.Progress(100, "the account "+p.Login+" is gone already: nothing to remove")
		return nil
	}
	if err != nil {
		return err
	}
	// A failure suspends the account, which leaves its mark: the way back
	// for an administrator. A shutdown is not a failure: the runner keeps
	// the job running and queues it again at the next start, and until it
	// is over the account must stay being removed — no in-place restore into
	// its home beside the purge, no change of its sites, no log rotation
	// that keeps a user the removal then takes (as siteFail for a site).
	// The job's own time limit is a failure (context.DeadlineExceeded).
	fail := func(err error) error {
		if errors.Is(ctx.Err(), context.Canceled) {
			return err
		}
		_ = s.db.SetUserStatus(context.WithoutCancel(ctx), u.ID, store.UserSuspended)
		return err
	}

	// As the request asked, and the time since: a move of the webmail into
	// the account may have begun.
	if err := s.webmailOnItsWay(ctx, u); err != nil {
		return fail(err)
	}

	jc.Progress(10, "sites")
	listed, err := s.db.ListSites(ctx, u.ID)
	if err != nil {
		return fail(err)
	}
	// The sites' trees stay in the home, which the purge removes below with
	// the unix user — when there is one. A provision that failed halfway made
	// it and did not get to say so in the record.
	unixUser := u.UnixUID != nil || s.unixUserLeft(u.Login)
	tree := treeKept
	if p.Purge && unixUser {
		tree = treeWithHome
	}
	// The certificates named after the sites go once the sites are gone:
	// another site may serve one (a wildcard, a name among its names) —
	// a site of this account removed later in the loop, whose configuration
	// still names its files, or another account's.
	var certs []*store.Certificate
	seenCert := map[int64]bool{}
	var sites []*store.Site // the ones removed
	for _, site := range listed {
		if err := s.removeSiteConfig(ctx, jc, site, u, tree); errors.Is(err, errSiteMovedAway) {
			jc.Logf("site %s stays: it belongs to another account now", site.Domain)
			continue
		} else if err != nil {
			return fail(fmt.Errorf("site %s: %w", site.Domain, err))
		}
		sites = append(sites, site)
		for _, name := range append([]string{site.Domain}, site.Aliases...) {
			c, err := s.db.GetCertificateByName(ctx, name)
			if err != nil || c.Name == s.cfg.Web.Hostname || seenCert[c.ID] {
				continue
			}
			seenCert[c.ID] = true
			certs = append(certs, c)
		}
		// The site's own site.delete, which runs beside this job under a
		// key of its own, may have taken the row while this job waited for
		// the site's lock: nothing is left to delete then.
		if err := s.db.DeleteSite(ctx, site.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
			return fail(err)
		}
	}
	if err := s.webmailOffAccount(ctx, jc, u); err != nil {
		return fail(err)
	}
	// And the ones of sites it had before: with the account's row gone they
	// would pass for the panel's own, which serve anybody's site.
	left, err := s.accountCerts(ctx, u)
	if err != nil {
		return fail(err)
	}
	for _, c := range left {
		if c.Name != s.cfg.Web.Hostname && !seenCert[c.ID] {
			seenCert[c.ID] = true
			certs = append(certs, c)
		}
	}
	// Backup targets whose schedule backed up one of the sites stop doing so.
	var siteScopes []string
	for _, site := range sites {
		siteScopes = append(siteScopes, "site:"+site.Domain)
	}
	if len(siteScopes) > 0 {
		s.retireBackupScopes(ctx, "the site was deleted with the account "+u.Login, jc.Logf, siteScopes...)
	}
	// A site gone may have been the one for the clients without SNI of its
	// address: the default server stops naming its certificate's files
	// before they go.
	if len(certs) > 0 {
		s.syncDefaultServers(ctx, jc.Logf)
	}
	for _, c := range certs {
		s.decorateCertUsage(ctx, []*store.Certificate{c})
		users := c.UsedBySites
		if c.UsedByPanel {
			users = append(users, "the panel")
		}
		if len(users) > 0 {
			jc.Logf("certificate %s kept: %s still serve it", c.Name, strings.Join(users, ", "))
			// It goes on as the account's whose site is on it.
			if c.UserID != nil && *c.UserID == u.ID && len(c.UsedBySites) > 0 {
				if site, err := s.db.GetSiteByDomain(ctx, c.UsedBySites[0]); err != nil {
					jc.Logf("certificate %s: its owner stays unset: %v", c.Name, err)
				} else if err := s.db.SetCertificateOwner(ctx, c.ID, site.UserID); err != nil {
					jc.Logf("certificate %s: its owner stays unset: %v", c.Name, err)
				}
			}
			continue
		}
		if err := s.acme.Remove(c.Name); err != nil {
			jc.Logf("certificate %s: files not removed: %v", c.Name, err)
		}
		if err := s.db.DeleteCertificate(ctx, c.ID); err == nil {
			jc.Logf("certificate %s removed", c.Name)
		}
	}

	jc.Progress(35, "databases")
	dbs, err := s.db.ListDatabases(ctx, u.ID)
	if err != nil {
		return fail(err)
	}
	for _, db := range dbs {
		sql := fmt.Sprintf("DROP DATABASE IF EXISTS `%s`;\n", db.Name)
		for _, a := range db.Users {
			sql += fmt.Sprintf("DROP USER IF EXISTS %s;\n", sqlAccount(a.Name, a.Host))
		}
		sql += "FLUSH PRIVILEGES;\n"
		if _, err := s.mysqlExec(ctx, sql); err != nil {
			return fail(fmt.Errorf("database %s: %w", db.Name, err))
		}
		if err := s.db.DeleteDatabase(ctx, db.ID); err != nil {
			return fail(err)
		}
		s.pmaDropDatabases(ctx, db.Name)
		jc.Logf("database %s dropped", db.Name)
		s.retireBackupScopes(ctx, "the database was deleted with the account "+u.Login, jc.Logf, "db:"+db.Name)
	}

	jc.Progress(50, "mail")
	// Домены каскадно уйдут вместе с аккаунтом, но письма на диске и карты
	// postfix сами не исчезнут — их надо убрать до удаления строк.
	// Without purge too: the mail is not in the home but under mailBase, and
	// the domain it was received for is gone with the account. The web
	// UI's dialog, mp user rm and the job's last line say so.
	mailDomains, err := s.db.ListMailDomains(ctx, u.ID)
	if err != nil {
		return fail(err)
	}
	for _, d := range mailDomains {
		if _, err := s.agent.RemovePaths(ctx, &agent.RemovePathsRequest{Paths: []string{mailBase + "/" + d.Name, dkimDir + "/keys/" + d.Name}, Recursive: true}); err != nil {
			jc.Logf("mail domain %s: files not removed: %v", d.Name, err)
		}
		if err := s.db.DeleteMailDomain(ctx, d.ID); err != nil {
			return fail(err)
		}
		jc.Logf("mail domain %s removed (%d mailboxes)", d.Name, d.Mailboxes)
	}
	if len(mailDomains) > 0 {
		if err := s.applyMail(ctx, jc.Logf); err != nil {
			jc.Logf("warning: mail configuration not regenerated: %v", err)
		}
	}

	jc.Progress(55, "app services and cron")
	apps, err := s.db.ListApps(ctx, u.ID)
	if err != nil {
		return fail(err)
	}
	for _, a := range apps {
		if err := s.removeApp(ctx, a); err != nil {
			return fail(fmt.Errorf("app %s: %w", a.Name, err))
		}
		s.db.DeleteApp(ctx, a.ID) //nolint:errcheck
		jc.Logf("app service %s removed", a.Unit())
	}
	if n, err := s.removeUserValkey(ctx, u.ID); err != nil {
		return fail(err)
	} else if n > 0 {
		jc.Logf("valkey instances removed: %d", n)
	}
	if unixUser {
		if res, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "crontab", Args: []string{"-r", "-u", u.Login}, TimeoutSeconds: 30}); err == nil && res.ExitCode == 0 {
			jc.Logf("crontab removed")
		}
	}

	jc.Progress(70, "shared folders")
	// Folders of other accounts mounted into this home go before the home does.
	if err := s.removeUserShares(ctx, jc, u.ID); err != nil {
		return fail(err)
	}

	jc.Progress(75, "unix account")
	if unixUser {
		// Its Apache and its own php-fpm, their children the account's, stop
		// before the account goes; the last of its sites above stopped it already, unless that
		// failed.
		if s.apacheInstalled(ctx) && s.profile.Family() == osprofile.FamilyDebian {
			if err := s.retireApacheInstance(ctx, jc.Logf, u, 0); err != nil {
				return fail(err)
			}
			if err := s.retireAccountFPMs(ctx, jc.Logf, u.Login); err != nil {
				return fail(err)
			}
		}
		// The account is "deleting" and drops out of the log rotation before
		// its unix user goes: logrotate must not meet an unknown su user.
		if err := s.applySiteLogrotate(ctx); err != nil {
			jc.Logf("site log rotation not updated: %v", err)
		}
		home := u.Home
		if home == "" {
			home = s.cfg.WWWRoot + "/" + u.Login
		}
		res, err := s.agent.RemoveUnixUser(ctx, &agent.RemoveUnixUserRequest{Login: u.Login, RemoveHome: p.Purge, HomeUnder: s.cfg.WWWRoot, Home: home})
		if err != nil {
			return fail(err)
		}
		switch {
		case !res.Removed:
			jc.Logf("unix user %s was already absent", u.Login)
		case res.HomeRemoved:
			jc.Logf("unix user %s removed with %s (%d processes stopped)", u.Login, home, res.Killed)
		default:
			jc.Logf("unix user %s removed (%d processes stopped)", u.Login, res.Killed)
		}
		// What is kept is root's (the agent's retireKept): the account's
		// uid and gid go to no later account, and one made again under the
		// login gets the files back.
		if !p.Purge {
			if res.HomeRetired {
				jc.Logf("files kept in %s, now root's (root:root, mode 0700): an account made again as %s gets them back, or remove them with rm -rf as root", home, u.Login)
			} else {
				jc.Logf("files, if any, kept in %s", home)
			}
			if res.Note != "" {
				jc.Logf("warning: %s", res.Note)
			}
		}
		// The site logs are not in the home: a purge takes them along, or a
		// later account by the same name would find them in its directory.
		switch {
		case p.Purge:
			if res, err := s.agent.RemoveSiteLogs(ctx, &agent.RemoveSiteLogsRequest{Login: u.Login}); err != nil {
				jc.Logf("warning: site logs in %s not removed: %v", s.siteLogDir(u.Login), err)
			} else if res.Removed {
				jc.Logf("site logs removed: %s", s.siteLogDir(u.Login))
			}
		case res.LogsRetired:
			jc.Logf("site logs kept in %s, now root's", s.siteLogDir(u.Login))
		default:
			jc.Logf("site logs, if any, kept in %s", s.siteLogDir(u.Login))
		}
	}

	jc.Progress(95, "panel account")
	// The grants to hand the account over go with its row (DeleteUser): a
	// later account by the login is not the one they were issued for.
	revoked, err := s.db.DeleteUser(context.WithoutCancel(ctx), u.ID)
	if err != nil {
		return fail(err)
	}
	for _, t := range revoked {
		jc.Logf("token #%d %s revoked: it was issued to hand this account over", t.ID, t.Name)
		s.db.Audit(context.WithoutCancel(ctx), store.AuditEntry{Actor: "system", Action: "token.revoke", Target: t.Name, Details: map[string]any{"id": t.ID, "scopes": t.Scopes, "reason": "the account " + u.Login + " was deleted"}})
	}
	s.retireBackupScopes(context.WithoutCancel(ctx), "the account was deleted", jc.Logf, "user:"+u.Login)
	// The lists of the shared services lost it with its row: the table that
	// holds the server to them lets its uid through no longer.
	if _, err := s.applyLocalGuard(context.WithoutCancel(ctx), false); err != nil {
		jc.Logf("warning: the table that decides which accounts connect to the shared services still names %s's uid; the panel loads it again within the hour: %v", u.Login, err)
	}
	// Its Apache's backend secret, should retiring it have kept the secret
	// (retireApacheInstance): a later account must not find it by its id.
	if err := s.db.DeleteSetting(context.WithoutCancel(ctx), apacheBackendSetting(u)); err != nil {
		jc.Logf("warning: the backend secret of the Apache of %s stays in the database: %v", u.Login, err)
	}
	if err := s.forgetWebmailAccount(context.WithoutCancel(ctx), u); err != nil {
		jc.Logf("warning: the mail settings still name %s as the webmail's account: %v", u.Login, err)
	}
	// The account's sites are gone: their logs leave the fail2ban jails.
	s.refreshFail2ban(ctx)
	// Its sites gone, perhaps the last with HTTP/3: their QUIC sockets and
	// udp/443 go too.
	s.syncHTTP3(ctx, jc.Logf)
	jc.Progress(100, fmt.Sprintf("user %s deleted (%d sites, %d databases, %d mail domains, %d apps)", u.Login, len(sites), len(dbs), len(mailDomains), len(apps)))
	return nil
}
