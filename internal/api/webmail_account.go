package api

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/user"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/jobs"
	"monopanel/internal/store"
)

// The webmail handles the mail password of everybody who signs in to it, and
// its configuration names the database with their sessions, contacts and
// identities and the key the sessions are encrypted with. It runs as the
// account its site belongs to, and so does everything else of that account:
// the code of another site, an app, somebody's shell reads the configuration
// just as the webmail does. So the webmail gets an account of its own, which
// the panel makes for it and nobody signs in to. An administrator can still
// name another one, and is told what shares it.

const (
	// settingWebmailAccount is the account the panel made for the webmail
	// (webmailAccountRecord).
	settingWebmailAccount = "mail.webmail_account"
	// settingWebmailMove is a move of the webmail into its own account
	// (webmailMoveRecord), from the moment its tables leave the database of
	// the account it had until nothing of that account's is left to see to.
	settingWebmailMove = "mail.webmail_move"
)

// webmailAccountRecord names an account by both: the id and the login of one
// that is gone can each be given to another.
type webmailAccountRecord struct {
	ID    int64  `json:"id"`
	Login string `json:"login"`
}

type webmailMoveRecord struct {
	SiteID int64                `json:"site_id"`
	Domain string               `json:"domain"`
	From   webmailAccountRecord `json:"from"`
	To     webmailAccountRecord `json:"to"`
}

// webmailRecord reads one of the two settings; false when it is not there.
func (s *Server) webmailRecord(ctx context.Context, key string, into any) (bool, error) {
	raw, err := s.db.GetSetting(ctx, key)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return json.Unmarshal([]byte(raw), into) == nil, nil
}

func (s *Server) saveWebmailRecord(ctx context.Context, key string, rec any) error {
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return s.db.SetSetting(context.WithoutCancel(ctx), key, string(raw))
}

// recordedAccount is the account a record names: nil for one that is gone
// or on its way out.
func (s *Server) recordedAccount(ctx context.Context, rec webmailAccountRecord) (*store.User, error) {
	u, err := s.db.GetUserByID(ctx, rec.ID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && (u.Login != rec.Login || u.Role != store.RoleUser || u.Status == store.UserDeleting)) {
		return nil, nil
	}
	return u, err
}

// webmailOwnAccount is the account the panel made for the webmail, nil while
// there is none.
func (s *Server) webmailOwnAccount(ctx context.Context) (*store.User, error) {
	var rec webmailAccountRecord
	if ok, err := s.webmailRecord(ctx, settingWebmailAccount, &rec); err != nil || !ok {
		return nil, err
	}
	return s.recordedAccount(ctx, rec)
}

// isWebmailOwn tells whether u is that account.
func (s *Server) isWebmailOwn(ctx context.Context, u *store.User) bool {
	own, err := s.webmailOwnAccount(ctx)
	return err == nil && own != nil && own.ID == u.ID
}

// forgetWebmailAccount takes an account that was removed out of the records:
// the id of the newest account goes to the next one, and somebody can give
// that one its login too.
func (s *Server) forgetWebmailAccount(ctx context.Context, u *store.User) error {
	gone := webmailAccountRecord{ID: u.ID, Login: u.Login}
	var acc webmailAccountRecord
	if ok, err := s.webmailRecord(ctx, settingWebmailAccount, &acc); err != nil {
		return err
	} else if ok && acc == gone {
		if err := s.db.DeleteSetting(ctx, settingWebmailAccount); err != nil {
			return err
		}
	}
	var move webmailMoveRecord
	if ok, err := s.webmailRecord(ctx, settingWebmailMove, &move); err != nil || !ok || (move.From != gone && move.To != gone) {
		return err
	}
	return s.db.DeleteSetting(ctx, settingWebmailMove)
}

// webmailOnItsWay says why an account cannot be removed just now: a move
// under way, or one that stopped half way, has everybody's contacts in its
// database, while the site of the webmail is still another account's.
// Removing the site first says that nobody needs them. It goes by the record
// and not by the plan of the move: once the removal's job asks, the account is
// marked as on its way out, and the plan takes such an account for gone.
func (s *Server) webmailOnItsWay(ctx context.Context, u *store.User) error {
	var move webmailMoveRecord
	if ok, err := s.webmailRecord(ctx, settingWebmailMove, &move); err != nil || !ok || move.To != (webmailAccountRecord{ID: u.ID, Login: u.Login}) {
		return err
	}
	site, err := s.db.GetSite(ctx, move.SiteID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if site.UserID != move.From.ID || site.Domain != move.Domain || site.Domain != s.loadMailConfig(ctx).Webmail {
		return nil
	}
	return huma.Error409Conflict(fmt.Sprintf("the webmail %s is half way into this account, and everybody's contacts are in its database already: finish that first (mp mail webmail %s --own-account)", site.Domain, site.Domain))
}

// webmailOffAccount has the server run the webmail as the account it belongs
// to before one it has left is removed. The removal does not see the site,
// another account's by then, while the server may still have the
// configuration from before: the apply after the move has not come yet, or
// has failed. php-fpm does not start with the pool of a user who is gone, nor
// nginx with a log in a directory that is gone, and with them no site does.
func (s *Server) webmailOffAccount(ctx context.Context, jc *jobs.Context, u *store.User) error {
	c := s.loadMailConfig(ctx)
	if c.Webmail == "" {
		return nil
	}
	site, err := s.db.GetSiteByDomain(ctx, c.Webmail)
	if errors.Is(err, store.ErrNotFound) || err == nil && site.UserID == u.ID {
		return nil
	}
	if err != nil {
		return err
	}
	names := func(conf string) bool {
		return strings.Contains(conf, s.homeOf(u)+"/") || strings.Contains(conf, s.siteLogDir(u.Login)+"/")
	}
	runs := func(files ...string) (bool, error) {
		for _, file := range files {
			if file == "" {
				continue
			}
			conf, err := s.siteBlock(ctx, file)
			if err != nil || names(conf) {
				return err == nil, err
			}
		}
		return false, nil
	}
	l := s.layoutFor(site, u)
	if as, err := runs(l.nginxConf, l.sharedConf); err != nil {
		return err
	} else if as {
		jc.Logf("the server still runs the webmail %s as %s, whose it is no more: applying it", site.Domain, u.Login)
		if err := s.applySite(ctx, jc.Step(30, 35), sitePayload{SiteID: site.ID}); err != nil && !errors.Is(err, errSiteGone) {
			return fmt.Errorf("the server still runs the webmail %s as %s: %w", site.Domain, u.Login, err)
		}
	}
	// The block on the webmail's port is none of the sites': the agent does
	// not read it out, and the API does itself.
	if conf, err := s.readNginxFile(s.webmailConfPath()); err != nil || !names(conf) {
		return err
	}
	return s.applyMail(ctx, jc.Logf)
}

// webmailNeighbours is what else the webmail's account runs beside the
// webmail's site: all of it reads the webmail's configuration. nil for
// nothing.
func (s *Server) webmailNeighbours(ctx context.Context, owner *store.User, domain string) (*apitypes.WebmailNeighbours, error) {
	out := apitypes.WebmailNeighbours{Shell: owner.Shell}
	sites, err := s.db.ListSites(ctx, owner.ID)
	if err != nil {
		return nil, err
	}
	for _, site := range sites {
		if site.Domain != domain && site.Status != store.SiteDeleting {
			out.Sites = append(out.Sites, site.Domain)
		}
	}
	apps, err := s.db.ListApps(ctx, owner.ID)
	if err != nil {
		return nil, err
	}
	for _, app := range apps {
		out.Apps = append(out.Apps, app.Name)
	}
	if len(out.Sites) == 0 && len(out.Apps) == 0 && !out.Shell {
		return nil, nil
	}
	return &out, nil
}

// neighboursText names them for the log and the doctor.
func neighboursText(n *apitypes.WebmailNeighbours) string {
	var parts []string
	for _, l := range []struct {
		one, many string
		names     []string
	}{{"the site", "the sites", n.Sites}, {"the app", "the apps", n.Apps}} {
		word := l.many
		switch len(l.names) {
		case 0:
			continue
		case 1:
			word = l.one
		}
		parts = append(parts, word+" "+strings.Join(shortList(l.names, 3), ", "))
	}
	if n.Shell {
		parts = append(parts, "a shell")
	}
	return strings.Join(parts, " and ")
}

// webmailSharedText is what the log and the doctor say of a webmail that
// shares its account, and what to do about it. The account the panel made for
// the webmail is not left for another: what does not belong there goes.
func (s *Server) webmailSharedText(ctx context.Context, domain string, owner *store.User, n *apitypes.WebmailNeighbours) string {
	text := fmt.Sprintf("the webmail %s runs in the account %s, which also has %s: whatever runs there can read the webmail's configuration, that is the key of its sessions and the database with everybody's contacts", domain, owner.Login, neighboursText(n))
	if s.isWebmailOwn(ctx, owner) {
		fix := "keep nothing else in it"
		switch {
		case len(n.Sites) > 0:
			fix = "mp site rm " + n.Sites[0] + " removes what nobody needs"
		case n.Shell:
			fix = "mp user set " + owner.Login + " --sftp-only takes the shell away"
		}
		return text + "; the account was made for the webmail alone: " + fix
	}
	return text + "; mp mail webmail " + domain + " --own-account gives the webmail an account of its own and keeps its address, contacts and settings"
}

// webmailPortError says why port cannot be the webmail's: below 1024, or one
// the panel, phpMyAdmin or the mail server itself listens on. nginx would
// take phpMyAdmin's a second time, on the addresses of the webmail's site, and
// answer there with the webmail.
func (s *Server) webmailPortError(ctx context.Context, c mailConfig, port int) error {
	const pick = "choose a free port above 1024 for the webmail, e.g. 2096"
	switch pma := s.pmaState(ctx); {
	case port < 1024 || port > 65535:
		return errors.New(pick)
	case slices.Contains(s.panelPorts(), port):
		return fmt.Errorf("port %d is the panel's own: %s", port, pick)
	case pma.installed() && pma.Port == port:
		return fmt.Errorf("port %d is phpMyAdmin's: %s", port, pick)
	case slices.Contains(mailPortsFor(c), port):
		return fmt.Errorf("port %d is the mail server's: %s", port, pick)
	}
	return nil
}

// webmailPlan is where a run of the webmail job puts the webmail.
type webmailPlan struct {
	// site is the site as it is, nil for one the run makes.
	site *store.Site
	// owner is the account that has the webmail once the run is over: nil
	// for one of the webmail's own that the run makes.
	owner *store.User
	// own: the owner is that account, or will be.
	own bool
	// from is the account the webmail leaves, nil for none. Its site may be
	// the owner's already: then an earlier run got that far, and only what is
	// left in from is still to be seen to.
	from *store.User
}

// moves tells whether the run gives the webmail's site to another account.
func (p *webmailPlan) moves() bool {
	return p.from != nil && p.site != nil && p.site.UserID == p.from.ID
}

// planWebmail decides whose the webmail is, for the request and again for
// the job, which may run much later.
//
// Without an account named a new webmail goes into one of its own. One that
// is there stays where it is: the same command reinstalls and updates it, and
// scripts, the doctor and the panel itself run it for that. Asked for
// (own_account), it moves.
func (s *Server) planWebmail(ctx context.Context, c mailConfig, p webmailPayload) (*webmailPlan, error) {
	if p.Own && p.User != "" {
		return nil, errors.New("the webmail goes into an account of its own or into the account named, not both")
	}
	site, err := s.db.GetSiteByDomain(ctx, p.Domain)
	var holder *store.User // the account that has the site
	switch {
	case errors.Is(err, store.ErrNotFound):
		site = nil
	case err != nil:
		return nil, err
	default:
		if holder, err = s.db.GetUserByID(ctx, site.UserID); err != nil {
			return nil, err
		}
	}
	// A move that stopped half way left the contacts in one account and the
	// site in the other. Whatever the run was asked for, it goes on with
	// that: set up for the account the site still names, the webmail would
	// start with an empty database.
	if plan, err := s.unfinishedWebmailMove(ctx, c); err != nil {
		return nil, err
	} else if plan != nil {
		if site == nil || site.ID != plan.site.ID {
			return nil, fmt.Errorf("the webmail %s is half way into an account of its own: finish that first (mp mail webmail %s --own-account)", plan.site.Domain, plan.site.Domain)
		}
		return plan, nil
	}
	own, err := s.webmailOwnAccount(ctx)
	if err != nil {
		return nil, err
	}
	isOwn := func(u *store.User) bool { return own != nil && u != nil && u.ID == own.ID }
	if p.User != "" {
		// The site of an account that has it stays that account's, whichever
		// the request names.
		owner := holder
		if owner == nil {
			if owner, err = s.db.GetUserByLogin(ctx, p.User); err != nil {
				return nil, fmt.Errorf("account %s: %w", p.User, err)
			}
		}
		return &webmailPlan{site: site, owner: owner, own: isOwn(owner)}, nil
	}
	switch {
	case site != nil && site.Domain == c.Webmail:
		if !p.Own || isOwn(holder) {
			return &webmailPlan{site: site, owner: holder, own: isOwn(holder)}, nil
		}
		to, err := s.unusedWebmailAccount(ctx, own)
		return &webmailPlan{site: site, owner: to, own: true, from: holder}, err
	case site != nil && isOwn(holder):
		// The site of a run that failed, or of a webmail that moved away.
		return &webmailPlan{site: site, owner: holder, own: true}, nil
	case site != nil:
		return nil, fmt.Errorf("site %s is there already and belongs to %s, and a new webmail goes into an account of its own: pick an address no site has, or name the account to install the webmail into this site (mp mail webmail %s --user %s)", site.Domain, holder.Login, site.Domain, holder.Login)
	}
	if c.Webmail != "" {
		cur, err := s.db.GetSiteByDomain(ctx, c.Webmail)
		switch {
		case errors.Is(err, store.ErrNotFound):
			// Its removal took it; the next mail change takes it out of the
			// settings.
		case err != nil:
			return nil, err
		case own != nil && cur.UserID == own.ID:
			return &webmailPlan{owner: own, own: true}, nil
		default:
			return nil, fmt.Errorf("the webmail is %s now, and its contacts and settings are in the database of %s: give it an account of its own first (mp mail webmail %s --own-account) and the new address then, or name the account the new address is for (--user)", cur.Domain, cur.Login, cur.Domain)
		}
	}
	to, err := s.unusedWebmailAccount(ctx, own)
	return &webmailPlan{owner: to, own: true}, err
}

// unfinishedWebmailMove is the plan of a move that stopped before its end,
// nil when none did. One whose site or new account is gone is over.
func (s *Server) unfinishedWebmailMove(ctx context.Context, c mailConfig) (*webmailPlan, error) {
	var rec webmailMoveRecord
	if ok, err := s.webmailRecord(ctx, settingWebmailMove, &rec); err != nil || !ok {
		return nil, err
	}
	site, err := s.db.GetSite(ctx, rec.SiteID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if site.Domain != rec.Domain || site.Domain != c.Webmail || (site.UserID != rec.From.ID && site.UserID != rec.To.ID) {
		return nil, nil
	}
	plan := &webmailPlan{site: site, own: true}
	if plan.owner, err = s.recordedAccount(ctx, rec.To); err != nil || plan.owner == nil {
		return nil, err
	}
	if plan.from, err = s.recordedAccount(ctx, rec.From); err != nil || plan.from == nil {
		return nil, err
	}
	return plan, nil
}

// unusedWebmailAccount is the account made for the webmail while it is still
// what it was made as — nobody signs in to it and nothing runs in it — and
// nil for a new one to be made: given to somebody since, it is an account
// like any other.
func (s *Server) unusedWebmailAccount(ctx context.Context, own *store.User) (*store.User, error) {
	if own == nil || own.PasswordHash != "" {
		return nil, nil
	}
	n, err := s.webmailNeighbours(ctx, own, "")
	if err != nil || n != nil {
		return nil, err
	}
	return own, nil
}

// lookupSystemGroup finds a unix group by name (a variable for tests).
var lookupSystemGroup = user.LookupGroup

// freeWebmailLogin picks the login of the webmail's account: webmail, or
// webmail2 and on where that name is taken — by an account of the panel, a
// unix user or group, the home an account left behind, or its database.
func (s *Server) freeWebmailLogin(ctx context.Context) (string, error) {
	for n := 1; n < 100; n++ {
		login := "webmail"
		if n > 1 {
			login += strconv.Itoa(n)
		}
		if free, err := s.webmailLoginFree(ctx, login); err != nil {
			return "", err
		} else if free {
			return login, nil
		}
	}
	return "", errors.New("no free login for the webmail's account (webmail, webmail2 …): name an account with --user")
}

func (s *Server) webmailLoginFree(ctx context.Context, login string) (bool, error) {
	if _, err := s.db.GetUserByLogin(ctx, login); err == nil {
		return false, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return false, err
	}
	var noUser user.UnknownUserError
	if _, err := lookupSystemUser(login); !errors.As(err, &noUser) {
		return false, nil // there is one, or nobody can tell
	}
	var noGroup user.UnknownGroupError
	if _, err := lookupSystemGroup(login); !errors.As(err, &noGroup) {
		return false, nil
	}
	if !s.pathGone(ctx, path.Join(s.cfg.WWWRoot, login)) {
		return false, nil
	}
	name := webmailDBName(&store.User{Login: login})
	if taken, err := s.dbNameTaken(ctx, &store.User{}, name); err != nil || taken {
		return false, err
	}
	have, err := s.mysqlHas(ctx, name)
	return err == nil && !have.schema && !have.account, err
}

// webmailOwner settles the account the run installs for: it makes the
// webmail's own where the plan says so, and finishes one an earlier run could
// not. An account somebody named must be there as it is.
func (s *Server) webmailOwner(ctx context.Context, jc *jobs.Context, plan *webmailPlan) error {
	if plan.own && plan.owner == nil {
		login, err := s.freeWebmailLogin(ctx)
		if err != nil {
			return err
		}
		// No password, no shell, no e-mail: nobody signs in to it, in the
		// panel or over SSH and SFTP.
		u := &store.User{Login: login, Role: store.RoleUser, Status: store.UserPending}
		if err := s.db.CreateUser(ctx, u); err != nil {
			return fmt.Errorf("the webmail's account %s: %w", login, err)
		}
		if err := s.saveWebmailRecord(ctx, settingWebmailAccount, webmailAccountRecord{ID: u.ID, Login: u.Login}); err != nil {
			return err
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: jc.RequestedBy, Action: "user.create", Target: u.Login, Details: map[string]any{"role": u.Role, "for": "webmail"}})
		jc.Logf("account %s made for the webmail alone: without a shell and without a password, so nobody signs in to it", u.Login)
		plan.owner = u
	}
	if plan.own && (plan.owner.UnixUID == nil || plan.owner.Status == store.UserPending) {
		if err := s.provisionUser(ctx, userProvisionPayload{UserID: plan.owner.ID, Login: plan.owner.Login}, jc.Logf, func(int, string) {}); err != nil {
			return fmt.Errorf("the webmail's account %s: %w", plan.owner.Login, err)
		}
		u, err := s.db.GetUserByID(ctx, plan.owner.ID)
		if err != nil {
			return err
		}
		plan.owner = u
	}
	if plan.owner.UnixUID == nil {
		return errors.New("the owner has no unix account")
	}
	// Asked before anything of the webmail is made or downloaded; the run
	// asks again under the site's lock (webmailSiteStays).
	if err := webmailOwnerStays(plan.owner); err != nil {
		return err
	}
	return s.webmailDBFree(ctx, plan.owner)
}

// webmailTables is the state of the database a run works on.
type webmailTables struct {
	name    string // the owner's
	version int64  // of the schema it holds, or gets from take
	// take is the database of the account the webmail leaves, whose tables
	// this run moves into name; "" when there is nothing to move, or no more.
	take string
}

// webmailTables looks at the owner's database and, for a webmail that
// changes its account, at the one it leaves: one of the two holds its data.
func (s *Server) webmailTables(ctx context.Context, plan *webmailPlan) (webmailTables, error) {
	t := webmailTables{name: webmailDBName(plan.owner)}
	var err error
	if t.version, err = s.roundcubeSchemaVersion(ctx, t.name); err != nil || !plan.moves() {
		return t, err
	}
	was := webmailDBName(plan.from)
	version, err := s.roundcubeSchemaVersion(ctx, was)
	if err != nil {
		return t, err
	}
	if version == 0 {
		// Moved by an earlier run, or never filled.
		return t, nil
	}
	if t.version != 0 {
		// Either can have the contacts: a move that stopped half way leaves
		// them in the second, and a run of an earlier version after it fills
		// the first anew.
		return t, fmt.Errorf("both %s, the webmail's database (%s), and %s, the one of its own account (%s), hold Roundcube's tables, and the panel does not mix them: remove the one whose contacts nobody needs (mp db rm %s or mp db rm %s), then run this again",
			was, s.webmailUsersIn(ctx, was), t.name, s.webmailUsersIn(ctx, t.name), was, t.name)
	}
	// RENAME TABLE takes no table with a trigger into another database.
	// Roundcube has none.
	out, err := s.mysqlExec(ctx, fmt.Sprintf("SELECT TRIGGER_NAME FROM information_schema.TRIGGERS WHERE EVENT_OBJECT_SCHEMA = %s;\n", sqlString(was)))
	if err != nil {
		return t, err
	}
	if triggers := strings.Fields(out); len(triggers) > 0 {
		return t, fmt.Errorf("the tables of %s have triggers (%s), which are not Roundcube's and keep them from moving into another database: drop them, then run this again; the webmail stays where it is", was, strings.Join(shortList(triggers, 3), ", "))
	}
	if _, err := s.webmailTablesAsMade(ctx, was); err != nil {
		return t, fmt.Errorf("%w; the webmail stays where it is", err)
	}
	t.version, t.take = version, was
	return t, nil
}

// webmailUsersIn says how many people have signed in to the webmail of a
// database: the one with the contacts is told by it.
func (s *Server) webmailUsersIn(ctx context.Context, db string) string {
	out, err := s.mysqlExec(ctx, fmt.Sprintf("SELECT COUNT(*) FROM `%s`.`users` %s;\n", db, tableOnly))
	n, nerr := strconv.Atoi(strings.TrimSpace(out))
	switch {
	case err != nil || nerr != nil:
		return "its users cannot be counted"
	case n == 1:
		return "1 user"
	}
	return fmt.Sprintf("%d users", n)
}

// webmailKeptOver takes from the configuration of the account the webmail
// leaves what a run keeps, but for the secrets: the plugins, and the server
// the webmail's users are known by, which it answers with. A plugin somebody
// added by hand, or configured there, stays behind: it is code, or a file,
// that the other account's sites could write.
func (s *Server) webmailKeptOver(ctx context.Context, logf func(string, ...any), c mailConfig, archive string, plan *webmailPlan, kept *roundcubeKept) (string, error) {
	l := s.layoutFor(plan.site, plan.from)
	was, err := s.keptRoundcubeConfig(ctx, c, plan.site, plan.from, l)
	if err != nil {
		return "", err
	}
	var asked []string
	for _, name := range was.plugins {
		if !slices.Contains(roundcubePlugins, name) && name != roundcubeVisitorPlugin && !slices.Contains(kept.plugins, name) {
			asked = append(asked, name)
		}
	}
	if len(asked) == 0 {
		return was.imapHost, nil
	}
	shipped, err := roundcubeShips(archive)
	if err != nil {
		return "", err
	}
	var stay []string
	for _, name := range asked {
		if slices.Contains(shipped, name) && s.pathGone(ctx, path.Join(l.siteRoot, "plugins", name, "config.inc.php")) {
			kept.plugins = append(kept.plugins, name)
		} else {
			stay = append(stay, name)
		}
	}
	if len(stay) > 0 {
		logf("warning: plugins added or configured by hand do not come along: %s; put them into the new files yourself, from where you got them, and name them in its config.inc.php", strings.Join(stay, ", "))
	}
	return was.imapHost, nil
}

// roundcubeShips lists the plugins of the release.
func roundcubeShips(archive string) ([]string, error) {
	var out []string
	err := readRoundcube(archive, func(h *tar.Header, _ io.Reader) error {
		parts := strings.Split(path.Clean(h.Name), "/")
		if len(parts) > 2 && parts[1] == "plugins" && !slices.Contains(out, parts[2]) {
			out = append(out, parts[2])
		}
		return nil
	})
	return out, err
}

// moveWebmail gives the webmail to its new account once everything it needs
// there is in place — its files, its database's account, its configuration:
// the tables, the certificate and the site itself. The caller holds the
// site's lock. Until the tables move, which happens at once or not at all,
// the webmail runs as it did; from then on the record of the move has any
// later run go on from where this one stopped.
func (s *Server) moveWebmail(ctx context.Context, jc *jobs.Context, plan *webmailPlan, tables webmailTables, was, host string) (*store.Site, error) {
	from, to := plan.from, plan.owner
	site, err := s.db.GetSite(ctx, plan.site.ID)
	if err != nil {
		return nil, err
	}
	// A guest's view of a folder of the site would go on showing the files
	// left behind.
	if err := s.removeSiteShares(ctx, jc, site.ID); err != nil {
		return nil, err
	}
	if err := s.saveWebmailRecord(ctx, settingWebmailMove, webmailMoveRecord{
		SiteID: site.ID, Domain: site.Domain, From: webmailAccountRecord{ID: from.ID, Login: from.Login}, To: webmailAccountRecord{ID: to.ID, Login: to.Login},
	}); err != nil {
		return nil, err
	}
	stays := func(err error) (*store.Site, error) {
		if derr := s.db.DeleteSetting(context.WithoutCancel(ctx), settingWebmailMove); derr != nil {
			jc.Logf("warning: %v", derr)
		}
		return nil, err
	}
	// Read again now that the move is on record: the run took minutes, and
	// an account on its way out would take the tables along. Its removal
	// marks the account before it looks for a move into it (webmailOnItsWay),
	// so one of the two sees the other.
	if to, err = s.db.GetUserByID(ctx, to.ID); err != nil {
		return stays(err)
	}
	if err := webmailOwnerStays(to); err != nil {
		return stays(err)
	}
	l := s.layoutFor(site, to)
	if tables.take != "" {
		// The database is empty yet: whatever keeps PHP from its work in the
		// new account stops the run here, where the webmail still runs.
		if err := s.washWebmailHTML(ctx, jc.Logf, to, l); err != nil {
			return stays(err)
		}
		if err := s.takeWebmailTables(ctx, jc.Logf, tables.take, tables.name); err != nil {
			// Not one of them moved, and the webmail stays what it was —
			// unless the answer alone was lost, or MySQL gives none: then a
			// later run finds out.
			if v, verr := s.roundcubeSchemaVersion(ctx, tables.take); verr == nil && v > 0 {
				return stays(err)
			}
			return nil, err
		}
	}
	again := func(err error) (*store.Site, error) {
		return nil, fmt.Errorf("%w; the webmail's data is in %s already: run mp mail webmail %s --own-account again, it goes on from here", err, tables.name, site.Domain)
	}
	if err := s.webmailUsersFollow(ctx, jc.Logf, tables.name, was, host); err != nil {
		return again(err)
	}
	if err := s.cleanWebmailData(ctx, jc.Logf, tables.name); err != nil {
		return again(err)
	}
	if err := s.washWebmailHTML(ctx, jc.Logf, to, l); err != nil {
		return again(err)
	}
	if site.Mode == store.ModeApache {
		// While the row still names the account whose Apache serves the site.
		if err := s.settleApacheInstance(ctx, jc.Logf, from, site, false); err != nil {
			return again(err)
		}
		if err := s.dropAccountPools(ctx, jc.Logf, from, site.Domain, nil); err != nil {
			return again(err)
		}
		if dir := apacheInstanceOf(from.Login).customDir(site.Domain); !s.pathGone(ctx, dir) {
			jc.Logf("the site's own Apache directives stay in %s: copy to %s what it still needs", dir, apacheInstanceOf(to.Login).customDir(site.Domain))
		}
	}
	if err := s.webmailCertFollows(ctx, jc.Logf, site, from, to); err != nil {
		// The site is served by it all the same: the certificate a site has
		// stays, whoever ordered it.
		jc.Logf("warning: the certificate %s stays %s's: %v", site.Domain, from.Login, err)
	}
	if err := s.db.MoveSiteToAccount(ctx, site.ID, from.ID, to.ID); err != nil {
		return again(fmt.Errorf("site %s: %w", site.Domain, err))
	}
	s.db.Audit(ctx, store.AuditEntry{Actor: jc.RequestedBy, Action: "mail.webmail.account", Target: site.Domain, Details: map[string]any{"from": from.Login, "to": to.Login}})
	jc.Logf("site %s belongs to %s now, not to %s", site.Domain, to.Login, from.Login)
	return s.db.GetSite(ctx, site.ID)
}

// takeWebmailTables moves every table of one database into another in one
// statement: MySQL moves all of them, with their foreign keys, or none. It
// waits for whoever still reads them no longer than the panel waits for the
// statement: one that went on alone would move them after the run gave up.
func (s *Server) takeWebmailTables(ctx context.Context, logf func(string, ...any), from, to string) error {
	// Counted as well: of a long answer the agent returns the end, and tables
	// it leaves out would stay behind.
	const tables = "FROM information_schema.TABLES WHERE TABLE_SCHEMA = %[1]s AND TABLE_TYPE = 'BASE TABLE';\n"
	out, err := s.mysqlExec(ctx, fmt.Sprintf("SELECT COUNT(*) "+tables+"SELECT TABLE_NAME "+tables, sqlString(from)))
	if err != nil {
		return err
	}
	count, list, _ := strings.Cut(strings.TrimRight(out, "\n"), "\n")
	names := strings.Split(list, "\n")
	if n, err := strconv.Atoi(count); err != nil || n != len(names) {
		return fmt.Errorf("the tables of %s do not move into %s: it holds too many of them to list", from, to)
	}
	quote := func(name string) string { return "`" + strings.ReplaceAll(name, "`", "``") + "`" }
	var moves []string
	for _, name := range names {
		moves = append(moves, fmt.Sprintf("%s.%s TO %s.%s", quote(from), quote(name), quote(to), quote(name)))
	}
	if _, err := s.mysqlExec(ctx, "SET SESSION lock_wait_timeout = 60;\nRENAME TABLE "+strings.Join(moves, ", ")+";\n"); err != nil {
		return fmt.Errorf("the tables of %s did not move into %s: %w", from, to, err)
	}
	logf("%d tables moved from %s into %s: the contacts, identities and settings come along, and everybody signs in once more", len(moves), from, to)
	return nil
}

// webmailCertFollows gives the certificate ordered for the site to the
// site's new account; the other sites it serves go on with a copy under a
// name of theirs (freeCertName).
func (s *Server) webmailCertFollows(ctx context.Context, logf func(string, ...any), site *store.Site, from, to *store.User) error {
	c, err := s.db.GetCertificateByName(ctx, site.Domain)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if c.UserID == nil || *c.UserID != from.ID {
		return nil
	}
	if err := s.freeCertName(ctx, logf, c, site.ID); err != nil {
		return err
	}
	return s.db.SetCertificateOwner(ctx, c.ID, to.ID)
}

// webmailLeft sees to what is left in the account the webmail moved out of:
// its database, empty now, goes, and the log says where the files are. None
// of it holds up the webmail, which runs in its own account by now.
func (s *Server) webmailLeft(ctx context.Context, jc *jobs.Context, site *store.Site, from *store.User) {
	name := webmailDBName(from)
	if err := s.dropEmptiedWebmailDB(ctx, jc, from, name); err != nil {
		jc.Logf("warning: the database %s, which the webmail does not use any more, stays: %v; mp db rm %s removes it", name, err, name)
	}
	if targets, err := s.db.ListBackupTargets(ctx); err == nil {
		for _, t := range targets {
			if t.Schedule != "" && t.ScheduleScope == "user:"+from.Login {
				jc.Logf("backup target %s saves the account %s on its schedule, and the webmail is not in it any more: give it a target of its own, or one of the whole server", t.Name, from.Login)
			}
		}
	}
	if site.PHPVersion != "" {
		s.syncCLIPHP(ctx, jc.Logf, from)
	}
	if l := s.layoutFor(site, from); !s.pathGone(ctx, l.siteRoot) {
		// Root unpacked them. They go to the account, whose own rights are
		// enough to remove them then: the way there leads through directories
		// of the account's, which it can have lead elsewhere, so that root
		// had better remove nothing by that path.
		if _, err := s.agent.Chown(ctx, &agent.ChownRequest{Path: l.siteRoot, Owner: from.Login, Group: from.Login, Recursive: true}); err != nil {
			jc.Logf("warning: some of the old files in %s stay root's, and %s cannot remove those: %v", l.siteRoot, from.Login, err)
		}
		rel := strings.TrimPrefix(l.siteRoot, l.home+"/")
		jc.Logf("the old files stay in %s, and nothing serves them any more: mp files rm --user %s %s removes them; the logs so far are in %s (%s.*.log)", l.siteRoot, from.Login, rel, s.siteLogDir(from.Login), site.Domain)
		if list, err := s.db.ListCronJobs(ctx, from.ID); err == nil {
			for _, j := range list {
				if j.Enabled && strings.Contains(j.Command, rel) {
					jc.Logf("cron job #%d of %s goes on working in those files, not in the webmail: mp cron rm %d removes it", j.ID, from.Login, j.ID)
				}
			}
		}
	}
	if err := s.db.DeleteSetting(context.WithoutCancel(ctx), settingWebmailMove); err != nil {
		jc.Logf("warning: %v", err)
	}
}

// dropEmptiedWebmailDB removes the database the webmail moved out of, with
// its accounts, as mp db rm does — but only an empty one: what is not
// Roundcube's in it did not move.
func (s *Server) dropEmptiedWebmailDB(ctx context.Context, jc *jobs.Context, from *store.User, name string) error {
	db, err := s.db.GetDatabaseByName(ctx, name)
	if errors.Is(err, store.ErrNotFound) || (err == nil && db.UserID != from.ID) {
		return nil
	}
	if err != nil {
		return err
	}
	out, err := s.mysqlExec(ctx, fmt.Sprintf("SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = %[1]s;\n"+
		"SELECT ROUTINE_NAME FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA = %[1]s;\n"+
		"SELECT EVENT_NAME FROM information_schema.EVENTS WHERE EVENT_SCHEMA = %[1]s;\n", sqlString(name)))
	if err != nil {
		return err
	}
	if left := strings.Fields(out); len(left) > 0 {
		return fmt.Errorf("it holds %s", strings.Join(shortList(left, 3), ", "))
	}
	sql := fmt.Sprintf("DROP DATABASE IF EXISTS `%s`;\n", name)
	var accounts []string
	for _, u := range db.Users {
		sql += fmt.Sprintf("DROP USER IF EXISTS %s;\n", sqlAccount(u.Name, u.Host))
		accounts = append(accounts, u.Name+"@"+u.Host)
	}
	if _, err := s.mysqlExec(ctx, sql+"FLUSH PRIVILEGES;\n"); err != nil {
		return err
	}
	if err := s.db.DeleteDatabase(ctx, db.ID); err != nil {
		return err
	}
	s.pmaDropDatabases(ctx, name)
	s.db.Audit(ctx, store.AuditEntry{Actor: jc.RequestedBy, Action: "db.delete", Target: name, Details: map[string]any{"reason": "the webmail moved out of it"}})
	jc.Logf("database %s, empty now, removed with its accounts (%s)", name, strings.Join(accounts, ", "))
	s.retireBackupScopes(context.WithoutCancel(ctx), "the webmail moved into another database", jc.Logf, "db:"+name)
	return nil
}
