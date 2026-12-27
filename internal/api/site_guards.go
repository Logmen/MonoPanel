package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/render"
	"monopanel/internal/store"
)

// A site's server block guards the other accounts of the host as well:
// nginx reads every account's sites, so the block says which symlinks it
// follows (disable_symlinks), where PHP does not run (the shared folders'
// and the presets' upload rules) and what a proxy site passes to. A fix of
// one of these lines reaches a site with its next apply, which the first
// start of a version queues (refreshSiteConfigs) — but not a site whose
// apply fails, or one the start leaves to its owner because its last apply
// failed: nginx serves such a site from the block it has. Nor does it reach
// a host whose administrator overrides the template with a copy of an older
// one: every render has the older lines. guardedBlock brings these lines,
// and nothing else, up to date in the block as it is on disk, guardedRender
// in one just rendered.

// uploadRuleRe finds the location of a rule that keeps PHP from running
// below a folder, written without (?s): "." did not match a line break then,
// which a file's name may hold.
var uploadRuleRe = regexp.MustCompile(`(?m)^(\s*location ~\*? )(\^/\S*/\.\*\\\.\(\?:php)`)

// proxyPassRe is what the site template passes a proxy site's requests
// with, and to.
var proxyPassRe = regexp.MustCompile(`(?m)^(\s*include monopanel/snippets/proxy-app\.conf;\n\s*)proxy_pass (.*);$`)

// bracedVarRe is a variable as ${name}, whose braces open no block.
var bracedVarRe = regexp.MustCompile(`\$\{\w+\}`)

// rootOnlySymlinks is the line of the blocks before the way to the site's
// root was looked at as well.
const rootOnlySymlinks = "disable_symlinks if_not_owner from=$document_root;"

// guardedRender is a server block as a template rendered it — an override's
// may be a copy of an older version's — with the symlinks, the upload rules
// and the panel's cookie on its ports as this version writes them, and the
// site's shared folders, folders (siteSharedFolders), served by nginx alone
// (render.SharedFolders), closed
// those among them a .htaccess closes (closedShares). What it passes to
// stays: the renderer lets no other backend than a well-formed one in.
func guardedRender(block, home string, folders []string, closed ...string) string {
	block = strings.ReplaceAll(block, rootOnlySymlinks, "disable_symlinks if_not_owner from="+path.Clean(home)+";")
	return hidesSession(render.SharedFolders(uploadRuleRe.ReplaceAllString(block, "${1}(?s)${2}"), home, folders, closed...))
}

// guardedBlock is a server block an older version may have written, with
// the lines that guard the other accounts as this version writes them.
// backend is the one the site's record holds.
func guardedBlock(block, home, backend string, folders []string, closed ...string) string {
	return proxyPassRe.ReplaceAllStringFunc(guardedRender(block, home, folders, closed...), func(m string) string {
		p := proxyPassRe.FindStringSubmatch(m)
		if !refusedTarget(p[2], backend) {
			return m
		}
		return p[1] + "return 503;"
	})
}

// refusedTarget tells whether a proxy_pass target of a site's block comes
// of a backend nginx is not given: the stored one, the rest of one the
// renderer left out, or one that goes on in nginx's syntax or picks its
// socket by a variable. An override of the template may name more than the
// backend as it is stored — a URI after it, an upstream of its own, https,
// the whole in quotes — and keeps that.
func refusedTarget(target, backend string) bool {
	target = bracedVarRe.ReplaceAllString(target, "$$x")
	if n := len(target); n > 1 && (target[0] == '"' || target[0] == '\'') && target[n-1] == target[0] {
		target = target[1 : n-1]
	}
	if render.CheckBackend(target) == nil {
		return false
	}
	if backend != "" && render.CheckBackend(backend) != nil && strings.HasPrefix(target, backend) {
		return true
	}
	_, to, url := strings.Cut(target, "://")
	if !url || strings.ContainsAny(target, " \t;{}#\"'\\") {
		return true
	}
	socket, unix := strings.CutPrefix(to, "unix:")
	socket, _, _ = strings.Cut(socket, ":")
	return unix && render.CheckBackend("http://unix:"+socket+":") != nil
}

// siteBlock is a site's server block on the host, "" when it has none.
func (s *Server) siteBlock(ctx context.Context, file string) (string, error) {
	res, err := s.agent.ReadFile(ctx, file, driftMaxRead)
	var ae *agent.Error
	switch {
	case errors.As(err, &ae) && ae.Status == http.StatusNotFound:
		return "", nil
	case err != nil:
		return "", err
	case res.Missing:
		return "", nil
	case res.Truncated:
		return "", fmt.Errorf("%s is larger than %d bytes", file, driftMaxRead)
	}
	return res.Content, nil
}

// unguarded tells whether the server block a site has is one whose guards
// guardedBlock brings up to date.
func (s *Server) unguarded(ctx context.Context, site *store.Site) (bool, error) {
	user, err := s.db.GetUserByID(ctx, site.UserID)
	if err != nil {
		return false, err
	}
	if user.UnixUID == nil || site.Status == store.SiteDeleting {
		return false, nil
	}
	l := s.layoutFor(site, user)
	folders, err := s.siteSharedFolders(ctx, l)
	if err != nil {
		return false, err
	}
	closed, err := s.closedShares(ctx, user, l, folders)
	if err != nil {
		return false, err
	}
	cur, err := s.siteBlock(ctx, l.nginxConf)
	return err == nil && s.guardedSiteBlock(ctx, l, cur, folders, closed.below(l.docroot)...) != cur, err
}

// guardedSiteBlock is guardedBlock for the block of a site, with the cookies
// its PHP gets where the site is the webmail's (withWebmailCookies).
func (s *Server) guardedSiteBlock(ctx context.Context, l *siteLayout, block string, folders []string, closed ...string) string {
	return s.withWebmailCookies(ctx, l.site, l.user.Login, guardedBlock(block, l.home, l.site.Backend, folders, closed...))
}

// guardSiteBlock writes the guards of this version into the server block of
// a site that is not applied, checked with nginx -t; nginx reloads with the
// other sites' (reloads). It says whether it wrote any.
func (s *Server) guardSiteBlock(ctx context.Context, id int64, reloads *siteReloads) (bool, error) {
	defer s.lockSite(id)()
	site, err := s.db.GetSite(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	user, err := s.db.GetUserByID(ctx, site.UserID)
	if err != nil {
		return false, err
	}
	if site.Status == store.SiteDeleting || user.Status == store.UserDeleting {
		return false, nil // its removal takes the block away
	}
	l := s.layoutFor(site, user)
	folders, err := s.siteSharedFolders(ctx, l)
	if err != nil {
		return false, err
	}
	closed, err := s.closedShares(ctx, user, l, folders)
	if err != nil {
		return false, err
	}
	cur, err := s.siteBlock(ctx, l.nginxConf)
	if err != nil {
		return false, err
	}
	block := s.guardedSiteBlock(ctx, l, cur, folders, closed.below(l.docroot)...)
	if block == cur {
		return false, nil
	}
	web := s.profile.Web()
	check := [][]string{web.NginxCheckArgv}
	if _, err := s.agent.ApplyConfigSet(ctx, &agent.ApplyConfigSetRequest{
		Files: []agent.FileSpec{{Path: l.nginxConf, Content: block, Mode: 0o644}}, Validate: check, Origin: "site:" + site.Domain + ":guards",
	}); err != nil {
		return false, err
	}
	reloads.add(check, []string{web.NginxService})
	return true, nil
}

// refreshWebmailGuards is guardSiteBlock for the webmail's server block on
// its port, which serves the docroot of an account's site and which only a
// change of the mail settings renders again. Every start looks at it: no
// job tries again where nginx did not take it.
func (s *Server) refreshWebmailGuards(ctx context.Context) {
	conf := s.webmailConfPath()
	s.webmailMu.Lock()
	defer s.webmailMu.Unlock()
	cur, err := s.readNginxFile(conf)
	if err != nil {
		s.log.Warn("webmail: its server block cannot be read; mp mail apply writes it as this version does", "file", conf, "err", err)
		return
	}
	if cur == "" {
		return
	}
	site, err := s.db.GetSiteByDomain(ctx, s.loadMailConfig(ctx).Webmail)
	if err != nil {
		if strings.Contains(cur, rootOnlySymlinks) {
			s.log.Warn("webmail: its server block is an older version's, and its site is not known; mp mail apply writes it again", "file", conf, "err", err)
			return
		}
		// The cookies need nothing of the site.
		if block := s.webmailPortCookies(ctx, cur); block != cur {
			if err := s.rewriteWebmailBlock(ctx, cur, block); err != nil {
				s.log.Warn("webmail: its server block is not this version's; mp mail apply writes it again, and so does the next start", "err", err)
			}
		}
		return
	}
	owner, err := s.db.GetUserByID(ctx, site.UserID)
	if err != nil {
		return
	}
	block, err := s.guardedFor(ctx, cur, s.layoutFor(site, owner))
	if err == nil && block != cur {
		err = s.rewriteWebmailBlock(ctx, cur, block)
	}
	if err != nil {
		s.log.Warn("webmail: its server block is not this version's; mp mail apply writes it again, and so does the next start", "err", err)
		return
	}
	if block != cur {
		s.log.Info("webmail: the lines of its server block that guard the other accounts and the panel are this version's now (symlinks, shared folders, cookies)", "file", conf)
	}
}

// webmailPortCookies is the block on the webmail's port with the cookies its
// PHP gets.
func (s *Server) webmailPortCookies(ctx context.Context, block string) string {
	return webmailCookieFilter(s.loadMailConfig(ctx), webmailPortCookies).Apply(block, "")
}

// guardedFor is guardedRender for the block on the webmail's port, which
// serves the root of l's site: closed to visitors while the site is
// (render.Closed), and with the webmail's own cookies alone.
func (s *Server) guardedFor(ctx context.Context, block string, l *siteLayout) (string, error) {
	folders, err := s.siteSharedFolders(ctx, l)
	if err != nil {
		return "", err
	}
	return s.webmailPortCookies(ctx, render.Closed(guardedRender(block, l.home, folders), l.site.CMSInstall.Closed(), nil)), nil
}

// webmailShares has the webmail's server block on its port follow the shared
// folders of the site it lives in, whose root it serves: PHP in them runs on
// that port no more than on the site's own. So it does the site while a CMS
// is being installed there.
func (s *Server) webmailShares(ctx context.Context, logf func(string, ...any), l *siteLayout) {
	if s.loadMailConfig(ctx).Webmail != l.site.Domain {
		return
	}
	s.webmailMu.Lock()
	defer s.webmailMu.Unlock()
	cur, err := s.readNginxFile(s.webmailConfPath())
	if err == nil && cur == "" {
		return
	}
	var block string
	if err == nil {
		block, err = s.guardedFor(ctx, cur, l)
	}
	if err == nil && block != cur {
		err = s.rewriteWebmailBlock(ctx, cur, block)
	}
	if err != nil {
		logf("warning: the webmail on its port does not follow the site's shared folders: %v", err)
	}
}

// rewriteWebmailBlock writes the webmail's server block with lines changed
// (block) over what it holds (cur), which goes back when nginx does not take
// it. The caller holds webmailMu.
func (s *Server) rewriteWebmailBlock(ctx context.Context, cur, block string) error {
	conf := s.webmailConfPath()
	nctx, cancel := nginxRequestContext(ctx)
	defer cancel()
	_, err := s.writeNginxFile(nctx, conf, block, "mail:webmail", false)
	if err != nil {
		_, err = s.nginxNotTaken(nctx, conf, cur, block, "mail:webmail", err, nginxWords{
			write:    "the write of the webmail's server block (" + conf + ")",
			rejected: "nginx rejected the webmail's server block (previous version restored)",
			written:  "nginx did not take the webmail's server block on reload, although nginx -t passed",
			stays:    "the new server block is still in place",
		})
	}
	return err
}

// webmailPoolMoved has the webmail's server block on its port follow the
// pool of the site it lives in, before the pool of before goes: the block
// passes PHP to the site's own socket, which is another one after the site
// went between the branch's php-fpm and its account's own (php_accounts.go).
// While it fails the pool of before has to stay: the block names it.
func (s *Server) webmailPoolMoved(ctx context.Context, logf func(string, ...any), l *siteLayout) error {
	if s.loadMailConfig(ctx).Webmail != l.site.Domain {
		return nil
	}
	s.webmailMu.Lock()
	defer s.webmailMu.Unlock()
	cur, err := s.readNginxFile(s.webmailConfPath())
	if err != nil {
		if s.formerPoolListens(l) == "" {
			// No other pool of the site is left to take away.
			logf("warning: the webmail on its port: %v", err)
			return nil
		}
		return fmt.Errorf("the webmail on its port: %w", err)
	}
	block := s.withPoolOf(cur, l)
	if block == cur {
		return nil
	}
	if err := s.rewriteWebmailBlock(ctx, cur, block); err != nil {
		return fmt.Errorf("the webmail on its port still passes PHP to the site's former pool: %w", err)
	}
	logf("the webmail on its port uses the site's pool %s", l.socket)
	return nil
}

// withPoolOf is nginx configuration that passes PHP to a site's pool, with
// the pool the site has now in place of any it had elsewhere.
func (s *Server) withPoolOf(conf string, l *siteLayout) string {
	for _, sock := range s.formerSockets(l) {
		conf = strings.ReplaceAll(conf, "unix:"+sock+";", "unix:"+l.socket+";")
	}
	return conf
}

// formerSockets are the sockets a site's pool may have had before the one of
// its layout: in the branches' php-fpm and in its account's own.
func (s *Server) formerSockets(l *siteLayout) []string {
	var out []string
	if sock := s.sharedPoolSocket(l.site.Domain); sock != l.socket {
		out = append(out, sock)
	}
	for _, v := range osprofileVersions() {
		if sock := s.ownPoolSocket(l.site.Domain, v); sock != l.socket {
			out = append(out, sock)
		}
	}
	return out
}

// formerPoolListens is the socket among formerSockets that listens, "" when
// none does.
func (s *Server) formerPoolListens(l *siteLayout) string {
	for _, sock := range s.formerSockets(l) {
		if s.poolListens(sock) {
			return sock
		}
	}
	return ""
}

// poolNow is the socket a server block written outside a site's apply passes
// PHP to: the one of its layout, or, until the apply that moves the site has
// been, the one its pool still listens on (webmailPoolMoved follows it then).
func (s *Server) poolNow(l *siteLayout) string {
	if !s.poolListens(l.socket) {
		if sock := s.formerPoolListens(l); sock != "" {
			return sock
		}
	}
	return l.socket
}

// customPoolMoved has a site's custom directives that pass PHP to its pool
// follow it as the webmail's block does: the file mp site nginx writes. Into
// one somebody else put beside it the panel writes nothing. What stays on the
// pool of before the log names: such directives answer 502 from then on.
func (s *Server) customPoolMoved(ctx context.Context, logf func(string, ...any), l *siteLayout) {
	entries, err := os.ReadDir(s.hostPath(l.nginxDir))
	if err != nil {
		return
	}
	for _, e := range entries {
		file := path.Join(l.nginxDir, e.Name())
		if e.IsDir() || !strings.HasSuffix(file, ".conf") {
			continue
		}
		cur, err := s.readNginxFile(file)
		if err != nil {
			continue
		}
		next := s.withPoolOf(cur, l)
		if next == cur {
			continue
		}
		if e.Name() != customConfName {
			logf("warning: %s passes PHP to a pool the site no longer has; its socket is %s now", file, l.socket)
			continue
		}
		origin := "site:" + l.site.Domain + ":custom"
		nctx, cancel := nginxRequestContext(ctx)
		if _, err = s.writeNginxFile(nctx, file, next, origin, false); err != nil {
			_, err = s.nginxNotTaken(nctx, file, cur, next, origin, err, siteCustomWords)
		}
		cancel()
		if err != nil {
			logf("warning: %s passes PHP to a pool the site no longer has; its socket is %s now: %v", file, l.socket, err)
			continue
		}
		logf("the custom directives pass PHP to the site's pool %s now", l.socket)
	}
}

// namesFormerRateZone tells whether directives an administrator put beside a
// site's block (<domain>.d) name the zone of its rate limit as the versions
// before 0.9.18 called it — for a tighter limit on one page, say. nginx takes
// no configuration that names a zone nothing defines, so such a site keeps
// the name it had (render.Site.KeepRateZone) for as long as they do.
func (s *Server) namesFormerRateZone(l *siteLayout, zone string) bool {
	entries, err := os.ReadDir(s.hostPath(l.nginxDir))
	if err != nil {
		return false
	}
	named := regexp.MustCompile(`\bzone=` + regexp.QuoteMeta(zone) + `\b`)
	return slices.ContainsFunc(entries, func(e os.DirEntry) bool {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
			return false
		}
		text, err := s.readNginxFile(path.Join(l.nginxDir, e.Name()))
		return err == nil && named.MatchString(text)
	})
}

// rootLink is a symlink on the way from an account's home to the root of a
// site that nginx does not follow: the link's owner is not the one of what
// it leads to. inHome tells one the agent sees below the home, not one
// behind another link.
type rootLink struct {
	path, target   string
	owner, targets int
	inHome         bool
}

// rootLinks are the symlinks on the way to a site's root that keep nginx
// from serving it. The home itself is not looked at, as nginx does not: an
// account cannot replace it. Whether there is a link at all is the agent's
// word, one call for a site; where one leads, which may be anywhere, is
// looked at as the account (fsop links) — its answer is a report, not to be
// trusted further than that.
func (s *Server) rootLinks(ctx context.Context, u *store.User, l *siteLayout) ([]rootLink, error) {
	at := path.Clean(l.home)
	parts := strings.Split(strings.TrimPrefix(l.docroot, at+"/"), "/")
	way := make([]string, len(parts))
	for i := range parts {
		way[i] = path.Join(at, path.Join(parts[:i+1]...))
	}
	res, err := s.agent.Stat(ctx, way...)
	if err != nil {
		return nil, err
	}
	inHome := map[string]int{}
	for _, e := range res.Entries {
		if e.Link != "" {
			inHome[e.Path] = e.UID
		}
	}
	if len(inHome) == 0 {
		return nil, nil // nearly every site
	}
	raw, err := s.fsop(ctx, u, nil, "links", l.docroot)
	if err != nil {
		return nil, err
	}
	var links []apitypes.WayLink
	if err := json.Unmarshal(raw, &links); err != nil {
		return nil, fmt.Errorf("the links to %s: %w", l.docroot, err)
	}
	var out []rootLink
	for _, k := range links {
		if k.TargetOwner < 0 {
			err = fmt.Errorf("%s leads to %s, which %s cannot reach", shellWord(k.Path), shellWord(k.Target), u.Login)
			continue
		}
		owner, seen := inHome[k.Path]
		if !seen {
			owner = k.Owner
		}
		if owner != k.TargetOwner {
			out = append(out, rootLink{path: k.Path, target: k.Target, owner: owner, targets: k.TargetOwner, inHome: seen})
		}
	}
	return out, err
}

// blockedRoots are the links of rootLinks of every site with a server block
// of its own, each with what to do about it, and the sites that could not
// be looked at.
func (s *Server) blockedRoots(ctx context.Context) (links, unread []string) {
	sites, err := s.db.ListSites(ctx, 0)
	if err != nil {
		return nil, []string{err.Error()}
	}
	names := map[int]string{0: "root"}
	users := map[int64]*store.User{}
	if list, err := s.db.ListUsers(ctx); err == nil {
		for _, u := range list {
			users[u.ID] = u
			if u.UnixUID != nil {
				names[*u.UnixUID] = u.Login
			}
		}
	}
	seen := map[string]bool{} // one above data/www is on the way to every site of the account
	for _, site := range sites {
		u := users[site.UserID]
		if u == nil || u.UnixUID == nil || (site.Status != store.SiteActive && site.Status != store.SiteError) {
			continue
		}
		found, err := s.rootLinks(ctx, u, s.layoutFor(site, u))
		if err != nil {
			unread = append(unread, site.Domain+" ("+err.Error()+")")
		}
		for _, l := range found {
			if !seen[l.path] {
				seen[l.path] = true
				links = append(links, rootLinkHint(site, u, l, names))
			}
		}
	}
	return links, unread
}

// rootLinkHint is one link of blockedRoots and what to do about it. The
// agent goes through no symlink below the web root, whoever made it, so
// only a directory — a mounted one too — lets the panel apply the site.
func rootLinkHint(site *store.Site, u *store.User, l rootLink, names map[int]string) string {
	who := func(uid int) string {
		if n := names[uid]; n != "" {
			return n
		}
		return fmt.Sprintf("uid %d", uid)
	}
	at := fmt.Sprintf("%s: %s, a symlink of %s, leads to %s of %s", site.Domain, shellWord(l.path), who(l.owner), shellWord(l.target), who(l.targets))
	if l.targets != *u.UnixUID {
		return fmt.Sprintf("%s — not a directory of the account %s: put one of its own there", at, u.Login)
	}
	const mounted = "a directory with the data mounted on it (mount --bind) in place of the link also lets mp site apply through"
	if !l.inHome {
		// Known from the account's side only: no command to paste with it.
		return fmt.Sprintf("%s — nginx follows it once it belongs to %s itself (chown -h); %s", at, u.Login, mounted)
	}
	return fmt.Sprintf("%s — chown -h %s:%s %s has nginx follow it (gnuchown -h on Ubuntu 26.04, whose chown goes to what the link leads to); %s", at, u.Login, u.Login, shellWord(l.path), mounted)
}

// rootLinksCheck is the doctor's "site links" line, nil when there is
// nothing to say.
func (s *Server) rootLinksCheck(ctx context.Context) *apitypes.Check {
	links, unread := s.blockedRoots(ctx)
	var parts []string
	if len(links) > 0 {
		parts = append(parts, "nginx answers 404 behind a symlink on the way to a site's root that leads to what the link's owner does not own: "+strings.Join(shortList(links, 10), "; "))
	}
	if len(unread) > 0 {
		parts = append(parts, "not looked at: "+strings.Join(shortList(unread, 10), "; "))
	}
	if len(parts) == 0 {
		return nil
	}
	c := check("site links", "warn", strings.Join(parts, "; "))
	return &c
}
