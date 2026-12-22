package api

import (
	"context"
	"errors"
	"fmt"
	"path"
	"strings"

	"monopanel/internal/agent"
	"monopanel/internal/render"
	"monopanel/internal/store"
)

// roundcubeVisitorPlugin is the panel's own Roundcube plugin
// (templates/mail/roundcube_visitor.php.tmpl): each visitor of the webmail
// connects to the mail server from an address of their own in 127.0.0.0/8.
// Dovecot's penalty for wrong passwords goes by the client's address, for
// the sign-in that postfix asks it for too, and every visitor used to be
// 127.0.0.1.
//
// Having dovecot trust the webmail (login_trusted_networks) and take the
// visitor's address from it would trust every account of this server, all of
// which reach dovecot from the same loopback: any could have a stranger's
// address slowed down. And postfix, which signs senders in by dovecot, has
// no such way.
const roundcubeVisitorPlugin = "monopanel_visitor"

// settingWebmailVisitors is the webmail site that has the plugin in place.
const settingWebmailVisitors = "mail.webmail_visitors"

// mailOnLoopback says whether the ports the webmail uses answer on
// 127.0.0.1, where the plugin has it connect: an administrator's template of
// dovecot or postfix may have them listen on another address only, and a
// webmail that signs in there today goes on doing so.
func (s *Server) mailOnLoopback() bool {
	for _, port := range []int{143, 587, 4190} {
		if open, _ := s.probe(port, false); !open {
			return false
		}
	}
	return true
}

// writeVisitorPlugin puts the plugin into the webmail's tree, root's like the
// rest of Roundcube's code. host is the server as config.inc.php names it.
func (s *Server) writeVisitorPlugin(ctx context.Context, siteRoot, host string) error {
	code, err := s.render.Render("mail/roundcube_visitor.php.tmpl", render.RoundcubeVisitor{MailHost: strings.ToLower(host)})
	if err != nil {
		return err
	}
	dir := path.Join(siteRoot, "plugins", roundcubeVisitorPlugin)
	if _, err := s.agent.EnsureDirs(ctx, &agent.EnsureDirsRequest{Dirs: []agent.DirSpec{{Path: dir, Mode: 0o755, Owner: "root", Group: "root"}}}); err != nil {
		return err
	}
	_, err = s.agent.EnsureFile(ctx, &agent.EnsureFileRequest{Path: path.Join(dir, roundcubeVisitorPlugin+".php"), Content: code, Mode: 0o644, Owner: "root", Group: "root"})
	return err
}

// withVisitorPlugin is config.inc.php with the plugin switched on after
// everything the file says already — an administrator's own lines, or an
// overridden template that lists the plugins itself. One that names it stays
// as it is.
func withVisitorPlugin(conf string) (string, error) {
	if strings.Contains(conf, "'"+roundcubeVisitorPlugin+"'") {
		return conf, nil
	}
	if !strings.Contains(conf, "<?php") || !strings.Contains(conf, "$config") {
		return "", errors.New("it is not a configuration of Roundcube")
	}
	// What follows a closing tag is text, not PHP.
	body := strings.TrimRight(conf, " \t\r\n")
	body = strings.TrimRight(strings.TrimSuffix(body, "?>"), " \t\r\n")
	if strings.LastIndex(body, "?>") > strings.LastIndex(body, "<?") {
		return "", errors.New("it does not end in PHP")
	}
	return body + "\n\n// Added by MonoPanel: a visitor who guesses passwords slows down only themselves.\n$config['plugins'][] = '" + roundcubeVisitorPlugin + "';\n", nil
}

// webmailTellsVisitorsApart puts the plugin into a webmail an earlier version
// installed: once, at the first start of this one, or within the hour
// (retryMoves) where the mail server did not answer then. Only the plugin's
// file and its line in config.inc.php: a run of the webmail job would write
// the whole file anew and may have to download Roundcube. A plugin an
// administrator takes out of the file afterwards stays out until the webmail
// is reinstalled.
func (s *Server) webmailTellsVisitorsApart(ctx context.Context) {
	c := s.loadMailConfig(ctx)
	if !c.Installed || c.Webmail == "" {
		return
	}
	if done, _ := s.db.GetSetting(ctx, settingWebmailVisitors); done == c.Webmail {
		return
	}
	// A job that waits or runs writes the file itself.
	if s.webmailJobPending(ctx, true) {
		return
	}
	if err := s.addVisitorPlugin(ctx, c); err != nil {
		s.log.Warn("mail: the visitors of the webmail still count as one client of the mail server, where one who guesses passwords slows down the rest; the next start or the hourly retry tries again, and mp mail webmail "+c.Webmail+" sets the webmail up anew", "err", err)
		return
	}
	s.log.Info("mail: each visitor of the webmail is a client of their own to the mail server now: one who guesses passwords no longer slows down the rest", "site", c.Webmail)
}

func (s *Server) addVisitorPlugin(ctx context.Context, c mailConfig) error {
	site, err := s.db.GetSiteByDomain(ctx, c.Webmail)
	if err != nil {
		return fmt.Errorf("the webmail's site %s: %w", c.Webmail, err)
	}
	// The webmail job and the removal of the site hold the same lock.
	defer s.lockSite(site.ID)()
	if err := s.webmailSiteStays(ctx, site.ID); err != nil {
		return err
	}
	owner, err := s.db.GetUserByID(ctx, site.UserID)
	if err != nil {
		return err
	}
	if !s.mailOnLoopback() {
		return errors.New("the mail server does not answer on 127.0.0.1 (ports 143, 587 and 4190)")
	}
	l := s.layoutFor(site, owner)
	file := path.Join(l.siteRoot, "config", "config.inc.php")
	// The file is the owner's, so it is read as the owner.
	raw, err := s.fsop(ctx, owner, nil, "read", strings.TrimPrefix(file, l.home+"/"))
	if err != nil {
		return fmt.Errorf("read %s: %w", file, err)
	}
	conf, err := withVisitorPlugin(string(raw))
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	host := c.WebmailServer
	if host == "" {
		host = s.webmailServer(ctx, c)
	}
	if err := s.writeVisitorPlugin(ctx, l.siteRoot, host); err != nil {
		return err
	}
	if conf != string(raw) {
		if _, err := s.agent.EnsureFile(ctx, &agent.EnsureFileRequest{Path: file, Content: conf, Mode: 0o640, Owner: owner.Login, Group: owner.Login}); err != nil {
			return err
		}
	}
	return s.db.SetSetting(ctx, settingWebmailVisitors, site.Domain)
}

// webmailVisitorsDone records whether the webmail job switched the plugin on
// in the site; where it did not, webmailTellsVisitorsApart tries later.
func (s *Server) webmailVisitorsDone(ctx context.Context, site *store.Site, on bool) error {
	if !on {
		return s.db.DeleteSetting(ctx, settingWebmailVisitors)
	}
	return s.db.SetSetting(ctx, settingWebmailVisitors, site.Domain)
}
