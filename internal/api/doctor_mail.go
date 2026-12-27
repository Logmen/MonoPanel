package api

import (
	"context"
	"errors"
	"fmt"
	"path"
	"strings"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// mailUnits are the mail server's services, which the doctor's "service"
// lines cover while it is installed: postfix, dovecot and, with DKIM on,
// opendkim — the ones mp mail status shows.
func mailUnits(c mailConfig) []string {
	if !c.Installed {
		return nil
	}
	units := []string{postfixService, dovecotService}
	if c.DKIM {
		units = append(units, dkimService)
	}
	return units
}

// mailDoctorChecks are the doctor's "mail", "mail aliases", "mail to root",
// "mail sockets" and "webmail" lines while the mail server is installed.
// Before them the doctor said nothing of the mail server but its policy: a
// postfix that no longer listened on 587, a self-signed certificate or a
// webmail whose port did not answer showed in mp mail status alone.
func (s *Server) mailDoctorChecks(ctx context.Context) []apitypes.Check {
	c := s.loadMailConfig(ctx)
	if !c.Installed {
		return nil
	}
	ports := mailPortsFor(c)
	if c.Webmail != "" && c.WebmailPort > 0 {
		ports = append(ports, c.WebmailPort)
	}
	probes := s.probePorts(ports)
	out := []apitypes.Check{s.mailCheck(ctx, c, probes)}
	if a := s.mailAliasesCheck(ctx, c); a != nil {
		out = append(out, *a)
	}
	if r := s.mailRootCheck(ctx, c); r != nil {
		out = append(out, *r)
	}
	if o := s.mailSocketsCheck(c); o != nil {
		out = append(out, *o)
	}
	if c.Webmail != "" {
		out = append(out, s.webmailCheck(ctx, c, probes))
		if a := s.webmailAccountCheck(ctx, c); a != nil {
			out = append(out, *a)
		}
	}
	return out
}

// mailCheck: every port the settings publish listens, and the daemons
// present a certificate clients accept. On localhost only (the setting
// listen) the ports belong on the loopback and no mail client connects from
// outside: a port that answers outside all the same is the warning there,
// and the certificate is nobody's concern.
func (s *Server) mailCheck(ctx context.Context, c mailConfig, probes map[int]probeResult) apitypes.Check {
	const name = "mail"
	if missing := missingMailPorts(c, probes); len(missing) > 0 {
		hint := "; journalctl -u postfix -u dovecot, then mp mail apply"
		switch {
		case c.ListenPending:
			// A switch of listen that stopped half way: a daemon that did
			// not start again on it.
			hint = "; " + mailListenUnfinished
		case !c.local() && mailLoopbackOnly(c, probes):
			// What overrides of the templates that bind the daemons to
			// the loopback look like; mp mail apply would change nothing.
			hint = " — " + s.mailLoopbackHint(ctx, c)
		}
		return check(name, "fail", "ports not listening: "+strings.Join(missing, ", ")+hint)
	}
	if c.ListenPending {
		return check(name, "warn", mailListenUnfinished)
	}
	if c.local() {
		if outside := outsideMailPorts(c, probes); len(outside) > 0 {
			return check(name, "warn", fmt.Sprintf("the settings say localhost only, yet %s answer on %s: mp service restart postfix and mp service restart dovecot start them on the panel's configuration (or a template override binds them to every address)", strings.Join(outside, ", "), s.outsideIP()))
		}
		return check(name, "ok", fmt.Sprintf("%s listens on localhost only (mp mail settings --listen), %d ports on the loopback", c.Hostname, len(mailPortsFor(c))))
	}
	hint := s.mailLocalHint(ctx)
	_, _, kind, _ := s.mailTLS(ctx, c)
	switch kind {
	case store.CertKindSelfSigned:
		return check(name, "warn", fmt.Sprintf("%s presents a self-signed certificate: mail clients complain about it; mp ssl issue %s", c.Hostname, c.Hostname)+hint)
	case "none":
		return check(name, "fail", fmt.Sprintf("no certificate for %s: submission (587/465) is off; mp ssl issue %s", c.Hostname, c.Hostname)+hint)
	}
	return check(name, "ok", fmt.Sprintf("%s, %s certificate, %d ports listening", c.Hostname, kind, len(mailPortsFor(c)))+hint)
}

// mailLoopbackHint is what a mail server bound to the loopback alone while
// the settings say every address looks like: overrides of the templates —
// main.cf's and the one dovecot is rendered from on this host
// (dovecotTemplate: dovecot 2.4 has its own). Where nothing is received
// here, the setting does the same; where mail is, the switch would be
// refused, and the override is what has to go.
func (s *Server) mailLoopbackHint(ctx context.Context, c mailConfig) string {
	what := "the mail server listens on localhost only: an override of mail/main.cf.tmpl or " + dovecotTemplate(c) + " in " + s.cfg.TemplatesDir + "?"
	if why, err := s.mailLocalBlockers(ctx); err == nil && why == "" {
		return what + " mp mail settings --listen local does it without one"
	}
	return what + " mail is received here, so remove the override, then mp mail apply"
}

// mailLocalHint is the doctor's note, on every address, for a mail server
// that receives nothing — every domain send-only, no mailbox, no alias —
// and so needs no port outside at all; "" for one that receives mail, or
// has no domain yet.
func (s *Server) mailLocalHint(ctx context.Context) string {
	domains, err := s.db.ListMailDomains(ctx, 0)
	if err != nil || len(domains) == 0 {
		return ""
	}
	if why, err := s.mailLocalBlockers(ctx); err != nil || why != "" {
		return ""
	}
	return "; mail can listen on localhost only: mp mail settings --listen local"
}

// webmailCheck: the site the settings name is there, its Roundcube is the
// one this panel ships, and its port, when it has one, answers.
func (s *Server) webmailCheck(ctx context.Context, c mailConfig, probes map[int]probeResult) apitypes.Check {
	const name = "webmail"
	site, err := s.db.GetSiteByDomain(ctx, c.Webmail)
	if errors.Is(err, store.ErrNotFound) {
		return check(name, "warn", "the mail settings name the site "+c.Webmail+", which is gone; mp mail apply takes it out of them")
	}
	if err != nil {
		return check(name, "fail", "site "+c.Webmail+": "+err.Error())
	}
	where := "https://" + site.Domain + "/"
	if c.WebmailPort > 0 {
		where = fmt.Sprintf("https://%s:%d/", c.Hostname, c.WebmailPort)
		if !probes[c.WebmailPort].Open {
			return check(name, "fail", fmt.Sprintf("%s does not answer (site %s); mp mail apply writes its server block again", where, site.Domain))
		}
	}
	if c.WebmailPort > 0 {
		if err := s.webmailPortError(ctx, c, c.WebmailPort); err != nil {
			return check(name, "warn", fmt.Sprintf("%s: %v (mp mail settings --webmail-port)", where, err))
		}
	}
	if c.WebmailVersion != roundcubeVersion {
		return check(name, "warn", fmt.Sprintf("Roundcube %s at %s, this panel ships %s; mp mail webmail %s updates it", c.WebmailVersion, where, roundcubeVersion, site.Domain))
	}
	return check(name, "ok", fmt.Sprintf("Roundcube %s at %s", roundcubeVersion, where))
}

// webmailAccountCheck is the doctor's "webmail account" line, nil while the
// webmail has its account to itself: what else runs there reads the
// webmail's configuration. A move out of there that stopped half way comes
// first: the webmail does not open until it is over.
func (s *Server) webmailAccountCheck(ctx context.Context, c mailConfig) *apitypes.Check {
	const name = "webmail account"
	site, err := s.db.GetSiteByDomain(ctx, c.Webmail)
	if errors.Is(err, store.ErrNotFound) {
		return nil // the webmail's own line says so
	}
	failed := func(err error) *apitypes.Check {
		out := check(name, "fail", err.Error())
		return &out
	}
	if err != nil {
		return failed(err)
	}
	if plan, err := s.unfinishedWebmailMove(ctx, c); err != nil {
		return failed(err)
	} else if plan != nil && plan.moves() {
		return failed(fmt.Errorf("the webmail %s is half way out of the account %s into %s, one of its own, and does not work until it is there: unless a job is at it now, mp mail webmail %s --own-account goes on from where it stopped", site.Domain, plan.from.Login, plan.owner.Login, site.Domain))
	}
	owner, err := s.db.GetUserByID(ctx, site.UserID)
	if err != nil {
		return failed(err)
	}
	n, err := s.webmailNeighbours(ctx, owner, site.Domain)
	if err != nil {
		return failed(err)
	}
	if n == nil {
		return nil
	}
	out := check(name, "warn", s.webmailSharedText(ctx, site.Domain, owner, n))
	return &out
}

// sendmailBin is where the pools of the sites point PHP's sendmail_path
// (templates/php-fpm/pool.conf.tmpl).
const sendmailBin = "/usr/sbin/sendmail"

// sendmailCheck is the doctor's "sendmail" line while sites run PHP: every
// pool hands mail() to /usr/sbin/sendmail, and without it mail() returns
// false with nothing in the site's log, so a contact form loses its letters
// quietly. The panel's mail server brings it (postfix), any MTA does.
func (s *Server) sendmailCheck(ctx context.Context) *apitypes.Check {
	const name = "sendmail"
	sites, err := s.db.ListSites(ctx, 0)
	if err != nil {
		return nil
	}
	php := false
	for _, site := range sites {
		php = php || (site.Status != store.SiteDeleting && site.Mode != store.ModeProxy && site.PHPVersion != "")
	}
	if !php {
		return nil
	}
	chain, ok, err := s.sendmailTarget(ctx)
	if err != nil {
		return nil
	}
	if !ok {
		c := check(name, "warn", "PHP sites send mail through "+sendmailBin+", which is not there: mail() fails quietly; mp mail install sets up the panel's mail (or install an MTA such as postfix or msmtp-mta)")
		return &c
	}
	c := check(name, "ok", strings.Join(append([]string{sendmailBin}, chain...), " → ")+" takes mail() of the PHP sites")
	return &c
}

// sendmailHops bounds how many symlinks sendmailTarget follows: a loop ends
// there.
const sendmailHops = 8

// sendmailTarget follows /usr/sbin/sendmail to the file it is: the agent's
// Stat does not follow a symlink, and sendmail mostly is one — on EL through
// the alternatives (/etc/alternatives/mta → /usr/sbin/sendmail.postfix), on
// Debian to ../lib/sendmail or to msmtp. A relative target counts from the
// link's own directory. chain lists the hops; ok says a file is at the end
// of them, not a dangling link, a loop or a directory — or that they lead
// to a program in a place the agent does not look at (/var/qmail/bin): root
// chose it, and there is nothing to say against it.
func (s *Server) sendmailTarget(ctx context.Context) (chain []string, ok bool, err error) {
	p := sendmailBin
	for range sendmailHops {
		st, err := s.agent.Stat(ctx, p)
		if err != nil {
			return nil, false, err
		}
		if len(st.Entries) != 1 {
			return nil, false, fmt.Errorf("stat %s: %d entries", p, len(st.Entries))
		}
		e := st.Entries[0]
		if !e.Exists {
			return chain, false, nil
		}
		if e.Link == "" {
			return chain, !e.IsDir, nil
		}
		next := e.Link
		if !path.IsAbs(next) {
			next = path.Join(path.Dir(p), next)
		}
		p = path.Clean(next)
		chain = append(chain, p)
		if !agent.StatAllowed(s.cfg, p) {
			return chain, true, nil
		}
	}
	return chain, false, nil
}
