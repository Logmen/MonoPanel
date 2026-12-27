package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/acme"
	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/auth"
	"monopanel/internal/jobs"
	"monopanel/internal/store"
)

type mailStatusOutput struct {
	Body apitypes.MailStatus
}

type mailSettingsInput struct {
	Body apitypes.MailSettingsRequest
}

type mailInstallInput struct {
	Body apitypes.MailInstallRequest
}

type mailDomainsOutput struct {
	Body []*store.MailDomain
}

type mailDomainInput struct {
	Body apitypes.MailDomainRequest
}

type mailDomainOutput struct {
	Status int
	Body   *store.MailDomain
}

type mailNameInput struct {
	Name string `path:"name" maxLength:"253"`
}

type mailDomainPatchInput struct {
	Name string `path:"name" maxLength:"253"`
	Body apitypes.MailDomainUpdateRequest
}

type mailboxesInput struct {
	Domain string `query:"domain" doc:"Show the mailboxes of one domain"`
}

type mailboxesOutput struct {
	Body []*store.Mailbox
}

type mailboxCreateInput struct {
	Body apitypes.MailboxRequest
}

type mailboxOutput struct {
	Status int
	Body   apitypes.MailboxResponse
}

type mailboxPatchInput struct {
	Address string `path:"address" maxLength:"320"`
	Body    apitypes.MailboxUpdateRequest
}

type mailboxDeleteInput struct {
	Address string `path:"address" maxLength:"320"`
	Purge   bool   `query:"purge" doc:"Also delete the messages on disk"`
}

type aliasesOutput struct {
	Body []*store.MailAlias
}

type aliasInput struct {
	Body apitypes.MailAliasRequest
}

type aliasOutput struct {
	Status int
	Body   *store.MailAlias
}

type aliasDeleteInput struct {
	Address string `path:"address" maxLength:"320"`
}

type mailDNSOutput struct {
	Body apitypes.MailDNS
}

type webmailInput struct {
	Body apitypes.WebmailRequest
}

type webmailOutput struct {
	Status int
	Body   apitypes.WebmailJob
}

// ownerFor resolves who a new object belongs to: an administrator names the
// account, a user gets their own — naming another one is refused.
func (s *Server) ownerFor(ctx context.Context, login string) (*store.User, error) {
	p := principalFrom(ctx)
	if namesOtherAccount(p, login) {
		return nil, errForOtherAccount()
	}
	var owner *store.User
	var err error
	switch {
	case p.Role == store.RoleAdmin && login != "":
		owner, err = s.db.GetUserByLogin(ctx, login)
	case p.UserID != 0:
		owner, err = s.db.GetUserByID(ctx, p.UserID)
	default:
		return nil, huma.Error422UnprocessableEntity("specify the owner (user)")
	}
	if err != nil {
		return nil, huma.Error422UnprocessableEntity("account not found")
	}
	if owner.Role != store.RoleUser {
		return nil, huma.Error422UnprocessableEntity("only a user account can be the owner")
	}
	return owner, nil
}

func (s *Server) registerMail() {
	huma.Register(s.api, huma.Operation{
		OperationID: "mail-status", Method: http.MethodGet, Path: "/mail", Summary: "Mail server status", Tags: []string{"mail"}, Security: secured,
		Description: "For an ordinary account, domains, mailboxes and aliases count its own, and the warnings are about its own mail only: what the server-wide ones say is the administrator's to fix.",
	}, func(ctx context.Context, _ *struct{}) (*mailStatusOutput, error) {
		return &mailStatusOutput{Body: s.mailStatusFor(ctx)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-install", Method: http.MethodPost, Path: "/mail/install", Summary: "Install postfix, dovecot and opendkim (async)", Tags: []string{"mail"}, Security: secured, Metadata: adminOnly, DefaultStatus: http.StatusAccepted,
	}, func(ctx context.Context, in *mailInstallInput) (*jobRefOutput, error) {
		p := principalFrom(ctx)
		// Checked here, not only in the job: the name goes into main.cf as
		// it is, the temporary one of the install included.
		if h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(in.Body.Hostname), ".")); h != "" && !mailDomainOK(h) {
			return nil, huma.Error422UnprocessableEntity("mail server hostname must be fully qualified, e.g. mail.example.com")
		}
		if err := s.mailNameFree(ctx, in.Body.Hostname, in.Body.SharedName); err != nil {
			return nil, err
		}
		// An install again over domains that receive mail here: on
		// localhost only their mail would stop arriving.
		if in.Body.Listen == mailListenLocal {
			if why, err := s.mailLocalBlockers(ctx); err != nil {
				return nil, err
			} else if why != "" {
				return nil, huma.Error422UnprocessableEntity(why)
			}
		}
		job, err := s.jobs.Enqueue(ctx, "mail.install", mailInstallPayload{Hostname: in.Body.Hostname, SharedName: in.Body.SharedName, POP3: in.Body.POP3, Listen: in.Body.Listen}, jobs.WithLockKey("mail"), jobs.WithRequestedBy(p.Login))
		if err != nil {
			return nil, err
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "mail.install", Target: in.Body.Hostname, IP: requestInfo(ctx).IP})
		return &jobRefOutput{Status: http.StatusAccepted, Body: apitypes.JobRef{JobID: job.ID}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-apply", Method: http.MethodPost, Path: "/mail/apply", Summary: "Regenerate the mail configuration (async)", Tags: []string{"mail"}, Security: secured, Metadata: adminOnly, DefaultStatus: http.StatusAccepted,
	}, func(ctx context.Context, _ *struct{}) (*jobRefOutput, error) {
		p := principalFrom(ctx)
		job, err := s.jobs.Enqueue(ctx, "mail.apply", struct{}{}, jobs.WithLockKey("mail"), jobs.WithRequestedBy(p.Login))
		if err != nil {
			return nil, err
		}
		return &jobRefOutput{Status: http.StatusAccepted, Body: apitypes.JobRef{JobID: job.ID}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-settings", Method: http.MethodPut, Path: "/mail/settings", Summary: "Change mail settings", Tags: []string{"mail"}, Security: secured, Metadata: adminOnly,
	}, func(ctx context.Context, in *mailSettingsInput) (*mailStatusOutput, error) {
		p := principalFrom(ctx)
		b := in.Body
		// Every value is checked first; the change then goes in over the
		// settings as they are by then (changeMailConfig says why).
		hostname := ""
		if b.Hostname != "" {
			// The name goes into main.cf, dovecot.conf and opendkim's
			// TrustedHosts as it is: a host name and nothing else.
			hostname = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(b.Hostname), "."))
			if !mailDomainOK(hostname) {
				return nil, huma.Error422UnprocessableEntity("mail server hostname must be fully qualified, e.g. mail.example.com")
			}
			if err := s.mailNameFree(ctx, hostname, b.SharedName); err != nil {
				return nil, err
			}
		}
		if b.WebmailPort != nil {
			// The port it has already is not asked about again: the settings
			// can be saved as a whole while the doctor names a port two
			// services share.
			if cur := s.loadMailConfig(ctx); *b.WebmailPort != 0 && *b.WebmailPort != cur.WebmailPort {
				if err := s.webmailPortError(ctx, cur, *b.WebmailPort); err != nil {
					return nil, huma.Error422UnprocessableEntity(err.Error())
				}
			}
		}
		rbl := []string{}
		if b.RBL != nil {
			for _, r := range *b.RBL {
				if r = strings.TrimSpace(strings.ToLower(r)); r != "" {
					if !mailDomainOK(strings.TrimSuffix(r, ".")) {
						return nil, huma.Error422UnprocessableEntity("a blocklist must be a domain, e.g. zen.spamhaus.org")
					}
					rbl = append(rbl, r)
				}
			}
		}
		cookies, recooked := []string{}, false
		if b.WebmailCookies != nil {
			var err error
			if cookies, err = webmailCookieNames(*b.WebmailCookies); err != nil {
				return nil, huma.Error422UnprocessableEntity(err.Error())
			}
		}
		renamed, since := false, time.Now()
		guard := false
		// A change of the mail ports' set before the start-up refresh got
		// to the adoption of an earlier version's openings in firewalld
		// has it decided first, by the mail as it is before the change
		// (adoptMailFirewalld): the adoption goes by the ports this mail
		// opens, and after a switch to localhost only that turns POP3 or
		// port 25 off as well, theirs would stay out of the record the
		// switch closes by, open for good.
		if b.Listen != "" || b.POP3 != nil || b.Port25 != nil {
			s.adoptMailFirewalld(ctx)
		}
		// Localhost only while mail is received here would strand it: the
		// answer names what is in the way (changeMailListen).
		c, err := s.changeMailListen(ctx, b.Listen, func(cur *mailConfig) {
			if hostname != "" {
				renamed = cur.Hostname != hostname
				cur.Hostname = hostname
			}
			if b.MaxSizeMB > 0 {
				cur.MaxSizeMB = b.MaxSizeMB
			}
			if b.SendLimit != nil {
				cur.SendLimit = *b.SendLimit
			}
			if b.BlockDirectSMTP != nil {
				// The web page sends it with every change of its form: off as
				// it was, it asks nothing of the guard.
				guard = cur.BlockDirectSMTP || *b.BlockDirectSMTP
				cur.BlockDirectSMTP = *b.BlockDirectSMTP
			}
			if b.POP3 != nil {
				cur.POP3 = *b.POP3
			}
			if b.DKIM != nil {
				cur.DKIM = *b.DKIM
			}
			if b.Port25 != nil {
				cur.Port25 = *b.Port25
			}
			if b.WebmailPort != nil {
				cur.WebmailPort = *b.WebmailPort
			}
			if b.RBL != nil {
				cur.RBL = rbl
			}
			if b.WebmailCookies != nil {
				recooked = !slices.Equal(cur.WebmailCookies, cookies)
				cur.WebmailCookies = cookies
			}
		})
		if err != nil {
			return nil, err
		}
		// A guard that does not load is told of at the end: the mail server
		// gets the other settings all the same.
		var guardErr error
		if c.Installed && guard {
			_, guardErr = s.applyLocalGuard(context.WithoutCancel(ctx), true)
		}
		if c.Installed {
			// Saved: the render and what follows run to their end whatever
			// the client does (applyMailRequest), the audit entry included.
			var cancel context.CancelFunc
			ctx, cancel, err = s.applyMailRequest(ctx)
			defer cancel()
			if err != nil {
				// The webmail's block alone failed: postfix and dovecot
				// follow a switch of listen all the same.
				if c.ListenPending && mailConfigApplied(err) {
					if merr := s.mailListenCatchUp(ctx, c, s.mailLogf); merr != nil {
						s.log.Warn("mail: the switch of listen did not finish", "err", merr)
					}
				}
				return nil, mailApplyError(err)
			}
			s.panelPortsFollow(ctx, s.mailLogf) //nolint:errcheck // порты — не повод отказать в сохранении настроек
			s.refreshFail2ban(ctx)
			// A switch of listen, this one or one that did not finish.
			if c.ListenPending {
				if err := s.mailListenMoved(ctx, c, s.mailLogf); err != nil {
					return nil, huma.Error502BadGateway(err.Error())
				}
			}
			// The block on the webmail's port has them already; its site's
			// follows.
			if recooked && c.Webmail != "" {
				if err := s.applyWebmailSite(ctx, c.Webmail, p.Login); err != nil {
					return nil, huma.Error502BadGateway("the cookies the webmail gets are saved, but its site was not queued to follow them: " + err.Error() + "; mp site apply " + c.Webmail + " does it")
				}
			}
			if renamed && c.Webmail != "" {
				if err := s.webmailFollowsHostname(ctx, c, p.Login, since); err != nil {
					return nil, huma.Error502BadGateway("the mail server's name changed, but the webmail was not set up for it: " + err.Error() + "; mp mail webmail " + c.Webmail + " does it")
				}
			}
		}
		entry := store.AuditEntry{Actor: p.Login, Action: "mail.settings", Target: c.Hostname, IP: requestInfo(ctx).IP}
		if b.SharedName {
			entry.Details = map[string]any{"shared_name": true}
		}
		s.db.Audit(ctx, entry)
		if guardErr != nil {
			return nil, huma.Error502BadGateway("the setting is kept, but the table that decides who connects to port 25 of other hosts did not follow it (the panel tries again within the hour): " + guardErr.Error())
		}
		return &mailStatusOutput{Body: s.mailStatus(ctx)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-domains-list", Method: http.MethodGet, Path: "/mail/domains", Summary: "Mail domains (admins: all, users: own)", Tags: []string{"mail"}, Security: secured,
	}, func(ctx context.Context, _ *struct{}) (*mailDomainsOutput, error) {
		p := principalFrom(ctx)
		var uid int64
		if p.Role != store.RoleAdmin {
			uid = p.UserID
		}
		list, err := s.db.ListMailDomains(ctx, uid)
		if err != nil {
			return nil, err
		}
		return &mailDomainsOutput{Body: list}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-domains-create", Method: http.MethodPost, Path: "/mail/domains", Summary: "Add a mail domain (generates a DKIM key)", Tags: []string{"mail"}, Security: secured, DefaultStatus: http.StatusCreated,
		Description: "An ordinary account shows first that the domain is its own: the 422 names a TXT record to publish, in the error details proof.name and proof.value (proof.status: missing, mismatch or unknown), the same at every try; the request is repeated once public DNS has it. An administrator, and a name below a mail domain the account already has, need no record.",
	}, func(ctx context.Context, in *mailDomainInput) (*mailDomainOutput, error) {
		p := principalFrom(ctx)
		if namesOtherAccount(p, in.Body.User) {
			return nil, errForOtherAccount()
		}
		c := s.loadMailConfig(ctx)
		if !c.Installed {
			return nil, huma.Error422UnprocessableEntity("mail server is not installed")
		}
		name := normMailDomain(in.Body.Name)
		if !mailDomainOK(name) {
			return nil, huma.Error422UnprocessableEntity("domain must look like example.com")
		}
		owner, err := s.ownerFor(ctx, in.Body.User)
		if err != nil {
			return nil, err
		}
		if p.Role != store.RoleAdmin {
			// The server delivers mail for its domains itself: a domain of
			// the panel or under another account's name would hand that mail
			// to this account.
			if s.panelNames(ctx)[name] {
				return nil, huma.Error422UnprocessableEntity(name + " is a hostname of this panel itself (the panel or its mail server)")
			}
			other, err := s.foreignDomain(ctx, owner.ID, name)
			if err != nil {
				return nil, err
			}
			if other != "" {
				return nil, huma.Error403Forbidden(name + " is under " + other + ", which belongs to another account")
			}
		}
		if in.Body.SendOnly && in.Body.Lenient {
			return nil, huma.Error422UnprocessableEntity("a send-only domain receives no mail here, so it cannot be lenient")
		}
		if p.Role != store.RoleAdmin {
			// What refuses the domain anyway comes first: nobody should
			// publish a record for it in vain.
			if _, err := s.db.GetMailDomain(ctx, name); err == nil {
				return nil, huma.Error409Conflict("domain already added")
			} else if !errors.Is(err, store.ErrNotFound) {
				return nil, err
			}
			if !in.Body.SendOnly && c.local() {
				return nil, huma.Error422UnprocessableEntity(mailLocalRefusal)
			}
			if err := s.proveMailDomain(ctx, owner, name, !in.Body.SendOnly); err != nil {
				return nil, err
			}
		}
		d := &store.MailDomain{UserID: owner.ID, Name: name, Active: true, Lenient: in.Body.Lenient, SendOnly: in.Body.SendOnly}
		wantDKIM := c.DKIM && (in.Body.DKIM == nil || *in.Body.DKIM)
		if wantDKIM {
			if s.secrets == nil {
				return nil, huma.Error422UnprocessableEntity("the encryption key is unavailable, so DKIM cannot be enabled")
			}
			priv, pub, err := newDKIMKey()
			if err != nil {
				return nil, err
			}
			enc, err := s.secrets.Encrypt(priv)
			if err != nil {
				return nil, err
			}
			d.DKIMSelector, d.DKIMPublic, d.DKIMKeyEnc = newDKIMSelector("", time.Now()), pub, enc
		}
		create := func() error { return s.db.CreateMailDomain(ctx, d) }
		if !d.SendOnly {
			// Received here: not while mail listens on localhost only.
			err = s.whileMailReceives(ctx, create)
		} else {
			err = create()
		}
		if err != nil {
			if errors.Is(err, store.ErrExists) {
				return nil, huma.Error409Conflict("domain already added")
			}
			return nil, err
		}
		// Changed: the render and what follows run to their end whatever the
		// client does (applyMailRequest), the audit entry included.
		ctx, cancel, err := s.applyMailRequest(ctx)
		defer cancel()
		if err != nil {
			return nil, mailApplyError(err)
		}
		d.Login = owner.Login
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "mail.domain.create", Target: name, IP: requestInfo(ctx).IP})
		return &mailDomainOutput{Status: http.StatusCreated, Body: d}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-domains-delete", Method: http.MethodDelete, Path: "/mail/domains/{name}", Summary: "Remove a mail domain with its mailboxes", Tags: []string{"mail"}, Security: secured, DefaultStatus: http.StatusNoContent,
	}, func(ctx context.Context, in *mailNameInput) (*struct{}, error) {
		p := principalFrom(ctx)
		d, err := s.mailDomainFor(ctx, in.Name)
		if err != nil {
			return nil, huma.Error404NotFound(err.Error())
		}
		if err := s.db.DeleteMailDomain(ctx, d.ID); err != nil {
			return nil, err
		}
		// The name is a path component here: one that came in another way
		// (see mapToken) could lead into another tenant's directory.
		if !mapToken(d.Name) {
			s.log.Warn("mail: the domain's name is not a directory name; its directories are left alone", "domain", d.Name)
		} else if _, err := s.agent.RemovePaths(ctx, &agent.RemovePathsRequest{Paths: []string{mailBase + "/" + d.Name, dkimDir + "/keys/" + d.Name}, Recursive: true}); err != nil {
			s.log.Warn("mail: removing the domain directory", "domain", d.Name, "err", err)
		}
		// Changed: the render and what follows run to their end whatever the
		// client does (applyMailRequest), the audit entry included.
		ctx, cancel, err := s.applyMailRequest(ctx)
		defer cancel()
		if err != nil {
			return nil, mailApplyError(err)
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "mail.domain.delete", Target: d.Name, IP: requestInfo(ctx).IP})
		return nil, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-domains-update", Method: http.MethodPatch, Path: "/mail/domains/{name}", Summary: "Change a mail domain (state, lenient checks)", Tags: []string{"mail"}, Security: secured,
		Description: "Turning send_only off makes the domain receive mail here: for an ordinary account it needs the TXT record that adding a domain does, and the refusal names it the same way.",
	}, func(ctx context.Context, in *mailDomainPatchInput) (*mailDomainOutput, error) {
		p := principalFrom(ctx)
		d, err := s.mailDomainFor(ctx, in.Name)
		if err != nil {
			return nil, huma.Error404NotFound(err.Error())
		}
		if p.Role != store.RoleAdmin && in.Body.SendOnly != nil && !*in.Body.SendOnly && d.SendOnly {
			// Received here from now on: as much as adding such a domain,
			// and it asks for the same proof.
			if s.loadMailConfig(ctx).local() {
				return nil, huma.Error422UnprocessableEntity(mailLocalRefusal)
			}
			owner, err := s.db.GetUserByID(ctx, d.UserID)
			if err != nil {
				return nil, err
			}
			if err := s.proveMailDomain(ctx, owner, d.Name, true); err != nil {
				return nil, err
			}
			// The lookup took its time, and the whole row is written below:
			// a key rotated meanwhile must not come back.
			if d, err = s.mailDomainFor(ctx, in.Name); err != nil {
				return nil, huma.Error404NotFound(err.Error())
			}
		}
		if in.Body.Active != nil {
			d.Active = *in.Body.Active
		}
		if in.Body.Lenient != nil {
			d.Lenient = *in.Body.Lenient
		}
		if in.Body.SendOnly != nil && *in.Body.SendOnly && !d.SendOnly {
			// Mail that the domain's mailboxes hold would be stranded: the
			// server stops accepting it the moment the domain turns send-only.
			boxes, err := s.db.ListMailboxes(ctx, d.ID, 0)
			if err != nil {
				return nil, err
			}
			aliases, err := s.db.ListMailAliases(ctx, d.ID, 0)
			if err != nil {
				return nil, err
			}
			if len(boxes)+len(aliases) > 0 {
				return nil, huma.Error409Conflict(fmt.Sprintf("the domain has %d mailboxes and %d aliases here; delete them before it becomes send-only", len(boxes), len(aliases)))
			}
		}
		// Received here from now on: not while mail listens on localhost
		// only (whileMailReceives, with the row).
		receives := in.Body.SendOnly != nil && !*in.Body.SendOnly && d.SendOnly
		if in.Body.SendOnly != nil {
			d.SendOnly = *in.Body.SendOnly
		}
		if d.SendOnly && d.Lenient {
			return nil, huma.Error422UnprocessableEntity("a send-only domain receives no mail here, so it cannot be lenient")
		}
		update := func() error { return s.db.UpdateMailDomain(ctx, d) }
		if receives {
			err = s.whileMailReceives(ctx, update)
		} else {
			err = update()
		}
		if err != nil {
			return nil, err
		}
		// Changed: the render and what follows run to their end whatever the
		// client does (applyMailRequest), the audit entry included.
		ctx, cancel, err := s.applyMailRequest(ctx)
		defer cancel()
		if err != nil {
			return nil, mailApplyError(err)
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "mail.domain.update", Target: d.Name, IP: requestInfo(ctx).IP, Details: map[string]any{"active": d.Active, "lenient": d.Lenient, "send_only": d.SendOnly}})
		return &mailDomainOutput{Status: http.StatusOK, Body: d}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-domain-dkim", Method: http.MethodPost, Path: "/mail/domains/{name}/dkim", Summary: "Generate a new DKIM key for the domain", Tags: []string{"mail"}, Security: secured,
	}, func(ctx context.Context, in *mailNameInput) (*mailDomainOutput, error) {
		p := principalFrom(ctx)
		d, err := s.mailDomainFor(ctx, in.Name)
		if err != nil {
			return nil, huma.Error404NotFound(err.Error())
		}
		if s.secrets == nil {
			return nil, huma.Error422UnprocessableEntity("the encryption key is unavailable")
		}
		priv, pub, err := newDKIMKey()
		if err != nil {
			return nil, err
		}
		enc, err := s.secrets.Encrypt(priv)
		if err != nil {
			return nil, err
		}
		// The new key has a selector of its own (newDKIMSelector): the old
		// one's record stays valid in DNS for the mail signed before.
		old := d.DKIMSelector
		d.DKIMSelector, d.DKIMPublic, d.DKIMKeyEnc = newDKIMSelector(old, time.Now()), pub, enc
		if err := s.db.UpdateMailDomain(ctx, d); err != nil {
			return nil, err
		}
		// Changed: the render and what follows run to their end whatever the
		// client does (applyMailRequest), the audit entry included.
		ctx, cancel, err := s.applyMailRequest(ctx)
		defer cancel()
		if err != nil {
			return nil, mailApplyError(err)
		}
		// The old key file goes once opendkim signs with the new one: removed
		// before, it left the KeyTable naming a file that was not there, and
		// a failed apply the domain without a key.
		s.removeOldDKIMKeys(ctx, d, old)
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "mail.domain.dkim", Target: d.Name, IP: requestInfo(ctx).IP, Details: map[string]any{"selector": d.DKIMSelector, "previous": old}})
		return &mailDomainOutput{Status: http.StatusOK, Body: d}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-domain-dns", Method: http.MethodGet, Path: "/mail/domains/{name}/dns", Summary: "DNS records the domain needs, checked live", Tags: []string{"mail"}, Security: secured,
	}, func(ctx context.Context, in *mailNameInput) (*mailDNSOutput, error) {
		d, err := s.mailDomainFor(ctx, in.Name)
		if err != nil {
			return nil, huma.Error404NotFound(err.Error())
		}
		return &mailDNSOutput{Body: s.mailDNS(ctx, d)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mailboxes-list", Method: http.MethodGet, Path: "/mail/mailboxes", Summary: "Mailboxes", Tags: []string{"mail"}, Security: secured,
	}, func(ctx context.Context, in *mailboxesInput) (*mailboxesOutput, error) {
		p := principalFrom(ctx)
		var domainID, uid int64
		if in.Domain != "" {
			d, err := s.mailDomainFor(ctx, in.Domain)
			if err != nil {
				return nil, huma.Error404NotFound(err.Error())
			}
			domainID = d.ID
		} else if p.Role != store.RoleAdmin {
			uid = p.UserID
		}
		list, err := s.db.ListMailboxes(ctx, domainID, uid)
		if err != nil {
			return nil, err
		}
		s.refreshMailboxSizes(ctx, list)
		return &mailboxesOutput{Body: list}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mailboxes-create", Method: http.MethodPost, Path: "/mail/mailboxes", Summary: "Create a mailbox", Tags: []string{"mail"}, Security: secured, DefaultStatus: http.StatusCreated,
	}, func(ctx context.Context, in *mailboxCreateInput) (*mailboxOutput, error) {
		p := principalFrom(ctx)
		local, domain, err := splitAddress(in.Body.Address)
		if err != nil {
			return nil, huma.Error422UnprocessableEntity(err.Error())
		}
		if local == "@" {
			return nil, huma.Error422UnprocessableEntity("@domain is a catch-all; create it as an alias")
		}
		d, err := s.mailDomainFor(ctx, domain)
		if err != nil {
			return nil, huma.Error422UnprocessableEntity(err.Error())
		}
		if s.loadMailConfig(ctx).local() {
			return nil, huma.Error422UnprocessableEntity(mailLocalRefusal)
		}
		if d.SendOnly {
			return nil, huma.Error422UnprocessableEntity(sendOnlyRefusal(d.Name))
		}
		if !mailboxNameOK(in.Body.Name) {
			return nil, huma.Error422UnprocessableEntity(badMailboxName)
		}
		// The reverse of the check in mail-aliases-create: postfix resolves
		// the aliases before the mailboxes, so a mailbox under an alias's
		// address would never get a message of its own.
		if _, err := s.db.GetMailAlias(ctx, d.ID, local); err == nil {
			return nil, huma.Error409Conflict(fmt.Sprintf("an alias with this address already exists and would take all of the mailbox's mail; delete it first (mp mail alias rm %s@%s)", local, d.Name))
		} else if !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		password, generated := in.Body.Password, false
		if password == "" {
			password, _ = auth.NewPassword(16)
			generated = true
		}
		hash, err := hashMailPassword(password)
		if err != nil {
			return nil, err
		}
		quota := 1024
		if in.Body.QuotaMB != nil {
			quota = *in.Body.QuotaMB // 0: no limit
		}
		b := &store.Mailbox{DomainID: d.ID, LocalPart: local, Address: local + "@" + domain, Name: in.Body.Name, PasswordHash: hash, QuotaMB: quota, Active: true}
		if err := s.whileMailReceives(ctx, func() error { return s.db.CreateMailbox(ctx, b) }); err != nil {
			if errors.Is(err, store.ErrExists) {
				return nil, huma.Error409Conflict("mailbox already exists")
			}
			return nil, err
		}
		// Changed: the render and what follows run to their end whatever the
		// client does (applyMailRequest), the audit entry included.
		ctx, cancel, err := s.applyMailRequest(ctx)
		defer cancel()
		if err != nil {
			return nil, mailApplyError(err)
		}
		b.Domain = d.Name
		c := s.loadMailConfig(ctx)
		out := &mailboxOutput{Status: http.StatusCreated, Body: apitypes.MailboxResponse{
			Mailbox: b,
			IMAP:    fmt.Sprintf("%s:993 (SSL/TLS), username %s", c.Hostname, b.Address),
			SMTP:    fmt.Sprintf("%s:465 (SSL/TLS) or 587 (STARTTLS)", c.Hostname),
		}}
		if generated {
			out.Body.Password = password
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "mail.mailbox.create", Target: b.Address, IP: requestInfo(ctx).IP})
		return out, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mailboxes-update", Method: http.MethodPatch, Path: "/mail/mailboxes/{address}", Summary: "Change a mailbox (password, quota, state)", Tags: []string{"mail"}, Security: secured,
	}, func(ctx context.Context, in *mailboxPatchInput) (*mailboxOutput, error) {
		p := principalFrom(ctx)
		b, err := s.mailboxFor(ctx, in.Address)
		if err != nil {
			return nil, huma.Error404NotFound(err.Error())
		}
		password := in.Body.Password
		generated := false
		if in.Body.Password == "" && in.Body.Name == nil && in.Body.QuotaMB == nil && in.Body.Active == nil {
			password, _ = auth.NewPassword(16)
			generated = true
		}
		if password != "" {
			hash, err := hashMailPassword(password)
			if err != nil {
				return nil, err
			}
			b.PasswordHash = hash
		}
		if in.Body.Name != nil {
			if !mailboxNameOK(*in.Body.Name) {
				return nil, huma.Error422UnprocessableEntity(badMailboxName)
			}
			b.Name = *in.Body.Name
		}
		if in.Body.QuotaMB != nil {
			b.QuotaMB = *in.Body.QuotaMB // 0: no limit
		}
		if in.Body.Active != nil {
			b.Active = *in.Body.Active
		}
		if err := s.db.UpdateMailbox(ctx, b); err != nil {
			return nil, err
		}
		// Changed: the render and what follows run to their end whatever the
		// client does (applyMailRequest), the audit entry included.
		ctx, cancel, err := s.applyMailRequest(ctx)
		defer cancel()
		if err != nil {
			return nil, mailApplyError(err)
		}
		out := &mailboxOutput{Status: http.StatusOK, Body: apitypes.MailboxResponse{Mailbox: b}}
		if generated {
			out.Body.Password = password
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "mail.mailbox.update", Target: b.Address, IP: requestInfo(ctx).IP})
		return out, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mailboxes-delete", Method: http.MethodDelete, Path: "/mail/mailboxes/{address}", Summary: "Delete a mailbox", Tags: []string{"mail"}, Security: secured, DefaultStatus: http.StatusNoContent,
	}, func(ctx context.Context, in *mailboxDeleteInput) (*struct{}, error) {
		p := principalFrom(ctx)
		b, err := s.mailboxFor(ctx, in.Address)
		if err != nil {
			return nil, huma.Error404NotFound(err.Error())
		}
		if err := s.db.DeleteMailbox(ctx, b.ID); err != nil {
			return nil, err
		}
		// The maildir is the domain and the local part as path components:
		// a local part that came in another way (see mapToken) could name
		// another tenant's maildir.
		if in.Purge && (!mapToken(b.Domain) || !mapToken(b.LocalPart) || b.Address != b.LocalPart+"@"+b.Domain) {
			s.log.Warn("mail: the mailbox's local part is not its address; its maildir is left alone", "address", b.Address, "local_part", b.LocalPart)
		} else if in.Purge {
			if _, err := s.agent.RemovePaths(ctx, &agent.RemovePathsRequest{Paths: []string{fmt.Sprintf("%s/%s/%s", mailBase, b.Domain, b.LocalPart)}, Recursive: true}); err != nil {
				s.log.Warn("mail: removing the maildir", "address", b.Address, "err", err)
			}
		}
		// Changed: the render and what follows run to their end whatever the
		// client does (applyMailRequest), the audit entry included.
		ctx, cancel, err := s.applyMailRequest(ctx)
		defer cancel()
		if err != nil {
			return nil, mailApplyError(err)
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "mail.mailbox.delete", Target: b.Address, IP: requestInfo(ctx).IP, Details: map[string]any{"purge": in.Purge}})
		return nil, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-aliases-list", Method: http.MethodGet, Path: "/mail/aliases", Summary: "Aliases", Tags: []string{"mail"}, Security: secured,
	}, func(ctx context.Context, in *mailboxesInput) (*aliasesOutput, error) {
		p := principalFrom(ctx)
		var domainID, uid int64
		if in.Domain != "" {
			d, err := s.mailDomainFor(ctx, in.Domain)
			if err != nil {
				return nil, huma.Error404NotFound(err.Error())
			}
			domainID = d.ID
		} else if p.Role != store.RoleAdmin {
			uid = p.UserID
		}
		list, err := s.db.ListMailAliases(ctx, domainID, uid)
		if err != nil {
			return nil, err
		}
		return &aliasesOutput{Body: list}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-aliases-create", Method: http.MethodPost, Path: "/mail/aliases", Summary: "Create or replace an alias", Tags: []string{"mail"}, Security: secured, DefaultStatus: http.StatusCreated,
	}, func(ctx context.Context, in *aliasInput) (*aliasOutput, error) {
		p := principalFrom(ctx)
		source, domain, err := splitAddress(in.Body.Address)
		if err != nil {
			return nil, huma.Error422UnprocessableEntity(err.Error())
		}
		d, err := s.mailDomainFor(ctx, domain)
		if err != nil {
			return nil, huma.Error422UnprocessableEntity(err.Error())
		}
		if s.loadMailConfig(ctx).local() {
			return nil, huma.Error422UnprocessableEntity(mailLocalRefusal)
		}
		if d.SendOnly {
			return nil, huma.Error422UnprocessableEntity(sendOnlyRefusal(d.Name))
		}
		dests, bad, err := aliasRecipients(in.Body.Destinations)
		if err != nil {
			return nil, huma.Error422UnprocessableEntity("recipient " + bad + ": " + err.Error())
		}
		if len(dests) == 0 {
			return nil, huma.Error422UnprocessableEntity("at least one recipient is required")
		}
		if _, err := s.db.GetMailbox(ctx, source+"@"+domain); err == nil {
			return nil, huma.Error409Conflict("this mailbox already exists; an alias with the same address would intercept its mail")
		}
		a := &store.MailAlias{DomainID: d.ID, Source: source, Destination: strings.Join(dests, ","), Active: true}
		if err := s.whileMailReceives(ctx, func() error {
			if existing, err := s.db.GetMailAlias(ctx, d.ID, source); err == nil {
				existing.Destination, existing.Active = a.Destination, true
				if err := s.db.UpdateMailAlias(ctx, existing); err != nil {
					return err
				}
				a = existing
				return nil
			}
			return s.db.CreateMailAlias(ctx, a)
		}); err != nil {
			return nil, err
		}
		// Changed: the render and what follows run to their end whatever the
		// client does (applyMailRequest), the audit entry included.
		ctx, cancel, err := s.applyMailRequest(ctx)
		defer cancel()
		if err != nil {
			return nil, mailApplyError(err)
		}
		a.Domain, a.Address = d.Name, source+"@"+d.Name
		if source == "@" {
			a.Address = "@" + d.Name
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "mail.alias.create", Target: a.Address, IP: requestInfo(ctx).IP})
		return &aliasOutput{Status: http.StatusCreated, Body: a}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-aliases-delete", Method: http.MethodDelete, Path: "/mail/aliases/{address}", Summary: "Delete an alias", Tags: []string{"mail"}, Security: secured, DefaultStatus: http.StatusNoContent,
	}, func(ctx context.Context, in *aliasDeleteInput) (*struct{}, error) {
		p := principalFrom(ctx)
		source, domain, err := splitAddress(in.Address)
		if err != nil {
			return nil, huma.Error422UnprocessableEntity(err.Error())
		}
		d, err := s.mailDomainFor(ctx, domain)
		if err != nil {
			return nil, huma.Error404NotFound(err.Error())
		}
		a, err := s.db.GetMailAlias(ctx, d.ID, source)
		if err != nil {
			return nil, huma.Error404NotFound("alias not found")
		}
		if err := s.db.DeleteMailAlias(ctx, a.ID); err != nil {
			return nil, err
		}
		// Changed: the render and what follows run to their end whatever the
		// client does (applyMailRequest), the audit entry included.
		ctx, cancel, err := s.applyMailRequest(ctx)
		defer cancel()
		if err != nil {
			return nil, mailApplyError(err)
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "mail.alias.delete", Target: a.Address, IP: requestInfo(ctx).IP})
		return nil, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "mail-webmail", Method: http.MethodPost, Path: "/mail/webmail", Summary: "Install, update or move the webmail, Roundcube in a panel site (async)", Tags: []string{"mail"}, Security: secured, Metadata: adminOnly, DefaultStatus: http.StatusAccepted,
		Description: "Without user a new webmail goes into an account the panel makes for it alone: whatever else an account runs can read the configuration of a webmail in it. The domain of the webmail that is there reinstalls and updates it in place; own_account moves it into an account of its own. The answer says what shares the account, if anything does.",
	}, func(ctx context.Context, in *webmailInput) (*webmailOutput, error) {
		p := principalFrom(ctx)
		c := s.loadMailConfig(ctx)
		if !c.Installed {
			return nil, huma.Error422UnprocessableEntity("install the mail server first")
		}
		if in.Body.User != "" {
			if _, err := s.ownerFor(ctx, in.Body.User); err != nil {
				return nil, err
			}
		}
		payload := webmailPayload{Domain: acme.NormalizeName(in.Body.Domain), User: in.Body.User, Own: in.Body.OwnAccount, PHPVersion: in.Body.PHPVersion, Port: in.Body.Port}
		plan, err := s.planWebmail(ctx, c, payload)
		if err != nil {
			return nil, huma.Error422UnprocessableEntity(err.Error())
		}
		if plan.site == nil {
			// The site the job makes is a site like any other, under a name
			// nobody else has. Whether the account named can have it, the job
			// says when it runs: one on its way out cannot.
			if _, err := s.validateNames(ctx, payload.Domain, nil, 0, 0); err != nil {
				return nil, huma.Error422UnprocessableEntity(err.Error())
			}
			if err := s.socketFits(payload.Domain, store.ModeFPM, "8.5"); err != nil { // any branch: the name alone counts
				return nil, huma.Error422UnprocessableEntity(err.Error())
			}
		}
		if payload.Port != nil && *payload.Port != 0 && *payload.Port != c.WebmailPort {
			if err := s.webmailPortError(ctx, c, *payload.Port); err != nil {
				return nil, huma.Error422UnprocessableEntity(err.Error())
			}
		}
		out := &webmailOutput{Status: http.StatusAccepted, Body: apitypes.WebmailJob{Own: plan.own}}
		if plan.owner != nil {
			out.Body.User = plan.owner.Login
			if out.Body.Shared, err = s.webmailNeighbours(ctx, plan.owner, payload.Domain); err != nil {
				return nil, err
			}
		}
		job, err := s.jobs.Enqueue(ctx, "mail.webmail", payload, jobs.WithLockKey("mail"), jobs.WithRequestedBy(p.Login))
		if err != nil {
			return nil, err
		}
		out.Body.JobID = job.ID
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "mail.webmail", Target: payload.Domain, IP: requestInfo(ctx).IP})
		return out, nil
	})
}

// mailboxFor resolves an address and checks the caller may touch it.
func (s *Server) mailboxFor(ctx context.Context, address string) (*store.Mailbox, error) {
	local, domain, err := splitAddress(address)
	if err != nil {
		return nil, err
	}
	if _, err := s.mailDomainFor(ctx, domain); err != nil {
		return nil, err
	}
	b, err := s.db.GetMailbox(ctx, local+"@"+domain)
	if errors.Is(err, store.ErrNotFound) {
		return nil, errors.New("mailbox not found")
	}
	return b, err
}

// removeOldDKIMKeys removes the key files of a mail domain but its current
// selector's, once opendkim signs with that one: the key the rotation
// replaced, and any key an earlier rotation left behind when its apply
// failed — the domain had moved on to the new selector by then, so the next
// rotation replaced that one, not the key before it. The directory is listed
// through the agent; where it cannot be, the key replaced alone goes. A
// selector that is no file name (see mapToken) names no key the panel wrote:
// nothing is removed for it.
func (s *Server) removeOldDKIMKeys(ctx context.Context, d *store.MailDomain, old string) {
	if !mapToken(d.Name) || !mapToken(d.DKIMSelector) {
		return
	}
	dir := fmt.Sprintf("%s/keys/%s", dkimDir, d.Name)
	var paths []string
	stale := func(selector string) {
		if p := dir + "/" + selector + ".private"; selector != d.DKIMSelector && mapToken(selector) && !slices.Contains(paths, p) {
			paths = append(paths, p)
		}
	}
	if old != "" {
		stale(old)
	}
	if list, err := s.agent.ListDir(ctx, dir); err == nil {
		for _, e := range list.Entries {
			if selector, ok := strings.CutSuffix(e.Name, ".private"); ok && !e.IsDir {
				stale(selector)
			}
		}
	}
	if len(paths) > 0 {
		s.agent.RemovePaths(ctx, &agent.RemovePathsRequest{Paths: paths}) //nolint:errcheck // старые ключи уже не нужны
	}
}

// mailboxSizeFresh is how long a mailbox's measured size stands before a
// listing measures it again: the web page lists the mailboxes after each of
// its actions, and a du of every Maildir for each would make every click wait.
// mailboxSizeWait is how long a listing waits for the measurings it started,
// mailboxSizeTimeout how long one may take in all: one not done in time goes
// on and is saved, and the next listing shows it.
const (
	mailboxSizeFresh   = time.Minute
	mailboxSizeWait    = 2 * time.Second
	mailboxSizeTimeout = 2 * time.Minute
)

// mailboxSizes keeps track of the measurings of the Maildirs
// (refreshMailboxSizes): when each mailbox was last measured, which ones are
// being measured now, and the four at a time they share across the requests.
type mailboxSizes struct {
	mu      sync.Mutex
	fresh   time.Duration // mailboxSizeFresh; tests shorten them
	wait    time.Duration // mailboxSizeWait
	at      map[int64]time.Time
	running map[int64]bool
	slots   chan struct{}
}

// claim reports whether the mailbox is due a measuring — not measured within
// fresh, nor being measured now — and marks it as being measured if it is.
// It hands out the slots the measurings share.
func (m *mailboxSizes) claim(id int64, now time.Time) (chan struct{}, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.slots == nil {
		m.at, m.running, m.slots = map[int64]time.Time{}, map[int64]bool{}, make(chan struct{}, 4)
	}
	if m.running[id] || (!m.at[id].IsZero() && now.Sub(m.at[id]) < m.fresh) {
		return nil, false
	}
	m.running[id] = true
	return m.slots, true
}

// waiting is how long a listing waits for its measurings.
func (m *mailboxSizes) waiting() time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.wait <= 0 {
		return mailboxSizeWait
	}
	return m.wait
}

// done ends a measuring; one that failed leaves the mailbox due another.
func (m *mailboxSizes) done(id int64, measured bool, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.running, id)
	if measured {
		m.at[id] = now
	}
}

// refreshMailboxSizes measures the Maildirs of the mailboxes listed and saves
// what changed, as the list of databases refreshes their sizes: size_bytes is
// what the mailbox takes on disk. A mailbox measured within mailboxSizeFresh
// shows that size as saved; the others are measured, four Maildirs at a time,
// and the listing waits mailboxSizeWait for them. A measuring not done by
// then goes on by itself and saves its result for the next listing; until
// then the mailbox shows the size measured last.
func (s *Server) refreshMailboxSizes(ctx context.Context, list []*store.Mailbox) {
	type size struct {
		i int
		n int64
	}
	got := make(chan size, len(list))
	bg, cancel := context.WithTimeout(context.WithoutCancel(ctx), mailboxSizeTimeout)
	var wg sync.WaitGroup
	for i, b := range list {
		// The Maildir is the domain and the local part as path components:
		// one that came in another way (see mapToken) is not measured.
		if !mapToken(b.Domain) || !mapToken(b.LocalPart) || b.Address != b.LocalPart+"@"+b.Domain {
			continue
		}
		slots, due := s.mailSizes.claim(b.ID, time.Now())
		if !due {
			continue
		}
		wg.Add(1)
		go func(i int, id, last int64, dir string) {
			defer wg.Done()
			n, measured := int64(0), false
			defer func() { s.mailSizes.done(id, measured, time.Now()) }()
			select {
			case slots <- struct{}{}:
			case <-bg.Done():
				return
			}
			n, measured = s.maildirBytes(bg, dir)
			<-slots
			if !measured {
				return
			}
			if n != last {
				s.db.SetMailboxSize(bg, id, n) //nolint:errcheck // size refresh is informational
			}
			got <- size{i, n}
		}(i, b.ID, b.SizeBytes, mailBase+"/"+b.Domain+"/"+b.LocalPart)
	}
	all := make(chan struct{})
	go func() {
		wg.Wait()
		cancel()
		close(all)
	}()
	select {
	case <-all:
	case <-time.After(s.mailSizes.waiting()):
	case <-ctx.Done():
	}
	for {
		select {
		case r := <-got:
			list[r.i].SizeBytes = r.n
		default:
			return
		}
	}
}

// duTotalRe is the total du -sb prints: bytes, a tab, the directory.
var duTotalRe = regexp.MustCompile(`(?m)^(\d+)\t`)

// maildirBytes is the size of a Maildir in bytes and whether it was
// measured. One that does not exist yet is empty: dovecot makes it with the
// first message or sign-in. A message dovecot moves while du walks the
// directory makes du complain and exit 1, with the total still printed.
func (s *Server) maildirBytes(ctx context.Context, dir string) (int64, bool) {
	res, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "du", Args: []string{"-sb", dir}, TimeoutSeconds: 5})
	var ae *agent.Error
	if errors.As(err, &ae) && ae.Status == http.StatusNotFound {
		return 0, true
	}
	if err != nil {
		return 0, false
	}
	m := duTotalRe.FindAllStringSubmatch(res.Output, -1)
	if len(m) == 0 {
		return 0, false
	}
	n, err := strconv.ParseInt(m[len(m)-1][1], 10, 64)
	return n, err == nil
}

// mailboxNameOK: the display name of a mailbox is one line of text. It is in
// no map, but every listing shows it, mp mail box list in the administrator's
// terminal among them.
func mailboxNameOK(name string) bool {
	for _, r := range name {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

const badMailboxName = "name must be one line, without control characters"

// mailStatusFor is GET /mail as the caller may see it. An ordinary account
// learns nothing about the other tenants of the server: the counts are of its
// own domains, mailboxes and aliases, whose the webmail is stays unsaid, and
// of the warnings only the one about its own mail stays — certificates, ports
// and the encryption key are the administrator's to fix, and say how the
// whole server is set up.
func (s *Server) mailStatusFor(ctx context.Context) apitypes.MailStatus {
	st := s.mailStatus(ctx)
	p := principalFrom(ctx)
	if p.Role == store.RoleAdmin {
		return st
	}
	st.Domains, st.Mailboxes, st.Aliases, st.Warnings = 0, 0, 0, nil
	st.WebmailUser, st.WebmailOwn, st.WebmailShared = "", false, nil
	if p.UserID == 0 {
		return st // no account, nothing of its own
	}
	domains, err := s.db.ListMailDomains(ctx, p.UserID)
	if err != nil {
		return st
	}
	st.Domains = len(domains)
	for _, d := range domains {
		st.Mailboxes += d.Mailboxes
		st.Aliases += d.Aliases
	}
	if st.Installed && len(domains) == 0 {
		st.Warnings = []string{"no domains added yet"}
	}
	return st
}

// sendOnlyRefusal explains why a send-only domain takes no mailboxes.
func sendOnlyRefusal(domain string) string {
	return domain + " is send-only: its mail is received by another server, so it has no mailboxes or aliases here (mp mail domain set " + domain + " --send-only=false to receive here)"
}

// mailLocalBlockers says what keeps mail from listening on localhost only:
// the domains that receive mail here (not send-only), the mailboxes and the
// aliases — nothing outside could deliver their mail any more. "" when
// nothing does. All of them count, switched off or not: one switched on
// again would receive.
func (s *Server) mailLocalBlockers(ctx context.Context) (string, error) {
	domains, err := s.db.ListMailDomains(ctx, 0)
	if err != nil {
		return "", err
	}
	var receiving []string
	boxes, aliases := 0, 0
	for _, d := range domains {
		if !d.SendOnly {
			receiving = append(receiving, d.Name)
		}
		boxes += d.Mailboxes
		aliases += d.Aliases
	}
	if len(receiving) == 0 && boxes == 0 && aliases == 0 {
		return "", nil
	}
	var what []string
	if n := len(receiving); n > 0 {
		list := receiving
		if n > 5 {
			list = append(slices.Clone(receiving[:5]), fmt.Sprintf("%d more", n-5))
		}
		what = append(what, "domains that receive mail here: "+strings.Join(list, ", "))
	}
	if boxes > 0 {
		what = append(what, fmt.Sprintf("%d mailboxes", boxes))
	}
	if aliases > 0 {
		what = append(what, fmt.Sprintf("%d aliases", aliases))
	}
	return "mail cannot listen on localhost only while it is received here (" + strings.Join(what, "; ") + "): their mail would stop arriving. Delete the mailboxes and aliases and make each domain send-only (mp mail domain set <domain> --send-only=true) first", nil
}

// changeMailListen is changeMailConfig for a change that may set listen
// (want: "" keeps it). A switch to localhost only is refused while mail is
// received here (mailLocalBlockers, 422), checked under mailListenMu right
// before the setting is saved: a domain, a mailbox or an alias made
// meanwhile (whileMailReceives) cannot slip in between. A change of listen
// is marked pending (ListenPending) until mailListenMoved has followed it.
func (s *Server) changeMailListen(ctx context.Context, want string, change func(cur *mailConfig)) (mailConfig, error) {
	if want == mailListenLocal {
		s.mailListenMu.Lock()
		defer s.mailListenMu.Unlock()
		if why, err := s.mailLocalBlockers(ctx); err != nil {
			return mailConfig{}, err
		} else if why != "" {
			return mailConfig{}, huma.Error422UnprocessableEntity(why)
		}
	}
	return s.changeMailConfig(ctx, func(cur *mailConfig) {
		was := cur.listenMode()
		change(cur)
		if want != "" {
			cur.Listen = mailListenValue(want)
		}
		if cur.listenMode() != was {
			cur.ListenPending = true
		}
	})
}

// whileMailReceives runs add — the row of a domain that receives mail, of a
// mailbox, of an alias — unless mail listens on localhost only (422,
// mailLocalRefusal), under mailListenMu: a switch to localhost only checks
// the rows and saves under the same lock (changeMailListen), so neither
// slips past the other. The mailbox and the alias check the setting before
// already, for the answer that comes first (before the send-only domain's);
// this check is the one that holds.
func (s *Server) whileMailReceives(ctx context.Context, add func() error) error {
	s.mailListenMu.Lock()
	defer s.mailListenMu.Unlock()
	if s.loadMailConfig(ctx).local() {
		return huma.Error422UnprocessableEntity(mailLocalRefusal)
	}
	return add()
}

// mailLogf is the log of a request's mail work that has no job log.
func (s *Server) mailLogf(format string, args ...any) {
	s.log.Info("mail: " + fmt.Sprintf(format, args...))
}

// mailListenMoved follows a change of the setting listen past the render:
// postfix starts again — a reload keeps the listeners it has, and Postfix
// asks for a stop and a start when inet_interfaces changes — and so does
// dovecot, whose reload is not asked to give a listener up either; neither
// has mailboxes to serve on either side of the switch (mailLocalBlockers).
// firewalld follows (mailFirewalldFollow; the panel's nftables table
// follows in the caller, applyFirewall). Only then is the switch done
// (ListenPending): one that failed half way is finished by the next try.
// Two switches that overlap, one each way, take turns (mailListenMoveMu),
// and each follows the setting as it is stored when its turn comes, not as
// its request saved it: the later one's firewalld steps would undo the
// other's — mail refused from outside while the setting says public, and
// nothing pending to tell. A switch that comes before the start-up refresh
// adopted an earlier version's openings in firewalld adopts them first
// (adoptMailFirewalldLocked): closing by a record not written yet, it
// would close none of them, and the adoption after it would find them open
// on localhost only.
func (s *Server) mailListenMoved(ctx context.Context, c mailConfig, logf func(string, ...any)) error {
	s.mailListenMoveMu.Lock()
	defer s.mailListenMoveMu.Unlock()
	cur, err := s.readMailConfig(ctx)
	if err == nil {
		c = cur
	}
	for _, unit := range []string{postfixService, dovecotService} {
		if _, err := s.agent.Service(ctx, unit, "restart"); err != nil {
			return fmt.Errorf("the mail settings are saved, but %s did not start again on them: %v; mp service restart %s, then mp mail apply finishes the switch", unit, err, strings.TrimSuffix(unit, ".service"))
		}
	}
	if err == nil {
		s.adoptMailFirewalldLocked(ctx, cur)
	}
	if err := s.mailFirewalldFollow(ctx, logf, c); err != nil {
		return fmt.Errorf("the mail settings are saved, but firewalld did not follow them: %v; mp mail apply tries again", err)
	}
	s.mailListenSettled(ctx, c)
	return nil
}

// mailListenCatchUp is mailListenMoved where the panel's firewall has not
// been loaded for the setting yet — a render that failed before it, a
// switch finished by mp mail apply: the nftables table first, then the
// daemons and firewalld.
func (s *Server) mailListenCatchUp(ctx context.Context, c mailConfig, logf func(string, ...any)) error {
	if enabled, err := s.db.GetSetting(ctx, settingFirewall); err == nil && enabled == "yes" {
		if err := s.applyFirewall(ctx); err != nil {
			logf("warning: firewall reload failed: %v", err)
		}
	}
	return s.mailListenMoved(ctx, c, logf)
}

// mailFirewalldFollow brings a running firewalld to the setting listen:
// the panel's own openings of the mail ports closed on localhost only, the
// mail ports open on every address.
func (s *Server) mailFirewalldFollow(ctx context.Context, logf func(string, ...any), c mailConfig) error {
	if c.local() {
		return s.firewalldCloseMail(ctx, logf)
	}
	return s.firewalldOpenMail(ctx, logf, mailPortsFor(c))
}

// mailListenSettled marks the switch to c's listen done (ListenPending),
// unless listen has moved again since: that switch is still to follow.
func (s *Server) mailListenSettled(ctx context.Context, c mailConfig) {
	if _, err := s.changeMailConfig(ctx, func(cur *mailConfig) {
		if cur.Listen == c.Listen {
			cur.ListenPending = false
		}
	}); err != nil {
		s.log.Warn("mail: the finished switch of listen is not recorded; the next mp mail apply starts postfix and dovecot again", "err", err)
	}
}
