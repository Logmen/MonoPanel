package api

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/miekg/dns"

	"monopanel/internal/acme"
	"monopanel/internal/apitypes"
	"monopanel/internal/jobs"
	"monopanel/internal/render"
	"monopanel/internal/store"
)

const (
	settingACMEEmail  = "acme.email"
	renewBefore       = 30 * 24 * time.Hour
	renewRetryBackoff = 12 * time.Hour
)

type certsOutput struct {
	Body []*store.Certificate
}

type certOutput struct {
	Body *store.Certificate
}

type certIDInput struct {
	ID int64 `path:"id" minimum:"1"`
}

type issueCertInput struct {
	Body apitypes.IssueCertificateRequest
}

type certJobOutput struct {
	Status int
	Body   apitypes.CertificateWithJob
}

type tlsInfoOutput struct {
	Body apitypes.TLSInfo
}

type certIssuePayload struct {
	CertID int64 `json:"cert_id"`
	// RequestedKey is the key type the order asked for when it was below
	// the minimum (ec256, rsa2048) and is ordered one step up: the job's log
	// says so.
	RequestedKey string `json:"requested_key,omitempty"`
	// Early marks the renewal loop's replacement of a certificate below the
	// minimum ahead of its time (renewEarly): optional, so it orders nothing
	// that would fail at the CA.
	Early bool `json:"early,omitempty"`
}

func (s *Server) registerCerts() {
	huma.Register(s.api, huma.Operation{
		OperationID: "certificates-list", Method: http.MethodGet, Path: "/certificates", Summary: "List certificates", Tags: []string{"ssl"}, Security: secured, Metadata: adminOnly,
	}, func(ctx context.Context, _ *struct{}) (*certsOutput, error) {
		list, err := s.db.ListCertificates(ctx)
		if err != nil {
			return nil, err
		}
		if list == nil {
			list = []*store.Certificate{}
		}
		s.decorateCertUsage(ctx, list)
		return &certsOutput{Body: list}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "certificates-issue", Method: http.MethodPost, Path: "/certificates", Summary: "Order an ACME certificate (async, HTTP-01)", Tags: []string{"ssl"},
		Security: secured, Metadata: adminOnly, DefaultStatus: http.StatusAccepted,
	}, func(ctx context.Context, in *issueCertInput) (*certJobOutput, error) {
		req := in.Body
		req.Names = s.withSiteAliases(ctx, req.Names, req.DNS != "")
		c, jobID, err := s.issueCertificate(ctx, principalFrom(ctx), req)
		if err != nil {
			return nil, err
		}
		return &certJobOutput{Status: http.StatusAccepted, Body: apitypes.CertificateWithJob{Certificate: c, JobID: jobID}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "certificates-get", Method: http.MethodGet, Path: "/certificates/{id}", Summary: "Get a certificate", Tags: []string{"ssl"}, Security: secured, Metadata: adminOnly,
	}, func(ctx context.Context, in *certIDInput) (*certOutput, error) {
		c, err := s.db.GetCertificate(ctx, in.ID)
		if errors.Is(err, store.ErrNotFound) {
			return nil, huma.Error404NotFound("certificate not found")
		}
		if err != nil {
			return nil, err
		}
		// The same usage and status as in the list: one shown on its own
		// (mp ssl show, the details in the Web UI) before it is deleted
		// must not look unused when the panel or a site serves it.
		s.decorateCertUsage(ctx, []*store.Certificate{c})
		return &certOutput{Body: c}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "certificates-renew", Method: http.MethodPost, Path: "/certificates/{id}/renew", Summary: "Renew (re-issue) a certificate now (async)", Tags: []string{"ssl"},
		Security: secured, Metadata: adminOnly, DefaultStatus: http.StatusAccepted,
	}, func(ctx context.Context, in *certIDInput) (*certJobOutput, error) {
		p := principalFrom(ctx)
		c, err := s.db.GetCertificate(ctx, in.ID)
		if errors.Is(err, store.ErrNotFound) {
			return nil, huma.Error404NotFound("certificate not found")
		}
		if err != nil {
			return nil, err
		}
		if c.Kind != store.CertKindACME {
			return nil, huma.Error422UnprocessableEntity("only ACME certificates can be renewed")
		}
		job, err := s.jobs.Enqueue(ctx, "cert.issue", certIssuePayload{CertID: c.ID}, jobs.WithLockKey("cert:"+c.Name), jobs.WithRequestedBy(p.Login))
		if err != nil {
			return nil, err
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "cert.renew", Target: c.Name, IP: requestInfo(ctx).IP})
		return &certJobOutput{Status: http.StatusAccepted, Body: apitypes.CertificateWithJob{Certificate: c, JobID: job.ID}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "certificates-delete", Method: http.MethodDelete, Path: "/certificates/{id}", Summary: "Delete a certificate and its files", Tags: []string{"ssl"},
		Security: secured, Metadata: adminOnly, DefaultStatus: http.StatusNoContent,
	}, func(ctx context.Context, in *certIDInput) (*struct{}, error) {
		p := principalFrom(ctx)
		c, err := s.db.GetCertificate(ctx, in.ID)
		if errors.Is(err, store.ErrNotFound) {
			return nil, huma.Error404NotFound("certificate not found")
		}
		if err != nil {
			return nil, err
		}
		if err := s.certInUse(ctx, c); err != nil {
			return nil, err
		}
		if err := s.acme.Remove(c.Name); err != nil {
			return nil, err
		}
		if err := s.db.DeleteCertificate(ctx, c.ID); err != nil {
			return nil, err
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "cert.delete", Target: c.Name, IP: requestInfo(ctx).IP})
		if certCovers(c.Names, s.cfg.Web.Hostname) {
			s.tls.Reload() //nolint:errcheck // the panel keeps serving the old certificate
		}
		s.mailFollowsCert(ctx, c)
		return nil, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "web-tls", Method: http.MethodGet, Path: "/web/tls", Summary: "Certificate the panel serves on its HTTPS port", Tags: []string{"ssl"}, Security: secured,
	}, func(ctx context.Context, _ *struct{}) (*tlsInfoOutput, error) {
		return &tlsInfoOutput{Body: s.tls.Info()}, nil
	})
}

// sameNames compares two name lists as sets.
func sameNames(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for _, n := range a {
		if !containsName(b, n) {
			return false
		}
	}
	return true
}

// reorderHint is the command that orders a certificate's names again through
// DNS-01.
func reorderHint(name string, names []string) string {
	return issueCommand(name, names) + " --dns <provider>"
}

// reorderCommand is the command that orders the certificate of a record again,
// for names: through its DNS provider when it has one, and a wildcard through
// one in any case.
func reorderCommand(c *store.Certificate, names []string) string {
	switch {
	case c.DNSProvider != "":
		return issueCommand(c.Name, names) + " --dns " + c.DNSProvider
	case wildcardName(names):
		return reorderHint(c.Name, names)
	}
	return issueCommand(c.Name, names)
}

// issueCommand is the command that orders a certificate's names again under
// its record's name (the first name names the record).
func issueCommand(name string, names []string) string {
	args := []string{name}
	for _, n := range names {
		if acme.NormalizeName(n) != acme.NormalizeName(name) {
			args = append(args, n)
		}
	}
	for i, a := range args {
		if strings.Contains(a, "*") {
			args[i] = "'" + a + "'"
		}
	}
	return "mp ssl issue " + strings.Join(args, " ")
}

// mailFollowsCert re-renders the mail services after a certificate that
// covers the mail hostname arrived or went: they name its files. The render
// runs to its end whatever the request's client does, within its bound
// (renderMail's detach): the webmail's block on its port goes in with it.
func (s *Server) mailFollowsCert(ctx context.Context, c *store.Certificate) {
	// Read whatever the client does as well: read on the request's context
	// of a client that left, the settings would say no mail server, and the
	// services would go on naming the files of a certificate that went.
	ctx = context.WithoutCancel(ctx)
	mc := s.loadMailConfig(ctx)
	if !mc.Installed || !certCovers(c.Names, mc.Hostname) {
		return
	}
	if err := s.renderMail(ctx, func(format string, args ...any) { s.log.Info(fmt.Sprintf(format, args...), "cert", c.Name) }, true, true); err != nil {
		s.log.Warn("mail: the services did not follow the certificate", "cert", c.Name, "err", err)
	}
}

// settingCertNamesOnce marks the one pass that listed each name of the
// stored certificates once.
const settingCertNamesOnce = "certs.names_once"

// repairCertNames lists each name of every stored certificate once, once
// after an upgrade: up to 0.9.13 a record took the names of a certificate as
// they were, and one OpenSSL 4 made (it copies the CN into the SAN it is
// given) listed its first name twice. Imports and renewals read each name
// once now (acme.ParseCertificatePEM). A pass that fails leaves the flag
// unset: the next start tries again.
func (s *Server) repairCertNames(ctx context.Context) {
	if v, _ := s.db.GetSetting(ctx, settingCertNamesOnce); v != "" {
		return
	}
	changed, err := s.db.CertNamesOnce(ctx)
	if err != nil {
		s.log.Warn("certificates: the names listed twice are not repaired; the next start tries again", "err", err)
		return
	}
	for _, name := range changed {
		s.log.Info("certificate: each of its names is listed once now", "cert", name)
	}
	s.db.SetSetting(ctx, settingCertNamesOnce, "1") //nolint:errcheck // retried at the next start
}

// certCovers says whether a certificate's names cover name: carry it (a
// wildcard record's own name as well) or cover it by a wildcard.
func certCovers(names []string, name string) bool {
	return containsName(names, name) || acme.CertCovers(names, name)
}

func containsName(names []string, name string) bool {
	name = acme.NormalizeName(name)
	for _, n := range names {
		if acme.NormalizeName(n) == name {
			return true
		}
	}
	return false
}

// withSiteAliases completes a request for a site's domain alone with the
// site's aliases: a certificate for example.com only would replace the one
// the site has for www.example.com too. HTTP-01 takes the aliases that point
// here (one that does not would fail the whole order); DNS-01 takes all.
func (s *Server) withSiteAliases(ctx context.Context, names []string, dns01 bool) []string {
	if len(names) != 1 {
		return names
	}
	site, err := s.db.GetSiteByDomain(ctx, acme.NormalizeName(names[0]))
	if err != nil || site.Domain != acme.NormalizeName(names[0]) {
		return names
	}
	for _, a := range site.Aliases {
		if dns01 || s.pointsHere(ctx, a) {
			names = append(names, a)
		}
	}
	return names
}

// certFail records a failed order. A certificate whose files are still valid
// keeps the "valid" status (sites go on serving it); only the error and the
// attempt time are stored, so the renewal loop backs off and retries.
func (s *Server) certFail(ctx context.Context, c *store.Certificate, err error) error {
	status := store.CertError
	if c.CertPath != "" && c.NotAfter != nil && time.Now().Before(*c.NotAfter) {
		status = store.CertValid
	}
	_ = s.db.SetCertificateStatus(context.WithoutCancel(ctx), c.ID, status, err.Error())
	return err
}

// renewalBackoff reports whether the last failed attempt is too recent to retry.
func renewalBackoff(c *store.Certificate) bool {
	return c.LastError != "" && c.LastAttempt != nil && time.Since(*c.LastAttempt) < renewRetryBackoff
}

// behindCloudflare reports whether every address belongs to Cloudflare's edge.
func behindCloudflare(addrs []string) bool {
	if len(addrs) == 0 {
		return false
	}
	var nets []*net.IPNet
	for _, cidr := range render.CloudflareRanges {
		if _, n, err := net.ParseCIDR(cidr); err == nil {
			nets = append(nets, n)
		}
	}
	for _, a := range addrs {
		ip := net.ParseIP(a)
		hit := false
		for _, n := range nets {
			if ip != nil && n.Contains(ip) {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	return true
}

// jobCertIssue orders or renews one certificate.
func (s *Server) jobCertIssue(ctx context.Context, jc *jobs.Context) error {
	var p certIssuePayload
	if err := jc.Unmarshal(&p); err != nil {
		return err
	}
	c, err := s.db.GetCertificate(ctx, p.CertID)
	if err != nil {
		return err
	}
	// What a record orders: a type below the minimum — ec256 or rsa2048,
	// which the records of a panel up to 0.9.15 keep — orders one step up.
	// The record keeps its own (recordKeyType): such a panel, back after a
	// downgrade, renews it still.
	order, up, err := acme.NormalizeKeyType(c.KeyType)
	if err != nil {
		return s.certFail(ctx, c, err)
	}
	switch {
	case p.RequestedKey != "":
		jc.Logf("key type %s is below the minimum (%s): ordering %s", p.RequestedKey, acme.Minimum, order)
	case up:
		jc.Logf("key type %s is below the minimum (%s): ordering %s", c.KeyType, acme.Minimum, order)
	}
	if p.Early {
		// Queued hours ago, maybe: a renewal or an import may have done it
		// meanwhile, or the record no longer renews itself.
		leaf, ok, _ := s.certLeafKey(c)
		if c.Kind != store.CertKindACME || !c.AutoRenew || ok || leaf == "" {
			jc.Logf("%s: already at the minimum or no longer renewed by the panel (key %s); nothing to order", c.Name, acme.KeyTypeText(leaf))
			return nil
		}
		jc.Logf("early renewal: the key of %s is %s, below the minimum (%s); the new certificate gets %s, the current one is served until then", c.Name, acme.KeyTypeText(leaf), acme.Minimum, acme.KeyTypeText(order))
		// Queued hours ago: the names may have moved away meanwhile. An
		// early renewal is optional and must not cost a name one of the
		// CA's few authorization failures an hour: it waits a week, and
		// the job is done, not failed — nothing went wrong.
		if why := s.earlyDNSWait(ctx, c); why != "" {
			s.earlyWait(ctx, c, why)
			jc.Logf("early renewal waits: %s; the current certificate stays, the next try is in a week", why)
			return nil
		}
	}
	if c.DNSProvider == "" && wildcardName(c.Names) {
		// A wildcard that arrived from another server (a migration) has no
		// DNS provider here, and HTTP-01 cannot prove one.
		return s.certFail(ctx, c, fmt.Errorf("%s is a wildcard: it renews through DNS-01 only; add a DNS provider and order it with it: %s", c.Name, reorderHint(c.Name, c.Names)))
	}
	var dnsType string
	var dnsCreds map[string]string
	if c.DNSProvider != "" {
		dnsType, dnsCreds, err = s.dnsCredentials(ctx, c.DNSProvider)
		if err != nil {
			return s.certFail(ctx, c, fmt.Errorf("DNS provider %s: %w", c.DNSProvider, err))
		}
	}
	eab, err := s.certEAB(ctx, c)
	if err != nil {
		return s.certFail(ctx, c, err)
	}
	if c.CA != "" {
		jc.Logf("certificate authority: %s (%s)", c.CA, c.DirectoryURL)
	}
	jc.Progress(5, "checking DNS")
	local := s.hostIPs()
	// A name with an AAAA record of this host points here too: the CA
	// validates over IPv6 first.
	own := s.ownAddrs()
	for _, n := range c.Names {
		if c.DNSProvider != "" {
			continue // DNS-01: the name need not resolve here (wildcards, other hosts)
		}
		addrs, err := s.lookup(ctx, n)
		if err != nil {
			return s.certFail(ctx, c, fmt.Errorf("DNS: %s does not resolve (%v); create an A record pointing to %s", n, err, strings.Join(local, " / ")))
		}
		jc.Logf("%s → %s", n, strings.Join(addrs, ", "))
		points := pointsToAny(addrs, own)
		switch {
		case !points && behindCloudflare(addrs):
			jc.Logf("%s is proxied by Cloudflare: the DNS record's origin must be this host (%s) for HTTP-01 to pass", n, strings.Join(local, " / "))
		case !points:
			jc.Logf("warning: %s does not point to this host (%s); validation will fail unless port 80 is forwarded here", n, strings.Join(own, ", "))
		}
	}
	if c.DNSProvider == "" {
		jc.Progress(15, "probing HTTP-01 path")
		probeIP := "127.0.0.1"
		if len(local) > 0 {
			probeIP = local[0]
		}
		if err := s.acmeProbe(ctx, c.Names[0], probeIP); err != nil {
			return s.certFail(ctx, c, err)
		}
		jc.Logf("nginx serves /.well-known/acme-challenge/ for %s", c.Names[0])
	}
	jc.Progress(30, "ordering certificate")
	octx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	res, err := s.acmeIssue(octx, acme.IssueRequest{Names: c.Names, Email: c.Email, Directory: c.DirectoryURL, EAB: eab, KeyType: order, Logf: jc.Logf, DNSProviderType: dnsType, DNSCredentials: dnsCreds})
	if err != nil {
		return s.certFail(ctx, c, explainCA(c, err))
	}
	jc.Progress(90, "saving")
	now := time.Now()
	c.CertPath, c.KeyPath, c.ChainPath = res.CertPath, res.KeyPath, res.ChainPath
	c.Issuer, c.Serial = res.CertInfo.Issuer, res.CertInfo.Serial
	nb, na := res.CertInfo.NotBefore, res.CertInfo.NotAfter
	c.NotBefore, c.NotAfter, c.LastAttempt = &nb, &na, &now
	c.Status, c.LastError = store.CertValid, ""
	// Another order may have changed the names while this one ran (an alias
	// added, mp site tls), or the CA: its job is queued behind this one and
	// must find what it asked for, not what this job started with. The key
	// type stays the record's, as it is now, and so do its owner — the name
	// may have gone to another account's site (freeCertName) — and how it is
	// renewed.
	cur, err := s.db.GetCertificate(ctx, c.ID)
	if errors.Is(err, store.ErrNotFound) {
		// Its account was removed, or somebody deleted it: it does not come
		// back. Under a new record of the name the files are that one's.
		if _, err := s.db.GetCertificateByName(ctx, c.Name); errors.Is(err, store.ErrNotFound) {
			if err := s.acme.Remove(c.Name); err != nil {
				jc.Logf("files of %s not removed: %v", c.Name, err)
			}
		}
		jc.Logf("certificate %s was deleted while it was ordered: nothing is kept", c.Name)
		return nil
	}
	if err == nil {
		c.KeyType, c.UserID, c.DNSProvider, c.AutoRenew = cur.KeyType, cur.UserID, cur.DNSProvider, cur.AutoRenew
		if cur.CA != c.CA || cur.DirectoryURL != c.DirectoryURL {
			jc.Logf("another certificate authority was chosen meanwhile: the queued order goes there")
			c.CA, c.DirectoryURL, c.Status = cur.CA, cur.DirectoryURL, cur.Status
		}
		if !sameNames(cur.Names, c.Names) {
			jc.Logf("names changed to %s meanwhile: the queued order issues them", strings.Join(cur.Names, ", "))
			c.Names, c.Status = cur.Names, cur.Status
		}
	}
	c.KeyType = recordKeyType(c)
	if err := s.db.UpsertCertificate(context.WithoutCancel(ctx), c); err != nil {
		return err
	}
	jc.Logf("files: %s", res.CertPath)
	s.reapplySitesForCert(context.WithoutCancel(ctx), jc.Logf, c)
	if mc := s.loadMailConfig(ctx); mc.Installed && certCovers(c.Names, mc.Hostname) {
		// To its end even when the API stops, within its bound (renderMail's
		// detach): the files of the certificate are in place already.
		if err := s.renderMail(ctx, jc.Logf, true, true); err != nil {
			jc.Logf("warning: the mail services did not pick up the certificate: %v", err)
		} else {
			jc.Logf("postfix and dovecot switched to this certificate")
		}
	}
	if certCovers(c.Names, s.cfg.Web.Hostname) {
		if err := s.tls.Reload(); err != nil {
			jc.Logf("warning: panel certificate reload failed: %v", err)
		} else {
			jc.Logf("panel HTTPS on %s now serves this certificate", s.cfg.Web.Listen)
		}
	}
	jc.Progress(100, "issued")
	return nil
}

// renewLoop re-issues ACME certificates 30 days before expiry and keeps the
// panel's own certificate fresh.
func (s *Server) renewLoop(ctx context.Context) {
	first := time.NewTimer(time.Minute)
	defer first.Stop()
	select {
	case <-ctx.Done():
		return
	case <-first.C:
	}
	s.renewDue(ctx)
	t := time.NewTicker(12 * time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.renewDue(ctx)
		}
	}
}

func (s *Server) renewDue(ctx context.Context) {
	s.orderPastRenewal(ctx) // first: what it orders is no renewal any more
	due, err := s.db.ListCertificatesForRenewal(ctx, time.Now().Add(renewBefore))
	if err != nil {
		s.log.Error("renewal scan", "err", err)
		return
	}
	for _, c := range due {
		if renewalBackoff(c) {
			continue
		}
		key := fmt.Sprintf("renew:%d:%s", c.ID, time.Now().UTC().Format("2006-01-02"))
		if _, err := s.jobs.Enqueue(ctx, "cert.issue", certIssuePayload{CertID: c.ID}, jobs.WithLockKey("cert:"+c.Name), jobs.WithRequestedBy("scheduler"), jobs.WithIdempotencyKey(key)); err != nil {
			s.log.Error("enqueue renewal", "cert", c.Name, "err", err)
			continue
		}
		s.log.Info("renewal scheduled", "cert", c.Name, "expires", c.NotAfter)
	}
	s.renewEarly(ctx, time.Now())
	if err := s.tls.Reload(); err != nil {
		s.log.Error("panel certificate reload", "err", err)
	}
}

// orderPastRenewal orders a certificate for the sites whose own ran out and
// could not be renewed here (certBeyondRenewal). A site's apply does so too, but
// nothing has a site applied because its certificate ran out. The site is left
// as it is until the new one is there: behind a proxy that does not look at the
// date it goes on working. One an administrator chose (CertPinned), or whose
// renewal they switched off, is theirs to replace.
func (s *Server) orderPastRenewal(ctx context.Context) {
	sites, err := s.db.ListSites(ctx, 0)
	if err != nil {
		s.log.Error("a look at the certificates that ran out", "err", err)
		return
	}
	for _, site := range sites {
		if site.SSL != "auto" || site.Status != store.SiteActive || site.CertPinned || site.CertificateID == nil {
			continue
		}
		c, err := s.db.GetCertificate(ctx, *site.CertificateID)
		if err != nil || c.CertPath == "" || certUsable(c) || !certBeyondRenewal(c) || c.Kind == store.CertKindACME && !c.AutoRenew {
			continue
		}
		if s.certForSite(ctx, site) != nil {
			// There is another that covers it, which its apply takes.
			if _, err := s.enqueueSiteApply(ctx, site, "scheduler"); err != nil {
				s.log.Error("enqueue the apply of a site whose certificate ran out", "site", site.Domain, "err", err)
			}
			continue
		}
		own, err := s.db.GetCertificateByName(ctx, site.Domain)
		if err == nil && own.ID != c.ID && s.certOwnerFits(ctx, own, site) && renewalBackoff(own) {
			continue // ordered, and it failed a while ago: the renewal is at it
		}
		s.orderSiteCertificate(ctx, func(format string, args ...any) {
			s.log.Info("the certificate of a site ran out: "+fmt.Sprintf(format, args...), "site", site.Domain)
		}, "scheduler", site, false)
	}
}

// errNXDOMAIN is public DNS saying the name does not exist: the doctor then
// asks this host's own resolver whether it is an internal name.
var errNXDOMAIN = errors.New("NXDOMAIN (no such name in public DNS)")

// publicLookup resolves a name with real DNS queries to public resolvers (what
// the CA sees). The system resolver is only a fallback: /etc/hosts entries such
// as "127.0.1.1 <hostname>" must not mask a missing public record.
func publicLookup(ctx context.Context, name string) ([]string, error) {
	fqdn := dns.Fqdn(name)
	var lastErr error
	for _, server := range []string{"1.1.1.1:53", "8.8.8.8:53"} {
		c := &dns.Client{Timeout: 5 * time.Second}
		var addrs []string
		nxdomain := false
		for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
			m := new(dns.Msg)
			m.SetQuestion(fqdn, qtype)
			m.RecursionDesired = true
			r, _, err := c.ExchangeContext(ctx, m, server)
			if err != nil {
				lastErr = err
				break
			}
			if r.Rcode == dns.RcodeNameError {
				nxdomain = true
				break
			}
			for _, rr := range r.Answer {
				switch v := rr.(type) {
				case *dns.A:
					addrs = append(addrs, v.A.String())
				case *dns.AAAA:
					addrs = append(addrs, v.AAAA.String())
				}
			}
		}
		if nxdomain {
			return nil, errNXDOMAIN
		}
		if len(addrs) > 0 {
			return addrs, nil
		}
		if lastErr == nil {
			return nil, fmt.Errorf("no A/AAAA records in public DNS")
		}
	}
	addrs, err := net.DefaultResolver.LookupHost(ctx, name)
	if err != nil {
		return nil, lastErr
	}
	return addrs, nil
}

// issueCertificate validates the names, records (or refreshes) the certificate
// and enqueues the order. Both the free-form endpoint and the panel's own
// certificate go through here.
func (s *Server) issueCertificate(ctx context.Context, p *principal, req apitypes.IssueCertificateRequest) (*store.Certificate, int64, error) {
	names := make([]string, 0, len(req.Names))
	seen := map[string]bool{}
	if req.DNS != "" {
		if _, err := s.db.GetDNSProvider(ctx, req.DNS); err != nil {
			return nil, 0, huma.Error422UnprocessableEntity("unknown DNS provider " + req.DNS)
		}
	}
	for _, n := range req.Names {
		n = acme.NormalizeName(n)
		var err error
		if req.DNS != "" {
			err = acme.ValidateNameDNS(n)
		} else {
			err = acme.ValidateName(n)
		}
		if err != nil {
			return nil, 0, huma.Error422UnprocessableEntity(err.Error())
		}
		if !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
	}
	c, err := s.db.GetCertificateByName(ctx, names[0])
	if errors.Is(err, store.ErrNotFound) {
		c = nil
	} else if err != nil {
		return nil, 0, err
	}
	ca, directory, err := s.orderCA(ctx, caChoice{CA: req.CA, Staging: req.Staging, Directory: req.Directory}, c)
	if err != nil {
		return nil, 0, err
	}
	if c == nil {
		c = &store.Certificate{Name: names[0], AutoRenew: true}
	}
	email := req.Email
	if email != "" {
		s.db.SetSetting(ctx, settingACMEEmail, email)
	} else {
		email, _ = s.db.GetSetting(ctx, settingACMEEmail)
	}
	keyType, upgraded, err := acme.NormalizeKeyType(req.KeyType)
	if err != nil {
		return nil, 0, huma.Error422UnprocessableEntity(err.Error())
	}
	c.Names, c.Kind, c.CA, c.DirectoryURL, c.Email, c.DNSProvider = names, store.CertKindACME, ca, directory, email, req.DNS
	c.KeyType = keyType
	if req.AutoRenew != nil {
		c.AutoRenew = *req.AutoRenew
	}
	c.Status, c.LastError = store.CertPending, ""
	c.UserID = nil // root at the console: the panel's own, like an administrator's
	if p.UserID != 0 {
		uid := p.UserID
		c.UserID = &uid
	}
	if err := s.db.UpsertCertificate(ctx, c); err != nil {
		return nil, 0, err
	}
	payload := certIssuePayload{CertID: c.ID}
	if upgraded {
		payload.RequestedKey = req.KeyType
	}
	job, err := s.jobs.Enqueue(ctx, "cert.issue", payload, jobs.WithLockKey("cert:"+c.Name), jobs.WithRequestedBy(p.Login))
	if err != nil {
		return nil, 0, err
	}
	s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "cert.issue", Target: c.Name, IP: requestInfo(ctx).IP, Details: map[string]any{"names": names, "ca": ca, "directory": directory, "key_type": keyType}})
	return c, job.ID, nil
}
