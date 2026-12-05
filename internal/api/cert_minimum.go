package api

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"monopanel/internal/acme"
	"monopanel/internal/jobs"
	"monopanel/internal/store"
)

// The certificate minimum (ECDSA P-384 / RSA-3072, acme.Minimum) holds for
// every key the panel makes or orders from 0.9.16 on. The certificates that
// came before it keep being served — a site never goes without one — and the
// ACME ones among them are replaced ahead of their time, a few at a time,
// at a pace far below the CA's limits (renewEarly). An imported one cannot be
// ordered again by the panel: the doctor and the certificate list say it is
// below the minimum until somebody imports a stronger one.

const (
	// settingEarlyRenewal switches the early renewal off ("off"); absent or
	// anything else is on.
	settingEarlyRenewal = "ssl.early_renewal"
	// settingEarlyRenewalLast is when the last batch was queued (RFC 3339):
	// kept in the store, so that restarts of the API — the renewal loop runs
	// a minute after each — cannot speed the pace up.
	settingEarlyRenewalLast = "ssl.early_renewal.last"

	// Three per batch and a batch every 11 hours at most: six orders a day,
	// 42 a week per server, while Let's Encrypt allows 300 new orders per
	// account in 3 hours and 50 certificates per registered domain a week
	// (renewals of the same names are exempt from both). A server with 40
	// certificates below the minimum is through in about a week.
	earlyRenewPerBatch = 3
	earlyRenewGap      = 11 * time.Hour
	// A failed early renewal waits a week: the name may point elsewhere for
	// a while (a site moved here before its DNS), and each try would cost
	// one of the CA's five authorization failures an hour for it.
	earlyRenewBackoff = 7 * 24 * time.Hour
	// earlyRenewDNSChecks caps the certificates whose names are looked up
	// per run of the early renewal (earlyDNSWait).
	earlyRenewDNSChecks = 4 * earlyRenewPerBatch
)

// earlyRenewalOn says whether the renewal loop replaces certificates below
// the minimum ahead of time.
func (s *Server) earlyRenewalOn(ctx context.Context) bool {
	v, _ := s.db.GetSetting(ctx, settingEarlyRenewal)
	return v != "off"
}

// certLeafKey reads the key of a record's certificate file: its name
// (acme.KeyStrength) and whether it meets the minimum. A record without a
// readable file (an order under way) has none.
func (s *Server) certLeafKey(c *store.Certificate) (name string, ok bool, err error) {
	if c.CertPath == "" {
		return "", false, nil
	}
	b, err := os.ReadFile(c.CertPath)
	if err != nil {
		return "", false, err
	}
	return acme.LeafKeyPEM(b)
}

// decorateCertKeys fills the computed key fields of certificates: the key
// the certificate has, whether it is below the minimum, whether the
// renewal loop replaces it ahead of time, and whether the ordinary renewal
// takes it within renewBefore (renewsSoon); and, in KeyType, the key type
// an ACME record orders next (orderKeyTypeOf) — a record of an older panel
// keeps its ec256 or rsa2048 in the store (recordKeyType), which is not what
// it orders. Decorated records are shown, never stored. EarlyRenewal keeps
// its meaning inside the 30 days as well (pickEarly and certMinimumCounts
// look at the end themselves): RenewsSoon is what mp ssl show and the Web
// UI name first there.
func (s *Server) decorateCertKeys(ctx context.Context, certs []*store.Certificate) {
	early := s.earlyRenewalOn(ctx)
	now := time.Now()
	for _, c := range certs {
		if c.Kind == store.CertKindACME {
			c.KeyType = orderKeyTypeOf(c)
		}
		name, ok, err := s.certLeafKey(c)
		if err != nil || name == "" {
			continue
		}
		c.LeafKey, c.BelowMinimum = name, !ok
		c.EarlyRenewal = !ok && early && renewsItself(c)
		c.RenewsSoon = !ok && renewsSoon(c, now)
	}
}

// renewsItself says whether the panel orders a record's certificate again by
// itself: an ACME one with auto-renew.
func renewsItself(c *store.Certificate) bool {
	return c.Kind == store.CertKindACME && c.AutoRenew
}

// renewsSoon says whether the ordinary renewal takes a record's
// certificate: one that renews itself, within renewBefore of its end (or
// without one); renewDue orders it at the minimum.
func renewsSoon(c *store.Certificate, now time.Time) bool {
	return renewsItself(c) && (c.NotAfter == nil || !c.NotAfter.After(now.Add(renewBefore)))
}

// pickEarly lists the candidates of the early renewal from decorated
// certificates: ACME ones that renew themselves, valid, below the minimum,
// not yet in the 30 days before expiry (the ordinary renewal takes those, at
// the new key type), and not after a try of the last week that ordered
// nothing (a name that did not point here, a failed order); the oldest
// first. renewEarly takes earlyRenewPerBatch of them.
func pickEarly(certs []*store.Certificate, now time.Time) []*store.Certificate {
	var out []*store.Certificate
	for _, c := range certs {
		switch {
		case !renewsItself(c), !c.BelowMinimum, c.Status != store.CertValid:
		case c.NotAfter == nil || !c.NotAfter.After(now.Add(renewBefore)):
		case c.LastError != "" && c.LastAttempt != nil && now.Sub(*c.LastAttempt) < earlyRenewBackoff:
		default:
			out = append(out, c)
		}
	}
	slices.SortStableFunc(out, func(a, b *store.Certificate) int { return a.NotAfter.Compare(*b.NotAfter) })
	return out
}

// renewEarly queues the next batch of the early renewal, when it is on and
// the last batch is earlyRenewGap ago. A certificate whose HTTP-01 names do
// not point here gets no job — the order could only fail, and a failed job
// would stand in the jobs list and the doctor for nothing — it waits a week
// (earlyWait), and its place in the batch goes to the next one. At most
// earlyRenewDNSChecks certificates are looked up per run: a host whose DNS
// does not answer is not held up by it. The jobs check again when they run
// (jobCertIssue) and order nothing for a certificate that meanwhile meets
// the minimum or whose names moved away.
func (s *Server) renewEarly(ctx context.Context, now time.Time) int {
	if !s.earlyRenewalOn(ctx) {
		return 0
	}
	if v, _ := s.db.GetSetting(ctx, settingEarlyRenewalLast); v != "" {
		if last, err := time.Parse(time.RFC3339, v); err == nil && now.Sub(last) < earlyRenewGap && !last.After(now) {
			return 0
		}
	}
	certs, err := s.db.ListCertificates(ctx)
	if err != nil {
		s.log.Error("early renewal scan", "err", err)
		return 0
	}
	s.decorateCertKeys(ctx, certs)
	queued, checked := 0, 0
	for _, c := range pickEarly(certs, now) {
		if queued == earlyRenewPerBatch || checked == earlyRenewDNSChecks {
			break
		}
		if c.DNSProvider == "" {
			checked++
			if why := s.earlyDNSWait(ctx, c); why != "" {
				s.earlyWait(ctx, c, why)
				s.log.Info("early renewal waits", "cert", c.Name, "why", why)
				continue
			}
		}
		key := fmt.Sprintf("early:%d:%s", c.ID, now.UTC().Format("2006-01-02"))
		if _, err := s.jobs.Enqueue(ctx, "cert.issue", certIssuePayload{CertID: c.ID, Early: true}, jobs.WithLockKey("cert:"+c.Name), jobs.WithRequestedBy("scheduler"), jobs.WithIdempotencyKey(key)); err != nil {
			s.log.Error("enqueue early renewal", "cert", c.Name, "err", err)
			continue
		}
		queued++
		s.log.Info("early renewal scheduled: the key is below the minimum", "cert", c.Name, "key", acme.KeyTypeText(c.LeafKey), "minimum", acme.Minimum, "orders", acme.KeyTypeText(orderKeyTypeOf(c)))
	}
	if queued > 0 {
		if err := s.db.SetSetting(ctx, settingEarlyRenewalLast, now.UTC().Format(time.RFC3339)); err != nil {
			s.log.Warn("early renewal: the time of the batch is not saved", "err", err)
		}
	}
	return queued
}

// earlyWaitPrefix starts the last error of a certificate whose early
// renewal waits: nothing was ordered, the current certificate is served.
const earlyWaitPrefix = "early renewal waits: "

// earlyDNSWait says why an early renewal over HTTP-01 has to wait, "" when
// it need not: a wildcard (DNS-01 only), or a name that does not resolve or
// does not point to this host — a site moved here before its DNS, or one
// whose DNS moved away. The CA would refuse the order and count it among
// the name's few authorization failures an hour, and the early renewal is
// optional: the ordinary one 30 days before the end still comes. A name
// behind Cloudflare's proxy goes ahead (the job says what HTTP-01 needs
// then), as a name with an AAAA record of this host does.
func (s *Server) earlyDNSWait(ctx context.Context, c *store.Certificate) string {
	if c.DNSProvider != "" {
		return ""
	}
	if wildcardName(c.Names) {
		return c.Name + " is a wildcard: it renews through DNS-01 only; add a DNS provider and order it with it: " + reorderHint(c.Name, c.Names)
	}
	own := s.ownAddrs()
	for _, n := range c.Names {
		addrs, err := s.lookup(ctx, n)
		if err != nil {
			return fmt.Sprintf("%s does not resolve (%v)", n, err)
		}
		if !pointsToAny(addrs, own) && !behindCloudflare(addrs) {
			return fmt.Sprintf("%s does not point to this host (%s, not %s)", n, strings.Join(addrs, ", "), strings.Join(own, ", "))
		}
	}
	return ""
}

// ownAddrs are the host's addresses a name may point to: IPv4 and global
// IPv6.
func (s *Server) ownAddrs() []string {
	return append(slices.Clone(s.hostIPs()), s.hostIPv6s()...)
}

// pointsToAny says whether one of the resolved addresses is one of own,
// compared as addresses (2001:db8::7 is 2001:db8:0:0::7).
func pointsToAny(addrs, own []string) bool {
	for _, a := range addrs {
		pa, err := netip.ParseAddr(a)
		if err != nil {
			continue
		}
		for _, o := range own {
			if po, err := netip.ParseAddr(o); err == nil && po.Unmap() == pa.Unmap() {
				return true
			}
		}
	}
	return false
}

// earlyWait keeps an early renewal that waits: the certificate stays as it
// is (valid while its files are), and the reason and the time of the try
// make the next batches pass it over for a week (pickEarly) and the
// ordinary renewal for its back-off. Nothing failed: no job fails for it.
func (s *Server) earlyWait(ctx context.Context, c *store.Certificate, why string) {
	status := store.CertError
	if c.CertPath != "" && c.NotAfter != nil && time.Now().Before(*c.NotAfter) {
		status = store.CertValid
	}
	if err := s.db.SetCertificateStatus(context.WithoutCancel(ctx), c.ID, status, earlyWaitPrefix+why); err != nil {
		s.log.Warn("early renewal: the wait is not saved", "cert", c.Name, "err", err)
	}
}

// orderKeyTypeOf is the key type an existing record orders with next (its
// own, moved up to the minimum; an imported record's key — ec521, rsa8192 —
// mapped to the nearest one an order may name), or the default for a new one.
func orderKeyTypeOf(c *store.Certificate) string {
	if c == nil {
		return acme.DefaultKeyType
	}
	if canon, _, err := acme.NormalizeKeyType(c.KeyType); err == nil {
		return canon
	}
	return acme.OrderKeyType(c.KeyType)
}

// legacyKeyType is what an empty key type meant up to 0.9.15, and what such
// a panel's store wrote for it: ECDSA P-256.
const legacyKeyType = "ec256"

// recordKeyType is the key type a record keeps when the panel orders its
// certificate again — a renewal, an early renewal, a site's certificate
// extended to a new alias, the mail host's: the one it has. A record of a
// panel up to 0.9.15 says ec256 or rsa2048, and such a panel — back after
// a downgrade, which restores its binary and not the database — refuses
// any other type; the order moves it up to the minimum (orderKeyTypeOf)
// and stores nothing of that. An empty one is kept as the old default
// (the store would make it the new one); one no order may name — an
// imported record's ec521 — becomes the one it orders; a new record
// (nil) gets the default.
func recordKeyType(c *store.Certificate) string {
	switch {
	case c == nil:
		return acme.DefaultKeyType
	case c.KeyType == "":
		return legacyKeyType
	}
	if _, _, err := acme.NormalizeKeyType(c.KeyType); err == nil {
		return c.KeyType
	}
	return orderKeyTypeOf(c)
}

// importedKeyType is the key type an imported certificate's record gets:
// for one the panel renews (ACME), the type it orders next — the key's
// family at the minimum or above; for any other, the key it has.
func importedKeyType(leaf string, acmeKind bool) string {
	if acmeKind {
		return acme.OrderKeyType(leaf)
	}
	return leaf
}

// stagingIssuer says whether a certificate's issuer is Let's Encrypt's
// staging CA: its renewals go to the staging directory — an early renewal of
// an imported test certificate must not become an order at the real CA. The
// staging intermediates up to 2025 named their organization "(STAGING)
// Let's Encrypt"; those of today (Gen Y, "(STAGING) Baloney Bulgur YE2")
// keep O=Let's Encrypt and say it in the common name only.
func stagingIssuer(info *acme.CertInfo) bool {
	return strings.Contains(strings.ToLower(info.IssuerOrg), "(staging)") || strings.Contains(strings.ToLower(info.Issuer), "(staging)")
}

// remakeMailSelfSigned makes the mail server's own self-signed certificate
// again when its key is below the minimum — the P-256 one every panel up to
// 0.9.15 made — and it is the one in use (the panel has no certificate of
// the mail host name): applyMailConfig then reloads the services with it. A
// mail client that accepted the old one asks once more. Somebody else's
// certificate under that name is left alone.
func (s *Server) remakeMailSelfSigned(ctx context.Context, c mailConfig) bool {
	if !s.mailSelfSignedWeak(ctx, c) {
		return false
	}
	cp, kp := s.mailSelfSignedFiles()
	if err := acme.WriteSelfSigned(cp, kp, []string{c.Hostname}); err != nil {
		s.log.Warn("mail: the self-signed certificate is below the minimum and could not be made again", "err", err)
		return false
	}
	s.relabelMailTLS(ctx)
	return true
}

// mailSelfSignedFiles are the mail server's own self-signed pair.
func (s *Server) mailSelfSignedFiles() (cert, key string) {
	dir := filepath.Join(s.cfg.DataDir, "mail")
	return filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
}

// mailSelfSignedWeak says whether the mail server serves its own
// self-signed certificate (no certificate of the panel covers its name) and
// that one's key is below the minimum: remakeMailSelfSigned replaces it, and
// the start of the panel applies the mail configuration for it
// (refreshTLSPolicy) — also on a host whose groups stay as they were.
func (s *Server) mailSelfSignedWeak(ctx context.Context, c mailConfig) bool {
	if !c.Installed || c.Hostname == "" || s.systemCert(ctx, c.Hostname) != nil {
		return false
	}
	cp, kp := s.mailSelfSignedFiles()
	b, err := os.ReadFile(cp)
	if err != nil {
		return false
	}
	_, ok, err := acme.LeafKeyPEM(b)
	return err == nil && !ok && acme.SelfSignedFileStale(cp, kp, []string{c.Hostname})
}
