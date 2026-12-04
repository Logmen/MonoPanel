package api

import (
	"context"
	"fmt"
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
// the certificate has, whether it is below the minimum, and whether the
// renewal loop replaces it ahead of time.
func (s *Server) decorateCertKeys(ctx context.Context, certs []*store.Certificate) {
	early := s.earlyRenewalOn(ctx)
	for _, c := range certs {
		name, ok, err := s.certLeafKey(c)
		if err != nil || name == "" {
			continue
		}
		c.LeafKey, c.BelowMinimum = name, !ok
		c.EarlyRenewal = !ok && early && renewsItself(c)
	}
}

// renewsItself says whether the panel orders a record's certificate again by
// itself: an ACME one with auto-renew.
func renewsItself(c *store.Certificate) bool {
	return c.Kind == store.CertKindACME && c.AutoRenew
}

// pickEarly chooses the next batch of the early renewal from decorated
// certificates: ACME ones that renew themselves, valid, below the minimum,
// not yet in the 30 days before expiry (the ordinary renewal takes those, at
// the new key type), and not after a failure of the last week; the oldest
// first, at most earlyRenewPerBatch.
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
	return out[:min(len(out), earlyRenewPerBatch)]
}

// renewEarly queues the next batch of the early renewal, when it is on and
// the last batch is earlyRenewGap ago. The jobs check again when they run
// (jobCertIssue) and order nothing for a certificate that meanwhile meets
// the minimum.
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
	queued := 0
	for _, c := range pickEarly(certs, now) {
		key := fmt.Sprintf("early:%d:%s", c.ID, now.UTC().Format("2006-01-02"))
		if _, err := s.jobs.Enqueue(ctx, "cert.issue", certIssuePayload{CertID: c.ID, Early: true}, jobs.WithLockKey("cert:"+c.Name), jobs.WithRequestedBy("scheduler"), jobs.WithIdempotencyKey(key)); err != nil {
			s.log.Error("enqueue early renewal", "cert", c.Name, "err", err)
			continue
		}
		queued++
		s.log.Info("early renewal scheduled: the key is below the minimum", "cert", c.Name, "key", acme.KeyTypeText(c.LeafKey), "minimum", acme.Minimum, "orders", acme.KeyTypeText(c.KeyType))
	}
	if queued > 0 {
		if err := s.db.SetSetting(ctx, settingEarlyRenewalLast, now.UTC().Format(time.RFC3339)); err != nil {
			s.log.Warn("early renewal: the time of the batch is not saved", "err", err)
		}
	}
	return queued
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
