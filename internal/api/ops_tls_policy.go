package api

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/acme"
	"monopanel/internal/apitypes"
	"monopanel/internal/jobs"
	"monopanel/internal/store"
)

type tlsPolicyOutput struct {
	Body apitypes.TLSPolicy
}

type tlsPolicyInput struct {
	Body apitypes.TLSPolicyUpdate
}

type tlsPolicyChangeOutput struct {
	Body apitypes.TLSPolicyChange
}

func (s *Server) registerTLSPolicy() {
	huma.Register(s.api, huma.Operation{
		OperationID: "ssl-policy", Method: http.MethodGet, Path: "/ssl/policy", Summary: "Key exchange (post-quantum) and certificate minimum: the policy and what it does on this host", Tags: []string{"ssl"},
		Security: secured, Metadata: adminOnly,
	}, func(ctx context.Context, _ *struct{}) (*tlsPolicyOutput, error) {
		return &tlsPolicyOutput{Body: s.tlsPolicy(ctx)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "ssl-policy-set", Method: http.MethodPut, Path: "/ssl/policy", Summary: "Turn hybrid post-quantum key exchange or the early renewal of weak certificates on or off", Tags: []string{"ssl"},
		Security: secured, Metadata: adminOnly,
	}, func(ctx context.Context, in *tlsPolicyInput) (*tlsPolicyChangeOutput, error) {
		p := principalFrom(ctx)
		onOff := func(v bool) string {
			if v {
				return "on"
			}
			return "off"
		}
		details := map[string]any{}
		if v := in.Body.EarlyRenewal; v != nil {
			if err := s.db.SetSetting(ctx, settingEarlyRenewal, onOff(*v)); err != nil {
				return nil, err
			}
			details["early_renewal"] = *v
		}
		var jobID int64
		if v := in.Body.PostQuantum; v != nil {
			if err := s.db.SetSetting(ctx, settingTLSPQ, onOff(*v)); err != nil {
				return nil, err
			}
			details["post_quantum"] = *v
			job, err := s.jobs.Enqueue(ctx, "tls.apply", struct{}{}, jobs.WithLockKey("tls"), jobs.WithRequestedBy(p.Login))
			if err != nil {
				return nil, err
			}
			jobID = job.ID
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "ssl.policy", Target: "tls", IP: requestInfo(ctx).IP, Details: details})
		return &tlsPolicyChangeOutput{Body: apitypes.TLSPolicyChange{Policy: s.tlsPolicy(ctx), JobID: jobID}}, nil
	})
}

// jobTLSApply applies the key exchange policy to the host's servers: nginx,
// the mail services, sshd, and the panel's own HTTPS port. The refusals of
// the last time are forgotten first: this is how a list a service refused
// is tried again.
func (s *Server) jobTLSApply(ctx context.Context, jc *jobs.Context) error {
	c := s.tlsCaps(ctx)
	pq := s.postQuantum(ctx)
	// A reload of sshd that failed with its file in place is run again.
	retrySSHD := s.sshdReloadFailed(ctx)
	for _, k := range []string{settingTLSNginxError, settingTLSDovecotError, settingTLSSSHDError} {
		s.setTLSError(ctx, k, nil)
	}
	state := "on"
	if !pq {
		state = "off"
	}
	jc.Logf("hybrid post-quantum key exchange: %s", state)
	if !c.TLSPQ() {
		jc.Logf("TLS (nginx, mail): %s; nothing to change there", c.tlsWhyNot())
	}
	var errs []error
	jc.Progress(10, "nginx")
	if err := s.applyNginxGroups(ctx, c, pq, jc.Logf); err != nil {
		errs = append(errs, err)
	}
	jc.Progress(40, "mail")
	if s.loadMailConfig(ctx).Installed {
		if err := s.applyMailConfig(ctx, jc.Logf, false); err != nil {
			errs = append(errs, fmt.Errorf("mail: %w", err))
		}
		if v, _ := s.db.GetSetting(ctx, settingTLSDovecotError); v != "" {
			errs = append(errs, errors.New(v))
		}
	}
	jc.Progress(70, "sshd")
	if err := s.applySSHKex(ctx, c, pq, retrySSHD, jc.Logf); err != nil {
		errs = append(errs, err)
	}
	s.tlsPQ.Store(pq)
	s.forgetTLSProbes()
	if pq {
		jc.Logf("panel HTTPS port: Go's default groups, X25519MLKEM768 first")
	} else {
		jc.Logf("panel HTTPS port: X25519, P-256, P-384")
	}
	jc.Progress(100, "applied")
	return errors.Join(errs...)
}

// tlsPolicy is GET /ssl/policy: the switches, each endpoint's state as the
// host's versions and the panel's settings make it (no handshake: the
// doctor measures), and the certificates below the minimum.
func (s *Server) tlsPolicy(ctx context.Context) apitypes.TLSPolicy {
	c := s.tlsCaps(ctx)
	pq := s.postQuantum(ctx)
	out := apitypes.TLSPolicy{PostQuantum: pq, EarlyRenewal: s.earlyRenewalOn(ctx), Minimum: acme.Minimum, Endpoints: s.tlsEndpoints(ctx, c, pq)}
	if certs, err := s.db.ListCertificates(ctx); err == nil {
		s.decorateCertKeys(ctx, certs)
		n := certMinimumCounts(certs, time.Now())
		out.BelowMinimum, out.WaitingEarlyRenewal, out.EarlyFailed, out.ImportedBelowMinimum = n.below, n.waiting, n.failed, n.imported
		out.RenewSoon, out.RenewSoonFailed = n.soon, n.soonFailed
	}
	return out
}

// certMinimum are the certificates below the minimum, counted as the
// renewals will take them: all; those the early renewal replaces — valid
// and more than renewBefore from their end, as pickEarly takes them, or
// being ordered right now — and of them, those the last try of the past
// earlyRenewBackoff ordered nothing for (a name that did not point here, a
// failed order), which wait a week; the ACME ones the panel renews itself
// within renewBefore of their end, which the ordinary renewal takes at the
// minimum, and of them, those whose last try failed; and the imported ones.
// The rest — ACME without auto-renew, or with the early renewal off — the
// panel does not replace by itself.
type certMinimum struct {
	below, waiting, failed, soon, soonFailed, imported int
}

func (n certMinimum) rest() int { return n.below - n.waiting - n.soon - n.imported }

// certMinimumCounts counts decorated certificates (certMinimum).
func certMinimumCounts(certs []*store.Certificate, now time.Time) certMinimum {
	var n certMinimum
	for _, c := range certs {
		if !c.BelowMinimum {
			continue
		}
		n.below++
		switch {
		case c.Kind != store.CertKindACME:
			n.imported++
		case renewsSoon(c, now):
			n.soon++
			if c.LastError != "" {
				n.soonFailed++
			}
		case c.EarlyRenewal && (c.Status == store.CertValid || c.Status == store.CertPending):
			n.waiting++
			if c.Status == store.CertValid && c.LastError != "" && c.LastAttempt != nil && now.Sub(*c.LastAttempt) < earlyRenewBackoff {
				n.failed++
			}
		}
	}
	return n
}

// tlsEndpoints are the endpoints' states (apitypes.TLSEndpoint).
func (s *Server) tlsEndpoints(ctx context.Context, c tlsCaps, pq bool) []apitypes.TLSEndpoint {
	const hybrid = "X25519MLKEM768"
	tlsUnavailable := func(name string) apitypes.TLSEndpoint {
		e := apitypes.TLSEndpoint{Name: name, State: "unavailable", Reason: "openssl", Version: shortVersion(c.OpenSSL), Upgrade: c.Upgrade, Detail: c.tlsWhyNot()}
		if c.FIPS {
			e.Reason, e.Version, e.Upgrade = "fips", "", ""
		}
		return e
	}
	refusal := func(key string) string {
		v, _ := s.db.GetSetting(ctx, key)
		return v
	}
	var out []apitypes.TLSEndpoint

	nginx := apitypes.TLSEndpoint{Name: "nginx"}
	switch {
	case c.Nginx == "":
		nginx.State = "not_installed"
	case !c.TLSPQ():
		nginx = tlsUnavailable("nginx")
	case !pq:
		nginx.State, nginx.Group = "off", tlsGroupsClassical
	case refusal(settingTLSNginxError) != "":
		nginx.State, nginx.Detail = "refused", refusal(settingTLSNginxError)
		switch {
		case strings.HasPrefix(nginx.Detail, nginxOldOpenSSL):
			// Its master runs an older OpenSSL than nginx -t: a restart
			// of nginx, then mp ssl policy --pq on.
			nginx.Reason = "restart"
		case strings.HasPrefix(nginx.Detail, nginxRefusesReload):
			// Its master refuses the configuration for something else:
			// the error log first, and no restart until then.
			nginx.Reason = "reload"
		}
	default:
		nginx.State, nginx.Group, nginx.Detail = "active", hybrid, "http.d/"+nginxGroupsName
	}
	out = append(out, nginx)

	mailOn := s.loadMailConfig(ctx).Installed
	smtp := apitypes.TLSEndpoint{Name: "smtp"}
	switch {
	case !mailOn:
		smtp.State = "not_installed"
	case !c.TLSPQ():
		smtp = tlsUnavailable("smtp")
	case !c.PostfixPQ():
		smtp.State, smtp.Reason, smtp.Version = "unavailable", "postfix", shortVersion(c.Postfix)
		smtp.Detail = fmt.Sprintf("Postfix %s looks key exchange groups up by NID and cannot name a hybrid one (Postfix 3.10 can)", shortVersion(c.Postfix))
	case !pq:
		smtp.State = "off"
	default:
		smtp.State, smtp.Group, smtp.Detail = "active", hybrid, "tls_eecdh_auto_curves = "+postfixGroupsPQ
	}
	out = append(out, smtp)

	imap := apitypes.TLSEndpoint{Name: "imap"}
	switch {
	case !mailOn:
		imap.State = "not_installed"
	case !c.TLSPQ():
		imap = tlsUnavailable("imap")
	case !pq:
		imap.State, imap.Group = "off", tlsGroupsClassical
	case refusal(settingTLSDovecotError) != "":
		imap.State, imap.Detail = "refused", refusal(settingTLSDovecotError)
	default:
		imap.State, imap.Group, imap.Detail = "active", hybrid, "ssl_curve_list"
	}
	out = append(out, imap)

	panel := apitypes.TLSEndpoint{Name: "panel", State: "active", Group: hybrid, Detail: "Go crypto/tls"}
	if !pq {
		panel.State, panel.Group = "off", "X25519"
	}
	out = append(out, panel)

	return append(out, s.sshEndpoint(ctx, c, pq))
}

// sshEndpoint is sshd's state, from what sshd -T offers.
func (s *Server) sshEndpoint(ctx context.Context, c tlsCaps, pq bool) apitypes.TLSEndpoint {
	e := apitypes.TLSEndpoint{Name: "ssh"}
	if c.OpenSSH == "" {
		e.State = "not_installed"
		return e
	}
	effective, err := s.sshdEffectiveKex(ctx)
	first := ""
	if i := slices.IndexFunc(effective, isSSHPQ); i >= 0 {
		first = effective[i]
	}
	written, _ := s.db.GetSetting(ctx, settingSSHDKex)
	_, _, why := sshKexPlan(c, effective, pq, written == "written")
	switch {
	case written != "written" && s.sshdReloadFailed(ctx):
		// The panel took its list back — the switch off, FIPS, a policy it
		// will not extend or one that offers a hybrid itself — and the
		// reload after that failed: sshd -T reads the file without it, but
		// the sshd that runs offers the panel's list until it is reloaded
		// (the next start tries again). Under a policy with a hybrid of its
		// own a hybrid is offered either way, but not that policy's list:
		// not "active" either. While the list is still recorded (the switch
		// off before its job ran) the reload that failed was the one that
		// should have taken it up: the cases below say so.
		v, _ := s.db.GetSetting(ctx, settingTLSSSHDError)
		e.State, e.Reason, e.Detail = "refused", "not_reloaded", "sshd was not reloaded after the panel took its key exchange list back, and offers that list until it is: "+v
	case c.FIPS:
		e.State, e.Reason, e.Detail = "unavailable", "fips", why
	case len(c.sshPQNames()) == 0:
		e.State, e.Reason, e.Version, e.Detail = "unavailable", "openssh", shortVersion(c.OpenSSH), why
	case err != nil:
		e.State, e.Detail = "refused", err.Error()
	case !pq:
		// The panel adds nothing; what the server offers by itself stays
		// (Debian and Ubuntu, EL 10 offer a hybrid): reason "own".
		e.State, e.Group = "off", first
		if first != "" {
			e.Reason, e.Detail = "own", "the server's own list offers "+first
		}
	case first != "" && written == "written" && s.sshdReloadFailed(ctx):
		// sshd -T reads the files: the panel's list is in them, but the
		// sshd that runs was not reloaded with it.
		v, _ := s.db.GetSetting(ctx, settingTLSSSHDError)
		e.State, e.Group, e.Detail = "refused", first, v
	case first != "":
		e.State, e.Group = "active", first
		if written == "written" {
			e.Detail = sshKexDropIn
		}
	case why != "":
		e.State, e.Reason, e.Detail = "unavailable", "policy", why
	default:
		// The panel's list is wanted and not in effect: sshd -t refused
		// it, or no start has applied it yet (reason "pending").
		e.State = "refused"
		e.Reason, e.Detail = "pending", "sshd offers no hybrid key exchange yet"
		if v, _ := s.db.GetSetting(ctx, settingTLSSSHDError); v != "" {
			e.Reason, e.Detail = "", v
		}
	}
	return e
}

// tlsProbeTarget is a TLS endpoint the doctor dials: an address, the name
// it sends (SNI) and the STARTTLS of SMTP or IMAP before the handshake.
type tlsProbeTarget struct {
	Addr, ServerName, StartTLS string
}

// probeDialError is a probe that reached nothing: no conclusion about TLS.
type probeDialError struct{ err error }

func (e *probeDialError) Error() string { return e.err.Error() }
func (e *probeDialError) Unwrap() error { return e.err }

// dialTLSProbe dials an endpoint with Go's TLS client — which sends the
// X25519MLKEM768 key share first, as browsers do, and P-384's beside it where
// they send X25519's — and says which group it negotiated. The certificate is not checked: the probe is about
// the key exchange, and a self-signed certificate on the mail server or a
// site's certificate on an address are both what a client meets.
func dialTLSProbe(ctx context.Context, ep tlsProbeTarget) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", ep.Addr)
	if err != nil {
		return "", &probeDialError{err}
	}
	defer func() { _ = conn.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	r := bufio.NewReader(conn)
	line := func(prefix string) error {
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return err
			}
			switch {
			case ep.StartTLS == "smtp" && len(l) >= 4 && l[3] == '-':
				continue // a line of a multi-line answer
			case strings.HasPrefix(l, prefix):
				return nil
			case ep.StartTLS == "imap" && strings.HasPrefix(l, "* "):
				continue
			}
			return fmt.Errorf("%s answered %q", ep.Addr, strings.TrimSpace(l))
		}
	}
	switch ep.StartTLS {
	case "smtp":
		if err := line("220"); err != nil {
			return "", err
		}
		fmt.Fprintf(conn, "EHLO monopanel.doctor\r\n")
		if err := line("250"); err != nil {
			return "", err
		}
		fmt.Fprintf(conn, "STARTTLS\r\n")
		if err := line("220"); err != nil {
			return "", err
		}
	case "imap":
		if err := line("* OK"); err != nil {
			return "", err
		}
		fmt.Fprintf(conn, "a STARTTLS\r\n")
		if err := line("a OK"); err != nil {
			return "", err
		}
	}
	// No CurvePreferences: Go's defaults are what is measured.
	tc := tls.Client(conn, &tls.Config{ServerName: ep.ServerName, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}) //nolint:gosec // the probe measures the key exchange, not the certificate
	if err := tc.HandshakeContext(ctx); err != nil {
		return "", err
	}
	group := tc.ConnectionState().CurveID.String()
	if ep.StartTLS == "smtp" {
		fmt.Fprintf(tc, "QUIT\r\n")
	}
	return group, nil
}

// tlsProbeResult is a measurement the doctor keeps for a while.
type tlsProbeResult struct {
	group string
	err   error
	at    time.Time
}

// tlsProbeTTL is how long the doctor shows a measurement again rather than
// make another: every probe of SMTP or IMAP is a few lines of the mail log,
// and the dashboard runs the doctor at each visit. mp ssl policy forgets
// them (jobTLSApply).
const tlsProbeTTL = 10 * time.Minute

// cachedTLSProbe is dialTLSProbe, measured at most every tlsProbeTTL per
// endpoint. A probe that reached nothing is not kept.
func (s *Server) cachedTLSProbe(ctx context.Context, ep tlsProbeTarget) (string, error) {
	s.tlsProbesMu.Lock()
	r, ok := s.tlsProbes[ep]
	s.tlsProbesMu.Unlock()
	if ok && time.Since(r.at) < tlsProbeTTL {
		return r.group, r.err
	}
	group, err := dialTLSProbe(ctx, ep)
	var de *probeDialError
	if errors.As(err, &de) || ctx.Err() != nil {
		return group, err
	}
	s.tlsProbesMu.Lock()
	if s.tlsProbes == nil {
		s.tlsProbes = map[tlsProbeTarget]tlsProbeResult{}
	}
	s.tlsProbes[ep] = tlsProbeResult{group: group, err: err, at: time.Now()}
	s.tlsProbesMu.Unlock()
	return group, err
}

// forgetTLSProbes drops the doctor's measurements: the groups changed.
func (s *Server) forgetTLSProbes() {
	s.tlsProbesMu.Lock()
	s.tlsProbes = nil
	s.tlsProbesMu.Unlock()
}

// dovecotTLSProbe checks that IMAPS still completes a handshake after a
// reload that changed dovecot's group list: a list its OpenSSL refuses
// shows only then. A port nobody answers on says nothing (nil); a failed
// handshake is tried three times over two seconds (the reload restarts the
// login processes).
func (s *Server) dovecotTLSProbe(ctx context.Context) error {
	var err error
	for i := range 3 {
		if i > 0 {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(time.Second):
			}
		}
		if _, err = dialTLSProbe(ctx, tlsProbeTarget{Addr: "127.0.0.1:993", ServerName: "localhost"}); err == nil {
			return nil
		}
		var de *probeDialError
		if errors.As(err, &de) {
			return nil
		}
	}
	return err
}

// nginxProbeTarget is what the doctor dials to measure nginx: an active
// site with a valid certificate (an address without a name is refused by
// the default servers, ssl_reject_handshake), else phpMyAdmin's port.
func (s *Server) nginxProbeTarget(ctx context.Context) (tlsProbeTarget, bool) {
	ips := s.hostIPs()
	if len(ips) == 0 {
		return tlsProbeTarget{}, false
	}
	if sites, err := s.db.ListSites(ctx, 0); err == nil {
		for _, site := range sites {
			if site.Status != store.SiteActive || site.SSL == "none" || site.SSL == "" {
				continue
			}
			if c := s.certForSite(ctx, site); c != nil && c.Status == store.CertValid && !store.CertExpiredAt(c.NotAfter, time.Now()) {
				ip := ips[0]
				if site.IP != "" {
					ip = site.IP
				}
				return tlsProbeTarget{Addr: net.JoinHostPort(ip, "443"), ServerName: site.Domain}, true
			}
		}
	}
	if st := s.pmaState(ctx); st.installed() {
		return tlsProbeTarget{Addr: net.JoinHostPort("127.0.0.1", fmt.Sprint(st.Port)), ServerName: s.pmaHost(ctx)}, true
	}
	return tlsProbeTarget{}, false
}

// tlsDoctorChecks are the doctor's lines of the policy: one per endpoint,
// measured with a handshake where one can be made, and the certificates
// below the minimum. A host that cannot do the hybrid is "ok" with the
// reason: nothing an administrator of the panel could fix.
func (s *Server) tlsDoctorChecks(ctx context.Context) []apitypes.Check {
	c := s.tlsCaps(ctx)
	pq := s.postQuantum(ctx)
	var out []apitypes.Check
	for _, e := range s.tlsEndpoints(ctx, c, pq) {
		name := "post-quantum " + e.Name
		switch e.State {
		case "not_installed":
			continue
		case "off":
			// What the server offers by itself stays said: sshd of Debian,
			// Ubuntu and EL 10 has a hybrid of its own with the switch off.
			d := "off (mp ssl policy --pq on)"
			if e.Detail != "" {
				d += "; " + e.Detail
			}
			out = append(out, check(name, "ok", d))
		case "unavailable":
			out = append(out, check(name, "ok", "unavailable: "+e.Detail))
		case "refused":
			d := e.Detail + "; mp ssl policy --pq on tries again"
			switch e.Reason {
			case "restart":
				d = e.Detail // it says what to do first
			case "reload":
				d = e.Detail + "; once it is fixed, mp ssl policy --pq on tries again"
			case "not_reloaded":
				// The switch as it is: the job reloads sshd again either way.
				d = e.Detail + "; the next start of the API or mp ssl policy --pq " + map[bool]string{true: "on", false: "off"}[pq] + " reloads it again"
			}
			out = append(out, check(name, "warn", d))
		case "active":
			out = append(out, s.measuredCheck(ctx, name, e))
		}
	}
	if certs, err := s.db.ListCertificates(ctx); err == nil {
		s.decorateCertKeys(ctx, certs)
		if n := certMinimumCounts(certs, time.Now()); n.below > 0 {
			var parts []string
			if n.waiting > 0 {
				p := fmt.Sprintf("%d renewed ahead of time by the panel, a few a day", n.waiting)
				if n.failed > 0 {
					// A name that does not point here yet, or an order that
					// failed: mp ssl list has each one's reason.
					p += fmt.Sprintf(" (%d not renewed on the last try, which waits a week: mp ssl list says why)", n.failed)
				}
				parts = append(parts, p)
			}
			if n.soon > 0 {
				// The ordinary renewal's, every 12 hours after a failure.
				p := fmt.Sprintf("%d renew within 30 days with %s", n.soon, acme.Minimum)
				if n.soonFailed > 0 {
					p += fmt.Sprintf(" (%d not renewed on the last try: mp ssl list says why)", n.soonFailed)
				}
				parts = append(parts, p)
			}
			if n.imported > 0 {
				parts = append(parts, fmt.Sprintf("%d imported: import one with a stronger key (mp ssl import)", n.imported))
			}
			if rest := n.rest(); rest > 0 {
				parts = append(parts, fmt.Sprintf("%d without auto-renew or with the early renewal off: mp ssl renew <name>", rest))
			}
			// Certificates that only wait for their turn — in the early
			// renewal or the ordinary one — need nothing from the
			// administrator: a server with dozens of them would otherwise
			// warn for days. A failed try, an imported certificate or one
			// the panel will not renew does.
			status := "ok"
			if n.failed > 0 || n.soonFailed > 0 || n.imported > 0 || n.rest() > 0 {
				status = "warn"
			}
			out = append(out, check("certificate minimum", status, fmt.Sprintf("%d below %s: %s", n.below, acme.Minimum, strings.Join(parts, "; "))))
		}
	}
	return out
}

// measuredCheck is the doctor's line of an active endpoint: the group a
// handshake negotiated, where one can be made.
func (s *Server) measuredCheck(ctx context.Context, name string, e apitypes.TLSEndpoint) apitypes.Check {
	var target tlsProbeTarget
	switch e.Name {
	case "nginx":
		t, ok := s.nginxProbeTarget(ctx)
		if !ok {
			return check(name, "ok", e.Group+" ("+e.Detail+"); not measured: no site is served over TLS yet")
		}
		target = t
	case "smtp":
		target = tlsProbeTarget{Addr: "127.0.0.1:587", ServerName: "localhost", StartTLS: "smtp"}
	case "imap":
		target = tlsProbeTarget{Addr: "127.0.0.1:993", ServerName: "localhost"}
	default:
		detail := e.Group
		if e.Detail != "" {
			detail += " (" + e.Detail + ")"
		}
		return check(name, "ok", detail)
	}
	group, err := s.tlsProbe(ctx, target)
	switch {
	case err != nil:
		return check(name, "ok", fmt.Sprintf("%s configured; not measured: %v", e.Group, err))
	case group != e.Group:
		return check(name, "warn", fmt.Sprintf("%s negotiated %s with a client that offers X25519MLKEM768", target.Addr, group))
	}
	return check(name, "ok", fmt.Sprintf("%s (measured on %s)", group, target.Addr))
}
