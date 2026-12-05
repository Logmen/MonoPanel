package api

import (
	"context"
	"fmt"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"

	"monopanel/internal/agent"
	"monopanel/internal/agent/confcheck"
	"monopanel/internal/osprofile"
	"monopanel/internal/render"
)

// Hybrid post-quantum key exchange by default. X25519MLKEM768 (TLS) and
// mlkem768x25519-sha256 / sntrup761x25519-sha512 (SSH) put a post-quantum KEM
// next to the classical X25519, so a recording of today's traffic cannot be
// decrypted by a quantum computer later, and the connection is never weaker
// than X25519 alone. The panel turns it on wherever the host's own libraries
// can do it, and leaves every other host as it is: OpenSSL before 3.5 has no
// ML-KEM (Ubuntu 22.04/24.04, Debian 12), and Postfix before 3.10 cannot name
// a hybrid group (it looks groups up by NID). The setting tls.post_quantum
// ("off") switches it off everywhere the panel set it.

const (
	settingTLSPQ = "tls.post_quantum"
	// settingSSHDKex is "written" while the panel's KexAlgorithms drop-in
	// holds a list (and not just its comment).
	settingSSHDKex = "tls.sshd_kex"
	// The last refusals: nginx -t, dovecot's handshake after a reload and
	// sshd -t that did not take the list. The doctor and GET /ssl/policy
	// show them; mp ssl policy --pq on tries again.
	settingTLSNginxError   = "tls.nginx_error"
	settingTLSDovecotError = "tls.dovecot_error"
	settingTLSSSHDError    = "tls.sshd_error"
	// settingTLSMailGroups are the group settings the mail services were
	// last applied with (mailGroupsSig).
	settingTLSMailGroups = "tls.mail_groups"
	// settingTLSNginxGroups is "written" while nginx's groups file holds a
	// list of the panel's: a host that can no longer take one (FIPS mode
	// turned on) gets the file's comment alone, or nginx would refuse it.
	settingTLSNginxGroups = "tls.nginx_groups"

	// tlsGroupsPQ is nginx's list: two tuples (OpenSSL 3.5's "/"). A server
	// takes the first tuple the client shares any group with and, inside
	// it, a group the client sent a key share for: a browser, Go and
	// OpenSSL 3.5 send X25519MLKEM768 and X25519 shares and get the hybrid
	// at once; a client that knows no ML-KEM and sends an X25519 share gets
	// X25519 from the second tuple with no HelloRetryRequest; only a client
	// that knows ML-KEM but sent no share for it pays one round trip to get
	// it (as with OpenSSL 3.5's own default list). X25519MLKEM768 has no
	// "?": on a host whose OpenSSL lacks it, nginx -t fails and the agent
	// puts the previous file back. The classical tuple is tlsGroupsClassical.
	tlsGroupsPQ = "X25519MLKEM768:?SecP256r1MLKEM768:?SecP384r1MLKEM1024/" + tlsGroupsClassical
	// tlsGroupsDovecotPQ is the same list with every hybrid optional:
	// dovecot finds out about a group its OpenSSL refuses only when a client
	// connects (doveconf -n cannot), and IMAP would be down.
	tlsGroupsDovecotPQ = "?X25519MLKEM768:?SecP256r1MLKEM768:?SecP384r1MLKEM1024/" + tlsGroupsClassical
	// tlsGroupsClassical is the classical part of the lists, and the list
	// with the switch off: X25519, P-256 and P-384 first (what every client
	// has), then P-521 and X448, which the library's and EL's crypto
	// policy's lists had, for the rare client that offers nothing else.
	// Those two are optional ("?"): a build without one still loads.
	tlsGroupsClassical = "X25519:prime256v1:secp384r1:?secp521r1:?X448"
	// Postfix (3.10 and later) takes upstream 3.11's own default for
	// OpenSSL 3.5: the hybrid first, then OpenSSL's built-in list. As an
	// SMTP client it then sends no large ML-KEM key share to arbitrary
	// servers (one that prefers it asks for it). Off: 3.10's defaults.
	postfixGroupsPQ        = "?X25519MLKEM768:DEFAULT"
	postfixGroupsClassical = "X25519 X448 prime256v1 secp384r1 secp521r1"
	postfixFFDHEClassical  = "ffdhe2048 ffdhe3072"

	// nginxGroupsName is the http-level file of the group list: every
	// server — sites, the default servers, phpMyAdmin, the webmail —
	// inherits it. nginx keeps the groups of the socket's default server
	// for every name on it (SNI picks the certificate, not the groups), so
	// one list for all is also the only one that holds.
	nginxGroupsName = "20-tls-groups.conf"
	// sshKexDropIn sorts before 40-redhat-crypto-policies.conf (EL 10) and
	// 50-redhat.conf (EL 9), which bring the crypto policy's list in: sshd
	// takes the first value of a keyword. The agent takes KexAlgorithms in
	// this file alone.
	sshKexDropIn = confcheck.SSHKexDropIn

	fipsEnabledFile     = "/proc/sys/crypto/fips_enabled"
	cryptoPolicySSHFile = "/etc/crypto-policies/back-ends/opensshserver.config"
)

// tlsCaps is what the host can do: the versions of its libraries and
// daemons (the package database: dpkg's Version or rpm's version-release),
// FIPS mode, and the key exchange EL's crypto policy gives sshd.
type tlsCaps struct {
	OpenSSL, OpenSSH, Postfix, Dovecot, Nginx string
	FIPS                                      bool
	// CPSSHKex is the KexAlgorithms of the crypto policy (EL), empty
	// elsewhere.
	CPSSHKex []string
	// OS is the distribution's name for messages, Upgrade the release of
	// it that brings OpenSSL 3.5.
	OS, Upgrade string
}

// pkgMajorMinor reads major.minor of a package version: an epoch (1:9.6p1)
// and the release after them are left out.
func pkgMajorMinor(v string) (major, minor int, ok bool) {
	m := postfixVersionRe.FindStringSubmatch(v)
	if m == nil {
		return 0, 0, false
	}
	major, _ = strconv.Atoi(m[1])
	minor, _ = strconv.Atoi(m[2])
	return major, minor, true
}

// versionAtLeast says whether a package version is at least major.minor; an
// unknown one is not.
func versionAtLeast(v string, major, minor int) bool {
	ma, mi, ok := pkgMajorMinor(v)
	return ok && (ma > major || ma == major && mi >= minor)
}

// shortVersion is a package version as people say it: 3.0.13 of
// 3.0.13-0ubuntu3.6, 9.6p1 of 1:9.6p1-3ubuntu13.14.
func shortVersion(v string) string {
	if _, rest, ok := strings.Cut(v, ":"); ok {
		v = rest
	}
	v, _, _ = strings.Cut(v, "-")
	return v
}

// TLSPQ says whether the host's TLS servers can offer X25519MLKEM768: its
// OpenSSL is 3.5 or later (every 4.x too), and the kernel is not in FIPS
// mode (X25519 is not an approved curve there).
func (c tlsCaps) TLSPQ() bool { return !c.FIPS && versionAtLeast(c.OpenSSL, 3, 5) }

// PostfixPQ says whether Postfix can: TLSPQ and Postfix 3.10 or later, which
// hands each group name to OpenSSL; up to 3.8 it looks names up by NID, and
// the hybrids have none ("ignoring unknown key exchange group").
func (c tlsCaps) PostfixPQ() bool { return c.TLSPQ() && versionAtLeast(c.Postfix, 3, 10) }

// sshPQNames are the hybrid key exchanges this OpenSSH knows, best first:
// ML-KEM from 9.9, sntrup761 from 8.5 (its plain name from 9.9 as well).
func (c tlsCaps) sshPQNames() []string {
	switch {
	case versionAtLeast(c.OpenSSH, 9, 9):
		return []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}
	case versionAtLeast(c.OpenSSH, 8, 5):
		return []string{"sntrup761x25519-sha512@openssh.com"}
	}
	return nil
}

// tlsWhyNot says why the host's TLS cannot do the hybrid, for people.
func (c tlsCaps) tlsWhyNot() string {
	switch {
	case c.FIPS:
		return "the kernel is in FIPS mode, where X25519 and its hybrids are not allowed"
	case c.OpenSSL == "":
		return "the version of OpenSSL is unknown"
	}
	why := fmt.Sprintf("OpenSSL %s in %s has no ML-KEM (OpenSSL 3.5 brings it)", shortVersion(c.OpenSSL), c.OS)
	if c.Upgrade != "" {
		why += "; it comes with " + c.Upgrade
	}
	return why
}

// opensslUpgrade names the release of a distribution that brings OpenSSL
// 3.5, for the hosts that have an older one.
func opensslUpgrade(rel osprofile.Release) string {
	switch strings.ToLower(rel.ID) {
	case "ubuntu":
		return "Ubuntu 26.04"
	case "debian":
		return "Debian 13"
	}
	if rel.Family() == osprofile.FamilyRHEL {
		return "EL 9.7 / 10"
	}
	return ""
}

// tlsCaps asks the package database (one query through the agent) and reads
// the two world-readable files of FIPS and the crypto policy itself.
func (s *Server) tlsCaps(ctx context.Context) tlsCaps {
	rel := s.profile.Release()
	c := tlsCaps{OS: rel.PrettyName, Upgrade: opensslUpgrade(rel)}
	if c.OS == "" {
		c.OS = rel.ID + " " + rel.VersionID
	}
	_, dovecotPkg := s.mailPkgs()
	libssl := []string{"openssl-libs"}
	if s.profile.Family() == osprofile.FamilyDebian {
		libssl = []string{"libssl3t64", "libssl3"}
	}
	q, err := s.agent.Pkg(ctx, "query", append(libssl, "openssh-server", "postfix", dovecotPkg, "nginx")...)
	if err == nil {
		for _, p := range libssl {
			if v := q.Installed[p]; v != "" {
				c.OpenSSL = v
				break
			}
		}
		c.OpenSSH, c.Postfix, c.Dovecot, c.Nginx = q.Installed["openssh-server"], q.Installed["postfix"], q.Installed[dovecotPkg], q.Installed["nginx"]
	}
	if b, err := os.ReadFile(s.fipsFile); err == nil && strings.TrimSpace(string(b)) == "1" {
		c.FIPS = true
	}
	if b, err := os.ReadFile(s.cryptoPolicySSH); err == nil {
		c.CPSSHKex = sshKexOf(string(b), "KexAlgorithms")
	}
	return c
}

// sshKexOf reads the comma list of a keyword (KexAlgorithms in a crypto
// policy's back-end, kexalgorithms in sshd -T).
func sshKexOf(text, keyword string) []string {
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && strings.EqualFold(f[0], keyword) {
			return strings.Split(f[1], ",")
		}
	}
	return nil
}

// postQuantum says whether the switch is on (absent is on).
func (s *Server) postQuantum(ctx context.Context) bool {
	v, _ := s.db.GetSetting(ctx, settingTLSPQ)
	return v != "off"
}

// setTLSError keeps or clears (err nil) the last refusal of an endpoint.
func (s *Server) setTLSError(ctx context.Context, key string, err error) {
	v := ""
	if err != nil {
		v = err.Error()
	}
	if cur, _ := s.db.GetSetting(ctx, key); cur != v {
		s.db.SetSetting(ctx, key, v) //nolint:errcheck // shown by the doctor; the next apply writes it again
	}
}

// nginxGroupsConf is the http-level group list for the host, or "" when the
// panel writes none: OpenSSL before 3.5 or FIPS (whatever the switch says —
// nginx -t refuses a hybrid there, and the classical groups are what the
// library does anyway).
func nginxGroupsConf(c tlsCaps, pq bool) string {
	if !c.TLSPQ() {
		return ""
	}
	if !pq {
		return "# Generated by MonoPanel (mp ssl policy --pq off): the classical key exchange groups for every TLS server of nginx.\n" +
			"ssl_ecdh_curve " + tlsGroupsClassical + ";\n"
	}
	return "# Generated by MonoPanel (mp ssl policy): the key exchange groups for every TLS server of nginx.\n" +
		"# The hybrid post-quantum X25519MLKEM768 first; a client that knows no ML-KEM gets X25519 or\n" +
		"# an ECDHE curve from the second tuple, without a HelloRetryRequest.\n" +
		"ssl_ecdh_curve " + tlsGroupsPQ + ";\n"
}

// applyNginxGroups writes the group list where the host can take one and
// reloads nginx after nginx -t; a list nginx refuses is put back by the
// agent and kept as the endpoint's error. A host that can no longer take
// the list the panel wrote — FIPS mode turned on, where X25519 is refused,
// and with it nginx -t, a reload and the next boot — gets the file's
// comment alone, the same way. Nothing to write, nothing done: no nginx, or
// a host that never had the panel's list.
func (s *Server) applyNginxGroups(ctx context.Context, c tlsCaps, pq bool, logf func(string, ...any)) error {
	if c.Nginx == "" {
		return nil
	}
	written, _ := s.db.GetSetting(ctx, settingTLSNginxGroups)
	content := nginxGroupsConf(c, pq)
	if content == "" {
		if written != "written" {
			return nil
		}
		content = "# Generated by MonoPanel (mp ssl policy): no key exchange groups of the panel's; nginx uses the library's.\n"
	}
	web := s.profile.Web()
	res, err := s.agent.ApplyConfigSet(ctx, &agent.ApplyConfigSetRequest{
		Files:    []agent.FileSpec{{Path: path.Join(web.NginxConfDir, "monopanel", "http.d", nginxGroupsName), Content: content, Mode: 0o644}},
		Validate: [][]string{web.NginxCheckArgv}, Reload: []string{web.NginxService},
		// nginx -t makes the pid file with the agent's label while nginx
		// is down (refreshDefaultServers says more).
		Restore: []string{"/run/nginx.pid"}, Origin: "tls:groups",
	})
	s.setTLSError(ctx, settingTLSNginxError, err)
	if err != nil {
		return fmt.Errorf("nginx did not take the key exchange groups: %w", err)
	}
	listed := strings.Contains(content, "ssl_ecdh_curve ")
	if state := map[bool]string{true: "written"}[listed]; state != written {
		if err := s.db.SetSetting(ctx, settingTLSNginxGroups, state); err != nil {
			return err
		}
	}
	switch {
	case len(res.Written) == 0:
	case listed:
		logf("nginx: key exchange groups %s", strings.TrimSuffix(strings.TrimPrefix(content[strings.LastIndex(content, "ssl_ecdh_curve"):], "ssl_ecdh_curve "), ";\n"))
	default:
		logf("nginx: the panel's key exchange groups are taken back (%s); nginx uses the library's", c.tlsWhyNot())
	}
	return nil
}

// mailTLSGroups are the group settings of the mail services for the host:
// Postfix's (nil: main.cf names none, as before) and dovecot's
// ssl_curve_list ("": none). A list dovecot refused once is not written
// again until mp ssl policy clears the refusal.
func mailTLSGroups(c tlsCaps, pq bool, dovecotRefused bool) (*render.PostfixGroups, string) {
	var pf *render.PostfixGroups
	if c.PostfixPQ() {
		pf = &render.PostfixGroups{EECDH: postfixGroupsPQ}
		if !pq {
			pf = &render.PostfixGroups{EECDH: postfixGroupsClassical, FFDHE: postfixFFDHEClassical}
		}
	}
	dove := ""
	if c.TLSPQ() && !dovecotRefused {
		dove = tlsGroupsDovecotPQ
		if !pq {
			dove = tlsGroupsClassical
		}
	}
	return pf, dove
}

// isSSHPQ says whether an SSH key exchange is a post-quantum hybrid.
func isSSHPQ(name string) bool {
	return strings.HasPrefix(name, "mlkem") || strings.HasPrefix(name, "sntrup")
}

// sshKexPlan is what the panel's drop-in holds: a list that puts the
// hybrids this OpenSSH knows before every algorithm of the crypto policy,
// only where sshd's list is the crypto policy's and has no hybrid — EL 9,
// whose DEFAULT policy leaves them out. An SSH client takes the first
// algorithm of its own list the server offers, so a server that offers a
// hybrid anywhere in its list (OpenSSH 8.9 has sntrup761x25519 sixth) gives
// it to every client that prefers it: no file there.
//
// The panel adds to the system's own list and to nothing else. A list sshd
// -T reports that is not the crypto policy's — an administrator's
// KexAlgorithms in a drop-in or in sshd_config; on Debian and Ubuntu, whose
// OpenSSH offers a hybrid by default, any list without one — is somebody's
// choice: a file of the panel's that sorts before it would take away what
// it allows (a legacy client locked out) and bring back what it removed.
// Such a host is left as it is, and the reason said. While the panel's list
// is written, sshd -T shows it, and the base is the crypto policy's list
// (followed when an administrator changes the policy); a list in effect
// that does not start with a hybrid then means that a drop-in sorting
// before the panel's sets KexAlgorithms, and the panel's file, which sshd
// ignores, is taken back.
//
// write says whether the file is written: content is the list, or the
// comment alone that takes back a list written before ("written"). why says
// why no list is written where one is wanted.
func sshKexPlan(c tlsCaps, effective []string, pq, written bool) (content string, write bool, why string) {
	const head = "# Generated by MonoPanel (mp ssl policy): post-quantum key exchange first, then the crypto policy's list.\n"
	const none = "# Generated by MonoPanel (mp ssl policy): no key exchange list of the panel's; sshd uses the server's own.\n"
	pqNames := c.sshPQNames()
	switch {
	case c.FIPS:
		why = "the kernel is in FIPS mode, where the X25519 hybrids are not allowed"
	case len(pqNames) == 0:
		why = fmt.Sprintf("OpenSSH %s knows no hybrid key exchange (8.5 brings sntrup761x25519, 9.9 mlkem768x25519)", shortVersion(c.OpenSSH))
	case !pq:
	case len(effective) == 0:
		why = "sshd -T named no key exchange"
	case written && !isSSHPQ(effective[0]):
		why = "an administrator's KexAlgorithms in a drop-in that sorts before " + path.Base(sshKexDropIn) + " is in effect and offers no hybrid: the panel leaves it as it is"
	case !written && slices.ContainsFunc(effective, isSSHPQ):
		// The server offers one by itself: nothing to add.
	case len(c.CPSSHKex) == 0:
		why = "the server's KexAlgorithms is an administrator's and offers no hybrid (this OpenSSH offers one by default): the panel leaves it as it is"
	case !written && !slices.Equal(effective, c.CPSSHKex):
		why = "an administrator's KexAlgorithms is in effect, not the crypto policy's, and offers no hybrid: the panel leaves it as it is"
	case slices.ContainsFunc(c.CPSSHKex, isSSHPQ):
		// The crypto policy offers one by itself: nothing to add.
	default:
		for _, n := range c.CPSSHKex {
			if !confcheck.SSHKexAllowed(n) {
				// Writing the list without it would lock out the clients
				// that need it; writing it would have the panel's file
				// allow SHA-1 or a 1024-bit group (the agent refuses that).
				return noneIf(written, none), written, fmt.Sprintf("the server allows %s, which the panel does not write into a list of its own (LEGACY crypto policy?)", n)
			}
		}
		if !slices.Contains(c.CPSSHKex, "curve25519-sha256") && !slices.Contains(c.CPSSHKex, "ecdh-sha2-nistp256") {
			return noneIf(written, none), written, "the crypto policy's list has neither curve25519-sha256 nor ecdh-sha2-nistp256"
		}
		list := slices.Clone(pqNames)
		for _, n := range c.CPSSHKex {
			if !slices.Contains(list, n) {
				list = append(list, n)
			}
		}
		return head + "KexAlgorithms " + strings.Join(list, ",") + "\n", true, ""
	}
	return noneIf(written, none), written, why
}

func noneIf(written bool, none string) string {
	if written {
		return none
	}
	return ""
}

// sshdEffectiveKex is the key exchange sshd -T reports.
func (s *Server) sshdEffectiveKex(ctx context.Context) ([]string, error) {
	res, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "sshd", Args: []string{"-T"}, TimeoutSeconds: 20})
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("sshd -T: %s", strings.TrimSpace(res.Output))
	}
	return sshKexOf(res.Output, "kexalgorithms"), nil
}

// applySSHKex writes the panel's KexAlgorithms drop-in where it is wanted
// (sshKexPlan), checked by sshd -t and taken up by a reload — sessions that
// are open stay.
func (s *Server) applySSHKex(ctx context.Context, c tlsCaps, pq bool, logf func(string, ...any)) error {
	if c.OpenSSH == "" {
		return nil
	}
	effective, err := s.sshdEffectiveKex(ctx)
	if err != nil {
		return err
	}
	written := false
	if v, _ := s.db.GetSetting(ctx, settingSSHDKex); v == "written" {
		written = true
	}
	content, write, why := sshKexPlan(c, effective, pq, written)
	if why != "" && pq {
		logf("sshd: no post-quantum key exchange from the panel: %s", why)
	}
	if !write {
		return nil
	}
	res, err := s.agent.ApplyConfigSet(ctx, &agent.ApplyConfigSetRequest{
		Files:    []agent.FileSpec{{Path: sshKexDropIn, Content: content, Mode: 0o644}},
		Validate: [][]string{{"/usr/sbin/sshd", "-t"}},
		Reload:   []string{s.profile.SSHService()},
		Origin:   "tls:ssh",
	})
	s.setTLSError(ctx, settingTLSSSHDError, err)
	if err != nil {
		return fmt.Errorf("sshd did not take the key exchange list: %w", err)
	}
	listed := strings.Contains(content, "KexAlgorithms ")
	state := ""
	switch {
	case listed:
		state = "written"
		if len(res.Written) > 0 {
			logf("sshd: %s", strings.TrimSpace(content[strings.Index(content, "KexAlgorithms "):]))
		}
	case len(res.Written) > 0:
		logf("sshd: the panel's key exchange list is taken back; the server's own applies")
	}
	if err := s.db.SetSetting(ctx, settingSSHDKex, state); err != nil {
		return err
	}
	return nil
}

// refreshTLSPolicy brings the key exchange of the host's servers to the
// policy at every start of the API: a panel upgrade, an OS upgrade (OpenSSL
// 3.0 → 3.5) or a changed crypto policy reaches them that way. Unchanged
// files reload nothing; nothing at all is written on a host that cannot do
// the hybrid and never had the panel's lists.
func (s *Server) refreshTLSPolicy(ctx context.Context) {
	logf := func(format string, args ...any) { s.log.Info(fmt.Sprintf(format, args...)) }
	c := s.tlsCaps(ctx)
	pq := s.postQuantum(ctx)
	s.tlsPQ.Store(pq)
	if err := s.applyNginxGroups(ctx, c, pq, logf); err != nil {
		s.log.Warn("tls policy", "err", err)
	}
	if err := s.applySSHKex(ctx, c, pq, logf); err != nil {
		s.log.Warn("tls policy", "err", err)
	}
	// The mail services once their groups change, or their self-signed
	// certificate is below the minimum (made again by the apply: the P-256
	// one of every panel up to 0.9.15, also where the groups stay).
	if s.mailGroupsStale(ctx, c, pq) || s.mailSelfSignedWeak(ctx, s.loadMailConfig(ctx)) {
		if err := s.applyMailConfig(ctx, logf, false); err != nil {
			s.log.Warn("tls policy: mail", "err", err)
		}
	}
}

// mailGroupsSig names the group settings of the mail services, as
// settingTLSMailGroups keeps the last ones applied: "" for none.
func mailGroupsSig(pf *render.PostfixGroups, dove string) string {
	if pf == nil && dove == "" {
		return ""
	}
	sig := "dovecot=" + dove
	if pf != nil {
		sig = "postfix=" + pf.EECDH + "|" + pf.FFDHE + ";" + sig
	}
	return sig
}

// mailGroupsStale says whether the mail services were last applied with
// other group settings than the policy gives them now: the start-up refresh
// applies the mail configuration only then (it rewrites the maps and
// postmaps them). A host that never had any and gets none — every host
// before OpenSSL 3.5 — is not touched.
func (s *Server) mailGroupsStale(ctx context.Context, c tlsCaps, pq bool) bool {
	if !s.loadMailConfig(ctx).Installed {
		return false
	}
	refused, _ := s.db.GetSetting(ctx, settingTLSDovecotError)
	last, _ := s.db.GetSetting(ctx, settingTLSMailGroups)
	return mailGroupsSig(mailTLSGroups(c, pq, refused != "")) != last
}
