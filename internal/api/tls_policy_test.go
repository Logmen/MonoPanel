package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/agent/confcheck"
	"monopanel/internal/apitypes"
	"monopanel/internal/render"
	"monopanel/internal/store"
)

// The versions come as the package databases print them: dpkg's with an
// epoch and the distribution's revision, rpm's version-release. OpenSSL
// 3.5 (every 4.x too) has ML-KEM; nothing that does not parse counts.
func TestTLSCapsVersions(t *testing.T) {
	for _, tc := range []struct {
		v     string
		at35  bool
		short string
	}{
		{"3.0.13-0ubuntu3.6", false, "3.0.13"},
		{"3.0.2-0ubuntu1.20", false, "3.0.2"},
		{"3.4.9-1", false, "3.4.9"},
		{"3.5.5-2.el9_8", true, "3.5.5"},
		{"3.5.1-3.0.1.el10_0", true, "3.5.1"},
		{"1:3.5.4-1~deb13u1", true, "3.5.4"},
		{"4.0.0-1", true, "4.0.0"},
		{"3.10.0", true, "3.10.0"},
		{"", false, ""},
		{"garbage", false, "garbage"},
	} {
		if got := versionAtLeast(tc.v, 3, 5); got != tc.at35 {
			t.Errorf("versionAtLeast(%q, 3.5) = %v, want %v", tc.v, got, tc.at35)
		}
		if got := shortVersion(tc.v); got != tc.short {
			t.Errorf("shortVersion(%q) = %q, want %q", tc.v, got, tc.short)
		}
	}
	if !(tlsCaps{OpenSSL: "3.5.5-2.el9_8"}).TLSPQ() || (tlsCaps{OpenSSL: "3.5.5-2.el9_8", FIPS: true}).TLSPQ() || (tlsCaps{OpenSSL: "3.0.13-0ubuntu3.6"}).TLSPQ() {
		t.Error("TLSPQ: OpenSSL 3.5 and later, never in FIPS mode")
	}
	for _, tc := range []struct {
		openssl, postfix string
		want             bool
	}{
		{"3.5.5", "3.8.5-2", false}, // up to 3.8 a group is looked up by NID
		{"3.5.5", "3.10.6-1", true},
		{"3.5.5", "3.11.0-1", true},
		{"3.0.13", "3.10.6-1", false},
		{"3.5.5", "", false},
	} {
		if got := (tlsCaps{OpenSSL: tc.openssl, Postfix: tc.postfix}).PostfixPQ(); got != tc.want {
			t.Errorf("PostfixPQ(OpenSSL %s, Postfix %s) = %v", tc.openssl, tc.postfix, got)
		}
	}
	for _, tc := range []struct {
		openssh string
		first   string
	}{
		{"1:10.2p1-2ubuntu3", "mlkem768x25519-sha256"},
		{"9.9p1-7.el9", "mlkem768x25519-sha256"},
		{"1:9.6p1-3ubuntu13.14", "sntrup761x25519-sha512@openssh.com"},
		{"1:8.9p1-3ubuntu0.13", "sntrup761x25519-sha512@openssh.com"},
		{"1:8.4p1-5+deb11u3", ""},
		{"", ""},
	} {
		names := (tlsCaps{OpenSSH: tc.openssh}).sshPQNames()
		if first := strings.Join(names[:min(1, len(names))], ""); first != tc.first {
			t.Errorf("OpenSSH %s: hybrids %v, want %q first", tc.openssh, names, tc.first)
		}
	}
}

// nginx's list per host: none where OpenSSL has no ML-KEM (nginx -t would
// refuse the hybrid; toolkit's Ubuntu 24.04 gets no file at all), the
// hybrid first and in a tuple of its own where it has — a client that
// knows no ML-KEM and sends an X25519 key share finds X25519 at the head of
// the second tuple and gets it without a HelloRetryRequest — and the
// classical groups with the switch off.
func TestNginxGroupsPerHost(t *testing.T) {
	caps := tlsCaps{OpenSSL: "3.5.5-2.el9_8"}
	file := path.Join("/etc/nginx", "monopanel", "http.d", nginxGroupsName)
	groupsOf := func(conf string) string {
		for _, l := range strings.Split(conf, "\n") {
			if v, ok := strings.CutPrefix(l, "ssl_ecdh_curve "); ok {
				return strings.TrimSuffix(v, ";")
			}
		}
		return ""
	}
	on := nginxGroupsConf(caps, true)
	tuples := strings.Split(groupsOf(on), "/")
	if len(tuples) != 2 || !strings.HasPrefix(tuples[0], "X25519MLKEM768:") || strings.HasPrefix(tuples[0], "?") || strings.Split(tuples[1], ":")[0] != "X25519" {
		t.Fatalf("PQ on: %q", on)
	}
	for _, g := range strings.Split(tuples[0], ":") {
		if !strings.Contains(g, "MLKEM") {
			t.Errorf("a classical group %q in the hybrids' tuple: a client that sends its share wins it over the hybrid", g)
		}
	}
	if strings.Count(on, "ssl_ecdh_curve") != 1 {
		t.Errorf("one directive: %q", on)
	}
	// The classical tuple keeps what the library's list had beyond the
	// three every client has: P-521 and X448, optional, last.
	if tuples[1] != "X25519:prime256v1:secp384r1:?secp521r1:?X448" {
		t.Errorf("the classical tuple: %q", tuples[1])
	}
	off := nginxGroupsConf(caps, false)
	if groupsOf(off) != "X25519:prime256v1:secp384r1:?secp521r1:?X448" || strings.Contains(off, "MLKEM") {
		t.Errorf("PQ off: %q", off)
	}
	if d := strings.Split(tlsGroupsDovecotPQ, "/"); len(d) != 2 || d[1] != tuples[1] {
		t.Errorf("dovecot's classical tuple differs from nginx's: %q", tlsGroupsDovecotPQ)
	}
	for _, conf := range []string{on, off} {
		if err := confcheck.Check(file, []byte(conf)); err != nil {
			t.Errorf("the agent refuses %q: %v", conf, err)
		}
	}
	for _, c := range []tlsCaps{{OpenSSL: "3.0.13-0ubuntu3.6"}, {OpenSSL: ""}, {OpenSSL: "3.5.5-2.el9_8", FIPS: true}} {
		for _, pq := range []bool{true, false} {
			if got := nginxGroupsConf(c, pq); got != "" {
				t.Errorf("%+v pq=%v: %q, want no file", c, pq, got)
			}
		}
	}
}

// Postfix and dovecot: Postfix 3.10's group settings only where it can
// name a hybrid (main.cf unchanged on 3.8 and on OpenSSL 3.0); dovecot's
// list with every hybrid optional, and none after a refusal.
func TestMailGroupsPerHost(t *testing.T) {
	type want struct {
		eecdh, ffdhe string
		pf           bool
		dove         string
	}
	for _, tc := range []struct {
		name    string
		caps    tlsCaps
		pq      bool
		refused bool
		want    want
	}{
		{"ubuntu 24.04", tlsCaps{OpenSSL: "3.0.13-0ubuntu3.6", Postfix: "3.8.6-1build2"}, true, false, want{}},
		{"el9 postfix 3.5", tlsCaps{OpenSSL: "3.5.5-2.el9_8", Postfix: "3.5.25-1.el9"}, true, false, want{dove: tlsGroupsDovecotPQ}},
		{"el10 postfix 3.8", tlsCaps{OpenSSL: "3.5.1-3.el10", Postfix: "3.8.5-8.el10"}, true, false, want{dove: tlsGroupsDovecotPQ}},
		{"ubuntu 26.04", tlsCaps{OpenSSL: "3.5.3-1ubuntu2", Postfix: "3.10.6-1"}, true, false, want{pf: true, eecdh: "?X25519MLKEM768:DEFAULT", dove: tlsGroupsDovecotPQ}},
		{"ubuntu 26.04 off", tlsCaps{OpenSSL: "3.5.3-1ubuntu2", Postfix: "3.10.6-1"}, false, false, want{pf: true, eecdh: postfixGroupsClassical, ffdhe: postfixFFDHEClassical, dove: tlsGroupsClassical}},
		{"dovecot refused", tlsCaps{OpenSSL: "3.5.3-1ubuntu2", Postfix: "3.10.6-1"}, true, true, want{pf: true, eecdh: "?X25519MLKEM768:DEFAULT"}},
		{"fips", tlsCaps{OpenSSL: "3.5.5-2.el9_8", Postfix: "3.10.6-1", FIPS: true}, true, false, want{}},
	} {
		pf, dove := mailTLSGroups(tc.caps, tc.pq, tc.refused)
		if (pf != nil) != tc.want.pf || pf != nil && (pf.EECDH != tc.want.eecdh || pf.FFDHE != tc.want.ffdhe) || dove != tc.want.dove {
			t.Errorf("%s: postfix %+v, dovecot %q", tc.name, pf, dove)
		}
	}
	if !strings.HasPrefix(tlsGroupsDovecotPQ, "?X25519MLKEM768:?") || strings.Contains(strings.Split(tlsGroupsDovecotPQ, "/")[0], ":X") {
		t.Errorf("dovecot's hybrids are all optional: %q", tlsGroupsDovecotPQ)
	}
}

// The templates write the groups where the panel sets them, and nothing at
// all — main.cf and dovecot.conf as before — where it does not.
func TestMailTemplatesGroups(t *testing.T) {
	r := render.New("")
	base := render.Postfix{Hostname: "mail.example.com", MapsDir: "/etc/postfix/monopanel", MailBase: "/var/vmail", TLS: true, CertPath: "/c.pem", KeyPath: "/k.pem", CompatLevel: "3.6", MapType: "hash", CacheType: "btree", CA: "smtp_tls_CApath = /etc/ssl/certs", TLSProtocols: ">=TLSv1.2"}
	plain, err := r.Render("mail/main.cf.tmpl", base)
	if err != nil {
		t.Fatal(err)
	}
	withGroups := base
	withGroups.TLSGroups = &render.PostfixGroups{EECDH: postfixGroupsPQ}
	pq, err := r.Render("mail/main.cf.tmpl", withGroups)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plain, "tls_eecdh_auto_curves") || !strings.Contains(pq, "\ntls_eecdh_auto_curves = ?X25519MLKEM768:DEFAULT\ntls_ffdhe_auto_groups = \n") {
		t.Fatalf("main.cf:\n%s", pq)
	}
	for _, tmpl := range []string{"mail/dovecot.conf.tmpl", "mail/dovecot24.conf.tmpl"} {
		d := render.Dovecot{Hostname: "mail.example.com", MailBase: "/var/vmail", UsersFile: "/etc/dovecot/users", VmailUser: "vmail", VmailUID: 5000, VmailGID: 5000, TLS: true, CertPath: "/c.pem", KeyPath: "/k.pem", Postmaster: "postmaster@mail.example.com"}
		none, err := r.Render(tmpl, d)
		if err != nil {
			t.Fatal(err)
		}
		d.CurveList = tlsGroupsDovecotPQ
		with, err := r.Render(tmpl, d)
		if err != nil {
			t.Fatal(err)
		}
		d.TLS = false
		noTLS, _ := r.Render(tmpl, d)
		if strings.Contains(none, "ssl_curve_list") || strings.Contains(noTLS, "ssl_curve_list") || !strings.Contains(with, "\nssl_curve_list = "+tlsGroupsDovecotPQ+"\n") {
			t.Errorf("%s:\n%s", tmpl, with)
		}
	}
}

const el9Kex = "curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group14-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512"

// sshd: a list only where sshd's list is the crypto policy's and has no
// hybrid (EL 9), the hybrids this OpenSSH knows first and every algorithm
// of the policy after them; nothing on Ubuntu, Debian and EL 10, nothing in
// FIPS mode or before OpenSSH 8.5, and a list the panel wrote is taken back
// (its comment alone) when the switch goes off or the policy gets a hybrid
// of its own. An administrator's own KexAlgorithms is never overridden: one
// that sorts between the panel's file and EL's 50-redhat.conf (allowing a
// legacy algorithm, or leaving some out) keeps the panel's file away, and
// one that sorts before it has the panel's file taken back. Every file
// passes the agent's check.
func TestSSHKexPlan(t *testing.T) {
	el9 := tlsCaps{OpenSSH: "9.9p1-7.el9", CPSSHKex: strings.Split(el9Kex, ",")}
	el9Effective := strings.Split(el9Kex, ",")
	ours := strings.Split("mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,"+el9Kex, ",")
	u2204 := strings.Split("curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,sntrup761x25519-sha512@openssh.com,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha256", ",")
	legacyCP := append(slices.Clone(el9Effective), "diffie-hellman-group14-sha1")
	narrowCP := []string{"ecdh-sha2-nistp384", "diffie-hellman-group16-sha512"}
	fipsCP := []string{"ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "diffie-hellman-group-exchange-sha256", "diffie-hellman-group14-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512"}
	for _, tc := range []struct {
		name      string
		caps      tlsCaps
		effective []string
		pq        bool
		written   bool
		write     bool
		list      string // the KexAlgorithms value written, "" for the comment alone
		why       string
	}{
		{name: "el9", caps: el9, effective: el9Effective, pq: true, write: true, list: strings.Join(ours, ",")},
		{name: "el9 again", caps: el9, effective: ours, pq: true, written: true, write: true, list: strings.Join(ours, ",")},
		{name: "el9 off", caps: el9, effective: ours, pq: false, written: true, write: true},
		{name: "el9 off, never written", caps: el9, effective: el9Effective, pq: false},
		{name: "el9 policy with a hybrid", caps: tlsCaps{OpenSSH: "9.9p1-7.el9", CPSSHKex: append([]string{"mlkem768x25519-sha256"}, el9Effective...)}, effective: ours, pq: true, written: true, write: true},
		{name: "el9 policy changed while written", caps: tlsCaps{OpenSSH: "9.9p1-7.el9", CPSSHKex: []string{"curve25519-sha256", "ecdh-sha2-nistp384"}}, effective: ours, pq: true, written: true, write: true, list: "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp384"},
		{name: "el9 OpenSSH 9.9 after a list of 9.8's", caps: el9, effective: append([]string{"sntrup761x25519-sha512@openssh.com"}, el9Effective...), pq: true, written: true, write: true, list: strings.Join(ours, ",")},
		{name: "el10", caps: tlsCaps{OpenSSH: "9.9p1-12.el10", CPSSHKex: append([]string{"mlkem768x25519-sha256", "sntrup761x25519-sha512"}, el9Effective...)}, effective: append([]string{"mlkem768x25519-sha256", "sntrup761x25519-sha512"}, el9Effective...), pq: true},
		{name: "ubuntu 26.04", caps: tlsCaps{OpenSSH: "1:10.2p1-2ubuntu3"}, effective: append([]string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}, el9Effective...), pq: true},
		{name: "ubuntu 24.04", caps: tlsCaps{OpenSSH: "1:9.6p1-3ubuntu13.14"}, effective: append([]string{"sntrup761x25519-sha512@openssh.com"}, el9Effective...), pq: true},
		{name: "ubuntu 22.04 offers sntrup sixth", caps: tlsCaps{OpenSSH: "1:8.9p1-3ubuntu0.13"}, effective: u2204, pq: true},
		{name: "debian 11", caps: tlsCaps{OpenSSH: "1:8.4p1-5+deb11u3"}, effective: el9Effective, pq: true, why: "knows no hybrid"},
		{name: "fips", caps: tlsCaps{OpenSSH: "9.9p1-7.el9", FIPS: true, CPSSHKex: el9Effective}, effective: el9Effective, pq: true, why: "FIPS"},
		{name: "fips after a list", caps: tlsCaps{OpenSSH: "9.9p1-7.el9", FIPS: true, CPSSHKex: el9Effective}, effective: ours, pq: true, written: true, write: true, why: "FIPS"},
		{name: "legacy policy", caps: tlsCaps{OpenSSH: "9.9p1-7.el9", CPSSHKex: legacyCP}, effective: legacyCP, pq: true, why: "diffie-hellman-group14-sha1"},
		{name: "legacy policy after a list", caps: tlsCaps{OpenSSH: "9.9p1-7.el9", CPSSHKex: legacyCP}, effective: ours, pq: true, written: true, write: true, why: "diffie-hellman-group14-sha1"},
		// Every hybrid is built on X25519: a policy that leaves it out
		// gets none, and a list written before is taken back.
		{name: "a policy without X25519", caps: tlsCaps{OpenSSH: "9.9p1-7.el9", CPSSHKex: narrowCP}, effective: narrowCP, pq: true, why: "the crypto policy allows no X25519"},
		{name: "a policy without X25519 after a list", caps: tlsCaps{OpenSSH: "9.9p1-7.el9", CPSSHKex: narrowCP}, effective: append(slices.Clone(ours[:3]), narrowCP...), pq: true, written: true, write: true, why: "the crypto policy allows no X25519"},
		// The crypto policy FIPS without the kernel's mode (a container).
		{name: "fips policy", caps: tlsCaps{OpenSSH: "9.9p1-7.el9", FIPS: true, FIPSPolicy: "FIPS:OSPP", CPSSHKex: fipsCP}, effective: fipsCP, pq: true, why: "the crypto policy is FIPS:OSPP, where the X25519 hybrids are not allowed"},
		{name: "fips policy after a list", caps: tlsCaps{OpenSSH: "9.9p1-7.el9", FIPS: true, FIPSPolicy: "FIPS", CPSSHKex: fipsCP}, effective: append(slices.Clone(ours[:3]), fipsCP...), pq: true, written: true, write: true, why: "the crypto policy is FIPS"},
		// The panel's own list in effect that the setting does not know —
		// its file stayed when the reload after it failed: the panel's all
		// the same, kept with the switch on, taken back with it off.
		{name: "el9 the panel's list unrecorded", caps: el9, effective: ours, pq: true, write: true, list: strings.Join(ours, ",")},
		{name: "el9 off, the panel's list unrecorded", caps: el9, effective: ours, pq: false, write: true},
		{name: "el9 fips, the panel's list unrecorded", caps: tlsCaps{OpenSSH: "9.9p1-7.el9", FIPS: true, CPSSHKex: el9Effective}, effective: ours, pq: true, write: true, why: "FIPS"},
		// A list like it that is not the policy's with the hybrids first
		// is an administrator's.
		{name: "el9 an administrator's list with hybrids", caps: el9, effective: append(slices.Clone(ours[:1]), el9Effective...), pq: false},
		{name: "sshd -T empty", caps: tlsCaps{OpenSSH: "1:8.9p1-3ubuntu0.13"}, effective: nil, pq: true, why: "named no key exchange"},
		// 40-legacy.conf of an administrator's sorts before 50-redhat.conf
		// and allows a SHA-1 group for an old SFTP client: the panel's file
		// would sort before it and lock that client out.
		{name: "el9 administrator allows more", caps: el9, effective: append(slices.Clone(el9Effective), "diffie-hellman-group14-sha1"), pq: true, why: "not the crypto policy's"},
		// ...or narrows it: the panel's file would bring the rest back.
		{name: "el9 administrator allows less", caps: el9, effective: []string{"curve25519-sha256"}, pq: true, why: "not the crypto policy's"},
		// A drop-in that sorts before the panel's took over after it was
		// written: sshd ignores the panel's file, which is taken back.
		{name: "el9 an earlier drop-in after a list", caps: el9, effective: []string{"curve25519-sha256", "ecdh-sha2-nistp256"}, pq: true, written: true, write: true, why: "sorts before 30-monopanel-kex.conf"},
		// Ubuntu 22.04 behind a hardened list of an administrator's that
		// has no hybrid: it stays as the administrator wrote it.
		{name: "22.04 hardened", caps: tlsCaps{OpenSSH: "1:8.9p1-3ubuntu0.13"}, effective: []string{"curve25519-sha256", "ecdh-sha2-nistp256"}, pq: true, why: "this OpenSSH offers one by default"},
		{name: "22.04 hardened, a list of an earlier build", caps: tlsCaps{OpenSSH: "1:8.9p1-3ubuntu0.13"}, effective: []string{"sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "ecdh-sha2-nistp256"}, pq: true, written: true, write: true, why: "this OpenSSH offers one by default"},
	} {
		content, write, why := sshKexPlan(tc.caps, tc.effective, tc.pq, tc.written)
		if write != tc.write || (tc.why == "") != (why == "") || !strings.Contains(why, tc.why) {
			t.Errorf("%s: write %v, why %q (want write %v, why %q)\n%s", tc.name, write, why, tc.write, tc.why, content)
			continue
		}
		if !write {
			if content != "" {
				t.Errorf("%s: content without a write: %q", tc.name, content)
			}
			continue
		}
		list := sshKexOf(content, "KexAlgorithms")
		if strings.Join(list, ",") != tc.list {
			t.Errorf("%s: list %v, want %s", tc.name, list, tc.list)
		}
		if !strings.HasPrefix(content, "# Generated by MonoPanel") {
			t.Errorf("%s: %q", tc.name, content)
		}
		if err := confcheck.Check(sshKexDropIn, []byte(content)); err != nil {
			t.Errorf("%s: the agent refuses the file: %v\n%s", tc.name, err, content)
		}
		// Nothing the server allows is taken away.
		for _, n := range tc.caps.CPSSHKex {
			if len(list) > 0 && !slices.Contains(list, n) {
				t.Errorf("%s: %s is no longer allowed", tc.name, n)
			}
		}
	}
}

// EL 9 end to end: the start of the API writes the panel's list on top of
// the crypto policy's, checked by sshd -t before a reload of sshd; with the
// list in effect nothing changes at the next start; a drop-in of an
// administrator's that sorts before the panel's file and sets its own list
// has the panel's file taken back, and from then on the panel leaves sshd
// alone — the doctor says why, as "ok".
func TestSSHKexOnEL9(t *testing.T) {
	withOSRelease(t, "ID=rocky\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=9.7\nPRETTY_NAME=\"Rocky Linux 9.7 (Blue Onyx)\"\n")
	f := newSiteFixture(t)
	if err := os.WriteFile(f.s.cryptoPolicySSH, []byte("Ciphers aes256-gcm@openssh.com\nGSSAPIKexAlgorithms gss-curve25519-sha256-\nKexAlgorithms "+el9Kex+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.tlsHost(map[string]string{"openssl-libs": "1:3.5.1-4.el9_7", "openssh-server": "9.9p1-7.el9", "nginx": "1:1.28.0-1.el9.ngx"}, "kexalgorithms "+el9Kex+"\n")
	ours := "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com," + el9Kex
	// Before any start applied it: wanted, not there yet (a reason the
	// clients put in their language).
	if e := endpointOf(f.tlsPolicyNow(), "ssh"); e.State != "refused" || e.Reason != "pending" || e.Detail != "sshd offers no hybrid key exchange yet" {
		t.Errorf("ssh before the start: %+v", e)
	}
	f.s.refreshTLSPolicy(f.ctx)
	got, _ := f.agent.File(sshKexDropIn)
	if !strings.Contains(got, "\nKexAlgorithms "+ours+"\n") {
		t.Fatalf("EL 9 without the list:\n%s", got)
	}
	set := f.agent.ConfigSets()
	last := set[len(set)-1]
	// try-reload-or-restart: an sshd that is stopped stays stopped.
	if !slices.ContainsFunc(last.Validate, func(v []string) bool { return slices.Equal(v, []string{"/usr/sbin/sshd", "-t"}) }) || !slices.Equal(last.TryReload, []string{"sshd.service"}) || len(last.Reload) != 0 || len(last.Restart) != 0 {
		t.Errorf("sshd -t and a reload of a running sshd, no restart: %+v", last)
	}
	if v, _ := f.db.GetSetting(f.ctx, settingSSHDKex); v != "written" {
		t.Fatalf("not recorded: %q", v)
	}
	f.tlsHost(f.agent.PackageVersions, "kexalgorithms "+ours+"\n")
	f.s.refreshTLSPolicy(f.ctx)
	if got2, _ := f.agent.File(sshKexDropIn); got2 != got {
		t.Errorf("the list changed with the list in effect:\n%s", got2)
	}
	if e := endpointOf(f.tlsPolicyNow(), "ssh"); e.State != "active" || e.Group != "mlkem768x25519-sha256" || e.Detail != sshKexDropIn {
		t.Errorf("ssh: %+v", e)
	}

	// 20-admin.conf of an administrator's sorts before the panel's file.
	f.tlsHost(f.agent.PackageVersions, "kexalgorithms curve25519-sha256,ecdh-sha2-nistp256\n")
	f.s.refreshTLSPolicy(f.ctx)
	got, _ = f.agent.File(sshKexDropIn)
	if strings.Contains(got, "KexAlgorithms") || !strings.HasPrefix(got, "# Generated by MonoPanel") {
		t.Fatalf("not taken back:\n%s", got)
	}
	if v, _ := f.db.GetSetting(f.ctx, settingSSHDKex); v != "" {
		t.Errorf("still recorded: %q", v)
	}
	sshdSets := func() int {
		n := 0
		for _, set := range f.agent.ConfigSets() {
			if slices.ContainsFunc(set.Files, func(fs agent.FileSpec) bool { return fs.Path == sshKexDropIn }) {
				n++
			}
		}
		return n
	}
	before := sshdSets()
	f.s.refreshTLSPolicy(f.ctx)
	if n := sshdSets(); n != before {
		t.Errorf("%d writes of the sshd drop-in after the panel let go", n-before)
	}
	if e := endpointOf(f.tlsPolicyNow(), "ssh"); e.State != "unavailable" || e.Reason != "policy" || !strings.Contains(e.Detail, "an administrator's KexAlgorithms") {
		t.Errorf("ssh: %+v", e)
	}
	if got := f.doctorCheck("post-quantum ssh"); !strings.HasPrefix(got, "ok: unavailable: an administrator's KexAlgorithms") {
		t.Errorf("doctor: %q", got)
	}
}

// sshd takes the first value of a keyword, from the drop-ins in the order
// of their names: the panel's file sorts before the ones EL's packages put
// the crypto policy in with, and before the panel's own SFTP drop-in.
func TestSSHKexDropInSortsFirst(t *testing.T) {
	names := []string{"50-redhat.conf", "40-redhat-crypto-policies.conf", "monopanel.conf", "50-cloud-init.conf", "60-cloudimg-settings.conf", path.Base(sshKexDropIn)}
	sort.Strings(names)
	if names[0] != "30-monopanel-kex.conf" || sshKexDropIn != "/etc/ssh/sshd_config.d/30-monopanel-kex.conf" {
		t.Fatalf("order: %v", names)
	}
}

// tlsHost makes the fixture's host one with these package versions; mail
// says whether the mail server's packages are there.
func (f *siteFixture) tlsHost(versions map[string]string, sshdT string) {
	f.agent.PackageVersions = versions
	if f.agent.ToolOutput == nil {
		f.agent.ToolOutput = map[string]string{}
	}
	f.agent.ToolOutput["sshd"] = sshdT
}

func (f *siteFixture) tlsPolicyNow() apitypes.TLSPolicy {
	f.t.Helper()
	var p apitypes.TLSPolicy
	f.call(http.MethodGet, "/ssl/policy", nil, http.StatusOK, &p)
	return p
}

func endpointOf(p apitypes.TLSPolicy, name string) apitypes.TLSEndpoint {
	for _, e := range p.Endpoints {
		if e.Name == name {
			return e
		}
	}
	return apitypes.TLSEndpoint{}
}

// toolkit's host: OpenSSL 3.0 in Ubuntu 24.04. TLS cannot do the hybrid —
// "unavailable" with the version and the release that brings it, an "ok"
// line of the doctor and not a warning (the testbed's doctor stage fails on
// those) — SSH offers sntrup761x25519 by itself, and the policy's job
// writes nothing at all.
func TestTLSPolicyWithoutMLKEM(t *testing.T) {
	withOSRelease(t, "ID=ubuntu\nVERSION_ID=24.04\nVERSION_CODENAME=noble\nPRETTY_NAME=\"Ubuntu 24.04.3 LTS\"\n")
	f := newSiteFixture(t)
	f.tlsHost(map[string]string{"libssl3t64": "3.0.13-0ubuntu3.6", "openssh-server": "1:9.6p1-3ubuntu13.14", "nginx": "1.28.0-1~noble"},
		"port 22\nkexalgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256\n")
	p := f.tlsPolicyNow()
	if !p.PostQuantum || !p.EarlyRenewal || p.Minimum != "ECDSA P-384 / RSA-3072" {
		t.Fatalf("policy: %+v", p)
	}
	nginx := endpointOf(p, "nginx")
	if nginx.State != "unavailable" || nginx.Reason != "openssl" || nginx.Version != "3.0.13" || nginx.Upgrade != "Ubuntu 26.04" {
		t.Errorf("nginx: %+v", nginx)
	}
	if e := endpointOf(p, "smtp"); e.State != "not_installed" {
		t.Errorf("smtp: %+v", e)
	}
	if e := endpointOf(p, "ssh"); e.State != "active" || e.Group != "sntrup761x25519-sha512@openssh.com" {
		t.Errorf("ssh: %+v", e)
	}
	if e := endpointOf(p, "panel"); e.State != "active" || e.Group != "X25519MLKEM768" {
		t.Errorf("panel: %+v", e)
	}
	got := f.doctorCheck("post-quantum nginx")
	if got != "ok: unavailable: OpenSSL 3.0.13 in Ubuntu 24.04.3 LTS has no ML-KEM (OpenSSL 3.5 brings it); it comes with Ubuntu 26.04" {
		t.Errorf("doctor: %q", got)
	}
	if got := f.doctorCheck("post-quantum ssh"); !strings.HasPrefix(got, "ok: sntrup761x25519-sha512@openssh.com") {
		t.Errorf("doctor ssh: %q", got)
	}
	for _, c := range f.s.doctor(f.ctx).Checks {
		if strings.HasPrefix(c.Name, "post-quantum") && c.Status != "ok" {
			t.Errorf("%s: %s %s", c.Name, c.Status, c.Detail)
		}
	}

	before := len(f.agent.ConfigSets())
	var ch apitypes.TLSPolicyChange
	f.call(http.MethodPut, "/ssl/policy", map[string]any{"post_quantum": true}, http.StatusOK, &ch)
	job := f.waitJob(ch.JobID)
	if job.Status != store.JobDone || !strings.Contains(job.Log, "has no ML-KEM") {
		t.Fatalf("tls.apply: %s %s\n%s", job.Status, job.Error, job.Log)
	}
	if n := len(f.agent.ConfigSets()); n != before {
		t.Errorf("%d configuration sets written on a host that cannot do the hybrid", n-before)
	}
}

// A host with OpenSSL 3.5 (Debian 13, EL 9.7, EL 10, Ubuntu 26.04): nginx
// gets the hybrid first through one http-level file, checked by nginx -t
// before the reload; mp ssl policy --pq off brings the classical groups and
// the panel's own port follows at once; a list nginx refuses is put back,
// kept for the doctor and tried again with the next mp ssl policy.
func TestTLSPolicySwitch(t *testing.T) {
	f := newSiteFixture(t)
	f.tlsHost(map[string]string{"libssl3t64": "3.5.4-1~deb13u1", "openssh-server": "1:10.0p1-7", "nginx": "1.28.0-1~trixie"},
		"port 22\nkexalgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256\n")
	conf := path.Join("/etc/nginx", "monopanel", "http.d", nginxGroupsName)
	apply := func(pq bool) *store.Job {
		t.Helper()
		var ch apitypes.TLSPolicyChange
		f.call(http.MethodPut, "/ssl/policy", map[string]any{"post_quantum": pq}, http.StatusOK, &ch)
		if ch.JobID == 0 || ch.Policy.PostQuantum != pq {
			t.Fatalf("PUT: %+v", ch)
		}
		return f.waitJob(ch.JobID)
	}

	if job := apply(true); job.Status != store.JobDone {
		t.Fatalf("tls.apply: %s %s\n%s", job.Status, job.Error, job.Log)
	}
	got, _ := f.agent.File(conf)
	if !strings.Contains(got, "ssl_ecdh_curve "+tlsGroupsPQ+";") {
		t.Fatalf("%s:\n%s", conf, got)
	}
	set := f.agent.ConfigSets()
	last := set[len(set)-1]
	if !slices.ContainsFunc(last.Validate, func(v []string) bool { return len(v) > 1 && v[0] == "/usr/sbin/nginx" && v[1] == "-t" }) || !slices.ContainsFunc(last.Reload, func(u string) bool { return strings.HasPrefix(u, "nginx") }) {
		t.Errorf("nginx -t before the reload: %+v", last)
	}
	if !f.s.tlsPQ.Load() || endpointOf(f.tlsPolicyNow(), "nginx").State != "active" {
		t.Error("on")
	}
	// The server offers ML-KEM by itself: no sshd file.
	if _, ok := f.agent.File(sshKexDropIn); ok {
		t.Error("an sshd drop-in on a server that offers ML-KEM by itself")
	}

	if job := apply(false); job.Status != store.JobDone {
		t.Fatalf("tls.apply off: %s %s\n%s", job.Status, job.Error, job.Log)
	}
	got, _ = f.agent.File(conf)
	if !strings.Contains(got, "ssl_ecdh_curve X25519:prime256v1:secp384r1:?secp521r1:?X448;") || strings.Contains(got, "MLKEM") {
		t.Fatalf("off:\n%s", got)
	}
	p := f.tlsPolicyNow()
	if f.s.tlsPQ.Load() || p.PostQuantum || endpointOf(p, "nginx").State != "off" || endpointOf(p, "panel").State != "off" {
		t.Errorf("off: %+v", p)
	}
	if got := f.doctorCheck("post-quantum nginx"); got != "ok: off (mp ssl policy --pq on)" {
		t.Errorf("doctor off: %q", got)
	}
	// sshd's own hybrid stays (Ubuntu 26.04 on the testbed: mlkem768x25519
	// negotiated with the switch off), and the doctor says so.
	if got := f.doctorCheck("post-quantum ssh"); got != "ok: off (mp ssl policy --pq on); the server's own list offers mlkem768x25519-sha256" {
		t.Errorf("doctor ssh off: %q", got)
	}
	// The clients say it in their language by the reason.
	if e := endpointOf(p, "ssh"); e.State != "off" || e.Reason != "own" || e.Group != "mlkem768x25519-sha256" {
		t.Errorf("ssh off: %+v", e)
	}

	f.agent.CheckFails = map[string]string{"/usr/sbin/nginx": "nginx: [emerg] SSL_CTX_set1_groups_list(\"X25519MLKEM768:...\") failed"}
	if job := apply(true); job.Status != store.JobFailed || !strings.Contains(job.Error, "nginx did not take the key exchange groups") {
		t.Fatalf("refused: %s %s\n%s", job.Status, job.Error, job.Log)
	}
	if e := endpointOf(f.tlsPolicyNow(), "nginx"); e.State != "refused" || !strings.Contains(e.Detail, "SSL_CTX_set1_groups_list") {
		t.Errorf("refused: %+v", e)
	}
	if got := f.doctorCheck("post-quantum nginx"); !strings.HasPrefix(got, "warn: ") || !strings.Contains(got, "mp ssl policy --pq on") {
		t.Errorf("doctor refused: %q", got)
	}
	f.agent.CheckFails = nil
	if job := apply(true); job.Status != store.JobDone {
		t.Fatalf("again: %s %s", job.Status, job.Error)
	}
	if e := endpointOf(f.tlsPolicyNow(), "nginx"); e.State != "active" {
		t.Errorf("after the retry: %+v", e)
	}
	if v, _ := f.db.GetSetting(f.ctx, settingTLSNginxError); v != "" {
		t.Errorf("the refusal stays: %q", v)
	}

	// Only an administrator.
	f.userWithPassword("irina", "irina-password-1", 1600)
	f.loginAs("irina", "irina-password-1")
	f.call(http.MethodGet, "/ssl/policy", nil, http.StatusForbidden, nil)
	f.call(http.MethodPut, "/ssl/policy", map[string]any{"post_quantum": false}, http.StatusForbidden, nil)
}

// A host that can no longer take the panel's list — FIPS mode turned on
// after the upgrade, where OpenSSL refuses X25519 and with it nginx -t, a
// reload and the next boot — gets the groups file's comment alone, checked
// by nginx -t like any other; after that nothing is written again, and a
// host that never had the list (OpenSSL 3.0, toolkit) gets no file at all.
func TestNginxGroupsTakenBackInFIPS(t *testing.T) {
	f := newSiteFixture(t)
	f.tlsHost(map[string]string{"libssl3t64": "3.5.4-1~deb13u1", "openssh-server": "1:10.0p1-7", "nginx": "1.28.0-1~trixie"},
		"kexalgorithms mlkem768x25519-sha256,curve25519-sha256\n")
	conf := path.Join("/etc/nginx", "monopanel", "http.d", nginxGroupsName)
	nginxSets := func() int {
		n := 0
		for _, set := range f.agent.ConfigSets() {
			for _, file := range set.Files {
				if file.Path == conf {
					n++
				}
			}
		}
		return n
	}
	f.s.refreshTLSPolicy(f.ctx)
	if got, _ := f.agent.File(conf); !strings.Contains(got, "ssl_ecdh_curve "+tlsGroupsPQ+";") {
		t.Fatalf("on:\n%s", got)
	}
	if v, _ := f.db.GetSetting(f.ctx, settingTLSNginxGroups); v != "written" {
		t.Fatalf("the list is not recorded: %q", v)
	}
	if err := os.WriteFile(f.s.fipsFile, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	before := nginxSets()
	f.s.refreshTLSPolicy(f.ctx)
	got, _ := f.agent.File(conf)
	if strings.Contains(got, "ssl_ecdh_curve") || !strings.HasPrefix(got, "# Generated by MonoPanel") || nginxSets() != before+1 {
		t.Fatalf("FIPS after a list (%d sets):\n%s", nginxSets()-before, got)
	}
	if err := confcheck.Check(conf, []byte(got)); err != nil {
		t.Errorf("the agent refuses the comment: %v", err)
	}
	set := f.agent.ConfigSets()
	last := set[len(set)-1]
	if !slices.ContainsFunc(last.Validate, func(v []string) bool { return len(v) > 1 && v[0] == "/usr/sbin/nginx" && v[1] == "-t" }) {
		t.Errorf("no nginx -t before the reload: %+v", last)
	}
	if v, _ := f.db.GetSetting(f.ctx, settingTLSNginxGroups); v != "" {
		t.Errorf("still recorded as written: %q", v)
	}
	if e := endpointOf(f.tlsPolicyNow(), "nginx"); e.State != "unavailable" || e.Reason != "fips" {
		t.Errorf("FIPS: %+v", e)
	}
	f.s.refreshTLSPolicy(f.ctx)
	if n := nginxSets(); n != before+1 {
		t.Errorf("the comment written again: %d sets", n-before)
	}
}

// Without nginx the policy writes nothing for it — not even on a host
// whose OpenSSL has ML-KEM.
func TestNginxGroupsWithoutNginx(t *testing.T) {
	f := newSiteFixture(t)
	f.tlsHost(map[string]string{"libssl3t64": "3.5.4-1~deb13u1", "openssh-server": "1:10.0p1-7"},
		"kexalgorithms mlkem768x25519-sha256,curve25519-sha256\n")
	f.agent.MissingPackages = map[string]bool{"nginx": true}
	conf := path.Join("/etc/nginx", "monopanel", "http.d", nginxGroupsName)
	f.s.refreshTLSPolicy(f.ctx)
	var ch apitypes.TLSPolicyChange
	f.call(http.MethodPut, "/ssl/policy", map[string]any{"post_quantum": true}, http.StatusOK, &ch)
	if job := f.waitJob(ch.JobID); job.Status != store.JobDone {
		t.Fatalf("tls.apply: %s %s\n%s", job.Status, job.Error, job.Log)
	}
	for _, set := range f.agent.ConfigSets() {
		for _, file := range set.Files {
			if file.Path == conf {
				t.Errorf("nginx's groups written without nginx: %+v", set)
			}
		}
	}
	if e := endpointOf(f.tlsPolicyNow(), "nginx"); e.State != "not_installed" {
		t.Errorf("nginx: %+v", e)
	}
}

// The doctor measures what an active endpoint negotiates with a client
// that offers X25519MLKEM768, as browsers do: the hybrid is ok, a classical
// group is a warning.
func TestTLSPolicyDoctorMeasures(t *testing.T) {
	f := mailHostFixture(t, "")
	f.tlsHost(map[string]string{"libssl3t64": "3.5.4-1~deb13u1", "openssh-server": "1:10.0p1-7", "nginx": "1.28.0-1~trixie", "postfix": "3.10.6-1", "dovecot-core": "1:2.4.1+dfsg1-6+deb13u1"},
		"kexalgorithms mlkem768x25519-sha256,curve25519-sha256\n")
	if job := f.installMail(map[string]any{"hostname": "mail.example.com"}); job.Status != store.JobDone {
		t.Fatalf("mail install: %s %s", job.Status, job.Error)
	}
	main, _ := f.agent.File(postfixDir + "/main.cf")
	dove, _ := f.agent.File(dovecotConf)
	if !strings.Contains(main, "tls_eecdh_auto_curves = ?X25519MLKEM768:DEFAULT") || !strings.Contains(dove, "ssl_curve_list = "+tlsGroupsDovecotPQ) {
		t.Fatalf("main.cf / dovecot.conf without the groups:\n%s\n%s", main, dove)
	}
	var probed []string
	f.s.tlsProbe = func(_ context.Context, ep tlsProbeTarget) (string, error) {
		probed = append(probed, ep.Addr+"/"+ep.StartTLS)
		if ep.Addr == "127.0.0.1:993" {
			return "X25519", nil
		}
		return "X25519MLKEM768", nil
	}
	if got := f.doctorCheck("post-quantum smtp"); got != "ok: X25519MLKEM768 (measured on 127.0.0.1:587)" {
		t.Errorf("smtp: %q", got)
	}
	if got := f.doctorCheck("post-quantum imap"); !strings.HasPrefix(got, "warn: 127.0.0.1:993 negotiated X25519") {
		t.Errorf("imap: %q", got)
	}
	if !slices.Contains(probed, "127.0.0.1:587/smtp") {
		t.Errorf("probes: %v", probed)
	}
	// Nothing listens: configured, not measured, no warning.
	f.s.tlsProbe = func(context.Context, tlsProbeTarget) (string, error) {
		return "", &probeDialError{errors.New("connection refused")}
	}
	if got := f.doctorCheck("post-quantum smtp"); !strings.HasPrefix(got, "ok: X25519MLKEM768 configured; not measured") {
		t.Errorf("smtp unreachable: %q", got)
	}
}

// Postfix 3.8 cannot name a hybrid: main.cf stays as before (no group
// settings), dovecot gets its list, and the doctor says why SMTP has none.
func TestTLSPolicyPostfixBefore310(t *testing.T) {
	f := mailHostFixture(t, "")
	f.tlsHost(map[string]string{"libssl3t64": "3.5.4-1~deb13u1", "postfix": "3.8.5-2", "dovecot-core": "1:2.3.21+dfsg1-3"}, "")
	if job := f.installMail(map[string]any{"hostname": "mail.example.com"}); job.Status != store.JobDone {
		t.Fatalf("mail install: %s %s", job.Status, job.Error)
	}
	main, _ := f.agent.File(postfixDir + "/main.cf")
	if strings.Contains(main, "tls_eecdh_auto_curves") || strings.Contains(main, "tls_ffdhe_auto_groups") {
		t.Errorf("main.cf of Postfix 3.8:\n%s", main)
	}
	if e := endpointOf(f.tlsPolicyNow(), "smtp"); e.State != "unavailable" || e.Reason != "postfix" || e.Version != "3.8.5" {
		t.Errorf("smtp: %+v", e)
	}
	if got := f.doctorCheck("post-quantum smtp"); !strings.HasPrefix(got, "ok: unavailable: Postfix 3.8.5") {
		t.Errorf("doctor: %q", got)
	}
}

// doveconf -n takes any list; a list dovecot's OpenSSL refuses shows only
// at the first handshake. The panel checks one after the reload and takes
// the list out again when IMAP fails it: IMAP keeps working on the
// library's groups, the refusal is kept, and no start writes it again
// until mp ssl policy tries once more.
func TestDovecotGroupsRefusedAtTheHandshake(t *testing.T) {
	f := mailHostFixture(t, "")
	f.tlsHost(map[string]string{"libssl3t64": "3.5.4-1~deb13u1", "postfix": "3.10.6-1", "dovecot-core": "1:2.4.1+dfsg1-6"}, "")
	f.s.mailTLSProbe = func(context.Context) error {
		if dove, _ := f.agent.File(dovecotConf); strings.Contains(dove, "ssl_curve_list") {
			return errors.New("remote error: tls: handshake failure")
		}
		return nil
	}
	job := f.installMail(map[string]any{"hostname": "mail.example.com"})
	if job.Status != store.JobDone || !strings.Contains(job.Log, "dovecot fails TLS handshakes with ssl_curve_list") {
		t.Fatalf("mail install: %s %s\n%s", job.Status, job.Error, job.Log)
	}
	if dove, _ := f.agent.File(dovecotConf); strings.Contains(dove, "ssl_curve_list") {
		t.Fatalf("the list stays:\n%s", dove)
	}
	if e := endpointOf(f.tlsPolicyNow(), "imap"); e.State != "refused" || !strings.Contains(e.Detail, "handshake failure") {
		t.Errorf("imap: %+v", e)
	}
	// The start-up refresh leaves it so: nothing to apply.
	if f.s.mailGroupsStale(f.ctx, f.s.tlsCaps(f.ctx), true) {
		t.Error("a refused list is stale at every start: the mail services would be applied each time")
	}
	// mp ssl policy --pq on clears the refusal and tries again.
	f.s.mailTLSProbe = func(context.Context) error { return nil }
	var ch apitypes.TLSPolicyChange
	f.call(http.MethodPut, "/ssl/policy", map[string]any{"post_quantum": true}, http.StatusOK, &ch)
	if job := f.waitJob(ch.JobID); job.Status != store.JobDone {
		t.Fatalf("tls.apply: %s %s\n%s", job.Status, job.Error, job.Log)
	}
	if dove, _ := f.agent.File(dovecotConf); !strings.Contains(dove, "ssl_curve_list = "+tlsGroupsDovecotPQ) {
		t.Errorf("not tried again:\n%s", dove)
	}
}

// The start-up refresh applies the mail configuration only when the group
// settings of the policy differ from the last ones applied: an upgrade of
// the panel on a host with OpenSSL 3.5 writes them once, every later start
// writes nothing, and a host before 3.5 is never touched.
func TestMailGroupsAppliedOnceAtStart(t *testing.T) {
	f := mailHostFixture(t, "")
	if job := f.installMail(map[string]any{"hostname": "mail.example.com"}); job.Status != store.JobDone {
		t.Fatalf("mail install: %s %s", job.Status, job.Error)
	}
	caps := f.s.tlsCaps(f.ctx) // 1.0-test: no ML-KEM
	if f.s.mailGroupsStale(f.ctx, caps, true) {
		t.Fatal("a host without ML-KEM is stale")
	}
	// An older panel's database: no record of the groups.
	if err := f.db.SetSetting(f.ctx, settingTLSMailGroups, ""); err != nil {
		t.Fatal(err)
	}
	f.tlsHost(map[string]string{"libssl3t64": "3.5.4-1~deb13u1", "postfix": "3.10.6-1", "dovecot-core": "1:2.4.1+dfsg1-6"}, "")
	caps = f.s.tlsCaps(f.ctx)
	if !f.s.mailGroupsStale(f.ctx, caps, true) {
		t.Fatal("an upgrade to a panel with the groups is not stale")
	}
	f.s.refreshTLSPolicy(f.ctx)
	main, _ := f.agent.File(postfixDir + "/main.cf")
	if !strings.Contains(main, "tls_eecdh_auto_curves = ?X25519MLKEM768:DEFAULT") {
		t.Fatalf("main.cf after the refresh:\n%s", main)
	}
	if f.s.mailGroupsStale(f.ctx, caps, true) || !f.s.mailGroupsStale(f.ctx, caps, false) {
		t.Error("after the refresh: stale with the same policy, or not with another one")
	}
	n := len(f.agent.ConfigSets())
	f.s.refreshTLSPolicy(f.ctx)
	for _, set := range f.agent.ConfigSets()[n:] {
		for _, file := range set.Files {
			if file.Path == postfixDir+"/main.cf" {
				t.Error("the second start applied the mail configuration again")
			}
		}
	}
}

// nginx whose master was started before an upgrade of OpenSSL refuses the
// list on the reload and keeps its previous configuration (the agent says
// so: agent.NginxKeptConfig) although nginx -t, a new process, took it; the
// file would keep every later reload of nginx from taking. The file's
// comment goes back, which that master takes; the setting stays as it was;
// the refusal says to restart nginx, and the doctor does not ask for
// another try first. After the restart the switch takes.
func TestNginxKeptItsConfiguration(t *testing.T) {
	f := newSiteFixture(t)
	f.tlsHost(map[string]string{"libssl3t64": "3.5.4-1~deb13u1", "openssh-server": "1:10.0p1-7", "nginx": "1.28.0-1~trixie"},
		"kexalgorithms mlkem768x25519-sha256,curve25519-sha256\n")
	conf := path.Join("/etc/nginx", "monopanel", "http.d", nginxGroupsName)
	// Debian's library has no version in its name: only the reload tells.
	f.agent.LibSSLDeleted = map[string]string{"nginx.service": "/usr/lib/x86_64-linux-gnu/libssl.so.3"}
	kept := agent.NginxKeptConfig + ": no new worker within 15s of the reload; see its error log (a master started before a library upgrade needs a restart: systemctl restart nginx.service)"
	var groupSets []string
	f.agent.SetBefore(func(p string, body []byte) {
		if p != "/v1/config/apply" || !strings.Contains(string(body), "http.d") {
			return
		}
		var req agent.ApplyConfigSetRequest
		if err := json.Unmarshal(body, &req); err != nil || len(req.Files) != 1 {
			return
		}
		groupSets = append(groupSets, req.Files[0].Content)
		if strings.Contains(req.Files[0].Content, "ssl_ecdh_curve ") {
			f.agent.SetRestartFails("nginx.service", kept)
		} else {
			f.agent.SetRestartFails("nginx.service", "")
		}
	})
	t.Cleanup(func() { f.agent.SetBefore(nil) })
	f.s.refreshTLSPolicy(f.ctx)
	if len(groupSets) != 2 || !strings.Contains(groupSets[0], "ssl_ecdh_curve "+tlsGroupsPQ+";") || groupSets[1] != nginxGroupsNone {
		t.Fatalf("applies of the groups file: %q", groupSets)
	}
	if got, _ := f.agent.File(conf); got != nginxGroupsNone {
		t.Fatalf("the list stays in the file:\n%s", got)
	}
	if v, _ := f.db.GetSetting(f.ctx, settingTLSNginxGroups); v != "" {
		t.Errorf("recorded as written: %q", v)
	}
	e := endpointOf(f.tlsPolicyNow(), "nginx")
	if e.State != "refused" || e.Reason != "restart" || !strings.HasPrefix(e.Detail, nginxOldOpenSSL+": its master refused the key exchange groups on reload") ||
		!strings.Contains(e.Detail, "its master maps /usr/lib/x86_64-linux-gnu/libssl.so.3, which an upgrade replaced") || !strings.HasSuffix(e.Detail, "restart nginx (systemctl restart nginx.service), then mp ssl policy --pq on") {
		t.Errorf("nginx: %+v", e)
	}
	if got := f.doctorCheck("post-quantum nginx"); !strings.HasPrefix(got, "warn: "+nginxOldOpenSSL) || strings.Contains(got, "tries again") {
		t.Errorf("doctor: %q", got)
	}

	// A list written before (the switch off: the classical one) stays
	// recorded when the next one is refused so: the comment goes back. The
	// master that took the comment refused the list alone: the restart is
	// the cure even where the agent sees no library an upgrade replaced.
	f.agent.SetBefore(nil)
	f.agent.SetRestartFails("nginx.service", "")
	f.agent.LibSSLDeleted = nil
	var ch apitypes.TLSPolicyChange
	f.call(http.MethodPut, "/ssl/policy", map[string]any{"post_quantum": false}, http.StatusOK, &ch)
	if job := f.waitJob(ch.JobID); job.Status != store.JobDone {
		t.Fatalf("off: %s %s\n%s", job.Status, job.Error, job.Log)
	}
	if v, _ := f.db.GetSetting(f.ctx, settingTLSNginxGroups); v != "written" {
		t.Fatalf("the classical list is not recorded: %q", v)
	}
	groupSets = nil
	f.agent.SetBefore(func(p string, body []byte) {
		if p != "/v1/config/apply" || !strings.Contains(string(body), "http.d") {
			return
		}
		if strings.Contains(string(body), "X25519MLKEM768") {
			f.agent.SetRestartFails("nginx.service", kept)
		} else {
			f.agent.SetRestartFails("nginx.service", "")
		}
		groupSets = append(groupSets, p)
	})
	f.call(http.MethodPut, "/ssl/policy", map[string]any{"post_quantum": true}, http.StatusOK, &ch)
	if job := f.waitJob(ch.JobID); job.Status != store.JobFailed || !strings.Contains(job.Error, nginxOldOpenSSL) || !strings.Contains(job.Log, "kept its previous configuration after the reload; the panel's key exchange groups are taken out again") {
		t.Fatalf("on with the old master: %s %s\n%s", job.Status, job.Error, job.Log)
	}
	if got, _ := f.agent.File(conf); got != nginxGroupsNone || len(groupSets) != 2 {
		t.Errorf("after the refusal (%d applies):\n%s", len(groupSets), got)
	}
	if v, _ := f.db.GetSetting(f.ctx, settingTLSNginxGroups); v != "written" {
		t.Errorf("the setting changed: %q", v)
	}
	if e := endpointOf(f.tlsPolicyNow(), "nginx"); e.Reason != "restart" || strings.Contains(e.Detail, "which an upgrade replaced") {
		t.Errorf("nginx: %+v", e)
	}

	// systemctl restart nginx: the master runs the library on disk.
	f.agent.SetBefore(nil)
	f.agent.SetRestartFails("nginx.service", "")
	f.agent.LibSSLDeleted = nil
	f.call(http.MethodPut, "/ssl/policy", map[string]any{"post_quantum": true}, http.StatusOK, &ch)
	if job := f.waitJob(ch.JobID); job.Status != store.JobDone {
		t.Fatalf("after the restart: %s %s\n%s", job.Status, job.Error, job.Log)
	}
	if got, _ := f.agent.File(conf); !strings.Contains(got, "ssl_ecdh_curve "+tlsGroupsPQ+";") {
		t.Errorf("after the restart:\n%s", got)
	}
	if e := endpointOf(f.tlsPolicyNow(), "nginx"); e.State != "active" {
		t.Errorf("after the restart: %+v", e)
	}
}

// A master that refuses the file's comment as well refuses its
// configuration for something else than the panel's list: a port another
// program holds (nginx -t does not bind it), a file its SELinux domain may
// not read. A restart would read the same configuration and fail — every
// site down — so the refusal does not blame OpenSSL nor ask for one, even
// where the master maps a library an upgrade replaced: the error log first
// (reason "reload"). The same for a list the panel takes back.
func TestNginxRefusesItsConfigurationAnyway(t *testing.T) {
	f := newSiteFixture(t)
	f.tlsHost(map[string]string{"libssl3t64": "3.5.4-1~deb13u1", "openssh-server": "1:10.0p1-7", "nginx": "1.28.0-1~trixie"},
		"kexalgorithms mlkem768x25519-sha256,curve25519-sha256\n")
	conf := path.Join("/etc/nginx", "monopanel", "http.d", nginxGroupsName)
	kept := agent.NginxKeptConfig + ": no new worker within 15s of the reload; nginx's error log says why"
	f.agent.SetRestartFails("nginx.service", kept)
	f.s.refreshTLSPolicy(f.ctx)
	var applies []string
	for _, set := range f.agent.ConfigSets() {
		if len(set.Files) == 1 && set.Files[0].Path == conf {
			applies = append(applies, set.Files[0].Content)
		}
	}
	if len(applies) != 2 || applies[1] != nginxGroupsNone {
		t.Fatalf("applies of the groups file: %q", applies)
	}
	if v, _ := f.db.GetSetting(f.ctx, settingTLSNginxGroups); v != "" {
		t.Errorf("recorded as written: %q", v)
	}
	e := endpointOf(f.tlsPolicyNow(), "nginx")
	if e.State != "refused" || e.Reason != "reload" || !strings.HasPrefix(e.Detail, nginxRefusesReload+", even without the panel's key exchange groups") ||
		!strings.Contains(e.Detail, "do not restart nginx before that is fixed") || strings.Contains(e.Detail, "OpenSSL") || strings.Contains(e.Detail, "upgrade replaced") {
		t.Errorf("nginx: %+v", e)
	}
	if got := f.doctorCheck("post-quantum nginx"); !strings.HasPrefix(got, "warn: "+nginxRefusesReload) || !strings.HasSuffix(got, "once it is fixed, mp ssl policy --pq on tries again") {
		t.Errorf("doctor: %q", got)
	}

	// A master that maps a replaced library and refuses the comment too:
	// the library is named, and still no restart.
	f.agent.LibSSLDeleted = map[string]string{"nginx.service": "/usr/lib/x86_64-linux-gnu/libssl.so.3"}
	f.s.refreshTLSPolicy(f.ctx)
	if e := endpointOf(f.tlsPolicyNow(), "nginx"); e.Reason != "reload" || !strings.Contains(e.Detail, "its master maps /usr/lib/x86_64-linux-gnu/libssl.so.3, which an upgrade replaced") || strings.HasPrefix(e.Detail, nginxOldOpenSSL) {
		t.Errorf("nginx with a replaced library: %+v", e)
	}

	// A list written before and taken back (a master of OpenSSL 3.2 on
	// EL): the comment alone refused is the same refusal.
	f.agent.SetRestartFails("nginx.service", "")
	f.agent.LibSSLDeleted = nil
	f.s.refreshTLSPolicy(f.ctx)
	if v, _ := f.db.GetSetting(f.ctx, settingTLSNginxGroups); v != "written" {
		t.Fatalf("the list is not written: %q", v)
	}
	f.agent.LibSSLDeleted = map[string]string{"nginx.service": "/usr/lib64/libssl.so.3.2.2"}
	f.agent.SetRestartFails("nginx.service", kept)
	f.s.refreshTLSPolicy(f.ctx)
	if got, _ := f.agent.File(conf); got != nginxGroupsNone {
		t.Errorf("the list stays:\n%s", got)
	}
	if e := endpointOf(f.tlsPolicyNow(), "nginx"); e.Reason != "reload" || !strings.HasPrefix(e.Detail, nginxRefusesReload) || !strings.Contains(e.Detail, "libssl.so.3.2.2") {
		t.Errorf("nginx taking the list back: %+v", e)
	}
}

// The agent tells the panel that nginx's master maps an OpenSSL library an
// upgrade replaced: one whose name says it is older than 3.5 (EL 9 after
// openssl-libs 3.5 under a running nginx) gets no list — a list the panel
// wrote before is taken back — and the refusal says to restart nginx; one
// of 3.5 or later (a security update since the start) takes the list.
func TestNginxMasterWithAnOlderOpenSSL(t *testing.T) {
	withOSRelease(t, "ID=rocky\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=9.7\nPRETTY_NAME=\"Rocky Linux 9.7 (Blue Onyx)\"\n")
	f := newSiteFixture(t)
	f.tlsHost(map[string]string{"openssl-libs": "1:3.5.1-4.el9_7", "openssh-server": "9.9p1-7.el9", "nginx": "1:1.28.0-1.el9.ngx"}, "kexalgorithms "+el9Kex+"\n")
	conf := path.Join("/etc/nginx", "monopanel", "http.d", nginxGroupsName)
	nginxSets := func() int {
		n := 0
		for _, set := range f.agent.ConfigSets() {
			if slices.ContainsFunc(set.Files, func(fs agent.FileSpec) bool { return fs.Path == conf }) {
				n++
			}
		}
		return n
	}
	f.agent.LibSSLDeleted = map[string]string{"nginx.service": "/usr/lib64/libssl.so.3.2.2"}
	f.s.refreshTLSPolicy(f.ctx)
	if n := nginxSets(); n != 0 {
		t.Fatalf("%d applies of the groups file for a master of OpenSSL 3.2", n)
	}
	e := endpointOf(f.tlsPolicyNow(), "nginx")
	if e.State != "refused" || e.Reason != "restart" || e.Detail != nginxOldOpenSSL+" (/usr/lib64/libssl.so.3.2.2; OpenSSL 3.5.1 is on disk): restart nginx (systemctl restart nginx.service), then mp ssl policy --pq on" {
		t.Errorf("nginx: %+v", e)
	}
	if got := f.doctorCheck("post-quantum nginx"); !strings.HasPrefix(got, "warn: "+nginxOldOpenSSL) || strings.Contains(got, "tries again") {
		t.Errorf("doctor: %q", got)
	}

	f.agent.LibSSLDeleted = map[string]string{"nginx.service": "/usr/lib64/libssl.so.3.5.1"}
	f.s.refreshTLSPolicy(f.ctx)
	if got, _ := f.agent.File(conf); !strings.Contains(got, "ssl_ecdh_curve "+tlsGroupsPQ+";") {
		t.Fatalf("a master of OpenSSL 3.5 without the list:\n%s", got)
	}
	if v, _ := f.db.GetSetting(f.ctx, settingTLSNginxError); v != "" {
		t.Errorf("the refusal stays: %q", v)
	}

	// openssl-libs downgraded under it, or its 3.2 libcrypto mapped: the
	// list goes back out.
	f.agent.LibSSLDeleted = map[string]string{"nginx.service": "/usr/lib64/libcrypto.so.3.2.2"}
	f.s.refreshTLSPolicy(f.ctx)
	if got, _ := f.agent.File(conf); got != nginxGroupsNone {
		t.Fatalf("the list stays for a master of OpenSSL 3.2:\n%s", got)
	}
	if v, _ := f.db.GetSetting(f.ctx, settingTLSNginxGroups); v != "" {
		t.Errorf("still recorded: %q", v)
	}
	if e := endpointOf(f.tlsPolicyNow(), "nginx"); e.Reason != "restart" || !strings.Contains(e.Detail, "libcrypto.so.3.2.2") {
		t.Errorf("nginx: %+v", e)
	}
	for lib, want := range map[string]string{
		"": "", "/usr/lib64/libssl.so.3.2.2": "/usr/lib64/libssl.so.3.2.2", "/usr/lib64/libssl.so.3.5.4": "",
		"/usr/lib/x86_64-linux-gnu/libssl.so.3": "", "/usr/lib64/libcrypto.so.3.0.7": "/usr/lib64/libcrypto.so.3.0.7",
	} {
		f.agent.LibSSLDeleted = map[string]string{"nginx.service": lib}
		if got := f.s.nginxOldLibSSL(f.ctx, "nginx.service"); got != want {
			t.Errorf("%q: %q, want %q", lib, got, want)
		}
	}
}

// debianOldMaster is a Debian 13 host whose nginx master was started before
// the upgrade to OpenSSL 3.5 and maps the replaced libssl.so.3, a name
// without its version: only the reload tells. hook makes the fake agent's
// config/apply of the groups file act as the agent does with such a master
// (old) or one restarted since: an unchanged file without Force reloads
// nothing; a list the old master refuses on reload (agent.NginxKeptConfig);
// with stop set, the call's context ends inside the wait for the reload,
// whose end the agent then takes for a reload taken (it returns on a
// context that ended), and the file stays as written.
func debianOldMaster(f *siteFixture) (conf string, old *atomic.Bool, hook func(stop func()) func(string, []byte)) {
	f.tlsHost(map[string]string{"libssl3t64": "3.5.4-1~deb13u1", "openssh-server": "1:10.0p1-7", "nginx": "1.28.0-1~trixie"},
		"kexalgorithms mlkem768x25519-sha256,curve25519-sha256\n")
	conf = path.Join("/etc/nginx", "monopanel", "http.d", nginxGroupsName)
	f.agent.LibSSLDeleted = map[string]string{"nginx.service": "/usr/lib/x86_64-linux-gnu/libssl.so.3"}
	kept := agent.NginxKeptConfig + ": no new worker within 15s of the reload; nginx's error log says why"
	old = &atomic.Bool{}
	old.Store(true)
	hook = func(stop func()) func(string, []byte) {
		return func(p string, body []byte) {
			var req agent.ApplyConfigSetRequest
			if p != "/v1/config/apply" || !strings.Contains(string(body), "http.d") || json.Unmarshal(body, &req) != nil || len(req.Files) != 1 {
				return
			}
			cur, _ := f.agent.File(conf)
			reloads := req.Force || cur != req.Files[0].Content
			f.agent.SetRestartFails("nginx.service", "")
			switch {
			case !reloads || !strings.Contains(req.Files[0].Content, "ssl_ecdh_curve ") || !old.Load():
			case stop != nil:
				stop()
				time.Sleep(200 * time.Millisecond)
			default:
				f.agent.SetRestartFails("nginx.service", kept)
			}
		}
	}
	return conf, old, hook
}

// groupApplies are the config/apply calls of nginx's groups file since from.
func (f *siteFixture) groupApplies(conf string, from int) []agent.ApplyConfigSetRequest {
	var out []agent.ApplyConfigSetRequest
	for _, set := range f.agent.ConfigSets()[from:] {
		if len(set.Files) == 1 && set.Files[0].Path == conf {
			out = append(out, set)
		}
	}
	return out
}

// A start of the API that stops inside the wait for the reload of the
// list — a master that refuses it takes 15 s and more to say so — cannot
// take the list back: it stays in the file, not recorded. The next start
// writes the same content, which alone would reload nothing and record the
// list as taken; it reloads it, and the master's refusal takes it back.
func TestNginxListLeftByAStoppedStart(t *testing.T) {
	f := newSiteFixture(t)
	conf, _, hook := debianOldMaster(f)
	t.Cleanup(func() { f.agent.SetBefore(nil) })
	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	f.agent.SetBefore(hook(cancel))
	f.s.refreshTLSPolicy(ctx)
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if got, _ := f.agent.File(conf); strings.Contains(got, "ssl_ecdh_curve "+tlsGroupsPQ+";") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the stopped start left no list")
		}
	}
	if v, _ := f.db.GetSetting(f.ctx, settingTLSNginxGroups); v != "" {
		t.Fatalf("the stopped start recorded %q", v)
	}

	f.agent.SetBefore(hook(nil))
	before := len(f.agent.ConfigSets())
	f.s.refreshTLSPolicy(f.ctx)
	sets := f.groupApplies(conf, before)
	if len(sets) != 2 || !sets[0].Force || !strings.Contains(sets[0].Files[0].Content, "ssl_ecdh_curve "+tlsGroupsPQ+";") || sets[1].Files[0].Content != nginxGroupsNone {
		t.Fatalf("applies of the groups file: %+v", sets)
	}
	if got, _ := f.agent.File(conf); got != nginxGroupsNone {
		t.Errorf("the list stays:\n%s", got)
	}
	if v, _ := f.db.GetSetting(f.ctx, settingTLSNginxGroups); v != "" {
		t.Errorf("recorded as written: %q", v)
	}
	if e := endpointOf(f.tlsPolicyNow(), "nginx"); e.State != "refused" || e.Reason != "restart" {
		t.Errorf("nginx: %+v", e)
	}

	// A list recorded as written is not forced again.
	f.agent.LibSSLDeleted = nil
	f.agent.SetBefore(nil)
	f.s.refreshTLSPolicy(f.ctx)
	if v, _ := f.db.GetSetting(f.ctx, settingTLSNginxGroups); v != "written" {
		t.Fatalf("not written after the restart: %q", v)
	}
	before = len(f.agent.ConfigSets())
	f.s.refreshTLSPolicy(f.ctx)
	if sets := f.groupApplies(conf, before); len(sets) != 1 || sets[0].Force {
		t.Errorf("a recorded list forced: %+v", sets)
	}
}

// A list the master refused on reload (the refusal "restart": its OpenSSL
// is the one it was started with) is not written again at every start of
// the API while the master still maps a library an upgrade replaced: it
// would refuse it again, after 15 s and more and a refused reload each
// time. mp ssl policy forgets the refusal and tries; after the restart of
// nginx the start writes the list by itself.
func TestNginxRestartRefusalWaitsForTheRestart(t *testing.T) {
	f := newSiteFixture(t)
	conf, old, hook := debianOldMaster(f)
	f.agent.SetBefore(hook(nil))
	t.Cleanup(func() { f.agent.SetBefore(nil) })
	f.s.refreshTLSPolicy(f.ctx)
	if sets := f.groupApplies(conf, 0); len(sets) != 2 {
		t.Fatalf("the first start: %d applies of the groups file", len(sets))
	}
	refusal, _ := f.db.GetSetting(f.ctx, settingTLSNginxError)
	if !strings.HasPrefix(refusal, nginxOldOpenSSL) {
		t.Fatalf("the refusal: %q", refusal)
	}

	before := len(f.agent.ConfigSets())
	f.s.refreshTLSPolicy(f.ctx)
	if sets := f.groupApplies(conf, before); len(sets) != 0 {
		t.Errorf("written again at the next start: %d applies", len(sets))
	}
	if v, _ := f.db.GetSetting(f.ctx, settingTLSNginxError); v != refusal {
		t.Errorf("the refusal changed: %q", v)
	}
	if e := endpointOf(f.tlsPolicyNow(), "nginx"); e.State != "refused" || e.Reason != "restart" {
		t.Errorf("nginx: %+v", e)
	}

	// mp ssl policy --pq on tries again all the same.
	before = len(f.agent.ConfigSets())
	var ch apitypes.TLSPolicyChange
	f.call(http.MethodPut, "/ssl/policy", map[string]any{"post_quantum": true}, http.StatusOK, &ch)
	if job := f.waitJob(ch.JobID); job.Status != store.JobFailed || !strings.Contains(job.Error, nginxOldOpenSSL) {
		t.Fatalf("mp ssl policy --pq on: %s %s\n%s", job.Status, job.Error, job.Log)
	}
	if sets := f.groupApplies(conf, before); len(sets) != 2 {
		t.Errorf("mp ssl policy --pq on: %d applies of the groups file", len(sets))
	}

	// A master of an OpenSSL whose name says 3.5 takes the list: no wait
	// for the restart there.
	for lib, takes := range map[string]bool{"/usr/lib/x86_64-linux-gnu/libssl.so.3": false, "/usr/lib64/libssl.so.3.5.1": true, "/usr/lib64/libcrypto.so.3.6.0": true,
		"/usr/lib64/libssl.so.3.2.2": false, "/usr/lib64/libssl.so.1.1": false} {
		if got := libSSLTakesHybrids(lib); got != takes {
			t.Errorf("%s: %v", lib, got)
		}
	}

	// systemctl restart nginx: the master maps the library on disk, and
	// the next start writes the list by itself.
	old.Store(false)
	f.agent.LibSSLDeleted = nil
	f.s.refreshTLSPolicy(f.ctx)
	if got, _ := f.agent.File(conf); !strings.Contains(got, "ssl_ecdh_curve "+tlsGroupsPQ+";") {
		t.Errorf("after the restart:\n%s", got)
	}
	if v, _ := f.db.GetSetting(f.ctx, settingTLSNginxGroups); v != "written" {
		t.Errorf("after the restart: recorded %q", v)
	}
	if e := endpointOf(f.tlsPolicyNow(), "nginx"); e.State != "active" {
		t.Errorf("after the restart: %+v", e)
	}
}

// The crypto policy FIPS without the kernel's FIPS mode (a container, where
// the kernel's cannot be turned on) is FIPS all the same: its lists leave
// X25519 out, and the panel's must not bring it back — nginx's list and
// sshd's are taken back, and the endpoints name the policy.
func TestFIPSCryptoPolicy(t *testing.T) {
	withOSRelease(t, "ID=rocky\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=9.7\nPRETTY_NAME=\"Rocky Linux 9.7 (Blue Onyx)\"\n")
	f := newSiteFixture(t)
	fipsKex := "ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group14-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512"
	policy := func(name, kex string) {
		t.Helper()
		if err := os.WriteFile(f.s.cryptoPolicyState, []byte(name+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f.s.cryptoPolicySSH, []byte("KexAlgorithms "+kex+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for name, fips := range map[string]bool{"DEFAULT": false, "DEFAULT:SHA1": false, "FIPS": true, "FIPS:OSPP": true, "FIPSX": false, "LEGACY": false} {
		policy(name, el9Kex)
		if c := f.s.tlsCaps(f.ctx); c.FIPS != fips || fips && c.FIPSPolicy != name {
			t.Errorf("%s: FIPS %v %q", name, c.FIPS, c.FIPSPolicy)
		}
	}
	policy("DEFAULT", el9Kex)
	conf := path.Join("/etc/nginx", "monopanel", "http.d", nginxGroupsName)
	ours := "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com," + el9Kex
	f.tlsHost(map[string]string{"openssl-libs": "1:3.5.1-4.el9_7", "openssh-server": "9.9p1-7.el9", "nginx": "1:1.28.0-1.el9.ngx"}, "kexalgorithms "+el9Kex+"\n")
	f.s.refreshTLSPolicy(f.ctx)
	if got, _ := f.agent.File(conf); !strings.Contains(got, "ssl_ecdh_curve "+tlsGroupsPQ+";") {
		t.Fatalf("DEFAULT: nginx\n%s", got)
	}
	if got, _ := f.agent.File(sshKexDropIn); !strings.Contains(got, "KexAlgorithms "+ours+"\n") {
		t.Fatalf("DEFAULT: sshd\n%s", got)
	}

	// update-crypto-policies --set FIPS: sshd -T still reads the panel's
	// file.
	policy("FIPS", fipsKex)
	f.tlsHost(f.agent.PackageVersions, "kexalgorithms "+ours+"\n")
	f.s.refreshTLSPolicy(f.ctx)
	if got, _ := f.agent.File(conf); got != nginxGroupsNone {
		t.Errorf("FIPS: nginx keeps the list\n%s", got)
	}
	if got, _ := f.agent.File(sshKexDropIn); strings.Contains(got, "KexAlgorithms") {
		t.Errorf("FIPS: sshd keeps the list\n%s", got)
	}
	for _, k := range []string{settingTLSNginxGroups, settingSSHDKex} {
		if v, _ := f.db.GetSetting(f.ctx, k); v != "" {
			t.Errorf("FIPS: %s still %q", k, v)
		}
	}
	f.tlsHost(f.agent.PackageVersions, "kexalgorithms "+fipsKex+"\n")
	p := f.tlsPolicyNow()
	for _, name := range []string{"nginx", "ssh"} {
		if e := endpointOf(p, name); e.State != "unavailable" || e.Reason != "fips" || !strings.HasPrefix(e.Detail, "the crypto policy is FIPS, where") {
			t.Errorf("FIPS: %+v", e)
		}
	}
	// The reload after the taking back failed: sshd offers the panel's
	// hybrids against the policy until it is reloaded, and says so.
	if err := f.db.SetSetting(f.ctx, settingTLSSSHDError, "files applied but reload failed: Job for sshd.service failed"); err != nil {
		t.Fatal(err)
	}
	if e := endpointOf(f.tlsPolicyNow(), "ssh"); e.State != "refused" || e.Reason != "not_reloaded" || !strings.HasSuffix(e.Detail, ": files applied but reload failed: Job for sshd.service failed") {
		t.Errorf("FIPS, not reloaded: %+v", e)
	}
	if got := f.doctorCheck("post-quantum ssh"); !strings.HasPrefix(got, "warn: sshd was not reloaded") || !strings.HasSuffix(got, "mp ssl policy --pq on reloads it again") {
		t.Errorf("FIPS, not reloaded: doctor %q", got)
	}
}

// A reload of sshd that fails after its file was written (the agent writes
// the files first): the file is the panel's all the same — recorded, so
// that the switch off takes it back — and the failure is kept: the endpoint
// shows it while sshd -T, which reads the files, names the hybrid, and the
// next apply reloads sshd again with the file unchanged. So for the taking
// back of the list: the sshd that runs offers the panel's list until it is
// reloaded, which the endpoint and the doctor say instead of "off", and the
// next start reloads it once with the comment as it is. A try again that
// reaches no reload (sshd -t or sshd -T refusing an sshd_config changed
// meanwhile) keeps it owed: the next start after the fix reloads sshd.
func TestSSHKexReloadFailed(t *testing.T) {
	withOSRelease(t, "ID=rocky\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=9.7\nPRETTY_NAME=\"Rocky Linux 9.7 (Blue Onyx)\"\n")
	f := newSiteFixture(t)
	if err := os.WriteFile(f.s.cryptoPolicySSH, []byte("KexAlgorithms "+el9Kex+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ours := "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com," + el9Kex
	f.tlsHost(map[string]string{"openssl-libs": "1:3.5.1-4.el9_7", "openssh-server": "9.9p1-7.el9"}, "kexalgorithms "+el9Kex+"\n")
	f.agent.MissingPackages = map[string]bool{"nginx": true}
	// sshd -t refuses the first write: nothing is in place, nothing is
	// owed, and the refusal is said as it is.
	const badConfig = "/etc/ssh/sshd_config line 5: Bad configuration option: Foo"
	f.agent.CheckFails = map[string]string{"/usr/sbin/sshd": badConfig}
	f.s.refreshTLSPolicy(f.ctx)
	if v, _ := f.db.GetSetting(f.ctx, settingTLSSSHDError); !strings.HasPrefix(v, badConfig) {
		t.Errorf("the first write refused: %q", v)
	}
	if v, _ := f.db.GetSetting(f.ctx, settingSSHDKex); v != "" {
		t.Errorf("the first write refused: recorded %q", v)
	}
	f.agent.CheckFails = nil
	f.agent.SetRestartFails("sshd.service", "Job for sshd.service failed because the control process exited with error code.")
	f.s.refreshTLSPolicy(f.ctx)
	if got, _ := f.agent.File(sshKexDropIn); !strings.Contains(got, "KexAlgorithms "+ours+"\n") {
		t.Fatalf("the file:\n%s", got)
	}
	if v, _ := f.db.GetSetting(f.ctx, settingSSHDKex); v != "written" {
		t.Errorf("the file in place is not recorded: %q", v)
	}
	if v, _ := f.db.GetSetting(f.ctx, settingTLSSSHDError); !strings.HasPrefix(v, "files applied but") {
		t.Errorf("the failure is not kept: %q", v)
	}
	f.tlsHost(f.agent.PackageVersions, "kexalgorithms "+ours+"\n")
	if e := endpointOf(f.tlsPolicyNow(), "ssh"); e.State != "refused" || e.Group != "mlkem768x25519-sha256" || !strings.Contains(e.Detail, "Job for sshd.service failed") {
		t.Errorf("ssh: %+v", e)
	}
	if got := f.doctorCheck("post-quantum ssh"); !strings.HasPrefix(got, "warn: files applied but") || !strings.HasSuffix(got, "mp ssl policy --pq on tries again") {
		t.Errorf("doctor: %q", got)
	}
	// The switch off before its job ran: the list is not taken back yet,
	// and the sshd that runs never read it.
	if err := f.db.SetSetting(f.ctx, settingTLSPQ, "off"); err != nil {
		t.Fatal(err)
	}
	if e := endpointOf(f.tlsPolicyNow(), "ssh"); e.State != "off" || e.Reason == "not_reloaded" {
		t.Errorf("ssh, the switch off before its job: %+v", e)
	}
	if err := f.db.SetSetting(f.ctx, settingTLSPQ, ""); err != nil {
		t.Fatal(err)
	}

	// An sshd_config changed meanwhile, which sshd -t refuses: the start
	// reaches no reload, and the reload stays owed.
	f.agent.SetRestartFails("sshd.service", "")
	f.agent.SetActiveState("sshd.service", "")
	f.agent.CheckFails = map[string]string{"/usr/sbin/sshd": badConfig}
	f.s.refreshTLSPolicy(f.ctx)
	if v, _ := f.db.GetSetting(f.ctx, settingTLSSSHDError); !strings.HasPrefix(v, "files applied but sshd was not reloaded; trying again failed: ") || !strings.Contains(v, badConfig) {
		t.Errorf("the try again refused: %q", v)
	}
	if e := endpointOf(f.tlsPolicyNow(), "ssh"); e.State != "refused" || !strings.Contains(e.Detail, badConfig) {
		t.Errorf("ssh, the try again refused: %+v", e)
	}
	f.agent.CheckFails = nil

	// The next start reloads it again, the file unchanged.
	f.s.refreshTLSPolicy(f.ctx)
	set := f.agent.ConfigSets()
	if last := set[len(set)-1]; !last.Force || !slices.Equal(last.TryReload, []string{"sshd.service"}) {
		t.Errorf("no forced reload: %+v", last)
	}
	if v, _ := f.db.GetSetting(f.ctx, settingTLSSSHDError); v != "" {
		t.Errorf("the failure stays: %q", v)
	}
	if e := endpointOf(f.tlsPolicyNow(), "ssh"); e.State != "active" {
		t.Errorf("ssh after the reload: %+v", e)
	}
	before := len(f.agent.ConfigSets())
	f.s.refreshTLSPolicy(f.ctx)
	if set := f.agent.ConfigSets(); len(set) > before && set[len(set)-1].Force {
		t.Errorf("forced again: %+v", set[len(set)-1])
	}

	// It fails once more; the switch off takes the file back.
	f.agent.SetRestartFails("sshd.service", "Job for sshd.service failed")
	if err := f.db.SetSetting(f.ctx, settingSSHDKex, ""); err != nil {
		t.Fatal(err)
	}
	var ch apitypes.TLSPolicyChange
	f.call(http.MethodPut, "/ssl/policy", map[string]any{"post_quantum": false}, http.StatusOK, &ch)
	if job := f.waitJob(ch.JobID); job.Status != store.JobFailed || !strings.Contains(job.Error, "the key exchange file is in place, but sshd was not reloaded") {
		t.Fatalf("off: %s %s\n%s", job.Status, job.Error, job.Log)
	}
	if got, _ := f.agent.File(sshKexDropIn); strings.Contains(got, "KexAlgorithms") || !strings.HasPrefix(got, "# Generated by MonoPanel") {
		t.Errorf("off: not taken back\n%s", got)
	}
	if v, _ := f.db.GetSetting(f.ctx, settingSSHDKex); v != "" {
		t.Errorf("off: still recorded %q", v)
	}
	// sshd -T reads the file, which holds the comment alone: the policy's
	// list. The sshd that runs offers the panel's until it is reloaded.
	f.tlsHost(f.agent.PackageVersions, "kexalgorithms "+el9Kex+"\n")
	if e := endpointOf(f.tlsPolicyNow(), "ssh"); e.State != "refused" || e.Reason != "not_reloaded" ||
		!strings.HasPrefix(e.Detail, "sshd was not reloaded after the panel took its key exchange list back") || !strings.Contains(e.Detail, "Job for sshd.service failed") {
		t.Errorf("ssh after the failed taking back: %+v", e)
	}
	if got := f.doctorCheck("post-quantum ssh"); !strings.HasPrefix(got, "warn: sshd was not reloaded") || !strings.HasSuffix(got, "the next start of the API or mp ssl policy --pq off reloads it again") {
		t.Errorf("doctor after the failed taking back: %q", got)
	}

	// An sshd_config changed meanwhile: neither the start nor mp ssl policy
	// reaches a reload while sshd -t refuses it, nor the job once sshd -T
	// refuses it too, the refusals cleared first; the reload stays owed.
	f.agent.SetRestartFails("sshd.service", "")
	f.agent.SetActiveState("sshd.service", "")
	f.agent.CheckFails = map[string]string{"/usr/sbin/sshd": badConfig}
	owed := func(step, cause string) {
		t.Helper()
		if v, _ := f.db.GetSetting(f.ctx, settingTLSSSHDError); !strings.HasPrefix(v, "files applied but sshd was not reloaded; trying again failed: ") || !strings.Contains(v, cause) {
			t.Errorf("%s: %q", step, v)
		}
		if e := endpointOf(f.tlsPolicyNow(), "ssh"); e.State != "refused" || e.Reason != "not_reloaded" || !strings.Contains(e.Detail, cause) {
			t.Errorf("%s: %+v", step, e)
		}
	}
	f.s.refreshTLSPolicy(f.ctx)
	owed("the start, sshd -t refusing", badConfig)
	f.call(http.MethodPut, "/ssl/policy", map[string]any{"post_quantum": false}, http.StatusOK, &ch)
	if job := f.waitJob(ch.JobID); job.Status != store.JobFailed || !strings.Contains(job.Error, "sshd was not reloaded after the panel took its key exchange list back") || !strings.Contains(job.Error, badConfig) {
		t.Errorf("the job, sshd -t refusing: %s %s\n%s", job.Status, job.Error, job.Log)
	}
	owed("the job, sshd -t refusing", badConfig)
	f.agent.ToolHook = func(req agent.ToolRequest) *agent.ToolResponse {
		if req.Name == "sshd" {
			return &agent.ToolResponse{ExitCode: 255, Output: badConfig}
		}
		return nil
	}
	f.call(http.MethodPut, "/ssl/policy", map[string]any{"post_quantum": false}, http.StatusOK, &ch)
	if job := f.waitJob(ch.JobID); job.Status != store.JobFailed || !strings.Contains(job.Error, "sshd -T: "+badConfig) {
		t.Errorf("the job, sshd -T refusing: %s %s\n%s", job.Status, job.Error, job.Log)
	}
	owed("the job, sshd -T refusing", "sshd -T: "+badConfig)
	f.agent.ToolHook = nil
	f.agent.CheckFails = nil

	// The next start, whose reload works, reloads sshd once, the comment
	// as it is.
	f.agent.SetRestartFails("sshd.service", "")
	f.agent.SetActiveState("sshd.service", "")
	before = len(f.agent.ConfigSets())
	f.s.refreshTLSPolicy(f.ctx)
	sshSets := func(from int) []agent.ApplyConfigSetRequest {
		var out []agent.ApplyConfigSetRequest
		for _, set := range f.agent.ConfigSets()[from:] {
			if slices.ContainsFunc(set.Files, func(fs agent.FileSpec) bool { return fs.Path == sshKexDropIn }) {
				out = append(out, set)
			}
		}
		return out
	}
	if sets := sshSets(before); len(sets) != 1 || !sets[0].Force || !slices.Equal(sets[0].TryReload, []string{"sshd.service"}) || sets[0].Files[0].Content != sshKexNone {
		t.Errorf("the reload after the taking back: %+v", sets)
	}
	if v, _ := f.db.GetSetting(f.ctx, settingTLSSSHDError); v != "" {
		t.Errorf("the failure stays: %q", v)
	}
	if v, _ := f.db.GetSetting(f.ctx, settingSSHDKex); v != "" {
		t.Errorf("recorded: %q", v)
	}
	if e := endpointOf(f.tlsPolicyNow(), "ssh"); e.State != "off" || e.Reason != "" {
		t.Errorf("ssh after the reload: %+v", e)
	}
	// The switch off once more: nothing to write, nothing to reload.
	before = len(f.agent.ConfigSets())
	f.call(http.MethodPut, "/ssl/policy", map[string]any{"post_quantum": false}, http.StatusOK, &ch)
	if job := f.waitJob(ch.JobID); job.Status != store.JobDone {
		t.Fatalf("off again: %s %s\n%s", job.Status, job.Error, job.Log)
	}
	if sets := sshSets(before); len(sets) != 0 {
		t.Errorf("off again: %+v", sets)
	}
}

// A crypto policy that offers a hybrid itself takes the panel's list back
// (nothing to add). When the reload after that fails, a hybrid is offered
// either way, but the sshd that runs offers the panel's list, not the
// policy's: "not reloaded", as after the switch off, not "active"; the next
// start reloads it with the comment as it is, and the policy's own hybrid
// is active.
func TestSSHKexTakenBackForAPolicyWithAHybrid(t *testing.T) {
	withOSRelease(t, "ID=rocky\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=9.7\nPRETTY_NAME=\"Rocky Linux 9.7 (Blue Onyx)\"\n")
	f := newSiteFixture(t)
	policy := func(kex string) {
		t.Helper()
		if err := os.WriteFile(f.s.cryptoPolicySSH, []byte("KexAlgorithms "+kex+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	policy(el9Kex)
	ours := "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com," + el9Kex
	f.tlsHost(map[string]string{"openssl-libs": "1:3.5.1-4.el9_7", "openssh-server": "9.9p1-7.el9"}, "kexalgorithms "+el9Kex+"\n")
	f.agent.MissingPackages = map[string]bool{"nginx": true}
	f.s.refreshTLSPolicy(f.ctx)
	if v, _ := f.db.GetSetting(f.ctx, settingSSHDKex); v != "written" {
		t.Fatalf("not written: %q", v)
	}

	// A policy with a hybrid of its own; sshd -T still reads the panel's
	// file, which sorts first.
	withHybrid := "mlkem768x25519-sha256," + el9Kex
	policy(withHybrid)
	f.tlsHost(f.agent.PackageVersions, "kexalgorithms "+ours+"\n")
	f.agent.SetRestartFails("sshd.service", "Job for sshd.service failed because the control process exited with error code.")
	f.s.refreshTLSPolicy(f.ctx)
	if got, _ := f.agent.File(sshKexDropIn); got != sshKexNone {
		t.Fatalf("not taken back:\n%s", got)
	}
	if v, _ := f.db.GetSetting(f.ctx, settingSSHDKex); v != "" {
		t.Errorf("still recorded: %q", v)
	}
	f.tlsHost(f.agent.PackageVersions, "kexalgorithms "+withHybrid+"\n")
	if e := endpointOf(f.tlsPolicyNow(), "ssh"); e.State != "refused" || e.Reason != "not_reloaded" || !strings.Contains(e.Detail, "Job for sshd.service failed") {
		t.Errorf("ssh after the failed taking back: %+v", e)
	}
	if got := f.doctorCheck("post-quantum ssh"); !strings.HasPrefix(got, "warn: sshd was not reloaded") || !strings.HasSuffix(got, "mp ssl policy --pq on reloads it again") {
		t.Errorf("doctor after the failed taking back: %q", got)
	}

	f.agent.SetRestartFails("sshd.service", "")
	f.agent.SetActiveState("sshd.service", "")
	before := len(f.agent.ConfigSets())
	f.s.refreshTLSPolicy(f.ctx)
	if sets := f.agent.ConfigSets()[before:]; len(sets) != 1 || !sets[0].Force || sets[0].Files[0].Content != sshKexNone || !slices.Equal(sets[0].TryReload, []string{"sshd.service"}) {
		t.Errorf("the reload after the taking back: %+v", sets)
	}
	if v, _ := f.db.GetSetting(f.ctx, settingTLSSSHDError); v != "" {
		t.Errorf("the failure stays: %q", v)
	}
	if e := endpointOf(f.tlsPolicyNow(), "ssh"); e.State != "active" || e.Group != "mlkem768x25519-sha256" || e.Detail != "" {
		t.Errorf("ssh after the reload: %+v", e)
	}
}

// Only an sshd that runs is reloaded for the panel's drop-ins: the key
// exchange one and the SFTP one. An sshd an administrator stopped stays
// stopped and reads them at its next start; the state is recorded all the
// same.
func TestSSHDropInsReloadOnlyARunningSSHD(t *testing.T) {
	withOSRelease(t, "ID=rocky\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=9.7\nPRETTY_NAME=\"Rocky Linux 9.7 (Blue Onyx)\"\n")
	f := newSiteFixture(t)
	if err := os.WriteFile(f.s.cryptoPolicySSH, []byte("KexAlgorithms "+el9Kex+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.tlsHost(map[string]string{"openssl-libs": "1:3.5.1-4.el9_7", "openssh-server": "9.9p1-7.el9"}, "kexalgorithms "+el9Kex+"\n")
	f.agent.MissingPackages = map[string]bool{"nginx": true}
	f.agent.SetActiveState("sshd.service", "inactive")
	f.s.refreshTLSPolicy(f.ctx)
	if v, _ := f.db.GetSetting(f.ctx, settingSSHDKex); v != "written" {
		t.Errorf("not recorded: %q", v)
	}
	if err := f.s.ensureSSHConfig(f.ctx); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, set := range f.agent.ConfigSets() {
		if !slices.ContainsFunc(set.Files, func(fs agent.FileSpec) bool { return strings.HasPrefix(fs.Path, "/etc/ssh/sshd_config.d/") }) {
			continue
		}
		n++
		if !slices.Equal(set.TryReload, []string{"sshd.service"}) || len(set.Reload) != 0 || len(set.Restart) != 0 {
			t.Errorf("%s: %+v", set.Files[0].Path, set)
		}
	}
	if n != 2 {
		t.Errorf("%d sshd drop-ins applied", n)
	}
	if a := f.agent.UnitAction("sshd.service"); a != "" {
		t.Errorf("a stopped sshd got %q", a)
	}
}
