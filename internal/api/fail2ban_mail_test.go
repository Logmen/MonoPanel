package api

import (
	"net/http"
	"os/user"
	"strings"
	"testing"

	"monopanel/internal/agent/confcheck"
	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// postfixUser has the host's postfix user be uid, or be missing ("").
func postfixUser(t *testing.T, uid string) {
	t.Helper()
	prev := lookupSystemUser
	t.Cleanup(func() { lookupSystemUser = prev })
	lookupSystemUser = func(name string) (*user.User, error) {
		if name == "postfix" && uid != "" {
			return &user.User{Username: name, Uid: uid}, nil
		}
		return nil, user.UnknownUserError(name)
	}
}

// jail is a section of the jails the fake agent holds, "" when they have
// none of that name.
func (f *siteFixture) jail(name string) string {
	f.t.Helper()
	text, ok := f.agent.File(fail2banJailPath)
	if !ok {
		f.t.Fatal("jail file not written")
	}
	_, rest, ok := strings.Cut(text, "\n["+name+"]\n")
	if !ok {
		return ""
	}
	section, _, _ := strings.Cut(rest, "\n[")
	return section
}

func (f *siteFixture) wantMailJails(when string) {
	f.t.Helper()
	const ports = "port = 110,143,465,587,993,995,4190\n"
	// An administrator's own jails in jail.local keep their settings: it is
	// read before the panel's file.
	for _, name := range []string{"dovecot", "postfix", "postfix-sasl"} {
		if section := f.jail(name); section != "" {
			f.t.Errorf("%s: the panel sets the distribution's jail %s:\n%s", when, name, section)
		}
	}
	for name, want := range map[string][]string{
		"monopanel-dovecot": {"enabled = true\n", ports, "filter = monopanel-dovecot\n", "journalmatch = _SYSTEMD_UNIT=dovecot.service\n"},
		"monopanel-postfix": {"enabled = true\n", ports, "filter = monopanel-postfix[mode=auth]\n", "journalmatch = _UID=111\n"},
	} {
		for _, line := range want {
			if section := f.jail(name); !strings.Contains(section, line) {
				f.t.Errorf("%s: the jail %s lacks %q:\n%s", when, name, line, section)
			}
		}
	}
	for _, name := range fail2banFilters {
		if _, ok := f.agent.File("/etc/fail2ban/filter.d/" + name + ".conf"); !ok {
			f.t.Errorf("%s: no filter %s", when, name)
		}
	}
}

func (f *siteFixture) noMailJails(when string) {
	f.t.Helper()
	for _, name := range []string{"monopanel-dovecot", "monopanel-postfix"} {
		if section := f.jail(name); section != "" {
			f.t.Errorf("%s: a jail %s:\n%s", when, name, section)
		}
	}
}

// The sign-ins to the mailboxes get their jails whichever of the mail server
// and fail2ban is installed first, and on a host that had both from an older
// version, at the first start.
func TestFail2banMailJails(t *testing.T) {
	postfixUser(t, "111")
	t.Run("mail first", func(t *testing.T) {
		f := newMailFixture(t)
		if _, ok := f.agent.File(fail2banJailPath); ok {
			t.Fatal("jails without fail2ban")
		}
		f.installFail2ban(t)
		f.wantMailJails("fail2ban after mail")
	})
	t.Run("fail2ban first", func(t *testing.T) {
		f := mailHostFixture(t, "")
		f.installFail2ban(t)
		f.noMailJails("without mail")
		if job := f.installMail(map[string]any{"hostname": "mail.example.com"}); job.Status != store.JobDone {
			t.Fatalf("mail.install: %s %s", job.Status, job.Error)
		}
		f.wantMailJails("mail after fail2ban")
	})
	t.Run("an older version had both", func(t *testing.T) {
		f := newMailFixture(t)
		if err := f.db.SetSetting(f.ctx, settingFail2ban, "installed"); err != nil {
			t.Fatal(err)
		}
		f.s.refreshFail2ban(f.ctx)
		f.wantMailJails("the first start")
	})
	t.Run("no postfix user", func(t *testing.T) {
		postfixUser(t, "")
		f := newMailFixture(t)
		f.installFail2ban(t)
		if f.jail("monopanel-dovecot") == "" || f.jail("monopanel-postfix") != "" {
			t.Errorf("jails:\n%s\n%s", f.jail("monopanel-dovecot"), f.jail("monopanel-postfix"))
		}
	})
}

// fail2ban only recommends nftables, and apt installs no recommendations
// here: the package is asked for by name.
func TestFail2banInstallsNft(t *testing.T) {
	f := newSiteFixture(t)
	f.agent.NotInstalled = map[string]bool{"nftables": true}
	f.installFail2ban(t)
	if f.agent.NotInstalled["nftables"] {
		t.Error("fail2ban was installed without nftables")
	}
}

// A fail2ban an older version installed on Debian gets nft at the panel's
// start: without it no jail closes a port. One the administrator removed
// since leaves the packages alone, whatever the setting says.
func TestTheStartGivesFail2banNft(t *testing.T) {
	f := newSiteFixture(t)
	if err := f.db.SetSetting(f.ctx, settingFail2ban, "installed"); err != nil {
		t.Fatal(err)
	}
	_, pkg := f.s.fail2banPackages()
	// Nor is there a service whose guard needs nft (service_access.go).
	f.hostWithout("nftables", pkg, "memcached", "sphinxsearch")
	f.s.startupRefresh(f.ctx)
	if !f.agent.NotInstalled["nftables"] {
		t.Error("nftables was installed for a fail2ban that is not there")
	}
	f.hostWithout("nftables", "memcached", "sphinxsearch")
	f.s.startupRefresh(f.ctx)
	if f.agent.NotInstalled["nftables"] {
		t.Error("fail2ban is left without nft")
	}
}

// The host's own addresses, which its sites sign in to the mailboxes from,
// are never banned and stay out of postfix's limits per client.
func TestOwnAddressesAreLeftOutOfTheLimits(t *testing.T) {
	postfixUser(t, "111")
	f := newMailFixtureOn(t, nil, func(f *siteFixture) {
		f.s.SetHostIPs(func() []string { return []string{"127.0.0.1", "203.0.113.10"} })
		f.s.SetHostIPv6s(func() []string { return []string{"2001:db8::10"} })
	})
	f.installFail2ban(t)
	jail, _ := f.agent.File(fail2banJailPath)
	if want := "\nignoreip = 127.0.0.1/8 ::1 203.0.113.10 2001:db8::10\n"; !strings.Contains(jail, want) {
		t.Errorf("the jails lack %q:\n%s", want, jail)
	}
	main, _ := f.agent.File("/etc/postfix/main.cf")
	if want := "\nsmtpd_client_auth_rate_limit = 60\nsmtpd_client_event_limit_exceptions = $mynetworks 203.0.113.10 [2001:db8::10]\n"; !strings.Contains(main, want) {
		t.Errorf("main.cf lacks %q:\n%s", want, main)
	}
}

// An IPv6 address the router gives after the jails were written joins them
// at the end of the start-up refresh or within the hour; the same addresses
// write nothing.
func TestJailsFollowTheHostsAddresses(t *testing.T) {
	f := newSiteFixture(t)
	f.s.SetHostIPs(func() []string { return []string{"203.0.113.10"} })
	f.s.SetHostIPv6s(func() []string { return nil })
	f.installFail2ban(t)
	sets := len(f.agent.ConfigSets())
	f.s.followFail2banAddrs(f.ctx)
	if got := f.agent.ConfigSets()[sets:]; len(got) > 0 {
		t.Fatalf("written again for the same addresses: %+v", got)
	}
	f.s.SetHostIPv6s(func() []string { return []string{"2001:db8::10"} })
	f.s.refreshed.Store(true)
	f.s.retryMoves(f.ctx)
	if jail, _ := f.agent.File(fail2banJailPath); !strings.Contains(jail, "\nignoreip = 127.0.0.1/8 ::1 203.0.113.10 2001:db8::10\n") {
		t.Errorf("the address that came is not in the jails:\n%s", jail)
	}
}

// The same at the end of the start-up refresh itself: the address comes once
// a later step than the jails' own (closeMailTables) is through.
func TestTheStartFollowsAnAddressThatComesLate(t *testing.T) {
	postfixUser(t, "111")
	f := newMailFixture(t)
	f.agent.StatWritten = true
	f.s.SetHostIPs(func() []string { return []string{"203.0.113.10"} })
	f.s.SetHostIPv6s(func() []string { return nil })
	f.installFail2ban(t)
	table := postfixMapsDir + "/mailboxes"
	f.agent.Chmod(table, 0o644)
	f.s.SetHostIPv6s(func() []string {
		if spec, _ := f.agent.FileSpec(table); spec.Mode != confcheck.DaemonTableMode {
			return nil
		}
		return []string{"2001:db8::10"}
	})
	f.s.startupRefresh(f.ctx)
	if jail, _ := f.agent.File(fail2banJailPath); !strings.Contains(jail, "\nignoreip = 127.0.0.1/8 ::1 203.0.113.10 2001:db8::10\n") {
		t.Errorf("the address that came during the start is not in the jails:\n%s", jail)
	}
}

// The limit of recipients an hour goes to the mail policy; it is off until
// set, a change of another setting keeps it, and 0 lifts it.
func TestMailSendLimit(t *testing.T) {
	f := newMailFixture(t)
	limit := func(when string, want int) {
		t.Helper()
		var st apitypes.MailStatus
		f.call(http.MethodGet, "/mail", nil, http.StatusOK, &st)
		if got := readPolicy(f).HourlyRecipients; got != want || st.SendLimit != want {
			t.Errorf("%s: the policy says %d, the status %d, want %d", when, got, st.SendLimit, want)
		}
	}
	limit("after the install", 0)
	f.call(http.MethodPut, "/mail/settings", map[string]any{"send_limit": 300}, http.StatusOK, nil)
	limit("set", 300)
	f.call(http.MethodPut, "/mail/settings", map[string]any{"max_size_mb": 30}, http.StatusOK, nil)
	limit("another setting changed", 300)
	for _, n := range []int{-1, 1000001} {
		f.call(http.MethodPut, "/mail/settings", map[string]any{"send_limit": n}, http.StatusUnprocessableEntity, nil)
	}
	limit("after refusals", 300)
	f.call(http.MethodPut, "/mail/settings", map[string]any{"send_limit": 0}, http.StatusOK, nil)
	limit("lifted", 0)
}
