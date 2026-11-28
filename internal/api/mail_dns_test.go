package api

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"

	"monopanel/internal/store"
)

// mailDNSFixture is a panel with mail on mail.example.com and the mail domain
// example.com of alex, whose host has the addresses ips; the public DNS it
// reads answers from answers ("A mail.example.com" → values) and records
// every question.
func mailDNSFixture(t *testing.T, ips []string, answers map[string][]string) (*siteFixture, *store.MailDomain, func() []string) {
	t.Helper()
	f := newSiteFixture(t)
	f.s.SetHostIPs(func() []string { return ips })
	var mu sync.Mutex
	var asked []string
	f.s.SetRecordLookup(func(_ context.Context, name string, qtype uint16) ([]string, error) {
		q := dns.TypeToString[qtype] + " " + strings.TrimSuffix(name, ".")
		mu.Lock()
		asked = append(asked, q)
		mu.Unlock()
		return answers[q], nil
	})
	if err := f.s.saveMailConfig(f.ctx, mailConfig{Installed: true, Hostname: "mail.example.com"}); err != nil {
		t.Fatal(err)
	}
	owner, err := f.db.GetUserByLogin(f.ctx, "alex")
	if err != nil {
		t.Fatal(err)
	}
	d := &store.MailDomain{UserID: owner.ID, Name: "example.com", Active: true}
	if err := f.db.CreateMailDomain(f.ctx, d); err != nil {
		t.Fatal(err)
	}
	return f, d, func() []string { mu.Lock(); defer mu.Unlock(); return slices.Clone(asked) }
}

// The records name the server's public addresses — the ones of hostIPs, as
// sites and certificates use them — and leave out a private NIC beside them
// (a back-end network, a VPN, carrier NAT), which public DNS must not name.
// They ask the panel's own record lookup, not resolvers outside.
func TestMailDNSNamesThePublicAddressesOnly(t *testing.T) {
	f, d, asked := mailDNSFixture(t, []string{"10.0.0.5", "203.0.113.10", "100.64.1.2", "192.168.7.1"}, map[string][]string{
		"A mail.example.com":            {"203.0.113.10"},
		"MX example.com":                {"10 mail.example.com"},
		"PTR 10.113.0.203.in-addr.arpa": {"mail.example.com"},
		"TXT example.com":               {"v=spf1 mx a:mail.example.com -all"},
		"TXT _dmarc.example.com":        {"v=DMARC1; p=quarantine"},
		"PTR 5.0.0.10.in-addr.arpa":     {"wrong.example.net"},
	})
	out := f.s.mailDNS(f.ctx, d)
	if out.BehindNAT || !slices.Equal(out.IPv4, []string{"203.0.113.10"}) {
		t.Fatalf("addresses: %v, behind NAT %v", out.IPv4, out.BehindNAT)
	}
	byType := map[string]string{}
	for _, r := range out.Records {
		for _, private := range []string{"10.0.0.5", "100.64.1.2", "192.168.7.1"} {
			if strings.Contains(r.Name+" "+r.Value, private) {
				t.Errorf("%s %s names the private address %s: %q", r.Type, r.Name, private, r.Value)
			}
		}
		if r.Type != "TXT" {
			byType[r.Type] = r.Status
		}
	}
	if byType["A"] != "ok" || byType["MX"] != "ok" || byType["PTR"] != "ok" {
		t.Errorf("statuses: %v", byType)
	}
	if q := asked(); !slices.Contains(q, "PTR 10.113.0.203.in-addr.arpa") || slices.Contains(q, "PTR 5.0.0.10.in-addr.arpa") {
		t.Errorf("questions: %v", q)
	}
}

// A server with private addresses only is behind NAT: its records need the
// public address forwarded to it, which the panel cannot see. It suggests no
// private address for them, does not call a public A record a mismatch, and
// asks public DNS nothing about the reverse zone of a private address.
func TestMailDNSBehindNAT(t *testing.T) {
	f, d, asked := mailDNSFixture(t, []string{"10.14.16.162"}, map[string][]string{
		"A mail.example.com": {"198.51.100.7"},
	})
	out := f.s.mailDNS(f.ctx, d)
	if !out.BehindNAT || len(out.IPv4) != 0 {
		t.Fatalf("addresses: %v, behind NAT %v", out.IPv4, out.BehindNAT)
	}
	for _, r := range out.Records {
		if strings.Contains(r.Name+" "+r.Value, "10.14.16.162") {
			t.Errorf("%s %s names the private address: %q", r.Type, r.Name, r.Value)
		}
		switch r.Type {
		case "A":
			if r.Value != "" || r.Status != "unknown" || r.Found != "198.51.100.7" || !strings.Contains(r.Note, "10.14.16.162") || !strings.Contains(r.Note, "NAT") {
				t.Errorf("A record behind NAT: %+v", r)
			}
		case "PTR":
			if r.Status != "unknown" || !strings.Contains(r.Note, "NAT") {
				t.Errorf("PTR record behind NAT: %+v", r)
			}
		}
	}
	if out.OK {
		t.Error("an A record the panel cannot check is not all right yet")
	}
	for _, q := range asked() {
		if strings.HasPrefix(q, "PTR ") {
			t.Errorf("asked public DNS about a private reverse zone: %s", q)
		}
	}
}

func TestPublicIPv4s(t *testing.T) {
	in := []string{"203.0.113.10", "10.1.2.3", "172.16.0.9", "192.168.1.1", "100.64.0.1", "100.127.255.254", "127.0.0.1", "169.254.1.1", "185.253.8.5", "2001:db8::1", "bogus"}
	if got := publicIPv4s(in); !slices.Equal(got, []string{"203.0.113.10", "185.253.8.5"}) {
		t.Errorf("publicIPv4s = %v", got)
	}
}
