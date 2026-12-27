package api

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"monopanel/internal/acme"
	"monopanel/internal/apitypes"
)

// What SetOutbound is given carries every request to another machine, those of
// the clients with a transport of their own included: the certificate
// authorities, the panel's updates and a migration's source. A source over
// ssh, which no round tripper can carry, is refused before a connection: the
// listener here would see one.
func TestSetOutboundCarriesEveryRequest(t *testing.T) {
	prevFetch, prevProbe := fetchClient, repoProbeClient
	t.Cleanup(func() { outbound, fetchClient, repoProbeClient = nil, prevFetch, prevProbe })
	var asked []string
	SetOutbound(roundTrip(func(r *http.Request) (*http.Response, error) {
		asked = append(asked, r.URL.Host)
		return nil, errors.New("no network here")
	}))
	fx := newSiteFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	reached := make(chan struct{}, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			_ = c.Close()
			reached <- struct{}{}
		}
	}()

	update, err := fx.s.updateClient(updateConfig{Repo: "owner/name", API: "https://updates.example.net"})
	if err != nil {
		t.Fatal(err)
	}
	update.RetryDelay = time.Millisecond
	source, err := newMigrateHTTP(apitypes.MigrationSourceRequest{Source: "https://panel.example.net:8443", Token: "x", Scope: "user:alex", Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		host string
		ask  func() error
	}{
		{"updates.example.net", func() error { _, err := update.Latest(ctx, "stable"); return err }},
		{"panel.example.net:8443", func() error {
			res, err := source.get(ctx, "/migrate/plan", nil)
			if err == nil {
				res.Body.Close()
			}
			return err
		}},
		{"ca.example.net", func() error {
			_, err := fx.s.acme.Issue(ctx, acme.IssueRequest{Names: []string{"example.com"}, Email: "admin@example.com", Directory: "https://ca.example.net/directory"})
			return err
		}},
		{"", func() error { _, err := dialSSH(ctx, "root@"+ln.Addr().String(), "x", "", ""); return err }},
	} {
		asked = nil
		err := c.ask()
		if err == nil {
			t.Errorf("%s: answered without a network", c.host)
			continue
		}
		if c.host == "" {
			if !strings.Contains(err.Error(), "makes no connections of its own") {
				t.Errorf("ssh: %v", err)
			}
			continue
		}
		if !strings.Contains(err.Error(), "no network here") || len(asked) == 0 || asked[0] != c.host {
			t.Errorf("%s: asked %v, %v", c.host, asked, err)
		}
	}
	select {
	case <-reached:
		t.Error("the ssh source was connected to")
	case <-time.After(50 * time.Millisecond):
	}
}
