package api

import (
	"context"
	"fmt"
	"path"
	"strings"

	"monopanel/internal/apitypes"
	"monopanel/internal/render"
	"monopanel/internal/store"
)

// The backend of a proxy site is what nginx, which every account's sites
// share, passes the site's requests to. It is checked wherever it is stored
// (a site's creation in every mode, a change, a migration) and once more
// when a site becomes a proxy, the stored value included: a backend kept
// with another mode is rendered the moment the mode changes. Its form is
// render.CheckBackend's, for everyone. A unix socket lies in the account's
// own home, where the account's programs make it: nginx's user opens
// sockets the account may not, another account's application or a daemon of
// the host. An administrator may name one anywhere.

// checkBackend refuses a backend a request gives a site of the account with
// this home.
func checkBackend(backend, home string, admin bool) error {
	if err := render.CheckBackend(backend); err != nil {
		return err
	}
	if !admin && !backendAtHome(backend, home) {
		return fmt.Errorf("the backend's socket %s is outside the account's home %s: an account's site passes requests to a socket of its own there; only an administrator sets another", render.BackendSocket(backend), home)
	}
	if shared := sharedBackend(backend); !admin && shared != "" {
		return fmt.Errorf("%s is the port of %s, which the accounts of a server share and which answers no web requests: a site's backend is a port of the account's own application", backend, shared)
	}
	return nil
}

// backendAtHome tells whether a backend is a TCP one or a socket below home.
func backendAtHome(backend, home string) bool {
	sock := render.BackendSocket(backend)
	return sock == "" || strings.HasPrefix(path.Clean(sock), path.Clean(home)+"/")
}

// checkBackendChange is checkBackend for a change of a site: was the site
// before it, site after. The backend a site already passes to stays while
// other settings change, one outside the home that an administrator set
// too; in neither form it is refused whatever changes, since the site has
// nothing to pass to until it is set again.
func checkBackendChange(was, site *store.Site, home string, admin bool) error {
	kept := site.Backend == was.Backend
	if site.Backend == "" || (kept && site.Mode != store.ModeProxy) {
		return nil
	}
	return checkBackend(site.Backend, home, admin || (kept && was.Mode == store.ModeProxy))
}

// backendRefused is why a proxy site is served without its backend, nil for
// one whose backend nginx is given and for a site of another mode.
func backendRefused(site *store.Site) error {
	if site.Mode != store.ModeProxy {
		return nil
	}
	if err := render.CheckBackend(site.Backend); err != nil {
		return fmt.Errorf("the site passes no requests on and answers 503: its stored backend %q is not one nginx is given (%w); set it again: mp site set %s --backend <backend>", shown(site.Backend), err, site.Domain)
	}
	return nil
}

// backendsCheck is the doctor's "site backends" line, nil when there is
// nothing to say: the proxy sites whose stored backend nginx is not given,
// and those whose socket is outside their account's home — an
// administrator's choice, or one an account made before the panel held it
// to its home; they work on.
func (s *Server) backendsCheck(ctx context.Context) *apitypes.Check {
	sites, err := s.db.ListSites(ctx, 0)
	if err != nil {
		return nil
	}
	var refused, outside, shared []string
	for _, site := range sites {
		if site.Mode != store.ModeProxy || site.Status == store.SiteDeleting {
			continue
		}
		if backendRefused(site) != nil {
			refused = append(refused, site.Domain)
			continue
		}
		u, err := s.db.GetUserByID(ctx, site.UserID)
		if err != nil {
			continue
		}
		if !backendAtHome(site.Backend, s.homeOf(u)) {
			outside = append(outside, fmt.Sprintf("%s of %s → %s", site.Domain, u.Login, render.BackendSocket(site.Backend)))
		}
		if name := sharedBackend(site.Backend); name != "" {
			shared = append(shared, fmt.Sprintf("%s of %s → %s", site.Domain, u.Login, name))
		}
	}
	var parts []string
	if len(refused) > 0 {
		parts = append(parts, "the stored backend is not one nginx is given, so the site answers 503: "+strings.Join(shortList(refused, 10), ", ")+" (mp site set <domain> --backend <backend>)")
	}
	if len(outside) > 0 {
		parts = append(parts, "the backend is a socket outside the account's home, which only an administrator sets now: "+strings.Join(shortList(outside, 10), ", ")+" — it keeps working; where nobody chose it, give the site a socket in the home (mp site set <domain> --backend http://unix:<home>/…:)")
	}
	if len(shared) > 0 {
		parts = append(parts, "the backend is the port of a service the accounts share, which only an administrator sets now: "+strings.Join(shortList(shared, 10), ", ")+" — nginx connects there whoever the site belongs to; give the site the port of its own application (mp site set <domain> --backend http://127.0.0.1:<port>)")
	}
	if len(parts) == 0 {
		return nil
	}
	c := check("site backends", "warn", strings.Join(parts, "; "))
	return &c
}
