package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path"
	"strings"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// Per-site nginx customisation lives in sites/<domain>.d/custom.conf, which
// the generated server block includes; the panel never overwrites it, and
// changes only the name of the site's own PHP socket there (customPoolMoved).

const customConfName = "custom.conf"

type siteNginxOutput struct {
	Body apitypes.SiteNginx
}

type siteNginxInput struct {
	Domain string `path:"domain"`
	Body   apitypes.SiteNginxRequest
}

type sitePHPOutput struct {
	Body apitypes.SitePHP
}

func (s *Server) siteNginx(ctx context.Context, site *store.Site) (*apitypes.SiteNginx, error) {
	user, err := s.db.GetUserByID(ctx, site.UserID)
	if err != nil {
		return nil, err
	}
	l := s.layoutFor(site, user)
	out := &apitypes.SiteNginx{ConfigPath: l.nginxConf, IncludeDir: l.nginxDir, CustomPath: path.Join(l.nginxDir, customConfName), Others: []string{}}
	if b, err := os.ReadFile(s.hostPath(l.nginxConf)); err == nil {
		out.Generated = string(b)
	}
	if b, err := os.ReadFile(s.hostPath(out.CustomPath)); err == nil {
		out.Custom = string(b)
	}
	if entries, err := os.ReadDir(s.hostPath(l.nginxDir)); err == nil {
		for _, e := range entries {
			if n := e.Name(); strings.HasSuffix(n, ".conf") && n != customConfName {
				out.Others = append(out.Others, n)
			}
		}
	}
	return out, nil
}

// siteCustomWords name a change of a site's custom directives in the
// answers of nginxNotTaken.
var siteCustomWords = nginxWords{
	write: "the write of the directives", where: "the site's nginx settings show",
	rejected: "nginx rejected the configuration (previous version restored)",
	written:  "nginx did not take the configuration on reload, although nginx -t passed",
	removed:  "nginx did not take the configuration without the directives",
	stays:    "the new directives are still in place", gone: "the directives stay removed",
}

func (s *Server) registerSiteNginx() {
	huma.Register(s.api, huma.Operation{
		OperationID: "sites-nginx-get", Method: http.MethodGet, Path: "/sites/{domain}/nginx", Summary: "Generated nginx server block and the custom directives file of a site", Tags: []string{"sites"}, Security: secured,
	}, func(ctx context.Context, in *siteDomainInput) (*siteNginxOutput, error) {
		site, err := s.loadSiteFor(ctx, in.Domain)
		if err != nil {
			return nil, err
		}
		out, err := s.siteNginx(ctx, site)
		if err != nil {
			return nil, err
		}
		return &siteNginxOutput{Body: *out}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "sites-nginx-set", Method: http.MethodPut, Path: "/sites/{domain}/nginx", Summary: "Write custom nginx directives of a site (validated with nginx -t, rolled back on error)", Tags: []string{"sites"}, Security: secured, Metadata: adminOnly,
	}, func(ctx context.Context, in *siteNginxInput) (*siteNginxOutput, error) {
		p := principalFrom(ctx)
		site, err := s.loadSiteFor(ctx, in.Domain)
		if err != nil {
			return nil, err
		}
		if err := s.siteStays(ctx, site); err != nil {
			return nil, err
		}
		// The file is written under the site's lock, with the site read again
		// under it: the removal of the site's configuration takes the lock
		// (removeSiteConfig), and the removal's mark comes before it. One
		// asked for since the read above is refused here; one asked for later
		// waits and takes the file away with <domain>.d. Written after that,
		// the file would outlive the site and be included by the next site of
		// that domain.
		if s.beforeChangeWrite != nil {
			s.beforeChangeWrite()
		}
		defer s.lockSite(site.ID)()
		if site, err = s.db.GetSite(ctx, site.ID); errors.Is(err, store.ErrNotFound) {
			return nil, huma.Error404NotFound("site not found")
		} else if err != nil {
			return nil, err
		}
		if err := s.siteStays(ctx, site); err != nil {
			return nil, err
		}
		cur, err := s.siteNginx(ctx, site)
		if err != nil {
			return nil, err
		}
		// What goes back when nginx does not take the change. siteNginx
		// shows a file it cannot read as empty: put back, that would remove
		// the directives someone wrote there by hand (root, umask 077), and
		// the answer would say "restored".
		prev, err := s.readNginxFile(cur.CustomPath)
		if err != nil {
			return nil, huma.Error502BadGateway("the directives were not changed: the panel cannot read " + cur.CustomPath + ", which it would put back if nginx did not take the change: " + err.Error())
		}
		// From here on the change runs to its end whatever the client does
		// (nginxRequestContext): directives the master refuses would stay
		// in custom.conf, and every later reload of nginx would be refused.
		ctx, cancel := nginxRequestContext(ctx)
		defer cancel()
		content := strings.ReplaceAll(in.Body.Custom, "\r\n", "\n")
		origin := "site:" + site.Domain + ":custom"
		if strings.TrimSpace(content) == "" {
			if prev != "" {
				if _, err := s.writeNginxFile(ctx, cur.CustomPath, "", origin, false); err != nil {
					_, answer := s.nginxNotTaken(ctx, cur.CustomPath, prev, "", origin, err, siteCustomWords)
					return nil, answer
				}
			}
		} else {
			if !strings.HasSuffix(content, "\n") {
				content += "\n"
			}
			if _, err := s.writeNginxFile(ctx, cur.CustomPath, content, origin, false); err != nil {
				// The agent's own check of the content says no before nginx
				// ever sees it (nothing was written).
				var ae *agent.Error
				if errors.As(err, &ae) && ae.Status == http.StatusForbidden {
					return nil, huma.Error422UnprocessableEntity("the panel does not take these directives (nothing was changed): " + err.Error())
				}
				_, answer := s.nginxNotTaken(ctx, cur.CustomPath, prev, content, origin, err, siteCustomWords)
				return nil, answer
			}
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "site.nginx", Target: site.Domain, IP: requestInfo(ctx).IP, Details: map[string]any{"bytes": len(content)}})
		out, err := s.siteNginx(ctx, site)
		if err != nil {
			return nil, err
		}
		return &siteNginxOutput{Body: *out}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "sites-php-get", Method: http.MethodGet, Path: "/sites/{domain}/php", Summary: "PHP settings the panel writes into a site's pool (panel defaults, server-wide, preset, site) and the keys a site may set", Tags: []string{"sites"}, Security: secured,
	}, func(ctx context.Context, in *siteDomainInput) (*sitePHPOutput, error) {
		site, err := s.loadSiteFor(ctx, in.Domain)
		if err != nil {
			return nil, err
		}
		// A proxy site has no pool: the PHP version and settings it keeps
		// for a switch back are nobody's now, and the pool file is not there.
		if site.Mode == store.ModeProxy {
			return nil, huma.Error422UnprocessableEntity(fmt.Sprintf("%s is a proxy site (nginx → %s): it has no PHP pool and no PHP settings", site.Domain, site.Backend))
		}
		user, err := s.db.GetUserByID(ctx, site.UserID)
		if err != nil {
			return nil, err
		}
		l := s.layoutFor(site, user)
		out := apitypes.SitePHP{Version: site.PHPVersion, PoolPath: l.poolConf, Socket: l.socket, Allowed: allowedKeysSorted(),
			Values: s.sitePHPValues(ctx, site, s.certForSite(ctx, site) != nil)}
		return &sitePHPOutput{Body: out}, nil
	})
}
