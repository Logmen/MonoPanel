package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// Per-site nginx customisation lives in sites/<domain>.d/custom.conf, which
// the generated server block includes; the panel never overwrites it.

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

// writeSiteCustom writes a site's custom directives (content; "" removes
// the file) with nginx -t and a reload of nginx.
func (s *Server) writeSiteCustom(ctx context.Context, file, content, origin string) error {
	web := s.profile.Web()
	if content == "" {
		_, err := s.agent.RemovePaths(ctx, &agent.RemovePathsRequest{Paths: []string{file}, Validate: [][]string{web.NginxCheckArgv}, Reload: []string{web.NginxService}})
		return err
	}
	_, err := s.agent.ApplyConfigSet(ctx, &agent.ApplyConfigSetRequest{
		Files: []agent.FileSpec{{Path: file, Content: content, Mode: 0o644}}, Validate: [][]string{web.NginxCheckArgv}, Reload: []string{web.NginxService}, Origin: origin,
	})
	return err
}

// siteChanged says whether a write of writeSiteCustom that failed changed
// the file first: its reload failed after it (the master kept its previous
// configuration: a port another program holds passes nginx -t, which binds
// none), or nginx -t refused the configuration without a removed file.
// nginx -t's refusal of a written file comes before anything changed: the
// agent put the file back.
func siteChanged(err error) bool {
	var ae *agent.Error
	return errors.As(err, &ae) && (strings.HasPrefix(ae.Message, "files applied but") || strings.HasPrefix(ae.Message, "paths removed but"))
}

// siteCustomWriteTimeout bounds a write of a site's custom directives with
// the putting back of the previous version after it: the reload's wait for
// a master that does not take it is 15 s or more (agent.NginxKeptConfig),
// and an agent that hangs must not hold the site's lock for ever.
var siteCustomWriteTimeout = 5 * time.Minute

// agentNoAnswer says whether err is the agent client's own — the call ran
// out of time or was cancelled, the agent could not be reached or went
// away in the middle — rather than an answer of the agent: what the agent
// did with the call then is not known.
func agentNoAnswer(err error) bool {
	var ae *agent.Error
	return errors.As(err, &ae) && ae.Status == 0
}

// siteCustomNotTaken is the answer to a write of a site's custom directives
// (asked; "" for their removal) that nginx did not take. One that changed
// the file has the previous version put back, with nginx -t and a reload,
// so that what the file holds is what nginx serves; the answer says what
// came of that. The panel never says a version was restored that was not:
// directives an administrator believes gone, which nginx refuses, would
// have every later reload of nginx refused, and its next start fail. A
// write the agent gave no answer to may have changed the file or not: the
// answer says that, and nothing is put back blindly.
func (s *Server) siteCustomNotTaken(ctx context.Context, cur *apitypes.SiteNginx, asked, origin string, err error) error {
	if agentNoAnswer(err) {
		return huma.Error502BadGateway("the agent gave no answer to the write of the directives (" + err.Error() + "): whether the file changed and nginx took it is not known; the site's nginx settings show what the file holds now")
	}
	if !siteChanged(err) {
		if asked == "" {
			return huma.Error422UnprocessableEntity(err.Error()) // nothing was removed
		}
		return huma.Error422UnprocessableEntity("nginx rejected the configuration (previous version restored): " + err.Error())
	}
	what := "nginx did not take the configuration on reload, although nginx -t passed"
	stays := "the new directives are still in place"
	if asked == "" {
		what, stays = "nginx did not take the configuration without the directives", "the directives stay removed"
	}
	rerr := s.writeSiteCustom(ctx, cur.CustomPath, cur.Custom, origin+":restore")
	switch {
	case rerr == nil:
		return huma.Error422UnprocessableEntity(what + " (previous version restored; nginx's error log says why): " + err.Error())
	case siteChanged(rerr):
		return huma.Error422UnprocessableEntity(what + "; the previous version is back in place, but nginx did not take that reload either (nginx's error log says why): " + err.Error() + "; " + rerr.Error())
	case agentNoAnswer(rerr):
		return huma.Error422UnprocessableEntity(what + ", and the agent gave no answer to putting the previous version back: which version the file holds now is not known (the site's nginx settings show it): " + err.Error() + "; " + rerr.Error())
	}
	return huma.Error422UnprocessableEntity(what + ", and putting the previous version back failed: " + stays + ": " + err.Error() + "; " + rerr.Error())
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
		// From here on the change runs to its end whatever the client does.
		// A reload that the master does not take is waited for 15 s and
		// more; a client that leaves inside that wait (a page reloaded, a
		// tab closed, Ctrl-C) would cancel the agent's call, whose wait then
		// ends as if nginx took it, and the previous version would not go
		// back: directives the master refuses would stay in custom.conf, and
		// every later reload of nginx would be refused.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), siteCustomWriteTimeout)
		defer cancel()
		content := strings.ReplaceAll(in.Body.Custom, "\r\n", "\n")
		origin := "site:" + site.Domain + ":custom"
		if strings.TrimSpace(content) == "" {
			if cur.Custom != "" {
				if err := s.writeSiteCustom(ctx, cur.CustomPath, "", origin); err != nil {
					return nil, s.siteCustomNotTaken(ctx, cur, "", origin, err)
				}
			}
		} else {
			if !strings.HasSuffix(content, "\n") {
				content += "\n"
			}
			if err := s.writeSiteCustom(ctx, cur.CustomPath, content, origin); err != nil {
				// The agent's own check of the content says no before nginx
				// ever sees it (nothing was written).
				var ae *agent.Error
				if errors.As(err, &ae) && ae.Status == http.StatusForbidden {
					return nil, huma.Error422UnprocessableEntity("the panel does not take these directives (nothing was changed): " + err.Error())
				}
				return nil, s.siteCustomNotTaken(ctx, cur, content, origin, err)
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
