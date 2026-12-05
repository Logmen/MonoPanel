package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/apitypes"
	"monopanel/internal/render"
	"monopanel/internal/store"
)

const settingRealIP = "nginx.real_ip"

type realIPOutput struct {
	Body apitypes.RealIPSettings
}

type realIPInput struct {
	Body apitypes.RealIPSettings
}

// realIPSettings returns the stored trusted-proxy configuration.
func (s *Server) realIPSettings(ctx context.Context) apitypes.RealIPSettings {
	var set apitypes.RealIPSettings
	if v, err := s.db.GetSetting(ctx, settingRealIP); err == nil && v != "" {
		_ = json.Unmarshal([]byte(v), &set)
	}
	if set.From == nil {
		set.From = []string{}
	}
	return set
}

// realIPConf is the file of the trusted proxies.
func (s *Server) realIPConf() string {
	return path.Join(s.profile.Web().NginxConfDir, "monopanel", "http.d", "10-real-ip.conf")
}

// realIPWords name a change of the trusted proxies in the answers of
// nginxNotTaken.
var realIPWords = nginxWords{
	write:    "the write of the trusted proxies",
	rejected: "nginx rejected the trusted proxies (previous version restored)",
	written:  "nginx did not take the trusted proxies on reload, although nginx -t passed",
	removed:  "nginx did not take the configuration without the trusted proxies",
	stays:    "the new trusted proxies are still in place, and the stored setting says so",
	gone:     "the file of the trusted proxies stays removed",
}

// applyRealIP writes http.d/10-real-ip.conf with nginx -t and a reload of
// nginx. One that nginx does not take on the reload has the previous file
// put back (nginxNotTaken), and nginx takes its later reloads. The stored
// setting follows the file: saved after a change nginx took, and after one
// whose file could not go back. The caller holds realIPMu.
func (s *Server) applyRealIP(ctx context.Context, set apitypes.RealIPSettings) error {
	conf, err := s.render.Render("nginx/real-ip.conf.tmpl", render.RealIP{Cloudflare: set.Cloudflare, CloudflareRanges: render.CloudflareRanges, From: set.From})
	if err != nil {
		return err
	}
	file := s.realIPConf()
	prev, err := s.readNginxFile(file)
	if err != nil {
		return huma.Error502BadGateway("the trusted proxies were not changed: the panel cannot read " + file + ", which it would put back if nginx did not take the change: " + err.Error())
	}
	const origin = "stack:real-ip"
	if _, err := s.writeNginxFile(ctx, file, conf, origin, false); err != nil {
		holds, answer := s.nginxNotTaken(ctx, file, prev, conf, origin, err, realIPWords)
		if holds == nginxAsked {
			if serr := s.saveRealIP(ctx, set); serr != nil {
				return huma.Error422UnprocessableEntity(answer.Error() + "; saving the setting failed: " + serr.Error())
			}
		}
		return answer
	}
	return s.saveRealIP(ctx, set)
}

// saveRealIP stores the trusted proxies.
func (s *Server) saveRealIP(ctx context.Context, set apitypes.RealIPSettings) error {
	raw, _ := json.Marshal(set)
	return s.db.SetSetting(ctx, settingRealIP, string(raw))
}

func (s *Server) registerRealIP() {
	huma.Register(s.api, huma.Operation{
		OperationID: "nginx-real-ip-get", Method: http.MethodGet, Path: "/stack/nginx/real-ip", Summary: "Proxies trusted for the real client address", Tags: []string{"stack"}, Security: secured, Metadata: adminOnly,
	}, func(ctx context.Context, _ *struct{}) (*realIPOutput, error) {
		return &realIPOutput{Body: s.realIPSettings(ctx)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "nginx-real-ip-set", Method: http.MethodPut, Path: "/stack/nginx/real-ip", Summary: "Trust Cloudflare and/or custom proxies for the client address (nginx real_ip)", Tags: []string{"stack"}, Security: secured, Metadata: adminOnly,
	}, func(ctx context.Context, in *realIPInput) (*realIPOutput, error) {
		p := principalFrom(ctx)
		set := in.Body
		from, err := normalizeAllowFrom(set.From)
		if err != nil {
			return nil, huma.Error422UnprocessableEntity(err.Error())
		}
		set.From = from
		// One change at a time, from the file read to the setting saved, and
		// to its end whatever the client does (nginxRequestContext): a client
		// that left inside the wait for the reload would leave a file the
		// master refused, and the setting would not say what it holds.
		s.realIPMu.Lock()
		defer s.realIPMu.Unlock()
		ctx, cancel := nginxRequestContext(ctx)
		defer cancel()
		if err := s.applyRealIP(ctx, set); err != nil {
			var se huma.StatusError
			if errors.As(err, &se) {
				return nil, err
			}
			return nil, huma.Error502BadGateway(err.Error())
		}
		s.db.Audit(ctx, store.AuditEntry{Actor: p.Login, Action: "nginx.real_ip", Target: "nginx", IP: requestInfo(ctx).IP, Details: map[string]any{"cloudflare": set.Cloudflare, "from": set.From}})
		return &realIPOutput{Body: set}, nil
	})
}
