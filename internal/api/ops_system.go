package api

import (
	"context"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/agent/confcheck"
	"monopanel/internal/apitypes"
	"monopanel/internal/buildinfo"
	"monopanel/internal/store"
	"monopanel/internal/systemd"
)

type healthOutput struct {
	Body apitypes.Health
}

type statusOutput struct {
	Body apitypes.SystemStatus
}

// knownUnits are the units GET /system/status (mp status, the dashboard)
// and GET /services report. The accounts' own units — their Apaches
// (monopanel-apache@<login>), their php-fpm
// (monopanel-php<branch>-fpm@<login>), their Valkey instances
// (monopanel-valkey-<login>-<purpose>) — carry the account's login in their
// names, and /system/status answers every account that signed in: an
// account gets its own alone (it sees no other account's sites or databases
// either), an administrator all of them.
func (s *Server) knownUnits(ctx context.Context, p *principal) []string {
	mine := func(login string) bool {
		return p != nil && (p.Role == store.RoleAdmin || (p.Login != "" && login == p.Login))
	}
	web := s.profile.Web()
	units := []string{"monopanel-agent.service", web.NginxService}
	// The accounts' Apaches (monopanel-apache@<login>) stand for Apache: the
	// distribution's apache2.service serves no site of the panel.
	for _, unit := range s.apacheUnits(ctx) {
		if login, ok := confcheck.ApacheInstanceLoginOf(unit); ok && mine(login) {
			units = append(units, unit)
		}
	}
	if s.profile.Family() == "rhel" {
		units = append(units, "mysqld.service")
	} else {
		units = append(units, "mysql.service")
	}
	if versions, err := s.db.ListPHPVersions(ctx); err == nil {
		for _, v := range versions {
			if v.Status == store.PHPInstalled {
				units = append(units, v.FPMService)
			}
		}
	}
	// The php-fpm the accounts have of their own beside the branches'.
	if owns, err := s.ownFPMs(ctx, ""); err == nil {
		for _, own := range owns {
			if mine(own.Account) {
				units = append(units, own.FPMService)
			}
		}
	}
	// memcached, Sphinx and the accounts' Valkey instances, which sites
	// depend on: a stopped one shows on the dashboard and in mp status.
	return append(units, s.toolUnits(ctx, mine)...)
}

func (s *Server) registerSystem() {
	huma.Register(s.api, huma.Operation{
		OperationID: "health", Method: http.MethodGet, Path: "/health", Summary: "Liveness (public)", Tags: []string{"system"},
	}, func(ctx context.Context, _ *struct{}) (*healthOutput, error) {
		// Версию видит только вошедший: анониму она не нужна, а сканеру
		// говорит, какие уязвимости примерять. Живость — всем.
		h := apitypes.Health{Status: "ok", Time: time.Now()}
		if principalFrom(ctx) != nil {
			h.Version = buildinfo.Version
		}
		return &healthOutput{Body: h}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "system-status", Method: http.MethodGet, Path: "/system/status", Summary: "Panel, host and service status", Tags: []string{"system"}, Security: secured,
	}, func(ctx context.Context, _ *struct{}) (*statusOutput, error) {
		out := &statusOutput{}
		out.Body.Panel = apitypes.PanelStatus{Version: buildinfo.Version, UptimeSeconds: time.Since(s.started).Seconds(), ListenVia: s.listenViaName()}
		out.Body.Panel.SchemaVersion, _ = s.db.SchemaVersion(ctx)
		// An account counts the jobs it finds in its list (GET /jobs); how
		// many accounts there are and what theirs do is none of its business.
		p := principalFrom(ctx)
		admin := p.Role == store.RoleAdmin
		if admin {
			out.Body.Panel.Jobs, _ = s.db.CountJobs(ctx)
			out.Body.Panel.Users, _ = s.db.CountUsers(ctx)
		} else {
			out.Body.Panel.Jobs, _ = s.db.CountJobsOf(ctx, p.Login)
		}
		if out.Body.Panel.Jobs == nil {
			out.Body.Panel.Jobs = map[string]int{}
		}
		if out.Body.Panel.Users == nil {
			out.Body.Panel.Users = map[string]int{}
		}
		actx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		ping, err := s.agent.Ping(actx)
		if err != nil {
			out.Body.Panel.AgentError = "the panel's agent does not answer"
			if admin {
				out.Body.Panel.AgentError = err.Error()
			}
			return out, nil
		}
		out.Body.Panel.AgentOK = ping.OK
		out.Body.Panel.AgentVersion = ping.Version
		if info, err := s.agent.SystemInfo(actx); err == nil {
			out.Body.Host = info
		}
		for _, unit := range s.knownUnits(actx, p) {
			res, err := s.agent.Service(actx, unit, "status")
			if err != nil {
				out.Body.Services = append(out.Body.Services, systemd.Status{Unit: unit, LoadState: "unknown", ActiveState: "unknown"})
				continue
			}
			out.Body.Services = append(out.Body.Services, res.Status)
		}
		return out, nil
	})
}
