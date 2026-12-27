package api

import (
	"net/http"
	"path"
	"testing"

	"monopanel/internal/apitypes"
	"monopanel/internal/osprofile"
	"monopanel/internal/store"
)

// What names every account's sites and addresses is not for the accounts to
// read: the jails and the firewall's table are root's alone, a site's pool
// and the log rotation root's and its group's. The server blocks are closed
// by their directory (internal/agent/conf_modes.go).
func TestGeneratedConfigurationIsNotWorldReadable(t *testing.T) {
	f := newSiteFixture(t)
	f.createSite(map[string]any{"domain": "shop.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	f.installFail2ban(t)
	// an account the panel provisions brings the log rotation
	var created apitypes.UserWithJob
	f.call(http.MethodPost, "/users", map[string]any{"login": "bob"}, http.StatusAccepted, &created)
	if job := f.waitJob(created.JobID); job.Status != store.JobDone {
		t.Fatalf("provision: %s %s", job.Status, job.Error)
	}
	if code, detail := fwCall(f, http.MethodPost, "/firewall/enable", nil); code != 200 {
		t.Fatalf("enable: %d %q", code, detail)
	}
	for p, want := range map[string]uint32{
		fail2banJailPath:  0o600,
		fail2banPortsPath: 0o600,
		nftRulesPath:      0o600,
		siteLogrotatePath: 0o640,
		path.Join(osprofile.PHP(f.s.profile, "8.4").PoolDir, "shop.example.com.conf"): 0o640,
	} {
		if spec, ok := f.agent.FileSpec(p); !ok || spec.Mode != want {
			t.Errorf("%s: written %v, mode %#o, want %#o", p, ok, spec.Mode, want)
		}
	}
}
