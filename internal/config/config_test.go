package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadMissingGivesDefaults(t *testing.T) {
	cfg, err := Load(filepath.Join(t.TempDir(), "nope.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Web.Listen != ":8443" || cfg.DBPath() != "/var/lib/monopanel/panel.db" {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
}

func TestLoadPartialFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.yaml")
	os.WriteFile(p, []byte("data_dir: /tmp/mp\nweb:\n  listen: \"127.0.0.1:9443\"\n"), 0o600)
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DataDir != "/tmp/mp" || cfg.Web.Listen != "127.0.0.1:9443" {
		t.Fatalf("overrides not applied: %+v", cfg)
	}
	if cfg.RunDir != "/run/monopanel" || cfg.Jobs.Workers != 2 {
		t.Fatalf("defaults lost: %+v", cfg)
	}
	if cfg.APISocket() != "/run/monopanel/api.sock" || cfg.DBPath() != "/tmp/mp/panel.db" {
		t.Fatalf("derived paths wrong: %s %s", cfg.APISocket(), cfg.DBPath())
	}
}

func TestSaveRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "c.yaml")
	cfg := Default()
	cfg.Web.Hostname = "panel.example.com"
	if err := cfg.Save(p); err != nil {
		t.Fatal(err)
	}
	back, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if back.Web.Hostname != "panel.example.com" || len(back.WritePrefixes()) != len(DefaultAllowedWritePrefixes) {
		t.Fatalf("round trip lost data: %+v", back)
	}
	back.Agent.ExtraWritePrefixes = []string{"/opt/custom/"}
	if n := len(back.WritePrefixes()); n != len(DefaultAllowedWritePrefixes)+1 {
		t.Fatalf("extras not appended: %d", n)
	}
	back.Agent.MailFilterUsers = []string{"debian-spamd"}
	if err := back.Save(p); err != nil {
		t.Fatal(err)
	}
	if again, err := Load(p); err != nil || len(again.Agent.MailFilterUsers) != 1 || again.Agent.MailFilterUsers[0] != "debian-spamd" {
		t.Fatalf("mail filter users: %v %v", again.Agent.MailFilterUsers, err)
	}
}

// The configuration history is root's, in the agent's own directory, not
// below the data directory the API owns; the write allow-list holds neither
// systemd's unit directory nor that data directory, nor systemd-tmpfiles'
// configuration.
func TestAgentStateAndAllowList(t *testing.T) {
	cfg := Default()
	if cfg.AgentStateDir() != "/var/lib/monopanel-agent" || cfg.ConfHistoryDir() != "/var/lib/monopanel-agent/confhistory" {
		t.Fatalf("defaults: %s %s", cfg.AgentStateDir(), cfg.ConfHistoryDir())
	}
	if cfg.LegacyConfHistoryDir() != "/var/lib/monopanel/confhistory" {
		t.Fatalf("legacy: %s", cfg.LegacyConfHistoryDir())
	}
	cfg.Agent.StateDir = "/srv/agent"
	if cfg.ConfHistoryDir() != "/srv/agent/confhistory" {
		t.Fatalf("override: %s", cfg.ConfHistoryDir())
	}
	for _, pre := range DefaultAllowedWritePrefixes {
		if strings.HasPrefix(pre, "/etc/systemd") || strings.HasPrefix(pre, "/var/lib/monopanel/") || pre == "/var/lib/monopanel" || strings.HasPrefix(pre, "/etc/tmpfiles.d") {
			t.Errorf("on the allow-list: %s", pre)
		}
	}
}

// A file that does not name a term — every one written before there were any —
// has the default; 0 is a value of its own.
func TestKeepDays(t *testing.T) {
	for file, want := range map[string][2]int{
		"":                        {180, 365},
		"# nothing is set here\n": {180, 365},
		"jobs:\n  workers: 4\nlog:\n  level: debug\n  audit_file: none\n": {180, 365},
		"jobs:\n  keep_days: 0\n":                                 {0, 365},
		"log:\n  audit_keep_days: 0\n":                            {180, 0},
		"jobs:\n  keep_days: 5\nlog:\n  audit_keep_days: 99999\n": {MinKeepDays, MaxKeepDays},
		"jobs:\n  keep_days: -1\n":                                {180, 365},
	} {
		p := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(p, []byte(file), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(p)
		if err != nil {
			t.Fatal(err)
		}
		if got := [2]int{cfg.Jobs.KeepDays, cfg.Log.AuditKeepDays}; got != want {
			t.Errorf("%q: %v, want %v", file, got, want)
		}
	}
	out, changed, err := EditPanelKeys([]byte("jobs:\n  workers: 4\n"), map[string]string{KeyJobsKeep: "90", KeyAuditKeep: "0"})
	if err != nil || strings.Join(changed, " ") != "log.audit_keep_days jobs.keep_days" || !strings.Contains(string(out), "keep_days: 90\n") || !strings.Contains(string(out), "audit_keep_days: 0\n") {
		t.Fatalf("%v %v\n%s", changed, err, out)
	}
}
