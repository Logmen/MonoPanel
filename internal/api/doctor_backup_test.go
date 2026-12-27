package api

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/resticrepo"
	"monopanel/internal/store"
)

// The doctor names every target restic would not run for — the agent holds
// the files its variables name to rules an older panel did not have — with
// commands that mend it: after them the target's backups run, its other
// variables and the repository's password as they were.
func TestDoctorRefusedBackupTargets(t *testing.T) {
	f := newSiteFixture(t)
	r := &resticCalls{}
	var envs [][]string
	f.agent.ToolHook = func(req agent.ToolRequest) *agent.ToolResponse {
		envs = append(envs, req.Env)
		return r.hook(req)
	}
	// The agent's rules, in short: certificates come from root's directories.
	f.agent.ToolRefuses = func(req agent.ToolRequest) string {
		for _, e := range req.Env {
			k, v, _ := strings.Cut(e, "=")
			switch k {
			case "RESTIC_REPOSITORY":
				if err := resticrepo.Check(v, f.s.cfg.WWWRoot, f.s.cfg.ConfigDir); err != nil {
					return "the repository " + v + " is not allowed: " + err.Error()
				}
			case "RESTIC_CACERT", "RESTIC_TLS_CLIENT_CERT":
				for _, p := range strings.Split(v, ",") {
					if !strings.HasPrefix(p, "/etc/ssl/certs/") {
						return k + ` "` + p + `" is not allowed: only root's`
					}
				}
			case "AWS_PROFILE":
				return "the environment variable AWS_PROFILE is not allowed: it has root read a file or a profile of its own"
			}
		}
		return ""
	}
	create := func(name, schedule string, env map[string]string) {
		t.Helper()
		f.call(http.MethodPost, "/backups/targets", map[string]any{"name": name, "type": "rest", "repository": "rest:https://user:hunter2@backup.example.com/" + name, "password": "secret", "schedule": schedule, "env": env}, http.StatusCreated, nil)
	}
	create("fine", "daily 03:00", map[string]string{"RESTIC_CACERT": "/etc/ssl/certs/ca.pem", "RESTIC_REST_USERNAME": "u"})
	create("offsite", "daily 03:00", map[string]string{
		"RESTIC_CACERT":          "/srv/open/ca.crt,/etc/ssl/certs/ca.pem,srv/other/ca.crt,/home/alex/my ca.crt",
		"RESTIC_TLS_CLIENT_CERT": "/srv/open/client.pem", "RESTIC_REST_PASSWORD": "hunter3",
	})
	create("by-hand", "", map[string]string{"AWS_PROFILE": "backup", "AWS_DEFAULT_REGION": "eu"})
	// One an older panel took: the repository's own rules, and its secrets.
	password, err := f.s.secrets.Encrypt("secret")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.CreateBackupTarget(f.ctx, &store.BackupTarget{Name: "old", Type: "local", Repository: f.s.cfg.WWWRoot + "/bk", PasswordEnc: password, KeepDaily: 7, Enabled: true, Schedule: "daily 03:00"}); err != nil {
		t.Fatal(err)
	}
	find := func() map[string]apitypes.Check {
		t.Helper()
		var d apitypes.Doctor
		f.call(http.MethodGet, "/system/doctor", nil, http.StatusOK, &d)
		found := map[string]apitypes.Check{}
		for _, c := range d.Checks {
			if name, ok := strings.CutPrefix(c.Name, "backup target "); ok {
				found[name] = c
				if strings.Contains(c.Detail, "hunter") || strings.Contains(c.Detail, "secret") {
					t.Errorf("%s shows a secret: %s", name, c.Detail)
				}
			}
		}
		return found
	}
	got := find()
	if len(got) != 3 || len(r.list()) != 0 {
		t.Fatalf("found %v, restic ran: %v", got, r.list())
	}
	const set = "mp backup target set offsite " +
		"--env 'RESTIC_CACERT=/etc/ssl/certs/backup-offsite/ca.crt,/etc/ssl/certs/ca.pem,/etc/ssl/certs/backup-offsite/2-ca.crt,/etc/ssl/certs/backup-offsite/my ca.crt' " +
		"--env RESTIC_TLS_CLIENT_CERT=/etc/ssl/certs/backup-offsite/client.pem"
	for name, want := range map[string]apitypes.Check{
		"offsite": {Status: "fail", Detail: "no backup of it is made, the scheduled ones neither: RESTIC_CACERT names /srv/open/ca.crt and srv/other/ca.crt and '/home/alex/my ca.crt', and root's restic takes CA certificates only from a PEM file nobody but root can have put there; " +
			"RESTIC_TLS_CLIENT_CERT names /srv/open/client.pem, and root's restic takes a client certificate with its key only from a PEM file nobody but root can have put there. To mend it, make sure that each file is still the one you put there, for others could have replaced it; then, as root: " +
			"install -D -m 600 /srv/open/ca.crt /etc/ssl/certs/backup-offsite/ca.crt && install -D -m 600 /srv/other/ca.crt /etc/ssl/certs/backup-offsite/2-ca.crt && " +
			"install -D -m 600 '/home/alex/my ca.crt' '/etc/ssl/certs/backup-offsite/my ca.crt' && install -D -m 600 /srv/open/client.pem /etc/ssl/certs/backup-offsite/client.pem && " + set},
		"by-hand": {Status: "warn", Detail: "no backup of it can be made: the environment variable AWS_PROFILE is not allowed: it has root read a file or a profile of its own. To mend it, as root: mp backup target set by-hand --env AWS_PROFILE= (a variable with nothing after the = is removed)"},
		"old":     {Status: "fail", Detail: "no backup of it is made, the scheduled ones neither: its repository is not allowed: restic writes into the repository as root, and " + f.s.cfg.WWWRoot + " is the web root, the accounts' homes. A target keeps its repository: register the right one (mp backup target add), then forget this one (mp backup target rm old)"},
	} {
		want.Name = "backup target " + name
		if got[name] != want {
			t.Errorf("%s:\n got %+v\nwant %+v", name, got[name], want)
		}
	}
	// What the commands do, through the same API.
	change := func(name string, env map[string]string) {
		t.Helper()
		f.call(http.MethodPatch, "/backups/targets/"+name, map[string]any{"env": env}, http.StatusOK, nil)
	}
	change("by-hand", map[string]string{"AWS_PROFILE": ""})
	change("offsite", map[string]string{
		"RESTIC_CACERT":          "/etc/ssl/certs/backup-offsite/ca.crt,/etc/ssl/certs/ca.pem,/etc/ssl/certs/backup-offsite/2-ca.crt,/etc/ssl/certs/backup-offsite/my ca.crt",
		"RESTIC_TLS_CLIENT_CERT": "/etc/ssl/certs/backup-offsite/client.pem",
	})
	if got := find(); len(got) != 1 || got["old"].Name == "" {
		t.Errorf("after its advice was followed the doctor says %v", got)
	}
	envs = nil
	if j := f.runBackup("offsite", "user:alex"); j.Status != store.JobDone {
		t.Fatalf("backup: %s %s", j.Status, j.Error)
	}
	for _, want := range []string{"RESTIC_REST_PASSWORD=hunter3", "RESTIC_PASSWORD=secret", "RESTIC_TLS_CLIENT_CERT=/etc/ssl/certs/backup-offsite/client.pem"} {
		if len(envs) == 0 || !slices.Contains(envs[0], want) {
			t.Errorf("a backup runs without %s", want)
		}
	}
}
