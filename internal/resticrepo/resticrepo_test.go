package resticrepo

import "testing"

// The rules the API registers a target by and the agent runs restic by: a
// local directory clean, without whitespace and outside the system's
// directories, the web root (itself too) and the panel's and the agent's own;
// sftp without a host or user ssh would read as an option; the other
// backends by their prefix; nothing else.
func TestCheck(t *testing.T) {
	const www, conf = "/var/www", "/etc/monopanel"
	for _, repo := range []string{
		"/var/backups/monopanel", "/srv/restic", "/var/backups/run",
		"sftp:backup@203.0.113.7:/srv/restic", "sftp://backup@backup.example.com:2222//srv/restic", "sftp:backup_box:/srv/restic",
		"s3:https://s3.amazonaws.com/bucket", "b2:bucket:monopanel", "rest:https://backup.example.com:8000/",
	} {
		if err := Check(repo, www, conf); err != nil {
			t.Errorf("%q refused: %v", repo, err)
		}
	}
	for _, repo := range []string{
		"", "/", "/run/tbk", "/var/backups/a b", "/var/backups/x/", "/var/backups//x", "/var/backups/../etc",
		www, www + "/alex/bk", conf, "/etc/cron.d", "/root/restic", "/var/spool/x", "/usr/local/backup", "/boot/x",
		"/var/lib/monopanel-agent/repo", "/var/cache/monopanel-agent/restic", "relative",
		"sftp:-oProxyCommand=id:/x", "sftp:-oProxyCommand=id@host:/x", "sftp:host", "sftp://h:x//p",
		"rclone:evil:x", "azure:container:/", "/var/backups/x\n",
	} {
		if err := Check(repo, www, conf); err == nil {
			t.Errorf("%q accepted", repo)
		}
	}
	if r, err := ParseSFTP("sftp://backup@backup.example.com:2222//srv/restic"); err != nil || r.User != "backup" || r.Host != "backup.example.com" || r.Port != "2222" {
		t.Errorf("sftp URL: %+v %v", r, err)
	}
}
