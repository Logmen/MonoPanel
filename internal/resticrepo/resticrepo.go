// Package resticrepo holds the rules a backup target's restic repository
// follows: the API checks them when a target is registered, and the agent
// checks them again on every restic run it is asked for. The two used to
// differ — the API took any absolute path outside the web root, the agent
// refused /run, /var/www itself and a path with a space — and a target the
// API had saved then failed on every run at its first step.
package resticrepo

import (
	"errors"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
)

// AgentStateDir and AgentCacheDir are the agent's own directories (restored
// snapshots, restic's cache): no repository goes there.
const (
	AgentStateDir = "/var/lib/monopanel-agent"
	AgentCacheDir = "/var/cache/monopanel-agent"
)

// systemDirs are the system's directories restic, which writes into a local
// repository as root, must not write into.
var systemDirs = []string{"/etc", "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/boot", "/dev", "/proc", "/sys", "/run", "/root", "/var/spool"}

var (
	sftpHostRe = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*|\[[0-9A-Fa-f:.]+\])$`)
	sftpUserRe = regexp.MustCompile(`^[A-Za-z0-9._][A-Za-z0-9._-]*$`)
)

// Check says why repo is not a repository the panel's restic may use, nil
// when it is: a local directory, sftp, s3, b2 or rest — rclone, whose program
// and flags the repository string reaches, is not one. A local directory is a
// clean absolute path outside the system's directories, the web root
// (wwwRoot, itself included), the panel's configuration (configDir) and the
// agent's own directories; an sftp host that starts with "-" would be an
// option to the ssh restic runs as root (-oProxyCommand=…). The reason reads
// after "the repository … is not allowed: ".
func Check(repo, wwwRoot, configDir string) error {
	if repo == "" {
		return errors.New("RESTIC_REPOSITORY is required")
	}
	if strings.ContainsAny(repo, " \t\r\n\x00") {
		return errors.New("no whitespace")
	}
	switch {
	case strings.HasPrefix(repo, "/"):
		if !cleanAbs(repo) || repo == "/" {
			return errors.New("a clean absolute directory")
		}
		for _, d := range []struct {
			dirs  []string
			whose string
		}{
			{systemDirs, "the system's"},
			{[]string{wwwRoot}, "the web root, the accounts' homes"},
			{[]string{configDir}, "the panel's configuration"},
			{[]string{AgentStateDir, AgentCacheDir}, "the agent's own (restored snapshots, restic's cache)"},
		} {
			for _, dir := range d.dirs {
				if dir != "" && atOrBelow(repo, dir) {
					return errors.New("restic writes into the repository as root, and " + filepath.Clean(dir) + " is " + d.whose)
				}
			}
		}
	case strings.HasPrefix(repo, "sftp:"):
		if _, err := ParseSFTP(repo); err != nil {
			return err
		}
	case strings.HasPrefix(repo, "s3:"), strings.HasPrefix(repo, "b2:"), strings.HasPrefix(repo, "rest:"):
	default:
		return errors.New("the panel's backends are a local directory, sftp, s3, b2 and rest")
	}
	return nil
}

// CheckNew says why repo may not be registered as a new target's repository
// beyond Check: a local directory in the panel's data directory (dataDir) —
// the panel's database, its certificates, restic's cache and the backups'
// staging, which the panel removes itself (the cache of a target that goes,
// the staging at every start), and which goes with the panel's data. Only
// the API checks it, as a target is registered: a target an older panel
// registered there keeps running.
func CheckNew(repo, dataDir string) error {
	if dataDir != "" && strings.HasPrefix(repo, "/") && atOrBelow(repo, dataDir) {
		return errors.New(filepath.Clean(dataDir) + " is the panel's data directory (its database, certificates, restic's cache and the backups' staging, which the panel clears itself): keep the repository outside it, e.g. /var/backups/monopanel")
	}
	return nil
}

// SFTPRemote is the server of an sftp repository as restic has ssh connect
// to it: [-p port] [-l user] host.
type SFTPRemote struct {
	User, Host, Port string
}

// ParseSFTP reads the server of sftp:[user@]host:/path or
// sftp://[user@]host[:port]//path the way restic reads it.
func ParseSFTP(repo string) (SFTPRemote, error) {
	var r SFTPRemote
	if strings.HasPrefix(repo, "sftp://") {
		u, err := url.Parse(repo)
		if err != nil {
			return r, err
		}
		r.User, r.Host, r.Port = u.User.Username(), u.Hostname(), u.Port()
		if strings.Contains(u.Host, ":") && u.Port() == "" && !strings.HasPrefix(u.Host, "[") {
			return r, errors.New("a port is a number")
		}
	} else {
		hostPart, _, ok := strings.Cut(strings.TrimPrefix(repo, "sftp:"), ":")
		if !ok {
			return r, errors.New("sftp:[user@]host:/path")
		}
		r.Host = hostPart
		if i := strings.LastIndex(hostPart, "@"); i >= 0 {
			r.User, r.Host = hostPart[:i], hostPart[i+1:]
		}
	}
	if !sftpHostRe.MatchString(r.Host) || (r.User != "" && !sftpUserRe.MatchString(r.User)) {
		return r, errors.New("the host and user are names (ssh would take one starting with - for an option)")
	}
	return r, nil
}

// cleanAbs reports whether p is an absolute path in its clean form: a path
// compared by prefix must not hide a "..".
func cleanAbs(p string) bool {
	return filepath.IsAbs(p) && filepath.Clean(p) == p
}

// atOrBelow reports whether p is dir or lies below it.
func atOrBelow(p, dir string) bool {
	dir = filepath.Clean(dir)
	return p == dir || dir == "/" || strings.HasPrefix(p, dir+"/")
}
