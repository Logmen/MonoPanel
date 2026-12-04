package osprofile

import (
	"slices"
	"strings"
)

type rhelProfile struct{ rel Release }

func (p *rhelProfile) Family() Family           { return FamilyRHEL }
func (p *rhelProfile) Release() Release         { return p.rel }
func (p *rhelProfile) Packages() PackageManager { return dnfManager{} }
func (p *rhelProfile) MAC() string              { return "selinux" }
func (p *rhelProfile) NologinShell() string     { return "/sbin/nologin" }
func (p *rhelProfile) CronPackage() string      { return "cronie" }
func (p *rhelProfile) SSHService() string       { return "sshd.service" }

// EPELPackage: Oracle Linux carries EPEL in its own repositories and names
// the enabling package differently; a plain `epel-release` does not exist there.
func (p *rhelProfile) EPELPackage() string {
	if p.rel.ID == "ol" {
		// Oracle's package for EL9 is fine; the EL10 one does not provide
		// "epel-release = 10", which remi-release requires, while the
		// official EPEL package installs on Oracle Linux unchanged.
		if versionLess(p.rel.MajorVersion(), "10") {
			return "oracle-epel-release-el" + p.rel.MajorVersion()
		}
		return "https://dl.fedoraproject.org/pub/epel/epel-release-latest-" + p.rel.MajorVersion() + ".noarch.rpm"
	}
	return "epel-release"
}

func (p *rhelProfile) Web() WebLayout {
	return WebLayout{
		NginxUser:      "nginx",
		NginxService:   "nginx.service",
		NginxConfDir:   "/etc/nginx",
		NginxCheckArgv: []string{"/usr/sbin/nginx", "-t", "-q"},
		ApacheUser:     "apache",
		ApacheService:  "httpd.service",
		ApacheConfDir:  "/etc/httpd",
	}
}

type dnfManager struct{}

func (dnfManager) Name() string { return "dnf" }

// Env: English, as apt's (aptManager.Env); Python's gettext, dnf's, reads
// LANGUAGE before LC_ALL too.
func (dnfManager) Env() []string             { return []string{"LANG=C.UTF-8", "LC_ALL=C.UTF-8", "LANGUAGE="} }
func (dnfManager) UpdateIndexArgv() []string { return strings.Fields("dnf -q -y --refresh makecache") }

// IndexLocked: dnf waits for its lock as long as it takes.
func (dnfManager) IndexLocked(string) bool { return false }
func (dnfManager) IndexLockFile() string   { return "" }

// dnfMetadataFailed begins dnf's error for a repository whose metadata did
// not come (libdnf), dnfFilesFailed what follows the repository's id when
// it fetched repomd.xml and not the files that names (librepo), and
// dnfFileFailed ends each of those.
const (
	dnfMetadataFailed = "Failed to download metadata for repo '"
	dnfFilesFailed    = "Yum repo downloading error: Downloading error(s): "
	dnfFileFailed     = " - Cannot download, all mirrors were already tried without success"
)

// IndexMidSync: every error dnf printed ("Error: ") is a repository's
// metadata that did not come, and of it a file of repodata/ that
// repomd.xml, fetched a moment before, names: the mirror does not serve it
// yet, or serves another one ("Status code: 404", "checksum doesn't
// match", which dnf -q does not print). A repository the host cannot reach
// at all — no network, a name that does not resolve, a repository that is
// gone — fails on repomd.xml itself ("Cannot download repomd.xml"), a key
// on its signature: those last. librepo tries a file again at once, a few
// times, and every mirror of a metalink, which a mirror mid-sync fails all
// the same; dnf's own retries are of package files, and skip_if_unavailable
// is off on EL. dnf names the repository by its id only. An install and an
// upgrade fetch what expired of the metadata before anything else: their
// failure there changed nothing either.
func (dnfManager) IndexMidSync(out string) []string {
	var repos []string
	for _, line := range strings.Split(out, "\n") {
		msg, ok := strings.CutPrefix(strings.TrimSpace(line), "Error: ")
		if !ok {
			continue
		}
		rest, ok := strings.CutPrefix(msg, dnfMetadataFailed)
		id, files, cut := strings.Cut(rest, "': ")
		files, named := strings.CutPrefix(files, dnfFilesFailed)
		if !ok || !cut || !named || id == "" {
			return nil
		}
		for _, f := range strings.Split(strings.TrimSuffix(files, ";"), "; ") {
			name, ok := strings.CutSuffix(strings.TrimSpace(f), dnfFileFailed)
			if !ok || !strings.HasPrefix(name, "repodata/") || name == "repodata/repomd.xml" {
				return nil
			}
		}
		if !slices.Contains(repos, id) {
			repos = append(repos, id)
		}
	}
	return repos
}

// InstallArgv: the database servers of the vendors' repositories (DB) are
// installed without weak dependencies. Built for EL 10, mysql-community-server
// and percona-server-server recommend user(mysql) and group(mysql), which
// only AppStream's mysql8.4-server and mariadb-server provide. Percona
// obsoletes both, MySQL only mariadb-server: dnf took mysql8.4-server in for
// MySQL, and the transaction failed its test on the files both servers ship
// ("file /usr/sbin/mysqld conflicts between attempted installs"). The
// packages create the mysql user themselves, and they recommend nothing
// else, on EL 9 nothing at all; Percona goes the same way, so that the next
// server AppStream adds cannot take it in either.
func (dnfManager) InstallArgv(pkgs []string) []string {
	argv := []string{"dnf", "-q", "-y"}
	if slices.ContainsFunc(pkgs, func(p string) bool { return p == "mysql-community-server" || p == "percona-server-server" }) {
		argv = append(argv, "--setopt=install_weak_deps=False")
	}
	return append(append(argv, "install"), pkgs...)
}
func (dnfManager) RemoveArgv(pkgs []string) []string {
	return append([]string{"dnf", "-q", "-y", "remove"}, pkgs...)
}
func (dnfManager) QueryInstalledArgv(pkgs []string) []string {
	return append([]string{"rpm", "-q", "--qf", "%{NAME} %{VERSION}-%{RELEASE}\n"}, pkgs...)
}
func (dnfManager) AvailableArgv(pkgs []string) []string {
	return append([]string{"dnf", "-q", "repoquery", "--available", "--queryformat", "%{name} %{version}-%{release}\n"}, pkgs...)
}
func (dnfManager) ParseAvailable(out string) map[string]string {
	res := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) == 2 {
			res[f[0]] = f[1]
		}
	}
	return res
}
func (dnfManager) ParseQuery(out string) map[string]string {
	res := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "not installed") {
			continue
		}
		f := strings.Fields(line)
		if len(f) == 2 {
			res[f[0]] = f[1]
		}
	}
	return res
}
