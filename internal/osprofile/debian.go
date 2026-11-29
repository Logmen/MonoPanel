package osprofile

import (
	"slices"
	"strings"
)

type debianProfile struct{ rel Release }

func (p *debianProfile) Family() Family           { return FamilyDebian }
func (p *debianProfile) Release() Release         { return p.rel }
func (p *debianProfile) Packages() PackageManager { return aptManager{} }
func (p *debianProfile) MAC() string              { return "apparmor" }
func (p *debianProfile) NologinShell() string     { return "/usr/sbin/nologin" }
func (p *debianProfile) CronPackage() string      { return "cron" }
func (p *debianProfile) SSHService() string       { return "ssh.service" }
func (p *debianProfile) EPELPackage() string      { return "" }

func (p *debianProfile) Web() WebLayout {
	return WebLayout{
		NginxUser:      "nginx",
		NginxService:   "nginx.service",
		NginxConfDir:   "/etc/nginx",
		NginxCheckArgv: []string{"/usr/sbin/nginx", "-t", "-q"},
		ApacheUser:     "www-data",
		ApacheService:  "apache2.service",
		ApacheConfDir:  "/etc/apache2",
	}
}

type aptManager struct{}

func (aptManager) Name() string { return "apt" }

// Env: NEEDRESTART_MODE=l keeps Ubuntu's needrestart, which apt runs after
// dpkg, to listing the services that run old code. Its default asks which
// to restart, and with DEBIAN_FRONTEND=noninteractive the default answer is
// all of them: the database server too, which mp stack upgrade restarts only
// when asked for by name, and every other one without the configuration
// check the panel runs before its own restarts. LC_ALL=C.UTF-8 and an empty
// LANGUAGE make apt speak English, whose words the panel reads
// ("Candidate:", "Conflicting values set for option Signed-By"): gettext
// puts LANGUAGE before LC_ALL for every locale but plain C, and a host may
// set it for all the units systemd starts (LANGUAGE=ru_RU:ru in
// /etc/default/locale); an empty one names no language.
func (aptManager) Env() []string {
	return []string{"DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=l", "LANG=C.UTF-8", "LC_ALL=C.UTF-8", "LANGUAGE="}
}

// aptLockWait makes apt wait for dpkg's locks instead of failing at once:
// on a fresh Ubuntu unattended-upgrades holds them for minutes after boot,
// and a job that dies on "Could not get lock" looks like a broken
// installer. The lock of the lists that apt-get update takes is not one of
// them: the agent waits that one out itself (IndexLocked). Nor is the lock
// of the downloaded packages (/var/cache/apt/archives/lock), which apt-get
// install takes after dpkg's: an install fails at once while another apt
// downloads there without dpkg's lock — unattended-upgrade takes dpkg's
// first, and the install waits for that one.
const aptLockWait = "DPkg::Lock::Timeout=600"

// aptListsLock is the lock of the lists that apt-get update holds while it
// runs: a POSIX record lock over the whole file (apt's GetLock, fcntl
// F_SETLK).
const aptListsLock = "/var/lib/apt/lists/lock"

// aptLabelChange lets apt-get update accept a repository whose Release file
// changed its Label. apt refuses that by default until someone confirms it
// interactively, and then every index update fails — as on every Ubuntu with
// ppa:ondrej/php when the PPA was relabelled "PPA for PHP (deprecated)" in
// November 2026. The panel's own source of the PPA goes when the host moves
// to packages.sury.org; an administrator's (add-apt-repository) stays, and
// the panel's index updates accept the new Label for it too — after the
// first of them a plain apt-get update passes as well. The label is
// cosmetic (unlike Origin, Suite or Codename, which apt keeps guarding).
const aptLabelChange = "Acquire::AllowReleaseInfoChange::Label=true"

func (aptManager) UpdateIndexArgv() []string {
	return []string{"apt-get", "-q", "-o", aptLockWait, "-o", aptLabelChange, "update"}
}

// IndexLocked: apt-get update fails at once when another one holds the lock
// of the lists — apt-daily's, whose timer starts it at boot when it missed
// its time, or an administrator's —, whatever DPkg::Lock::Timeout says.
func (aptManager) IndexLocked(out string) bool {
	return strings.Contains(out, "Could not get lock "+aptListsLock)
}
func (aptManager) IndexLockFile() string { return aptListsLock }

// aptMidSync are apt's words for an index file whose size or hashes differ
// from what the repository's Release file, fetched a moment before, says of
// it: the mirror serves the new Release file and still an old index, or the
// other way round — packages.sury.org's CDN did so on 2026-11-29 for a few
// minutes, and every PHP install failed meanwhile. apt itself tries no such
// file again, whatever Acquire::Retries says: it retries transient network
// failures only (three times by default since apt 2.3).
var aptMidSync = []string{"Hash Sum mismatch", "File has unexpected size", "Mirror sync in progress?"}

// aptIndexesIgnored begins the line that sums up apt-get update's failed
// fetches of index files, whichever they were.
const aptIndexesIgnored = "Some index files failed to download."

// IndexMidSync: every error apt printed ("E: ") is a fetch of an index file
// that does not match the repository's Release file (aptMidSync), or the
// line that sums those up. Any other error lasts — a key apt lacks, a
// repository without a Release file, sources that conflict, the lists'
// lock —, and so may a 404 of an index file: a repository that is gone
// answers so as well when its source says trusted=yes, and apt fetches the
// indexes without a Release file then. A package file that failed to come
// (apt-get install) ends with an error of its own ("Unable to fetch some
// archives"): an install is not run again. What apt only warns about
// ("W: ": a name that did not resolve, a timeout) fails no update.
func (aptManager) IndexMidSync(out string) []string {
	var repos []string
	for _, line := range strings.Split(out, "\n") {
		msg, ok := strings.CutPrefix(strings.TrimRight(line, "\r"), "E: ")
		if !ok || strings.HasPrefix(msg, aptIndexesIgnored) {
			continue
		}
		fetch, ok := strings.CutPrefix(msg, "Failed to fetch ")
		uri, why, _ := strings.Cut(fetch, " ")
		if !ok || !slices.ContainsFunc(aptMidSync, func(w string) bool { return strings.Contains(why, w) }) {
			return nil
		}
		if repo := aptRepository(uri); !slices.Contains(repos, repo) {
			repos = append(repos, repo)
		}
	}
	return repos
}

// aptRepository is the repository of an index file's URI as its source
// names it: https://packages.sury.org/php of
// https://packages.sury.org/php/dists/jammy/main/binary-amd64/Packages.xz.
// A file apt checks in its lists' partial directory has that file's URI
// (store:/var/lib/apt/lists/partial/<name>), the name being the URI with
// "_" for "/" (apt's URItoFileName).
func aptRepository(uri string) string {
	if path, ok := strings.CutPrefix(uri, "store:"); ok {
		name := path[strings.LastIndex(path, "/")+1:]
		if repo, _, ok := strings.Cut(name, "_dists_"); ok && repo != "" {
			return strings.ReplaceAll(repo, "_", "/")
		}
		return uri
	}
	if repo, _, ok := strings.Cut(uri, "/dists/"); ok && repo != "" {
		return repo
	}
	if i := strings.LastIndex(uri, "/"); i > strings.Index(uri, "://")+2 {
		return uri[:i] // a flat repository: the directory of its index
	}
	return uri
}

func (aptManager) InstallArgv(pkgs []string) []string {
	return append([]string{"apt-get", "-q", "-y", "-o", aptLockWait, "-o", "Dpkg::Options::=--force-confold", "--no-install-recommends", "install"}, pkgs...)
}
func (aptManager) RemoveArgv(pkgs []string) []string {
	return append([]string{"apt-get", "-q", "-y", "-o", aptLockWait, "remove"}, pkgs...)
}
func (aptManager) QueryInstalledArgv(pkgs []string) []string {
	return append([]string{"dpkg-query", "-W", "-f=${Package} ${Version} ${db:Status-Status}\n"}, pkgs...)
}
func (aptManager) ParseQuery(out string) map[string]string {
	res := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 3 && f[2] == "installed" {
			res[f[0]] = f[1]
		}
	}
	return res
}
func (aptManager) AvailableArgv(pkgs []string) []string {
	return append([]string{"apt-cache", "policy"}, pkgs...)
}

// ParseAvailable reads `apt-cache policy` blocks: a "pkg:" line followed by
// indented "Installed:" and "Candidate:" lines; "(none)" means no repository
// has the package.
func (aptManager) ParseAvailable(out string) map[string]string {
	res := map[string]string{}
	pkg := ""
	for _, line := range strings.Split(out, "\n") {
		switch {
		case line == "":
			continue
		case line[0] != ' ' && strings.HasSuffix(line, ":"):
			pkg = strings.TrimSuffix(line, ":")
		case pkg != "" && strings.HasPrefix(strings.TrimSpace(line), "Candidate:"):
			v := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "Candidate:"))
			if v != "" && v != "(none)" {
				res[pkg] = v
			}
		}
	}
	return res
}
