package api

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/osprofile"
	"monopanel/internal/pgpkey"
	"monopanel/internal/store"
)

// The signing keys of the vendors' repositories the panel adds. A key that
// runs out takes its repository with it: apt refuses every source signed by
// an expired key ("The repository … is not signed"), and apt-get update
// fails as a whole, so every package job of the panel fails; dnf on EL 10,
// whose rpm checks keys with rpm-sequoia, refuses the packages. The MySQL
// key is the one the panel downloads and pins itself; the doctor watches
// the keyrings of all its apt sources and rpm's copy of the MySQL key. Its
// verdict is advice (internal/pgpkey checks no signature): apt and rpm
// decide.

const (
	// mysqlKeyURL is Oracle's file of the key that signs repo.mysql.com (its
	// InRelease files and its RPMs): the key of 2023 with its validity
	// extended to 2027-10-23. Up to 0.9.15 the panel took
	// RPM-GPG-KEY-mysql-2023 (mysqlOldKeyURL), the same key with the
	// self-signature of 2023, which expired on 2025-10-22.
	mysqlKeyURL    = agent.MySQLKeyURL
	mysqlOldKeyURL = "https://repo.mysql.com/RPM-GPG-KEY-mysql-2023"
	// mysqlKeyFingerprint is that key, "MySQL Release Engineering
	// <mysql-build@oss.oracle.com>", as gpg --show-keys --with-colons
	// printed it for both files on 2026-12-05. A file at mysqlKeyURL that
	// holds anything else is refused.
	mysqlKeyFingerprint = "BCA43417C3B485DD128EC6D4B7B3B788A8D3785C"

	mysqlKeyring   = "/etc/apt/keyrings/mysql.asc"
	mysqlAptSource = "/etc/apt/sources.list.d/mysql.list"
	mysqlYumRepo   = "/etc/yum.repos.d/mysql-community.repo"
	nginxKeyring   = "/etc/apt/keyrings/nginx.asc"
	nginxAptSource = "/etc/apt/sources.list.d/nginx.list"

	// keyRenewBefore: a key that runs out within it is renewed by the start
	// of the API where the panel can, and named by the doctor.
	keyRenewBefore = 30 * 24 * time.Hour
	// repoKeysLimit bounds the start-up renewal: a download that does not
	// come through waits for the next start, not the steps after it.
	repoKeysLimit = 90 * time.Second
)

// keyNow is the clock of the key checks; tests set their own.
var keyNow = time.Now

// hostPath is p on the host (hostRoot).
func (s *Server) hostPath(p string) string { return filepath.Join(s.hostRoot, p) }

// fetchMySQLKey downloads the MySQL repository's key and checks that it is
// Oracle's key alone and valid now: apt is told to trust the file for
// repo.mysql.com, whose packages run their scripts as root, and dnf imports
// the same file from the repository's gpgkey.
func fetchMySQLKey(ctx context.Context) ([]byte, pgpkey.Key, error) {
	b, err := fetchBytes(ctx, mysqlKeyURL)
	if err != nil {
		return nil, pgpkey.Key{}, fmt.Errorf("download the MySQL repository key: %w", err)
	}
	k, err := pgpkey.Check(b, mysqlKeyFingerprint, keyNow())
	switch {
	case errors.Is(err, pgpkey.ErrExpired):
		return nil, k, fmt.Errorf("the MySQL repository key at %s: %w; apt and dnf refuse repo.mysql.com with it. Oracle publishes an extended key under a new name (RPM-GPG-KEY-mysql-<year>), which a newer panel takes", mysqlKeyURL, err)
	case err != nil:
		return nil, k, fmt.Errorf("the file at %s is not the MySQL repository key %s: %w", mysqlKeyURL, mysqlKeyFingerprint, err)
	}
	return b, k, nil
}

// outlives tells whether fresh is a better key than cur: valid for longer,
// or cur revoked.
func outlives(fresh, cur pgpkey.Key) bool {
	switch {
	case cur.Revoked:
		return true
	case fresh.Expires.IsZero():
		return !cur.Expires.IsZero()
	case cur.Expires.IsZero():
		return false
	}
	return fresh.Expires.After(cur.Expires)
}

// staleKeys tells whether a copy of the MySQL key needs renewing: one that
// is not Oracle's key, or that is revoked, expired or runs out within
// keyRenewBefore. The copy that outlives the others is what apt and rpm
// can still use; with that one stale, all are.
func staleKeys(keys []pgpkey.Key, now time.Time) (bool, pgpkey.Key) {
	var best pgpkey.Key
	found := false
	for _, k := range keys {
		if k.Fingerprint != mysqlKeyFingerprint {
			return true, k
		}
		if !found || outlives(k, best) {
			best, found = k, true
		}
	}
	return found && !best.ValidAt(now.Add(keyRenewBefore)), best
}

// refreshRepoKeys renews the MySQL repository's key where the panel set up
// repo.mysql.com and the key runs out: up to 0.9.15 that was the key of
// 2023, expired since 2025-10-22. Only the panel's own files: the keyring
// it names in its apt source, the gpgkey line it wrote into its yum
// repository, and the copy of the key rpm imported from there. Best effort,
// at every start: a download that fails is logged, and the next start tries
// again. No package is installed and no service restarted.
func (s *Server) refreshRepoKeys(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, repoKeysLimit)
	defer cancel()
	switch s.profile.Family() {
	case osprofile.FamilyDebian:
		s.refreshMySQLKeyring(ctx)
	case osprofile.FamilyRHEL:
		s.refreshMySQLYumKey(ctx)
	}
}

// refreshMySQLKeyring replaces the panel's apt keyring of repo.mysql.com
// with the key at mysqlKeyURL once it runs out. A keyring that holds
// anything but Oracle's key is somebody else's and stays as it is.
func (s *Server) refreshMySQLKeyring(ctx context.Context) {
	b, err := os.ReadFile(s.hostPath(mysqlKeyring))
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			s.log.Warn("MySQL repository key", "file", mysqlKeyring, "err", err)
		}
		return
	}
	cur, err := pgpkey.Parse(b)
	if err == nil && len(cur) == 0 {
		err = errors.New("no key in it")
	}
	if err != nil {
		s.log.Warn("MySQL repository key: the keyring cannot be read, left as it is", "file", mysqlKeyring, "err", err)
		return
	}
	stale, k := staleKeys(cur, keyNow())
	if !stale {
		return
	}
	if k.Fingerprint != mysqlKeyFingerprint {
		s.log.Warn("MySQL repository key: the keyring holds another key than Oracle's, left as it is", "file", mysqlKeyring, "key", k.Fingerprint)
		return
	}
	key, fresh, err := fetchMySQLKey(ctx)
	if err == nil && !outlives(fresh, k) {
		if k.ValidAt(keyNow()) {
			// Runs out soon, and Oracle has published nothing longer
			// yet: the doctor says so until it does.
			s.log.Info("MySQL repository key runs out soon, and the key at "+mysqlKeyURL+" is no newer", "file", mysqlKeyring, "expires", pgpkey.Day(k.Expires))
			return
		}
		err = fmt.Errorf("the key there is valid until %s, no longer than the one in place", pgpkey.Day(fresh.Expires))
	}
	if err != nil {
		s.log.Warn("MySQL repository key runs out and was not renewed: apt refuses repo.mysql.com without a valid key; the next start of the API tries again", "file", mysqlKeyring, "expires", pgpkey.Day(k.Expires), "err", err)
		return
	}
	if _, err := s.agent.ApplyConfigSet(ctx, &agent.ApplyConfigSetRequest{Files: []agent.FileSpec{{Path: mysqlKeyring, Content: string(key), Mode: 0o644}}, Origin: "repositories"}); err != nil {
		s.log.Warn("MySQL repository key", "file", mysqlKeyring, "err", err)
		return
	}
	s.log.Info("MySQL repository key renewed", "file", mysqlKeyring, "was", pgpkey.Day(k.Expires), "until", keyUntil(fresh))
}

// refreshMySQLYumKey moves the panel's yum repository of repo.mysql.com to
// mysqlKeyURL and renews rpm's copy of the key (renewMySQLRPMKey). Oracle's
// own release package writes the same file name, with gpgkey on files
// below /etc/pki/rpm-gpg: the https line of mysqlOldKeyURL is the panel's
// alone, and a repository without either URL is left alone.
func (s *Server) refreshMySQLYumKey(ctx context.Context) {
	b, err := os.ReadFile(s.hostPath(mysqlYumRepo))
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			s.log.Warn("MySQL repository key", "file", mysqlYumRepo, "err", err)
		}
		return
	}
	repo := string(b)
	switch {
	case strings.Contains(repo, "gpgkey="+mysqlOldKeyURL):
		repo = strings.ReplaceAll(repo, "gpgkey="+mysqlOldKeyURL, "gpgkey="+mysqlKeyURL)
		if _, err := s.agent.ApplyConfigSet(ctx, &agent.ApplyConfigSetRequest{Files: []agent.FileSpec{{Path: mysqlYumRepo, Content: repo, Mode: 0o644}}, Origin: "repositories"}); err != nil {
			s.log.Warn("MySQL repository key", "file", mysqlYumRepo, "err", err)
			return
		}
		s.log.Info("MySQL repository: dnf takes the key from "+mysqlKeyURL, "file", mysqlYumRepo)
	case !strings.Contains(repo, "gpgkey="+mysqlKeyURL):
		return
	}
	if err := s.renewMySQLRPMKey(ctx, nil, false); err != nil {
		s.log.Warn("MySQL repository key: rpm's copy was not renewed: dnf refuses MySQL's packages without a valid one, and dnf-automatic, which imports no key, fails while an update of them waits; the next start of the API tries again", "key", agent.MySQLRPMKey, "err", err)
	}
}

// mysqlRPMKeys reads rpm's copies of the MySQL key (none: nil).
func (s *Server) mysqlRPMKeys(ctx context.Context) ([]pgpkey.Key, error) {
	res, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "rpm", Args: agent.MySQLRPMKeyQuery(), TimeoutSeconds: 60})
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		if strings.Contains(res.Output, "is not installed") {
			return nil, nil
		}
		return nil, fmt.Errorf("rpm -q %s: %s", agent.MySQLRPMKey, strings.TrimSpace(res.Output))
	}
	keys, err := pgpkey.Parse([]byte(res.Output))
	if err != nil {
		return nil, fmt.Errorf("rpm's %s: %w", agent.MySQLRPMKey, err)
	}
	return keys, nil
}

// mysqlPackagesInstalled tells whether a package of repo.mysql.com is
// installed: then every dnf run that upgrades it needs rpm's copy of the
// key, dnf-automatic's too.
func (s *Server) mysqlPackagesInstalled(ctx context.Context) (bool, error) {
	res, err := s.agent.Pkg(ctx, "query", osprofile.DBPackages(s.profile, store.EngineMySQL)...)
	if err != nil {
		return false, err
	}
	return len(res.Installed) > 0, nil
}

// renewMySQLRPMKey replaces rpm's copy of the MySQL key when it runs out
// and mysqlKeyURL has a key that outlives it (fresh, or downloaded here
// when nil). dnf imports no key whose ID rpm has, an expired one included
// ("The GPG keys listed for the repository are already installed but they
// are not correct for this package"), and rpm 4.19 keeps the old copy when
// the new one is imported: so the copy is removed, and rpm imports the key
// from mysqlKeyURL right after. dnfNext (the install, whose dnf transaction
// follows and imports the key from the repository's gpgkey itself) leaves
// the import to dnf. Otherwise a missing copy is imported when MySQL's
// packages are installed: a removal whose import failed at an earlier
// start. Nothing is removed without a better key at the URL.
func (s *Server) renewMySQLRPMKey(ctx context.Context, fresh *pgpkey.Key, dnfNext bool) error {
	keys, err := s.mysqlRPMKeys(ctx)
	if err != nil {
		return err
	}
	var k pgpkey.Key
	if len(keys) == 0 {
		if dnfNext {
			return nil
		}
		// Before the first MySQL transaction rpm has no copy either:
		// that one imports it.
		if installed, err := s.mysqlPackagesInstalled(ctx); err != nil || !installed {
			return err
		}
	} else {
		var stale bool
		if stale, k = staleKeys(keys, keyNow()); !stale {
			return nil
		}
	}
	if fresh == nil {
		_, f, err := fetchMySQLKey(ctx)
		if err != nil {
			return err
		}
		fresh = &f
	}
	if len(keys) > 0 {
		if !outlives(*fresh, k) && k.Fingerprint == mysqlKeyFingerprint {
			if k.ValidAt(keyNow()) {
				return nil // runs out soon, nothing newer yet: the doctor says so
			}
			return fmt.Errorf("rpm's copy runs out on %s, and the key at %s is valid no longer (until %s)", pgpkey.Day(k.Expires), mysqlKeyURL, pgpkey.Day(fresh.Expires))
		}
		res, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "rpm", Args: agent.MySQLRPMKeyRemove(), TimeoutSeconds: 120})
		if err != nil {
			return err
		}
		if res.ExitCode != 0 {
			return fmt.Errorf("rpm -e %s: %s", agent.MySQLRPMKey, strings.TrimSpace(res.Output))
		}
		if dnfNext {
			s.log.Info("MySQL repository key: rpm's copy that runs out removed, the install imports the renewed one from "+mysqlKeyURL, "key", agent.MySQLRPMKey, "was", pgpkey.Day(k.Expires), "until", keyUntil(*fresh))
			return nil
		}
	}
	res, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "rpm", Args: agent.MySQLRPMKeyImport(), TimeoutSeconds: 120})
	if err == nil && res.ExitCode != 0 {
		err = fmt.Errorf("rpm --import %s: %s", mysqlKeyURL, strings.TrimSpace(res.Output))
	}
	if err != nil {
		return fmt.Errorf("rpm keeps no copy of the key now: %w", err)
	}
	got, err := s.mysqlRPMKeys(ctx)
	if err != nil {
		return err
	}
	stale, best := staleKeys(got, keyNow())
	if len(got) == 0 || stale {
		return fmt.Errorf("rpm imported %s, and its copy is still not valid for long (until %s)", mysqlKeyURL, keyUntil(best))
	}
	was := "none"
	if len(keys) > 0 {
		was = pgpkey.Day(k.Expires)
	}
	s.log.Info("MySQL repository key: rpm's copy renewed from "+mysqlKeyURL, "key", agent.MySQLRPMKey, "was", was, "until", keyUntil(best))
	return nil
}

// bestKey is the key of keys that apt or rpm can use longest: not revoked,
// valid until the latest.
func bestKey(keys []pgpkey.Key) (pgpkey.Key, bool) {
	var best pgpkey.Key
	found := false
	for _, k := range keys {
		if k.Fingerprint != "" && !k.Revoked && (!found || outlives(k, best)) {
			best, found = k, true
		}
	}
	return best, found
}

func keyUntil(k pgpkey.Key) string {
	if k.Expires.IsZero() {
		return "no expiry"
	}
	return pgpkey.Day(k.Expires)
}

// aptKeyrings are the panel's apt sources with the keyring each names and
// where the vendor publishes the key.
var aptKeyrings = []struct{ source, keyring, url string }{
	{nginxAptSource, nginxKeyring, nginxKeyURL},
	{surySource, suryKeyring, suryKeyURL},
	{mysqlAptSource, mysqlKeyring, mysqlKeyURL},
}

// repoKeysCheck is the doctor's line on the signing keys of the panel's
// vendor repositories: on Debian and Ubuntu the keyrings its apt sources
// name, on EL its MySQL repository and rpm's copy of the key. A keyring
// counts by the key in it that is valid longest: nginx.org's file holds
// three keys, and its repository is signed by one that never runs out.
// Nothing to say (no vendor source of the panel's): no line.
func (s *Server) repoKeysCheck(ctx context.Context) *apitypes.Check {
	var parts []string
	status := "ok"
	worse := func(st string) {
		if st == "fail" || (st == "warn" && status == "ok") {
			status = st
		}
	}
	now := keyNow()
	// judge: expired is the status of a key that ran out (or none valid).
	judge := func(what string, keys []pgpkey.Key, renew, expired string) {
		best, found := bestKey(keys)
		switch {
		case !found:
			worse(expired)
			parts = append(parts, what+": no valid key in it"+renew)
		case best.ExpiredAt(now):
			worse(expired)
			parts = append(parts, what+": the key expired on "+pgpkey.Day(best.Expires)+renew)
		case !best.ValidAt(now.Add(keyRenewBefore)):
			worse("warn")
			parts = append(parts, what+": the key expires on "+pgpkey.Day(best.Expires)+renew)
		case best.Expires.IsZero():
			parts = append(parts, what+": no expiry")
		default:
			parts = append(parts, what+": until "+pgpkey.Day(best.Expires))
		}
	}
	const restart = "; the start of the API renews it from " + mysqlKeyURL + " (systemctl restart monopanel-api; journalctl -u monopanel-api says why it did not)"
	switch s.profile.Family() {
	case osprofile.FamilyDebian:
		for _, r := range aptKeyrings {
			src, err := os.ReadFile(s.hostPath(r.source))
			if err != nil || !strings.Contains(string(src), "signed-by="+r.keyring) {
				continue
			}
			renew := "; apt refuses the repository with it: the vendor's key is at " + r.url
			if r.keyring == mysqlKeyring {
				renew = "; apt refuses repo.mysql.com with it" + restart
			}
			b, err := os.ReadFile(s.hostPath(r.keyring))
			var keys []pgpkey.Key
			if err == nil {
				keys, err = pgpkey.Parse(b)
			}
			if err != nil {
				var pe *fs.PathError
				if errors.As(err, &pe) {
					err = pe.Err
				}
				worse("warn")
				parts = append(parts, r.keyring+" cannot be read: "+err.Error())
				continue
			}
			judge(r.keyring, keys, renew, "fail")
		}
	case osprofile.FamilyRHEL:
		b, err := os.ReadFile(s.hostPath(mysqlYumRepo))
		old := strings.Contains(string(b), "gpgkey="+mysqlOldKeyURL)
		if err != nil || !(old || strings.Contains(string(b), "gpgkey="+mysqlKeyURL)) {
			break // no repository of the panel's
		}
		// rpm-sequoia (EL 10) refuses a key that ran out, as seen on
		// Oracle Linux 10; EL 9's rpm 4.16 comes without it, and was not
		// seen to: there a key that ran out is a warning.
		expired, refuses := "fail", "dnf refuses MySQL's packages with it"
		var asked bool
		sequoia := func() {
			if asked {
				return
			}
			asked = true
			if q, err := s.agent.Pkg(ctx, "query", "rpm-sequoia"); err == nil && q.Installed["rpm-sequoia"] == "" {
				expired, refuses = "warn", "dnf on EL 10 (rpm-sequoia) refuses MySQL's packages with it, the rpm here may still take it"
			}
		}
		if old {
			sequoia()
			worse(expired)
			parts = append(parts, mysqlYumRepo+" takes the key from "+mysqlOldKeyURL+", which expired on 2025-10-22: "+refuses+"; the start of the API moves it to "+mysqlKeyURL+" (systemctl restart monopanel-api; journalctl -u monopanel-api says why it did not)")
		}
		keys, err := s.mysqlRPMKeys(ctx)
		switch {
		case err != nil:
			worse("warn")
			parts = append(parts, "rpm's "+agent.MySQLRPMKey+": "+err.Error())
		case len(keys) > 0:
			if best, ok := bestKey(keys); !ok || best.ExpiredAt(now) {
				sequoia()
			}
			judge("rpm's "+agent.MySQLRPMKey+" (repo.mysql.com)", keys, "; "+refuses+restart, expired)
		default:
			// No copy: before the first MySQL transaction, which imports
			// it, or after a renewal whose import failed.
			if installed, err := s.mysqlPackagesInstalled(ctx); err == nil && installed {
				worse("warn")
				parts = append(parts, "rpm keeps no copy of the key of repo.mysql.com ("+agent.MySQLRPMKey+"), and MySQL's packages are installed: dnf-automatic, which imports no key, fails while an update of them waits; the start of the API imports it from "+mysqlKeyURL+" (systemctl restart monopanel-api; journalctl -u monopanel-api says why it did not)")
			}
		}
	}
	if len(parts) == 0 {
		return nil
	}
	c := check("repository keys", status, strings.Join(parts, "; "))
	return &c
}
