package api

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/pgpkey"
	"monopanel/internal/store"
)

// The vendors' key files as their sites served them on 2026-12-05
// (internal/pgpkey/testdata): the MySQL key of 2023, which expired on
// 2025-10-22, the same key extended to 2027-10-23, nginx.org's three keys
// and Sury's binary keyring.
func keyFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "pgpkey", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var (
	day2026 = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	// mysql2025Expiry is when the extended key runs out.
	mysql2025Expiry = time.Unix(1824293027, 0).UTC()
)

// atKeyTime sets the clock of the key checks.
func atKeyTime(t *testing.T, now time.Time) {
	t.Helper()
	prev := keyNow
	keyNow = func() time.Time { return now }
	t.Cleanup(func() { keyNow = prev })
}

// serveMySQLKey answers the download of mysqlKeyURL with body, or with a
// failure when fail is set, and counts the downloads; nothing reaches the
// network.
func serveMySQLKey(t *testing.T, body []byte, fail error) *atomic.Int32 {
	t.Helper()
	var n atomic.Int32
	prev, prevBase := fetchClient, fetchRetryBase
	fetchRetryBase = time.Millisecond
	fetchClient = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != mysqlKeyURL {
			return nil, errors.New("no network in tests: " + r.URL.String())
		}
		n.Add(1)
		if fail != nil {
			return nil, fail
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body)), Header: http.Header{}, Request: r}, nil
	})}
	t.Cleanup(func() { fetchClient, fetchRetryBase = prev, prevBase })
	return &n
}

// hostFiles gives the fixture's panel a host root with these files.
func (f *siteFixture) hostFiles(files map[string][]byte) {
	f.t.Helper()
	root := f.t.TempDir()
	for p, b := range files {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			f.t.Fatal(err)
		}
		if err := os.WriteFile(full, b, 0o644); err != nil {
			f.t.Fatal(err)
		}
	}
	f.s.hostRoot = root
}

// logged captures what the panel logs.
func (f *siteFixture) logged() *bytes.Buffer {
	var buf bytes.Buffer
	f.s.log = slog.New(slog.NewTextHandler(&buf, nil))
	return &buf
}

// rpmKeys answers the rpm calls of repokeys.go as rpm does: the query with
// the armored keys it keeps (none: "not installed"), the removal by dropping
// them; it records the removals.
func rpmKeys(f *siteFixture, keys ...[]byte) *atomic.Int32 {
	var removed atomic.Int32
	var kept atomic.Value
	kept.Store(bytes.Join(keys, nil))
	f.agent.ToolHook = func(req agent.ToolRequest) *agent.ToolResponse {
		if req.Name != "rpm" {
			return nil
		}
		switch strings.Join(req.Args, " ") {
		case strings.Join(agent.MySQLRPMKeyQuery(), " "):
			if k := kept.Load().([]byte); len(k) > 0 {
				return &agent.ToolResponse{Output: string(k)}
			}
			return &agent.ToolResponse{ExitCode: 1, Output: "package gpg-pubkey-a8d3785c is not installed\n"}
		case strings.Join(agent.MySQLRPMKeyRemove(), " "):
			removed.Add(1)
			kept.Store([]byte(nil))
			return &agent.ToolResponse{}
		}
		return &agent.ToolResponse{ExitCode: 1, Output: "unexpected rpm call"}
	}
	return &removed
}

func onEL(t *testing.T) {
	t.Helper()
	old := fixtureOSRelease
	fixtureOSRelease = "ID=almalinux\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=10.0\n"
	t.Cleanup(func() { fixtureOSRelease = old })
}

func TestFetchMySQLKey(t *testing.T) {
	atKeyTime(t, day2026)
	ctx := context.Background()
	serveMySQLKey(t, keyFixture(t, "RPM-GPG-KEY-mysql-2025"), nil)
	b, k, err := fetchMySQLKey(ctx)
	if err != nil || k.Fingerprint != mysqlKeyFingerprint || !bytes.Equal(b, keyFixture(t, "RPM-GPG-KEY-mysql-2025")) {
		t.Fatalf("the extended key: %v %+v", err, k)
	}
	// The key of 2023 is what the URL served when the panel took it.
	serveMySQLKey(t, keyFixture(t, "RPM-GPG-KEY-mysql-2023"), nil)
	if _, _, err := fetchMySQLKey(ctx); !errors.Is(err, pgpkey.ErrExpired) || !strings.Contains(err.Error(), "expired on 2025-10-22") {
		t.Fatalf("the expired key: %v", err)
	}
	serveMySQLKey(t, keyFixture(t, "sury-apt.gpg"), nil)
	if _, _, err := fetchMySQLKey(ctx); !errors.Is(err, pgpkey.ErrMismatch) || !strings.Contains(err.Error(), "not the MySQL repository key "+mysqlKeyFingerprint) {
		t.Fatalf("another vendor's key: %v", err)
	}
	serveMySQLKey(t, nil, errors.New("connection refused"))
	if _, _, err := fetchMySQLKey(ctx); err == nil || !strings.Contains(err.Error(), "download the MySQL repository key") {
		t.Fatalf("no network: %v", err)
	}
}

// A new install on Debian and Ubuntu writes the extended key, checked; a
// key that is expired or not Oracle's fails the install before apt is told
// to trust it.
func TestInstallMySQLWritesTheCheckedKey(t *testing.T) {
	atKeyTime(t, day2026)
	for _, tc := range []struct {
		name, file, want string
	}{
		{"extended", "RPM-GPG-KEY-mysql-2025", ""},
		{"expired", "RPM-GPG-KEY-mysql-2023", "expired on 2025-10-22"},
		{"other", "sury-apt.gpg", "is not the MySQL repository key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSiteFixture(t)
			key := keyFixture(t, tc.file)
			serveMySQLKey(t, key, nil)
			var ref struct {
				JobID int64 `json:"job_id"`
			}
			f.call(http.MethodPost, "/stack/install", map[string]any{"component": "mysql"}, http.StatusAccepted, &ref)
			job := f.waitJob(ref.JobID)
			got, wrote := f.agent.File(mysqlKeyring)
			if tc.want != "" {
				if job.Status != store.JobFailed || !strings.Contains(job.Error, tc.want) {
					t.Fatalf("install with the %s key: %s %q", tc.name, job.Status, job.Error)
				}
				if wrote {
					t.Fatalf("the %s key was written", tc.name)
				}
				return
			}
			if !wrote || got != string(key) {
				t.Fatalf("keyring: written %v, %d bytes", wrote, len(got))
			}
			if src, _ := f.agent.File(mysqlAptSource); src != "deb [signed-by=/etc/apt/keyrings/mysql.asc] https://repo.mysql.com/apt/debian/ trixie mysql-8.4-lts mysql-tools\n" {
				t.Fatalf("source: %q", src)
			}
			if !strings.Contains(job.Log, "repository: repo.mysql.com mysql-8.4-lts (trixie), key B7B3B788A8D3785C until 2027-10-23") {
				t.Fatalf("job log: %s", job.Log)
			}
		})
	}
}

// On EL the repository names the extended key, and an expired copy rpm
// kept goes before dnf installs.
func TestInstallMySQLEL(t *testing.T) {
	atKeyTime(t, day2026)
	onEL(t)
	for _, tc := range []struct {
		name   string
		rpm    [][]byte
		remove int32
	}{
		{"no key", nil, 0},
		{"expired copy", [][]byte{keyFixture(t, "RPM-GPG-KEY-mysql-2023")}, 1},
		{"extended copy", [][]byte{keyFixture(t, "RPM-GPG-KEY-mysql-2025")}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSiteFixture(t)
			serveMySQLKey(t, keyFixture(t, "RPM-GPG-KEY-mysql-2025"), nil)
			removed := rpmKeys(f, tc.rpm...)
			var ref struct {
				JobID int64 `json:"job_id"`
			}
			f.call(http.MethodPost, "/stack/install", map[string]any{"component": "mysql"}, http.StatusAccepted, &ref)
			f.waitJob(ref.JobID)
			repo, _ := f.agent.File(mysqlYumRepo)
			if !strings.Contains(repo, "\ngpgkey="+mysqlKeyURL+"\n") || strings.Contains(repo, "2023") {
				t.Fatalf("repository: %q", repo)
			}
			if removed.Load() != tc.remove {
				t.Fatalf("rpm's copy removed %d times, want %d", removed.Load(), tc.remove)
			}
			// The removal comes before the packages.
			if tc.remove > 0 {
				var order []string
				for _, c := range f.agent.Calls() {
					if c.Path == "/v1/tool" && strings.Contains(string(c.Body), "--allmatches") {
						order = append(order, "rpm -e")
					}
					if c.Path == "/v1/pkg" && strings.Contains(string(c.Body), `"install"`) {
						order = append(order, "install")
					}
				}
				if len(order) < 2 || order[0] != "rpm -e" {
					t.Fatalf("order: %v", order)
				}
			}
		})
	}
	// An expired key at the URL fails the install before the repository is
	// written.
	f := newSiteFixture(t)
	serveMySQLKey(t, keyFixture(t, "RPM-GPG-KEY-mysql-2023"), nil)
	rpmKeys(f)
	var ref struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPost, "/stack/install", map[string]any{"component": "mysql"}, http.StatusAccepted, &ref)
	if job := f.waitJob(ref.JobID); job.Status != store.JobFailed || !strings.Contains(job.Error, "expired on 2025-10-22") {
		t.Fatalf("expired key at the URL: %s %q", job.Status, job.Error)
	}
	if _, wrote := f.agent.File(mysqlYumRepo); wrote {
		t.Fatal("the repository was written")
	}
}

// The start renews the panel's keyring of repo.mysql.com once it runs out,
// and leaves everything else alone.
func TestRefreshMySQLKeyring(t *testing.T) {
	atKeyTime(t, day2026)
	k2023, k2025 := keyFixture(t, "RPM-GPG-KEY-mysql-2023"), keyFixture(t, "RPM-GPG-KEY-mysql-2025")
	source := []byte("deb [signed-by=/etc/apt/keyrings/mysql.asc] https://repo.mysql.com/apt/debian/ trixie mysql-8.4-lts mysql-tools\n")

	t.Run("expired is replaced", func(t *testing.T) {
		f := newSiteFixture(t)
		f.hostFiles(map[string][]byte{mysqlKeyring: k2023, mysqlAptSource: source})
		serveMySQLKey(t, k2025, nil)
		log := f.logged()
		f.s.refreshRepoKeys(f.ctx)
		spec, ok := f.agent.FileSpec(mysqlKeyring)
		if !ok || spec.Content != string(k2025) || spec.Mode != 0o644 {
			t.Fatalf("keyring: written %v, %d bytes, mode %o", ok, len(spec.Content), spec.Mode)
		}
		if !strings.Contains(log.String(), "MySQL repository key renewed") || !strings.Contains(log.String(), "until=2027-10-23") {
			t.Fatalf("log: %s", log)
		}
	})
	t.Run("fresh is untouched", func(t *testing.T) {
		f := newSiteFixture(t)
		f.hostFiles(map[string][]byte{mysqlKeyring: k2025, mysqlAptSource: source})
		n := serveMySQLKey(t, k2025, nil)
		f.s.refreshRepoKeys(f.ctx)
		if _, wrote := f.agent.File(mysqlKeyring); wrote || n.Load() != 0 {
			t.Fatalf("a valid key: written %v, %d downloads", wrote, n.Load())
		}
	})
	t.Run("no keyring", func(t *testing.T) {
		f := newSiteFixture(t)
		f.hostFiles(nil)
		n := serveMySQLKey(t, k2025, nil)
		f.s.refreshRepoKeys(f.ctx)
		if len(f.agent.ConfigSets()) != 0 || n.Load() != 0 {
			t.Fatalf("no keyring: %d writes, %d downloads", len(f.agent.ConfigSets()), n.Load())
		}
	})
	t.Run("download fails", func(t *testing.T) {
		f := newSiteFixture(t)
		f.hostFiles(map[string][]byte{mysqlKeyring: k2023, mysqlAptSource: source})
		n := serveMySQLKey(t, nil, errors.New("dial tcp: connect: network is unreachable"))
		log := f.logged()
		f.s.refreshRepoKeys(f.ctx)
		if _, wrote := f.agent.File(mysqlKeyring); wrote || n.Load() == 0 {
			t.Fatalf("network down: written %v, %d downloads", wrote, n.Load())
		}
		if !strings.Contains(log.String(), "level=WARN") || !strings.Contains(log.String(), "the next start of the API tries again") || !strings.Contains(log.String(), "network is unreachable") {
			t.Fatalf("log: %s", log)
		}
	})
	t.Run("the URL serves the expired key", func(t *testing.T) {
		f := newSiteFixture(t)
		f.hostFiles(map[string][]byte{mysqlKeyring: k2023, mysqlAptSource: source})
		serveMySQLKey(t, k2023, nil)
		log := f.logged()
		f.s.refreshRepoKeys(f.ctx)
		if _, wrote := f.agent.File(mysqlKeyring); wrote || !strings.Contains(log.String(), "level=WARN") {
			t.Fatalf("written %v; log: %s", wrote, log)
		}
	})
	t.Run("not Oracle's key", func(t *testing.T) {
		f := newSiteFixture(t)
		f.hostFiles(map[string][]byte{mysqlKeyring: keyFixture(t, "nginx_signing.key"), mysqlAptSource: source})
		n := serveMySQLKey(t, k2025, nil)
		f.s.refreshRepoKeys(f.ctx)
		if _, wrote := f.agent.File(mysqlKeyring); wrote || n.Load() != 0 {
			t.Fatalf("an administrator's keyring: written %v, %d downloads", wrote, n.Load())
		}
	})
	t.Run("runs out soon, nothing newer", func(t *testing.T) {
		atKeyTime(t, mysql2025Expiry.Add(-10*24*time.Hour))
		f := newSiteFixture(t)
		f.hostFiles(map[string][]byte{mysqlKeyring: k2025, mysqlAptSource: source})
		n := serveMySQLKey(t, k2025, nil)
		f.s.refreshRepoKeys(f.ctx)
		if _, wrote := f.agent.File(mysqlKeyring); wrote || n.Load() != 1 {
			t.Fatalf("the same key again: written %v, %d downloads", wrote, n.Load())
		}
	})
}

// On EL the start moves the panel's repository to the extended key and has
// rpm's expired copy go; Oracle's own repository file stays as it is.
func TestRefreshMySQLYumKey(t *testing.T) {
	atKeyTime(t, day2026)
	onEL(t)
	k2023, k2025 := keyFixture(t, "RPM-GPG-KEY-mysql-2023"), keyFixture(t, "RPM-GPG-KEY-mysql-2025")
	panel0915 := "[mysql-8.4-lts-community]\nname=MySQL 8.4 LTS Community Server\nbaseurl=https://repo.mysql.com/yum/mysql-8.4-community/el/10/$basearch/\nenabled=1\ngpgcheck=1\ngpgkey=https://repo.mysql.com/RPM-GPG-KEY-mysql-2023\n"
	panel := strings.Replace(panel0915, "mysql-2023", "mysql-2025", 1)

	t.Run("0.9.15's repository and an expired copy", func(t *testing.T) {
		f := newSiteFixture(t)
		f.hostFiles(map[string][]byte{mysqlYumRepo: []byte(panel0915)})
		serveMySQLKey(t, k2025, nil)
		removed := rpmKeys(f, k2023)
		f.s.refreshRepoKeys(f.ctx)
		if repo, _ := f.agent.File(mysqlYumRepo); repo != panel {
			t.Fatalf("repository: %q", repo)
		}
		if removed.Load() != 1 {
			t.Fatalf("rpm's expired copy removed %d times", removed.Load())
		}
	})
	t.Run("renewed already", func(t *testing.T) {
		f := newSiteFixture(t)
		f.hostFiles(map[string][]byte{mysqlYumRepo: []byte(panel)})
		n := serveMySQLKey(t, k2025, nil)
		removed := rpmKeys(f, k2025)
		f.s.refreshRepoKeys(f.ctx)
		if _, wrote := f.agent.File(mysqlYumRepo); wrote || removed.Load() != 0 || n.Load() != 0 {
			t.Fatalf("written %v, removed %d, %d downloads", wrote, removed.Load(), n.Load())
		}
	})
	t.Run("no copy in rpm", func(t *testing.T) {
		f := newSiteFixture(t)
		f.hostFiles(map[string][]byte{mysqlYumRepo: []byte(panel0915)})
		n := serveMySQLKey(t, k2025, nil)
		removed := rpmKeys(f)
		f.s.refreshRepoKeys(f.ctx)
		if repo, _ := f.agent.File(mysqlYumRepo); repo != panel || removed.Load() != 0 || n.Load() != 0 {
			t.Fatalf("repository %q, removed %d, %d downloads", repo, removed.Load(), n.Load())
		}
	})
	t.Run("download fails", func(t *testing.T) {
		f := newSiteFixture(t)
		f.hostFiles(map[string][]byte{mysqlYumRepo: []byte(panel)})
		serveMySQLKey(t, nil, errors.New("network is unreachable"))
		removed := rpmKeys(f, k2023)
		log := f.logged()
		f.s.refreshRepoKeys(f.ctx)
		if removed.Load() != 0 || !strings.Contains(log.String(), "level=WARN") || !strings.Contains(log.String(), "the next start of the API tries again") {
			t.Fatalf("removed %d; log: %s", removed.Load(), log)
		}
	})
	t.Run("Oracle's release package", func(t *testing.T) {
		oracle := "[mysql-8.4-lts-community]\nname=MySQL 8.4 LTS Community Server\nbaseurl=http://repo.mysql.com/yum/mysql-8.4-community/el/10/$basearch/\nenabled=1\ngpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-mysql-2023\n"
		f := newSiteFixture(t)
		f.hostFiles(map[string][]byte{mysqlYumRepo: []byte(oracle)})
		removed := rpmKeys(f, k2023)
		f.s.refreshRepoKeys(f.ctx)
		if len(f.agent.ConfigSets()) != 0 || removed.Load() != 0 || len(f.agent.Tools()) != 0 {
			t.Fatalf("Oracle's file: %d writes, %d removals, %d tool calls", len(f.agent.ConfigSets()), removed.Load(), len(f.agent.Tools()))
		}
		if f.s.repoKeysCheck(f.ctx) != nil {
			t.Fatal("the doctor judged Oracle's repository")
		}
	})
}

func keyLine(t *testing.T, f *siteFixture) *apitypes.Check {
	t.Helper()
	var line *apitypes.Check
	for _, c := range f.s.doctor(f.ctx).Checks {
		if c.Name == "repository keys" {
			if line != nil {
				t.Fatal("two repository keys lines")
			}
			line = &c
		}
	}
	return line
}

func TestDoctorRepositoryKeys(t *testing.T) {
	atKeyTime(t, day2026)
	k2023, k2025 := keyFixture(t, "RPM-GPG-KEY-mysql-2023"), keyFixture(t, "RPM-GPG-KEY-mysql-2025")
	sources := map[string][]byte{
		nginxAptSource: []byte("deb [signed-by=/etc/apt/keyrings/nginx.asc] https://nginx.org/packages/debian trixie nginx\n"),
		nginxKeyring:   keyFixture(t, "nginx_signing.key"),
		surySource:     []byte("deb [signed-by=/etc/apt/keyrings/sury-php.gpg] https://packages.sury.org/php/ trixie main\n"),
		suryKeyring:    keyFixture(t, "sury-apt.gpg"),
		mysqlAptSource: []byte("deb [signed-by=/etc/apt/keyrings/mysql.asc] https://repo.mysql.com/apt/debian/ trixie mysql-8.4-lts mysql-tools\n"),
	}
	with := func(extra map[string][]byte) map[string][]byte {
		m := map[string][]byte{}
		for k, v := range sources {
			m[k] = v
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}

	f := newSiteFixture(t)
	f.hostFiles(with(map[string][]byte{mysqlKeyring: k2025}))
	c := keyLine(t, f)
	if c == nil || c.Status != "ok" || c.Detail != "/etc/apt/keyrings/nginx.asc: no expiry; /etc/apt/keyrings/sury-php.gpg: until 2028-02-04; /etc/apt/keyrings/mysql.asc: until 2027-10-23" {
		t.Fatalf("valid keys: %+v", c)
	}

	f.hostFiles(with(map[string][]byte{mysqlKeyring: k2023}))
	c = keyLine(t, f)
	if c == nil || c.Status != "fail" || !strings.Contains(c.Detail, "/etc/apt/keyrings/mysql.asc: the key expired on 2025-10-22; apt refuses repo.mysql.com with it; the start of the API renews it") {
		t.Fatalf("the expired MySQL key: %+v", c)
	}

	// A month before the extended key runs out.
	atKeyTime(t, mysql2025Expiry.Add(-20*24*time.Hour))
	f.hostFiles(with(map[string][]byte{mysqlKeyring: k2025}))
	if c = keyLine(t, f); c == nil || c.Status != "warn" || !strings.Contains(c.Detail, "mysql.asc: the key expires on 2027-10-23") {
		t.Fatalf("the MySQL key that runs out soon: %+v", c)
	}
	atKeyTime(t, day2026)

	// The source names the keyring, the keyring is gone.
	f.hostFiles(sources)
	if c = keyLine(t, f); c == nil || c.Status != "warn" || !strings.Contains(c.Detail, "/etc/apt/keyrings/mysql.asc cannot be read: no such file or directory") {
		t.Fatalf("missing keyring: %+v", c)
	}

	// A source of somebody else's (another keyring) is not the panel's.
	f.hostFiles(map[string][]byte{mysqlAptSource: []byte("deb [signed-by=/usr/share/keyrings/mysql-apt-config.gpg] http://repo.mysql.com/apt/debian/ trixie mysql-8.0\n"), mysqlKeyring: k2023})
	if c = keyLine(t, f); c != nil {
		t.Fatalf("Oracle's mysql-apt-config source: %+v", c)
	}
	// No vendor source of the panel's: no line.
	f.hostFiles(nil)
	if c = keyLine(t, f); c != nil {
		t.Fatalf("no sources: %+v", c)
	}
}

func TestDoctorRepositoryKeysEL(t *testing.T) {
	atKeyTime(t, day2026)
	onEL(t)
	k2023, k2025 := keyFixture(t, "RPM-GPG-KEY-mysql-2023"), keyFixture(t, "RPM-GPG-KEY-mysql-2025")
	repo := func(key string) map[string][]byte {
		return map[string][]byte{mysqlYumRepo: []byte("[mysql-8.4-lts-community]\nbaseurl=https://repo.mysql.com/yum/mysql-8.4-community/el/10/$basearch/\ngpgcheck=1\ngpgkey=" + key + "\n")}
	}
	f := newSiteFixture(t)

	f.hostFiles(repo(mysqlOldKeyURL))
	rpmKeys(f, k2023)
	c := keyLine(t, f)
	if c == nil || c.Status != "fail" || !strings.Contains(c.Detail, "takes the key from "+mysqlOldKeyURL) || !strings.Contains(c.Detail, "rpm's gpg-pubkey-a8d3785c (repo.mysql.com): the key expired on 2025-10-22; dnf refuses MySQL's packages with it") {
		t.Fatalf("0.9.15's repository: %+v", c)
	}

	f.hostFiles(repo(mysqlKeyURL))
	rpmKeys(f, k2025)
	if c = keyLine(t, f); c == nil || c.Status != "ok" || c.Detail != "rpm's gpg-pubkey-a8d3785c (repo.mysql.com): until 2027-10-23" {
		t.Fatalf("renewed: %+v", c)
	}

	// Before the first MySQL transaction rpm has no copy: nothing to say.
	rpmKeys(f)
	if c = keyLine(t, f); c != nil {
		t.Fatalf("no copy in rpm: %+v", c)
	}

	// No MySQL repository of the panel's: rpm is not asked.
	f.hostFiles(nil)
	rpmKeys(f, k2023)
	before := len(f.agent.Tools())
	if c = keyLine(t, f); c != nil {
		t.Fatalf("no repository: %+v", c)
	}
	for _, tl := range f.agent.Tools()[before:] {
		if tl.Name == "rpm" {
			t.Fatal("rpm asked without the panel's repository")
		}
	}
}

// The start of the API runs the renewal (run.go startupRefresh).
func TestStartupRefreshRenewsTheMySQLKey(t *testing.T) {
	atKeyTime(t, day2026)
	f := newSiteFixture(t)
	f.hostFiles(map[string][]byte{mysqlKeyring: keyFixture(t, "RPM-GPG-KEY-mysql-2023")})
	k2025 := keyFixture(t, "RPM-GPG-KEY-mysql-2025")
	serveMySQLKey(t, k2025, nil)
	f.s.startupRefresh(f.ctx)
	if got, _ := f.agent.File(mysqlKeyring); got != string(k2025) {
		t.Fatalf("after the start the keyring holds %d bytes, not the extended key", len(got))
	}
}
