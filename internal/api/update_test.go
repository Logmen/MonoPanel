package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/auth"
	"monopanel/internal/buildinfo"
	"monopanel/internal/config"
	"monopanel/internal/store"
	"monopanel/internal/updater"
)

// release is a published version served by a fake GitHub, the way the update
// job sees one: a package, a checksum list and a signature over it.
type release struct {
	*httptest.Server
	pkgName  string
	pkgBody  []byte
	pkgSum   string
	pub      string
	sums     []byte
	sig      []byte
	assets   map[int64][]byte
	unsigned bool
}

// newRelease publishes version v of the panel for this host's architecture.
func newRelease(t *testing.T, v string, opts ...func(*release)) *release {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("not really a package, but it hashes like one")
	sum := sha256.Sum256(body)
	r := &release{
		pkgName: updater.AssetName("deb", runtime.GOARCH, v),
		pkgBody: body,
		pkgSum:  hex.EncodeToString(sum[:]),
		pub:     base64.StdEncoding.EncodeToString(pub),
		assets:  map[int64][]byte{},
	}
	for _, o := range opts {
		o(r)
	}
	r.sums = []byte(r.pkgSum + "  " + r.pkgName + "\n")
	r.sig = []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(priv, r.sums)))

	assets := []map[string]any{
		{"name": r.pkgName, "id": 1, "size": len(r.pkgBody)},
		{"name": updater.SumsFile, "id": 2, "size": len(r.sums)},
	}
	r.assets[1], r.assets[2] = r.pkgBody, r.sums
	if !r.unsigned {
		assets = append(assets, map[string]any{"name": updater.SigFile, "id": 3, "size": len(r.sig)})
		r.assets[3] = r.sig
	}
	rel := []map[string]any{{"tag_name": "v" + v, "name": "MonoPanel " + v, "body": "исправления", "assets": assets}}

	mux := http.NewServeMux()
	mux.HandleFunc("/repos/acme/panel/releases", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(rel) //nolint:errcheck // test double
	})
	mux.HandleFunc("/repos/acme/panel/releases/tags/v"+v, func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(rel[0]) //nolint:errcheck // test double
	})
	mux.HandleFunc("/repos/acme/panel/releases/assets/", func(w http.ResponseWriter, req *http.Request) {
		var id int64
		fmt.Sscanf(filepath.Base(req.URL.Path), "%d", &id)
		w.Write(r.assets[id]) //nolint:errcheck // test double
	})
	r.Server = httptest.NewServer(mux)
	t.Cleanup(r.Close)
	return r
}

// withWrongSums publishes a checksum list that does not describe the package.
func withWrongSums(r *release) { r.pkgSum = strings.Repeat("0", 64) }

// unsigned publishes a release with no signature asset.
func unsigned(r *release) { r.unsigned = true }

// configure points the panel at the fake repository.
func (f *siteFixture) configureUpdates(r *release) apitypes.UpdateStatus {
	f.t.Helper()
	var st apitypes.UpdateStatus
	f.call(http.MethodPut, "/system/update", map[string]any{
		"repo": "acme/panel", "api": r.URL, "token": "secret-token", "channel": "stable",
	}, http.StatusOK, &st)
	return st
}

func TestUpdateInstallsSignedRelease(t *testing.T) {
	rel := newRelease(t, "9.9.9")
	f := newFixture(t, func(c *config.Config) { c.Update.PublicKey = rel.pub })

	st := f.configureUpdates(rel)
	if !st.Settings.HasToken || st.Settings.Repo != "acme/panel" || !st.KeyPinned {
		t.Fatalf("settings not stored: %+v", st.Settings)
	}

	f.call(http.MethodPost, "/system/update/check", nil, http.StatusOK, &st)
	if !st.Available || st.Latest != "9.9.9" || st.Tag != "v9.9.9" {
		t.Fatalf("check found %+v", st)
	}
	if st.CheckedAt == nil || st.LastError != "" {
		t.Fatalf("check should record when it ran and no error: %+v", st)
	}

	// Packages left by earlier updates are dropped, not kept forever.
	stale := filepath.Join(f.s.cfg.DownloadsDir(), "monopanel_0.0.1_amd64.deb")
	if err := os.MkdirAll(f.s.cfg.DownloadsDir(), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stale, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}

	var ref struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPost, "/system/update/apply", map[string]any{}, http.StatusAccepted, &ref)
	if job := f.waitJob(ref.JobID); job.Status != store.JobDone {
		t.Fatalf("update job failed: %s", job.Error)
	}
	if _, err := os.Stat(stale); err == nil {
		t.Error("the package from a previous update is still taking up space")
	}

	call, ok := f.agent.LastCall("/v1/panel/install")
	if !ok {
		t.Fatal("the agent was never asked to install the package")
	}
	var req agent.InstallPanelRequest
	if err := json.Unmarshal(call.Body, &req); err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(f.s.cfg.DownloadsDir(), rel.pkgName)
	if req.Package != want || req.Version != "9.9.9" || !strings.EqualFold(req.SHA256, rel.pkgSum) {
		t.Fatalf("agent asked to install %+v, want %s at %s", req, rel.pkgSum, want)
	}
	if req.Sums == "" || req.Sig == "" {
		t.Fatal("the agent must receive the signed checksums, not just a digest the API computed itself")
	}
	if err := updater.VerifySums(rel.pub, []byte(req.Sums), []byte(req.Sig)); err != nil {
		t.Fatalf("what the agent got does not verify: %v", err)
	}
	if b, err := os.ReadFile(want); err != nil || string(b) != string(rel.pkgBody) {
		t.Fatalf("staged package: %v", err)
	}
}

// Installing the newest release is a check too: after it the status must not
// keep offering, as the latest one, the older release an earlier check saw.
func TestUpdateApplyRemembersTheReleaseItFound(t *testing.T) {
	rel := newRelease(t, "9.9.9")
	f := newFixture(t, func(c *config.Config) { c.Update.PublicKey = rel.pub })
	f.configureUpdates(rel)
	c := f.s.loadUpdateConfig(f.ctx)
	c.Latest = &updater.Release{Version: "9.9.8", Tag: "v9.9.8"}
	if err := f.s.saveUpdateConfig(f.ctx, c); err != nil {
		t.Fatal(err)
	}

	var ref struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPost, "/system/update/apply", map[string]any{}, http.StatusAccepted, &ref)
	if job := f.waitJob(ref.JobID); job.Status != store.JobDone {
		t.Fatalf("update job failed: %s", job.Error)
	}
	var st apitypes.UpdateStatus
	f.call(http.MethodGet, "/system/update", nil, http.StatusOK, &st)
	if st.Latest != "9.9.9" || st.Tag != "v9.9.9" || st.CheckedAt == nil {
		t.Fatalf("the status still shows what the earlier check saw: %+v", st)
	}
}

// The daily upgrade of nginx, PHP and Apache and the panel's update never
// run together, in either order, though the fixture's second worker is free
// and their lock keys differ: the one that comes while the other runs stays
// queued until the other is over, then runs — it does not fail for it.
func TestUpgradeAndUpdateNeverRunTogether(t *testing.T) {
	rel := newRelease(t, "9.9.9")
	for _, first := range []string{"stack.upgrade", "panel.update"} {
		f := newFixture(t, func(c *config.Config) { c.Update.PublicKey = rel.pub })
		f.configureUpdates(rel)
		// The first job stops at its first call of the package manager or of
		// the install until the test lets it go on.
		held := map[string]string{"stack.upgrade": "/v1/pkg", "panel.update": "/v1/panel/install"}[first]
		entered, release := make(chan struct{}), make(chan struct{})
		var once, freed sync.Once
		free := func() { freed.Do(func() { close(release) }) }
		// a failure lets the held call go before the fixture shuts its
		// fake agent down, which waits for it
		t.Cleanup(free)
		f.agent.SetBefore(func(path string, body []byte) {
			if path != held || (path == "/v1/pkg" && !strings.Contains(string(body), `"update-index"`)) {
				return
			}
			once.Do(func() {
				close(entered)
				<-release
			})
		})
		var upgrade, update struct {
			JobID int64 `json:"job_id"`
		}
		start := map[string]func(){
			"stack.upgrade": func() { f.call(http.MethodPost, "/stack/upgrade", map[string]any{}, http.StatusAccepted, &upgrade) },
			"panel.update": func() {
				f.call(http.MethodPost, "/system/update/apply", map[string]any{}, http.StatusAccepted, &update)
			},
		}
		second := map[string]string{"stack.upgrade": "panel.update", "panel.update": "stack.upgrade"}[first]
		start[first]()
		select {
		case <-entered:
		case <-time.After(20 * time.Second):
			t.Fatalf("%s did not start", first)
		}
		start[second]()
		ids := map[string]int64{"stack.upgrade": upgrade.JobID, "panel.update": update.JobID}
		time.Sleep(1500 * time.Millisecond) // the free worker's ticks claim what they may
		if got, _ := f.db.GetJob(f.ctx, ids[second]); got.Status != store.JobQueued {
			t.Fatalf("%s is %s while %s runs", second, got.Status, first)
		}
		free()
		a, b := f.waitJob(ids[first]), f.waitJob(ids[second])
		if a.Status != store.JobDone || b.Status != store.JobDone {
			t.Fatalf("%s %s %s, %s %s %s", first, a.Status, a.Error, second, b.Status, b.Error)
		}
		if b.StartedAt.Before(*a.FinishedAt) {
			t.Fatalf("%s started at %v, before %s ended at %v", second, b.StartedAt, first, a.FinishedAt)
		}
	}
}

func TestUpdateRefusesAPackageTheChecksumsDoNotDescribe(t *testing.T) {
	rel := newRelease(t, "9.9.9", withWrongSums)
	f := newFixture(t, func(c *config.Config) { c.Update.PublicKey = rel.pub })
	f.configureUpdates(rel)

	var ref struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPost, "/system/update/apply", map[string]any{}, http.StatusAccepted, &ref)
	job := f.waitJob(ref.JobID)
	if job.Status != store.JobFailed || !strings.Contains(job.Error, "checksum") {
		t.Fatalf("a package that does not match its signed digest must not install: %s %s", job.Status, job.Error)
	}
	if f.agent.Called("/v1/panel/install") {
		t.Fatal("the agent was asked to install it anyway")
	}
}

func TestUpdateRefusesAnUnsignedReleaseWhenAKeyIsPinned(t *testing.T) {
	rel := newRelease(t, "9.9.9", unsigned)
	f := newFixture(t, func(c *config.Config) { c.Update.PublicKey = rel.pub })
	f.configureUpdates(rel)

	var ref struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPost, "/system/update/apply", map[string]any{}, http.StatusAccepted, &ref)
	job := f.waitJob(ref.JobID)
	if job.Status != store.JobFailed || !strings.Contains(job.Error, "not signed") {
		t.Fatalf("an unsigned release must be refused where a key is pinned: %s %s", job.Status, job.Error)
	}

	// With the check switched off the same release installs: the digest still
	// has to match, but nothing vouches for who produced it. (An empty setting
	// means the built-in key, so switching off has to be explicit.)
	f2 := newFixture(t, func(c *config.Config) { c.Update.PublicKey = updater.KeyOff })
	f2.configureUpdates(rel)
	f2.call(http.MethodPost, "/system/update/apply", map[string]any{}, http.StatusAccepted, &ref)
	if job := f2.waitJob(ref.JobID); job.Status != store.JobDone {
		t.Fatalf("unsigned release on an unpinned host: %s %s", job.Status, job.Error)
	}
}

func TestUpdateSettingsValidatedAndAdminOnly(t *testing.T) {
	f := newSiteFixture(t)
	f.call(http.MethodPut, "/system/update", map[string]any{"repo": "not a repo"}, http.StatusUnprocessableEntity, nil)
	f.call(http.MethodPut, "/system/update", map[string]any{"repo": "acme/panel", "api": "ftp://nope"}, http.StatusUnprocessableEntity, nil)

	// A repository URL is accepted where owner/name is expected: it is what
	// people paste out of the browser.
	var st apitypes.UpdateStatus
	f.call(http.MethodPut, "/system/update", map[string]any{"repo": "https://github.com/acme/panel.git", "check_hours": 0}, http.StatusOK, &st)
	if st.Settings.Repo != "acme/panel" || st.Settings.CheckHours != 0 {
		t.Fatalf("settings: %+v", st.Settings)
	}
	// Nothing was checked yet, so nothing is offered.
	f.call(http.MethodGet, "/system/update", nil, http.StatusOK, &st)
	if st.Available || st.Latest != "" {
		t.Fatalf("no check has run: %+v", st)
	}

	// A token is issued for one repository and must not follow the panel to
	// another one, nor survive updates being switched off.
	f.call(http.MethodPut, "/system/update", map[string]any{"repo": "acme/panel", "api": "https://ghe.example.com/api/v3", "token": "for-acme"}, http.StatusOK, &st)
	if !st.Settings.HasToken {
		t.Fatal("token not stored")
	}
	f.call(http.MethodPut, "/system/update", map[string]any{"repo": "other/panel"}, http.StatusOK, &st)
	if st.Settings.HasToken {
		t.Error("the token of the previous repository would be sent to the new one")
	}
	if st.Settings.API != "https://ghe.example.com/api/v3" {
		t.Errorf("the API endpoint belongs to the server, not the repository: %q", st.Settings.API)
	}

	// "-" switches updates off again: source, endpoint, token and cache. The
	// answer is decoded into a fresh value — "api" is omitted when empty, and
	// reusing st would keep showing the old endpoint.
	f.call(http.MethodPut, "/system/update", map[string]any{"repo": "acme/panel", "token": "again"}, http.StatusOK, &st)
	var off apitypes.UpdateStatus
	f.call(http.MethodPut, "/system/update", map[string]any{"repo": "-"}, http.StatusOK, &off)
	if off.Settings.Repo != "" || off.Settings.API != "" || off.Settings.HasToken {
		t.Fatalf("switching updates off must leave nothing behind: %+v", off.Settings)
	}
	if off.Settings.CheckHours != 0 {
		t.Errorf("the schedule is a preference and should survive: %+v", off.Settings)
	}

	h, _ := auth.HashPassword("alex-password")
	owner, err := f.db.GetUserByLogin(f.ctx, "alex")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.SetUserPassword(f.ctx, owner.ID, h); err != nil {
		t.Fatal(err)
	}
	f.loginAs("alex", "alex-password")
	f.call(http.MethodGet, "/system/update", nil, http.StatusForbidden, nil)
	f.call(http.MethodPost, "/system/update/apply", map[string]any{}, http.StatusForbidden, nil)
}

// A repository is a name at a server: the token stored for it does not go to
// another server, and what was found there is forgotten with it. It is not
// taken for an address it would travel to in the clear.
func TestUpdateTokenStaysWithItsServer(t *testing.T) {
	rel := newRelease(t, "9.9.9")
	f := newSiteFixture(t)
	put := func(body map[string]any) apitypes.UpdateStatus {
		t.Helper()
		var st apitypes.UpdateStatus
		f.call(http.MethodPut, "/system/update", body, http.StatusOK, &st)
		return st
	}
	f.configureUpdates(rel)
	var st apitypes.UpdateStatus
	f.call(http.MethodPost, "/system/update/check", nil, http.StatusOK, &st)
	if st.Latest != "9.9.9" {
		t.Fatalf("the check: %+v", st)
	}
	if st = put(map[string]any{"api": rel.URL + "/", "channel": "beta"}); !st.Settings.HasToken || st.Latest != "9.9.9" {
		t.Fatalf("the same address again: %+v", st)
	}
	if st = put(map[string]any{"api": "https://ghe.example.com/api/v3"}); st.Settings.HasToken || st.Latest != "" || st.CheckedAt != nil {
		t.Fatalf("another server gets the token, or its releases: %+v", st)
	}
	if st = put(map[string]any{"token": "for-ghe"}); !st.Settings.HasToken {
		t.Fatal("not stored")
	}
	if st = put(map[string]any{"api": "-"}); st.Settings.HasToken || st.Settings.API != "" {
		t.Fatalf("api.github.com gets the token of another server: %+v", st.Settings)
	}
	if st = put(map[string]any{"token": "for-github"}); !st.Settings.HasToken {
		t.Fatal("not stored")
	}
	if st = put(map[string]any{"api": "https://API.github.com"}); !st.Settings.HasToken {
		t.Fatalf("the default address written out is no other server: %+v", st.Settings)
	}
	if st = put(map[string]any{"api": "https://ghe.example.com/api/v3", "token": "both"}); !st.Settings.HasToken {
		t.Fatal("the token that came with the address is not stored")
	}

	// Plain http will do for a public repository.
	for what, body := range map[string]map[string]any{
		"address and token": {"api": "http://ghe.example.com/api/v3", "token": "in-the-clear"},
		"an IP address":     {"api": "http://192.0.2.7/api/v3", "token": "in-the-clear"},
	} {
		if code, detail := fwCall(f, http.MethodPut, "/system/update", body); code != http.StatusUnprocessableEntity || !strings.Contains(detail, "in the clear") {
			t.Errorf("%s: %d %s", what, code, detail)
		}
	}
	if st = put(map[string]any{"api": "http://ghe.example.com/api/v3"}); st.Settings.HasToken || st.Settings.API != "http://ghe.example.com/api/v3" {
		t.Fatalf("plain http without a token: %+v", st.Settings)
	}
	if code, detail := fwCall(f, http.MethodPut, "/system/update", map[string]any{"token": "in-the-clear"}); code != http.StatusUnprocessableEntity || !strings.Contains(detail, "in the clear") {
		t.Errorf("a token for it: %d %s", code, detail)
	}
	// One stored so by an older version does not stand in the way of the
	// other settings.
	enc, err := f.s.secrets.Encrypt("older")
	if err != nil {
		t.Fatal(err)
	}
	c := f.s.loadUpdateConfig(f.ctx)
	c.TokenEnc = enc
	if err := f.s.saveUpdateConfig(f.ctx, c); err != nil {
		t.Fatal(err)
	}
	if st = put(map[string]any{"check_hours": 12}); !st.Settings.HasToken || st.Settings.CheckHours != 12 {
		t.Fatalf("another setting: %+v", st.Settings)
	}
}

// A package built from a repository knows where its releases live: without
// a configured repository the panel checks there, until told otherwise.
func TestUpdateRepositoryFromBuild(t *testing.T) {
	rel := newRelease(t, "9.9.9")
	prev := buildinfo.Repo
	buildinfo.Repo = "acme/panel"
	t.Cleanup(func() { buildinfo.Repo = prev })
	f := newSiteFixture(t)
	var st apitypes.UpdateStatus
	f.call(http.MethodGet, "/system/update", nil, http.StatusOK, &st)
	if st.Settings.Repo != "acme/panel" || !st.Settings.RepoBuiltIn {
		t.Fatalf("the build's repository must be the default: %+v", st.Settings)
	}
	// The fake lives elsewhere and wants its token; the repository stays the built-in one.
	f.call(http.MethodPut, "/system/update", map[string]any{"api": rel.URL, "token": "secret-token"}, http.StatusOK, &st)
	f.call(http.MethodPost, "/system/update/check", nil, http.StatusOK, &st)
	if !st.Available || st.Latest != "9.9.9" || !st.Settings.RepoBuiltIn {
		t.Fatalf("check against the built-in repository: %+v", st)
	}
	// "-" switches updates off; it must not fall back to the build.
	f.call(http.MethodPut, "/system/update", map[string]any{"repo": "-"}, http.StatusOK, &st)
	if st.Settings.Repo != "" || st.Settings.RepoBuiltIn {
		t.Fatalf("updates must be off: %+v", st.Settings)
	}
	f.call(http.MethodPost, "/system/update/check", nil, http.StatusUnprocessableEntity, nil)
	// Naming the repository makes it a setting like any other.
	f.call(http.MethodPut, "/system/update", map[string]any{"repo": "acme/panel"}, http.StatusOK, &st)
	if st.Settings.Repo != "acme/panel" || st.Settings.RepoBuiltIn {
		t.Fatalf("explicit repository: %+v", st.Settings)
	}
}
