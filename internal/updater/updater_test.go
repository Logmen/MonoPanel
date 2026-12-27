package updater

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	neturl "net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestNewerComparesVersions(t *testing.T) {
	cases := []struct {
		current, candidate string
		want               bool
	}{
		{"0.5.1", "0.6.0", true},
		{"0.5.1", "v0.6.0", true},
		{"0.6.0", "0.6.0", false},
		{"0.6.0", "0.5.9", false},
		{"0.6.0-dev", "0.6.0", true},        // a dev build is superseded by the release
		{"0.6.0", "0.6.1-rc1", true},        // prereleases only arrive on the beta channel
		{"0.6.0-3-gabc123", "0.6.0", false}, // built after the tag: already newer
		{"0.6.0-3-gabc123", "0.6.1", true},
		{"0.6.0-dirty", "0.6.0", false},
		{"dev", "0.1.0", true}, // a hand-built binary never blocks an update
		{"0.6.0", "not-a-version", false},
	}
	for _, c := range cases {
		if got := Newer(c.current, c.candidate); got != c.want {
			t.Errorf("Newer(%q, %q) = %v, want %v", c.current, c.candidate, got, c.want)
		}
	}
}

// The agent refuses what Downgrade calls one. A build made after a tag holds
// commits the tag lacks: installing the tag over it goes back, although the
// update check (Newer) rightly offers the tag nothing.
func TestDowngrade(t *testing.T) {
	cases := []struct {
		current, candidate string
		want               bool
	}{
		{"0.8.19", "0.9.0", false},
		{"0.8.19", "0.8.19", false},       // a reinstall
		{"0.8.19-dirty", "0.8.19", false}, // the release a working tree was built on
		{"0.8.19", "0.8.18", true},
		{"0.8.19", "v0.8.18", true},
		{"0.8.19-5-gabc1234", "0.8.19", true}, // five commits back
		{"0.8.19-5-gabc1234-dirty", "0.8.19", true},
		{"0.8.19-5-gabc1234", "0.8.19-5-gabc1234", false},
		{"0.8.19-5-gabc1234", "0.8.19-7-gdef5678", false},
		{"0.8.19-5-gabc1234", "0.9.0", false},
		{"0.8.19-5-gabc1234", "0.8.18", true},
		{"0.9.0-beta.2", "0.9.0-beta.1", true}, // prereleases in order
		{"0.9.0-beta.1", "0.9.0-beta.2", false},
		{"0.9.0", "0.9.0-beta.2", true}, // the release is past its betas
		{"0.9.0-beta.2", "0.9.0", false},
		{"0.9.0-beta.1-2-gabc1234", "0.9.0-beta.1", true},
		{"0.9.0", "0.9.0+rebuild", false}, // build metadata changes nothing
		{"0.0.0-dev", "0.8.19", false},    // the Makefile's version without git
		{"dev", "0.1.0", false},           // a hand-built binary blocks nothing
		{"", "0.1.0", false},
		{"0.8.19", "0.8.19.1", true}, // not a version: refused over a known one
		{"0.8.19", "latest", true},
	}
	for _, c := range cases {
		if got := Downgrade(c.current, c.candidate); got != c.want {
			t.Errorf("Downgrade(%q, %q) = %v, want %v", c.current, c.candidate, got, c.want)
		}
	}
}

// Predates tells the versions from before a release: earlier releases,
// their prereleases and the builds made after them. The release's own
// prereleases and builds do not predate it.
func TestPredates(t *testing.T) {
	for _, c := range []struct {
		version string
		want    bool
	}{
		{"0.8.19", true},
		{"v0.8.19", true},
		{"0.7.9", true},
		{"0.8.19-dirty", true},
		{"0.8.19-5-gabc1234", true}, // built on 0.8.19, whatever its commits hold
		{"0.8.19-rc.1", true},
		{"0.8.99", true}, // the whole 0.8 line
		{"0.9.0", false},
		{"0.9.0-rc.1", false}, // the release's own prerelease
		{"0.9.0-3-gabc1234", false},
		{"0.9.0+rebuild", false},
		{"0.9.1", false},
		{"1.0.0", false},
		{"dev", false}, // nobody knows
		{"", false},
		{"latest", false},
	} {
		if got := Predates(c.version, "0.9.0"); got != c.want {
			t.Errorf("Predates(%q, 0.9.0) = %v, want %v", c.version, got, c.want)
		}
	}
	if Predates("0.8.19", "not a version") {
		t.Error("a version predates something unparsable")
	}
}

func TestAssetNames(t *testing.T) {
	if got := AssetName("deb", "amd64", "v0.6.0"); got != "monopanel_0.6.0_amd64.deb" {
		t.Errorf("deb name: %s", got)
	}
	if got := AssetName("rpm", "arm64", "0.6.0"); got != "monopanel-0.6.0.aarch64.rpm" {
		t.Errorf("rpm name: %s", got)
	}
	if got := AssetName("bin", "amd64", "0.6.0"); got != "monopanel-linux-amd64" {
		t.Errorf("binary name: %s", got)
	}
	rel := &Release{Tag: "v0.6.0", Version: "0.6.0", Assets: []Asset{{Name: "monopanel-0.6.0.x86_64.rpm", ID: 7}}}
	if _, err := Select(rel, "debian", "amd64"); err == nil {
		t.Fatal("a release without a .deb must not satisfy a debian host")
	}
	a, err := Select(rel, "rhel", "amd64")
	if err != nil || a.ID != 7 {
		t.Fatalf("select rpm: %+v %v", a, err)
	}
}

func TestSumsAndSignature(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sums := []byte("d0c2f8e9  monopanel_0.6.0_amd64.deb\n" + strings.Repeat("a", 64) + "  SHA256SUMS.other\n")
	parsed := ParseSums(sums)
	if len(parsed) != 1 || parsed["SHA256SUMS.other"] != strings.Repeat("a", 64) {
		t.Fatalf("short digests must be ignored: %v", parsed)
	}
	sig := []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(priv, sums)))
	key := base64.StdEncoding.EncodeToString(pub)
	if err := VerifySums(key, sums, sig); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
	if err := VerifySums(key, append(sums, 'x'), sig); err == nil {
		t.Fatal("a modified checksum list must not verify")
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := VerifySums(base64.StdEncoding.EncodeToString(other), sums, sig); err == nil {
		t.Fatal("a signature from another key must not verify")
	}
	if err := VerifySums("", sums, sig); err == nil {
		t.Fatal("an empty key is not a trust anchor")
	}
}

// fakeReleases serves the part of the GitHub API the panel uses.
type fakeReleases struct {
	*httptest.Server
	assets map[int64][]byte
}

func newFakeReleases(t *testing.T, releases ...map[string]any) *fakeReleases {
	t.Helper()
	f := &fakeReleases{assets: map[int64][]byte{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/acme/panel/releases", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret-token" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		json.NewEncoder(w).Encode(releases) //nolint:errcheck // test double
	})
	mux.HandleFunc("/repos/acme/panel/releases/assets/", func(w http.ResponseWriter, r *http.Request) {
		var id int64
		fmt.Sscanf(filepath.Base(r.URL.Path), "%d", &id)
		body, ok := f.assets[id]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Write(body) //nolint:errcheck // test double
	})
	f.Server = httptest.NewServer(mux)
	t.Cleanup(f.Close)
	return f
}

func TestClientPicksTheHighestVersion(t *testing.T) {
	f := newFakeReleases(t,
		map[string]any{"tag_name": "v0.7.0-rc.2"}, // published without the mark
		map[string]any{"tag_name": "v0.7.0-rc.1", "prerelease": true},
		map[string]any{"tag_name": "v0.6.5", "prerelease": true},
		map[string]any{"tag_name": "v0.6.0", "assets": []map[string]any{{"name": "monopanel_0.6.0_amd64.deb", "id": 11, "size": 3}}},
		map[string]any{"tag_name": "v0.6.1", "draft": true},
		map[string]any{"tag_name": "v0.5.9"},
		map[string]any{"tag_name": "nightly"},
	)
	f.assets[11] = []byte("deb")
	cl := &Client{Repo: "acme/panel", Token: "secret-token", API: f.URL}
	ctx := context.Background()

	rel, err := cl.Latest(ctx, ChannelStable)
	if err != nil {
		t.Fatal(err)
	}
	if rel.Version != "0.6.0" {
		t.Fatalf("stable channel picked %s, want 0.6.0 (drafts, prereleases and junk tags are ignored)", rel.Version)
	}
	beta, err := cl.Latest(ctx, ChannelBeta)
	if err != nil {
		t.Fatal(err)
	}
	if beta.Version != "0.7.0-rc.2" || !beta.Prerelease {
		t.Fatalf("beta channel picked %s (prerelease %v), want 0.7.0-rc.2, a prerelease", beta.Version, beta.Prerelease)
	}

	a, err := Select(rel, "debian", "amd64")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), a.Name)
	sum, err := cl.SaveTo(ctx, a, path)
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256([]byte("deb"))
	if sum != hex.EncodeToString(want[:]) {
		t.Fatalf("digest %s does not describe the downloaded file", sum)
	}
	if b, _ := os.ReadFile(path); string(b) != "deb" {
		t.Fatalf("downloaded %q", b)
	}
	if onDisk, _ := FileSHA256(path); onDisk != sum {
		t.Fatal("FileSHA256 disagrees with the download")
	}
}

func TestClientReportsMissingAccess(t *testing.T) {
	f := newFakeReleases(t)
	cl := &Client{Repo: "acme/panel", Token: "wrong", API: f.URL}
	_, err := cl.Latest(context.Background(), ChannelStable)
	if err == nil || !strings.Contains(err.Error(), "check the repository name and the token") {
		t.Fatalf("a private repository answers 404; the panel must say why: %v", err)
	}
	if _, err := (&Client{Repo: "not-a-repo"}).Latest(context.Background(), ChannelStable); err == nil {
		t.Fatal("owner/name is required")
	}
}

func TestReadStateSurvivesAMissingFile(t *testing.T) {
	dir := t.TempDir()
	st, err := ReadState(dir)
	if err != nil || st != nil {
		t.Fatalf("no update yet: %v %v", st, err)
	}
	if err := (&Installer{Dir: dir}).writeState(&State{Status: StatusDone, From: "0.5.1", To: "0.6.0"}); err != nil {
		t.Fatal(err)
	}
	st, err = ReadState(dir)
	if err != nil || st == nil || st.To != "0.6.0" {
		t.Fatalf("state round trip: %+v %v", st, err)
	}
}

// A slow link is not an error: a package that trickles in for longer than
// any fixed deadline still arrives, while a body that stops sending is
// given up after the idle period.
func TestSaveToSlowLinkAndStall(t *testing.T) {
	stall := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fl, _ := w.(http.Flusher)
		for i := 0; i < 8; i++ {
			w.Write([]byte("chunk-of-the-package\n")) //nolint:errcheck // test server
			fl.Flush()
			if stall && i == 2 {
				time.Sleep(700 * time.Millisecond)
			} else {
				time.Sleep(60 * time.Millisecond)
			}
		}
	}))
	defer srv.Close()
	c := &Client{Repo: "o/r", API: srv.URL, Idle: 300 * time.Millisecond, RetryDelay: time.Millisecond}
	dir := t.TempDir()
	// 8 × 60 ms is longer than the idle period, but data keeps coming.
	sum, err := c.SaveTo(context.Background(), Asset{ID: 1}, filepath.Join(dir, "a.deb"))
	if err != nil || sum == "" {
		t.Fatalf("slow link must succeed: %v", err)
	}
	stall = true
	if _, err := c.SaveTo(context.Background(), Asset{ID: 1}, filepath.Join(dir, "b.deb")); err == nil {
		t.Fatal("a stalled body must fail")
	}
	if _, err := os.Stat(filepath.Join(dir, "b.deb")); err == nil {
		t.Fatal("a failed download must not leave the file in place")
	}
}

// With the anonymous API quota gone, a public repository is still readable:
// the site's redirect names the latest tag and the assets have plain
// addresses. A token means a private repository, where nothing else works.
func TestClientFallsBackWithoutAPIWhenRateLimited(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"message":"API rate limit exceeded for 203.0.113.9."}`)
	}))
	defer api.Close()
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/acme/panel/releases/latest":
			http.Redirect(w, r, "/acme/panel/releases/tag/v0.7.2", http.StatusFound)
		case "/acme/empty/releases/latest":
			http.Redirect(w, r, "/acme/empty/releases", http.StatusFound)
		case "/acme/early/releases/latest": // a prerelease published without the mark
			http.Redirect(w, r, "/acme/early/releases/tag/v0.8.0-rc.1", http.StatusFound)
		case "/acme/panel/releases/download/v0.7.2/SHA256SUMS", "/acme/early/releases/download/v0.8.0-rc.1/SHA256SUMS":
			http.Redirect(w, r, "/objects/sums", http.StatusFound)
		case "/objects/sums":
			fmt.Fprint(w, "0000  monopanel_0.7.2_amd64.deb\n")
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()
	ctx := context.Background()
	c := &Client{Repo: "acme/panel", API: api.URL, Site: site.URL}
	rel, err := c.Latest(ctx, ChannelStable)
	if err != nil || rel.Version != "0.7.2" || rel.Tag != "v0.7.2" {
		t.Fatalf("latest without the API: %v %+v", err, rel)
	}
	a, err := Select(rel, "debian", "amd64")
	if err != nil || a.URL != site.URL+"/acme/panel/releases/download/v0.7.2/monopanel_0.7.2_amd64.deb" {
		t.Fatalf("asset by name: %v %+v", err, a)
	}
	sums, _ := rel.Asset(SumsFile)
	if b, err := c.Bytes(ctx, sums); err != nil || !strings.Contains(string(b), "monopanel_0.7.2_amd64.deb") {
		t.Fatalf("checksum list by its address: %v %q", err, b)
	}
	if rel, err := c.ByTag(ctx, "0.7.2"); err != nil || rel.Version != "0.7.2" {
		t.Fatalf("by tag without the API: %v %+v", err, rel)
	}
	if _, err := c.ByTag(ctx, "0.1.0"); !errors.Is(err, ErrNoRelease) {
		t.Fatalf("a tag without assets is no release: %v", err)
	}
	if _, err := (&Client{Repo: "acme/empty", API: api.URL, Site: site.URL}).Latest(ctx, ChannelStable); !errors.Is(err, ErrNoRelease) {
		t.Fatalf("a repository without releases: %v", err)
	}
	early := &Client{Repo: "acme/early", API: api.URL, Site: site.URL}
	if rel, err := early.Latest(ctx, ChannelStable); !errors.Is(err, ErrRateLimited) || !strings.Contains(err.Error(), "v0.8.0-rc.1, is a prerelease") {
		t.Fatalf("a prerelease on the stable channel: %v %+v", err, rel)
	}
	if rel, err := early.Latest(ctx, ChannelBeta); err != nil || rel.Version != "0.8.0-rc.1" || !rel.Prerelease {
		t.Fatalf("the same one on the beta channel: %v %+v", err, rel)
	}
	c.Token = "token"
	if _, err := c.Latest(ctx, ChannelStable); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("with a token the rate limit is reported, not worked around: %v", err)
	}
}

// A dropped connection, a 5xx or a body that breaks off halfway is retried;
// a missing release is not. The half-written file of a failed attempt never
// survives, and the retried download ends up complete.
func TestClientRetriesTransientFailures(t *testing.T) {
	var releases, assets, missing int
	pkg := strings.Repeat("package-bytes\n", 2000)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/releases"):
			releases++
			if releases == 1 {
				conn, _, _ := w.(http.Hijacker).Hijack()
				conn.Close() //nolint:errcheck // test server
				return
			}
			if releases == 2 {
				http.Error(w, "unicorn", http.StatusBadGateway)
				return
			}
			w.Write([]byte(`[{"tag_name":"v1.2.3","assets":[{"name":"a.deb","id":7,"size":1}]}]`)) //nolint:errcheck // test server
		case strings.HasSuffix(r.URL.Path, "/assets/7"):
			assets++
			if assets == 1 {
				// Promise the whole package, send a third, hang up.
				w.Header().Set("Content-Length", strconv.Itoa(len(pkg)))
				w.Write([]byte(pkg[:len(pkg)/3])) //nolint:errcheck // test server
				w.(http.Flusher).Flush()
				conn, _, _ := w.(http.Hijacker).Hijack()
				conn.Close() //nolint:errcheck // test server
				return
			}
			w.Write([]byte(pkg)) //nolint:errcheck // test server
		case strings.HasSuffix(r.URL.Path, "/assets/8"):
			missing++
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c := &Client{Repo: "o/r", API: srv.URL, RetryDelay: time.Millisecond}
	ctx := context.Background()
	rel, err := c.Latest(ctx, ChannelStable)
	if err != nil || rel.Version != "1.2.3" || releases != 3 {
		t.Fatalf("latest: %+v %v after %d requests", rel, err, releases)
	}
	dir := t.TempDir()
	sum, err := c.SaveTo(ctx, Asset{ID: 7}, filepath.Join(dir, "a.deb"))
	if err != nil || assets != 2 {
		t.Fatalf("save: %v after %d requests", err, assets)
	}
	got, _ := os.ReadFile(filepath.Join(dir, "a.deb"))
	want := sha256.Sum256([]byte(pkg))
	if string(got) != pkg || sum != hex.EncodeToString(want[:]) {
		t.Fatalf("saved %d bytes, sum %s", len(got), sum)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("leftovers of the failed attempt: %v", entries)
	}
	if _, err := c.SaveTo(ctx, Asset{ID: 8}, filepath.Join(dir, "b.deb")); err == nil || missing != 1 {
		t.Fatalf("a 404 must fail at once: %v after %d requests", err, missing)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	start := time.Now()
	if _, err := (&Client{Repo: "o/r", API: "http://127.0.0.1:1"}).Latest(cctx, ChannelStable); err == nil || time.Since(start) > time.Second {
		t.Fatalf("a cancelled context must not wait for retries: %v in %s", err, time.Since(start))
	}
}

// The state goes through the writer the installer is given (the panel's
// writes it without following a symlink), and the binary backup into
// BackupDir, which a rollback reads as root.
func TestInstallerKeepsStateAndBackupApart(t *testing.T) {
	state, backups := t.TempDir(), t.TempDir()
	bin := filepath.Join(t.TempDir(), "monopanel")
	if err := os.WriteFile(bin, []byte("old binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	var wrote []string
	i := &Installer{Dir: state, BackupDir: backups, Binary: bin, From: "0.8.19",
		WriteState: func(dir string, data []byte) error {
			wrote = append(wrote, dir)
			return writeStateFile(dir, data)
		}}
	if err := i.writeState(&State{Status: StatusInstalling}); err != nil || len(wrote) != 1 || wrote[0] != state {
		t.Fatalf("state writer: %v %q", err, wrote)
	}
	b, err := i.backupBinary()
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(b) != backups {
		t.Fatalf("backup %s, want it in %s", b, backups)
	}
	if st, _ := os.Stat(b); st.Mode().Perm() != 0o700 {
		t.Fatalf("backup mode %v", st.Mode().Perm())
	}
	if entries, _ := os.ReadDir(state); len(entries) != 1 {
		t.Fatalf("state dir holds %d entries, want state.json only", len(entries))
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// The token goes over TLS or to this host, and nowhere else: not to an API
// whose address is plain http, and not along a redirect that leaves TLS.
// Without it a private repository is not found, and the error says why.
func TestTokenIsNotSentInTheClear(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://ghe.example.com/api/v3": true, "http://ghe.example.com/api/v3": false, "http://192.0.2.7:8080": false, "http://127.0.0.1.example.com": false,
		"http://127.0.0.1:8098": true, "http://[::1]:8098/x": true, "http://localhost": true,
	} {
		u, err := neturl.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if TokenMayGo(u) != want {
			t.Errorf("%s: %v", raw, TokenMayGo(u))
		}
	}
	for _, c := range []struct {
		api, to string
		want    []string // "<url>: <Authorization>"
	}{
		{"http://ghe.example.com/api/v3", "", []string{"http://ghe.example.com: "}},
		{"https://ghe.example.com/api/v3", "", []string{"https://ghe.example.com: Bearer the-token"}},
		{"https://ghe.example.com/api/v3", "https://ghe.example.com/moved", []string{"https://ghe.example.com: Bearer the-token", "https://ghe.example.com: Bearer the-token"}},
		{"https://ghe.example.com/api/v3", "http://ghe.example.com/moved", []string{"https://ghe.example.com: Bearer the-token", "http://ghe.example.com: "}},
		{"https://ghe.example.com/api/v3", "https://other.example.org/moved", []string{"https://ghe.example.com: Bearer the-token", "https://other.example.org: "}},
	} {
		var got []string
		cl := &Client{Repo: "acme/panel", Token: "the-token", API: c.api, HTTP: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			got = append(got, r.URL.Scheme+"://"+r.URL.Host+": "+r.Header.Get("Authorization"))
			res := &http.Response{StatusCode: http.StatusNotFound, Header: http.Header{}, Body: http.NoBody, Request: r}
			if c.to != "" && len(got) == 1 {
				res.StatusCode = http.StatusFound
				res.Header.Set("Location", c.to)
			}
			return res, nil
		})}}
		_, err := cl.Latest(context.Background(), ChannelStable)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s, redirected to %q: %q", c.api, c.to, got)
		}
		if err == nil || strings.Contains(err.Error(), "the token was not sent") != strings.HasPrefix(c.api, "http://") {
			t.Errorf("%s: %v", c.api, err)
		}
	}
}

// A download ends where a package cannot go on: at the size the release
// names, or at the largest a package may have. It is not tried again, and
// nothing of it stays.
func TestDownloadIsBounded(t *testing.T) {
	was := maxDownload
	maxDownload = 64 << 10
	t.Cleanup(func() { maxDownload = was })
	// The body is as long as the path says; "endless" goes on until nobody
	// listens any more.
	asked := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		if n, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/declared/")); err == nil {
			w.Header().Set("Content-Length", strconv.Itoa(n))
			w.Write(make([]byte, 100)) //nolint:errcheck // test server
			return
		}
		if n, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/")); err == nil {
			w.Write(make([]byte, n)) //nolint:errcheck // test server
			return
		}
		for {
			if _, err := w.Write(make([]byte, 4<<10)); err != nil {
				return
			}
		}
	}))
	t.Cleanup(srv.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c := &Client{Repo: "o/r", API: srv.URL, RetryDelay: time.Millisecond}
	for what, tc := range map[string]struct {
		size  int64
		body  string
		asked int
	}{
		"it does not end":                {0, "/endless", 1},
		"it does not end, a size is set": {1000, "/endless", 1},
		"more than the release says":     {1000, "/1001", 1},
		"the answer declares too much":   {0, "/declared/8388608", 1},
		"the release says more already":  {128 << 10, "/100", 0},
	} {
		dir := t.TempDir()
		asked = 0
		_, err := c.SaveTo(ctx, Asset{Name: "monopanel.deb", URL: srv.URL + tc.body, Size: tc.size}, filepath.Join(dir, "a.deb"))
		if err == nil || !strings.Contains(err.Error(), "monopanel.deb is ") || !strings.Contains(err.Error(), "given up") {
			t.Errorf("%s: %v", what, err)
		}
		if asked != tc.asked {
			t.Errorf("%s: asked %d times", what, asked)
		}
		if left, _ := os.ReadDir(dir); len(left) > 0 {
			t.Errorf("%s: %s stays", what, left[0].Name())
		}
	}
	// One of exactly that size is a package like any other.
	for _, a := range []Asset{{URL: srv.URL + "/1000", Size: 1000}, {URL: srv.URL + "/65536"}} {
		if _, err := c.SaveTo(ctx, a, filepath.Join(t.TempDir(), "a.deb")); err != nil {
			t.Error(err)
		}
	}
}
