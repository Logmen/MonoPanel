// Package updater finds MonoPanel releases published as packages in a git
// repository, verifies them against a signed checksum list and installs them.
//
// The panel updates itself, so the install half runs detached from both the
// API and the agent (see install.go): the process that starts an update is
// killed by the very restart it triggers.
package updater

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	neturl "net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/mod/semver"
)

// Channels. Beta also considers prereleases; stable never does (prerelease).
const (
	ChannelStable = "stable"
	ChannelBeta   = "beta"
)

// Names of the release assets the panel looks for. SumsFile lists every other
// asset's SHA-256; SigFile is a detached ed25519 signature over SumsFile, so
// one signature covers the whole release.
const (
	SumsFile = "SHA256SUMS"
	SigFile  = "SHA256SUMS.sig"
)

// DefaultAPI is GitHub's REST endpoint; tests point Client.API elsewhere.
const DefaultAPI = "https://api.github.com"

// DefaultSite is GitHub's web host: a public repository's releases are
// reachable there without the API and its anonymous rate limit.
const DefaultSite = "https://github.com"

// MaxPackageSize bounds a package on its way here and in the agent's copy of
// it: a panel package is a few tens of megabytes. Without a bound a release
// host that keeps sending would fill the disk the panel's database, and on
// most servers everything else, is on.
const MaxPackageSize = 512 << 20

// maxDownload is MaxPackageSize; tests lower it.
var maxDownload int64 = MaxPackageSize

// Asset is one file attached to a release.
type Asset struct {
	Name string `json:"name"`
	ID   int64  `json:"id"`
	Size int64  `json:"size"`
	// URL is the plain download address, set when the release was resolved
	// without the API (the id and the size are unknown then).
	URL string `json:"url,omitempty"`
}

// Release is a published version.
type Release struct {
	Tag         string    `json:"tag"`
	Version     string    `json:"version"`
	Name        string    `json:"name,omitempty"`
	Notes       string    `json:"notes,omitempty"`
	Prerelease  bool      `json:"prerelease"`
	PublishedAt time.Time `json:"published_at,omitzero"`
	Assets      []Asset   `json:"assets,omitempty"`
}

// Asset returns the named file of the release.
func (r *Release) Asset(name string) (Asset, bool) {
	for _, a := range r.Assets {
		if a.Name == name {
			return a, true
		}
	}
	return Asset{}, false
}

// Client reads releases from a GitHub repository. A token is required for
// private repositories and raises the rate limit for public ones.
type Client struct {
	Repo  string // owner/name
	Token string
	API   string // defaults to DefaultAPI
	Site  string // defaults to DefaultSite
	HTTP  *http.Client
	// Idle is how long a response may send nothing before the request is
	// given up (default one minute). There is no cap on the whole transfer:
	// a package on a slow link takes as long as it takes.
	Idle time.Duration
	// RetryDelay paces the retries of a failed request (default 5 s: the
	// second attempt after 5 s, the third after 20 s). A dropped connection
	// to GitHub must not cost a whole update cycle.
	RetryDelay time.Duration
}

// ErrNoRelease means the repository has no release for the channel.
var ErrNoRelease = errors.New("no release published yet")

// ErrRateLimited means GitHub's API refused the request because the address
// used up its quota: 60 anonymous requests an hour, which a shared NAT
// exhausts quickly. A public repository is then read without the API.
var ErrRateLimited = errors.New("GitHub API rate limit exceeded")

var repoRe = regexp.MustCompile(`^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$`)

// ValidRepo reports whether s is an owner/name pair.
func ValidRepo(s string) bool { return repoRe.MatchString(s) }

func (c *Client) base() string {
	if c.API != "" {
		return strings.TrimSuffix(c.API, "/")
	}
	return DefaultAPI
}

func (c *Client) site() string {
	if c.Site != "" {
		return strings.TrimSuffix(c.Site, "/")
	}
	return DefaultSite
}

// http is a client without an overall deadline: connecting and the first
// byte are bounded by the transport, the body by the idle watch in get.
func (c *Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Transport: &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		TLSHandshakeTimeout:   30 * time.Second,
		ResponseHeaderTimeout: 2 * time.Minute,
	}}
}

// TokenMayGo tells whether a token may be sent to an address: over TLS, or to
// this very host. Over plain http everybody on the way would read it.
func TokenMayGo(u *neturl.URL) bool {
	if u.Scheme == "https" {
		return true
	}
	ip := net.ParseIP(u.Hostname())
	return strings.EqualFold(u.Hostname(), "localhost") || ip != nil && ip.IsLoopback()
}

// permanentError marks an answer that another attempt cannot change: a
// missing repository or release, a refused token, an exhausted API quota.
type permanentError struct{ err error }

func (e permanentError) Error() string { return e.err.Error() }
func (e permanentError) Unwrap() error { return e.err }

func permanent(err error) error { return permanentError{err} }

// withRetry runs op up to three times while its failure is transient: the
// connection dropped or timed out, the body broke off, the server answered
// 5xx. Cancelling ctx stops it at once.
func withRetry[T any](ctx context.Context, c *Client, op func() (T, error)) (T, error) {
	delay := c.RetryDelay
	if delay <= 0 {
		delay = 5 * time.Second
	}
	var zero T
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return zero, ctx.Err()
			case <-time.After(time.Duration(attempt*attempt) * delay):
			}
		}
		var v T
		if v, err = op(); err == nil {
			return v, nil
		}
		var p permanentError
		if errors.As(err, &p) || ctx.Err() != nil {
			break
		}
	}
	return zero, err
}

func (c *Client) idle() time.Duration {
	if c.Idle > 0 {
		return c.Idle
	}
	return time.Minute
}

// idleBody cancels the request when the body stops delivering data.
type idleBody struct {
	io.ReadCloser
	timer  *time.Timer
	idle   time.Duration
	cancel context.CancelFunc
}

func (b *idleBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		b.timer.Reset(b.idle)
	}
	return n, err
}

func (b *idleBody) Close() error {
	b.timer.Stop()
	b.cancel()
	return b.ReadCloser.Close()
}

func (c *Client) get(ctx context.Context, path, accept string) (*http.Response, error) {
	return c.getURL(ctx, c.base()+path, accept)
}

// getURL is getURLOnce with retries for the request and the status line;
// the caller reads the body.
func (c *Client) getURL(ctx context.Context, url, accept string) (*http.Response, error) {
	return withRetry(ctx, c, func() (*http.Response, error) { return c.getURLOnce(ctx, url, accept) })
}

func (c *Client) getURLOnce(ctx context.Context, url, accept string) (*http.Response, error) {
	rctx, cancel := context.WithCancel(ctx)
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, url, nil)
	if err != nil {
		cancel()
		return nil, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	withheld := ""
	switch {
	case c.Token != "" && TokenMayGo(req.URL):
		req.Header.Set("Authorization", "Bearer "+c.Token)
	case c.Token != "":
		withheld = "; the token was not sent, because the API address is plain http: give the address with https:// and the token again (mp update settings --api https://… --token-stdin)"
	}
	hc := *c.http()
	hc.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		// The client takes it off for another host, not for the same one
		// without TLS.
		if !TokenMayGo(next.URL) {
			next.Header.Del("Authorization")
		}
		return nil
	}
	res, err := hc.Do(req)
	if err != nil {
		cancel()
		return nil, err
	}
	idle := c.idle()
	res.Body = &idleBody{ReadCloser: res.Body, timer: time.AfterFunc(idle, cancel), idle: idle, cancel: cancel}
	if res.StatusCode != http.StatusOK {
		defer res.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(res.Body, 512))
		msg := strings.TrimSpace(string(body))
		switch res.StatusCode {
		case http.StatusNotFound:
			// A private repository answers 404 for a wrong or missing token too.
			return nil, permanent(fmt.Errorf("%s: not found (check the repository name and the token)%s", c.Repo, withheld))
		case http.StatusUnauthorized, http.StatusForbidden, http.StatusTooManyRequests:
			if res.Header.Get("X-RateLimit-Remaining") == "0" || res.StatusCode == http.StatusTooManyRequests {
				return nil, permanent(fmt.Errorf("%s: %w (%s)", c.Repo, ErrRateLimited, msg))
			}
			// A public repository answers 401 to a token that is no longer
			// valid — the token is then the problem, not the access.
			if c.Token != "" && withheld == "" {
				return nil, permanent(fmt.Errorf("%s: access denied (%s); if the repository is public, drop the token: mp update settings --clear-token", c.Repo, res.Status))
			}
			return nil, permanent(fmt.Errorf("%s: access denied (%s)%s", c.Repo, res.Status, withheld))
		}
		err := fmt.Errorf("%s: %s: %s", c.Repo, res.Status, msg)
		if res.StatusCode < 500 {
			err = permanent(err)
		}
		return nil, err
	}
	return res, nil
}

// ghRelease is the part of GitHub's release object the panel uses.
type ghRelease struct {
	TagName     string    `json:"tag_name"`
	Name        string    `json:"name"`
	Body        string    `json:"body"`
	Draft       bool      `json:"draft"`
	Prerelease  bool      `json:"prerelease"`
	PublishedAt time.Time `json:"published_at"`
	Assets      []struct {
		Name string `json:"name"`
		ID   int64  `json:"id"`
		Size int64  `json:"size"`
	} `json:"assets"`
}

func (g ghRelease) release() *Release {
	r := &Release{Tag: g.TagName, Version: Version(g.TagName), Name: g.Name, Notes: g.Body, Prerelease: g.Prerelease || prerelease(g.TagName), PublishedAt: g.PublishedAt}
	for _, a := range g.Assets {
		r.Assets = append(r.Assets, Asset{Name: a.Name, ID: a.ID, Size: a.Size})
	}
	return r
}

// prerelease tells a prerelease by its version (1.0.0-rc.1). GitHub's own
// mark is set by hand, or forgotten, and the release's signature does not
// cover it: a version of this kind is for the beta channel alone, marked or
// not.
func prerelease(tag string) bool { return semver.Prerelease(Normalize(tag)) != "" }

// Latest returns the newest release of the channel. Releases are ordered by
// version, not by publication date, so re-publishing an old tag cannot push a
// downgrade onto every panel.
func (c *Client) Latest(ctx context.Context, channel string) (*Release, error) {
	if !ValidRepo(c.Repo) {
		return nil, errors.New("repository must be owner/name")
	}
	res, err := c.get(ctx, "/repos/"+c.Repo+"/releases?per_page=30", "application/vnd.github+json")
	if err != nil {
		if errors.Is(err, ErrRateLimited) && c.Token == "" {
			return c.latestWithoutAPI(ctx, channel)
		}
		return nil, err
	}
	defer res.Body.Close()
	var list []ghRelease
	if err := json.NewDecoder(io.LimitReader(res.Body, 4<<20)).Decode(&list); err != nil {
		return nil, fmt.Errorf("decode releases: %w", err)
	}
	var best *Release
	for _, g := range list {
		r := g.release()
		if g.Draft || (r.Prerelease && channel != ChannelBeta) {
			continue
		}
		if !semver.IsValid(Normalize(r.Version)) {
			continue
		}
		if best == nil || Newer(best.Version, r.Version) {
			best = r
		}
	}
	if best == nil {
		return nil, ErrNoRelease
	}
	return best, nil
}

// ByTag returns one release by its tag ("v0.6.0" or "0.6.0").
func (c *Client) ByTag(ctx context.Context, tag string) (*Release, error) {
	if !ValidRepo(c.Repo) {
		return nil, errors.New("repository must be owner/name")
	}
	if !strings.HasPrefix(tag, "v") {
		tag = "v" + tag
	}
	res, err := c.get(ctx, "/repos/"+c.Repo+"/releases/tags/"+tag, "application/vnd.github+json")
	if err != nil {
		if errors.Is(err, ErrRateLimited) && c.Token == "" {
			return c.releaseWithoutAPI(ctx, tag)
		}
		return nil, err
	}
	defer res.Body.Close()
	var g ghRelease
	if err := json.NewDecoder(io.LimitReader(res.Body, 4<<20)).Decode(&g); err != nil {
		return nil, fmt.Errorf("decode release: %w", err)
	}
	if g.Draft {
		return nil, ErrNoRelease
	}
	return g.release(), nil
}

// latestWithoutAPI resolves the newest release the way a browser does: the
// site redirects /releases/latest to the tag page. That is GitHub's own
// notion of latest (the most recent non-prerelease), good enough while the
// API's anonymous quota is gone; whoever installs still compares versions.
func (c *Client) latestWithoutAPI(ctx context.Context, channel string) (*Release, error) {
	loc, err := c.redirect(ctx, c.site()+"/"+c.Repo+"/releases/latest")
	if err != nil {
		return nil, err
	}
	// A repository without releases redirects to the releases list instead.
	tag := loc[strings.LastIndex(loc, "/")+1:]
	if !strings.HasPrefix(tag, "v") || !semver.IsValid(Normalize(Version(tag))) {
		return nil, ErrNoRelease
	}
	if prerelease(tag) && channel != ChannelBeta {
		return nil, fmt.Errorf("%w, and the release found without it, %s, is a prerelease, which the stable channel does not take", ErrRateLimited, tag)
	}
	return c.releaseWithoutAPI(ctx, tag)
}

// releaseWithoutAPI builds a release from its tag alone: the asset names are
// fixed by the packaging and their download addresses are plain. The
// checksum list is looked up first, so a wrong tag reads as no release.
func (c *Client) releaseWithoutAPI(ctx context.Context, tag string) (*Release, error) {
	if !strings.HasPrefix(tag, "v") {
		tag = "v" + tag
	}
	base := c.site() + "/" + c.Repo + "/releases/download/" + tag + "/"
	if _, err := c.redirect(ctx, base+SumsFile); err != nil {
		return nil, err
	}
	version := Version(tag)
	r := &Release{Tag: tag, Version: version, Name: "MonoPanel " + version, Prerelease: prerelease(tag)}
	names := []string{SumsFile, SigFile}
	for _, kind := range []string{"deb", "rpm", "bin"} {
		for _, arch := range []string{"amd64", "arm64"} {
			names = append(names, AssetName(kind, arch, version))
		}
	}
	for _, n := range names {
		r.Assets = append(r.Assets, Asset{Name: n, URL: base + n})
	}
	return r, nil
}

// redirect asks where the site sends url without following: the redirect
// target for a release page or an asset, url itself when it answers
// directly, ErrNoRelease when there is nothing there.
func (c *Client) redirect(ctx context.Context, url string) (string, error) {
	return withRetry(ctx, c, func() (string, error) { return c.redirectOnce(ctx, url) })
}

func (c *Client) redirectOnce(ctx context.Context, url string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, url, nil)
	if err != nil {
		return "", permanent(err)
	}
	hc := *c.http()
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := hc.Do(req)
	if err != nil {
		return "", err
	}
	res.Body.Close()
	switch {
	case res.StatusCode >= 300 && res.StatusCode < 400:
		if loc := res.Header.Get("Location"); loc != "" {
			return loc, nil
		}
		return "", permanent(fmt.Errorf("%s: redirect without a location", url))
	case res.StatusCode == http.StatusOK:
		return url, nil
	case res.StatusCode == http.StatusNotFound:
		return "", permanent(ErrNoRelease)
	}
	err = fmt.Errorf("%s: %s", url, res.Status)
	if res.StatusCode < 500 {
		err = permanent(err)
	}
	return "", err
}

// getAsset fetches an asset: by its plain address when the release was
// resolved without the API, through the API by id otherwise.
// Downloads retry as a whole (withRetry in Bytes and SaveTo), so this one
// makes a single attempt.
func (c *Client) getAsset(ctx context.Context, a Asset) (*http.Response, error) {
	url := a.URL
	if url == "" {
		url = c.base() + fmt.Sprintf("/repos/%s/releases/assets/%d", c.Repo, a.ID)
	}
	return c.getURLOnce(ctx, url, "application/octet-stream")
}

// Bytes downloads a small asset (the checksum list and its signature).
func (c *Client) Bytes(ctx context.Context, a Asset) ([]byte, error) {
	return withRetry(ctx, c, func() ([]byte, error) {
		res, err := c.getAsset(ctx, a)
		if err != nil {
			return nil, err
		}
		defer res.Body.Close()
		return io.ReadAll(io.LimitReader(res.Body, 1<<20))
	})
}

// SaveTo downloads an asset to path and returns its SHA-256. The file is
// written next to its final name and renamed, so a half-finished download is
// never handed to the package manager. A body larger than a package can be,
// or than the release says this one is, is not read to its end.
func (c *Client) SaveTo(ctx context.Context, a Asset, path string) (string, error) {
	// A download that breaks off halfway starts over: the temporary file of
	// the failed attempt is removed before the next one.
	return withRetry(ctx, c, func() (string, error) { return c.saveOnce(ctx, a, path) })
}

func (c *Client) saveOnce(ctx context.Context, a Asset, path string) (string, error) {
	limit := maxDownload
	if a.Size > 0 && a.Size < limit {
		limit = a.Size
	}
	tooLarge := func(size string) error {
		return permanent(fmt.Errorf("%s is %s, and no more than %d bytes were expected: the download is given up", a.Name, size, limit))
	}
	if a.Size > limit {
		return "", tooLarge(fmt.Sprintf("%d bytes", a.Size))
	}
	res, err := c.getAsset(ctx, a)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	if res.ContentLength > limit {
		return "", tooLarge(fmt.Sprintf("%d bytes", res.ContentLength))
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", permanent(err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".download-*")
	if err != nil {
		return "", permanent(err)
	}
	defer os.Remove(tmp.Name())
	sum := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, sum), io.LimitReader(res.Body, limit+1))
	if err == nil && n > limit {
		err = tooLarge("larger than that")
	}
	if err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return "", permanent(err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return "", permanent(err)
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

// gitDescribe matches the "-<commits>-g<sha>" suffix git describe appends to a
// build made after the tag; such a build is not a prerelease of that tag.
var gitDescribe = regexp.MustCompile(`-\d+-g[0-9a-f]{6,}$`)

// Version strips a leading "v" and the "-dirty" marker of a working-tree build.
func Version(v string) string {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "v")
	return strings.TrimSuffix(v, "-dirty")
}

// Normalize returns a comparable semver string. A build made after a tag
// compares as that tag: it already contains the release.
func Normalize(v string) string {
	v = Version(v)
	if v == "" || v == "dev" {
		return ""
	}
	v = gitDescribe.ReplaceAllString(v, "")
	return "v" + v
}

// Newer reports whether candidate is a later version than current. An
// unparsable current version (a hand-built binary) never blocks an update.
func Newer(current, candidate string) bool {
	c, n := Normalize(current), Normalize(candidate)
	if !semver.IsValid(n) {
		return false
	}
	if !semver.IsValid(c) {
		return true
	}
	return semver.Compare(n, c) > 0
}

// Downgrade reports whether installing candidate over current goes back. An
// older release does, and so does the release a build made after it was
// built from: "0.8.19-5-gabc1234" holds 0.8.19 and five commits more, which
// installing 0.8.19 would take away (Normalize compares the two as equal, so
// that the build is not offered the release as an update). The same version
// again, a working tree's "-dirty" build of it included, is a reinstall, not
// a downgrade. An unparsable current version (a hand-built binary) blocks
// nothing; an unparsable candidate over a known version is refused.
func Downgrade(current, candidate string) bool {
	c, n := Normalize(current), Normalize(candidate)
	if !semver.IsValid(c) {
		return false
	}
	if !semver.IsValid(n) {
		return true
	}
	if cmp := semver.Compare(n, c); cmp != 0 {
		return cmp < 0
	}
	return describeDistance(current) > describeDistance(candidate)
}

// Predates reports whether version comes from before release: an earlier
// release, a prerelease of one, or a build made after one (Normalize counts
// "0.8.19-5-gabc1234" as 0.8.19, whatever its commits hold). The
// prereleases of release itself do not predate it, and an unparsable
// version predates nothing.
func Predates(version, release string) bool {
	v, r := Normalize(version), Normalize(release)
	if !semver.IsValid(v) || !semver.IsValid(r) {
		return false
	}
	base := func(s string) string {
		return strings.TrimSuffix(strings.TrimSuffix(s, semver.Build(s)), semver.Prerelease(s))
	}
	return semver.Compare(base(v), base(r)) < 0
}

var describeDistanceRe = regexp.MustCompile(`-(\d+)-g[0-9a-f]{6,}$`)

// describeDistance is how many commits a git describe version lies after its
// tag: 5 for "0.8.19-5-gabc1234", 0 for the tag itself.
func describeDistance(v string) int {
	m := describeDistanceRe.FindStringSubmatch(Version(v))
	if m == nil {
		return 0
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		return 0
	}
	return n
}

// AssetName is the file name of a release artefact. The release workflow
// writes exactly these names; nothing here guesses at packaging defaults.
func AssetName(kind, arch, version string) string {
	v := Version(version)
	switch kind {
	case "deb":
		return fmt.Sprintf("monopanel_%s_%s.deb", v, arch)
	case "rpm":
		return fmt.Sprintf("monopanel-%s.%s.rpm", v, rpmArch(arch))
	case "bin":
		return fmt.Sprintf("monopanel-linux-%s", arch)
	}
	return ""
}

func rpmArch(goarch string) string {
	switch goarch {
	case "amd64":
		return "x86_64"
	case "arm64":
		return "aarch64"
	}
	return goarch
}

// Kind returns the package format of an OS family.
func Kind(family string) string {
	if family == "rhel" {
		return "rpm"
	}
	return "deb"
}

// Select picks the package for this host out of a release.
func Select(r *Release, family, arch string) (Asset, error) {
	name := AssetName(Kind(family), arch, r.Version)
	a, ok := r.Asset(name)
	if !ok {
		return Asset{}, fmt.Errorf("release %s has no %s", r.Tag, name)
	}
	return a, nil
}

// ParseSums reads a sha256sum(1) listing into name -> hex digest.
func ParseSums(b []byte) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 || len(f[0]) != 64 {
			continue
		}
		out[strings.TrimPrefix(f[1], "*")] = strings.ToLower(f[0])
	}
	return out
}

// builtinKey is the public half of the key the releases of Logmen/MonoPanel
// are signed with (the private half is the MONOPANEL_RELEASE_KEY secret of
// the release workflow). A fork that signs its own releases replaces the file.
//
//go:embed release.pub
var builtinKey string

// KeyOff is the config.yaml value that switches the signature check off.
const KeyOff = "none"

// BuiltinKey is the release key compiled into this binary.
func BuiltinKey() string { return strings.TrimSpace(builtinKey) }

// ReleaseKey resolves the key releases are checked against from the
// `update.public_key` setting: a key written there wins, an empty setting
// means the built-in key, and KeyOff means no check at all. source names
// where the key came from: "config", "builtin" or "" when there is none.
func ReleaseKey(configured string) (key, source string) {
	switch c := strings.TrimSpace(configured); {
	case c == KeyOff:
		return "", ""
	case c != "":
		return c, "config"
	case BuiltinKey() != "":
		return BuiltinKey(), "builtin"
	}
	return "", ""
}

// VerifySums checks the detached signature of the checksum list. An empty
// public key means the panel was never given a trust anchor: the caller
// decides whether to go ahead on checksums alone.
func VerifySums(publicKey string, sums, sig []byte) error {
	key, err := ParsePublicKey(publicKey)
	if err != nil {
		return err
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	if err != nil {
		return fmt.Errorf("signature is not base64: %w", err)
	}
	if len(raw) != ed25519.SignatureSize {
		return fmt.Errorf("signature is %d bytes, want %d", len(raw), ed25519.SignatureSize)
	}
	if !ed25519.Verify(key, sums, raw) {
		return errors.New("signature does not match the release key")
	}
	return nil
}

// ParsePublicKey decodes a base64 ed25519 public key.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("no release key configured")
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("release key is not base64: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("release key is %d bytes, want %d", len(raw), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), nil
}

// FileSHA256 hashes a file on disk.
func FileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
