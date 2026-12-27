package demo

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// The demo is prepared the way the image build does it and served the way a
// container does: every seed step must still pass through the real API, and
// the front door must act as the demo administrator and refuse what cannot
// work without the internet. A change in the API that the pretend server does
// not follow fails here, not on demo.monopanel.app.
func TestPrepareAndServe(t *testing.T) {
	if testing.Short() {
		t.Skip("prepares a whole demo")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	run, err := os.MkdirTemp("", "mpd")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(run)
	dir := t.TempDir()
	// In the place of the monopanel binary: all the seed asks of it is
	// whether what an app names is there.
	self := filepath.Join(dir, "monopanel")
	if err := os.WriteFile(self, []byte("#!/bin/sh\n[ \"$1 $2\" = 'fsop app-paths' ] && [ -f \"$3\" ] && [ -d \"$4\" ]\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	o := Options{Dir: filepath.Join(dir, "demo"), WWW: filepath.Join(dir, "www"), Run: run, PanelAddr: freeAddr(t), Self: self, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := Prepare(ctx, o); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(o.WWW, "alex", "data", "www", "example.com", "wp-config.php")); err != nil {
		t.Fatalf("the WordPress files: %v", err)
	}
	// The seed's PHP came from packages.sury.org: the panel wrote its source
	// for the pretend noble host, and the pretend apt read it after that.
	saved := NewAgent(o.config(), "", o.Log)
	if err := saved.Load(o.statePath()); err != nil {
		t.Fatal(err)
	}
	if f := saved.st.Files["/etc/apt/sources.list.d/sury-php.list"]; f == nil || !strings.Contains(f.Content, "https://packages.sury.org/php/ noble main") {
		t.Fatalf("the pretend host's source of Sury: %+v", f)
	}

	o.Listen = freeAddr(t)
	served := make(chan error, 1)
	go func() { served <- Serve(ctx, o) }()
	base := "http://" + o.Listen
	var res *http.Response
	for i := 0; i < 100; i++ {
		if res, err = http.Get(base + "/ping"); err == nil {
			res.Body.Close()
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("the demo did not answer: %v", err)
	}
	get := func(path string, v any) int {
		t.Helper()
		res, err := http.Get(base + path)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if v != nil {
			_ = json.NewDecoder(res.Body).Decode(v)
		}
		return res.StatusCode
	}
	var me struct {
		Login string `json:"login"`
		Role  string `json:"role"`
	}
	if get("/api/v1/auth/me", &me); me.Login != AdminLogin || me.Role != "admin" {
		t.Fatalf("the front door must sign in as the demo administrator: %+v", me)
	}
	var sites []struct {
		Domain string `json:"domain"`
		Status string `json:"status"`
		CMS    string `json:"cms"`
	}
	get("/api/v1/sites", &sites)
	found := map[string]string{}
	for _, s := range sites {
		found[s.Domain] = s.Status + "/" + s.CMS
	}
	if found["example.com"] != "active/wordpress" || found["shop.example.com"] != "active/opencart" || found["app.example.org"] != "active/" || len(sites) != 4 {
		t.Fatalf("sites: %v", found)
	}
	// The site logs are where a server keeps them, in the log tree, not in
	// the account's home.
	var tail struct {
		Path  string   `json:"path"`
		Lines []string `json:"lines"`
	}
	if code := get("/api/v1/sites/example.com/logs/access?lines=5", &tail); code != http.StatusOK || len(tail.Lines) != 5 || tail.Path != filepath.Join(o.Dir, "log", "sites", "alex", "example.com.access.log") {
		t.Fatalf("access log: %d %+v", code, tail)
	}
	var mail struct {
		Warnings []string `json:"warnings"`
	}
	get("/api/v1/mail", &mail)
	for _, w := range mail.Warnings {
		if !strings.Contains(w, "self-signed") {
			t.Fatalf("mail must look healthy but for its certificate: %v", mail.Warnings)
		}
	}
	// The mail DNS check names the pretend server's address, as the sites
	// do, and reads the demo world's DNS: neither the workstation's own
	// addresses nor answers of resolvers outside. The mail server's name is
	// not published there (MailHostname); the domain's MX is not either.
	var mdns struct {
		IPv4    []string `json:"ipv4"`
		Records []struct {
			Name, Type, Value, Found, Status string
		} `json:"records"`
	}
	if code := get("/api/v1/mail/domains/example.com/dns", &mdns); code != http.StatusOK || strings.Join(mdns.IPv4, ",") != SiteIP || len(mdns.Records) < 2 ||
		mdns.Records[0].Type != "A" || mdns.Records[0].Name != MailHostname || mdns.Records[0].Value != SiteIP || mdns.Records[0].Found != "" || mdns.Records[0].Status != "missing" ||
		mdns.Records[1].Type != "MX" || mdns.Records[1].Status != "missing" {
		t.Fatalf("mail DNS: %d %+v", code, mdns)
	}
	// A site names its owner's home, under the demo's www_root.
	var site struct {
		Home string `json:"home"`
	}
	if get("/api/v1/sites/example.com", &site); site.Home != filepath.Join(o.WWW, "alex") {
		t.Fatalf("home of the site's owner: %q", site.Home)
	}
	// The key exchange of the pretend Ubuntu 24.04: OpenSSL 3.0 has no
	// ML-KEM (nginx, said as info, not a warning), its OpenSSH 9.6 offers
	// sntrup761x25519 first, the panel's own port the hybrid of Go.
	var policy struct {
		PostQuantum bool `json:"post_quantum"`
		Endpoints   []struct {
			Name, State, Group, Reason string
		} `json:"endpoints"`
	}
	if code := get("/api/v1/ssl/policy", &policy); code != http.StatusOK || !policy.PostQuantum {
		t.Fatalf("ssl policy: %d %+v", code, policy)
	}
	states := map[string]string{}
	for _, e := range policy.Endpoints {
		states[e.Name] = e.State + " " + e.Group + e.Reason
	}
	if states["nginx"] != "unavailable openssl" || states["ssh"] != "active sntrup761x25519-sha512@openssh.com" || states["panel"] != "active X25519MLKEM768" {
		t.Fatalf("ssl policy endpoints: %v", states)
	}
	var doc struct {
		Checks []struct{ Name, Status, Detail string } `json:"checks"`
	}
	get("/api/v1/system/doctor", &doc)
	pq := map[string]string{}
	for _, c := range doc.Checks {
		if strings.HasPrefix(c.Name, "post-quantum ") || c.Name == "certificate minimum" {
			pq[c.Name] = c.Status
		}
	}
	if pq["post-quantum nginx"] != "ok" || pq["post-quantum ssh"] != "ok" || pq["post-quantum panel"] != "ok" || pq["certificate minimum"] != "" {
		t.Fatalf("the doctor's key exchange lines: %v", pq)
	}
	// The pretend server's /etc/aliases, made by the mail install's
	// newaliases as the agent makes it.
	for _, c := range doc.Checks {
		if c.Name == "mail aliases" && c.Status != "ok" {
			t.Fatalf("the doctor's mail aliases: %s %s", c.Status, c.Detail)
		}
	}
	if !slices.ContainsFunc(doc.Checks, func(c struct{ Name, Status, Detail string }) bool { return c.Name == "mail aliases" }) {
		t.Fatal("the doctor has no mail aliases line")
	}
	// The pretend packages put their modules where PHP loads them from: the
	// extensions the seed switched on are installed, and the doctor finds
	// none whose module is gone.
	if !slices.ContainsFunc(doc.Checks, func(c struct{ Name, Status, Detail string }) bool {
		return c.Name == "php extensions" && c.Status == "ok"
	}) {
		t.Fatalf("the doctor's php extensions: %+v", doc.Checks)
	}
	var exts struct {
		Extensions []struct {
			Name      string `json:"name"`
			Enabled   bool   `json:"enabled"`
			Installed bool   `json:"installed"`
		} `json:"extensions"`
	}
	get("/api/v1/php/versions/8.4/extensions", &exts)
	if !slices.ContainsFunc(exts.Extensions, func(e struct {
		Name      string `json:"name"`
		Enabled   bool   `json:"enabled"`
		Installed bool   `json:"installed"`
	}) bool {
		return e.Name == "redis" && e.Enabled && e.Installed
	}) {
		t.Fatalf("redis on 8.4 in the demo: %+v", exts.Extensions)
	}
	for _, p := range []string{"/api/v1/system/update/apply", "/api/v1/ssl/authorities", "/api/v1/ssl/panel/issue"} {
		res, err = http.Post(base+p, "application/json", strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "Not available in the demo") {
			t.Fatalf("POST %s must be refused: %d %s", p, res.StatusCode, body)
		}
	}
	// The console's mp reaches the API past the front door, and what it asks for
	// does not leave the container either. The address is documentation's: a
	// request that did go out would hang.
	token, err := os.ReadFile(o.tokenPath())
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, "https://"+o.PanelAddr+"/api/v1/migrate/plan", strings.NewReader(`{"source":"https://192.0.2.1:8443","token":"x","scope":"user:alex"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	inside := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // the demo's own certificate
	if res, err = inside.Do(req); err != nil {
		t.Fatal(err)
	}
	answer, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if !strings.Contains(string(answer), "the demo has no internet access") {
		t.Fatalf("the plan of a migration past the front door: %d %s", res.StatusCode, answer)
	}
	// The page of the certificate authorities works without the internet: Let's
	// Encrypt, built in, is the default.
	var cas struct {
		Default     string           `json:"default"`
		Authorities []map[string]any `json:"authorities"`
	}
	if code := get("/api/v1/ssl/authorities", &cas); code != http.StatusOK || cas.Default != "letsencrypt" || len(cas.Authorities) != 0 {
		t.Fatalf("certificate authorities: %d %+v", code, cas)
	}
	cancel()
	select {
	case err := <-served:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the demo did not stop")
	}
}
