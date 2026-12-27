package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/boombuler/barcode/qr"
	"github.com/goccy/go-yaml"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"monopanel/internal/agent"
	"monopanel/internal/config"
	"monopanel/internal/secrets"
	"monopanel/internal/store"
)

// fakeAPI stands in for the panel: it records every request and answers from
// a table keyed by "METHOD /path" (the path under /api/v1, without the query).
type fakeAPI struct {
	mu     sync.Mutex
	calls  []fakeCall
	routes map[string]fakeResp
}

type fakeCall struct {
	Method, Path, Query string
	Body                []byte
}

type fakeResp struct {
	status int
	body   any
	// by picks the answer by what was sent.
	by func(body map[string]any) fakeResp
}

func newFakeAPI(t *testing.T, routes map[string]fakeResp) *fakeAPI {
	t.Helper()
	f := &fakeAPI{routes: routes}
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	t.Setenv("MP_SERVER", srv.URL)
	t.Setenv("MP_TOKEN", "test-token")
	return f
}

func (f *fakeAPI) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	p := strings.TrimPrefix(r.URL.Path, "/api/v1")
	f.mu.Lock()
	f.calls = append(f.calls, fakeCall{r.Method, p, r.URL.RawQuery, body})
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if r.Header.Get("Authorization") != "Bearer test-token" {
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(map[string]any{"status": 401, "title": "Unauthorized"}) //nolint:errcheck // test server
		return
	}
	resp, ok := f.routes[r.Method+" "+p]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		json.NewEncoder(w).Encode(map[string]any{"status": 404, "title": "Not Found", "detail": "no route " + r.Method + " " + p}) //nolint:errcheck // test server
		return
	}
	if resp.by != nil {
		var sent map[string]any
		json.Unmarshal(body, &sent) //nolint:errcheck // test server: no body is an empty one
		resp = resp.by(sent)
	}
	if resp.status == 0 {
		resp.status = http.StatusOK
	}
	w.WriteHeader(resp.status)
	if resp.body != nil {
		json.NewEncoder(w).Encode(resp.body) //nolint:errcheck // test server
	}
}

// call returns the one request made to METHOD /path, failing when there is
// not exactly one.
func (f *fakeAPI) call(t *testing.T, method, path string) fakeCall {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	var found []fakeCall
	for _, c := range f.calls {
		if c.Method == method && c.Path == path {
			found = append(found, c)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%s %s: %d requests, want 1 (all: %v)", method, path, len(found), f.calls)
	}
	return found[0]
}

func (f *fakeAPI) none(t *testing.T, method, path string) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if c.Method == method && c.Path == path {
			t.Fatalf("unexpected %s %s %s", method, path, c.Body)
		}
	}
}

// body decodes a recorded JSON body.
func (c fakeCall) body(t *testing.T) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(c.Body, &m); err != nil {
		t.Fatalf("%s %s body %q: %v", c.Method, c.Path, c.Body, err)
	}
	return m
}

// mp runs one command line the way Main does, with stdin given and not a
// terminal (as under the TUI), and returns what it printed on stdout.
func mp(t *testing.T, stdinText string, args ...string) (string, error) {
	t.Helper()
	stdout, _, err := mpBoth(t, stdinText, args...)
	return stdout, err
}

// mpBoth is mp with what the command said on stderr.
func mpBoth(t *testing.T, stdinText string, args ...string) (stdout, stderr string, runErr error) {
	return mpAt(t, false, stdinText, args...)
}

// mpAt is mp with or without a person at a terminal; it returns what the
// command wrote to stderr too, where questions are asked.
func mpAt(t *testing.T, terminal bool, stdinText string, args ...string) (stdout, stderr string, runErr error) {
	t.Helper()
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldOut, oldErr, oldIn, oldTTY, oldNoEcho := os.Stdout, os.Stderr, stdin, stdinIsTerminal, readNoEcho
	os.Stdout, os.Stderr = outW, errW
	stdin, stdinIsTerminal, readNoEcho = strings.NewReader(stdinText), func() bool { return terminal }, stdinLine
	defer func() {
		os.Stdout, os.Stderr, stdin, stdinIsTerminal, readNoEcho = oldOut, oldErr, oldIn, oldTTY, oldNoEcho
	}()
	out, errOut := make(chan string), make(chan string)
	go func() { b, _ := io.ReadAll(outR); out <- string(b) }()
	go func() { b, _ := io.ReadAll(errR); errOut <- string(b) }()
	runErr = execute(context.Background(), newRoot(), args)
	outW.Close()
	errW.Close()
	stdout, stderr = <-out, <-errOut
	if testing.Verbose() && stderr != "" {
		t.Logf("stderr of mp %s:\n%s", strings.Join(args, " "), stderr)
	}
	return stdout, stderr, runErr
}

func exitCode(err error) int {
	var ee *exitError
	if errors.As(err, &ee) {
		return ee.code
	}
	if err != nil {
		return 1
	}
	return 0
}

func wantBody(t *testing.T, c fakeCall, want map[string]any) {
	t.Helper()
	got := c.body(t)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s %s body:\n got %v\nwant %v", c.Method, c.Path, got, want)
	}
}

var account = map[string]any{"user_id": 5, "login": "alex", "role": "user", "via": "token"}

func TestTOTPSelfService(t *testing.T) {
	url := "otpauth://totp/MonoPanel:alex?issuer=MonoPanel&secret=JBSWY3DPEHPK3PXP"
	f := newFakeAPI(t, map[string]fakeResp{
		"GET /auth/me":            {body: account},
		"GET /auth/totp":          {body: map[string]any{"enabled": false}},
		"POST /auth/totp/setup":   {body: map[string]any{"secret": "JBSWY3DPEHPK3PXP", "url": url}},
		"POST /auth/totp/enable":  {body: map[string]any{"enabled": true}},
		"POST /auth/totp/disable": {body: map[string]any{"enabled": false}},
	})
	out, err := mp(t, "", "totp", "status")
	if err != nil || !strings.Contains(out, "2FA of alex: off") {
		t.Fatalf("status: %v %q", err, out)
	}
	// With a token the panel wants the account's password for a new secret.
	if _, err = mp(t, "", "totp", "setup"); exitCode(err) != 2 || !strings.Contains(err.Error(), "--password-stdin") {
		t.Fatalf("setup without a terminal: %v", err)
	}
	f.none(t, "POST", "/auth/totp/setup")
	out, err = mp(t, "s3cret pass\n", "totp", "setup", "--password-stdin")
	wantBody(t, f.call(t, "POST", "/auth/totp/setup"), map[string]any{"password": "s3cret pass"})
	if err != nil || !strings.Contains(out, "JBSWY3DPEHPK3PXP") || !strings.Contains(out, url) || !strings.Contains(out, "mp totp enable") {
		t.Fatalf("setup: %v %q", err, out)
	}
	if strings.Contains(out, "\x1b[") {
		t.Error("setup drew a QR code although stdout is not a terminal")
	}
	if out, err = mp(t, "", "totp", "setup", "--qr", "--password", "s3cret pass"); err != nil || !strings.Contains(out, "\x1b[40;97m") {
		t.Fatalf("setup --qr: %v %q", err, out)
	}
	if _, err = mp(t, "", "totp", "enable", "123456"); err != nil {
		t.Fatal(err)
	}
	wantBody(t, f.call(t, "POST", "/auth/totp/enable"), map[string]any{"code": "123456"})

	// disable never waits for a password nobody types
	if _, err = mp(t, "", "totp", "disable"); exitCode(err) != 2 {
		t.Fatalf("disable without a terminal: %v", err)
	}
	if _, err = mp(t, "", "totp", "disable", "--password-stdin"); exitCode(err) != 2 {
		t.Fatalf("disable with an empty stdin: %v", err)
	}
	f.none(t, "POST", "/auth/totp/disable")
	if _, err = mp(t, "s3cret pass\n", "totp", "disable", "--password-stdin"); err != nil {
		t.Fatal(err)
	}
	wantBody(t, f.call(t, "POST", "/auth/totp/disable"), map[string]any{"password": "s3cret pass"})
}

func TestTOTPErrors(t *testing.T) {
	newFakeAPI(t, map[string]fakeResp{
		"GET /auth/me":           {body: account},
		"POST /auth/totp/setup":  {status: 409, body: map[string]any{"status": 409, "detail": "2FA is already on"}},
		"POST /auth/totp/enable": {status: 401, body: map[string]any{"status": 401, "detail": "invalid code"}},
	})
	if _, err := mp(t, "pw\n", "totp", "setup", "--password-stdin"); exitCode(err) != 2 || !strings.Contains(err.Error(), "mp totp disable") {
		t.Errorf("setup with 2FA on: %v", err)
	}
	if _, err := mp(t, "", "totp", "enable", "000000"); exitCode(err) != 4 || !strings.Contains(err.Error(), "does not match") {
		t.Errorf("enable with a wrong code: %v", err)
	}
}

// Root over the socket has no account: the commands explain that instead of
// passing on the API's 422, and send nothing.
func TestTOTPRoot(t *testing.T) {
	f := newFakeAPI(t, map[string]fakeResp{
		"GET /auth/me":   {body: map[string]any{"login": "root", "role": "admin", "via": "peercred"}},
		"GET /auth/totp": {body: map[string]any{"enabled": false}},
	})
	for _, args := range [][]string{{"setup"}, {"enable", "123456"}, {"disable", "--password-stdin"}} {
		_, err := mp(t, "pw\n", append([]string{"totp"}, args...)...)
		if exitCode(err) != 2 || !strings.Contains(err.Error(), "mp user totp-reset") {
			t.Errorf("totp %v as root: %v", args, err)
		}
	}
	for _, p := range []string{"/auth/totp/setup", "/auth/totp/enable", "/auth/totp/disable"} {
		f.none(t, "POST", p)
	}
	if out, err := mp(t, "", "totp", "status"); err != nil || !strings.Contains(out, "no panel account") {
		t.Errorf("status as root: %v %q", err, out)
	}
}

// The QR code read back from the half blocks is the encoder's matrix inside a
// light quiet zone.
func TestQRHalfBlocks(t *testing.T) {
	text := "otpauth://totp/MonoPanel%20panel.example.com:alex?algorithm=SHA1&digits=6&issuer=MonoPanel&period=30&secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	out, err := qrHalfBlocks(text)
	if err != nil {
		t.Fatal(err)
	}
	code, err := qr.Encode(text, qr.M, qr.Auto)
	if err != nil {
		t.Fatal(err)
	}
	n := code.Bounds().Dx()
	size := n + 4
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != (size+1)/2 {
		t.Fatalf("%d lines for %d module rows", len(lines), size)
	}
	light := make([][]bool, len(lines)*2)
	for i, l := range lines {
		colour := "\x1b[40;97m" // white on black
		if 2*i+1 >= size {
			colour = "\x1b[49;97m" // the last half line is outside the code
		}
		if !strings.HasPrefix(l, colour) || !strings.HasSuffix(l, "\x1b[0m") {
			t.Fatalf("line %d is not coloured %q: %q", i, colour, l)
		}
		cells := []rune(strings.TrimSuffix(strings.TrimPrefix(l, colour), "\x1b[0m"))
		if len(cells) != size {
			t.Fatalf("line %d: %d cells, want %d", i, len(cells), size)
		}
		light[2*i], light[2*i+1] = make([]bool, size), make([]bool, size)
		for x, c := range cells {
			light[2*i][x] = c == '█' || c == '▀'
			light[2*i+1][x] = c == '█' || c == '▄'
		}
	}
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			want := true
			if mx, my := x-2, y-2; mx >= 0 && my >= 0 && mx < n && my < n {
				r, _, _, _ := code.At(mx, my).RGBA()
				want = r >= 0x8000
			}
			if light[y][x] != want {
				t.Fatalf("module %d,%d: light=%v, want %v", x, y, light[y][x], want)
			}
		}
	}
	if light[size][0] {
		t.Error("the half line below an odd-sized code must show no module")
	}
}

func TestFilesTouchRmPut(t *testing.T) {
	f := newFakeAPI(t, map[string]fakeResp{
		"POST /files/op":     {body: map[string]any{"ok": true}},
		"PUT /files/content": {body: map[string]any{"ok": true, "value": 5}},
	})
	if _, err := mp(t, "", "files", "touch", "notes.txt", "--user", "alex", "--force"); err != nil {
		t.Fatal(err)
	}
	wantBody(t, f.call(t, "POST", "/files/op"), map[string]any{"user": "alex", "op": "touch", "path": "notes.txt", "force": true})

	f = newFakeAPI(t, f.routes)
	if _, err := mp(t, "", "files", "rm", "a", "b/c", "d", "--user", "alex"); err != nil {
		t.Fatal(err)
	}
	wantBody(t, f.call(t, "POST", "/files/op"), map[string]any{"user": "alex", "op": "rm", "path": "a", "paths": []any{"b/c", "d"}})

	// an empty file becomes a forced touch, which older panels take as well;
	// an empty stdin is an error (it must not empty the file)
	f = newFakeAPI(t, f.routes)
	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := mp(t, "", "files", "put", empty, "empty.txt", "--user", "alex"); err != nil {
		t.Fatal(err)
	}
	wantBody(t, f.call(t, "POST", "/files/op"), map[string]any{"user": "alex", "op": "touch", "path": "empty.txt", "force": true})
	f = newFakeAPI(t, f.routes)
	if _, err := mp(t, "", "files", "put", "-", "x.txt", "--user", "alex"); exitCode(err) != 2 {
		t.Fatalf("put - with an empty stdin: %v", err)
	}
	if _, err := mp(t, "", "site", "nginx", "example.com", "--set", "-"); exitCode(err) != 2 {
		t.Fatalf("site nginx --set - with an empty stdin: %v", err)
	}
	f.none(t, "POST", "/files/op")
	f.none(t, "PUT", "/files/content")
	f.none(t, "PUT", "/sites/example.com/nginx")

	f = newFakeAPI(t, f.routes)
	if _, err := mp(t, "hello", "files", "put", "-", "x.txt", "--user", "alex"); err != nil {
		t.Fatal(err)
	}
	if c := f.call(t, "PUT", "/files/content"); string(c.Body) != "hello" || c.Query != "user=alex&path=x.txt" {
		t.Errorf("upload: %q ?%s", c.Body, c.Query)
	}
}

func TestConfigThroughAPI(t *testing.T) {
	pc := map[string]any{"path": "/etc/monopanel/config.yaml", "hostname": "panel.example.com", "listen": ":8443", "log_level": "info", "log_format": "text", "jobs_workers": 2, "jobs_keep_days": 0, "audit_keep_days": 365,
		"data_dir": "/var/lib/monopanel", "templates_dir": "/etc/monopanel/templates", "key_pinned": true, "restart_pending": true}
	f := newFakeAPI(t, map[string]fakeResp{
		"GET /system/config":    {body: pc},
		"PUT /system/config":    {body: map[string]any{"config": pc, "restarted": false}},
		"GET /system/templates": {body: map[string]any{"dir": "/etc/monopanel/templates", "templates": []any{map[string]any{"name": "nginx/site.conf.tmpl"}, map[string]any{"name": "php/pool.conf.tmpl", "override": true, "path": "/etc/monopanel/templates/php/pool.conf.tmpl"}}}},
	})
	out, err := mp(t, "", "config", "show")
	if err != nil || !strings.Contains(out, "panel.example.com") || !strings.Contains(out, ":8443") || !strings.Contains(out, "restart") ||
		!regexp.MustCompile(`jobs\.keep_days +0 \(for ever\)`).MatchString(out) || !regexp.MustCompile(`log\.audit_keep_days +365\n`).MatchString(out) {
		t.Fatalf("show: %v %q", err, out)
	}
	for _, c := range []struct {
		args []string
		want map[string]any
	}{
		{[]string{"web.hostname", " Panel.Example.COM "}, map[string]any{"hostname": "panel.example.com"}},
		{[]string{"web.hostname", ""}, map[string]any{"hostname": ""}},
		{[]string{"web.listen", "203.0.113.5:9443"}, map[string]any{"listen": "203.0.113.5:9443"}},
		{[]string{"log.level", "DEBUG"}, map[string]any{"log_level": "debug"}},
		{[]string{"log.format", "json"}, map[string]any{"log_format": "json"}},
		{[]string{"jobs.workers", "4", "--restart"}, map[string]any{"jobs_workers": float64(4), "restart": true}},
		{[]string{"jobs.keep_days", "0"}, map[string]any{"jobs_keep_days": float64(0)}},
		{[]string{"log.audit_keep_days", "730"}, map[string]any{"audit_keep_days": float64(730)}},
	} {
		f = newFakeAPI(t, f.routes)
		if _, err := mp(t, "", append([]string{"config", "set"}, c.args...)...); err != nil {
			t.Fatalf("set %v: %v", c.args, err)
		}
		wantBody(t, f.call(t, "PUT", "/system/config"), c.want)
	}
	f = newFakeAPI(t, f.routes)
	for _, args := range [][]string{{"update.public_key", "x"}, {"jobs.workers", "many"}, {"jobs.keep_days", "ever"}} {
		if _, err := mp(t, "", append([]string{"config", "set"}, args...)...); exitCode(err) != 2 {
			t.Errorf("set %v: %v, want a usage error", args, err)
		}
	}
	f.none(t, "PUT", "/system/config")
	out, err = mp(t, "", "config", "templates")
	if err != nil || !strings.Contains(out, "nginx/site.conf.tmpl") || !strings.Contains(out, "/etc/monopanel/templates/php/pool.conf.tmpl") || !strings.Contains(out, "1 of 2") {
		t.Fatalf("templates: %v %q", err, out)
	}
}

// With --restart over the local socket, config set waits for the old API
// process to go and the new one to answer; remotely it only says so.
func TestConfigRestartWait(t *testing.T) {
	fastRestartWait(t)
	pc := map[string]any{"path": "/etc/monopanel/config.yaml", "listen": ":9443"}
	dir := t.TempDir()
	ln, err := net.Listen("unix", filepath.Join(dir, "api.sock"))
	if err != nil {
		t.Skip("unix socket:", err)
	}
	var mu sync.Mutex
	health, put := 0, 0
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/system/config":
			put++
			json.NewEncoder(w).Encode(map[string]any{"config": pc, "restarted": true}) //nolint:errcheck // test server
		case "/api/v1/health":
			health++
			if health == 2 || health == 3 { // the old process is gone, the new one not up yet
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"status": "ok"}) //nolint:errcheck // test server
		}
	})}
	go srv.Serve(ln) //nolint:errcheck // closed by the cleanup
	t.Cleanup(func() { srv.Close() })
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("run_dir: "+dir+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MP_SERVER", "")
	out, err := mp(t, "", "--config", cfgPath, "config", "set", "web.listen", ":9443", "--restart")
	if err != nil || !strings.Contains(out, "monopanel-api restarted") {
		t.Fatalf("set --restart: %v %q", err, out)
	}
	mu.Lock()
	if put != 1 || health < 4 {
		t.Errorf("PUT %d times, health %d times: did not follow the restart", put, health)
	}
	mu.Unlock()

	newFakeAPI(t, map[string]fakeResp{"PUT /system/config": {body: map[string]any{"config": pc, "restarted": true}}})
	if out, err := mp(t, "", "config", "set", "web.listen", ":9443", "--restart"); err != nil || !strings.Contains(out, "restarting") {
		t.Fatalf("remote set --restart: %v %q", err, out)
	}
}

func TestConfigLocal(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("web:\n  listen: \":9443\"\n  hostname: panel.example.com\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MP_SERVER", "")
	out, err := mp(t, "", "--config", path, "config", "show", "--local", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Web struct{ Listen, Hostname string }
	}
	if err := json.Unmarshal([]byte(out), &cfg); err != nil || cfg.Web.Listen != ":9443" || cfg.Web.Hostname != "panel.example.com" {
		t.Fatalf("show --local --json: %v %q", err, out)
	}
	if out, err = mp(t, "", "--config", path, "config", "show", "--local"); err != nil || !strings.Contains(out, "listen: :9443") {
		t.Fatalf("show --local: %v %q", err, out)
	}
	if os.Geteuid() != 0 {
		if _, err := mp(t, "", "--config", path, "config", "set", "web.listen", ":8443", "--local"); exitCode(err) != 4 {
			t.Errorf("set --local as a user: %v", err)
		}
	}
}

// config set --local checks and normalizes a value by the rules of PUT
// /system/config: what it writes, the API would have written.
func TestPanelValue(t *testing.T) {
	for _, c := range []struct {
		key, val, want string
		ok             bool
	}{
		{"web.hostname", " Panel.Example.COM. ", "panel.example.com", true}, {"web.hostname", "", "", true},
		{"web.hostname", "203.0.113.5", "", false}, {"web.hostname", "1.2.3", "", false},
		{"web.hostname", "bad_name", "", false}, {"web.hostname", "-x.example.com", "", false}, {"web.hostname", strings.Repeat("a", 64) + ".example.com", "", false},
		{"web.listen", ":8443", ":8443", true}, {"web.listen", "203.0.113.5:8443", "203.0.113.5:8443", true},
		{"web.listen", "[2001:db8:0::1]:8443", "[2001:db8::1]:8443", true}, {"web.listen", "Panel.Example.com:443", "panel.example.com:443", true},
		{"web.listen", "8443", "", false}, {"web.listen", ":0", "", false}, {"web.listen", ":70000", "", false}, {"web.listen", ":08443", "", false},
		{"web.listen", "bad host:8443", "", false},
		{"log.level", "WARN", "warn", true}, {"log.level", "warning", "warn", true}, {"log.level", "verbose", "", false},
		{"log.format", "json", "json", true}, {"log.format", "xml", "", false},
		{"jobs.workers", "1", "1", true}, {"jobs.workers", " 08 ", "8", true}, {"jobs.workers", "64", "64", true}, {"jobs.workers", "0", "", false}, {"jobs.workers", "65", "", false},
		{"jobs.keep_days", "0", "0", true}, {"jobs.keep_days", "90", "90", true}, {"jobs.keep_days", "29", "", false}, {"log.audit_keep_days", "4000", "", false},
		{"update.public_key", "x", "", false},
	} {
		got, err := panelValue(c.key, c.val)
		if (err == nil) != c.ok || got != c.want {
			t.Errorf("panelValue(%s, %q) = %q, %v; want %q, ok=%v", c.key, c.val, got, err, c.want, c.ok)
		}
		if err != nil && exitCode(err) != 2 {
			t.Errorf("panelValue(%s, %q): exit code %d, want 2", c.key, c.val, exitCode(err))
		}
	}
}

// fastRestartWait shortens the waits for monopanel-api to come back.
func fastRestartWait(t *testing.T) {
	t.Helper()
	poll, settle, timeout := restartPoll, restartSettle, restartTimeout
	restartPoll, restartSettle, restartTimeout = 20*time.Millisecond, 50*time.Millisecond, 300*time.Millisecond
	t.Cleanup(func() { restartPoll, restartSettle, restartTimeout = poll, settle, timeout })
}

// healthSocket serves GET /api/v1/health on dir/api.sock, failing while down
// says so.
func healthSocket(t *testing.T, dir string, down func() bool) {
	t.Helper()
	ln, err := net.Listen("unix", filepath.Join(dir, "api.sock"))
	if err != nil {
		t.Skip("unix socket:", err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/health" || down() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"status": "ok"}) //nolint:errcheck // test server
	})}
	go srv.Serve(ln) //nolint:errcheck // closed by the cleanup
	t.Cleanup(func() { srv.Close() })
}

// As root, config set --local writes the normalized value, leaves an equal one
// alone, restarts the unit from config.yaml and reports a restart only once
// monopanel-api answers again. web.listen goes to the socket of the panel's
// port as well, and a restart takes the socket along when its address moved.
func TestConfigSetLocalAsRoot(t *testing.T) {
	fastRestartWait(t)
	euid := geteuid
	geteuid = func() int { return 0 }
	t.Cleanup(func() { geteuid = euid })
	var restarted, synced []string
	restart, sync := restartAPIUnit, syncAPISocket
	restartAPIUnit = func(_ context.Context, cfg config.Config, moved bool) error {
		restarted = append(restarted, fmt.Sprintf("%s moved=%v", cfg.Update.APIUnit, moved))
		return nil
	}
	// the drop-in: written when the address differs from the one it holds
	socketAt := ":9443"
	syncAPISocket = func(_ context.Context, cfg config.Config) (bool, error) {
		synced = append(synced, cfg.Web.Listen)
		moved := cfg.Web.Listen != socketAt
		socketAt = cfg.Web.Listen
		return moved, nil
	}
	t.Cleanup(func() { restartAPIUnit, syncAPISocket = restart, sync })

	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("run_dir: "+dir+"\nweb:\n  listen: \":9443\"\nupdate:\n  api_unit: test-api.service\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MP_SERVER", "")
	read := func() (cfg struct {
		Web struct{ Listen, Hostname string }
		Log struct{ Level string }
	}) {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := yaml.Unmarshal(b, &cfg); err != nil {
			t.Fatal(err)
		}
		return cfg
	}

	if _, err := mp(t, "", "--config", path, "config", "set", "web.hostname", "Panel.Example.com.", "--local"); err != nil {
		t.Fatal(err)
	}
	if got := read().Web.Hostname; got != "panel.example.com" {
		t.Errorf("hostname written as %q", got)
	}
	if _, err := mp(t, "", "--config", path, "config", "set", "web.hostname", "203.0.113.5", "--local"); exitCode(err) != 2 {
		t.Errorf("an IP address as web.hostname: %v", err)
	}
	if out, err := mp(t, "", "--config", path, "config", "set", "log.level", "info", "--local"); err != nil || !strings.Contains(out, "already says so") {
		t.Errorf("an unchanged value: %v %q", err, out)
	}
	if len(restarted) != 0 {
		t.Errorf("restarted without --restart: %v", restarted)
	}

	var healthy atomic.Bool
	healthSocket(t, dir, func() bool { return !healthy.Load() })
	// monopanel-api does not come back (say, the new address is taken): the
	// command says so instead of "restarted"
	out, err := mp(t, "", "--config", path, "config", "set", "web.listen", "[2001:db8:0::1]:8443", "--local", "--restart")
	if exitCode(err) != 1 || !strings.Contains(err.Error(), "journalctl -u monopanel-api") || strings.Contains(out, "restarted") {
		t.Errorf("a restart that does not come back: %v %q", err, out)
	}
	if got := read().Web.Listen; got != "[2001:db8::1]:8443" {
		t.Errorf("listen written as %q", got)
	}
	healthy.Store(true)
	out, err = mp(t, "", "--config", path, "--json", "config", "set", "web.listen", ":9443", "--local", "--restart")
	if err != nil {
		t.Fatal(err)
	}
	var res struct {
		Config    struct{ Listen string }
		Restarted bool
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil || res.Config.Listen != ":9443" || !res.Restarted {
		t.Errorf("--json: %v %q", err, out)
	}
	// The value the file has already still goes to the socket — a socket
	// that missed a change gets there — and a restart that moves nothing
	// leaves it alone; so does one of another key.
	if out, err := mp(t, "", "--config", path, "config", "set", "web.listen", ":9443", "--local", "--restart"); err != nil || !strings.Contains(out, "already says so") {
		t.Errorf("an unchanged web.listen: %v %q", err, out)
	}
	if _, err := mp(t, "", "--config", path, "config", "set", "jobs.workers", "3", "--local", "--restart"); err != nil {
		t.Fatal(err)
	}
	if want := []string{"test-api.service moved=true", "test-api.service moved=true", "test-api.service moved=false", "test-api.service moved=false"}; !reflect.DeepEqual(restarted, want) {
		t.Errorf("restarted %v, want %v", restarted, want)
	}
	// Without --restart, the hint says how to restart with the socket.
	out, err = mp(t, "", "--config", path, "config", "set", "web.listen", "127.0.0.1:9555", "--local")
	if err != nil || !strings.Contains(out, "systemctl stop test-api.socket && systemctl restart monopanel-api") {
		t.Errorf("a moved socket without a restart: %v %q", err, out)
	}
	if want := []string{"[2001:db8::1]:8443", ":9443", ":9443", "127.0.0.1:9555"}; !reflect.DeepEqual(synced, want) {
		t.Errorf("synced %v, want %v", synced, want)
	}
	// A socket that cannot follow does not stop the change: the API listens
	// on the address itself then.
	syncAPISocket = func(context.Context, config.Config) (bool, error) { return false, errors.New("does not resolve") }
	if _, err := mp(t, "", "--config", path, "config", "set", "web.listen", ":9556", "--local"); err != nil {
		t.Errorf("a socket that cannot follow: %v", err)
	}
	if got := read().Web.Listen; got != ":9556" {
		t.Errorf("listen written as %q", got)
	}

	// systemd refuses the restart (the unit used up its start limit): say how
	// to get past that
	restartAPIUnit = func(context.Context, config.Config, bool) error {
		return errors.New(`restart test-api.service: job result "failed"`)
	}
	if _, err := mp(t, "", "--config", path, "config", "set", "jobs.workers", "4", "--local", "--restart"); err == nil || !strings.Contains(err.Error(), "systemctl reset-failed test-api.service") {
		t.Errorf("a refused restart: %v", err)
	}
}

// monopanel api-socket-sync, for the package's scripts: as root only, the
// socket of the panel's port gets the address of config.yaml's web.listen,
// and one it cannot take is an error (the script goes on regardless).
func TestAPISocketSyncCommand(t *testing.T) {
	euid, sync := geteuid, syncAPISocket
	t.Cleanup(func() { geteuid, syncAPISocket = euid, sync })
	var synced []string
	syncAPISocket = func(_ context.Context, cfg config.Config) (bool, error) {
		synced = append(synced, cfg.Web.Listen)
		if strings.HasPrefix(cfg.Web.Listen, "nowhere.") {
			return false, errors.New("nowhere.example.com does not resolve")
		}
		return true, nil
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("web:\n  listen: \"203.0.113.5:9443\"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	geteuid = func() int { return 1000 }
	if _, err := mp(t, "", "--config", path, "api-socket-sync"); exitCode(err) != 4 || len(synced) != 0 {
		t.Fatalf("not root: %v, synced %v", err, synced)
	}
	geteuid = func() int { return 0 }
	out, err := mp(t, "", "--config", path, "api-socket-sync")
	if err != nil || !strings.Contains(out, "monopanel-api.socket") || !strings.Contains(out, "203.0.113.5:9443") || !reflect.DeepEqual(synced, []string{"203.0.113.5:9443"}) {
		t.Fatalf("%v %q, synced %v", err, out, synced)
	}
	if err := os.WriteFile(path, []byte("web:\n  listen: nowhere.example.com:8443\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := mp(t, "", "--config", path, "api-socket-sync"); err == nil || !strings.Contains(err.Error(), "does not resolve") {
		t.Fatalf("a web.listen the socket cannot take: %v", err)
	}
}

// monopanel prune-unit-copies, for the package's postinstall: as root only,
// it names each copy it removed — of the units, of the modprobe rule — says
// that a rule the administrator changed stays, and an error is the
// command's (the script goes on regardless).
func TestPruneUnitCopiesCommand(t *testing.T) {
	euid, prune, pruneRule := geteuid, pruneUnitCopies, pruneModprobeCopy
	t.Cleanup(func() { geteuid, pruneUnitCopies, pruneModprobeCopy = euid, prune, pruneRule })
	calls, ruleCalls := 0, 0
	var fail, ruleFail error
	pruneUnitCopies = func(context.Context) ([]string, error) {
		calls++
		return []string{"/etc/systemd/system/monopanel-agent.service", "/etc/systemd/system/monopanel-api.service"}, fail
	}
	ruleGone, ruleKept := false, false
	pruneModprobeCopy = func() (bool, bool, error) {
		ruleCalls++
		return ruleGone, ruleKept, ruleFail
	}
	geteuid = func() int { return 1000 }
	if _, err := mp(t, "", "prune-unit-copies"); exitCode(err) != 4 || calls != 0 || ruleCalls != 0 {
		t.Fatalf("not root: %v, %d calls", err, calls)
	}
	geteuid = func() int { return 0 }
	out, err := mp(t, "", "prune-unit-copies")
	if err != nil || calls != 1 || ruleCalls != 1 || strings.Count(out, "removed /etc/systemd/system/monopanel-") != 2 || strings.Contains(out, "modprobe") {
		t.Fatalf("%v %q, %d calls", err, out, calls)
	}
	fail = errors.New("daemon-reload: no systemd")
	if out, err := mp(t, "", "prune-unit-copies"); err == nil || !strings.Contains(err.Error(), "no systemd") || !strings.Contains(out, "monopanel-api.service") || ruleCalls != 2 {
		t.Fatalf("a failed reload: %v %q", err, out)
	}
	fail, ruleGone = nil, true
	if out, err := mp(t, "", "prune-unit-copies"); err != nil || !strings.Contains(out, "removed /etc/modprobe.d/monopanel.conf, a copy of the package's rule: /usr/lib/modprobe.d/monopanel.conf applies\n") {
		t.Fatalf("the rule's copy: %v %q", err, out)
	}
	ruleGone, ruleKept = false, true
	if out, err := mp(t, "", "prune-unit-copies"); err != nil || !strings.Contains(out, "warning: /etc/modprobe.d/monopanel.conf replaces the package's rule /usr/lib/modprobe.d/monopanel.conf") {
		t.Fatalf("the administrator's rule: %v %q", err, out)
	}
	ruleKept, ruleFail = false, errors.New("remove /etc/modprobe.d/monopanel.conf: read-only file system")
	if out, err := mp(t, "", "prune-unit-copies"); err == nil || !strings.Contains(err.Error(), "read-only file system") || !strings.Contains(out, "monopanel-api.service") {
		t.Fatalf("a rule that cannot go: %v %q", err, out)
	}
}

// monopanel clean-private-tmp <unit>, the ExecStopPost of the agent's unit
// and of the package manager's runs: as root only, for exactly one unit,
// silent when it emptied what it was to, and its error the command's (the
// unit ignores it). No config.yaml is needed: a run's cleanup works on a
// host whatever state the panel's configuration is in.
func TestCleanPrivateTmpCommand(t *testing.T) {
	euid, clean := geteuid, cleanPrivateTmp
	t.Cleanup(func() { geteuid, cleanPrivateTmp = euid, clean })
	var units []string
	var fail error
	cleanPrivateTmp = func(unit string) error {
		units = append(units, unit)
		return fail
	}
	missing := filepath.Join(t.TempDir(), "missing.yaml")
	geteuid = func() int { return 1000 }
	if _, err := mp(t, "", "--config", missing, "clean-private-tmp", "monopanel-pkg-0123456789abcdef.service"); exitCode(err) != 4 || len(units) != 0 {
		t.Fatalf("not root: %v, cleaned %v", err, units)
	}
	geteuid = func() int { return 0 }
	for _, args := range [][]string{{}, {"a.service", "b.service"}} {
		if _, err := mp(t, "", append([]string{"clean-private-tmp"}, args...)...); err == nil || len(units) != 0 {
			t.Errorf("%q: %v, cleaned %v", args, err, units)
		}
	}
	out, err := mp(t, "", "--config", missing, "clean-private-tmp", "monopanel-pkg-0123456789abcdef.service")
	if err != nil || out != "" || !reflect.DeepEqual(units, []string{"monopanel-pkg-0123456789abcdef.service"}) {
		t.Fatalf("%v %q, cleaned %v", err, out, units)
	}
	fail = errors.New("/tmp is not monopanel-agent.service's own (PrivateTmp=): left as it is")
	if _, err := mp(t, "", "clean-private-tmp", "monopanel-agent.service"); exitCode(err) != 1 || !strings.Contains(err.Error(), "left as it is") {
		t.Fatalf("what stays: %v", err)
	}
	// Past its time it gives up — a command still going at the unit's
	// TimeoutStopSec would fail the unit, its "-" notwithstanding —, and what
	// is left stays for systemd.
	if agent.PrivateTmpCleanWait != cleanPrivateTmpWait {
		t.Fatalf("the command gives up after %s, not after %s", cleanPrivateTmpWait, agent.PrivateTmpCleanWait)
	}
	wait, release := cleanPrivateTmpWait, make(chan struct{})
	t.Cleanup(func() { cleanPrivateTmpWait = wait })
	cleanPrivateTmpWait = 20 * time.Millisecond
	cleanPrivateTmp = func(string) error {
		<-release
		return nil
	}
	began := time.Now()
	_, err = mp(t, "", "clean-private-tmp", "monopanel-pkg-0123456789abcdef.service")
	close(release)
	if exitCode(err) != 1 || !strings.Contains(err.Error(), "not done within 20ms") || time.Since(began) > 10*time.Second {
		t.Fatalf("a cleanup past its time: %v after %s", err, time.Since(began))
	}
}

// api-socket-sync --probe answers the API unit's drop-in before each start:
// 0 for any user, whatever config.yaml is, and nothing done. A binary that
// does not know it — 0.8.19 knows no api-socket-sync at all — fails, and
// the drop-in stops the socket then.
func TestAPISocketSyncProbe(t *testing.T) {
	euid, sync := geteuid, syncAPISocket
	t.Cleanup(func() { geteuid, syncAPISocket = euid, sync })
	syncAPISocket = func(context.Context, config.Config) (bool, error) {
		t.Fatal("the probe synced the socket")
		return false, nil
	}
	broken := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(broken, []byte("web: [\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	for _, uid := range []int{0, 990} {
		geteuid = func() int { return uid }
		for _, cfg := range []string{broken, filepath.Join(t.TempDir(), "missing.yaml")} {
			if out, err := mp(t, "", "--config", cfg, "api-socket-sync", "--probe"); err != nil || out != "" {
				t.Errorf("uid %d, config %s: %v %q", uid, cfg, err, out)
			}
		}
	}
	if _, err := mp(t, "", "no-such-command", "--probe"); err == nil {
		t.Error("an unknown command succeeded: the probe would take an old binary for a new one")
	}
}

// mp doctor warns when the API listens on the port itself while the socket
// of the panel's port could hold it, enabled or not (the API's unit starts
// it with itself): the port is free while the API restarts. Not when the
// socket holds it, when there is none or the administrator masked it, when
// the API is too old to say, nor for a port no account may bind, which the
// socket leaves alone. That is mp's own judgement, by the API's rule, for
// an API whose doctor does not judge the socket itself; one that does is
// taken as it is.
func TestDoctorWarnsOfTheIdleSocket(t *testing.T) {
	start := unprivilegedPortStart
	unprivilegedPortStart = func() int { return 1024 }
	t.Cleanup(func() { unprivilegedPortStart = start })
	doctor := fakeResp{body: map[string]any{"summary": "2 checks, 0 failed, 0 warnings", "checks": []map[string]any{{"name": "agent", "status": "ok", "detail": "version test"}}}}
	status := func(via string) fakeResp {
		panel := map[string]any{"version": "0.9.0", "agent_ok": true}
		if via != "" {
			panel["listen_via"] = via
		}
		return fakeResp{body: map[string]any{"panel": panel}}
	}
	socket := func(state string) fakeResp {
		load := "loaded"
		switch state {
		case "not-found":
			load, state = state, ""
		case "masked":
			load = state
		}
		return fakeResp{body: map[string]any{"unit": "monopanel-api.socket", "load_state": load, "active_state": "inactive", "sub_state": "dead", "unit_file_state": state}}
	}
	dir := t.TempDir()
	conf := func(listen string) string {
		p := filepath.Join(dir, strings.NewReplacer(":", "_", ".", "_").Replace(listen)+".yaml")
		if err := os.WriteFile(p, []byte("web:\n  listen: \""+listen+"\"\n"), 0o640); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, c := range []struct {
		name, via, state, listen string
		warn                     bool
	}{
		{"listens itself", "itself", "enabled", ":8443", true},
		{"on the socket", "socket", "enabled", ":8443", false},
		{"socket disabled", "itself", "disabled", ":8443", true},
		{"socket static", "itself", "static", ":8443", true},
		{"socket masked", "itself", "masked", ":8443", false},
		{"no socket", "itself", "not-found", ":8443", false},
		{"an older API", "", "enabled", ":8443", false},
		{"a privileged port", "itself", "enabled", "203.0.113.5:443", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeAPI(t, map[string]fakeResp{
				"GET /system/doctor":                 doctor,
				"GET /system/status":                 status(c.via),
				"GET /services/monopanel-api.socket": socket(c.state),
			})
			out, err := mp(t, "", "--config", conf(c.listen), "doctor")
			if err != nil {
				t.Fatal(err)
			}
			warned := strings.Contains(out, "[WARN] api socket") && strings.Contains(out, "monopanel-api.socket is "+c.state+", but monopanel-api listens on the port itself") &&
				strings.Contains(out, "mp setup brings the socket back, and systemctl mask monopanel-api.socket has the API listen on the port itself on purpose")
			if warned != c.warn {
				t.Fatalf("warned %v, want %v:\n%s", warned, c.warn, out)
			}
			if !strings.HasSuffix(out, "2 checks, 0 failed, 0 warnings\n") {
				t.Errorf("the summary is not last:\n%s", out)
			}
			if c.via != "itself" {
				f.none(t, "GET", "/services/monopanel-api.socket")
			}
		})
	}
	// --json prints the API's checks as they are.
	newFakeAPI(t, map[string]fakeResp{"GET /system/doctor": doctor, "GET /system/status": status("itself"), "GET /services/monopanel-api.socket": socket("enabled")})
	if out, err := mp(t, "", "--config", conf(":8443"), "--json", "doctor"); err != nil || strings.Contains(out, "api socket") {
		t.Fatalf("--json: %v\n%s", err, out)
	}

	// The API's own line, judged on its host, counted in its summary: mp
	// adds nothing and asks nothing more, whatever its own config.yaml says.
	judged := fakeResp{body: map[string]any{"summary": "2 checks, 0 failed, 1 warning", "checks": []map[string]any{
		{"name": "agent", "status": "ok", "detail": "version test"},
		{"name": "api socket", "status": "warn", "detail": "monopanel-api.socket is enabled, but monopanel-api listens on the port itself"},
	}}}
	f := newFakeAPI(t, map[string]fakeResp{"GET /system/doctor": judged, "GET /system/status": status("itself"), "GET /services/monopanel-api.socket": socket("enabled")})
	out, err := mp(t, "", "--config", conf("203.0.113.5:443"), "doctor")
	if err != nil || strings.Count(out, "api socket") != 1 || !strings.HasSuffix(out, "2 checks, 0 failed, 1 warning\n") {
		t.Fatalf("an API that judges the socket: %v\n%s", err, out)
	}
	f.none(t, "GET", "/system/status")
	f.none(t, "GET", "/services/monopanel-api.socket")
}

// mp doctor prints a check per line: a detail with the output of apt-get or
// of a validator in it is folded onto it, and what a stranger could have put
// into it (an escape sequence) does not reach the terminal.
func TestDoctorPrintsALinePerCheck(t *testing.T) {
	newFakeAPI(t, map[string]fakeResp{"GET /system/doctor": {body: map[string]any{"summary": "1 check, 0 failed, 1 warning", "checks": []map[string]any{
		{"name": "stack upgrade", "status": "warn", "detail": "the upgrade failed: E: Failed to fetch\nW: Some index files failed\x1b]52;c;cHduZWQ=\x07 to download"},
		{"name": "api socket", "status": "ok", "detail": "monopanel-api.socket holds the port while monopanel-api restarts"},
	}}}})
	out, err := mp(t, "", "doctor")
	if err != nil {
		t.Fatal(err)
	}
	want := "[WARN] stack upgrade                    the upgrade failed: E: Failed to fetch W: Some index files failed to download\n"
	if !strings.HasPrefix(out, want) || strings.Contains(out, "\x1b") || strings.Count(out, "\n") != 3 {
		t.Fatalf("doctor:\n%q", out)
	}
}

// mp doctor exits 3 once a check failed — the restic sandbox line of a
// restic that does not start in its sandbox, which fails every backup — and
// 0 when the worst is a warning, as of a restic version that did not finish
// in time on a busy host; it prints the line either way.
func TestDoctorExitStatus(t *testing.T) {
	for _, c := range []struct {
		status, detail, line string
		code                 int
	}{
		{"fail", "restic does not start in its sandbox — /usr/bin/restic version there: Fatal: boom (exit 1). The sandbox: Landlock ABI 6",
			"[FAIL] restic sandbox                   restic does not start in its sandbox", 3},
		{"warn", "restic took too long to start in its sandbox — /usr/bin/restic version there: restic version did not finish within 30s. The sandbox: Landlock ABI 6",
			"[WARN] restic sandbox                   restic took too long to start in its sandbox", 0},
	} {
		t.Run(c.status, func(t *testing.T) {
			newFakeAPI(t, map[string]fakeResp{"GET /system/doctor": {body: map[string]any{"summary": "3 checks", "checks": []map[string]any{
				{"name": "agent", "status": "ok", "detail": "version test"},
				{"name": "restic sandbox", "status": c.status, "detail": c.detail},
				{"name": "api socket", "status": "ok", "detail": "monopanel-api.socket holds the port while monopanel-api restarts"},
			}}}})
			out, err := mp(t, "", "doctor")
			if code := exitCode(err); code != c.code || !strings.Contains(out, "\n"+c.line) {
				t.Fatalf("exit %d (%v), want %d:\n%s", code, err, c.code, out)
			}
		})
	}
}

// A start of the API that monopanel-api.socket made and that fails lingers
// for the unit's restart pause before it exits: a connection waiting on the
// socket would start it again at once, twenty times in two seconds, and the
// socket would give up and leave the port to anybody. Started otherwise —
// by hand, or with the sockets of another process in the environment — it
// fails at once.
func TestAPIFailedStartLingersUnderTheSocket(t *testing.T) {
	pause := failedStartPause
	failedStartPause = 400 * time.Millisecond
	t.Cleanup(func() { failedStartPause = pause })
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("web: [\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	run := func() time.Duration {
		t.Helper()
		start := time.Now()
		if _, err := mp(t, "", "--config", path, "api"); err == nil || !strings.Contains(err.Error(), "parse config") {
			t.Fatalf("a broken config.yaml: %v", err)
		}
		return time.Since(start)
	}
	if took := run(); took >= failedStartPause {
		t.Errorf("by hand the failure took %v", took)
	}
	t.Setenv("LISTEN_FDS", "1")
	t.Setenv("LISTEN_PID", "1")
	if took := run(); took >= failedStartPause {
		t.Errorf("with another process's sockets the failure took %v", took)
	}
	t.Setenv("LISTEN_PID", fmt.Sprint(os.Getpid()))
	if took := run(); took < failedStartPause {
		t.Errorf("started by the socket the failure took only %v", took)
	}
}

// A start of the API that cannot listen — web.listen's port held by another
// process — returns its error at once instead of running on without its
// port, its job workers and start-up refresh changing the host: systemd sees
// it fail and starts it again, the socket's start after the unit's restart
// pause. The local socket it made is gone again.
func TestAPIFailedListenReturns(t *testing.T) {
	pause := failedStartPause
	t.Cleanup(func() { failedStartPause = pause })
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { busy.Close() })
	dir := t.TempDir()
	// A unix socket's path stays short.
	run, err := os.MkdirTemp("", "mpapi")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(run) })
	if err := os.Mkdir(filepath.Join(dir, "data"), 0o750); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.yaml")
	conf := fmt.Sprintf("data_dir: %q\nrun_dir: %q\nlog_dir: %q\ntemplates_dir: %q\nsecret_key_file: %q\nagent:\n  socket: %q\nweb:\n  listen: %q\nlog:\n  level: error\n  audit_file: %q\n",
		filepath.Join(dir, "data"), run, filepath.Join(dir, "log"), filepath.Join(dir, "templates"), filepath.Join(dir, "secret.key"), filepath.Join(run, "agent.sock"), busy.Addr().String(), filepath.Join(dir, "audit.log"))
	if err := os.WriteFile(path, []byte(conf), 0o640); err != nil {
		t.Fatal(err)
	}
	start := func() time.Duration {
		t.Helper()
		begun := time.Now()
		done := make(chan error, 1)
		go func() {
			_, err := mp(t, "", "--config", path, "api")
			done <- err
		}()
		select {
		case err := <-done:
			if !errors.Is(err, syscall.EADDRINUSE) {
				t.Fatalf("a busy web.listen: %v", err)
			}
		case <-time.After(30 * time.Second):
			t.Fatal("monopanel api runs on without its port")
		}
		if _, err := os.Stat(filepath.Join(run, "api.sock")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("api.sock stays behind: %v", err)
		}
		return time.Since(begun)
	}
	// By hand it does not linger: a pause far longer than a start takes, also
	// one under the race detector (CI), whose store, routes and certificate
	// take seconds there, would show.
	failedStartPause = 20 * time.Second
	if took := start(); took >= failedStartPause {
		t.Errorf("by hand the failure took %v", took)
	}
	// Started by the socket: LISTEN_FDS=0 hands over no descriptor, as this
	// test process has none at 3 to give; Listen unsets both again.
	failedStartPause = 400 * time.Millisecond
	t.Setenv("LISTEN_FDS", "0")
	t.Setenv("LISTEN_PID", fmt.Sprint(os.Getpid()))
	if took := start(); took < failedStartPause {
		t.Errorf("started by the socket the failure took only %v", took)
	}
}

// mainRun runs the binary's Main as the process would and returns its exit
// code and what it wrote to stderr. Main takes the language from the
// environment: English, as the other tests expect it.
func mainRun(t *testing.T, args ...string) (int, string) {
	t.Helper()
	t.Setenv("MP_LANG", "en")
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = w
	out := make(chan string)
	go func() { b, _ := io.ReadAll(r); out <- string(b) }()
	code := Main(args)
	os.Stderr = old
	w.Close()
	return code, <-out
}

// The word on who may use the panel's socket follows a refused connection
// to it, and nothing else that lacks a permission: not the API that cannot
// read its TLS key (it would send the administrator reading the journal
// after the socket's group), not fsop that cannot read a file in a home
// (its error goes back to the API, and on to the file manager or the log
// tail). All of them exit with 4, permission denied.
func TestPermissionHintOnlyForThePanelSocket(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads and connects past the modes")
	}
	const hint = "monopanel-cli"
	run, err := os.MkdirTemp("", "mpsock")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(run) })
	ln, err := net.Listen("unix", filepath.Join(run, "api.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	if err := os.Chmod(filepath.Join(run, "api.sock"), 0); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	key := filepath.Join(dir, "panel.key")
	for p, mode := range map[string]os.FileMode{key: 0, filepath.Join(dir, "panel.crt"): 0o644} {
		if err := os.WriteFile(p, []byte("x\n"), mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "data"), 0o750); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(conf, []byte(fmt.Sprintf("data_dir: %q\nrun_dir: %q\nlog_dir: %q\ntemplates_dir: %q\nsecret_key_file: %q\nagent:\n  socket: %q\nweb:\n  listen: 127.0.0.1:0\n  tls_cert: %q\n  tls_key: %q\nlog:\n  level: error\n  audit_file: %q\n",
		filepath.Join(dir, "data"), run, filepath.Join(dir, "log"), filepath.Join(dir, "templates"), filepath.Join(dir, "secret.key"), filepath.Join(run, "agent.sock"), filepath.Join(dir, "panel.crt"), key, filepath.Join(dir, "audit.log"))), 0o640); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MP_SERVER", "")
	if code, stderr := mainRun(t, "--config", conf, "status"); code != 4 || !strings.Contains(stderr, hint) {
		t.Errorf("mp refused by the socket: %d %q", code, stderr)
	}
	if code, stderr := mainRun(t, "--config", conf, "api"); code != 4 || !strings.Contains(stderr, "permission denied") || strings.Contains(stderr, hint) {
		t.Errorf("the API that cannot read its key: %d %q", code, stderr)
	}
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "data", "logs"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "data", "logs", "example.com.access.log"), []byte("GET /\n"), 0); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	if code, stderr := mainRun(t, "fsop", "tail", "data/logs/example.com.access.log", "400"); code != 4 || !strings.Contains(stderr, "permission denied") || strings.Contains(stderr, hint) {
		t.Errorf("fsop that cannot read a file of the account's: %d %q", code, stderr)
	}
}

// Any administrator lists every account's cron jobs, apps and Valkey, not only
// root over the socket; --user narrows it, and a user sees their own.
func TestAdminListsEveryAccount(t *testing.T) {
	lists := map[string]fakeResp{
		"GET /cron":              {body: []any{}},
		"GET /apps":              {body: []any{}},
		"GET /valkey":            {body: map[string]any{"engine": "valkey", "instances": []any{}}},
		"GET /users/bob/cron":    {body: []any{}},
		"GET /users/bob/apps":    {body: []any{}},
		"GET /users/bob/valkey":  {body: map[string]any{"instances": []any{}}},
		"GET /users/alex/cron":   {body: []any{}},
		"GET /users/alex/apps":   {body: []any{}},
		"GET /users/alex/valkey": {body: map[string]any{"instances": []any{}}},
		"GET /auth/me":           {body: map[string]any{"user_id": 3, "login": "admin", "role": "admin", "via": "token"}},
	}
	f := newFakeAPI(t, lists)
	for _, group := range []string{"cron", "app", "valkey"} {
		if _, err := mp(t, "", group, "list"); err != nil {
			t.Fatalf("%s list: %v", group, err)
		}
		if _, err := mp(t, "", group, "list", "--user", "bob"); err != nil {
			t.Fatalf("%s list --user bob: %v", group, err)
		}
	}
	for _, p := range []string{"/cron", "/apps", "/valkey", "/users/bob/cron", "/users/bob/apps", "/users/bob/valkey"} {
		f.call(t, "GET", p)
	}
	lists["GET /auth/me"] = fakeResp{body: account}
	f = newFakeAPI(t, lists)
	for _, group := range []string{"cron", "app", "valkey"} {
		if _, err := mp(t, "", group, "list"); err != nil {
			t.Fatalf("%s list as a user: %v", group, err)
		}
	}
	for _, p := range []string{"/users/alex/cron", "/users/alex/apps", "/users/alex/valkey"} {
		f.call(t, "GET", p)
	}
	f.none(t, "GET", "/cron")
}

// Every request field the API takes has a flag: the ones added for parity.
func TestParityFlags(t *testing.T) {
	routes := map[string]fakeResp{
		"POST /sites":                         {status: 202, body: map[string]any{"site": map[string]any{"domain": "example.com"}, "job_id": 9}},
		"POST /users":                         {status: 202, body: map[string]any{"user": map[string]any{"login": "bob", "id": 7}, "job_id": 9}},
		"PATCH /users/bob":                    {body: map[string]any{"user": map[string]any{"login": "bob"}}},
		"POST /databases":                     {status: 201, body: map[string]any{"database": map[string]any{"name": "alex_shop"}}},
		"POST /databases/alex_shop/password":  {body: map[string]any{"database": map[string]any{"name": "alex_shop"}}},
		"GET /backups":                        {body: []any{}},
		"GET /jobs":                           {body: []any{}},
		"POST /services/php8.4-fpm.service":   {body: map[string]any{"unit": "php8.4-fpm.service"}},
		"PATCH /users/alex/cron/7":            {body: map[string]any{"id": 7}},
		"POST /migrate/plan":                  {body: map[string]any{"ok": true}},
		"POST /webhooks":                      {status: 201, body: map[string]any{"id": "h1"}},
		"POST /dns-providers":                 {status: 201, body: map[string]any{"name": "cf", "type": "cloudflare"}},
		"POST /ssl/authorities":               {status: 201, body: map[string]any{"name": "sectigo", "account_url": "https://ca.example/account/1"}},
		"PUT /ssl/authorities":                {body: map[string]any{"default": "sectigo"}},
		"PUT /ssl/authorities/sectigo":        {body: map[string]any{"name": "sectigo"}},
		"POST /certificates":                  {status: 202, body: map[string]any{"certificate": map[string]any{"id": 1, "name": "example.com"}, "job_id": 9}},
		"POST /sites/example.com/tls/issue":   {status: 202, body: map[string]any{"certificate": map[string]any{"id": 1, "name": "example.com"}, "job_id": 9}},
		"POST /ssl/panel/issue":               {status: 202, body: map[string]any{"certificate": map[string]any{"id": 1, "name": "example.com"}, "job_id": 9}},
		"PATCH /backups/targets/t1":           {body: map[string]any{"target": map[string]any{"name": "t1"}}},
		"POST /backups/targets":               {status: 201, body: map[string]any{"target": map[string]any{"name": "t1"}}},
		"PATCH /mail/mailboxes/a@example.com": {body: map[string]any{}},
		"POST /mail/mailboxes":                {status: 201, body: map[string]any{"mailbox": map[string]any{"address": "a@example.com"}}},
	}
	for _, c := range []struct {
		stdin  string
		args   []string
		method string
		path   string
		query  string
		want   map[string]any
	}{
		{"", []string{"site", "add", "example.com", "--user", "alex", "--max-body", "64m", "--http2=false", "--static-by-nginx=false", "--no-wait"}, "POST", "/sites", "",
			map[string]any{"domain": "example.com", "user": "alex", "mode": "fpm", "ssl": "auto", "client_max_body": "64m", "http2": false, "static_by_nginx": false}},
		{"", []string{"site", "add", "example.com", "--user", "alex", "--no-wait"}, "POST", "/sites", "",
			map[string]any{"domain": "example.com", "user": "alex", "mode": "fpm", "ssl": "auto"}},
		{"", []string{"user", "add", "bob", "--quota", "500", "--no-wait"}, "POST", "/users", "", map[string]any{"login": "bob", "role": "user", "quota_mb": float64(500)}},
		{"pass-word-1\n", []string{"user", "add", "bob", "--password-stdin", "--no-wait"}, "POST", "/users", "", map[string]any{"login": "bob", "role": "user", "password": "pass-word-1"}},
		{"pass-word-2\n", []string{"user", "set", "bob", "--password-stdin"}, "PATCH", "/users/bob", "", map[string]any{"password": "pass-word-2"}},
		{"", []string{"db", "create", "shop", "--user", "alex", "--remote", "--legacy-auth"}, "POST", "/databases", "", map[string]any{"name": "shop", "user": "alex", "remote": true, "legacy_auth": true}},
		{"db-pass-123\n", []string{"db", "create", "shop", "--user", "alex", "--password-stdin"}, "POST", "/databases", "", map[string]any{"name": "shop", "user": "alex", "password": "db-pass-123"}},
		{"db-pass-456\n", []string{"db", "passwd", "alex_shop", "--password-stdin"}, "POST", "/databases/alex_shop/password", "", map[string]any{"password": "db-pass-456"}},
		{"", []string{"backup", "list", "--limit", "200", "--target", "t1"}, "GET", "/backups", "limit=200&target=t1", nil},
		{"", []string{"job", "list", "--status", "cancelled", "--limit", "500"}, "GET", "/jobs", "limit=500&status=cancelled", nil},
		{"", []string{"service", "reload-or-restart", "php8.4-fpm.service"}, "POST", "/services/php8.4-fpm.service", "", map[string]any{"action": "reload-or-restart"}},
		{"", []string{"cron", "set", "7", "--user", "alex", "--disable"}, "PATCH", "/users/alex/cron/7", "", map[string]any{"enabled": false}},
		{"", []string{"cron", "set", "7", "--user", "alex", "--enable", "--comment", ""}, "PATCH", "/users/alex/cron/7", "", map[string]any{"enabled": true, "comment": ""}},
		{"src-token\n", []string{"--json", "migrate", "plan", "--source", "https://old.example.com:8443", "--scope", "user:alex", "--token-stdin"}, "POST", "/migrate/plan", "",
			map[string]any{"panel": "monopanel", "source": "https://old.example.com:8443", "scope": "user:alex", "token": "src-token"}},
		{"hmac-secret\n", []string{"webhook", "add", "--url", "https://hooks.example.com/x", "--secret-stdin", "--events", "job.failed"}, "POST", "/webhooks", "",
			map[string]any{"url": "https://hooks.example.com/x", "secret": "hmac-secret", "events": []any{"job.failed"}}},
		{"CLOUDFLARE_DNS_API_TOKEN=abc=def\n\n", []string{"dns-provider", "add", "cf", "--cred-stdin", "--cred", "EXTRA=1"}, "POST", "/dns-providers", "",
			map[string]any{"name": "cf", "type": "cloudflare", "credentials": map[string]any{"CLOUDFLARE_DNS_API_TOKEN": "abc=def", "EXTRA": "1"}}},
		{"mac-key-1\n", []string{"ssl", "ca", "add", "sectigo", "--eab-kid", "kid-1", "--eab-hmac-key-stdin", "--email", "ops@example.com"}, "POST", "/ssl/authorities", "",
			map[string]any{"name": "sectigo", "directory_url": "https://acme.sectigo.com/v2/DV", "eab_kid": "kid-1", "eab_hmac_key": "mac-key-1", "email": "ops@example.com"}},
		{"", []string{"ssl", "ca", "add", "sectigo", "--directory", "https://ca.example/dir", "--eab-kid", "kid-1", "--eab-hmac-key", "mac-key-2", "--default"}, "POST", "/ssl/authorities", "",
			map[string]any{"name": "sectigo", "directory_url": "https://ca.example/dir", "eab_kid": "kid-1", "eab_hmac_key": "mac-key-2", "default": true}},
		{"mac-key-3\n", []string{"ssl", "ca", "keys", "sectigo", "--eab-kid", "kid-3", "--eab-hmac-key-stdin"}, "PUT", "/ssl/authorities/sectigo", "",
			map[string]any{"eab_kid": "kid-3", "eab_hmac_key": "mac-key-3"}},
		{"", []string{"ssl", "ca", "default", "sectigo"}, "PUT", "/ssl/authorities", "", map[string]any{"default": "sectigo"}},
		{"", []string{"--no-wait", "ssl", "issue", "example.com", "--ca", "sectigo"}, "POST", "/certificates", "", map[string]any{"names": []any{"example.com"}, "ca": "sectigo"}},
		{"", []string{"--no-wait", "site", "tls", "example.com", "--ca", "sectigo"}, "POST", "/sites/example.com/tls/issue", "", map[string]any{"ca": "sectigo"}},
		{"", []string{"--no-wait", "ssl", "panel", "issue", "--ca", "letsencrypt"}, "POST", "/ssl/panel/issue", "", map[string]any{"ca": "letsencrypt"}},
		{"AWS_ACCESS_KEY_ID=k\nAWS_SECRET_ACCESS_KEY=s\n", []string{"--json", "backup", "target", "add", "t1", "--type", "s3", "--repo", "s3:https://s3.example.com/b", "--env-stdin"}, "POST", "/backups/targets", "",
			map[string]any{"name": "t1", "type": "s3", "repository": "s3:https://s3.example.com/b", "keep_daily": float64(7), "keep_weekly": float64(4), "keep_monthly": float64(3), "env": map[string]any{"AWS_ACCESS_KEY_ID": "k", "AWS_SECRET_ACCESS_KEY": "s"}}},
		// The variables of a target that is there: the ones named change.
		{"", []string{"--json", "backup", "target", "set", "t1", "--env", "RESTIC_CACERT=/etc/ssl/certs/backup-t1/ca.crt", "--env", "AWS_PROFILE="}, "PATCH", "/backups/targets/t1", "",
			map[string]any{"env": map[string]any{"RESTIC_CACERT": "/etc/ssl/certs/backup-t1/ca.crt", "AWS_PROFILE": ""}}},
		{"AWS_SECRET_ACCESS_KEY=s=x\n", []string{"--json", "backup", "target", "set", "t1", "--env-stdin", "--keep-daily", "3"}, "PATCH", "/backups/targets/t1", "",
			map[string]any{"keep_daily": float64(3), "env": map[string]any{"AWS_SECRET_ACCESS_KEY": "s=x"}}},
		{"", []string{"--json", "backup", "target", "set", "t1", "--schedule", "none"}, "PATCH", "/backups/targets/t1", "", map[string]any{"schedule": "none"}},
		{"mail-pass-1\n", []string{"mail", "box", "set", "a@example.com", "--password-stdin"}, "PATCH", "/mail/mailboxes/a@example.com", "", map[string]any{"password": "mail-pass-1"}},
		{"mail-pass-2\n", []string{"mail", "box", "add", "a@example.com", "--password-stdin"}, "POST", "/mail/mailboxes", "", map[string]any{"address": "a@example.com", "password": "mail-pass-2"}},
		{"", []string{"mail", "box", "add", "a@example.com", "--quota", "0"}, "POST", "/mail/mailboxes", "", map[string]any{"address": "a@example.com", "quota_mb": float64(0)}},
		{"", []string{"mail", "box", "add", "a@example.com", "--quota", "2048"}, "POST", "/mail/mailboxes", "", map[string]any{"address": "a@example.com", "quota_mb": float64(2048)}},
		{"", []string{"mail", "box", "set", "a@example.com", "--quota", "0"}, "PATCH", "/mail/mailboxes/a@example.com", "", map[string]any{"quota_mb": float64(0)}},
	} {
		f := newFakeAPI(t, routes)
		if _, err := mp(t, c.stdin, c.args...); err != nil {
			t.Errorf("mp %s: %v", strings.Join(c.args, " "), err)
			continue
		}
		call := f.call(t, c.method, c.path)
		if call.Query != c.query {
			t.Errorf("mp %s: query %q, want %q", strings.Join(c.args, " "), call.Query, c.query)
		}
		if c.want != nil {
			wantBody(t, call, c.want)
		}
	}
}

// A *-stdin flag with nothing on stdin, or together with its plain twin, is
// an error before anything is sent.
func TestStdinSecretsFailClearly(t *testing.T) {
	f := newFakeAPI(t, map[string]fakeResp{"POST /users": {status: 202, body: map[string]any{"user": map[string]any{"login": "bob"}}}})
	for _, c := range []struct {
		stdin string
		args  []string
	}{
		{"", []string{"user", "add", "bob", "--password-stdin"}},
		{"\n", []string{"user", "add", "bob", "--password-stdin"}},
		{"pw\n", []string{"user", "add", "bob", "--password", "x", "--password-stdin"}},
		{"", []string{"update", "settings", "--token-stdin"}},
		{"", []string{"dns-provider", "add", "cf", "--cred-stdin"}},
		{"NOEQUALS\n", []string{"dns-provider", "add", "cf", "--cred-stdin"}},
		{"a\n", []string{"migrate", "plan", "--from", "fastpanel", "--source", "root@old", "--scope", "user:x", "--password-stdin", "--token-stdin"}},
		{"", []string{"cms", "install", "example.com", "wordpress", "--password-stdin"}},
		{"", []string{"ssl", "ca", "add", "sectigo", "--eab-kid", "k", "--eab-hmac-key-stdin"}},
		{"key\n", []string{"ssl", "ca", "keys", "sectigo", "--eab-kid", "k", "--eab-hmac-key", "x", "--eab-hmac-key-stdin"}},
	} {
		if _, err := mp(t, c.stdin, c.args...); exitCode(err) != 2 {
			t.Errorf("mp %s with stdin %q: %v, want exit code 2", strings.Join(c.args, " "), c.stdin, err)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) != 0 {
		t.Errorf("requests sent: %v", f.calls)
	}
}

// Behind NAT the mail DNS check names no address for the A and PTR records:
// the table says what goes there, and a line says why.
func TestMailDNSBehindNAT(t *testing.T) {
	newFakeAPI(t, map[string]fakeResp{
		"GET /mail/domains/example.com/dns": {body: map[string]any{"domain": "example.com", "hostname": "mail.example.com", "behind_nat": true, "records": []map[string]any{
			{"name": "mail.example.com", "type": "A", "value": "", "status": "unknown", "required": true, "found": "198.51.100.7"},
			{"name": "", "type": "PTR", "value": "mail.example.com", "status": "unknown"},
		}}},
	})
	out, err := mp(t, "", "mail", "domain", "dns", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(out, "<the server's public address>") != 2 || !strings.Contains(out, "behind NAT") {
		t.Errorf("output:\n%s", out)
	}
}

// The question before an account goes names the mail, which goes without
// --purge too, and the account's own home rather than the default www_root.
func TestUserRmQuestion(t *testing.T) {
	for _, c := range []struct {
		home  string
		purge bool
		want  []string
	}{
		{"/srv/www/bob", false, []string{"mail domains, mailboxes and the mail in them", "the files stay in /srv/www/bob"}},
		{"/srv/www/bob", true, []string{"mail domains", "ALL files in /srv/www/bob will be deleted"}},
		{"", false, []string{"the files stay in /var/www/bob"}},
	} {
		q := userRmQuestion("bob", c.home, c.purge)
		for _, w := range c.want {
			if !strings.Contains(q, w) {
				t.Errorf("home %q purge %v: %q lacks %q", c.home, c.purge, q, w)
			}
		}
	}
}

// Questions are answered from stdin; a closed stdin fails at once with a hint
// at --yes instead of waiting.
func TestConfirmations(t *testing.T) {
	routes := map[string]fakeResp{
		"DELETE /users/bob":   {status: 202, body: map[string]any{"job_id": 4}},
		"GET /users/bob":      {body: map[string]any{"login": "bob", "role": "user", "status": "active", "home": "/srv/www/bob"}},
		"GET /system/selinux": {body: map[string]any{"supported": true, "mode": "enforcing", "warning": "permissive logs denials only"}},
		"PUT /system/selinux": {body: map[string]any{"supported": true, "mode": "permissive"}},
	}
	f := newFakeAPI(t, routes)
	if _, err := mp(t, "", "user", "rm", "bob"); exitCode(err) != 2 || !strings.Contains(err.Error(), "--yes") {
		t.Errorf("user rm without an answer: %v", err)
	}
	if _, err := mp(t, "n\n", "user", "rm", "bob"); exitCode(err) != 1 {
		t.Errorf("user rm answered no: %v", err)
	}
	if _, err := mp(t, "", "selinux", "permissive"); exitCode(err) != 2 {
		t.Errorf("selinux permissive without an answer: %v", err)
	}
	f.none(t, "DELETE", "/users/bob")
	f.none(t, "PUT", "/system/selinux")
	if _, err := mp(t, "y\n", "user", "rm", "bob", "--no-wait"); err != nil {
		t.Fatal(err)
	}
	f.call(t, "DELETE", "/users/bob")
	if _, err := mp(t, "", "selinux", "permissive", "--yes"); err != nil {
		t.Fatal(err)
	}
	wantBody(t, f.call(t, "PUT", "/system/selinux"), map[string]any{"mode": "permissive"})
}

// The command tree is machine-readable for the TUI: positional arguments in
// Use are <required>, [optional] or variadic with ..., every command and flag
// has a help text, and no local flag hides a global one except the source
// flags of a migration and the repository token of the updates.
func TestCommandTree(t *testing.T) {
	root := newRoot()
	argRe := regexp.MustCompile(`^(<[^<>\s]+>|\[[^\[\]\s]+\])(\.\.\.)?$`)
	globals := map[string]bool{}
	root.PersistentFlags().VisitAll(func(f *pflag.Flag) { globals[f.Name] = true })
	shadows := map[string]bool{}
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		if c.Hidden {
			return
		}
		path := c.CommandPath()
		if c.Short == "" {
			t.Errorf("%s: no Short", path)
		}
		for _, tok := range strings.Fields(c.Use)[1:] {
			if !argRe.MatchString(tok) {
				t.Errorf("%s: Use %q: argument %q is not <x>, [x] or <x>...", path, c.Use, tok)
			}
		}
		c.LocalNonPersistentFlags().VisitAll(func(f *pflag.Flag) {
			if f.Usage == "" {
				t.Errorf("%s --%s: no usage", path, f.Name)
			}
			if globals[f.Name] {
				shadows[strings.TrimPrefix(path, "mp ")+" --"+f.Name] = true
			}
		})
		if !c.HasSubCommands() && c.RunE == nil && c.Run == nil {
			t.Errorf("%s: a leaf without RunE", path)
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(root)
	want := map[string]bool{"migrate plan --token": true, "migrate plan --insecure": true, "migrate run --token": true, "migrate run --insecure": true, "update settings --token": true}
	if !reflect.DeepEqual(shadows, want) {
		t.Errorf("local flags hiding global ones: %v, want %v", shadows, want)
	}
	for _, path := range [][]string{{"totp", "status"}, {"totp", "setup"}, {"totp", "enable"}, {"totp", "disable"}, {"files", "touch"}, {"config", "show"}, {"config", "set"}, {"config", "templates"}, {"service", "reload-or-restart"}, {"whoami"}} {
		if c, _, err := root.Find(path); err != nil || c.Name() != path[len(path)-1] {
			t.Errorf("mp %s: not found (%v)", strings.Join(path, " "), err)
		}
	}
}

// The positional arguments in Use are what the command accepts: the TUI builds
// its forms from Use and checks the required ones before running anything.
func TestUseMatchesArgs(t *testing.T) {
	try := func(c *cobra.Command, n int) bool {
		args := make([]string, n)
		for i := range args {
			args[i] = "x"
		}
		return c.ValidateArgs(args) == nil
	}
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		if c.Hidden {
			return
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
		if !c.Runnable() || !c.HasParent() {
			return
		}
		lo, hi := 0, 0
		for _, tok := range strings.Fields(c.Use)[1:] {
			switch {
			case strings.Contains(tok, "..."):
				hi = -1
			case hi >= 0:
				hi++
			}
			if strings.HasPrefix(tok, "<") {
				lo++
			}
		}
		path := c.CommandPath()
		if c.Args == nil {
			if hi != 0 {
				t.Errorf("%s: Use %q names arguments, but nothing checks them (Args is nil)", path, c.Use)
			}
			return
		}
		if lo > 0 && try(c, lo-1) {
			t.Errorf("%s: Use %q needs %d arguments, but %d pass", path, c.Use, lo, lo-1)
		}
		top := hi
		if hi < 0 {
			top = lo + 3
		}
		for n := lo; n <= top; n++ {
			if !try(c, n) {
				t.Errorf("%s: Use %q allows %d arguments, but they are refused", path, c.Use, n)
			}
		}
		if hi >= 0 && try(c, hi+1) {
			t.Errorf("%s: Use %q allows at most %d arguments, but %d pass", path, c.Use, hi, hi+1)
		}
	}
	walk(newRoot())
}

// secretFlag names the flags the person actually gave, and does not touch
// stdin unless asked to.
func TestSecretFlag(t *testing.T) {
	newCmd := func() (*cobra.Command, *string) {
		var pw string
		c := &cobra.Command{Use: "x", RunE: func(*cobra.Command, []string) error { return nil }}
		c.Flags().StringVar(&pw, "admin-password", "", "")
		c.Flags().Bool("password-stdin", false, "")
		c.SetContext(context.Background())
		return c, &pw
	}
	old, oldTTY := stdin, stdinIsTerminal
	t.Cleanup(func() { stdin, stdinIsTerminal = old, oldTTY })
	stdinIsTerminal = func() bool { return false }

	c, pw := newCmd()
	stdin = strings.NewReader("from-stdin\n")
	if err := c.ParseFlags([]string{"--admin-password", "x", "--password-stdin"}); err != nil {
		t.Fatal(err)
	}
	err := secretFlag(c, "password-stdin", "admin-password", "", pw)
	if exitCode(err) != 2 || !strings.Contains(err.Error(), "--admin-password") {
		t.Errorf("both flags: %v", err)
	}

	c, pw = newCmd()
	stdin = strings.NewReader("from-stdin\nsecond line\n")
	if err := c.ParseFlags([]string{"--password-stdin"}); err != nil {
		t.Fatal(err)
	}
	if err := secretFlag(c, "password-stdin", "admin-password", "", pw); err != nil || *pw != "from-stdin" {
		t.Errorf("stdin: %v %q", err, *pw)
	}

	c, pw = newCmd()
	stdin = iotestReader{t}
	if err := c.ParseFlags([]string{"--admin-password", "x"}); err != nil {
		t.Fatal(err)
	}
	if err := secretFlag(c, "password-stdin", "admin-password", "", pw); err != nil || *pw != "x" {
		t.Errorf("plain flag: %v %q", err, *pw)
	}
}

// iotestReader fails the test when anything reads it.
type iotestReader struct{ t *testing.T }

func (r iotestReader) Read([]byte) (int, error) {
	r.t.Error("stdin was read")
	return 0, io.EOF
}

// Ctrl-C (a cancelled context) ends a wait for an answer or a secret at once,
// even when stdin stays open and silent.
func TestPromptsCancel(t *testing.T) {
	old, oldTTY, oldNoEcho := stdin, stdinIsTerminal, readNoEcho
	t.Cleanup(func() { stdin, stdinIsTerminal, readNoEcho = old, oldTTY, oldNoEcho })
	pr, pw := io.Pipe()
	t.Cleanup(func() { pw.Close() })
	stdin, stdinIsTerminal = pr, func() bool { return false }

	for name, wait := range map[string]func(context.Context) error{
		"confirm": func(ctx context.Context) error { return confirm(ctx, "?") },
		"secret":  func(ctx context.Context) error { _, err := readSecret(ctx, "password-stdin", ""); return err },
		"pairs":   func(ctx context.Context) error { return readKeyValues(ctx, "cred-stdin", map[string]string{}) },
	} {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- wait(ctx) }()
		time.Sleep(20 * time.Millisecond)
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("%s: %v, want context.Canceled", name, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: still waiting after Ctrl-C", name)
		}
	}

	// a terminal: the no-echo prompt is given the same context
	stdinIsTerminal = func() bool { return true }
	readNoEcho = func(ctx context.Context) (string, error) { <-ctx.Done(); return "", ctx.Err() }
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := readSecret(ctx, "password-stdin", ""); !errors.Is(err, context.Canceled) {
		t.Errorf("terminal prompt: %v", err)
	}
	readNoEcho = func(context.Context) (string, error) { return "", nil }
	if _, err := readSecret(context.Background(), "password-stdin", ""); exitCode(err) != 2 {
		t.Errorf("nothing typed at the prompt: %v", err)
	}
}

// mp whoami says who the panel takes the caller for: the account and its
// role, the token with its scopes, the account's 2FA and the panel asked.
func TestWhoami(t *testing.T) {
	me := map[string]any{"user_id": 5, "login": "alex", "role": "user", "via": "token", "scopes": []any{"billing", "monitoring"}, "token_id": 12, "token_name": "billing-sync"}
	newFakeAPI(t, map[string]fakeResp{
		"GET /auth/me":   {body: me},
		"GET /auth/totp": {body: map[string]any{"enabled": true}},
	})
	server := os.Getenv("MP_SERVER")
	out, err := mp(t, "", "whoami")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Account:  alex (user)\n", "Auth:     API token #12 \"billing-sync\"\n", "Scopes:   billing, monitoring\n", "2FA:      on\n", "Panel:    " + server + "\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("whoami: no %q in\n%s", want, out)
		}
	}
	out, err = mp(t, "", "--json", "whoami")
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("whoami --json: %v %q", err, out)
	}
	if got["login"] != "alex" || got["role"] != "user" || got["via"] != "token" || got["token_id"] != float64(12) || got["token_name"] != "billing-sync" ||
		got["totp_enabled"] != true || got["server"] != server || got["socket"] != nil || !reflect.DeepEqual(got["scopes"], []any{"billing", "monitoring"}) {
		t.Errorf("whoami --json: %v", got)
	}

	// Root over the socket has no account, and so no 2FA to ask about.
	f := newFakeAPI(t, map[string]fakeResp{"GET /auth/me": {body: map[string]any{"login": "root", "role": "admin", "via": "peercred"}}})
	out, err = mp(t, "", "whoami")
	if err != nil || !strings.Contains(out, "root (admin) — root on the server, without a panel account") || !strings.Contains(out, "the panel socket, as root") || !strings.Contains(out, "mp user totp-reset") {
		t.Errorf("whoami as root: %v\n%s", err, out)
	}
	if out, err = mp(t, "", "--json", "whoami"); err != nil || strings.Contains(out, "totp_enabled") {
		t.Errorf("whoami --json as root: %v %s", err, out)
	}
	f.none(t, "GET", "/auth/totp")

	// The identity is the answer: a 2FA status that cannot be read is unknown,
	// not a failure.
	newFakeAPI(t, map[string]fakeResp{"GET /auth/me": {body: map[string]any{"user_id": 7, "login": "bob", "role": "admin", "via": "peercred"}}})
	out, err = mp(t, "", "whoami")
	if err != nil || !strings.Contains(out, "Account:  bob (admin)\n") || !strings.Contains(out, "the panel socket, as the account's unix user") || !strings.Contains(out, "2FA:      unknown: ") {
		t.Errorf("whoami without a 2FA status: %v\n%s", err, out)
	}
}

// The plan names what each conflict and warning is about: two sites already
// served here are two different lines.
func TestMigratePlanNamesTargets(t *testing.T) {
	plan := map[string]any{
		"bundle": map[string]any{"hostname": "old.example.com", "panel": "0.8.19", "family": "debian", "user": map[string]any{"login": "alex"}, "sizes": map[string]any{}},
		"login":  "alex",
		"conflicts": []any{
			map[string]any{"kind": "site", "target": "shop.example.com", "text": "the site is already served by this panel (owner bob)", "fix": "delete it here or exclude it from the migration"},
			map[string]any{"kind": "site", "target": "blog.example.com", "text": "the site is already served by this panel (owner bob)", "fix": "delete it here or exclude it from the migration"},
			map[string]any{"kind": "site", "text": "sites are coming but nginx is not installed here", "fix": "mp stack install nginx"},
		},
		"warnings": []any{map[string]any{"kind": "disk", "target": "/", "text": "less than half of the free space will be left after the migration"}},
	}
	newFakeAPI(t, map[string]fakeResp{"POST /migrate/plan": {body: plan}})
	out, err := mp(t, "src-token\n", "migrate", "plan", "--source", "https://old.example.com:8443", "--scope", "user:alex", "--token-stdin")
	if exitCode(err) != 3 {
		t.Fatalf("a plan with conflicts: %v", err)
	}
	for _, want := range []string{
		"\n✗ shop.example.com: the site is already served by this panel (owner bob) → delete it here or exclude it from the migration\n",
		"\n✗ blog.example.com: the site is already served by this panel (owner bob) → delete it here or exclude it from the migration\n",
		"\n✗ sites are coming but nginx is not installed here → mp stack install nginx\n",
		"\n! /: less than half of the free space will be left after the migration\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("plan: no %q in\n%s", want, out)
		}
	}
}

// The panel does not send an ssh password to a host key nobody has confirmed.
// A script is told the flag and its value, a person at a terminal is asked,
// and only a yes sends the request again, with the key.
func TestMigrateHostKey(t *testing.T) {
	const key = "SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFQ"
	routes := map[string]fakeResp{}
	for path, ok := range map[string]fakeResp{
		"POST /migrate/plan": {body: map[string]any{"bundle": map[string]any{"panel": "fastpanel", "user": map[string]any{"login": "shop"}, "sizes": map[string]any{}}, "login": "shop", "host_key": key, "ok": true}},
		"POST /migrate/run":  {status: 202, body: map[string]any{"job_id": 7}},
	} {
		routes[path] = fakeResp{by: func(body map[string]any) fakeResp {
			if body["password"] == nil || body["host_key"] == key {
				return ok
			}
			return fakeResp{status: 422, body: map[string]any{"status": 422, "title": "Unprocessable Entity", "detail": "the password was not sent", "errors": []map[string]any{
				{"location": "source.host_key", "message": "fingerprint", "value": key},
				{"location": "source.host_key_kind", "message": "kind", "value": "ECDSA"},
			}}}
		}}
	}
	sent := func(f *fakeAPI) []any {
		f.mu.Lock()
		defer f.mu.Unlock()
		keys := []any{}
		for _, c := range f.calls {
			keys = append(keys, c.body(t)["host_key"])
		}
		return keys
	}
	for _, cmd := range []string{"plan", "run"} {
		args := func(more ...string) []string {
			return append([]string{"--no-wait", "migrate", cmd, "--from", "fastpanel", "--source", "root@old.example.com", "--scope", "user:shop", "--password-stdin"}, more...)
		}

		f := newFakeAPI(t, routes)
		out, stderr, err := mpAt(t, false, "pw\ny\n", args()...)
		if exitCode(err) != 2 || out != "" || len(sent(f)) != 1 || strings.Contains(stderr, "[y/N]") {
			t.Errorf("%s in a script: %v, sent %v\n%s%s", cmd, err, sent(f), out, stderr)
		}
		for _, want := range []string{"root@old.example.com", "--host-key " + key, "ssh-keygen -lf /etc/ssh/ssh_host_ecdsa_key.pub"} {
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s in a script: no %q in %v", cmd, want, err)
			}
		}

		// The flag takes the fingerprint and the whole line ssh-keygen prints.
		for _, value := range []string{key, "256 " + key + " root@old (ECDSA)"} {
			f = newFakeAPI(t, routes)
			out, _, err = mpAt(t, false, "pw\n", args("--host-key", value)...)
			if err != nil || !reflect.DeepEqual(sent(f), []any{key}) {
				t.Errorf("%s --host-key %q: %v, sent %v", cmd, value, err, sent(f))
			}
			if cmd == "plan" && !strings.Contains(out, "mp migrate run … --host-key "+key+"\n") {
				t.Errorf("the plan does not say what holds the run to the same server:\n%s", out)
			}
		}

		f = newFakeAPI(t, routes)
		_, stderr, err = mpAt(t, true, "pw\ny\n", args()...)
		if err != nil || !reflect.DeepEqual(sent(f), []any{nil, key}) {
			t.Errorf("%s at a terminal, yes: %v, sent %v", cmd, err, sent(f))
		}
		if !strings.Contains(stderr, "\n  "+key+"\n") || !strings.Contains(stderr, "\n  ssh-keygen -lf /etc/ssh/ssh_host_ecdsa_key.pub\n") {
			t.Errorf("%s: the question:\n%s", cmd, stderr)
		}
		for _, answer := range []string{"n\n", "\n", ""} {
			f = newFakeAPI(t, routes)
			if _, _, err = mpAt(t, true, "pw\n"+answer, args()...); exitCode(err) != 1 || len(sent(f)) != 1 {
				t.Errorf("%s at a terminal, answer %q: %v, sent %v", cmd, answer, err, sent(f))
			}
		}

		f = newFakeAPI(t, routes)
		for _, value := range []string{"SHA256:short", "MD5:16:27:ac:a5:76:28:2d:36:63:1b:56:4d:eb:df:a6:48", key + "Q"} {
			if _, _, err = mpAt(t, true, "pw\n", args("--host-key", value)...); exitCode(err) != 2 {
				t.Errorf("%s --host-key %q: %v", cmd, value, err)
			}
		}
		if _, _, err = mpAt(t, true, "", "migrate", cmd, "--source", "https://old.example.com:8443", "--token", "t", "--scope", "user:shop", "--host-key", key); exitCode(err) != 2 {
			t.Errorf("%s from MonoPanel with --host-key: %v", cmd, err)
		}
		if len(sent(f)) != 0 {
			t.Errorf("%s: sent with a wrong --host-key: %v", cmd, sent(f))
		}
	}

	// A key instead of a password: nothing is asked, as before.
	pem := filepath.Join(t.TempDir(), "id")
	if err := os.WriteFile(pem, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := newFakeAPI(t, routes)
	if _, err := mp(t, "", "--no-wait", "migrate", "run", "--from", "fastpanel", "--source", "root@old.example.com", "--scope", "user:shop", "--key", pem); err != nil || !reflect.DeepEqual(sent(f), []any{nil}) {
		t.Errorf("run with an ssh key: %v, sent %v", err, sent(f))
	}
}

// Comma lists are trimmed and empty items dropped, as the web forms do.
func TestCommaListsTrimmed(t *testing.T) {
	routes := map[string]fakeResp{
		"POST /tokens":   {status: 201, body: map[string]any{"token": "made-up-token-value", "record": map[string]any{"id": 3}}},
		"POST /webhooks": {status: 201, body: map[string]any{"id": "h1"}},
	}
	f := newFakeAPI(t, routes)
	if _, err := mp(t, "", "token", "create", "--name", "ci", "--scopes", " billing, monitoring ,,backup, "); err != nil {
		t.Fatal(err)
	}
	wantBody(t, f.call(t, "POST", "/tokens"), map[string]any{"name": "ci", "scopes": []any{"billing", "monitoring", "backup"}})
	if _, err := mp(t, "", "webhook", "add", "--url", "https://hooks.example.com/x", "--events", "job.failed, site.apply.done"); err != nil {
		t.Fatal(err)
	}
	wantBody(t, f.call(t, "POST", "/webhooks"), map[string]any{"url": "https://hooks.example.com/x", "events": []any{"job.failed", "site.apply.done"}})
	f = newFakeAPI(t, routes)
	if _, err := mp(t, "", "token", "create", "--scopes", " , "); err != nil {
		t.Fatal(err)
	}
	wantBody(t, f.call(t, "POST", "/tokens"), map[string]any{"name": "cli"})
}

// One stdin carries the repository password and the cloud credentials: the
// password on the first line, KEY=VALUE lines after it, in the order the TUI
// pipes them.
func TestBackupTargetSecretsOnStdin(t *testing.T) {
	routes := map[string]fakeResp{"POST /backups/targets": {status: 201, body: map[string]any{"target": map[string]any{"name": "t1"}}}}
	f := newFakeAPI(t, routes)
	stdin := "repo pass word\nAWS_ACCESS_KEY_ID=k\nAWS_SECRET_ACCESS_KEY=s=x\n\nNOT_READ=1\n"
	if _, err := mp(t, stdin, "--json", "backup", "target", "add", "t1", "--type", "s3", "--repo", "s3:https://s3.example.com/b", "--password-stdin", "--env-stdin", "--env", "AWS_DEFAULT_REGION=eu-central-1"); err != nil {
		t.Fatal(err)
	}
	wantBody(t, f.call(t, "POST", "/backups/targets"), map[string]any{"name": "t1", "type": "s3", "repository": "s3:https://s3.example.com/b", "password": "repo pass word",
		"keep_daily": float64(7), "keep_weekly": float64(4), "keep_monthly": float64(3), "env": map[string]any{"AWS_ACCESS_KEY_ID": "k", "AWS_SECRET_ACCESS_KEY": "s=x", "AWS_DEFAULT_REGION": "eu-central-1"}})

	// Without the password line, or without a variable after it, nothing is sent.
	f = newFakeAPI(t, routes)
	for _, in := range []string{"", "\n", "repo-pass\n", "repo-pass\n\nAWS_ACCESS_KEY_ID=k\n"} {
		if _, err := mp(t, in, "backup", "target", "add", "t1", "--repo", "/srv/backup", "--password-stdin", "--env-stdin"); exitCode(err) != 2 {
			t.Errorf("stdin %q: %v, want exit code 2", in, err)
		}
	}
	f.none(t, "POST", "/backups/targets")
}

// One stdin holds one value (its first line) and one list after it, never two
// of either.
func TestShareStdin(t *testing.T) {
	c := &cobra.Command{Use: "x", RunE: func(*cobra.Command, []string) error { return nil }}
	for _, name := range []string{"password-stdin", "token-stdin", "env-stdin", "cred-stdin"} {
		c.Flags().Bool(name, false, "")
	}
	if err := c.ParseFlags([]string{"--password-stdin", "--env-stdin"}); err != nil {
		t.Fatal(err)
	}
	if err := shareStdin(c, []string{"password-stdin", "token-stdin"}, []string{"env-stdin", "cred-stdin"}); err != nil {
		t.Errorf("a value and a list: %v", err)
	}
	if err := c.ParseFlags([]string{"--token-stdin"}); err != nil {
		t.Fatal(err)
	}
	if err := shareStdin(c, []string{"password-stdin", "token-stdin"}, nil); exitCode(err) != 2 || !strings.Contains(err.Error(), "--password-stdin and --token-stdin") {
		t.Errorf("two values: %v", err)
	}
	if err := c.ParseFlags([]string{"--cred-stdin"}); err != nil {
		t.Fatal(err)
	}
	if err := shareStdin(c, nil, []string{"env-stdin", "cred-stdin"}); exitCode(err) != 2 {
		t.Errorf("two lists: %v", err)
	}
}

// config show and config set say where the panel still runs while a new name
// or address waits for the restart, naming only what differs.
func TestConfigShowsRunningAddress(t *testing.T) {
	pc := map[string]any{"path": "/etc/monopanel/config.yaml", "hostname": "new.example.com", "listen": ":9443", "log_level": "info", "log_format": "text", "jobs_workers": 2,
		"restart_pending": true, "running_hostname": "panel.example.com", "running_listen": ":8443"}
	newFakeAPI(t, map[string]fakeResp{"GET /system/config": {body: pc}, "PUT /system/config": {body: map[string]any{"config": pc}}})
	const both = "pending restart: monopanel-api still runs with web.hostname panel.example.com, web.listen :8443\n"
	for _, args := range [][]string{{"config", "show"}, {"config", "set", "web.listen", ":9443"}} {
		if out, err := mp(t, "", args...); err != nil || !strings.Contains(out, both) {
			t.Errorf("mp %s: %v\n%s", strings.Join(args, " "), err, out)
		}
	}
	for _, c := range []struct {
		hostname, runningHostname, runningListen, want string
	}{
		{"new.example.com", "new.example.com", ":8443", "still runs with web.listen :8443\n"},
		{"", "panel.example.com", ":9443", "still runs with web.hostname panel.example.com\n"},
		{"new.example.com", "", ":9443", "still runs with web.hostname (not set)\n"},
		{"new.example.com", "new.example.com", ":9443", ""}, // the running process has what the file says
		{"new.example.com", "", "", ""},                     // an API from before running_listen
	} {
		pc["hostname"], pc["running_hostname"], pc["running_listen"] = c.hostname, c.runningHostname, c.runningListen
		out, err := mp(t, "", "config", "show")
		if err != nil || (c.want == "") == strings.Contains(out, "still runs") || !strings.Contains(out, c.want) {
			t.Errorf("hostname %q, running %q %q: %v\n%s", c.hostname, c.runningHostname, c.runningListen, err, out)
		}
	}
}

// Flags that ask for opposite things are refused before anything is sent,
// instead of one of them winning silently (both are toggles in a TUI form).
func TestOppositeFlagsRefused(t *testing.T) {
	f := newFakeAPI(t, map[string]fakeResp{"GET /auth/me": {body: account}})
	for _, args := range [][]string{
		{"user", "set", "bob", "--shell", "--sftp-only"},
		{"user", "set", "bob", "--generate", "--password", "pass-word-3"},
		{"user", "add", "bob", "--generate", "--password", "pass-word-4"},
		{"app", "set", "bot", "--enable", "--disable"},
		{"stack", "real-ip", "--cloudflare", "--no-cloudflare"},
		{"stack", "real-ip", "--clear-from", "--from", "203.0.113.5"},
		{"site", "set", "example.com", "--www", "--no-www"},
		{"site", "set", "example.com", "--allow-all", "--allow", "203.0.113.0/24"},
		{"site", "nginx", "example.com", "--set", "custom.conf", "--clear"},
		{"update", "trust", "--clear", "--off"},
		{"update", "settings", "--clear-token", "--token", "made-up-repo-token"},
		{"update", "settings", "--token-stdin", "--clear-token"},
	} {
		if _, err := mp(t, "made-up-repo-token\n", args...); exitCode(err) != 2 || !strings.Contains(err.Error(), "cannot be used together") {
			t.Errorf("mp %s: %v, want exit code 2", strings.Join(args, " "), err)
		}
	}
	// A certificate named and --all: not every certificate.
	if _, err := mp(t, "", "ssl", "renew", "5", "--all"); exitCode(err) != 2 || !strings.Contains(err.Error(), "not both") {
		t.Errorf("mp ssl renew 5 --all: %v, want exit code 2", err)
	}
	f.mu.Lock()
	if len(f.calls) != 0 {
		t.Errorf("requests sent: %v", f.calls)
	}
	f.mu.Unlock()
	// a switch that is off asks for nothing
	f = newFakeAPI(t, map[string]fakeResp{"PATCH /users/bob": {body: map[string]any{"user": map[string]any{"login": "bob"}}}})
	if _, err := mp(t, "", "user", "set", "bob", "--shell=false", "--sftp-only"); err != nil {
		t.Fatalf("--shell=false --sftp-only: %v", err)
	}
	wantBody(t, f.call(t, "PATCH", "/users/bob"), map[string]any{"shell": false})
	// nor does an emptied list, which asks for the same as the switch (a
	// TUI form sends --allow= for a cleared field)
	f = newFakeAPI(t, map[string]fakeResp{
		"PATCH /sites/example.com": {body: map[string]any{"site": map[string]any{"domain": "example.com"}}},
		"GET /stack/nginx/real-ip": {body: map[string]any{"cloudflare": true, "from": []string{"203.0.113.5"}}},
		"PUT /stack/nginx/real-ip": {body: map[string]any{"cloudflare": true}},
	})
	if _, err := mp(t, "", "--no-wait", "site", "set", "example.com", "--allow-all", "--allow="); err != nil {
		t.Fatalf("--allow-all --allow=: %v", err)
	}
	wantBody(t, f.call(t, "PATCH", "/sites/example.com"), map[string]any{"allow_from": []any{}})
	if _, err := mp(t, "", "stack", "real-ip", "--clear-from", "--from="); err != nil {
		t.Fatalf("--clear-from --from=: %v", err)
	}
	wantBody(t, f.call(t, "PUT", "/stack/nginx/real-ip"), map[string]any{"cloudflare": true})
}

// mp app-exec reads an app's env file as systemd reads EnvironmentFile=.
func TestReadEnvFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), ".env")
	body := "# comment\n; another\n\nPLAIN=value with spaces \nSINGLE='a \"b\" $c'\nDOUBLE=\"x \\\"y\\\" \\$z \\\\ w\"\nnoequals\n BAD KEY=1\nEMPTY=\n"
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readEnvFile(p)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"PLAIN=value with spaces", `SINGLE=a "b" $c`, `DOUBLE=x "y" $z \ w`, "EMPTY="}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("got %q\nwant %q", got, want)
	}
	if _, err := readEnvFile(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("a missing env file must fail, as EnvironmentFile= does")
	}
}

// mp service waits for the panel to come back after the actions that take
// it down: a stop or restart of its own units, and a restart of the socket
// of its port, which the API carries out as a restart of itself. A stop of
// the socket leaves the API running.
func TestEndsPanel(t *testing.T) {
	for _, c := range []struct {
		unit, action string
		want         bool
	}{
		{"monopanel-api.service", "restart", true},
		{"monopanel-api", "stop", true},
		{"monopanel-agent.service", "reload-or-restart", true},
		{"monopanel-api.socket", "restart", true},
		{"monopanel-api.socket", "reload-or-restart", true},
		{"monopanel-api.socket", "stop", false},
		{"monopanel-api.socket", "start", false},
		{"monopanel-api.service", "start", false},
		{"nginx.service", "restart", false},
	} {
		if got := endsPanel(c.unit, c.action); got != c.want {
			t.Errorf("endsPanel(%q, %q) = %v, want %v", c.unit, c.action, got, c.want)
		}
	}
}

// The firewall status says what is open only for a table that is loaded:
// on, its policy, ports and the service ports; off, that it is off and what
// filters instead (firewalld); and it names the rules the table leaves out.
func TestFirewallStatusLines(t *testing.T) {
	newFakeAPI(t, map[string]fakeResp{
		"GET /firewall": {body: map[string]any{"enabled": true, "active": true, "panel_port": 8443, "ssh_ports": []any{22}, "rules": []any{}, "trusted": []any{"198.51.100.78"},
			"service_ports": []any{map[string]any{"service": "mail", "port": 25, "proto": "tcp"}, map[string]any{"service": "mail", "port": 587, "proto": "tcp"}, map[string]any{"service": "webmail", "port": 2096, "proto": "tcp"}, map[string]any{"service": "http3", "port": 443, "proto": "udp"}},
			"skipped":       []any{map[string]any{"id": 6, "problem": "port must be 1-65535 (N or N-M with N<=M)"}}}},
	})
	out, err := mp(t, "", "firewall", "status")
	if err != nil || !strings.Contains(out, "firewall: enabled · policy drop · always open: ssh 22, 80, 443, panel 8443") ||
		!strings.Contains(out, "also open for services: mail 25,587 · webmail 2096 · http3 udp/443") ||
		!strings.Contains(out, "rule #6 is left out of the table: port must be 1-65535") || !strings.Contains(out, "mp firewall rm 6") ||
		!strings.Contains(out, "trusted addresses (fail2ban does not ban them): 198.51.100.78") || strings.Contains(out, "never banned") {
		t.Fatalf("enabled: %v\n%s", err, out)
	}
	newFakeAPI(t, map[string]fakeResp{
		"GET /firewall": {body: map[string]any{"enabled": false, "active": false, "panel_port": 8443, "ssh_ports": []any{22}, "rules": []any{}, "trusted": []any{},
			"firewalld": map[string]any{"zone": "public", "services": []any{"cockpit", "dhcpv6-client", "ssh"}, "ports": []any{"8443/tcp", "80/tcp"}}}},
	})
	out, err = mp(t, "", "firewall", "status")
	if err != nil || strings.Contains(out, "policy drop") || strings.Contains(out, "always open") || !strings.Contains(out, "firewall (the panel's nftables table): disabled") ||
		!strings.Contains(out, "filtering is done by firewalld (zone public: services cockpit dhcpv6-client ssh; ports 8443/tcp 80/tcp)") {
		t.Fatalf("disabled: %v\n%s", err, out)
	}
}

// The table is looked at apart from its unit: what is amiss with it is said
// with the command that puts it right, and so is a host nothing filters, a
// port of SSH that cannot be told, a port closed to one family of addresses,
// and what a disable could not do.
func TestFirewallStatusOfTheTable(t *testing.T) {
	status := func(more map[string]any) map[string]fakeResp {
		body := map[string]any{"enabled": true, "active": true, "table": "loaded", "panel_port": 8443, "ssh_ports": []any{22}, "rules": []any{}, "trusted": []any{}}
		for k, v := range more {
			body[k] = v
		}
		return map[string]fakeResp{"GET /firewall": {body: body}, "POST /firewall/disable": {body: body}}
	}
	for _, c := range []struct {
		name string
		more map[string]any
		want []string
		not  string
	}{
		{"as it should be", nil, []string{"firewall: enabled · policy drop"}, "mp firewall apply"},
		{"missing under an active unit", map[string]any{"table": "missing"}, []string{"(table not loaded!)", "the host is not filtered now; mp firewall apply puts it back"}, ""},
		{"an API that knows no states", map[string]any{"table": "", "active": false}, []string{"(table not loaded!)"}, ""},
		{"changed", map[string]any{"table": "changed"}, []string{"changed by hand (nft); mp firewall apply"}, "not loaded"},
		{"outdated", map[string]any{"table": "outdated"}, []string{"earlier rules or ports; mp firewall apply"}, "not loaded"},
		{"nft silent", map[string]any{"table": "unknown"}, []string{"nft did not answer"}, "not loaded"},
		{"off, and no firewalld", map[string]any{"enabled": false, "active": false, "table": "off"}, []string{"the panel knows of nothing that filters this host (mp firewall enable)"}, "always open"},
		{"sshd's port not told", map[string]any{"ssh_ports_error": "sshd -T: exit code 255"}, []string{"(sshd -T: exit code 255): the last known one stays open"}, ""},
		{"never told", map[string]any{"ssh_ports": []any{}, "ssh_ports_error": "sshd -T: exit code 255"}, []string{"the table is not loaded without it"}, ""},
		{"one family", map[string]any{"restricted": []any{map[string]any{"port": 8443, "family": "ipv6", "sources": []any{"2001:db8::5"}}}}, []string{"port 8443 is closed to every IPv6 address except: 2001:db8::5"}, "everyone"},
	} {
		newFakeAPI(t, status(c.more))
		out, err := mp(t, "", "firewall", "status")
		if err != nil {
			t.Fatal(c.name, err)
		}
		for _, want := range c.want {
			if !strings.Contains(out, want) {
				t.Errorf("%s: no %q in\n%s", c.name, want, out)
			}
		}
		if c.not != "" && strings.Contains(out, c.not) {
			t.Errorf("%s: %q in\n%s", c.name, c.not, out)
		}
	}
	newFakeAPI(t, status(map[string]any{"enabled": false, "active": false, "table": "off", "warning": "firewalld did not start"}))
	if out, err := mp(t, "", "firewall", "disable"); err != nil || !strings.Contains(out, "warning: firewalld did not start") {
		t.Fatalf("disable: %v\n%s", err, out)
	}
}

// A secret given on stdin is not printed back; a generated one is, once.
// An id that begins with "-" gets a hint at "--" instead of only "unknown flag".
func TestWebhookSecretAndDashIDs(t *testing.T) {
	newFakeAPI(t, map[string]fakeResp{
		"POST /webhooks": {status: 201, body: map[string]any{"id": "0a1b2c3d", "url": "https://hooks.example.com/x", "events": []any{"job.failed"}}},
	})
	out, err := mp(t, "stdin-only-secret\n", "webhook", "add", "--url", "https://hooks.example.com/x", "--events", "job.failed", "--secret-stdin")
	if err != nil || strings.Contains(out, "stdin-only-secret") || strings.Contains(out, "signing secret") || !strings.Contains(out, "signed with your secret") {
		t.Fatalf("own secret: %v %q", err, out)
	}
	newFakeAPI(t, map[string]fakeResp{
		"POST /webhooks": {status: 201, body: map[string]any{"id": "0a1b2c3d", "url": "https://hooks.example.com/x", "events": []any{"*"}, "secret": "made-by-the-panel"}},
	})
	if out, err = mp(t, "", "webhook", "add", "--url", "https://hooks.example.com/x"); err != nil || !strings.Contains(out, "signing secret (generated, shown once): made-by-the-panel") {
		t.Fatalf("generated secret: %v %q", err, out)
	}
	f := newFakeAPI(t, map[string]fakeResp{"DELETE /webhooks/-Xabcdef": {status: 204}})
	for _, sub := range []string{"rm", "test"} {
		if _, err := mp(t, "", "webhook", sub, "-Xabcdef"); err == nil || !strings.Contains(err.Error(), "mp webhook "+sub+" -- <id>") {
			t.Errorf("webhook %s -Xabcdef: %v", sub, err)
		}
	}
	if _, err := mp(t, "", "webhook", "rm", "--", "-Xabcdef"); err != nil {
		t.Fatalf("rm -- -Xabcdef: %v", err)
	}
	f.call(t, "DELETE", "/webhooks/-Xabcdef")
	// A misspelt flag is no id: no hint at "--" for it.
	for _, args := range [][]string{{"webhook", "rm", "--jsn", "abcd1234"}, {"webhook", "test", "-j", "abcd1234"}, {"webhook", "rm", "abcd1234", "-Xabcdef"}} {
		if _, err := mp(t, "", args...); err == nil || strings.Contains(err.Error(), "-- <id>") {
			t.Errorf("%v: %v", args, err)
		}
	}
	if _, err := mp(t, "", "webhook", "rm", "--abcdef"); err == nil || !strings.Contains(err.Error(), "mp webhook rm -- <id>") {
		t.Errorf("webhook rm --abcdef: %v", err)
	}
}

// The status says which denies with a source an allow with a source, checked
// before them, lets a part of through; allow and deny name it for the rule
// they added.
func TestFirewallExceptedLines(t *testing.T) {
	status := map[string]any{"enabled": true, "active": true, "panel_port": 8443, "ssh_ports": []any{22}, "trusted": []any{},
		"rules": []any{
			map[string]any{"id": 1, "kind": "allow", "proto": "tcp", "port": "54322", "source": "198.51.100.0/24"},
			map[string]any{"id": 7, "kind": "deny", "proto": "any", "port": "", "source": "198.51.0.0/16"},
		},
		"excepted": []any{map[string]any{"id": 7, "allows": []any{1}}}}
	newFakeAPI(t, map[string]fakeResp{"GET /firewall": {body: status}})
	out, err := mp(t, "", "firewall", "status")
	if err != nil || !strings.Contains(out, "deny #7 (198.51.0.0/16 every port) does not hold for all of it: allow #1 (198.51.100.0/24 tcp 54322) is checked before it") {
		t.Fatalf("status: %v\n%s", err, out)
	}
	newFakeAPI(t, map[string]fakeResp{
		"POST /firewall/rules": {status: 201, body: map[string]any{"id": 7, "kind": "deny", "proto": "any", "source": "198.51.0.0/16"}},
		"GET /firewall":        {body: status},
	})
	if out, err = mp(t, "", "firewall", "deny", "--source", "198.51.0.0/16"); err != nil || !strings.Contains(out, "rule #7 added") || !strings.Contains(out, "allow #1 (198.51.100.0/24 tcp 54322)") {
		t.Fatalf("deny: %v\n%s", err, out)
	}
	newFakeAPI(t, map[string]fakeResp{
		"POST /firewall/rules": {status: 201, body: map[string]any{"id": 8, "kind": "allow", "proto": "tcp", "port": "443", "source": "203.0.113.4"}},
		"GET /firewall":        {body: status},
	})
	if out, err = mp(t, "", "firewall", "allow", "--port", "443", "--source", "203.0.113.4"); err != nil || !strings.Contains(out, "rule #8 added") || strings.Contains(out, "deny #7") {
		t.Fatalf("an allow that excepts nothing: %v\n%s", err, out)
	}
}

// 0.9.13 read --ini memory_limit=192M,upload_max_filesize=64M as two pairs
// (a comma list), and so does mp now: a comma that starts another key=value
// splits, one inside a value stays for the API to judge.
func TestIniCommaList(t *testing.T) {
	t.Setenv("MP_LANG", "en")
	f := newFakeAPI(t, map[string]fakeResp{"PATCH /sites/example.com": {status: 202, body: map[string]any{"site": map[string]any{"domain": "example.com"}, "job_id": 0}}})
	if _, err := mp(t, "", "--no-wait", "site", "set", "example.com", "--ini", "memory_limit=192M,upload_max_filesize=64M", "--ini", "precision=14,5,display_errors=Off"); err != nil {
		t.Fatal(err)
	}
	wantBody(t, f.call(t, "PATCH", "/sites/example.com"), map[string]any{"php_ini": map[string]any{"memory_limit": "192M", "upload_max_filesize": "64M", "precision": "14,5", "display_errors": "Off"}})
	if _, err := parseIni([]string{"memory_limit=1G,oops"}); err != nil {
		t.Fatalf("a comma without a key behind it is the value's: %v", err)
	}
	if _, err := parseIni([]string{"oops,memory_limit=1G"}); err == nil {
		t.Fatal("a pair without = is refused")
	}
}

// --ini takes a value with commas whole (a slice flag cut it there), a
// proxy site is created without "PHP ,", lists without a PHP version, and a
// log nothing wrote is not shown as 0 bytes.
func TestSitePHPFlagsAndProxy(t *testing.T) {
	t.Setenv("MP_LANG", "en")
	proxySite := map[string]any{"id": 7, "domain": "px.example.com", "login": "alex", "mode": "proxy", "backend": "http://127.0.0.1:38123", "php_version": "8.4", "status": "active"}
	f := newFakeAPI(t, map[string]fakeResp{
		"PATCH /sites/example.com":        {status: 202, body: map[string]any{"site": map[string]any{"domain": "example.com"}, "job_id": 0}},
		"POST /sites":                     {status: 202, body: map[string]any{"site": proxySite, "job_id": 0}},
		"GET /sites":                      {body: []any{proxySite}},
		"GET /sites/example.com/logs/php": {body: map[string]any{"path": "/var/log/monopanel/sites/alex/example.com.php.error.log", "lines": []string{}, "missing": true}},
	})
	// The API judges the value; the flag carries it whole.
	if _, err := mp(t, "", "--no-wait", "site", "set", "example.com", "--ini", "session.cookie_samesite=Lax", "--ini", "precision=14,5"); err != nil {
		t.Fatal(err)
	}
	wantBody(t, f.call(t, "PATCH", "/sites/example.com"), map[string]any{"php_ini": map[string]any{"session.cookie_samesite": "Lax", "precision": "14,5"}})

	out, err := mp(t, "", "--no-wait", "site", "add", "px.example.com", "--user", "alex", "--mode", "proxy", "--backend", "http://127.0.0.1:38123")
	if err != nil || !strings.Contains(out, "site px.example.com (user alex, proxy → http://127.0.0.1:38123) created") || strings.Contains(out, "PHP") {
		t.Fatalf("add: %v %q", err, out)
	}
	out, err = mp(t, "", "site", "list")
	if err != nil || strings.Contains(out, "8.4") || !strings.Contains(out, "px.example.com  alex  -") {
		t.Fatalf("list: %v %q", err, out)
	}
	out, err = mp(t, "", "site", "logs", "example.com", "--type", "php")
	if err != nil || out != "" {
		t.Fatalf("logs: %v %q", err, out)
	}
	for _, name := range []string{"add", "set"} {
		var cmd *cobra.Command
		for _, c := range siteCmd().Commands() {
			if c.Name() == name {
				cmd = c
			}
		}
		if fl := cmd.Flags().Lookup("ini"); fl == nil || fl.Value.Type() != "stringArray" {
			t.Errorf("site %s --ini: %v", name, fl)
		}
	}
}

// What a mail command says it did names the domain or the address the way the
// panel keeps it, whatever spelling it was given (the API takes any).
func TestMailName(t *testing.T) {
	for in, want := range map[string]string{
		"TMLD.EXAMPLE.NET":      "tmld.example.net",
		" tmld.example.net. ":   "tmld.example.net",
		"Box@TMLD.Example.NET.": "box@tmld.example.net",
		"@example.com":          "@example.com",
	} {
		if got := mailName(in); got != want {
			t.Errorf("mailName(%q) = %q, want %q", in, got, want)
		}
	}
}

// mp mail domain dkim speaks of the previous selector's record only where the
// domain had a key: one added with --no-dkim gets its first (5.2).
func TestMailDKIMSaysWhetherAKeyWasReplaced(t *testing.T) {
	newFakeAPI(t, map[string]fakeResp{
		"GET /mail/domains":                          {body: []map[string]any{{"name": "plain.example.net"}, {"name": "keyed.example.net", "dkim_selector": "mp20261127"}}},
		"POST /mail/domains/plain.example.net/dkim":  {body: map[string]any{"name": "plain.example.net", "dkim_selector": "mp20261128"}},
		"POST /mail/domains/Keyed.example.net./dkim": {body: map[string]any{"name": "keyed.example.net", "dkim_selector": "mp20261128"}},
	})
	previous := T("прежнего селектора", "previous selector")
	out, err := mp(t, "", "mail", "domain", "dkim", "plain.example.net")
	if err != nil || strings.Contains(out, previous) || !strings.Contains(out, "mp20261128._domainkey.plain.example.net") {
		t.Errorf("a first key: %v\n%s", err, out)
	}
	out, err = mp(t, "", "mail", "domain", "dkim", "Keyed.example.net.")
	if err != nil || !strings.Contains(out, previous) || !strings.Contains(out, "mp20261128._domainkey.keyed.example.net") {
		t.Errorf("a rotation: %v\n%s", err, out)
	}
}

// A domain the account has not shown to be its own is refused with the TXT
// record to publish, its name and value each on a line of its own to copy;
// mp mail domain set asks for it the same way. Another refusal stays as the
// API worded it.
func TestMailDomainAsksForTheRecord(t *testing.T) {
	const name, value = "_monopanel.example.net", "monopanel-verify=0123456789abcdef0123456789abcdef"
	refusal := func(status string) fakeResp {
		return fakeResp{status: 422, body: map[string]any{"status": 422, "title": "Unprocessable Entity", "detail": "a TXT record must show that example.net is yours", "errors": []map[string]any{
			{"location": "proof.name", "message": "name of the TXT record", "value": name},
			{"location": "proof.value", "message": "value of the TXT record", "value": value},
			{"location": "proof.status", "message": "why", "value": status},
		}}}
	}
	for status, why := range map[string]string{
		"missing":  T("в публичном DNS её пока нет", "public DNS does not have it yet"),
		"mismatch": T("с другим значением", "with another value"),
		"unknown":  T("не ответил", "did not answer"),
	} {
		newFakeAPI(t, map[string]fakeResp{"POST /mail/domains": refusal(status), "PATCH /mail/domains/Example.net.": refusal(status)})
		for _, args := range [][]string{{"mail", "domain", "add", "Example.net."}, {"mail", "domain", "set", "Example.net.", "--send-only", "false"}} {
			out, err := mp(t, "", args...)
			var ee *exitError
			if !errors.As(err, &ee) || ee.code != 2 || out != "" {
				t.Fatalf("mp %s: %v\n%s", strings.Join(args, " "), err, out)
			}
			var lines []string
			for _, l := range strings.Split(ee.msg, "\n") {
				if strings.HasSuffix(l, " "+name) || strings.HasSuffix(l, " "+value) {
					lines = append(lines, l)
				}
			}
			if len(lines) != 2 || !strings.Contains(ee.msg, why) || !strings.Contains(ee.msg, " example.net ") {
				t.Errorf("mp %s (%s):\n%s", strings.Join(args, " "), status, ee.msg)
			}
		}
	}
	newFakeAPI(t, map[string]fakeResp{"POST /mail/domains": {status: 409, body: map[string]any{"status": 409, "title": "Conflict", "detail": "domain already added"}}})
	if _, err := mp(t, "", "mail", "domain", "add", "example.net"); err == nil || !strings.Contains(err.Error(), "domain already added") {
		t.Errorf("another refusal: %v", err)
	}
}

// mp mail settings without a flag shows the settings and sends no PUT (an
// empty one would render the mail configuration again and answer "settings
// saved"); --listen goes to the settings and to the install, and a value
// the API does not know is refused before anything is sent.
func TestMailSettingsShowAndListen(t *testing.T) {
	status := map[string]any{"installed": true, "hostname": "mail.example.com", "listen": "local", "pop3": false, "dkim": true, "port25": true, "max_size_mb": 50, "send_limit": 300, "rbl": []any{"zen.spamhaus.org"}}
	routes := map[string]fakeResp{
		"GET /mail":          {body: status},
		"PUT /mail/settings": {body: status},
		"POST /mail/install": {status: 202, body: map[string]any{"job_id": 9}},
	}
	f := newFakeAPI(t, routes)
	out, err := mp(t, "", "mail", "settings")
	if err != nil {
		t.Fatal(err)
	}
	f.none(t, http.MethodPut, "/mail/settings")
	f.call(t, http.MethodGet, "/mail")
	for _, want := range []string{"--hostname", "mail.example.com", "--listen", "local", "--pop3", "false", "zen.spamhaus.org", "--send-limit", "300 recipients an hour"} {
		if !strings.Contains(out, want) {
			t.Errorf("mp mail settings without flags does not show %q:\n%s", want, out)
		}
	}
	// --json: the settings as the API has them, still without a PUT.
	f = newFakeAPI(t, routes)
	if out, err := mp(t, "", "--json", "mail", "settings"); err != nil || !strings.Contains(out, `"listen": "local"`) {
		t.Errorf("mp --json mail settings: %v\n%s", err, out)
	}
	f.none(t, http.MethodPut, "/mail/settings")

	f = newFakeAPI(t, routes)
	if out, err := mp(t, "", "mail", "settings", "--listen", "local"); err != nil || !strings.Contains(out, "localhost only") {
		t.Errorf("mp mail settings --listen local: %v\n%s", err, out)
	}
	wantBody(t, f.call(t, http.MethodPut, "/mail/settings"), map[string]any{"listen": "local"})

	// 0 lifts the limit: it is sent, not taken for a flag left out.
	for _, n := range []int{250, 0} {
		f = newFakeAPI(t, routes)
		if _, err := mp(t, "", "mail", "settings", "--send-limit", strconv.Itoa(n)); err != nil {
			t.Errorf("mp mail settings --send-limit %d: %v", n, err)
		}
		wantBody(t, f.call(t, http.MethodPut, "/mail/settings"), map[string]any{"send_limit": float64(n)})
	}

	f = newFakeAPI(t, routes)
	if _, err := mp(t, "", "mail", "install", "--listen", "local", "--no-wait"); err != nil {
		t.Errorf("mp mail install --listen local: %v", err)
	}
	wantBody(t, f.call(t, http.MethodPost, "/mail/install"), map[string]any{"listen": "local"})

	f = newFakeAPI(t, routes)
	for _, args := range [][]string{{"mail", "settings", "--listen", "loopback"}, {"mail", "install", "--listen", "all"}} {
		if _, err := mp(t, "", args...); exitCode(err) != 2 {
			t.Errorf("mp %s: %v, want exit code 2", strings.Join(args, " "), err)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) != 0 {
		t.Errorf("a refused --listen still sent %v", f.calls)
	}
}

// config set --local is the way back to a panel that does not start: a name
// an account has is written all the same, with a warning, and so is one the
// database cannot be asked about.
func TestConfigSetLocalWarnsOfAnAccountsName(t *testing.T) {
	euid := geteuid
	geteuid = func() int { return 0 }
	t.Cleanup(func() { geteuid = euid })
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("data_dir: "+dir+"\nrun_dir: "+dir+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	set := func(name string) string {
		t.Helper()
		_, stderr, err := mpBoth(t, "", "--config", path, "config", "set", "web.hostname", name, "--local")
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(path)
		if err != nil || !strings.Contains(string(b), "hostname: "+name) {
			t.Fatalf("%v\n%s", err, b)
		}
		return stderr
	}
	if got := set("a.example.com"); got != "" {
		t.Errorf("without a database: %q", got)
	}
	db, err := store.Open(t.Context(), filepath.Join(dir, "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	bob := &store.User{Login: "bob"}
	if err := db.CreateUser(t.Context(), bob); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateSite(t.Context(), &store.Site{UserID: bob.ID, Domain: "shop.example.com", PHPVersion: "8.4"}); err != nil {
		t.Fatal(err)
	}
	if got := set("shop.example.com"); !strings.Contains(got, "warning: shop.example.com is a site of the account bob too") {
		t.Errorf("a name bob has: %q", got)
	}
	if got := set("panel.example.com"); got != "" {
		t.Errorf("a name nobody has: %q", got)
	}
	if _, err := db.SQL().ExecContext(t.Context(), `ALTER TABLE sites RENAME TO sites_away`); err != nil {
		t.Fatal(err)
	}
	if got := set("b.example.com"); !strings.Contains(got, "was not checked") {
		t.Errorf("a database that does not answer: %q", got)
	}
}

// monopanel db-unseal, before a version older than 0.9.18: as root only, it
// has the secrets of the database in the clear, says how many, names what the
// key does not open, and is content with a host that was never set up. The
// probe answers any user.
func TestDBUnseal(t *testing.T) {
	ctx := context.Background()
	euid := geteuid
	t.Cleanup(func() { geteuid = euid })
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	key := filepath.Join(dir, "secret.key")
	write := func(p, text string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(path, "data_dir: "+dir+"\nsecret_key_file: "+key+"\n")
	write(key, strings.Repeat("k", 48))
	geteuid = func() int { return 1000 }
	if out, err := mp(t, "", "--config", path, "db-unseal", "--probe"); err != nil || out != "" {
		t.Fatalf("the probe: %q %v", out, err)
	}
	if _, err := mp(t, "", "--config", path, "db-unseal"); exitCode(err) != 4 {
		t.Fatalf("not root: %v", err)
	}
	geteuid = func() int { return 0 }
	if out, err := mp(t, "", "--config", path, "db-unseal"); err != nil || out != "" {
		t.Fatalf("no database: %q %v", out, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "panel.db")); err == nil {
		t.Fatal("a database was made")
	}

	db, err := store.Open(ctx, filepath.Join(dir, "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	box, err := secrets.Open(key)
	if err != nil {
		t.Fatal(err)
	}
	db.UseKey(box)
	u := &store.User{Login: "alex", Role: store.RoleUser, Status: store.UserActive}
	if err := db.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SealSecrets(ctx); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateApp(ctx, &store.App{UserID: u.ID, Name: "bot", Command: "/bin/bot", Env: []string{"KEY=value"}}); err != nil {
		t.Fatal(err)
	}
	env := func() (v string) {
		t.Helper()
		if err := db.SQL().QueryRow(`SELECT env FROM apps`).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	if !strings.HasPrefix(env(), "v1:") {
		t.Fatalf("the test needs a sealed value: %s", env())
	}
	write(key, strings.Repeat("z", 48))
	if _, err := mp(t, "", "--config", path, "db-unseal"); err == nil || !strings.Contains(err.Error(), "app bot") || !strings.HasPrefix(env(), "v1:") {
		t.Fatalf("with another key: %v", err)
	}
	write(key, strings.Repeat("k", 48))
	// The panel runs meanwhile, with the database open.
	out, err := mp(t, "", "--config", path, "db-unseal")
	if err != nil || !strings.Contains(out, "in the clear now (1)") || env() != `["KEY=value"]` {
		t.Fatalf("written back: %q %v, %s", out, err, env())
	}
	db.Close()
}
