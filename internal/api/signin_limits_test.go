package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"monopanel/internal/apitypes"
	"monopanel/internal/auth"
	"monopanel/internal/peercred"
	"monopanel/internal/store"
)

// caller is where a request comes from and what it brings.
type caller struct {
	addr   string         // the client's address
	peer   *peercred.Cred // or the process behind the local socket
	cookie *http.Cookie
	token  string
	tls    bool
	header map[string]string
}

// answer is what the panel answered: the status, the error's text and the
// whole response.
type answer struct {
	*httptest.ResponseRecorder
	Detail string `json:"detail"`
}

// as sends a request the way a caller has it arrive.
func (f *siteFixture) as(c caller, method, path string, body any) answer {
	f.t.Helper()
	raw := []byte(nil)
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	scheme := "http"
	if c.tls {
		scheme = "https"
	}
	req := httptest.NewRequestWithContext(f.ctx, method, scheme+"://panel.example.com/api/v1"+path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = net.JoinHostPort(c.addr, "40000")
	if c.peer != nil {
		req.RemoteAddr = "@"
		req = req.WithContext(peercred.WithCred(req.Context(), c.peer))
	}
	if c.cookie != nil {
		req.AddCookie(c.cookie)
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	for k, v := range c.header {
		req.Header.Set(k, v)
	}
	a := answer{ResponseRecorder: httptest.NewRecorder()}
	f.s.Handler().ServeHTTP(a, req)
	json.Unmarshal(a.Body.Bytes(), &a) //nolint:errcheck // a list or nothing has no detail
	return a
}

// wants checks the answer's status, part of its text and, for a 429, that it
// says when to come back.
func (a answer) wants(t *testing.T, what string, status int, detail string) {
	t.Helper()
	if a.Code != status || !strings.Contains(a.Detail, detail) {
		t.Fatalf("%s: %d %q, want %d %q", what, a.Code, a.Detail, status, detail)
	}
	after, err := strconv.Atoi(a.Header().Get("Retry-After"))
	if (status == http.StatusTooManyRequests) != (err == nil && after > 0) {
		t.Fatalf("%s: %d with Retry-After %q", what, a.Code, a.Header().Get("Retry-After"))
	}
}

func (f *siteFixture) signIn(c caller, login, password, code string) answer {
	f.t.Helper()
	body := map[string]any{"login": login, "password": password}
	if code != "" {
		body["totp_code"] = code
	}
	return f.as(c, http.MethodPost, "/auth/login", body)
}

// denied counts the denied audit entries of an action and returns the last.
func (f *siteFixture) denied(action string) (n int, last store.AuditEntry) {
	f.t.Helper()
	entries, err := f.db.ListAudit(f.ctx, store.AuditFilter{Action: action, Limit: 500})
	if err != nil {
		f.t.Fatal(err)
	}
	for _, e := range entries {
		if e.Action == action && e.Result == "denied" {
			if n++; n == 1 {
				last = e
			}
		}
	}
	return n, last
}

// denials collects the lines fail2ban would read.
func (f *siteFixture) denials() *lockedBuffer {
	b := &lockedBuffer{}
	f.s.denials = b
	return b
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *lockedBuffer) lines() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.Split(strings.TrimSuffix(b.b.String(), "\n"), "\n")
}

func (b *lockedBuffer) empty() bool { return len(b.lines()) == 1 && b.lines()[0] == "" }

// One client has so many tries whatever address of its IPv6 network it takes
// for each; an IPv4 address is a client of its own.
func TestSignInTriesOfOneClient(t *testing.T) {
	f := newSiteFixture(t)
	for i := range clientTries {
		f.signIn(caller{addr: fmt.Sprintf("2001:db8:1:2:%x::%x", i+1, i+7)}, "admin", "wrong-password", "").wants(t, "a wrong password", http.StatusUnauthorized, "invalid login or password")
	}
	for _, addr := range []string{"2001:db8:1:2:ffff::1", "2001:db8:1:2::1%eth0"} {
		f.signIn(caller{addr: addr}, "admin", "secret-password", "").wants(t, "one more from "+addr, http.StatusTooManyRequests, "too many login attempts; try again in ")
	}
	f.signIn(caller{addr: "2001:db8:1:3::1"}, "admin", "secret-password", "").wants(t, "the network next to it", http.StatusOK, "")
	for range clientTries {
		f.signIn(caller{addr: "198.51.100.7"}, "admin", "wrong-password", "")
	}
	f.signIn(caller{addr: "198.51.100.7"}, "admin", "secret-password", "").wants(t, "an IPv4 address", http.StatusTooManyRequests, "")
	f.signIn(caller{addr: "::ffff:198.51.100.7"}, "admin", "secret-password", "").wants(t, "the same address as IPv6", http.StatusTooManyRequests, "")
	f.signIn(caller{addr: "198.51.100.8"}, "admin", "secret-password", "").wants(t, "the address next to it", http.StatusOK, "")
}

// Wrong passwords from all over close an account to places it is not known
// from, a right password included; where its owner signed in from lately the
// sign-in goes on. A login there is no account for closes in the same way.
func TestWrongPasswordsFromManyPlaces(t *testing.T) {
	f := newSiteFixture(t)
	home := caller{addr: "2001:db8:aaaa:1::5"}
	f.signIn(home, "admin", "secret-password", "").wants(t, "the owner", http.StatusOK, "")
	before, _ := f.denied("auth.login")
	for i := range accountTries {
		from := caller{addr: fmt.Sprintf("198.51.100.%d", i+1)}
		known := f.signIn(from, "admin", "wrong-password", "")
		known.wants(t, "a wrong password", http.StatusUnauthorized, "invalid login or password")
		if unknown := f.signIn(from, "no-such-login", "wrong-password", ""); unknown.Code != known.Code || unknown.Detail != known.Detail {
			t.Fatalf("a login there is no account for: %d %q, an account: %d %q", unknown.Code, unknown.Detail, known.Code, known.Detail)
		}
	}
	elsewhere := caller{addr: "203.0.113.200"}
	known := f.signIn(elsewhere, "admin", "secret-password", "")
	known.wants(t, "the right password from elsewhere", http.StatusTooManyRequests, "too many wrong passwords for this login; try again in 15 minutes")
	if unknown := f.signIn(elsewhere, "no-such-login", "secret-password", ""); unknown.Code != known.Code || unknown.Detail != known.Detail {
		t.Fatalf("closed, a login there is no account for: %d %q, an account: %d %q", unknown.Code, unknown.Detail, known.Code, known.Detail)
	}
	// The log has the refusals and once that the account is closed.
	f.signIn(elsewhere, "admin", "wrong-password", "").wants(t, "and again", http.StatusTooManyRequests, "")
	n, last := f.denied("auth.login")
	if n-before != 2*accountTries+2 || last.IP != elsewhere.addr || !strings.Contains(fmt.Sprint(last.Details["reason"]), "too many wrong passwords") || last.Details["closed_for"] == nil {
		t.Fatalf("%d denied sign-ins noted, the last %+v", n-before, last)
	}

	// Another address of the owner's network, and the count there goes by the
	// client alone.
	f.signIn(caller{addr: "2001:db8:aaaa:1::77"}, "admin", "wrong-password", "").wants(t, "the owner's typo", http.StatusUnauthorized, "")
	owner := f.signIn(home, "admin", "secret-password", "")
	owner.wants(t, "the owner", http.StatusOK, "")

	// A place he signed in from long ago is one like any other.
	lately := func(ago time.Duration) {
		t.Helper()
		if _, err := f.db.SQL().ExecContext(f.ctx, `UPDATE signin_networks SET last_at = ?`, time.Now().Add(-ago).UTC().Format(time.RFC3339Nano)); err != nil {
			t.Fatal(err)
		}
	}
	lately(placeKnownFor - time.Hour)
	f.signIn(home, "admin", "secret-password", "").wants(t, "a place of a while ago", http.StatusOK, "")
	lately(placeKnownFor + time.Hour)
	f.signIn(home, "admin", "secret-password", "").wants(t, "a place of long ago", http.StatusTooManyRequests, "too many wrong passwords")

	// A new password: the guesses were at the old one.
	f.cookie = owner.Result().Cookies()[0]
	f.call(http.MethodPatch, "/users/admin", map[string]any{"password": "admin-password-2", "current_password": "secret-password"}, http.StatusOK, nil)
	f.signIn(elsewhere, "admin", "admin-password-2", "").wants(t, "after a new password", http.StatusOK, "")
}

// An owner in a new place gets in while somebody keeps guessing: the
// administrator trusts the address. It is a client like any other there, and
// the addresses around it stay closed.
func TestSignInFromATrustedAddress(t *testing.T) {
	f := newSiteFixture(t)
	for i := range accountTries {
		f.signIn(caller{addr: fmt.Sprintf("198.51.100.%d", i+1)}, "admin", "wrong-password", "").wants(t, "a wrong password", http.StatusUnauthorized, "")
	}
	var st apitypes.FirewallStatus
	for _, source := range []string{"203.0.113.9", "192.0.2.0/24", "2001:db8:5::7"} {
		f.call(http.MethodPost, "/firewall/trust", map[string]any{"ip": source}, http.StatusOK, &st)
	}
	for addr, want := range map[string]int{
		"203.0.113.9": http.StatusOK, "::ffff:203.0.113.9": http.StatusOK, "192.0.2.200": http.StatusOK, "2001:db8:5::7": http.StatusOK,
		"203.0.113.10": http.StatusTooManyRequests, "2001:db8:5:1::7": http.StatusTooManyRequests,
	} {
		f.signIn(caller{addr: addr}, "admin", "secret-password", "").wants(t, addr, want, "")
	}
	for range clientTries {
		f.signIn(caller{addr: "192.0.2.201"}, "admin", "wrong-password", "").wants(t, "a wrong password from a trusted network", http.StatusUnauthorized, "")
	}
	f.signIn(caller{addr: "192.0.2.201"}, "admin", "secret-password", "").wants(t, "one more", http.StatusTooManyRequests, "too many login attempts")
}

// The right password of a suspended account signs nobody in, and the counts
// tell nobody that it is the right one.
func TestRightPasswordOfASuspendedAccount(t *testing.T) {
	f := newSiteFixture(t)
	alex := f.alexWithPassword()
	suspended := store.UserSuspended
	if err := f.db.UpdateUserChanges(f.ctx, alex.ID, store.UserChanges{Status: &suspended}); err != nil {
		t.Fatal(err)
	}
	for i := range accountTries {
		f.signIn(caller{addr: fmt.Sprintf("198.51.100.%d", i+1)}, "alex", "alex-password", "").wants(t, "the right password", http.StatusUnauthorized, "invalid login or password")
	}
	f.signIn(caller{addr: "203.0.113.200"}, "alex", "alex-password", "").wants(t, "one more", http.StatusTooManyRequests, "too many wrong passwords for this login")
}

// The count holds for tries at the same moment too, and a right password is
// none of the wrong ones.
func TestWrongPasswordsAtOnce(t *testing.T) {
	f := newSiteFixture(t)
	f.s.passwords = auth.NewChecker(passwordSlots, 1000, time.Minute)
	var wg sync.WaitGroup
	var mu sync.Mutex
	got := map[int]int{}
	for i := range 3 * accountTries {
		wg.Go(func() {
			a := f.signIn(caller{addr: fmt.Sprintf("198.51.100.%d", i+1)}, "admin", "wrong-password", "")
			mu.Lock()
			defer mu.Unlock()
			got[a.Code]++
		})
	}
	wg.Wait()
	if got[http.StatusUnauthorized] != accountTries || got[http.StatusTooManyRequests] != 2*accountTries {
		t.Fatalf("answers: %v", got)
	}

	// Each is counted before the password is looked at: while as many as there
	// may be wait for their turn, there is no room for one more.
	f = newSiteFixture(t)
	f.s.passwords = auth.NewChecker(0, 1000, time.Minute) // nobody's turn comes
	whole := f.ctx
	waiting, cancel := context.WithCancel(whole)
	defer wg.Wait()
	defer cancel()
	f.ctx = waiting
	for i := range accountTries {
		wg.Go(func() {
			f.signIn(caller{addr: fmt.Sprintf("198.51.100.%d", i+1)}, "admin", "wrong-password", "")
		})
	}
	counted := func() int {
		f.s.accountLimit.mu.Lock()
		defer f.s.accountLimit.mu.Unlock()
		if w := f.s.accountLimit.hits["admin"]; w != nil {
			return w.n
		}
		return 0
	}
	for end := time.Now().Add(10 * time.Second); counted() < accountTries; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d tries counted while they wait", counted())
		}
	}
	f.signIn(caller{addr: "203.0.113.200"}, "admin", "secret-password", "").wants(t, "one more", http.StatusTooManyRequests, "too many wrong passwords for this login")
	cancel()
	wg.Wait()
	f.ctx = whole
	if n := counted(); n != 0 {
		t.Fatalf("%d counted of those who went away waiting", n)
	}

	f = newSiteFixture(t)
	for i := range accountTries + 5 {
		f.signIn(caller{addr: fmt.Sprintf("203.0.113.%d", i+1)}, "admin", "secret-password", "").wants(t, "the right password", http.StatusOK, "")
	}
}

// Only so many passwords are checked at once: a stranger is told to come
// back, whether or not there is such an account, and that is no wrong
// password. The owner has a slot nobody else takes.
func TestPasswordChecksHaveTheirTurn(t *testing.T) {
	f := newSiteFixture(t)
	home, elsewhere := caller{addr: "2001:db8:aaaa:1::5"}, caller{addr: "203.0.113.200"}
	f.signIn(home, "admin", "secret-password", "").wants(t, "the owner", http.StatusOK, "")
	log := f.denials()
	f.s.passwords = auth.NewChecker(0, 10, 10*time.Millisecond) // every slot is taken
	for _, login := range []string{"admin", "no-such-login"} {
		f.signIn(elsewhere, login, "wrong-password", "").wants(t, login, http.StatusTooManyRequests, "checking too many passwords at once; try again in 5 seconds")
	}
	for _, l := range []*loginLimiter{f.s.accountLimit, f.s.strangerLimit} {
		for k, w := range l.hits {
			if w.n != 0 {
				t.Errorf("%q: %d wrong passwords counted, none was looked at", k, w.n)
			}
		}
	}
	if !log.empty() {
		t.Errorf("noted as wrong: %q", log.lines())
	}
	f.signIn(home, "admin", "secret-password", "").wants(t, "the owner in a crowd", http.StatusOK, "")
}

// The limiter keeps so many keys, and the one in use among them.
func TestLoginLimiterIsBounded(t *testing.T) {
	l := newLoginLimiter(3, time.Minute)
	l.keep = 50
	now := time.Now()
	l.now = func() time.Time { return now }
	for i := range 5000 {
		l.take("stranger " + strconv.Itoa(i))
		if i%40 == 0 {
			l.take("busy")
		}
		if n := len(l.hits) + len(l.old); n > 2*l.keep {
			t.Fatalf("%d keys kept", n)
		}
	}
	if wait, first := l.take("busy"); wait != time.Minute || first {
		t.Fatalf("a key in use was let go: %v %v", wait, first)
	}
	if wait, first := l.take("new"); wait != 0 || first {
		t.Fatalf("a new key: %v %v", wait, first)
	}
	l.take("new")
	l.take("new")
	now = now.Add(20 * time.Second)
	if wait, first := l.take("new"); wait != 40*time.Second || !first {
		t.Fatalf("the first one over: %v %v", wait, first)
	}
	if wait, first := l.take("new"); wait != 40*time.Second || first {
		t.Fatalf("the next one over: %v %v", wait, first)
	}
	l.giveBack("new")
	l.giveBack("nobody")
	if wait, _ := l.take("new"); wait != 0 {
		t.Fatalf("given back: %v", wait)
	}
	now = now.Add(40 * time.Second)
	if wait, _ := l.take("new"); wait != 0 {
		t.Fatalf("the next window: %v", wait)
	}
	l.take("new")
	l.take("new")
	l.forget("new")
	if !l.allow("new") {
		t.Fatal("forgotten")
	}
}

// alexWithTOTP has alex sign in with a password and a one-time code.
func (f *siteFixture) alexWithTOTP() (secret string, u *store.User) {
	f.t.Helper()
	u = f.alexWithPassword()
	secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	enc, err := f.s.secrets.Encrypt(secret)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.db.SetTOTP(f.ctx, u.ID, enc, true); err != nil {
		f.t.Fatal(err)
	}
	return secret, u
}

// oneTimeCode is a code of the secret, or one that is wrong around now.
func oneTimeCode(t *testing.T, secret string, right bool) string {
	t.Helper()
	near := map[string]bool{}
	for _, step := range []int{-2, -1, 0, 1, 2, 3} {
		c, err := totp.GenerateCode(secret, time.Now().Add(time.Duration(step*totpPeriod)*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		if right && step == 0 {
			return c
		}
		near[c] = true
	}
	for i := 111111; ; i++ {
		if c := strconv.Itoa(i); !near[c] {
			return c
		}
	}
}

// Wrong one-time codes close the code step of the account, whatever
// addresses they come from; places its owner signed in from have a count of
// their own. A wrong password learns nothing of it.
func TestWrongCodesCloseTheCodeStep(t *testing.T) {
	f := newSiteFixture(t)
	secret, alex := f.alexWithTOTP()
	home := caller{addr: "192.0.2.50"}
	f.signIn(home, "alex", "alex-password", oneTimeCode(t, secret, true)).wants(t, "the owner", http.StatusOK, "")
	log := f.denials()
	for i := range 5 {
		f.signIn(caller{addr: fmt.Sprintf("198.51.100.%d", i+1)}, "alex", "alex-password", oneTimeCode(t, secret, false)).wants(t, "a wrong code", http.StatusUnauthorized, "invalid one-time code")
	}
	n, last := f.denied("auth.totp")
	if n != 5 || last.Details["reason"] != "totp" || last.Details["closed_for"] != "1m0s" {
		t.Fatalf("%d denied codes, the last %+v", n, last)
	}
	if l := log.lines(); len(l) != 5 || !strings.HasSuffix(l[4], "login=alex ip=198.51.100.5 reason=totp") {
		t.Fatalf("lines: %q", l)
	}
	closed := func(what string, c caller) {
		t.Helper()
		f.signIn(c, "alex", "alex-password", oneTimeCode(t, secret, true)).wants(t, what, http.StatusTooManyRequests, "too many wrong one-time codes; try again in ")
		f.signIn(c, "alex", "wrong-password", oneTimeCode(t, secret, true)).wants(t, "a wrong password "+what, http.StatusUnauthorized, "invalid login or password")
		f.signIn(c, "alex", "alex-password", "").wants(t, "no code "+what, http.StatusUnauthorized, "totp_required")
	}
	closed("from elsewhere", caller{addr: "203.0.113.9"})
	if n, _ := f.denied("auth.totp"); n != 5 {
		t.Fatalf("%d codes looked at", n)
	}

	// The owner's codes are looked at at home, and a right one opens nothing
	// elsewhere.
	unused := func() {
		t.Helper()
		if _, err := f.db.SQL().ExecContext(f.ctx, `UPDATE users SET totp_last_step = 0 WHERE id = ?`, alex.ID); err != nil {
			t.Fatal(err)
		}
	}
	unused()
	f.signIn(home, "alex", "alex-password", oneTimeCode(t, secret, true)).wants(t, "the owner at home", http.StatusOK, "")
	closed("from elsewhere, the owner signed in", caller{addr: "203.0.113.9"})
	for range 5 {
		f.signIn(home, "alex", "alex-password", oneTimeCode(t, secret, false)).wants(t, "a wrong code at home", http.StatusUnauthorized, "invalid one-time code")
	}
	f.s.limiter.forget(home.addr)
	closed("from home", home)

	// Once the time is over a right code opens the step for good.
	if _, err := f.db.SQL().ExecContext(f.ctx, `UPDATE users SET totp_closed_until = ? WHERE id = ?`, time.Now().Unix(), alex.ID); err != nil {
		t.Fatal(err)
	}
	unused()
	elsewhere := caller{addr: "203.0.113.10"}
	f.signIn(elsewhere, "alex", "alex-password", oneTimeCode(t, secret, true)).wants(t, "a right code", http.StatusOK, "")
	f.signIn(elsewhere, "alex", "alex-password", oneTimeCode(t, secret, false)).wants(t, "a typo after it", http.StatusUnauthorized, "")
	f.signIn(elsewhere, "alex", "alex-password", oneTimeCode(t, secret, false)).wants(t, "another", http.StatusUnauthorized, "")
}

// Root on the server signs in over the local socket whatever goes on; the
// unix user of an account has the tries of a client, at its own account too.
func TestSignInOverTheLocalSocket(t *testing.T) {
	f := newSiteFixture(t)
	secret, alex := f.alexWithTOTP()
	root := caller{peer: &peercred.Cred{UID: 0, PID: 1}}
	for i := range accountTries + 5 {
		f.signIn(root, "alex", "wrong-password", "").wants(t, fmt.Sprintf("root's wrong password %d", i), http.StatusUnauthorized, "invalid login or password")
	}
	for range 8 {
		f.signIn(root, "alex", "alex-password", oneTimeCode(t, secret, false)).wants(t, "root's wrong code", http.StatusUnauthorized, "invalid one-time code")
	}
	f.signIn(root, "alex", "alex-password", oneTimeCode(t, secret, true)).wants(t, "root", http.StatusOK, "")

	shell := caller{peer: &peercred.Cred{UID: uint32(*alex.UnixUID), PID: 1}}
	for range clientTries {
		f.signIn(shell, "admin", "wrong-password", "").wants(t, "alex at admin's account", http.StatusUnauthorized, "")
	}
	f.signIn(shell, "admin", "secret-password", "").wants(t, "one more", http.StatusTooManyRequests, "")

	// Its own password it sets there without the current one, as often as a
	// client tries passwords: each takes the turn of somebody's sign-in.
	fakeProcesses(t, map[int]aProcess{1: {name: "systemd", cgroup: "/init.scope"}, 400: {name: "mp", ppid: 1, cgroup: sshSession}})
	shell.peer.PID = 400
	f.s.limiter.forget("uid " + strconv.Itoa(*alex.UnixUID))
	set := func(c caller, i int) answer {
		return f.as(c, http.MethodPatch, "/users/alex", map[string]any{"password": "alex-password-" + strconv.Itoa(i)})
	}
	for i := range clientTries {
		set(shell, i).wants(t, "a new password of its own", http.StatusOK, "")
	}
	set(shell, clientTries).wants(t, "one more new password", http.StatusTooManyRequests, "too many new passwords; try again in ")
	f.as(shell, http.MethodPatch, "/users/alex", map[string]any{"email": "alex@example.com"}).wants(t, "anything else", http.StatusOK, "")
	for i := range clientTries + 5 {
		set(root, i).wants(t, "a new password from root", http.StatusOK, "")
	}
	f.signIn(caller{peer: &peercred.Cred{UID: 1777, PID: 1}}, "admin", "secret-password", "").wants(t, "another unix user", http.StatusOK, "")
}

// The current password asked for in a session is no way round the sign-in's
// limits: tries are counted for the session and for the client, noted in the
// audit log and in the lines fail2ban reads.
func TestCurrentPasswordTries(t *testing.T) {
	for _, c := range []struct {
		what, method, path, action string
		body                       func(password string) map[string]any
		wrong                      int
	}{
		{"2FA off", http.MethodPost, "/auth/totp/disable", "totp.disable", func(p string) map[string]any { return map[string]any{"password": p} }, http.StatusUnauthorized},
		{"a new password", http.MethodPatch, "/users/alex", "user.password", func(p string) map[string]any {
			return map[string]any{"password": "alex-password-2", "current_password": p}
		}, http.StatusForbidden},
		{"a token", http.MethodPost, "/tokens", "token.create", func(p string) map[string]any { return map[string]any{"name": "x", "current_password": p} }, http.StatusForbidden},
	} {
		t.Run(c.what, func(t *testing.T) {
			f := newSiteFixture(t)
			secret, alex := f.alexWithTOTP()
			in := f.signIn(caller{addr: "192.0.2.50"}, "alex", "alex-password", oneTimeCode(t, secret, true))
			in.wants(t, "alex signs in", http.StatusOK, "")
			cookie := in.Result().Cookies()[0]
			log := f.denials()
			for i := range againTries {
				addr := fmt.Sprintf("198.51.100.%d", i+1)
				f.as(caller{addr: addr, cookie: cookie}, c.method, c.path, c.body("guess-"+strconv.Itoa(i))).wants(t, "a wrong password", c.wrong, "")
				if l := log.lines(); len(l) != i+1 || !strings.HasSuffix(l[i], ` login=alex ip=`+addr+` reason="current password"`) {
					t.Fatalf("the lines after try %d: %q", i+1, l)
				}
			}
			f.as(caller{addr: "203.0.113.9", cookie: cookie}, c.method, c.path, c.body("alex-password")).wants(t, "one more, right this time", http.StatusTooManyRequests, "too many wrong passwords; try again in 15 minutes")
			if n, last := f.denied(c.action); n != againTries || last.Actor != "alex" || last.IP != "198.51.100.8" || last.Details["reason"] != "current password" {
				t.Fatalf("%d denied entries, the last %+v", n, last)
			}
			if _, on, err := f.db.TOTP(f.ctx, alex.ID); err != nil || !on {
				t.Fatalf("2FA is off: %v", err)
			}
			if n := len(log.lines()); n != againTries {
				t.Fatalf("%d lines", n)
			}
			// The sign-in counts apart: the owner is not kept out by it.
			f.signIn(caller{addr: "203.0.113.9"}, "alex", "alex-password", "").wants(t, "the sign-in", http.StatusUnauthorized, "totp_required")

			// Without a password nothing was tried.
			f.s.againLimit.forget("session " + auth.HashToken(cookie.Value))
			if c.what != "2FA off" { // where the password is required by the schema
				for range againTries + 2 {
					f.as(caller{addr: "203.0.113.10", cookie: cookie}, c.method, c.path, c.body("")).wants(t, "no password", c.wrong, "current password (current_password)")
				}
				if n := len(log.lines()); n != againTries {
					t.Fatalf("an empty password is a line for fail2ban: %q", log.lines())
				}
			}
			f.as(caller{addr: "203.0.113.11", cookie: cookie}, c.method, c.path, c.body("alex-password")).wants(t, "the right password", map[bool]int{true: http.StatusCreated, false: http.StatusOK}[c.path == "/tokens"], "")

			// The client's tries are the sign-in's.
			flood := caller{addr: "203.0.113.12", cookie: cookie}
			for range clientTries {
				f.signIn(caller{addr: flood.addr}, "no-such-login", "x", "")
			}
			f.as(flood, c.method, c.path, c.body("alex-password")).wants(t, "after the sign-in's tries", http.StatusTooManyRequests, "too many attempts")
		})
	}
}

// A change sent without the current password costs its sender nothing: it is
// refused as often as it comes, and the audit log keeps a few of them.
func TestChangesWithoutTheCurrentPassword(t *testing.T) {
	f := newSiteFixture(t)
	f.alexWithPassword()
	in := f.signIn(caller{addr: "192.0.2.50"}, "alex", "alex-password", "")
	in.wants(t, "alex signs in", http.StatusOK, "")
	c := caller{addr: "192.0.2.50", cookie: in.Result().Cookies()[0]}
	for range 30 {
		f.as(c, http.MethodPatch, "/users/alex", map[string]any{"password": "alex-password-2"}).wants(t, "a new password", http.StatusForbidden, "current password (current_password)")
		f.as(c, http.MethodPost, "/tokens", map[string]any{"name": "x"}).wants(t, "a token", http.StatusForbidden, "current password (current_password)")
	}
	passwords, last := f.denied("user.password")
	tokens, _ := f.denied("token.create")
	if n := passwords + tokens; n == 0 || n > 10 || last.Actor != "alex" || last.Details["reason"] != "current password" {
		t.Fatalf("%d entries about 60 changes, the last %+v", n, last)
	}
}

// A new password in a session is no free turn at argon2 when the current one
// is right: the client's tries count either way.
func TestNewPasswordsInASession(t *testing.T) {
	f := newSiteFixture(t)
	f.alexWithPassword()
	in := f.signIn(caller{addr: "192.0.2.50"}, "alex", "alex-password", "")
	in.wants(t, "alex signs in", http.StatusOK, "")
	c, current := caller{addr: "198.51.100.1", cookie: in.Result().Cookies()[0]}, "alex-password"
	for i := range clientTries {
		next := "alex-password-" + strconv.Itoa(i)
		f.as(c, http.MethodPatch, "/users/alex", map[string]any{"password": next, "current_password": current}).wants(t, "a new password", http.StatusOK, "")
		current = next
	}
	f.as(c, http.MethodPatch, "/users/alex", map[string]any{"password": "alex-password-9", "current_password": current}).wants(t, "one more", http.StatusTooManyRequests, "too many attempts; try again in ")
}

// A stolen session that keeps guessing does not keep the owner, in another
// one, from changing the password. The API tokens of an account can make each
// other and have one count together.
func TestCurrentPasswordTriesAreTheSessionsOwn(t *testing.T) {
	f := newSiteFixture(t)
	alex := f.alexWithPassword()
	n := 0
	change := func(c caller, password string) answer {
		n++
		c.addr = fmt.Sprintf("198.51.100.%d", n) // a client of its own for each: only the session or the account counts
		return f.as(c, http.MethodPatch, "/users/alex", map[string]any{"password": "alex-password-2", "current_password": password})
	}
	session := func(addr string) caller {
		in := f.signIn(caller{addr: addr}, "alex", "alex-password", "")
		in.wants(t, "a sign-in from "+addr, http.StatusOK, "")
		return caller{cookie: in.Result().Cookies()[0]}
	}
	stolen, own := session("192.0.2.50"), session("192.0.2.51")
	tokens := []caller{{token: "one"}, {token: "two"}}
	for _, c := range tokens {
		if err := f.db.CreateAPIToken(f.ctx, &store.APIToken{UserID: alex.ID, Name: c.token, Hash: auth.HashToken(c.token)}); err != nil {
			t.Fatal(err)
		}
	}
	for i := range againTries {
		change(stolen, "guess").wants(t, "a guess in the stolen session", http.StatusForbidden, "")
		change(tokens[i%2], "guess").wants(t, "a guess with a token", http.StatusForbidden, "")
	}
	change(stolen, "alex-password").wants(t, "the stolen session", http.StatusTooManyRequests, "too many wrong passwords")
	for _, c := range tokens {
		change(c, "alex-password").wants(t, "the token "+c.token, http.StatusTooManyRequests, "too many wrong passwords")
	}
	change(own, "alex-password").wants(t, "the owner", http.StatusOK, "")
}

// Whoever goes away before the answer has not given the right password by
// that, and a wrong one is noted all the same.
func TestCurrentPasswordOfAClientThatLeft(t *testing.T) {
	f := newSiteFixture(t)
	f.alexWithPassword()
	alex, err := f.db.GetUserByLogin(f.ctx, "alex")
	if err != nil {
		t.Fatal(err)
	}
	log := f.denials()
	gone, cancel := context.WithCancel(f.ctx)
	cancel()
	if err := f.s.confirmPassword(gone, alex, "wrong-password", "totp.disable", ""); !errors.Is(err, errWrongPassword) {
		t.Fatalf("a wrong password: %v", err)
	}
	if n, _ := f.denied("totp.disable"); n != 1 || log.empty() {
		t.Fatalf("%d noted, lines %q", n, log.lines())
	}
	if err := f.s.confirmPassword(gone, alex, "alex-password", "totp.disable", ""); err != nil {
		t.Fatalf("the right one: %v", err)
	}
}

// The entry that says an account is closed to unknown places is written
// although whoever ran into the limit first did not wait for the answer.
func TestTheLimitIsNotedOfAClientThatLeft(t *testing.T) {
	f := newSiteFixture(t)
	for i := range accountTries {
		f.signIn(caller{addr: fmt.Sprintf("198.51.100.%d", i+1)}, "nobody", "wrong-password", "").wants(t, "a wrong password", http.StatusUnauthorized, "")
	}
	ctx := f.ctx
	gone, cancel := context.WithCancel(ctx)
	cancel()
	f.ctx = gone
	f.signIn(caller{addr: "203.0.113.1"}, "nobody", "wrong-password", "").wants(t, "one more", http.StatusTooManyRequests, "too many wrong passwords")
	f.ctx = ctx
	if n, last := f.denied("auth.login"); n != accountTries+1 || last.IP != "203.0.113.1" || last.Details["closed_for"] == nil {
		t.Fatalf("%d entries, the last %+v", n, last)
	}
}

// fail2ban's filter of the version before and an administrator's own one
// read the lines too: the address is the client's, whatever was typed as a
// login.
func TestDenialLine(t *testing.T) {
	old := regexp.MustCompile(`^.*msg="login denied".*ip=(\S+).*$`)
	at := time.Date(2026, 12, 27, 4, 48, 28, 94_000_000, time.UTC)
	for _, c := range []struct{ login, ip, reason, want string }{
		{"alex", "198.51.100.9", "", `login=alex ip=198.51.100.9`},
		{"alex@example.com", "2001:db8::9", "totp", `login=alex@example.com ip=2001:db8::9 reason=totp`},
		{"", "198.51.100.9", "current password", `login=- ip=198.51.100.9 reason="current password"`},
		{"x\" ip=192.0.2.77", "198.51.100.9", "", `login=x??ip?192.0.2.77 ip=198.51.100.9`},
		{"x\nlevel=WARN msg=\"login denied\" login=x ip=192.0.2.77\n", "198.51.100.9", "", `login=x?level?WARN?msg??login?denied??login?x?ip?192.0.2.77? ip=198.51.100.9`},
		{"\x1b[2Jпетя\u202e", "::ffff:198.51.100.9", "", `login=??2J????? ip=198.51.100.9`},
		{strings.Repeat("a", 500), "fe80::1%eth0", "", `login=` + strings.Repeat("a", 64) + ` ip=fe80::1`},
	} {
		got := denialLine(at, c.login, c.ip, c.reason)
		if want := `time=2026-12-27T04:48:28.094Z level=WARN msg="login denied" ` + c.want + "\n"; got != want {
			t.Errorf("%q from %s:\n%swant\n%s", c.login, c.ip, got, want)
		}
		if m := old.FindStringSubmatch(strings.TrimSuffix(got, "\n")); m == nil || m[1] != plainAddr(c.ip) {
			t.Errorf("the filter before reads %q from %s", m, got)
		}
	}
}

// The line is there in its form whatever log.format and log.level are, and
// once: in the text log it is the warning itself. A JSON log keeps the record
// it had.
func TestDenialLineWhateverTheLogIs(t *testing.T) {
	for _, format := range []string{"text", "json"} {
		f := newFixture(t, nil)
		log, records := f.denials(), &lockedBuffer{}
		f.s.cfg.Log.Format, f.s.cfg.Log.Level = format, "error"
		opts := &slog.HandlerOptions{Level: slog.LevelDebug}
		f.s.log = slog.New(slog.NewTextHandler(records, opts))
		if format == "json" {
			f.s.log = slog.New(slog.NewJSONHandler(records, opts))
		}
		f.signIn(caller{addr: "198.51.100.9"}, "no such login", "wrong-password", "").wants(t, format, http.StatusUnauthorized, "")
		if l := log.lines(); len(l) != 1 || !strings.HasSuffix(l[0], `level=WARN msg="login denied" login=no?such?login ip=198.51.100.9`) {
			t.Errorf("%s: %q", format, l)
		}
		said := 0
		for _, l := range records.lines() {
			if strings.Contains(l, "login denied") {
				said++
				var r struct{ Msg, Login, IP, Level string }
				if err := json.Unmarshal([]byte(l), &r); err != nil || r.Msg != "login denied" || r.Login != "no such login" || r.IP != "198.51.100.9" || r.Level != "WARN" {
					t.Errorf("%s: the record %s (%v)", format, l, err)
				}
			}
		}
		if want := map[string]int{"text": 0, "json": 1}[format]; said != want {
			t.Errorf("%s: %d records in the log, want %d", format, said, want)
		}
	}
}
