package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"monopanel/internal/store"
)

// A one-time code signs in once (RFC 6238 §5.2): the code that confirmed 2FA
// does not sign in afterwards, a code that signed in is refused the second
// time, and so is an older one once a newer was used; the refusal says why.
func TestTOTPCodeSignsInOnce(t *testing.T) {
	f := newSiteFixture(t)
	f.alexWithPassword()
	f.loginAs("alex", "alex-password")
	var setup struct {
		Secret string `json:"secret"`
	}
	f.call(http.MethodPost, "/auth/totp/setup", map[string]any{"password": "alex-password"}, http.StatusOK, &setup)
	now := time.Now()
	code := func(at time.Time) string {
		t.Helper()
		c, err := totp.GenerateCode(setup.Secret, at)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	first := code(now)
	f.call(http.MethodPost, "/auth/totp/enable", map[string]any{"code": first}, http.StatusOK, nil)

	login := func(c string) (int, string) {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"login": "alex", "password": "alex-password", "totp_code": c})
		res, err := http.Post(f.ts.URL+"/api/v1/auth/login", "application/json", strings.NewReader(string(body)))
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close() //nolint:errcheck // test
		var out struct {
			Detail string `json:"detail"`
		}
		json.NewDecoder(res.Body).Decode(&out) //nolint:errcheck // a 200 has no detail
		return res.StatusCode, out.Detail
	}
	if st, detail := login(first); st != http.StatusUnauthorized || !strings.Contains(detail, "used already") {
		t.Fatalf("sign-in with the code that enabled 2FA: %d %q", st, detail)
	}
	// The next step's code: within the skew window, not used yet.
	next := code(now.Add(totpPeriod * time.Second))
	if next == first {
		t.Skip("two steps with the same code")
	}
	if st, detail := login(next); st != http.StatusOK {
		t.Fatalf("first sign-in with a fresh code: %d %q", st, detail)
	}
	if st, detail := login(next); st != http.StatusUnauthorized || !strings.Contains(detail, "used already") {
		t.Fatalf("the same code again: %d %q", st, detail)
	}
	if st, _ := login("000000"); st != http.StatusUnauthorized {
		t.Fatalf("a wrong code: %d", st)
	}
	entries, _ := f.db.ListAudit(f.ctx, store.AuditFilter{Action: "auth.", Actor: "alex", Limit: 20})
	reused := 0
	for _, e := range entries {
		if e.Action == "auth.totp" && e.Result == "denied" && e.Details["reason"] == "totp reused" {
			reused++
		}
	}
	if reused != 2 {
		t.Fatalf("reused codes in the audit: %d (%+v)", reused, entries)
	}
}

// The step after the current one is the newest a code may be of; a code of
// two steps ago is out of the window.
func TestTOTPStepWindow(t *testing.T) {
	secret := "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	now := time.Unix(1_800_000_015, 0)
	for off, ok := range map[int64]bool{-2: false, -1: true, 0: true, 1: true, 2: false} {
		c, err := totp.GenerateCode(secret, now.Add(time.Duration(off*totpPeriod)*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		step, got := totpStep(c, secret, now)
		if got != ok || (ok && step != now.Unix()/totpPeriod+off) {
			t.Errorf("offset %d: step %d, ok %v", off, step, got)
		}
	}
}
