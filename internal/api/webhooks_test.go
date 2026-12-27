package api

import (
	"net/http"
	"regexp"
	"strings"
	"testing"

	"monopanel/internal/apitypes"
)

// The create response carries the signing secret only when the panel made
// it; ids are hex, which the CLI takes as an argument whatever they are;
// event names must be ones a job can raise, trimmed and without blanks.
func TestWebhookCreate(t *testing.T) {
	f := newSiteFixture(t)
	f.login()
	var own apitypes.Webhook
	f.call(http.MethodPost, "/webhooks", map[string]any{"url": "http://127.0.0.1:9/hook", "secret": "given-by-the-caller", "events": []string{" backup.run.failed ", "", "backup.run.failed", "cert.issue.*"}}, http.StatusCreated, &own)
	if own.Secret != "" {
		t.Fatalf("the caller's secret came back: %q", own.Secret)
	}
	if strings.Join(own.Events, ",") != "backup.run.failed,cert.issue.*" {
		t.Fatalf("events = %q", own.Events)
	}
	var made apitypes.Webhook
	f.call(http.MethodPost, "/webhooks", map[string]any{"url": "http://127.0.0.1:9/hook2"}, http.StatusCreated, &made)
	if len(made.Secret) < 24 || strings.Join(made.Events, ",") != "*" {
		t.Fatalf("generated: %+v", made)
	}
	hexID := regexp.MustCompile(`^[0-9a-f]{8}$`)
	if !hexID.MatchString(own.ID) || !hexID.MatchString(made.ID) || own.ID == made.ID {
		t.Fatalf("ids %q %q", own.ID, made.ID)
	}
	// The secret is stored all the same: deliveries are signed with it.
	for _, h := range f.s.loadWebhooks(f.ctx) {
		if o, err := h.open(f.db); err != nil || o.ID == own.ID && o.Secret != "given-by-the-caller" {
			t.Fatalf("stored secret %q %v", o.Secret, err)
		}
	}
	for _, events := range [][]string{{"bogus.event"}, {"backup.failed"}, {"job.*", "site.apply.don"}, {"backup.*x"}} {
		code, detail := fwCall(f, http.MethodPost, "/webhooks", map[string]any{"url": "http://127.0.0.1:9/x", "events": events})
		if code != 422 || !strings.Contains(detail, "matches nothing") || !strings.Contains(detail, "backup.run") {
			t.Errorf("events %q: %d %q", events, code, detail)
		}
	}
	for _, events := range [][]string{{"*"}, {"job.done"}, {"job.*"}, {"site.*"}, {"site.apply.done"}, {"user.provision.*"}, {"panel.update.failed"}} {
		if code, detail := fwCall(f, http.MethodPost, "/webhooks", map[string]any{"url": "http://127.0.0.1:9/x", "events": events}); code != 201 {
			t.Errorf("events %q: %d %q", events, code, detail)
		}
	}
	if n := len(f.s.loadWebhooks(f.ctx)); n != 9 {
		t.Fatalf("%d webhooks stored", n)
	}
}
