package tui

import (
	"context"
	"strings"
	"testing"
	"time"
)

// The certificates screen shows the expiry as the UTC day, as the CLI, the
// doctor and the Web UI do, and an expired certificate as expired, not
// "(0d)"; the panel's screen calls an imported certificate imported.
func TestCertificateScreens(t *testing.T) {
	past := time.Now().Add(-time.Hour).UTC()
	routes := map[string]any{
		"/api/v1/certificates": []map[string]any{
			{"id": 9, "name": "a.ttl.example.net", "names": []string{"a.ttl.example.net"}, "kind": "custom", "status": "expired", "not_after": past.Format(time.RFC3339)},
		},
		"/api/v1/ssl/panel": map[string]any{"hostname": "vyazma.example.kz", "source": "acme",
			"certificate":   map[string]any{"subject": "vyazma.example.kz", "issuer": "GoGetSSL RSA DV CA", "not_before": "2026-06-18T00:00:00Z", "not_after": "2027-01-02T23:59:59Z"},
			"record":        map[string]any{"id": 1, "name": "vyazma.example.kz", "kind": "custom", "status": "valid"},
			"dns_providers": []string{}},
	}
	m, _ := newTestModel(t, "admin", routes)
	res, err := certsScreen(m).(*listScreen).fetch(context.Background(), m.cl, nil)
	if err != nil || len(res.rows) != 1 {
		t.Fatalf("certificates: %v %+v", err, res)
	}
	if exp := res.rows[0].cells[5]; exp != past.Format("2006-01-02")+" UTC (expired)" || res.rows[0].tones[5] != toneErr {
		t.Errorf("expires %q tone %v", exp, res.rows[0].tones[5])
	}
	pres, err := panelTLSScreen(m).(*hubScreen).fetch(context.Background(), m.cl)
	if err != nil {
		t.Fatal(err)
	}
	info := strings.Join(pres.info, "\n")
	if !strings.Contains(info, "serving: imported") || strings.Contains(info, "Let's Encrypt") || !strings.Contains(info, "Valid: 2026-06-18 UTC — 2027-01-02 UTC") {
		t.Errorf("panel:\n%s", info)
	}
}
