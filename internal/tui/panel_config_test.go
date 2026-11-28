package tui

import (
	"context"
	"strings"
	"testing"
)

// log.audit_file: none is the file copy switched off, as the CLI and the web
// UI say: the screen said "Audit log file: —", which reads as unknown.
func TestPanelConfigAuditFile(t *testing.T) {
	for file, want := range map[string]string{
		"":                               "Audit log file: off (log.audit_file: none), the log is in the database only",
		"/var/log/monopanel/audit.jsonl": "Audit log file: /var/log/monopanel/audit.jsonl",
	} {
		m, _ := newTestModel(t, "admin", map[string]any{
			"/api/v1/system/config": map[string]any{"path": "/etc/monopanel/config.yaml", "audit_file": file, "log_level": "info", "log_format": "text", "jobs_workers": 2},
		})
		res, err := panelConfigScreen(m).(*hubScreen).fetch(context.Background(), m.cl)
		if err != nil {
			t.Fatal(err)
		}
		if info := strings.Join(res.info, "\n"); !strings.Contains(info, want+"\n") && !strings.HasSuffix(info, want) {
			t.Errorf("audit_file %q:\n%s", file, info)
		}
	}
}
