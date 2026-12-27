package store

import (
	"context"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestCronFirewallMetrics(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	u := &User{Login: "alex"}
	db.CreateUser(ctx, u)
	c := &CronJob{UserID: u.ID, Schedule: "*/5 * * * *", Command: "php cron.php", Enabled: true}
	if err := db.CreateCronJob(ctx, c); err != nil {
		t.Fatal(err)
	}
	c.Enabled = false
	db.UpdateCronJob(ctx, c)
	list, _ := db.ListCronJobs(ctx, u.ID)
	if len(list) != 1 || list[0].Enabled || list[0].Login != "alex" {
		t.Fatalf("cron: %+v", list)
	}
	db.DeleteCronJob(ctx, c.ID)
	if l, _ := db.ListCronJobs(ctx, 0); len(l) != 0 {
		t.Fatal("cron delete")
	}
	r := &FirewallRule{Kind: "allow", Proto: "tcp", Port: "2222", Enabled: true}
	db.CreateFirewallRule(ctx, r)
	db.CreateFirewallRule(ctx, &FirewallRule{Kind: "deny", Source: "203.0.113.0/24", Enabled: true})
	rules, _ := db.ListFirewallRules(ctx)
	if len(rules) != 2 || rules[0].Kind != "deny" {
		t.Fatalf("rules: %+v", rules)
	}
	now := time.Now().Unix() / 60 * 60
	for i := int64(0); i < 10; i++ {
		db.InsertMetric(ctx, &MetricPoint{TS: now - i*60, CPU: float64(i), Load1: 1, MemUsed: 100, MemTotal: 200, DiskUsed: 1, DiskTotal: 2, NetRx: 10, NetTx: 5})
	}
	pts, _ := db.QueryMetrics(ctx, now-600, 300)
	if len(pts) < 2 || pts[len(pts)-1].NetRx == 0 {
		t.Fatalf("metrics: %+v", pts)
	}
	if n, _ := db.PruneMetrics(ctx, now-300); n == 0 {
		t.Fatal("prune")
	}
}

// A firewall rule's id is never given again: after a delete the next rule
// gets a new one, so an audit entry or a script naming #N names that rule
// only.
func TestFirewallRuleIDsNotReused(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	a := &FirewallRule{Kind: "allow", Proto: "tcp", Port: "2222", Enabled: true}
	b := &FirewallRule{Kind: "deny", Proto: "any", Source: "203.0.113.0/24", Enabled: true}
	for _, r := range []*FirewallRule{a, b} {
		if err := db.CreateFirewallRule(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.DeleteFirewallRule(ctx, b.ID); err != nil {
		t.Fatal(err)
	}
	c := &FirewallRule{Kind: "allow", Proto: "tcp", Port: "8080", Enabled: true}
	if err := db.CreateFirewallRule(ctx, c); err != nil {
		t.Fatal(err)
	}
	if c.ID <= b.ID {
		t.Fatalf("rule id %d given again (deleted %d)", c.ID, b.ID)
	}
}

// openAs0913 opens a database whose firewall_rules is as 0.9.13 left it —
// no AUTOINCREMENT — with the rows and audit entries the statements add, and
// upgrades it.
func openAs0913(t *testing.T, stmts ...string) *DB {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "panel.db")
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	// Back to the schema before 0027.
	for _, stmt := range append(append([]string{
		`DELETE FROM schema_migrations WHERE version >= 27`,
		`DROP TABLE firewall_rules`,
		`DELETE FROM sqlite_sequence WHERE name = 'firewall_rules'`,
		`CREATE TABLE firewall_rules (id INTEGER PRIMARY KEY, kind TEXT NOT NULL, proto TEXT NOT NULL DEFAULT 'tcp', port TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT '', comment TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL)`,
	}, slices.Concat(before0029, before0031, before0032, before0033, before0035)...), stmts...) {
		if _, err := db.SQL().ExecContext(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	db.Close()
	db, err = Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// A database of 0.9.13 — firewall_rules without AUTOINCREMENT — upgrades
// with every rule as it was, ids included; the next rule's id is above
// every rule there is and every id the audit log names, a rule deleted
// before the upgrade too.
func TestMigrationFirewallRuleIDsOnUpgrade(t *testing.T) {
	ctx := context.Background()
	db := openAs0913(t,
		`INSERT INTO firewall_rules(id, kind, proto, port, source, comment, enabled, created_at) VALUES(2, 'allow', 'tcp', '2222', '', 'ssh', 1, '2026-01-01T00:00:00Z')`,
		`INSERT INTO firewall_rules(id, kind, proto, port, source, comment, enabled, created_at) VALUES(4, 'deny', 'tcp', '', '198.51.100.0/24', 'banned by alex', 0, '2026-01-02T00:00:00Z')`,
		// #9 was deleted under 0.9.13, the newest rule then; #7 too.
		`INSERT INTO audit_log(ts, actor, action, target) VALUES('2026-01-03T00:00:00Z', 'alex', 'firewall.rule.delete', '9')`,
		`INSERT INTO audit_log(ts, actor, action, target) VALUES('2026-01-03T00:00:00Z', 'alex', 'firewall.rule.delete', '7')`,
		`INSERT INTO audit_log(ts, actor, action, target, details) VALUES('2026-01-03T00:00:00Z', 'alex', 'firewall.rule', 'tcp dport 8080 accept', 'not json')`,
	)
	rules, err := db.ListFirewallRules(ctx)
	if err != nil || len(rules) != 2 {
		t.Fatalf("rules after the upgrade: %+v %v", rules, err)
	}
	// ListFirewallRules: deny first.
	if d := rules[0]; d.ID != 4 || d.Kind != "deny" || d.Source != "198.51.100.0/24" || d.Enabled || d.Comment != "banned by alex" || time.Time(d.CreatedAt).IsZero() {
		t.Fatalf("deny after the upgrade: %+v", d)
	}
	if a := rules[1]; a.ID != 2 || a.Kind != "allow" || a.Port != "2222" || !a.Enabled || a.Comment != "ssh" {
		t.Fatalf("allow after the upgrade: %+v", a)
	}
	next := &FirewallRule{Kind: "allow", Proto: "tcp", Port: "8080", Enabled: true}
	if err := db.CreateFirewallRule(ctx, next); err != nil {
		t.Fatal(err)
	}
	if next.ID <= 9 {
		t.Fatalf("id %d given again after the upgrade (the audit log names #9)", next.ID)
	}
	if err := db.DeleteFirewallRule(ctx, next.ID); err != nil {
		t.Fatal(err)
	}
	again := &FirewallRule{Kind: "allow", Proto: "tcp", Port: "8081", Enabled: true}
	if err := db.CreateFirewallRule(ctx, again); err != nil {
		t.Fatal(err)
	}
	if again.ID <= next.ID {
		t.Fatalf("id %d given again (deleted %d)", again.ID, next.ID)
	}
}

// A ban that an unban took away under 0.9.13, the newest rule then, is named
// by its address alone in the audit log: the count of the adds and bans
// there still starts the ids above it.
func TestMigrationFirewallRuleIDsAfterUnbanOf0913(t *testing.T) {
	ctx := context.Background()
	db := openAs0913(t,
		`INSERT INTO firewall_rules(id, kind, proto, port, source, comment, enabled, created_at) VALUES(1, 'allow', 'tcp', '2222', '', '', 1, '2026-01-01T00:00:00Z')`,
		`INSERT INTO firewall_rules(id, kind, proto, port, source, comment, enabled, created_at) VALUES(2, 'allow', 'tcp', '8080', '198.51.100.4', '', 1, '2026-01-01T00:00:00Z')`,
		`INSERT INTO audit_log(ts, actor, action, target) VALUES('2026-01-01T00:00:00Z', 'alex', 'firewall.rule', 'tcp dport 2222 accept')`,
		`INSERT INTO audit_log(ts, actor, action, target) VALUES('2026-01-01T00:00:00Z', 'alex', 'firewall.rule', 'ip saddr 198.51.100.4 tcp dport 8080 accept')`,
		// #3, the ban, and its unban.
		`INSERT INTO audit_log(ts, actor, action, target) VALUES('2026-01-02T00:00:00Z', 'alex', 'firewall.ban', '203.0.113.9')`,
		`INSERT INTO audit_log(ts, actor, action, target) VALUES('2026-01-03T00:00:00Z', 'alex', 'firewall.unban', '203.0.113.9')`,
	)
	next := &FirewallRule{Kind: "deny", Proto: "any", Source: "192.0.2.7", Enabled: true}
	if err := db.CreateFirewallRule(ctx, next); err != nil {
		t.Fatal(err)
	}
	if next.ID <= 3 {
		t.Fatalf("id %d given again after the upgrade (the unbanned ban of 0.9.13 was #3)", next.ID)
	}
}
