package api

import (
	"strings"
	"testing"
)

// Mail to a full mailbox is refused in the SMTP session: postfix asks
// dovecot's quota-status before it takes a message. Taken in first, it came
// back as a bounce to its sender, forged or not. A server whose own copy of
// the dovecot template has no such service goes on as before: postfix must
// not ask where nobody answers.
func TestAFullMailboxIsRefusedInTheSession(t *testing.T) {
	const asks = "\n    reject_unlisted_recipient\n    check_policy_service { unix:private/quota-status, default_action=DUNNO, timeout=10s }\n    check_recipient_access "
	for version, template := range map[string]string{"1:2.3.21+dfsg1-3": "mail/dovecot.conf.tmpl", "1:2.4.1+dfsg1-6": "mail/dovecot24.conf.tmpl"} {
		t.Run(version, func(t *testing.T) {
			f := newMailFixtureWith(t, map[string]string{"dovecot-core": version})
			if err := f.s.applyMailConfig(f.ctx, nil, false); err != nil {
				t.Fatal(err)
			}
			main, _ := f.agent.File(postfixDir + "/main.cf")
			dove, _ := f.agent.File(dovecotConf)
			if !strings.Contains(main, asks) || !strings.Contains(dove, "\n  unix_listener /var/spool/postfix/private/quota-status {\n    mode = 0600\n") {
				t.Fatalf("postfix asks: %v\n%s", strings.Contains(main, asks), dove)
			}
			if !strings.Contains(dove, "quota_status_overquota = \"552 5.2.2 Mailbox is full\"\n") {
				t.Error("the answer for a full mailbox is not the documented one")
			}

			old := builtin(t, f.s.render, template)
			from := strings.Index(old, "service quota-status {")
			to := from + strings.Index(old[from:], "\n}\n") + len("\n}\n")
			f.override(template, old[:from]+old[to:])
			if err := f.s.applyMailConfig(f.ctx, nil, false); err != nil {
				t.Fatal(err)
			}
			if main, _ := f.agent.File(postfixDir + "/main.cf"); strings.Contains(main, "quota-status") {
				t.Error("postfix asks a service that the override of dovecot.conf does not have")
			}
		})
	}
}
