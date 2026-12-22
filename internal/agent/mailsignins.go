package agent

import (
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// dovecotUsersFile is dovecot's passwd-file, which the API writes with every
// change of the mailboxes: a line "address:password hash:…" for each one
// that may sign in (internal/api/ops_mail.go). A variable only so that the
// tests can write one of their own.
var dovecotUsersFile = "/etc/dovecot/monopanel/users"

// EndedSignIns are the mailboxes, sorted, whose sign-in a new users file
// ends: the ones it no longer has — deleted, disabled, or their domain or
// account went — and those with another password hash. A change of the quota
// is none, and an address new to the file has no session to end. Exported
// for the pretend agent of the tests (agenttest).
func EndedSignIns(old, now string) []string {
	signIns := func(content string) map[string]string {
		m := map[string]string{}
		for _, line := range strings.Split(content, "\n") {
			if line == "" || line[0] == '#' {
				continue
			}
			address, rest, _ := strings.Cut(line, ":")
			m[address], _, _ = strings.Cut(rest, ":")
		}
		return m
	}
	stay := signIns(now)
	var ended []string
	for address, hash := range signIns(old) {
		if h, ok := stay[address]; !ok || h != hash {
			ended = append(ended, address)
		}
	}
	slices.Sort(ended)
	return ended
}

// laterThan are the times of a file written now over one last modified at
// old, when both fall into the same second (nil: they do not, the file keeps
// its own times). dovecot reads its passwd-file again once the modification
// time — in whole seconds — or the size changed, and a new password hash is
// as long as the old one: the second of two changes within a second went
// unseen, and the old password signed in until the next change. The file is
// dated a second later than the one it replaces.
func laterThan(old unix.Timespec, now time.Time) []unix.Timespec {
	if old.Sec < now.Unix() {
		return nil
	}
	t := unix.NsecToTimespec(now.UnixNano())
	return []unix.Timespec{t, {Sec: old.Sec + 1}}
}
