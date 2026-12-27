package api

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The console page hides the same flags in the history the browser keeps as
// the panel does in its audit log. The two lists stand in two languages; this
// keeps them one.
func TestConsolePageHidesTheFlagsTheAuditLogHides(t *testing.T) {
	src, err := os.ReadFile("../../web/src/lib/console.ts")
	if err != nil {
		t.Fatal(err)
	}
	list := regexp.MustCompile(`(?m)^const secretFlags = \[(.*)\];$`).FindSubmatch(src)
	if list == nil {
		t.Fatal("web/src/lib/console.ts: no line `const secretFlags = […];`")
	}
	var page []string
	for _, m := range regexp.MustCompile(`'([^']*)'`).FindAllSubmatch(list[1], -1) {
		page = append(page, string(m[1]))
	}
	var log []string
	for flag := range consoleSecretFlags {
		log = append(log, flag)
	}
	slices.Sort(page)
	slices.Sort(log)
	if !slices.Equal(page, log) {
		t.Errorf("the page hides %v,\nthe audit log %v", page, log)
	}
}

// An address on the command line keeps no password or token in the audit log,
// whichever way the flag is written.
func TestConsoleAuditLineHidesSecretsInAddresses(t *testing.T) {
	for args, want := range map[string]string{
		"backup target add r --repo rest:https://bob:s3cr3t@host/r":     "backup target add r --repo rest:https://bob:***@host/r",
		"backup target add r --repo=rest:https://bob:s3cr3t@host/r":     "backup target add r --repo=rest:https://bob:***@host/r",
		"webhook add --url=https://s3cr3t@hooks.example.com/x":          "webhook add --url=https://***@hooks.example.com/x",
		"webhook add --url https://hooks.example.com/x?token=s3cr3t":    "webhook add --url https://hooks.example.com/x?token=***",
		"files get x -- https://bob:s3cr3t@host/":                       "files get x -- https://bob:***@host/",
		"backup target add r --repo sftp:backup@host:/srv/restic":       "backup target add r --repo sftp:backup@host:/srv/restic",
		"site add example.com --proxy http://127.0.0.1:3000 --user bob": "site add example.com --proxy http://127.0.0.1:3000 --user bob",
	} {
		if got := consoleAuditLine(strings.Fields(args)); got != want {
			t.Errorf("%q:\n got %q\nwant %q", args, got, want)
		}
	}
}
