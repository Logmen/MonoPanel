package api

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"monopanel/internal/secrets"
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

// So it does with addresses: what the panel hides in one (secrets.ShowURL),
// the page hides before its history goes to the browser. The page's
// replacements are applied here as they stand in its source.
func TestConsolePageHidesTheSecretsInAddresses(t *testing.T) {
	src, err := os.ReadFile("../../web/src/lib/console.ts")
	if err != nil {
		t.Fatal(err)
	}
	steps := regexp.MustCompile(`(?m)^ *\.replace\(/(.+)/([gi]*), '([^']*)'\);?$`).FindAllStringSubmatch(string(src), -1)
	if len(steps) == 0 {
		t.Fatal("web/src/lib/console.ts: address() replaces nothing")
	}
	page := func(a string) string {
		for _, st := range steps {
			expr, all := st[1], strings.Contains(st[2], "g")
			if strings.Contains(st[2], "i") {
				expr = "(?i)" + expr
			}
			re := regexp.MustCompile(expr)
			if m := re.FindStringSubmatchIndex(a); all {
				a = re.ReplaceAllString(a, st[3])
			} else if m != nil {
				a = a[:m[0]] + string(re.ExpandString(nil, st[3], a, m)) + a[m[1]:]
			}
		}
		return a
	}
	for _, a := range []string{
		"https://bob:s3cr3t@host/x",
		"https://:s3cr3t@host/x",
		"https://bob:s3:cr@3t@host:8443/x?a=b",
		"https://s3cr3t@host/x",
		"https://s3cr3t:@host/x",
		"https://s3@cr3t@host/x",
		"HTTPS://s3cr3t@host",
		"rest:https://bob:s3cr3t@host/r",
		"https://host/x?a=1&access_token=s3cr3t&b=2#top",
		"https://host/x?Key=s3cr3t",
		// Nothing to hide.
		"http://127.0.0.1:3000/@x",
		"https://host/x@y?a=b@c",
		"sftp:backup@host:/srv/restic",
		"s3:https://s3.example.com/bucket",
	} {
		if got, want := page(a), secrets.ShowURL(a); got != want {
			t.Errorf("%s: the page shows %s, the panel %s", a, got, want)
		}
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
