package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
	"time"
)

// Rules of a .htaccess close its folder when they ask everyone for a password
// or refuse everyone; those for some files, methods or conditions do not.
func TestHtaccessRulesOfAFolder(t *testing.T) {
	for _, c := range []struct {
		name, text       string
		password, denied bool
	}{
		{"nothing", "RewriteEngine On\nRewriteRule . /index.php [L]\nRequire all granted\n", false, false},
		{"password", "AuthType Basic\nAuthName \"x\"\nAuthUserFile /x\nRequire valid-user\n", true, false},
		{"one user, any case, CRLF", "authtype basic\r\nREQUIRE   user admin\r\n", true, false},
		{"password for GET", "<Limit GET POST>\nrequire valid-user\n</Limit>\n", true, false},
		{"password in a container", "<RequireAny>\n Require ip 10.0.0.0/8\n Require valid-user\n</RequireAny>\n", true, true},
		{"continued line", "Require \\\n  valid-user\n", true, false},
		{"denied", "Require all denied\n", false, true},
		{"denied, 2.2", "Order deny,allow\nDeny from all\nAllow from 10.0.0.1\n", false, true},
		{"denied by either module", "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nDeny from all\n</IfModule>\n", false, true},
		{"some addresses", "Require ip 10.0.0.0/8\n", false, true},
		{"one address refused", "Deny from 10.0.0.1\nRequire not ip 10.0.0.2\n", false, false},
		{"certain files", "<Files wp-config.php>\nDeny from all\n</Files>\n<FilesMatch \"\\.log$\">\nRequire all denied\n</FilesMatch>\n", false, false},
		{"other methods", "<Limit PUT DELETE>\nDeny from all\n</Limit>\n<LimitExcept GET>\nRequire valid-user\n</LimitExcept>\n", false, false},
		{"a condition", "<If \"%{HTTP_HOST} == 'x'\">\n<RequireAll>\nRequire all denied\n</RequireAll>\n</If>\n", false, false},
		{"after a section", "<Files a>\n</Files>\n</Files>\nRequire all denied\n", false, true},
		{"a comment", "# Require all denied\n#Deny from all\n", false, false},
	} {
		if p, d := folderRules(c.text); p != c.password || d != c.denied {
			t.Errorf("%s: password %v, denied %v", c.name, p, d)
		}
	}
}

// The look goes down the docroot without following a link, stops at what is
// closed already, waits for nothing and has an end.
func TestHtaccessFoldersOfADocroot(t *testing.T) {
	root := t.TempDir()
	put := func(rel, text string) {
		t.Helper()
		p := filepath.Join(root, rel, ".htaccess")
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	const password, denied = "Require valid-user\n", "Require all denied\n"
	put("site", "RewriteEngine On\n")
	put("site/priv", password)
	put("site/priv/deeper", denied)
	put("site/a/b/c/d", password)
	put("site/a/b/c/d2/e", password)
	put("site/cache", denied)
	put("elsewhere", password)
	if err := os.Symlink(filepath.Join(root, "elsewhere"), filepath.Join(root, "site", "link")); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"pipe", "linked"} {
		if err := os.Mkdir(filepath.Join(root, "site", d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := syscall.Mkfifo(filepath.Join(root, "site/pipe/.htaccess"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "elsewhere/.htaccess"), filepath.Join(root, "site/linked/.htaccess")); err != nil {
		t.Fatal(err)
	}
	soon := func() time.Time { return time.Now().Add(20 * time.Second) }
	want := fsopClosed{Password: []string{"/a/b/c/d", "/priv"}, Denied: []string{"/cache"}}
	if got := closedFolders(filepath.Join(root, "site"), soon()); !reflect.DeepEqual(got, want) {
		t.Errorf("closed: %+v, want %+v", got, want)
	}
	// The docroot itself: nothing below it is looked at.
	put("site", password)
	if got := closedFolders(filepath.Join(root, "site"), soon()); !reflect.DeepEqual(got, fsopClosed{Password: []string{"/"}, Denied: []string{}}) {
		t.Errorf("closed at the top: %+v", got)
	}
	// None there, and no time.
	for name, got := range map[string]fsopClosed{"no docroot": closedFolders(filepath.Join(root, "none"), soon()), "no time": closedFolders(filepath.Join(root, "site"), time.Now().Add(-time.Second))} {
		if !reflect.DeepEqual(got, fsopClosed{Password: []string{}, Denied: []string{}}) {
			t.Errorf("%s: %+v", name, got)
		}
	}
	for i := range htaccessList + 5 {
		put(fmt.Sprintf("many/%02d", i), denied)
	}
	if got := closedFolders(filepath.Join(root, "many"), soon()); len(got.Denied) != htaccessList {
		t.Errorf("%d folders listed", len(got.Denied))
	}
}
