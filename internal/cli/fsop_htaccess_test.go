package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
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

// A folder is closed by the .htaccess files above it, from the home down to
// the directory it lies in: each of Apache's two ways to close one follows
// the last file that uses it. What the folder holds itself does not count.
func TestHtaccessAboveAFolder(t *testing.T) {
	const password, denied = "AuthType Basic\nRequire valid-user\n", "Require all denied\n"
	for _, c := range []struct {
		name  string
		files map[string]string // below the home; the docroot is site, the folder up/in
		want  string            // password, denied or open
	}{
		{"none", nil, "open"},
		{"rewrites", map[string]string{"site": "RewriteEngine On\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule . /index.php [L]\n"}, "open"},
		{"the docroot", map[string]string{"site": password}, "password"},
		{"the home, whose Require ends at the docroot", map[string]string{"": password}, "open"},
		{"the home, 2.2", map[string]string{"": "Deny from all\n"}, "denied"},
		{"the directory above", map[string]string{"site/up": denied}, "denied"},
		{"the folder itself", map[string]string{"site/up/in": denied, "site/up/in/deeper": password}, "open"},
		{"another directory", map[string]string{"site/other": denied, "site2": password}, "open"},
		{"opened again", map[string]string{"site": denied, "site/up": "Require all granted\n"}, "open"},
		{"closed again", map[string]string{"site": "Require all granted\n", "site/up": password}, "password"},
		{"the other way does not open", map[string]string{"site": password, "site/up": "Order allow,deny\nAllow from all\n"}, "password"},
		{"either way is enough", map[string]string{"site": password, "site/up": "Order allow,deny\nAllow from all\nSatisfy any\n"}, "open"},
		{"opened again, 2.2", map[string]string{"site": "Order deny,allow\nDeny from all\n", "site/up": "Order allow,deny\nAllow from all\n"}, "open"},
		{"a password for a closed one", map[string]string{"site": password, "site/up": "Deny from all\n"}, "denied"},
		{"a password or an address", map[string]string{"site": "Order deny,allow\nDeny from all\nAllow from 10.0.0.1\n" + password + "Satisfy Any\n"}, "password"},
		{"some addresses", map[string]string{"site": "Require ip 10.0.0.0/8\n"}, "denied"},
		{"some addresses, 2.2", map[string]string{"site": "Order allow,deny\nAllow from 10.0.0.1\n"}, "denied"},
		{"nobody named", map[string]string{"site": "Order allow,deny\n"}, "denied"},
		{"the last word is Allow", map[string]string{"site": "Order deny,allow\nDeny from all\nAllow from all\n"}, "open"},
		{"the last word is Deny", map[string]string{"site": "Order allow,deny\nAllow from all\nDeny from all\n"}, "denied"},
		{"no password for anyone below", map[string]string{"site": password, "site/up": "Satisfy Any\n"}, "open"},
		{"both again", map[string]string{"site": password + "Satisfy Any\n", "site/up": "Order allow,deny\nAllow from all\nSatisfy All\n"}, "password"},
		{"an older rule starts anew", map[string]string{"site": "Deny from all\n", "site/up": "Order deny,allow\nDeny from 10.0.0.1\n"}, "open"},
		{"no password to ask for", map[string]string{"site": "Deny from all\nSatisfy Any\n"}, "open"},
		{"for either Apache", map[string]string{
			"site":    "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nDeny from all\n</IfModule>\n",
			"site/up": "<IfVersion < 2.4>\nDeny from all\n</IfVersion>\n<IfVersion >= 2.4>\nRequire all granted\n</IfVersion>\n",
		}, "open"},
	} {
		home := t.TempDir()
		for _, dir := range []string{"site/up/in/deeper", "site/other", "site2"} {
			if err := os.MkdirAll(filepath.Join(home, dir), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		for dir, text := range c.files {
			if err := os.WriteFile(filepath.Join(home, dir, ".htaccess"), []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		want := fsopClosed{Password: []string{}, Denied: []string{}}
		switch c.want {
		case "password":
			want.Password = []string{"up/in"}
		case "denied":
			want.Denied = []string{"up/in"}
		}
		if got := closedAbove(home, filepath.Join(home, "site"), []string{"up/in"}); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v, want %+v", c.name, got, want)
		}
	}

	// One that leads elsewhere is followed, as the site's Apache does; one
	// that cannot be read closes, as it does there.
	home := t.TempDir()
	for _, dir := range []string{"site/linked", "site/unread/.htaccess", "site/unread/deeper", "site/open"} {
		if err := os.MkdirAll(filepath.Join(home, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(home, "rules"), []byte(password), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../rules", filepath.Join(home, "site/linked/.htaccess")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "site/unread/deeper/.htaccess"), []byte("Require all granted\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	want := fsopClosed{Password: []string{"linked/in"}, Denied: []string{"unread/in", "unread/deeper/in"}}
	if got := closedAbove(home, filepath.Join(home, "site"), []string{"linked/in", "unread/in", "unread/deeper/in", "open/in", "gone/in"}); !reflect.DeepEqual(got, want) {
		t.Errorf("a link and one that cannot be read: %+v, want %+v", got, want)
	}
}

// The panel names the folders of a docroot after a "--": one may begin with a
// dash. The home is HOME, and what lies above it is nobody's to ask about.
func TestHtaccessOfNamedFolders(t *testing.T) {
	top := t.TempDir()
	home := filepath.Join(top, "alex")
	docroot := filepath.Join(home, "data/www/example.com")
	if err := os.MkdirAll(filepath.Join(docroot, "private/in"), 0o755); err != nil {
		t.Fatal(err)
	}
	for dir, text := range map[string]string{top: "Deny from all\n", filepath.Join(docroot, "private"): "Require valid-user\n"} {
		if err := os.WriteFile(filepath.Join(dir, ".htaccess"), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--", docroot, "-docs", "private/in"}, `{"password":["private/in"],"denied":[]}`},
		{[]string{"--", docroot}, `{"password":["/private"],"denied":[]}`},
	} {
		out, err := mp(t, "", append([]string{"fsop", "htaccess"}, c.args...)...)
		if err != nil || strings.TrimSpace(out) != c.want {
			t.Errorf("fsop htaccess %q: %q, %v, want %s", c.args, out, err, c.want)
		}
	}
}
