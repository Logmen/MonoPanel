package cli

import (
	"cmp"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
)

// The look for .htaccess files is a hint, not a proof, and it is asked for
// every site in Apache mode: it ends early in a tree of a hundred thousand
// directories.
const (
	htaccessDepth = 4
	htaccessDirs  = 2000
	htaccessTime  = 2 * time.Second
	htaccessList  = 20
)

// fsopHtaccess is `fsop htaccess <docroot>`: which folders the site's own
// .htaccess files close. nginx, which serves the static files of a site in
// Apache mode unless told otherwise, does not read them. With folders of the
// docroot named, it says which of those a .htaccess above them closes.
func fsopHtaccess(inside func(string) (string, error)) *cobra.Command {
	return &cobra.Command{Use: "htaccess <docroot> [folder...]", Args: cobra.MinimumNArgs(1), RunE: func(_ *cobra.Command, args []string) error {
		p, err := inside(args[0])
		if err != nil {
			return err
		}
		if len(args) == 1 {
			return json.NewEncoder(os.Stdout).Encode(closedFolders(p, time.Now().Add(htaccessTime)))
		}
		home, err := inside("/")
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(closedAbove(home, p, args[1:]))
	}}
}

// fsopClosed lists folders of a docroot, each as a path from it ("/" is the
// docroot): those a .htaccess asks a password for and those it closes for
// everyone, or for every address but some. What lies below one of them is
// closed with it and not looked at.
type fsopClosed struct {
	Password []string `json:"password"`
	Denied   []string `json:"denied"`
}

func closedFolders(docroot string, until time.Time) fsopClosed {
	out := fsopClosed{Password: []string{}, Denied: []string{}}
	type folder struct {
		rel   string
		depth int
	}
	queue := []folder{{"/", 0}}
	for n := 0; n < len(queue) && n < htaccessDirs && time.Now().Before(until); n++ {
		f := queue[n]
		dir := filepath.Join(docroot, f.rel)
		password, denied := folderRules(readHtaccess(filepath.Join(dir, ".htaccess")))
		switch {
		case password:
			out.Password = append(out.Password, f.rel)
		case denied:
			out.Denied = append(out.Denied, f.rel)
		case f.depth < htaccessDepth:
			for _, name := range subfolders(dir, htaccessDirs-len(queue)) {
				queue = append(queue, folder{path.Join(f.rel, name), f.depth + 1})
			}
		}
		if len(out.Password)+len(out.Denied) == htaccessList {
			break
		}
	}
	slices.Sort(out.Password)
	slices.Sort(out.Denied)
	return out
}

// closedAbove lists those of the folders of a docroot, each as it is given, a
// path from it, that a .htaccess above them closes: one on the way from the
// home to the directory the folder lies in, as Apache reads them for a file
// of the folder. A .htaccess of the folder's own does not count, and a
// Require above the docroot does not either: the site's virtual host lets
// everyone into the docroot again. Where a file cannot be read, Apache
// refuses everything below it.
func closedAbove(home, docroot string, folders []string) fsopClosed {
	out := fsopClosed{Password: []string{}, Denied: []string{}}
	for _, f := range folders {
		way, err := filepath.Rel(home, filepath.Dir(filepath.Join(docroot, f)))
		if err != nil {
			continue
		}
		dir, rule, unread := home, folderRule{}, false
		for _, name := range append([]string{"."}, strings.Split(way, "/")...) {
			if dir = filepath.Join(dir, name); dir == docroot {
				rule.require = &requireRule{}
			}
			text, err := readRules(filepath.Join(dir, ".htaccess"), 0)
			switch {
			case err == nil:
				rule = ruleOf(text).below(rule)
			case !errors.Is(err, fs.ErrNotExist):
				unread = true
			}
		}
		switch password, denied := rule.closes(); {
		case unread || denied:
			out.Denied = append(out.Denied, f)
		case password:
			out.Password = append(out.Password, f)
		}
	}
	return out
}

// subfolders are at most n directories right in dir, without symlinks.
func subfolders(dir string, n int) []string {
	d, err := os.Open(dir)
	if err != nil {
		return nil
	}
	defer d.Close() //nolint:errcheck // read-only
	var out []string
	for len(out) < n {
		entries, err := d.ReadDir(512)
		for _, e := range entries {
			if e.IsDir() && len(out) < n {
				out = append(out, e.Name())
			}
		}
		if err != nil {
			break
		}
	}
	return out
}

// readHtaccess is the text of the regular file at p, "" when there is none.
func readHtaccess(p string) string {
	text, _ := readRules(p, syscall.O_NOFOLLOW)
	return text
}

// readRules is the text of the regular file at p. O_NONBLOCK keeps a FIFO of
// that name from holding the open.
func readRules(p string, flags int) (string, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK|flags, 0)
	if err != nil {
		return "", err
	}
	defer f.Close() //nolint:errcheck // read-only
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return "", errors.New("not a regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// folderRules tells whether a .htaccess closes its whole folder for reading:
// with a password, or for everyone (every address but some).
func folderRules(text string) (password, denied bool) {
	r := ruleOf(text)
	return r.require != nil && r.require.password, r.require != nil && r.require.refused || r.host.shut()
}

// folderRule is what .htaccess files say about a whole folder. Apache has two
// ways to close one, and each is as the last file on the way down has it that
// uses it at all; nil is a way no file uses.
type folderRule struct {
	require *requireRule
	host    *hostRule
}

// requireRule is what Require asks for: a password; to come from some
// addresses, or what nobody has.
type requireRule struct{ password, refused bool }

// hostRule is the way of the Apaches before 2.4: Deny and Allow from all;
// strict (Order allow,deny) refuses whom no Allow names. With any (Satisfy
// Any) it is enough to pass either way, else both count.
type hostRule struct{ deny, allow, strict, any bool }

func (h *hostRule) shut() bool {
	switch {
	case h == nil:
		return false
	case h.strict:
		return h.deny || !h.allow
	}
	return h.deny && !h.allow
}

// below is the rule of a folder whose own .htaccess says r, in one with the
// rule above.
func (r folderRule) below(above folderRule) folderRule {
	return folderRule{require: cmp.Or(r.require, above.require), host: cmp.Or(r.host, above.host)}
}

// closes tells whether the rule asks for a password, or lets nobody in.
func (r folderRule) closes() (password, denied bool) {
	either := r.host != nil && r.host.any
	switch shut := r.host.shut(); {
	case either && !shut:
		return false, false
	case shut && !either:
		return false, true
	case r.require == nil:
		return false, false
	}
	return r.require.password, r.require.refused && !r.require.password
}

// ruleOf is what a .htaccess says about its whole folder. Rules for certain
// files, methods or conditions do not count, nor those for an Apache before
// 2.4.
func ruleOf(text string) (r folderRule) {
	text = strings.NewReplacer("\\\r\n", " ", "\\\n", " ").Replace(strings.ToLower(text))
	var open []bool // the sections around the line: whether each takes in certain requests only
	for line := range strings.Lines(text) {
		f := strings.Fields(line)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		if strings.HasPrefix(f[0], "</") {
			open = open[:max(0, len(open)-1)]
			continue
		}
		if section, ok := strings.CutPrefix(f[0], "<"); ok {
			some := true
			switch strings.TrimSuffix(section, ">") {
			case "ifdefine", "ifdirective", "iffile", "ifsection", "requireany", "requireall":
				some = false
			case "ifmodule": // <IfModule !mod_authz_core.c>
				some = len(f) > 1 && strings.HasPrefix(f[1], "!") && (strings.Contains(f[1], "authz") || strings.Contains(f[1], "access"))
			case "ifversion": // <IfVersion < 2.4>
				some = len(f) > 1 && strings.HasPrefix(f[1], "<")
			case "limit":
				some = !slices.ContainsFunc(f[1:], func(m string) bool { return strings.TrimSuffix(m, ">") == "get" })
			}
			open = append(open, some)
			continue
		}
		if slices.Contains(open, true) || len(f) < 2 {
			continue
		}
		if f[0] == "require" {
			if r.require == nil {
				r.require = &requireRule{}
			}
			switch f[1] {
			case "valid-user", "user", "group":
				r.require.password = true
			case "ip", "host", "local":
				r.require.refused = true
			case "all":
				r.require.refused = r.require.refused || len(f) > 2 && f[2] == "denied"
			}
			continue
		}
		switch f[0] {
		case "order", "deny", "allow", "satisfy":
			if r.host == nil {
				r.host = &hostRule{}
			}
		}
		all := len(f) > 2 && f[1] == "from" && f[2] == "all"
		switch f[0] {
		case "order":
			r.host.strict = f[1] != "deny,allow"
		case "deny":
			r.host.deny = r.host.deny || all
		case "allow":
			r.host.allow = r.host.allow || all
		case "satisfy":
			r.host.any = f[1] == "any"
		}
	}
	return r
}
