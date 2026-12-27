package cli

import (
	"encoding/json"
	"io"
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
// Apache mode unless told otherwise, does not read them.
func fsopHtaccess(inside func(string) (string, error)) *cobra.Command {
	return &cobra.Command{Use: "htaccess <docroot>", Args: cobra.ExactArgs(1), RunE: func(_ *cobra.Command, args []string) error {
		p, err := inside(args[0])
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(closedFolders(p, time.Now().Add(htaccessTime)))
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
// O_NONBLOCK keeps a FIFO of that name from holding the open.
func readHtaccess(p string) string {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return ""
	}
	defer f.Close() //nolint:errcheck // read-only
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return ""
	}
	b, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return ""
	}
	return string(b)
}

// folderRules tells whether a .htaccess closes its whole folder for reading:
// with a password, or for everyone (every address but some). Rules for
// certain files, methods or conditions do not count.
func folderRules(text string) (password, denied bool) {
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
			case "ifmodule", "ifdefine", "ifversion", "ifdirective", "iffile", "ifsection", "requireany", "requireall":
				some = false
			case "limit":
				some = !slices.ContainsFunc(f[1:], func(m string) bool { return strings.TrimSuffix(m, ">") == "get" })
			}
			open = append(open, some)
			continue
		}
		if slices.Contains(open, true) || len(f) < 2 {
			continue
		}
		switch f[0] {
		case "require":
			switch f[1] {
			case "valid-user", "user", "group":
				password = true
			case "ip", "host", "local":
				denied = true
			case "all":
				denied = denied || len(f) > 2 && f[2] == "denied"
			}
		case "deny":
			denied = denied || len(f) > 2 && f[1] == "from" && f[2] == "all"
		}
	}
	return password, denied
}
