package agent

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"monopanel/internal/agent/confcheck"
)

// php-fpm keeps the owner of a socket it has across a reload, so the agent
// gives the socket the owner its pool file names: an account's before the
// servers of the set reload, root's after. What is not there is php-fpm's to
// make, and what is no socket stays as it is.
func TestPoolSocketsGetTheOwnerOfTheirFiles(t *testing.T) {
	s, run, _, outside := treeHost(t)
	php := filepath.Join(run, "php")
	if err := os.Mkdir(php, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"fpm.example.com.sock", "apache.example.com.sock"} {
		if err := unix.Mknod(filepath.Join(php, n), unix.S_IFSOCK|0o660, 0); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(outside, "shadow"), filepath.Join(php, "link.example.com.sock")); err != nil {
		t.Fatal(err)
	}
	type given struct {
		name     string
		uid, gid int
	}
	var got []given
	s.chownAt = func(_ int, name string, uid, gid int) error {
		got = append(got, given{name, uid, gid})
		return nil
	}
	nobody, err := lookupUID("nobody")
	if err != nil {
		t.Skip("no nobody here")
	}
	sockets := []confcheck.PoolSocket{
		{Path: filepath.Join(php, "fpm.example.com.sock"), Owner: "root", Group: "root"},
		{Path: filepath.Join(php, "apache.example.com.sock"), Owner: "nobody", Group: "root"},
		{Path: filepath.Join(php, "link.example.com.sock"), Owner: "root", Group: "root"},
		{Path: filepath.Join(php, "none.example.com.sock"), Owner: "root", Group: "root"},
		{Path: filepath.Join(php, "fpm.example.com.sock"), Owner: "no-such-account", Group: "root"},
	}
	s.ownPoolSockets(context.Background(), sockets, true)
	if !slices.Equal(got, []given{{"apache.example.com.sock", nobody, 0}}) {
		t.Errorf("before the reload: %+v", got)
	}
	got = nil
	s.ownPoolSockets(context.Background(), sockets, false)
	if !slices.Equal(got, []given{{"fpm.example.com.sock", 0, 0}}) {
		t.Errorf("after the reload: %+v", got)
	}

	// The chown itself takes the entry, never what a symlink leads to.
	dir, err := unix.Open(php, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(dir)
	if err := os.Symlink("nowhere", filepath.Join(php, "dangling")); err != nil {
		t.Fatal(err)
	}
	if err := chownNoFollow(dir, "dangling", os.Geteuid(), os.Getegid()); err != nil {
		t.Errorf("a symlink itself: %v", err)
	}
}

// Only a set's pool files name sockets.
func TestPoolSocketsOfASet(t *testing.T) {
	const pool = "[example.com]\nuser = alex\nlisten = /run/monopanel/php/example.com.sock\nlisten.owner = root\nlisten.group = monopanel-web\n"
	files := []FileSpec{{Path: "/etc/nginx/monopanel/sites/example.com.conf"}, {Path: "/etc/php/8.4/fpm/pool.d/example.com.conf"}}
	got := poolSockets(files, [][]byte{[]byte("server { listen 80; }\n"), []byte(pool)})
	if len(got) != 1 || got[0].Path != "/run/monopanel/php/example.com.sock" || got[0].Owner != "root" || got[0].Group != "monopanel-web" {
		t.Errorf("sockets: %+v", got)
	}
	if got := poolSockets(files[:1], [][]byte{[]byte(strings.Replace(pool, "[", ";[", 1))}); len(got) != 0 {
		t.Errorf("no pool file: %+v", got)
	}
}
