package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// clientTmp names the home's data/tmp only when it is the client's own
// directory.
func TestClientTmp(t *testing.T) {
	home := t.TempDir()
	if got := clientTmp(home, os.Getuid()); got != "" {
		t.Errorf("a home without data/tmp: %q", got)
	}
	tmp := filepath.Join(home, "data", "tmp")
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	if got := clientTmp(home, os.Getuid()); got != tmp {
		t.Errorf("%q, want %q", got, tmp)
	}
	if got := clientTmp(home, os.Getuid()+1); got != "" {
		t.Errorf("somebody else's directory: %q", got)
	}
	if err := os.Remove(tmp); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), tmp); err != nil {
		t.Fatal(err)
	}
	if got := clientTmp(home, os.Getuid()); got != "" {
		t.Errorf("a symlink: %q", got)
	}
}

// The client's command starts with /tmp and /var/tmp of its own, or not at
// all; only a kernel or a container that refuses the namespace is no reason
// not to start it.
func TestHelperOwnTmp(t *testing.T) {
	defer func(f func(...string) error) { privateTmp = f }(privateTmp)
	run := func(answer error) error {
		var dirs []string
		privateTmp = func(d ...string) error {
			dirs = d
			return answer
		}
		c := helperCmd()
		c.SetArgs([]string{"--uid", "65533", "--gid", "65533", "--", "/bin/true"})
		c.SilenceErrors, c.SilenceUsage = true, true
		err := c.Execute()
		if !slices.Equal(dirs, []string{"/tmp", "/var/tmp"}) {
			t.Errorf("directories of its own: %v", dirs)
		}
		return err
	}
	if err := run(fmt.Errorf("mount: %w", syscall.ENOMEM)); !errors.Is(err, syscall.ENOMEM) {
		t.Errorf("without them the command went on: %v", err)
	}
	if os.Geteuid() == 0 {
		return // the next step would take the test's own rights away
	}
	for _, refused := range []error{syscall.EPERM, syscall.EACCES} {
		if err := run(fmt.Errorf("unshare: %w", refused)); err == nil || !strings.HasPrefix(err.Error(), "setgroups:") {
			t.Errorf("%v: %v", refused, err)
		}
	}
}
