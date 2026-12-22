package cli

import (
	"os"
	"path/filepath"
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
