package sandbox

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

// tmpEnv makes the test binary a program that takes a /tmp of its own
// (PrivateTmp over its arguments), then execs one that writes to each.
const tmpEnv = "MP_SANDBOX_TEST_TMP"

func ownTmp(dirs []string) int {
	if os.Getenv(tmpEnv) == "write" {
		for _, d := range dirs {
			if err := os.WriteFile(filepath.Join(d, "made"), []byte("x"), 0o600); err != nil {
				fmt.Println(err)
				return 1
			}
			names, _ := os.ReadDir(d)
			fmt.Printf("%s holds %d\n", filepath.Base(d), len(names))
		}
		return 0
	}
	runtime.LockOSThread()
	if err := PrivateTmp(append(dirs, "/nonexistent-tmp")...); err != nil {
		fmt.Println(err)
		return 98
	}
	os.Setenv(tmpEnv, "write")                                                                //nolint:errcheck // a plain name
	fmt.Println(syscall.Exec("/proc/self/exe", append(os.Args[:1:1], dirs...), os.Environ())) //nolint:gosec // the test binary itself
	return 1
}

// What a program with a /tmp of its own finds there is empty, and what it
// leaves there the caller never sees.
func TestPrivateTmp(t *testing.T) {
	tmp, varTmp := filepath.Join(t.TempDir(), "tmp"), filepath.Join(t.TempDir(), "vartmp")
	for _, d := range []string{tmp, varTmp} {
		if err := os.Mkdir(d, 0o777); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "callers"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("/proc/self/exe", tmp, varTmp)
	cmd.Env = append(os.Environ(), tmpEnv+"=1")
	inUserNS(t, cmd)
	out, err := cmd.CombinedOutput()
	if cmd.ProcessState.ExitCode() == 98 {
		t.Skipf("no mounts in the test's namespace: %s", out)
	}
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if want := "tmp holds 1\nvartmp holds 1\n"; !strings.HasSuffix(string(out), want) {
		t.Errorf("the program saw %q, want %q", out, want)
	}
	for _, d := range []string{tmp, varTmp} {
		names, err := os.ReadDir(d)
		if err != nil || len(names) != 1 || names[0].Name() != "callers" {
			t.Errorf("the caller's %s: %v %v", d, names, err)
		}
	}
}
