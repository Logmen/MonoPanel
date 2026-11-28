package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Retention goes by scope — a snapshot's tags and its host —, not by its
// paths, which change from run to run with the dumps' directory, and has
// restic drop the cache directories of repositories it has not opened for
// 30 days: those of targets forgotten while their repository was out of reach.
func TestResticForgetGroupsByScope(t *testing.T) {
	s := policyServer(t, debian13)
	call := withEnv(tc(modeTool, "restic", "forget", "--prune", "--tag", "monopanel", "--group-by", "host,tags", "--keep-daily", "7", "--keep-weekly", "4", "--keep-monthly", "3"), "RESTIC_REPOSITORY=/var/backups/monopanel", "RESTIC_PASSWORD=secret")
	plan, err := s.planTool(&call)
	if err != nil {
		t.Fatal(err)
	}
	defer plan.close()
	if !slices.Contains(plan.args, "--cleanup-cache") || !slices.Contains(plan.args, "host,tags") {
		t.Fatalf("forget runs as %q", plan.args)
	}
}

// The API has the agent remove the cache of a repository whose target it
// forgot: that one directory of restic's cache, recursively, and nothing
// else there — not the cache itself, not a name that is no repository's id.
func TestRemoveResticCacheOfARepository(t *testing.T) {
	s := policyServer(t, debian13)
	s.resticCache = filepath.Join(t.TempDir(), "restic")
	if fd, err := ensureRootDirAs(s.resticCache, 0o700, s.rootUID); err != nil {
		t.Fatal(err)
	} else {
		unix.Close(fd) //nolint:errcheck // a directory opened for reading
	}
	id := strings.Repeat("ab", 32)
	other := strings.Repeat("cd", 32)
	for _, d := range []string{id + "/data/00", id + "/snapshots", other + "/index"} {
		mkdirs(t, filepath.Join(s.resticCache, d))
	}
	if err := os.WriteFile(filepath.Join(s.resticCache, id, "data", "00", "pack"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.removePaths(t.Context(), &RemovePathsRequest{Paths: []string{filepath.Join(s.resticCache, id)}}); err == nil {
		t.Error("a repository's cache removed without recursive")
	}
	res, err := s.removePaths(t.Context(), &RemovePathsRequest{Paths: []string{filepath.Join(s.resticCache, id)}, Recursive: true})
	if err != nil || len(res.Removed) != 1 {
		t.Fatalf("removed %v: %v", res, err)
	}
	if _, err := os.Lstat(filepath.Join(s.resticCache, id)); !os.IsNotExist(err) {
		t.Fatalf("the cache stays: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(s.resticCache, other, "index")); err != nil {
		t.Fatalf("another repository's cache went too: %v", err)
	}
	// Gone already: nothing removed, no error.
	if res, err := s.removePaths(t.Context(), &RemovePathsRequest{Paths: []string{filepath.Join(s.resticCache, id)}, Recursive: true}); err != nil || len(res.Removed) != 0 {
		t.Fatalf("again: %v %v", res, err)
	}
	for _, p := range []string{s.resticCache, filepath.Join(s.resticCache, "notanid"), filepath.Join(s.resticCache, other, "index"), filepath.Join(s.resticCache, strings.Repeat("AB", 32))} {
		if _, err := s.removePaths(t.Context(), &RemovePathsRequest{Paths: []string{p}, Recursive: true}); err == nil {
			t.Errorf("%s removed", p)
		}
	}
}
