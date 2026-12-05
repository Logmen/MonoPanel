package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"monopanel/internal/osprofile"
)

// adminPolicy is an administrator's /usr/sbin/policy-rc.d.
const adminPolicy = "#!/bin/sh\nlogger -t policy-rc.d \"$*\"\nexit 0\n"

// withPolicyRCD points the agent's policy-rc.d and the place it moves an
// administrator's to into a directory of the test's own, with the
// administrator's policy admin there ("" for none).
func withPolicyRCD(t *testing.T, admin string) (path, saved string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "sbin")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path, saved = filepath.Join(dir, "policy-rc.d"), filepath.Join(dir, "policy-rc.d.monopanel-saved")
	if admin != "" {
		if err := os.WriteFile(path, []byte(admin), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	oldPath, oldSaved := policyRCDPath, policyRCDSavedPath
	policyRCDPath, policyRCDSavedPath = path, saved
	t.Cleanup(func() { policyRCDPath, policyRCDSavedPath = oldPath, oldSaved })
	return path, saved
}

// contentOf is the file at path, "" when there is none, "-> target" for a
// link.
func contentOf(t *testing.T, path string) string {
	t.Helper()
	if target, err := os.Readlink(path); err == nil {
		return "-> " + target
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return ""
	} else if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// runSeen is what a run of the package manager had: its environment, and
// the policy-rc.d and the one moved aside while it ran.
type runSeen struct {
	env           []string
	policy, saved string
	mode          os.FileMode
}

// runsSeeing has the package manager's runs end with err and records what
// each of them saw.
func runsSeeing(t *testing.T, err error) *[]runSeen {
	t.Helper()
	old := runPackageManager
	t.Cleanup(func() { runPackageManager = old })
	var seen []runSeen
	runPackageManager = func(_ *Server, _ context.Context, _ string, env []string, _ ...string) (string, error) {
		var mode os.FileMode
		if st, err := os.Lstat(policyRCDPath); err == nil {
			mode = st.Mode()
		}
		seen = append(seen, runSeen{env: slices.Clone(env), policy: contentOf(t, policyRCDPath), saved: contentOf(t, policyRCDSavedPath), mode: mode})
		return "ok", err
	}
	return &seen
}

// withoutExchange has renameat2 refuse RENAME_EXCHANGE, as a file system
// without it does.
func withoutExchange(t *testing.T) {
	t.Helper()
	old := renameat2
	t.Cleanup(func() { renameat2 = old })
	renameat2 = func(olddirfd int, oldpath string, newdirfd int, newpath string, flags uint) error {
		if flags&unix.RENAME_EXCHANGE != 0 {
			return unix.EINVAL
		}
		return old(olddirfd, oldpath, newdirfd, newpath, flags)
	}
}

// neverWithoutPolicy fails the test when, at a step of putPolicyRCD or
// restorePolicyRCD or at a rename of theirs, there is no policy-rc.d: a
// script asking then would find none, and do what an administrator's policy
// forbids.
func neverWithoutPolicy(t *testing.T) {
	t.Helper()
	missing := func(at string) {
		if _, err := os.Lstat(policyRCDPath); err != nil {
			t.Errorf("no policy-rc.d at %s: %v", at, err)
		}
	}
	oldStep, oldRename := policyRCDStep, renameat2
	t.Cleanup(func() { policyRCDStep, renameat2 = oldStep, oldRename })
	policyRCDStep = func(step string) error {
		missing(step)
		return oldStep(step)
	}
	renameat2 = func(olddirfd int, oldpath string, newdirfd int, newpath string, flags uint) error {
		missing("a rename")
		err := oldRename(olddirfd, oldpath, newdirfd, newpath, flags)
		missing("a rename")
		return err
	}
}

// keptBy is what of the run's environment names the units the policy keeps.
func keptBy(env []string) []string {
	return slices.DeleteFunc(slices.Clone(env), func(e string) bool { return !strings.HasPrefix(e, KeepFPMEnv+"=") })
}

// An install or upgrade that keeps branches' php-fpm running has the
// panel's policy as /usr/sbin/policy-rc.d while it runs, and the branches'
// units in its environment for it; an administrator's policy is kept aside
// for the run, for the panel's to ask, and is back in place after it — the
// same file —, whether the run succeeded or not, and at no moment is there
// no policy in its place: the panel's takes its place in one step, and it
// takes the panel's back in one, on a file system without RENAME_EXCHANGE
// as well. A run that keeps none — any other the panel makes — changes
// nothing there, and apt's scripts ask the administrator's policy alone, as
// before.
func TestPkgKeepsFPMForItsRunAlone(t *testing.T) {
	ctx := context.Background()
	stubInstalled(t, map[string]string{"php8.4-fpm": "8.4.27-1", "php8.4-common": "8.4.27-1", "php8.3-fpm": "8.3.29-1", "nginx": "1.30.5-1~trixie"})
	old := heldPackages
	heldPackages = func(context.Context, osprofile.PackageManager) map[string]bool { return nil }
	t.Cleanup(func() { heldPackages = old })
	for _, v := range []struct {
		admin    string
		exchange bool
	}{{"", true}, {adminPolicy, true}, {adminPolicy, false}} {
		admin := v.admin
		deb := withTrees(t, policyServer(t, debian13))
		path, saved := withPolicyRCD(t, admin)
		oldStep, oldRename := policyRCDStep, renameat2
		if !v.exchange {
			withoutExchange(t)
		}
		if admin != "" {
			neverWithoutPolicy(t)
		}
		before, _ := os.Lstat(path)
		after := func(what string) {
			t.Helper()
			if got := contentOf(t, path); got != admin {
				t.Errorf("admin %q, after %s: policy-rc.d %q", admin, what, got)
			}
			if st, _ := os.Lstat(path); admin != "" && !os.SameFile(st, before) {
				t.Errorf("after %s: the administrator's policy-rc.d is another file", what)
			}
			if got := contentOf(t, saved); got != "" {
				t.Errorf("admin %q, after %s: left aside %q", admin, what, got)
			}
		}
		want := []string{KeepFPMEnv + "=php8.4-fpm php8.3-fpm"}
		for _, c := range []struct {
			req PkgRequest
			err error
		}{
			{PkgRequest{Action: "upgrade", Packages: []string{"php8.4-fpm", "php8.4-common", "php8.3-fpm"}, KeepFPM: []string{"8.4", "8.3", "8.4"}}, nil},
			{PkgRequest{Action: "install", Packages: []string{"php8.4-redis", "php8.3-redis"}, KeepFPM: []string{"8.4", "8.3"}}, nil},
			{PkgRequest{Action: "install", Packages: []string{"php8.4-redis", "php8.3-redis"}, KeepFPM: []string{"8.4", "8.3"}}, errors.New("E: Sub-process /usr/bin/dpkg returned an error code (1)")},
		} {
			seen := runsSeeing(t, c.err)
			if _, err := deb.pkg(ctx, &c.req); (err != nil) != (c.err != nil) || len(*seen) != 1 {
				t.Fatalf("%s: %v, %d runs", c.req.Action, err, len(*seen))
			}
			run := (*seen)[0]
			if got := keptBy(run.env); !slices.Equal(got, want) {
				t.Errorf("%s keeping %v: %v, want %v", c.req.Action, c.req.KeepFPM, got, want)
			}
			if !slices.Contains(run.env, "DEBIAN_FRONTEND=noninteractive") {
				t.Errorf("%s: apt's own environment is gone: %v", c.req.Action, run.env)
			}
			if run.policy != PolicyRCD || run.mode != 0o755 || run.saved != admin {
				t.Errorf("admin %q, RENAME_EXCHANGE %v, during %s: policy-rc.d %q (%v), aside %q", admin, v.exchange, c.req.Action, run.policy, run.mode, run.saved)
			}
			after(c.req.Action)
		}
		for _, req := range []*PkgRequest{
			{Action: "install", Packages: []string{"php8.4-redis"}},
			{Action: "upgrade", Packages: []string{"nginx"}},
			{Action: "remove", Packages: []string{"php8.3-fpm"}},
			{Action: "update-index"},
		} {
			seen := runsSeeing(t, nil)
			if _, err := deb.pkg(ctx, req); err != nil || len(*seen) != 1 {
				t.Fatalf("%s: %v, %d runs", req.Action, err, len(*seen))
			}
			if run := (*seen)[0]; len(keptBy(run.env)) != 0 || run.policy != admin || run.saved != "" {
				t.Errorf("admin %q, %s %v keeps php-fpm: %v, policy-rc.d %q, aside %q", admin, req.Action, req.Packages, keptBy(run.env), run.policy, run.saved)
			}
			after(req.Action)
		}
		policyRCDStep, renameat2 = oldStep, oldRename
		if left, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".policy-rc.d.monopanel-*")); len(left) > 0 {
			t.Errorf("admin %q, RENAME_EXCHANGE %v: left behind: %v", admin, v.exchange, left)
		}
	}
}

// What an agent stopped in the middle of a run left is put back before the
// next run of the package manager, one that keeps php-fpm or not: the
// administrator's policy moved aside back in place over the panel's (of
// this version or another), the panel's removed where there was none, a
// copy of it half-written removed. An administrator's policy that is a link
// is moved aside and back as the link. What is somebody else's stays: a
// policy-rc.d that is not the panel's while one moved aside is still there
// — both are left for an administrator to look at, the log says so, and a
// run goes on without keeping php-fpm.
func TestPkgKeepFPMPutsBackWhatWasLeft(t *testing.T) {
	ctx := context.Background()
	stubInstalled(t, map[string]string{"php8.4-fpm": "8.4.27-1"})
	keep := &PkgRequest{Action: "install", Packages: []string{"php8.4-redis"}, KeepFPM: []string{"8.4"}}
	other := &PkgRequest{Action: "install", Packages: []string{"git"}}
	older := strings.Replace(PolicyRCD, "force-reload", "force-reload | start", 1)
	foreign := "#!/bin/sh\nexit 101\n"
	for _, c := range []struct {
		name                  string
		policy, saved, tmp    string
		req                   *PkgRequest
		wantPolicy, wantSaved string
		kept, tmpGone, both   bool
	}{
		{name: "the panel's over the administrator's", policy: PolicyRCD, saved: adminPolicy, req: other, wantPolicy: adminPolicy},
		{name: "an older version's over the administrator's", policy: older, saved: adminPolicy, req: keep, wantPolicy: adminPolicy, kept: true},
		{name: "the panel's alone", policy: PolicyRCD, req: other},
		{name: "the panel's alone, a run that keeps", policy: PolicyRCD, req: keep, kept: true},
		{name: "the administrator's aside alone", saved: adminPolicy, req: other, wantPolicy: adminPolicy},
		{name: "a half-written copy", tmp: PolicyRCD[:80], req: other, tmpGone: true},
		{name: "a file of that name that is not the panel's", tmp: adminPolicy, req: keep, kept: true},
		{name: "somebody else's in place, one aside", policy: foreign, saved: adminPolicy, req: keep, wantPolicy: foreign, wantSaved: adminPolicy, both: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			deb := withTrees(t, policyServer(t, debian13))
			var logs bytes.Buffer
			deb.log = slog.New(slog.NewTextHandler(&logs, nil))
			path, saved := withPolicyRCD(t, c.policy)
			if c.saved != "" {
				if err := os.WriteFile(saved, []byte(c.saved), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			tmp := filepath.Join(filepath.Dir(path), ".policy-rc.d.monopanel-123")
			if c.tmp != "" {
				if err := os.WriteFile(tmp, []byte(c.tmp), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			seen := runsSeeing(t, nil)
			if _, err := deb.pkg(ctx, c.req); err != nil || len(*seen) != 1 {
				t.Fatalf("%v, %d runs", err, len(*seen))
			}
			run := (*seen)[0]
			if got := len(keptBy(run.env)) > 0; got != c.kept {
				t.Errorf("kept: %v, want %v (%s)", got, c.kept, logs.String())
			}
			if c.kept && (run.policy != PolicyRCD || run.saved != c.wantPolicy) {
				t.Errorf("during the run: policy-rc.d %q, aside %q", run.policy, run.saved)
			}
			if got := contentOf(t, path); got != c.wantPolicy {
				t.Errorf("policy-rc.d: %q, want %q", got, c.wantPolicy)
			}
			if got := contentOf(t, saved); got != c.wantSaved {
				t.Errorf("aside: %q, want %q", got, c.wantSaved)
			}
			if c.tmp != "" && (contentOf(t, tmp) == "") != c.tmpGone {
				t.Errorf("the copy is gone: %v, want %v", contentOf(t, tmp) == "", c.tmpGone)
			}
			if both := strings.Contains(logs.String(), "both are left as they are"); both != c.both {
				t.Errorf("the log says both are left: %v:\n%s", both, logs.String())
			}
		})
	}

	// A link is the administrator's, whatever it points at.
	t.Run("a link", func(t *testing.T) {
		deb := withTrees(t, policyServer(t, debian13))
		path, saved := withPolicyRCD(t, "")
		copied := filepath.Join(t.TempDir(), "policy-rc.d")
		if err := os.WriteFile(copied, []byte(PolicyRCD), 0o755); err != nil {
			t.Fatal(err)
		}
		for _, target := range []string{"/bin/true", copied} {
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
			seen := runsSeeing(t, nil)
			if _, err := deb.pkg(ctx, keep); err != nil || len(*seen) != 1 {
				t.Fatalf("%v, %d runs", err, len(*seen))
			}
			if run := (*seen)[0]; len(keptBy(run.env)) == 0 || run.policy != PolicyRCD || run.saved != "-> "+target {
				t.Errorf("during the run: %v, policy-rc.d %q, aside %q", keptBy(run.env), run.policy, run.saved)
			}
			if got := contentOf(t, path); got != "-> "+target || contentOf(t, saved) != "" {
				t.Errorf("after the run: policy-rc.d %q, aside %q", got, contentOf(t, saved))
			}
			seen = runsSeeing(t, nil)
			if _, err := deb.pkg(ctx, other); err != nil || len(*seen) != 1 || (*seen)[0].policy != "-> "+target || contentOf(t, path) != "-> "+target {
				t.Errorf("a run that keeps nothing: %v, policy-rc.d %q", err, contentOf(t, path))
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		}
	})

	// Somebody else putting a policy in place in the middle of putting the
	// panel's in place or the administrator's back: theirs is written over
	// by nothing, the administrator's is left aside where it cannot go back,
	// no copy of the panel's is left, and the run keeps nothing — on a file
	// system without RENAME_EXCHANGE as well. An administrator's edit of
	// their policy in place meanwhile is an edit of the file kept aside,
	// which goes back with it. A step that fails after the administrator's
	// got its second name takes that name away again.
	for _, exchange := range []bool{true, false} {
		for _, c := range []struct {
			name, step, at              string
			edit                        bool
			admin, aside                string
			wantPolicy, wantSaved, logs string
			kept                        bool
		}{
			{name: "somebody else's aside", step: "put back", at: "saved", admin: adminPolicy, wantPolicy: adminPolicy, wantSaved: foreign, logs: "the panel's policy-rc.d is not in place"},
			{name: "somebody else's in place", step: "kept aside", at: "policy", admin: adminPolicy, wantPolicy: foreign, wantSaved: adminPolicy, logs: "the administrator's policy-rc.d stays as"},
			{name: "the administrator's edited in place", step: "kept aside", at: "policy", edit: true, admin: adminPolicy, wantPolicy: foreign, kept: true, logs: "the administrator's policy-rc.d is back in place of the panel's"},
			{name: "a step that fails", step: "kept aside", admin: adminPolicy, wantPolicy: adminPolicy, logs: "the panel's policy-rc.d is not in place"},
			{name: "somebody else's in place of the one put back", step: "looked", at: "policy", aside: adminPolicy, wantPolicy: foreign, wantSaved: adminPolicy, logs: "putting the administrator's policy-rc.d back"},
		} {
			t.Run(fmt.Sprintf("%s, RENAME_EXCHANGE %v", c.name, exchange), func(t *testing.T) {
				deb := withTrees(t, policyServer(t, debian13))
				var logs bytes.Buffer
				deb.log = slog.New(slog.NewTextHandler(&logs, nil))
				path, saved := withPolicyRCD(t, c.admin)
				if c.aside != "" {
					if err := os.WriteFile(saved, []byte(c.aside), 0o755); err != nil {
						t.Fatal(err)
					}
				}
				if !exchange {
					withoutExchange(t)
				}
				old := policyRCDStep
				t.Cleanup(func() { policyRCDStep = old })
				policyRCDStep = func(step string) error {
					if step != c.step {
						return nil
					}
					at := map[string]string{"saved": saved, "policy": path}[c.at]
					switch {
					case c.at == "":
						return errors.New("no space left on device")
					case c.edit:
						return os.WriteFile(at, []byte(foreign), 0o755)
					}
					// another file in its place, as an editor or a package
					// puts one
					theirs := filepath.Join(t.TempDir(), "theirs")
					if err := os.WriteFile(theirs, []byte(foreign), 0o755); err != nil {
						return err
					}
					return os.Rename(theirs, at)
				}
				seen := runsSeeing(t, nil)
				if _, err := deb.pkg(ctx, keep); err != nil || len(*seen) != 1 {
					t.Fatalf("%v, %d runs", err, len(*seen))
				}
				policyRCDStep = old
				if got := len(keptBy((*seen)[0].env)) > 0; got != c.kept {
					t.Errorf("kept: %v, want %v: %v", got, c.kept, (*seen)[0].env)
				}
				if got, aside := contentOf(t, path), contentOf(t, saved); got != c.wantPolicy || aside != c.wantSaved {
					t.Errorf("policy-rc.d %q, aside %q", got, aside)
				}
				if left, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".policy-rc.d.monopanel-*")); len(left) > 0 {
					t.Errorf("left behind: %v", left)
				}
				if !strings.Contains(logs.String(), c.logs) {
					t.Errorf("the log lacks %q:\n%s", c.logs, logs.String())
				}
			})
		}
	}

	// An agent stopped between the steps of putting the panel's policy in
	// place leaves the administrator's in place under a second name as
	// well, or the panel's in place with the administrator's kept aside and
	// under the copy's name as well: the next run takes the second names
	// away, and the administrator's is in place, the same file — one that
	// says what the panel's does as well, which the panel tells by what it
	// says alone and removes as its own at the run after.
	linked := func(t *testing.T, path, saved, _ string) {
		if err := os.Link(path, saved); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name, admin string
		setUp       func(t *testing.T, path, saved, tmp string)
		runs        []*PkgRequest
	}{
		{"before the exchange", adminPolicy, linked, []*PkgRequest{other, keep}},
		{"before the exchange, the administrator's a copy of the panel's", PolicyRCD, linked, []*PkgRequest{other}},
		{"after the exchange", adminPolicy, func(t *testing.T, path, saved, tmp string) {
			if err := os.Rename(path, saved); err != nil {
				t.Fatal(err)
			}
			if err := os.Link(saved, tmp); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(PolicyRCD), 0o755); err != nil {
				t.Fatal(err)
			}
		}, []*PkgRequest{other, keep}},
	} {
		t.Run("stopped "+c.name, func(t *testing.T) {
			deb := withTrees(t, policyServer(t, debian13))
			var logs bytes.Buffer
			deb.log = slog.New(slog.NewTextHandler(&logs, nil))
			path, saved := withPolicyRCD(t, c.admin)
			admin, _ := os.Lstat(path)
			tmp := filepath.Join(filepath.Dir(path), ".policy-rc.d.monopanel-123")
			c.setUp(t, path, saved, tmp)
			for _, req := range c.runs {
				seen := runsSeeing(t, nil)
				if _, err := deb.pkg(ctx, req); err != nil || len(*seen) != 1 {
					t.Fatalf("%v, %d runs", err, len(*seen))
				}
				if kept := len(keptBy((*seen)[0].env)) > 0; kept != (req == keep) {
					t.Errorf("%v: kept %v", req.Packages, kept)
				}
				if st, err := os.Lstat(path); err != nil || !os.SameFile(st, admin) || contentOf(t, saved) != "" || contentOf(t, tmp) != "" {
					t.Errorf("after %v: policy-rc.d %q (the administrator's: %v), aside %q, copy %q\n%s", req.Packages, contentOf(t, path), err == nil && os.SameFile(st, admin), contentOf(t, saved), contentOf(t, tmp), logs.String())
				}
			}
			if strings.Contains(logs.String(), "both are left") {
				t.Errorf("the log:\n%s", logs.String())
			}
		})
	}
}

// A policy that cannot be put in place — here in a directory the agent may
// not write — leaves the run as it was before 0.9.16: nothing named, the
// administrator's policy where it was, and the agent's log says why; the
// packages restart php-fpm, and the panel's settle after the run sees that.
// On EL nothing is put in place nor back.
func TestPkgKeepsFPMOnlyWithThePolicyInPlace(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes any directory")
	}
	ctx := context.Background()
	deb := withTrees(t, policyServer(t, debian13))
	var logs bytes.Buffer
	deb.log = slog.New(slog.NewTextHandler(&logs, nil))
	path, saved := withPolicyRCD(t, adminPolicy)
	dir := filepath.Dir(path)
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o755) }) //nolint:errcheck // for TempDir's removal
	seen := runsSeeing(t, nil)
	if _, err := deb.pkg(ctx, &PkgRequest{Action: "install", Packages: []string{"php8.4-redis"}, KeepFPM: []string{"8.4"}}); err != nil || len(*seen) != 1 {
		t.Fatalf("install: %v, %d runs", err, len(*seen))
	}
	if run := (*seen)[0]; len(keptBy(run.env)) != 0 || run.policy != adminPolicy || run.saved != "" {
		t.Errorf("without the policy in place: %v, policy-rc.d %q, aside %q", keptBy(run.env), run.policy, run.saved)
	}
	if contentOf(t, path) != adminPolicy || contentOf(t, saved) != "" {
		t.Error("the administrator's policy-rc.d moved")
	}
	if !strings.Contains(logs.String(), "the panel's policy-rc.d is not in place") {
		t.Errorf("the log does not say why:\n%s", logs.String())
	}

	el := withTrees(t, policyServer(t, alma9))
	path, _ = withPolicyRCD(t, PolicyRCD)
	seen = runsSeeing(t, nil)
	if _, err := el.pkg(ctx, &PkgRequest{Action: "install", Packages: []string{"git"}}); err != nil || len(*seen) != 1 {
		t.Fatalf("EL: %v, %d runs", err, len(*seen))
	}
	if contentOf(t, path) != PolicyRCD {
		t.Error("EL: a policy-rc.d was put back")
	}
}

// Keeping php-fpm running is for an install or an upgrade of a branch's
// packages on Debian and Ubuntu, of branches the panel knows: a removal
// would leave a master on a binary that is gone, EL's packages ask no
// policy-rc.d, and anything but a branch never reaches the policy's
// environment. All of it is refused before anything runs. The policy's
// paths and variable are reachable through no tool, nor as a package.
func TestPkgKeepFPMRefusals(t *testing.T) {
	ctx := context.Background()
	deb := withTrees(t, policyServer(t, debian13))
	el := withTrees(t, policyServer(t, alma9))
	withPolicyRCD(t, "")
	seen := runsSeeing(t, nil)
	for _, c := range []struct {
		s      *Server
		req    PkgRequest
		status int
	}{
		{deb, PkgRequest{Action: "remove", Packages: []string{"php8.4-redis"}, KeepFPM: []string{"8.4"}}, http.StatusForbidden},
		{deb, PkgRequest{Action: "update-index", KeepFPM: []string{"8.4"}}, http.StatusForbidden},
		{deb, PkgRequest{Action: "query", Packages: []string{"php8.4-fpm"}, KeepFPM: []string{"8.4"}}, http.StatusForbidden},
		{el, PkgRequest{Action: "install", Packages: []string{"php84-php-pecl-redis6"}, KeepFPM: []string{"8.4"}}, http.StatusForbidden},
		{el, PkgRequest{Action: "upgrade", Packages: []string{"php84-php-fpm"}, KeepFPM: []string{"8.4"}}, http.StatusForbidden},
		{deb, PkgRequest{Action: "install", Packages: []string{"php8.4-redis"}, KeepFPM: []string{"9.9"}}, http.StatusBadRequest},
		{deb, PkgRequest{Action: "install", Packages: []string{"php8.4-redis"}, KeepFPM: []string{""}}, http.StatusBadRequest},
		{deb, PkgRequest{Action: "install", Packages: []string{"php8.4-redis"}, KeepFPM: []string{"8.4 nginx"}}, http.StatusBadRequest},
		{deb, PkgRequest{Action: "install", Packages: []string{"php8.4-redis"}, KeepFPM: []string{"php8.4-fpm"}}, http.StatusBadRequest},
		{deb, PkgRequest{Action: "install", Packages: []string{"php8.4-redis"}, KeepFPM: []string{"8.4", "../8.4"}}, http.StatusBadRequest},
	} {
		_, err := c.s.pkg(ctx, &c.req)
		var ae *Error
		if !errors.As(err, &ae) || ae.Status != c.status {
			t.Errorf("%s %s %v keeping %q: want %d, got %v", c.s.profile.Family(), c.req.Action, c.req.Packages, c.req.KeepFPM, c.status, err)
		}
	}
	if len(*seen) != 0 {
		t.Errorf("%d runs of the package manager after refusals", len(*seen))
	}
	for _, req := range []PkgRequest{
		{Action: "install", Packages: []string{KeepFPMEnv + "=php8.4-fpm"}},
		{Action: "install", Packages: []string{"/usr/sbin/policy-rc.d"}},
	} {
		if _, err := deb.pkg(ctx, &req); err == nil {
			t.Errorf("install %v: accepted", req.Packages)
		}
	}
	for _, c := range []*toolCall{
		{name: "phpenmod", args: []string{"-v", "8.4", "redis"}, env: []string{KeepFPMEnv + "=php8.4-fpm"}, mode: modeTool},
		{name: "apt-get", args: []string{"install", "php8.4-redis"}, mode: modeTool},
		{name: "dpkg", args: []string{"--configure", "-a"}, mode: modeTool},
		{name: "invoke-rc.d", args: []string{"php8.4-fpm", "restart"}, mode: modeTool},
		{name: "deb-systemd-invoke", args: []string{"restart", "php8.4-fpm.service"}, mode: modeTool},
		{name: "policy-rc.d", args: []string{"php8.4-fpm", "restart"}, mode: modeTool},
		{name: "/usr/sbin/policy-rc.d", args: []string{"php8.4-fpm", "restart"}, mode: modeTool},
		{name: "/usr/sbin/policy-rc.d.monopanel-saved", args: []string{"php8.4-fpm", "restart"}, mode: modeTool},
		{name: "mv", args: []string{"/usr/sbin/policy-rc.d.monopanel-saved", "/usr/sbin/policy-rc.d"}, mode: modeTool},
	} {
		if plan, err := deb.planTool(c); err == nil {
			plan.close()
			t.Errorf("%s %v with %v: allowed", c.name, c.args, c.env)
		}
	}
}
