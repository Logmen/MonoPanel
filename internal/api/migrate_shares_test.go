package api

import (
	"archive/tar"
	"bytes"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// A folder a site of another account shares with this one is mounted in its
// home. Its files belong to that site: the account that moves does not take
// them along, and both sides say what stays.
func TestMigrationLeavesSharedFolders(t *testing.T) {
	f := newSiteFixture(t)
	f.createSite(map[string]any{"domain": "shop.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	var ref struct {
		JobID int64 `json:"job_id"`
	}
	for _, u := range []struct {
		login string
		shell bool
	}{{"guest", false}, {"dev", true}} {
		f.call(http.MethodPost, "/users", map[string]any{"login": u.login, "password": "made-up-password-1", "role": "user", "shell": u.shell}, http.StatusAccepted, &ref)
		f.waitJob(ref.JobID)
		f.call(http.MethodPost, "/users/"+u.login+"/shares", map[string]any{"site": "shop.example.com", "path": "upload/kaspy"}, http.StatusCreated, nil)
	}
	f.agent.ToolHook = func(req agent.ToolRequest) *agent.ToolResponse {
		if req.Name == "du" {
			size := "1000"
			if strings.HasSuffix(req.Args[1], "/kaspy") {
				size = "300"
			}
			return &agent.ToolResponse{Output: size + "\t" + req.Args[1] + "\n"}
		}
		return nil
	}
	for _, c := range []struct {
		login    string
		excluded bool
		bytes    int64
		note     bool
	}{{"guest", true, 700, true}, {"dev", false, 1000, true}, {"alex", false, 1000, false}} {
		var grant struct {
			Token string `json:"token"`
		}
		f.call(http.MethodPost, "/migrate/grant", map[string]any{"scope": "user:" + c.login}, http.StatusCreated, &grant)
		if got := f.bearerGet(grant.Token, "/migrate/files?scope=user:"+c.login+"&part=home"); got != http.StatusOK {
			t.Fatalf("%s: %d", c.login, got)
		}
		streams := f.agent.Streams()
		args := streams[len(streams)-1].Args
		if got := slices.Contains(args, "--exclude=./kaspy"); got != c.excluded || !slices.Contains(args, "--exclude=./data/logs") || args[len(args)-1] != "." {
			t.Errorf("%s: tar %q, want the folder left out: %v", c.login, args, c.excluded)
		}
		var b apitypes.MigrationBundle
		f.call(http.MethodGet, "/migrate/plan?scope=user:"+c.login, nil, http.StatusOK, &b)
		if b.Sizes.FilesBytes != c.bytes {
			t.Errorf("%s: %d bytes to come, want %d", c.login, b.Sizes.FilesBytes, c.bytes)
		}
		if got := hasNote(b.Notes, "kaspy (upload/kaspy of shop.example.com)"); got != c.note {
			t.Errorf("%s: notes %q, want the folder named: %v", c.login, b.Notes, c.note)
		}
	}
	if len(migrateExcludes) != 3 {
		t.Errorf("the list of every home took one home's folder: %q", migrateExcludes)
	}
}

// A panel before this rule sends the folder with the files in it. The
// receiving side knows it by what the panel makes of a shared folder, leaves
// it out whole and says so; what is the account's own arrives.
func TestMigrationLeavesOutAnOlderSourcesSharedFolder(t *testing.T) {
	f := newMigrationTarget(t)
	src := newFakeMonoPanel(t)
	src.plan, src.state = evilBundle(t, false, false), evilBundle(t, false, true)
	src.dump = "-- dump\n"
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	dir := func(name, owner string, mode int64) {
		tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeDir, Mode: mode, Uid: 1001, Gid: 1001, Uname: owner, Gname: owner}) //nolint:errcheck // a buffer
	}
	file := func(name, owner string) {
		tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o640, Size: 1, Uname: owner, Gname: owner}) //nolint:errcheck // a buffer
		tw.Write([]byte("x"))                                                                                            //nolint:errcheck // a buffer
	}
	dir("./", "root", 0o755)
	dir("./data/", "evil", 0o750)
	dir("./data/upload/", "victim", 0o2770) // not where the panel mounts one
	file("./data/upload/own.jpg", "victim")
	dir("./upload/", "victim", 0o2770)
	file("./upload/theirs.jpg", "victim")
	dir("./upload/deep/", "evil", 0o2770)
	file("./upload/deep/theirs.jpg", "evil")
	tw.WriteHeader(&tar.Header{Name: "./linked.jpg", Typeflag: tar.TypeLink, Linkname: "./upload/theirs.jpg", Mode: 0o640}) //nolint:errcheck // a buffer
	dir("./shared-by-me/", "evil", 0o2770)
	file("./shared-by-me/own.jpg", "evil")
	dir("./unpacked/", "", 0o2755) // an owner without a login there: a folder unpacked with foreign ids
	file("./unpacked/own.jpg", "")
	dir("./plain/", "victim", 0o755)
	file("./plain/own.jpg", "victim")
	tw.Close()
	home := buf.String()
	src.home = &home

	var ref struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPost, "/migrate/run", src.request(), http.StatusAccepted, &ref)
	job := f.waitJob(ref.JobID)
	if job.Status != store.JobDone {
		t.Fatalf("the job: %s %s\n%s", job.Status, job.Error, job.Log)
	}
	if !strings.Contains(job.Log, "warning: the folder upload in the home is one the account victim of the source shares with this one") || strings.Count(job.Log, "shares with this one") != 1 {
		t.Errorf("the job log:\n%s", job.Log)
	}
	if !strings.Contains(job.Log, "home: 1 members of the source's archive left out") || !strings.Contains(job.Log, "linked.jpg (a hard link to ./upload/theirs.jpg)") {
		t.Errorf("a hard link into the folder:\n%s", job.Log)
	}
	var names []string
	for _, st := range f.agent.Streams() {
		if st.Direction != "in" || st.Name != "tar" || !strings.Contains(strings.Join(st.Args, " "), "/var/www/evil") {
			continue
		}
		for tr := tar.NewReader(bytes.NewReader(st.Head)); ; {
			h, err := tr.Next()
			if err == io.EOF {
				break
			} else if err != nil {
				t.Fatal(err)
			}
			names = append(names, h.Name)
		}
	}
	want := []string{"./", "./data/", "./data/upload/", "./data/upload/own.jpg", "./shared-by-me/", "./shared-by-me/own.jpg", "./unpacked/", "./unpacked/own.jpg", "./plain/", "./plain/own.jpg"}
	if !slices.Equal(names, want) {
		t.Errorf("unpacked %q, want %q", names, want)
	}
}
