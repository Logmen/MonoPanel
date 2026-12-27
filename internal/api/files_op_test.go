package api

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// size always carries its value — 0 for an empty directory was dropped by
// omitempty and looked like the {"ok": true} of anything else — and a
// missing path is the helper's error, not 0. extract passes on what the
// helper made and skipped.
func TestFilesOpSizeAndExtractResults(t *testing.T) {
	f := newSiteFixture(t)
	f.agent.RunAsHook = func(req agent.RunAsUserRequest) *agent.RunAsUserResponse {
		out := func(s string) *agent.RunAsUserResponse {
			return &agent.RunAsUserResponse{StdoutBase64: base64.StdEncoding.EncodeToString([]byte(s))}
		}
		switch strings.Join(req.Args, " ") {
		case "size data/empty":
			return out("0\n")
		case "size data/gone":
			return &agent.RunAsUserResponse{ExitCode: 1, Stderr: "Error: lstat /var/www/alex/data/gone: no such file or directory"}
		case "extract data/a.tar.gz data/x":
			return out(`{"files":3,"dirs":1,"skipped_links":2,"skipped_other":0}` + "\n")
		case "extract data/slip.zip data/y":
			return &agent.RunAsUserResponse{ExitCode: 1, Stderr: "Error: archive entry escapes destination: ../../escape.txt"}
		}
		return nil
	}
	var res apitypes.FileOpResult
	status, body := f.raw(http.MethodPost, "/files/op", map[string]any{"user": "alex", "op": "size", "path": "data/empty"})
	if status != http.StatusOK || !strings.Contains(body, `"value":0`) {
		t.Errorf("size of an empty directory: %d %s", status, body)
	}
	status, body = f.raw(http.MethodPost, "/files/op", map[string]any{"user": "alex", "op": "size", "path": "data/gone"})
	if status != http.StatusUnprocessableEntity || !strings.Contains(body, "no such file or directory") {
		t.Errorf("size of a missing path: %d %s", status, body)
	}
	f.call(http.MethodPost, "/files/op", map[string]any{"user": "alex", "op": "extract", "path": "data/a.tar.gz", "dest": "data/x"}, http.StatusOK, &res)
	if res.Value == nil || *res.Value != 3 || res.Extract == nil || res.Extract.SkippedLinks != 2 || res.Extract.Dirs != 1 {
		t.Errorf("extract: %+v %+v", res, res.Extract)
	}
	status, body = f.raw(http.MethodPost, "/files/op", map[string]any{"user": "alex", "op": "extract", "path": "data/slip.zip", "dest": "data/y"})
	if status != http.StatusUnprocessableEntity || !strings.Contains(body, "escapes destination") {
		t.Errorf("a refused archive: %d %s", status, body)
	}
	status, body = f.raw(http.MethodPost, "/files/op", map[string]any{"user": "alex", "op": "mkdir", "path": "data/new"})
	if status != http.StatusOK || strings.Contains(body, "value") {
		t.Errorf("mkdir has no value: %d %s", status, body)
	}
}

// What an archive leaves behind on SELinux is labelled as the account's
// process made it, after its directory: root goes nowhere on the word of the
// destination, which may lead through the account's own links. Neither after
// an extract nor after one that stopped half-way.
func TestExtractHasRootRelabelNothing(t *testing.T) {
	withOSRelease(t, "ID=almalinux\nVERSION_ID=9.6\nID_LIKE=\"rhel centos fedora\"\n")
	f := newSiteFixture(t)
	f.agent.RunAsHook = func(req agent.RunAsUserRequest) *agent.RunAsUserResponse {
		switch strings.Join(req.Args, " ") {
		case "extract data/a.tar data/www/x":
			return &agent.RunAsUserResponse{StdoutBase64: base64.StdEncoding.EncodeToString([]byte(`{"files":0,"dirs":0,"skipped_links":0,"skipped_other":0}`))}
		case "extract data/half.tar data/www/x":
			return &agent.RunAsUserResponse{ExitCode: 1, Stderr: "Error: unexpected EOF (2 files were extracted before the error)"}
		}
		return nil
	}
	before := len(f.agent.Tools())
	for archive, want := range map[string]int{"data/a.tar": http.StatusOK, "data/half.tar": http.StatusUnprocessableEntity} {
		if status, body := f.raw(http.MethodPost, "/files/op", map[string]any{"user": "alex", "op": "extract", "path": archive, "dest": "data/www/x"}); status != want {
			t.Errorf("extract %s: %d %s", archive, status, body)
		}
	}
	if tools := f.agent.Tools()[before:]; len(tools) != 0 {
		t.Errorf("root was asked for %+v", tools)
	}
}

// The journal tells what an operation did, not only where it began: all the
// paths of a removal, where a move or an extraction went, and one that failed
// after it had done a part of its work.
func TestFilesOpAuditNamesEveryPath(t *testing.T) {
	f := newSiteFixture(t)
	f.agent.RunAsHook = func(req agent.RunAsUserRequest) *agent.RunAsUserResponse {
		switch strings.Join(req.Args, " ") {
		case "extract /a.zip /data":
			return &agent.RunAsUserResponse{StdoutBase64: base64.StdEncoding.EncodeToString([]byte(`{"files":1}`))}
		case "rm /one /data", "mv /gone /x":
			return &agent.RunAsUserResponse{ExitCode: 1, Stderr: "Error: refused"}
		}
		return nil
	}
	many := make([]string, 200)
	for i := range many {
		many[i] = "/f" + strconv.Itoa(i)
	}
	for _, c := range []struct {
		body   map[string]any
		status int
		want   string // the newest entry
	}{
		{map[string]any{"op": "rm", "path": "/a", "paths": []string{"/b", "/c"}}, http.StatusOK, `files.rm alex:/a ok {"count":3,"paths":["/a","/b","/c"]}`},
		{map[string]any{"op": "rm", "path": "/only"}, http.StatusOK, `files.rm alex:/only ok {}`},
		{map[string]any{"op": "rm", "path": "/one", "paths": []string{"/data"}}, http.StatusUnprocessableEntity, `files.rm alex:/one error {"count":2,"paths":["/one","/data"]}`},
		{map[string]any{"op": "mv", "path": "/a", "dest": "/b"}, http.StatusOK, `files.mv alex:/a ok {"dest":"/b"}`},
		{map[string]any{"op": "mv", "path": "/gone", "dest": "/x"}, http.StatusUnprocessableEntity, `files.mv alex:/a ok {"dest":"/b"}`},
		{map[string]any{"op": "extract", "path": "/a.zip", "dest": "/data"}, http.StatusOK, `files.extract alex:/a.zip ok {"dest":"/data"}`},
		{map[string]any{"op": "chmod", "path": "/a", "mode": "640"}, http.StatusOK, `files.chmod alex:/a ok {"mode":"640"}`},
	} {
		c.body["user"] = "alex"
		if status, body := f.raw(http.MethodPost, "/files/op", c.body); status != c.status {
			t.Errorf("%v: %d %s", c.body, status, body)
			continue
		}
		if got := newestAudit(t, f); got != c.want {
			t.Errorf("%v:\n got %s\nwant %s", c.body, got, c.want)
		}
	}
	f.call(http.MethodPost, "/files/op", map[string]any{"user": "alex", "op": "rm", "path": "/first", "paths": many}, http.StatusOK, nil)
	if got := newestAudit(t, f); !strings.Contains(got, `"count":201`) || !strings.Contains(got, `"/f48"]`) {
		t.Errorf("a long list is cut and counted: %s", got)
	}
}

// newestAudit is the last entry of the journal on one line.
func newestAudit(t *testing.T, f *siteFixture) string {
	t.Helper()
	log, err := f.db.ListAudit(f.ctx, store.AuditFilter{Limit: 1})
	if err != nil || len(log) != 1 {
		t.Fatalf("the journal: %+v %v", log, err)
	}
	details, err := json.Marshal(log[0].Details)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join([]string{log[0].Action, log[0].Target, log[0].Result, string(details)}, " ")
}

// A name that begins with a dash is a file's, not an option of the helper.
func TestFilesOpTakesNamesWithADash(t *testing.T) {
	f := newSiteFixture(t)
	f.agent.Reset()
	for _, body := range []map[string]any{
		{"op": "rm", "path": "--help", "paths": []string{"-x", "data/-y"}},
		{"op": "mkdir", "path": "-new"},
		{"op": "touch", "path": "-n.txt"},
		{"op": "mv", "path": "-a", "dest": "--b"},
		{"op": "chmod", "path": "-a", "mode": "600"},
	} {
		body["user"] = "alex"
		f.call(http.MethodPost, "/files/op", body, http.StatusOK, nil)
	}
	f.raw(http.MethodGet, "/files?user=alex&path=-dir", nil)
	var got []string
	for _, r := range f.agent.RunAs() {
		got = append(got, strings.Join(r.Args, " "))
	}
	if want := "rm /--help /-x data/-y|mkdir /-new|touch /-n.txt|mv /-a /--b|chmod 600 /-a|list /-dir"; strings.Join(got, "|") != want {
		t.Errorf("the helper was asked for\n%s\nwant\n%s", strings.Join(got, "|"), want)
	}
}
