package api

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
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
