package agent

import (
	"encoding/pem"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// The two variables of restic's that name certificates take files with
// certificates which an administrator put where nobody else can, and nothing
// else: root reads them. The refusal does not tell what is there, but what to
// do.
func TestResticReadsAdministratorsCertificatesAlone(t *testing.T) {
	s := policyServer(t, debian13)
	dir := t.TempDir()
	cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("a certificate")}))
	key := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte("a key")}))
	file := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	link := func(name, target string) string {
		p := filepath.Join(dir, name)
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ca, client := file("ca.crt", "# our CA\n"+cert), file("client.pem", cert+key)
	other, open := file("shadow", "root:$y$j9T$hash:19000:0:99999:7:::\n"), file("open/ca.crt", cert)
	if err := os.Chmod(filepath.Dir(open), 0o777); err != nil {
		t.Fatal(err)
	}
	for _, env := range []string{
		"RESTIC_CACERT=" + ca, "RESTIC_CACERT=" + ca + "," + client, "RESTIC_CACERT=", // as unset
		"RESTIC_CACERT=" + link("system.pem", "ca.crt"), "RESTIC_TLS_CLIENT_CERT=" + client, "RESTIC_TLS_CLIENT_CERT=",
	} {
		got, err := s.resticEnv([]string{"RESTIC_REPOSITORY=/var/backups/x", env})
		if err != nil || !strings.Contains(strings.Join(got, "\n"), env) {
			t.Errorf("%s: %q %v", env, got, err)
		}
	}
	for _, env := range []string{
		"RESTIC_CACERT=" + other, "RESTIC_CACERT=" + ca + "," + other, "RESTIC_CACERT=" + filepath.Join(dir, "gone"), "RESTIC_CACERT=" + dir,
		"RESTIC_CACERT=" + open, "RESTIC_CACERT=" + link("way", other), "RESTIC_CACERT=" + link("loop", "loop"), "RESTIC_CACERT=ca.crt",
		"RESTIC_TLS_CLIENT_CERT=" + ca, "RESTIC_TLS_CLIENT_CERT=" + other,
	} {
		name, p, _ := strings.Cut(env, "=")
		p = p[strings.LastIndexByte(p, ',')+1:]
		_, err := s.resticEnv([]string{"RESTIC_REPOSITORY=/var/backups/x", env})
		if agentStatus(err) != http.StatusForbidden || !strings.HasPrefix(err.Error(), name+" \""+p+"\" is not allowed: it has to be a file with ") || !strings.HasSuffix(err.Error(), "mp backup target set <name> --env "+name+"=<file>") {
			t.Errorf("%s: %v", env, err)
		}
	}
	// Whose file it is counts where others can put theirs.
	trust := &dirTrust{rootUID: 0, strict: true}
	const local, anywhere = "/usr/local/share/ca-certificates", "/srv/ca"
	staff := uint32(1 << 30) // a group of nobody, where the host has no staff
	if g, err := user.LookupGroup("staff"); err == nil {
		n, _ := strconv.ParseUint(g.Gid, 10, 32)
		staff = uint32(n)
	}
	debian := staff != 1<<30
	for _, c := range []struct {
		dir                              string
		dirMode, dirUID, dirGID, fileUID uint32
		want                             bool
	}{
		{anywhere, 0o755, 0, 0, 0, true}, {anywhere, 0o755, 0, 0, 1001, true}, // root moved an account's file there
		{anywhere, 0o1777, 0, 0, 0, true}, {anywhere, 0o1777, 0, 0, 1001, false},
		{anywhere, 0o1771, 0, 0, 0, true}, {anywhere, 0o1771, 0, 0, 992, false}, // the run directory and the API
		{anywhere, 0o755, 1001, 0, 0, false}, {anywhere, 0o777, 0, 0, 0, false}, {anywhere, 0o775, 0, 1001, 0, false},
		// Debian's /usr/local is its administrators', who are in staff.
		{local, 0o2775, 0, staff, 0, debian}, {local, 0o2775, 0, staff, 1001, false}, {local, 0o2777, 0, staff, 0, false},
		{local, 0o2775, 0, 1001, 0, false}, {anywhere, 0o2775, 0, staff, 0, false},
		{anywhere, 0o775, 0, 0, 0, true}, {anywhere, 0o775, 0, 0, 1001, false}, // root's own group
	} {
		if got := trust.rootPut(c.dir, &unix.Stat_t{Mode: c.dirMode, Uid: c.dirUID, Gid: c.dirGID}, &unix.Stat_t{Uid: c.fileUID}); got != c.want {
			t.Errorf("uid %d's file in %s, %d:%d %#o: %v", c.fileUID, c.dir, c.dirUID, c.dirGID, c.dirMode, got)
		}
	}
}

// A check asks whether restic may run with what a backup target gives it: it
// is answered as a run would begin, and nothing runs.
func TestToolCheckRunsNothing(t *testing.T) {
	s := policyServer(t, debian13)
	s.resticCache = filepath.Join(t.TempDir(), "cache")
	ask := func(name string, env ...string) (*ToolResponse, error) {
		return s.tool(t.Context(), &ToolRequest{Name: name, Args: []string{"snapshots", "--json", "--tag", "monopanel"}, Env: append([]string{"RESTIC_REPOSITORY=/var/backups/x", "RESTIC_PASSWORD=x"}, env...), Check: true})
	}
	if res, err := ask("restic"); err != nil || *res != (ToolResponse{}) {
		t.Errorf("a target that is in order: %+v %v", res, err)
	}
	if _, err := os.Stat(s.resticCache); err == nil {
		t.Error("the check prepared a run")
	}
	if _, err := ask("restic", "RESTIC_CACERT=/etc/shadow"); agentStatus(err) != http.StatusForbidden || !strings.Contains(err.Error(), "RESTIC_CACERT") {
		t.Errorf("a target whose certificate is refused: %v", err)
	}
	if _, err := s.tool(t.Context(), &ToolRequest{Name: "nft", Args: []string{"list", "ruleset"}, Check: true}); agentStatus(err) != http.StatusForbidden || !strings.Contains(err.Error(), "a check of nft") {
		t.Errorf("a check of another tool: %v", err)
	}
}
