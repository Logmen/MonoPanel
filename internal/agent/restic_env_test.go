package agent

import (
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// The two variables of restic's that name certificates take files with
// certificates which an administrator put where nobody else can, and nothing
// else: root reads them. The refusal does not tell what is there.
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
		if agentStatus(err) != http.StatusForbidden || !strings.HasPrefix(err.Error(), name+" \""+p+"\" is not allowed: it has to be a file with ") {
			t.Errorf("%s: %v", env, err)
		}
	}
	// Whose file it is counts where others can put theirs.
	trust := &dirTrust{rootUID: 0, strict: true}
	for _, c := range []struct {
		dirMode, dirUID, fileUID uint32
		want                     bool
	}{
		{0o755, 0, 0, true}, {0o755, 0, 1001, true}, // root moved an account's file there
		{0o1777, 0, 0, true}, {0o1777, 0, 1001, false},
		{0o1771, 0, 0, true}, {0o1771, 0, 992, false}, // the run directory and the API
		{0o755, 1001, 0, false}, {0o777, 0, 0, false},
	} {
		if got := trust.rootPut(&unix.Stat_t{Mode: c.dirMode, Uid: c.dirUID}, &unix.Stat_t{Uid: c.fileUID}); got != c.want {
			t.Errorf("uid %d's file in uid %d's directory %#o: %v", c.fileUID, c.dirUID, c.dirMode, got)
		}
	}
}
