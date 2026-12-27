package setup

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"monopanel/internal/acme"
	"monopanel/internal/agent"
	"monopanel/internal/agent/confcheck"
	"monopanel/internal/auth"
	"monopanel/internal/config"
	"monopanel/internal/mailpolicy"
	"monopanel/internal/store"
	"monopanel/internal/systemd"
)

// mp setup makes the panel's certificate as root in the API's own data
// directory: a symlink the API left there in place of the key is replaced,
// never written through, and the pair is made again; plain files stay.
func TestSelfSignedReplacesAPlantedSymlink(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	tls := filepath.Join(cfg.DataDir, "tls")
	if err := os.Mkdir(tls, 0o700); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(t.TempDir(), "shadow")
	if err := os.WriteFile(victim, []byte("root:x:0:0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cert, key := cfg.TLSCertPath(), cfg.TLSKeyPath()
	if err := os.Symlink(victim, key); err != nil {
		t.Fatal(err)
	}
	created, remade, err := ensureSelfSigned(cfg, cert, key, []string{"panel.example.com"})
	if err != nil || !created || remade {
		t.Fatalf("created=%v remade=%v err=%v", created, remade, err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "root:x:0:0\n" {
		t.Fatalf("written through the symlink: %q", b)
	}
	for _, p := range []string{cert, key} {
		st, err := os.Lstat(p)
		if err != nil || !st.Mode().IsRegular() {
			t.Fatalf("%s: %v %v", p, st, err)
		}
	}
	if st, _ := os.Stat(key); st.Mode().Perm() != 0o600 {
		t.Errorf("the key: mode %v", st.Mode())
	}
	before, _ := os.ReadFile(key)
	if created, remade, err := ensureSelfSigned(cfg, cert, key, []string{"panel.example.com"}); err != nil || created || remade {
		t.Fatalf("again: created=%v remade=%v err=%v", created, remade, err)
	}
	if after, _ := os.ReadFile(key); string(after) != string(before) {
		t.Error("an existing key was replaced")
	}
}

// The host's address changed (new.qaj.kz, 2026-11: the sites were moved
// to another IP, and the panel's certificate went on naming the old one):
// mp setup makes the panel's own self-signed certificate again for the
// names it has now, through the same safe path. A certificate somebody put
// there in its place is never replaced.
func TestSelfSignedMadeAgainForTheHostsNames(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	if err := os.Mkdir(filepath.Join(cfg.DataDir, "tls"), 0o700); err != nil {
		t.Fatal(err)
	}
	cert, key := cfg.TLSCertPath(), cfg.TLSKeyPath()
	if _, _, err := ensureSelfSigned(cfg, cert, key, []string{"panel.example.com", "203.0.113.163"}); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(cert)
	created, remade, err := ensureSelfSigned(cfg, cert, key, []string{"panel.example.com", "203.0.113.162"})
	if err != nil || created || !remade {
		t.Fatalf("created=%v remade=%v err=%v", created, remade, err)
	}
	after, _ := os.ReadFile(cert)
	if string(after) == string(before) {
		t.Fatal("the certificate was not made again")
	}
	info, err := acme.ParseCertificatePEM(after)
	if err != nil || !slices.Contains(info.Names, "203.0.113.162") || slices.Contains(info.Names, "203.0.113.163") {
		t.Fatalf("names %v (%v)", info.Names, err)
	}
	if st, _ := os.Stat(key); st.Mode().Perm() != 0o600 {
		t.Errorf("the key: mode %v", st.Mode())
	}
	if _, remade, _ := ensureSelfSigned(cfg, cert, key, []string{"panel.example.com", "203.0.113.162"}); remade {
		t.Error("made again with the same names")
	}

	// A place the administrator chose: the panel's own certificate there is
	// made again in place; one of anybody else's stays as it is.
	dir := t.TempDir()
	cfg.Web.TLSCert, cfg.Web.TLSKey = filepath.Join(dir, "admin.crt"), filepath.Join(dir, "admin.key")
	if err := acme.WriteSelfSigned(cfg.Web.TLSCert, cfg.Web.TLSKey, []string{"old.example.com"}); err != nil {
		t.Fatal(err)
	}
	if created, remade, err := ensureSelfSigned(cfg, cfg.TLSCertPath(), cfg.TLSKeyPath(), []string{"panel.example.com"}); err != nil || created || !remade {
		t.Fatalf("the panel's own in the administrator's place: created=%v remade=%v err=%v", created, remade, err)
	}
	adminCert, adminKey := foreignCert(t, "panel.example.com")
	if err := os.WriteFile(cfg.Web.TLSCert, adminCert, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.Web.TLSKey, adminKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if created, remade, err := ensureSelfSigned(cfg, cfg.TLSCertPath(), cfg.TLSKeyPath(), []string{"panel.example.com", "203.0.113.9"}); err != nil || created || remade {
		t.Fatalf("an administrator's certificate: created=%v remade=%v err=%v", created, remade, err)
	}
	if b, _ := os.ReadFile(cfg.Web.TLSCert); string(b) != string(adminCert) {
		t.Error("an administrator's certificate was replaced")
	}
}

// mp setup says that the self-signed certificate was made again (its
// fingerprint changed) only when the panel serves it: not behind a valid
// certificate of the hostname's own name, nor behind an administrator's
// wildcard in the database that covers the hostname, which the API serves
// the same way.
func TestSelfSignedRemadeLineOnlyWhenServed(t *testing.T) {
	ctx := context.Background()
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.Web.Hostname = "panel.wild.example.com"
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() }) //nolint:errcheck // a test database
	if line := selfSignedRemadeLine(ctx, cfg, db, "/var/lib/monopanel/tls/panel.crt"); !strings.Contains(line, "/var/lib/monopanel/tls/panel.crt") {
		t.Fatalf("the fallback is served, and setup says nothing: %q", line)
	}
	dir := t.TempDir()
	cp, kp := filepath.Join(dir, "w.pem"), filepath.Join(dir, "wk.pem")
	cert, key := foreignCert(t, "*.wild.example.com")
	if err := os.WriteFile(cp, cert, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kp, key, 0o600); err != nil {
		t.Fatal(err)
	}
	until := time.Now().Add(24 * time.Hour)
	if err := db.UpsertCertificate(ctx, &store.Certificate{Name: "wild.example.com", Names: []string{"*.wild.example.com"}, Kind: store.CertKindCustom, Status: store.CertValid,
		CertPath: cp, KeyPath: kp, NotAfter: &until}); err != nil {
		t.Fatal(err)
	}
	if line := selfSignedRemadeLine(ctx, cfg, db, "/var/lib/monopanel/tls/panel.crt"); line != "" {
		t.Errorf("behind a covering wildcard: %q", line)
	}
	cfg.Web.Hostname = "panel.example.com"
	if line := selfSignedRemadeLine(ctx, cfg, db, "x"); line == "" {
		t.Error("a wildcard that does not cover the hostname hides the line")
	}
	own := filepath.Join(cfg.DataDir, "certs", "panel.example.com")
	if err := os.MkdirAll(own, 0o700); err != nil {
		t.Fatal(err)
	}
	cert, key = foreignCert(t, "panel.example.com")
	if err := os.WriteFile(filepath.Join(own, "fullchain.pem"), cert, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(own, "privkey.pem"), key, 0o600); err != nil {
		t.Fatal(err)
	}
	if line := selfSignedRemadeLine(ctx, cfg, db, "x"); line != "" {
		t.Errorf("behind the hostname's own certificate: %q", line)
	}
}

// foreignCert is a self-signed certificate the panel did not make.
func foreignCert(t *testing.T, names ...string) (cert, key []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: names[0], Organization: []string{"Example Ops"}}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	k, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: k})
}

// The database and its journals are opened by name as root: anything but a
// plain file there stops mp setup.
func TestDBFilesMustBePlain(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "panel.db")
	if err := checkDBFiles(db); err != nil {
		t.Fatalf("no database yet: %v", err)
	}
	if err := os.WriteFile(db, nil, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := checkDBFiles(db); err != nil {
		t.Fatalf("a plain database: %v", err)
	}
	if err := os.Symlink(filepath.Join(t.TempDir(), "elsewhere"), db+"-wal"); err != nil {
		t.Fatal(err)
	}
	if err := checkDBFiles(db); err == nil {
		t.Fatal("a symlinked journal was accepted")
	}
}

// mp setup writes the units the package ships, word for word: an install
// from the binary alone and one from the package behave the same.
func TestUnitsAreThePackages(t *testing.T) {
	units := map[string]string{
		"monopanel-agent.service":   unitText(agentUnit, "/usr/bin/monopanel"),
		"monopanel-api.service":     fmt.Sprintf(apiUnit, "/usr/bin/monopanel"),
		"monopanel-api.socket":      apiSocketUnit,
		"monopanel-apache@.service": apacheUnit,
		mailPolicyUnitName:          fmt.Sprintf(mailPolicyUnit, "/usr/bin/monopanel"),
		mailPolicyUnixName:          mailPolicyUnixSocketUnit,
		mailPolicyInetName:          mailPolicyInetSocketUnit,
		mailGuardUnitName:           unitText(mailGuardUnit, "/usr/bin/monopanel"),
		localGuardUnitName:          unitText(localGuardUnit, "/usr/bin/monopanel"),
		nftablesDropInName:          nftablesDropIn,
	}
	fpm := accountFPMUnits()
	for _, u := range fpm {
		units[u.name] = u.text
	}
	for file, want := range units {
		b, err := os.ReadFile(filepath.Join("..", "..", "packaging", "systemd", file))
		if err != nil {
			t.Fatal(err)
		}
		if string(b) != want {
			t.Errorf("packaging/systemd/%s differs from mp setup's:\n%s\n---\n%s", file, b, want)
		}
	}
	nfpm, err := os.ReadFile(filepath.Join("..", "..", "packaging", "nfpm.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(nfpm), "src: ./packaging/systemd/monopanel-api.socket\n    dst: /usr/lib/systemd/system/monopanel-api.socket\n") {
		t.Error("the package does not ship monopanel-api.socket")
	}
	if !strings.Contains(string(nfpm), "src: ./packaging/systemd/monopanel-apache@.service\n    dst: /usr/lib/systemd/system/monopanel-apache@.service\n") {
		t.Error("the package does not ship monopanel-apache@.service")
	}
	shipped := []string{mailPolicyUnitName, mailPolicyUnixName, mailPolicyInetName, mailGuardUnitName, localGuardUnitName, nftablesDropInName}
	for _, u := range fpm {
		shipped = append(shipped, u.name)
	}
	for _, u := range shipped {
		if !strings.Contains(string(nfpm), "src: ./packaging/systemd/"+u+"\n    dst: /usr/lib/systemd/system/"+u+"\n") {
			t.Errorf("the package does not ship %s", u)
		}
	}
	if !strings.Contains(string(nfpm), "\n  postremove: ./packaging/scripts/postremove.sh\n") {
		t.Error("the package has no postremove script: going back below 0.9.0 would leave postfix waiting for the mail policy")
	}
	// The mail policy runs as its own user, fenced, with no capability, in
	// the host's network namespace (it reads /proc/net/tcp), on the
	// listener its socket unit holds — no RuntimeDirectory, which a stop
	// would take away with the socket in it.
	for _, line := range []string{"\nUser=monopanel-mail\n", "\nNoNewPrivileges=yes\n", "\nProtectSystem=strict\n", "\nProtectHome=yes\n", "\nPrivateTmp=yes\n",
		"\nCapabilityBoundingSet=\n", "\nRestart=always\n", "\nStartLimitIntervalSec=0\n", "\nMemoryMax=256M\n", "\nBefore=postfix.service postfix@-.service\n"} {
		if !strings.Contains(mailPolicyUnit, line) {
			t.Errorf("the mail policy's unit lacks %q", line)
		}
	}
	if strings.Contains(mailPolicyUnit, "\nPrivateNetwork=") || strings.Contains(mailPolicyUnit, "\nUser=root") || strings.Contains(mailPolicyUnit, "\nRuntimeDirectory=") {
		t.Error("the mail policy's unit must see the host's network, run as its own user and leave its socket to the socket unit")
	}
	// PID 1 holds the policy's listener, also while the service restarts:
	// on EL no account can take the port in between (review r1 F2, r3 F2);
	// no rate limit closes it; Debian's socket is postfix's own.
	for unit, lines := range map[string][]string{
		mailPolicyInetSocketUnit: {"\nListenStream=127.0.0.1:8890\n", "\nService=monopanel-mailpolicy.service\n", "\nTriggerLimitIntervalSec=0\n", "\nWantedBy=sockets.target\n"},
		mailPolicyUnixSocketUnit: {"\nListenStream=/var/spool/postfix/private/monopanel-mailpolicy\n", "\nSocketUser=postfix\n", "\nSocketGroup=postfix\n", "\nSocketMode=0600\n", "\nService=monopanel-mailpolicy.service\n", "\nTriggerLimitIntervalSec=0\n"},
		// EL's guard loads its table before the network and the accounts'
		// processes, and before opendkim and postfix (review r1 F1).
		mailGuardUnit: {"\nType=oneshot\n", "\nRemainAfterExit=yes\n", "\nExecStart=%s mail-guard\n", "\nExecReload=%s mail-guard\n", "\nExecStop=%s mail-guard --remove\n", "\nDefaultDependencies=no\n", "\nBefore=network-pre.target opendkim.service postfix.service monopanel-mailpolicy-inet.socket shutdown.target\n",
			"\nAfter=local-fs.target nftables.service\n", "\nReloadPropagatedFrom=nftables.service\n"},
		// So does the guard of the services the accounts share, and cron,
		// which waits for no network, starts after it.
		localGuardUnit: {"\nType=oneshot\n", "\nRemainAfterExit=yes\n", "\nExecStart=%s local-guard\n", "\nExecReload=%s local-guard\n", "\nExecStop=%s local-guard --remove\n", "\nDefaultDependencies=no\n", "\nBefore=network-pre.target memcached.service sphinxsearch.service monopanel-sphinx.service cron.service crond.service shutdown.target\n",
			"\nAfter=local-fs.target nftables.service\n", "\nReloadPropagatedFrom=nftables.service\n"},
	} {
		for _, line := range lines {
			if !strings.Contains(unit, line) {
				t.Errorf("unit lacks %q:\n%s", line, unit)
			}
		}
	}
	// nftables.service empties every table when it starts: the units that
	// load one of the panel's are asked to load it again after it, without
	// waiting for them (they come after it, so it would wait for itself),
	// and only those that are active. None is PartOf= it: with firewalld,
	// whose unit conflicts with it on EL, the boot would leave firewalld out,
	// and a stop of it, running or not, would take the guards' tables away.
	if !strings.Contains(nftablesDropIn, "\n[Service]\nExecStartPost=-/usr/bin/systemctl --no-block try-reload-or-restart monopanel-firewall.service "+localGuardUnitName+" "+mailGuardUnitName+"\n") {
		t.Errorf("nftables.service does not have the panel's tables loaded again:\n%s", nftablesDropIn)
	}
	for _, unit := range []string{mailGuardUnit, localGuardUnit} {
		if strings.Contains(unit, "\nPartOf=") || strings.Contains(unit, "\nBindsTo=") {
			t.Errorf("a guard stops with another unit:\n%s", unit)
		}
	}
	if !strings.HasSuffix(mailpolicy.SocketPath, "/monopanel-mailpolicy") || !strings.Contains(mailPolicyUnixSocketUnit, "\nListenStream="+mailpolicy.SocketPath+"\n") || !strings.Contains(mailPolicyInetSocketUnit, "\nListenStream="+mailpolicy.TCPAddress+"\n") {
		t.Error("the socket units listen elsewhere than mailpolicy's listeners")
	}
	// An account's Apache stops gracefully: SIGWINCH to the parent alone,
	// which lets the requests in flight finish, bounded by the timeout.
	for _, line := range []string{"\nKillMode=mixed\n", "\nKillSignal=SIGWINCH\n", "\nTimeoutStopSec=60\n", "\nExecReload=/bin/kill -USR1 $MAINPID\n"} {
		if !strings.Contains(apacheUnit, line) {
			t.Errorf("the Apache unit lacks %q", line)
		}
	}
	// The API wants its socket and does not require it; the socket listens
	// where :8443 would, on every address and both families.
	for _, line := range []string{"\nWants=monopanel-api.socket\n", "\nAfter=monopanel-api.socket\n", "\nStartLimitIntervalSec=0\n"} {
		if !strings.Contains(apiUnit, line) {
			t.Errorf("the API unit lacks %q", line)
		}
	}
	if strings.Contains(apiUnit, "Requires=monopanel-api.socket") || strings.Contains(apiUnit, "BindsTo=") {
		t.Error("the API unit must not depend on its socket hard")
	}
	for _, line := range []string{"\nListenStream=8443\n", "\nAccept=no\n", "\nBindIPv6Only=both\n", "\nFreeBind=yes\n", "\nWantedBy=sockets.target\n"} {
		if !strings.Contains(apiSocketUnit, line) {
			t.Errorf("the socket unit lacks %q", line)
		}
	}
}

// The units go in when they are missing, or all of them with
// --install-units; a unit the administrator has is left alone. The
// socket's drop-in follows web.listen and is not written again unchanged.
// This is an install without the package: packaged holds none of its units.
func TestInstallUnitsWritesTheSocket(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "system")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	packaged := t.TempDir()
	mine := "[Service]\nExecStart=/opt/monopanel api\n"
	if err := os.WriteFile(filepath.Join(dir, apiService), []byte(mine), 0o644); err != nil {
		t.Fatal(err)
	}
	reloads := 0
	reload := func(context.Context) error { reloads++; return nil }
	cfg := config.Default()
	cfg.Web.Listen = "203.0.113.5:9443"
	install := func(force bool) unitsResult {
		t.Helper()
		res, err := installUnits(ctx, dir, packaged, cfg, "/usr/bin/monopanel", force, reload)
		if err != nil || len(res.Removed)+len(res.Shadowing) > 0 || res.PruneErr != nil {
			t.Fatalf("without the package nothing is a copy of its units: %+v %v", res, err)
		}
		return res
	}

	res := install(false)
	if res.SocketErr != nil || !slices.Equal(res.Wrote, append([]string{agentService, apiSocket, apacheUnitName, mailPolicyUnitName, mailPolicyUnixName, mailPolicyInetName, mailGuardUnitName, localGuardUnitName, nftablesDropInName}, fpmTemplates()...)) || !res.Moved || reloads != 2 {
		t.Fatalf("first: %+v, %d reloads", res, reloads)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, agentService)); string(b) != unitText(agentUnit, "/usr/bin/monopanel") {
		t.Fatalf("the agent's unit:\n%s", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, apiSocket)); string(b) != apiSocketUnit {
		t.Fatalf("the socket unit:\n%s", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, apiService)); string(b) != mine {
		t.Fatalf("the administrator's unit was replaced:\n%s", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "nftables.service.d", "monopanel.conf")); string(b) != nftablesDropIn {
		t.Fatalf("the drop-in of nftables.service:\n%s", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "monopanel-api.socket.d", "listen.conf")); !strings.HasSuffix(string(b), "\nListenStream=\nListenStream=203.0.113.5:9443\n") {
		t.Fatalf("the drop-in:\n%s", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "monopanel-api.service.d", "socket.conf")); !strings.Contains(string(b), "\nWants=monopanel-api.socket\n") {
		t.Fatalf("the API's drop-in:\n%s", b)
	}

	if res := install(false); res.SocketErr != nil || len(res.Wrote) != 0 || res.Moved || reloads != 2 {
		t.Fatalf("again: %+v, %d reloads", res, reloads)
	}
	if res := install(true); res.SocketErr != nil || !slices.Equal(res.Wrote, append([]string{agentService, apiSocket, apiService, apacheUnitName, mailPolicyUnitName, mailPolicyUnixName, mailPolicyInetName, mailGuardUnitName, localGuardUnitName, nftablesDropInName}, fpmTemplates()...)) {
		t.Fatalf("--install-units: %+v", res)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, apiService)); string(b) != fmt.Sprintf(apiUnit, "/usr/bin/monopanel") {
		t.Fatalf("--install-units kept the old unit:\n%s", b)
	}
	// A web.listen the socket cannot take is no failure of mp setup — the
	// API listens on it itself then — and leaves the drop-in as it was.
	cfg.Web.Listen = "8443"
	if res := install(false); res.Moved || res.SocketErr == nil || !strings.Contains(res.SocketErr.Error(), apiSocket) {
		t.Fatalf("a web.listen the socket cannot take: %+v", res)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "monopanel-api.socket.d", "listen.conf")); !strings.HasSuffix(string(b), "\nListenStream=203.0.113.5:9443\n") {
		t.Fatalf("the drop-in after a refused web.listen:\n%s", b)
	}
}

// packageUnits puts the package's units into a directory of their own, as
// it installs them in /usr/lib/systemd/system, and returns it.
func packageUnits(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, u := range panelUnits() {
		b, err := os.ReadFile(filepath.Join("..", "..", "packaging", "systemd", u.name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, u.name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, u.name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// writeFiles writes name → content into dir; a content starting with "->"
// makes a symlink to the rest.
func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if target, ok := strings.CutPrefix(content, "->"); ok {
			if err := os.Symlink(target, p); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// On a package install mp setup writes no unit into /etc/systemd/system:
// the package's apply, and a copy there would override them for good. The
// copies earlier releases of mp setup left there go — the units enabled
// through them stay enabled, now through the package's — and the socket
// still gets its drop-ins. A setup for a binary of its own (--binary) needs
// the units that run it; the socket and Apache's template are the package's
// all the same.
func TestInstallUnitsOnAPackageInstall(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	packaged := packageUnits(t)
	const bin = "/usr/bin/monopanel"
	writeFiles(t, dir, map[string]string{
		// mp setup of 0.8.12 and of 0.8.19, enabled.
		agentService: unitText(agentUnit060, bin),
		apiService:   unitText(apiUnit060, bin),
		"multi-user.target.wants/" + agentService: "->" + filepath.Join(dir, agentService),
		"multi-user.target.wants/" + apiService:   "->" + filepath.Join(dir, apiService),
	})
	reloads := 0
	reload := func(context.Context) error { reloads++; return nil }
	cfg := config.Default()
	cfg.Web.Listen = "203.0.113.5:9443"

	res, err := installUnits(ctx, dir, packaged, cfg, bin, false, reload)
	if err != nil || res.PruneErr != nil || res.SocketErr != nil || len(res.Wrote) != 0 || len(res.Shadowing) != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	if want := []string{filepath.Join(dir, agentService), filepath.Join(dir, apiService)}; !slices.Equal(res.Removed, want) {
		t.Fatalf("removed %v, want %v", res.Removed, want)
	}
	for _, u := range panelUnits() {
		if _, err := os.Lstat(filepath.Join(dir, u.name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s in the unit directory: %v", u.name, err)
		}
	}
	for _, u := range []string{agentService, apiService} {
		if target, _ := os.Readlink(filepath.Join(dir, "multi-user.target.wants", u)); target != filepath.Join(packaged, u) {
			t.Errorf("%s is enabled through %q", u, target)
		}
	}
	if reloads != 2 || !res.Moved {
		t.Errorf("%d reloads, moved %v", reloads, res.Moved)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "monopanel-api.service.d", "socket.conf")); !strings.Contains(string(b), "\nWants=monopanel-api.socket\n") {
		t.Fatalf("the API's drop-in:\n%s", b)
	}
	if res, err := installUnits(ctx, dir, packaged, cfg, bin, true, reload); err != nil || len(res.Wrote)+len(res.Removed) != 0 || reloads != 2 {
		t.Fatalf("--install-units on a package install: %+v %v, %d reloads", res, err, reloads)
	}

	res, err = installUnits(ctx, dir, packaged, cfg, "/opt/monopanel/bin/monopanel", false, reload)
	if err != nil || !slices.Equal(res.Wrote, []string{agentService, apiService, mailPolicyUnitName, mailGuardUnitName, localGuardUnitName}) || len(res.Removed)+len(res.Shadowing) != 0 {
		t.Fatalf("--binary of its own: %+v %v", res, err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, apiService)); string(b) != fmt.Sprintf(apiUnit, "/opt/monopanel/bin/monopanel") {
		t.Fatalf("the API's unit for its own binary:\n%s", b)
	}
	// Back on the package's binary, that unit runs another binary: it stays,
	// and so does the warning that it overrides the package's.
	if res, err := installUnits(ctx, dir, packaged, cfg, bin, false, reload); err != nil || len(res.Removed) != 0 || !slices.Equal(res.Shadowing, []string{filepath.Join(dir, agentService), filepath.Join(dir, apiService), filepath.Join(dir, mailPolicyUnitName), filepath.Join(dir, mailGuardUnitName), filepath.Join(dir, localGuardUnitName)}) {
		t.Fatalf("units of another binary: %+v %v", res, err)
	}
}

// A copy goes only when it is provably the panel's own — a text a release
// wrote, for the package's binary — and no newer than the package's unit;
// enabling symlinks follow it to the package's unit. The administrator's
// own unit, a mask, a copy an alias leads to, one newer than the package's
// or one of a unit the package lacks all stay.
func TestPruneUnitCopies(t *testing.T) {
	const bin = "/usr/bin/monopanel"
	t.Run("the panel's own copies", func(t *testing.T) {
		dir, packaged := t.TempDir(), packageUnits(t)
		writeFiles(t, dir, map[string]string{
			agentService:   unitText(agentUnit0813, bin),
			apiService:     unitText(apiUnit, bin),
			apiSocket:      apiSocketUnit,
			apacheUnitName: apacheUnit,
			// The drop-in lies in a directory of its own.
			nftablesDropInName: nftablesDropIn,
			// An instance enabled through the template's copy, relative and
			// absolute, and a link to something else.
			"multi-user.target.wants/monopanel-apache@alex.service": "->../" + apacheUnitName,
			"multi-user.target.wants/monopanel-apache@kate.service": "->" + filepath.Join(dir, apacheUnitName),
			"sockets.target.wants/" + apiSocket:                     "->" + filepath.Join(dir, apiSocket),
			"multi-user.target.wants/nginx.service":                 "->/usr/lib/systemd/system/nginx.service",
		})
		res, err := pruneUnitCopies(dir, packaged, bin)
		if err != nil || len(res.Removed) != 5 || len(res.Shadowing) != 0 {
			t.Fatalf("%+v %v", res, err)
		}
		for link, want := range map[string]string{
			"multi-user.target.wants/monopanel-apache@alex.service": filepath.Join(packaged, apacheUnitName),
			"multi-user.target.wants/monopanel-apache@kate.service": filepath.Join(packaged, apacheUnitName),
			"sockets.target.wants/" + apiSocket:                     filepath.Join(packaged, apiSocket),
			"multi-user.target.wants/nginx.service":                 "/usr/lib/systemd/system/nginx.service",
		} {
			if got, _ := os.Readlink(filepath.Join(dir, link)); got != want {
				t.Errorf("%s -> %q, want %q", link, got, want)
			}
		}
		if left, _ := filepath.Glob(filepath.Join(dir, "*", ".*")); len(left) != 0 {
			t.Errorf("left behind: %v", left)
		}
	})
	t.Run("what stays", func(t *testing.T) {
		dir, packaged := t.TempDir(), packageUnits(t)
		// The package of 0.8.19 had no socket nor template, and its API unit
		// knew no socket: a copy of 0.9.0's is newer than that.
		if err := os.Remove(filepath.Join(packaged, apacheUnitName)); err != nil {
			t.Fatal(err)
		}
		writeFiles(t, packaged, map[string]string{apiService: unitText(apiUnit060, bin)})
		if err := os.Remove(filepath.Join(packaged, apiSocket)); err != nil {
			t.Fatal(err)
		}
		edited := strings.Replace(unitText(agentUnit0813, bin), "RestartSec=2\n", "RestartSec=2\nLimitNOFILE=65536\n", 1)
		writeFiles(t, dir, map[string]string{
			agentService:   edited,
			apiService:     unitText(apiUnit, bin),
			apiSocket:      "->/dev/null",
			apacheUnitName: apacheUnit,
		})
		res, err := pruneUnitCopies(dir, packaged, bin)
		if err != nil || len(res.Removed) != 0 || !slices.Equal(res.Shadowing, []string{filepath.Join(dir, agentService), filepath.Join(dir, apiService)}) {
			t.Fatalf("%+v %v", res, err)
		}
		for _, u := range []string{agentService, apiService, apiSocket, apacheUnitName} {
			if _, err := os.Lstat(filepath.Join(dir, u)); err != nil {
				t.Errorf("%s: %v", u, err)
			}
		}
	})
	t.Run("the agent's unit across its generations", func(t *testing.T) {
		// The package's agent unit of 0.8.13 to 0.8.19 (also mp setup's of
		// 0.8.20's development builds) is the panel's own and older than
		// today's, which empties the agent's /tmp before systemd removes it:
		// a copy of it goes, as the upgrade's postinstall must remove it for
		// the package's unit to stop the old agent.
		dir, packaged := t.TempDir(), packageUnits(t)
		writeFiles(t, dir, map[string]string{agentService: unitText(agentUnit0813pkg, bin)})
		if res, err := pruneUnitCopies(dir, packaged, bin); err != nil || !slices.Equal(res.Removed, []string{filepath.Join(dir, agentService)}) || len(res.Shadowing) != 0 {
			t.Fatalf("the earlier package's text: %+v %v", res, err)
		}
		// Today's text over the package of 0.8.19 is newer than it: it stays.
		writeFiles(t, packaged, map[string]string{agentService: unitText(agentUnit0813pkg, bin)})
		writeFiles(t, dir, map[string]string{agentService: unitText(agentUnit, bin)})
		if res, err := pruneUnitCopies(dir, packaged, bin); err != nil || len(res.Removed) != 0 || !slices.Equal(res.Shadowing, []string{filepath.Join(dir, agentService)}) {
			t.Fatalf("today's text over the package of 0.8.19: %+v %v", res, err)
		}
	})
	t.Run("an alias", func(t *testing.T) {
		dir, packaged := t.TempDir(), packageUnits(t)
		writeFiles(t, dir, map[string]string{
			agentService:               unitText(agentUnit, bin),
			"monopanel-agent2.service": "->" + agentService,
		})
		if res, err := pruneUnitCopies(dir, packaged, bin); err != nil || len(res.Removed) != 0 || !slices.Equal(res.Shadowing, []string{filepath.Join(dir, agentService)}) {
			t.Fatalf("%+v %v", res, err)
		}
	})
	t.Run("copies of another binary", func(t *testing.T) {
		dir, packaged := t.TempDir(), packageUnits(t)
		writeFiles(t, dir, map[string]string{
			agentService: unitText(agentUnit, "/usr/local/bin/monopanel"),
			apiSocket:    apiSocketUnit,
		})
		// mp setup for that binary keeps the units that run it.
		res, err := pruneUnitCopies(dir, packaged, "/usr/local/bin/monopanel")
		if err != nil || !slices.Equal(res.Removed, []string{filepath.Join(dir, apiSocket)}) || len(res.Shadowing) != 0 {
			t.Fatalf("%+v %v", res, err)
		}
		if res, err := pruneUnitCopies(dir, packaged, bin); err != nil || len(res.Removed) != 0 || !slices.Equal(res.Shadowing, []string{filepath.Join(dir, agentService)}) {
			t.Fatalf("for the package's binary: %+v %v", res, err)
		}
	})
}

// The texts of the panel's units a release once wrote must stay known, or
// their copies would override the package's units for good: each is pinned
// here, the released ones as their tags have them. A unit that changes gets
// a generation of its own in unitHistory, its former text and pin staying,
// and today's text a new pin.
func TestUnitHistoryKeepsEveryRelease(t *testing.T) {
	for text, want := range map[string]string{
		// mp setup's and the package's agent of v0.6.0–v0.8.12, mp setup's
		// agent of v0.8.13–v0.8.19, the API of v0.6.0–v0.8.19.
		agentUnit060:  "b02f29ffd2207e85276ec0938c4ad91ebf9363c0f05c5b02cfdd49a5c4a57932",
		agentUnit0813: "fa18d69b25dc64fbad5f2a0375872a93fff33685d60415a12c45668f7ec19f1b",
		apiUnit060:    "4b0ed539f9bc58d840a714a41fae8e9d4836efbdfcdc9d4ff9955a82f246c9fb",
		// The package's agent of v0.8.13–v0.8.19.
		agentUnit0813pkg: "aeb2f5ff2d581607817621619827db69378dd86b687601ebf61c1585f96370ee",
		// Apache's template of 0.9.0's development builds before the
		// graceful stop.
		apacheUnit090dev: "97c3eb3afd46cf9d19510bb23855109a5b39c55acb30ef07e6c54679d5d34c6a",
		// Today's.
		agentUnit:     "788de936ccdcc05b32e410ca360796f942d3c2b1cd0ed3d7399c477a4635e37e",
		apiUnit:       "5c8adbb9b753b48608dad24d0b3b9ed56e43eaef0147c9502be75e63728902a7",
		apiSocketUnit: "23112e254d6b8d747d276d2ed14cdb1e9c359203f27af9f1a1df793e1e4b5002",
		apacheUnit:    "ccb74e2eb45271adfa66b1db8adc7e0f25238f0d49cbbc0478f952e0999f2c00",
		// 0.9.0's mail policy, its sockets and EL's guard.
		mailPolicyUnit:           "9eceba7eaf2d9ad51c7b9f7c51909101363f8fa1a7e910585b69ec0f9e151ca3",
		mailPolicyUnixSocketUnit: "37b3be281a4f9f069f0e7e9ae441558898c581526321d604e00fa27dd7182b2a",
		mailPolicyInetSocketUnit: "fe9ca75d9cc69bad18492f844fef1994eeac83baf1ab792edc34b5ee1fd1741e",
		mailGuardUnit090:         "31fe4555b30a7c8fce0d69e8cd9eb6dc0224949dd9dca56d8f51625e0a95b583",
		// EL's guard since it loads its table again with nftables.service.
		mailGuardUnit: "68423596ec6fa7d4b25d77a5236abf9ea27a8d9d9ed8cb587d26fbbe86cdbc7b",
		// 0.9.18's guard of memcached, Sphinx and port 25.
		localGuardUnit: "f1b105c486aa4f5c311be2e77252753e3ea3678b0f3c8b13a44ffde826368395",
		// 0.9.18's drop-in of nftables.service.
		nftablesDropIn: "243ec59dbec6167ebbbae9a8c88e2a2adbc5aa1445d2732a82308d7fe08974f8",
		// The accounts' own php-fpm, one template a PHP branch.
		accountFPMUnitText: "66dbebdd5e5deba09bd56f2be862da062550c6c7ee7a63f330caadce270b2d86",
	} {
		if got := fmt.Sprintf("%x", sha256.Sum256([]byte(text))); got != want {
			t.Errorf("a unit's text changed (sha256 %s, pinned %s): keep the former one in unitHistory and pin the new one\n%s", got, want, text)
		}
	}
	for _, u := range panelUnits() {
		gens := unitHistory()[u.name]
		if len(gens) == 0 || !slices.Contains(gens[len(gens)-1], u.text) {
			t.Errorf("%s: today's text is not in the last generation of unitHistory", u.name)
		}
		seen := map[string]int{}
		for i, g := range gens {
			for _, text := range g {
				if j, ok := seen[text]; ok {
					t.Errorf("%s: one text in generations %d and %d", u.name, j, i)
				}
				seen[text] = i
			}
		}
	}
}

// startPanel's systemd, recorded.
type recordedUnits struct {
	calls      []string
	failSocket bool
}

func (r *recordedUnits) act(action, unit string) error {
	r.calls = append(r.calls, action+" "+unit)
	if r.failSocket && unit == apiSocket {
		return errors.New("Address already in use")
	}
	return nil
}

func (r *recordedUnits) Start(_ context.Context, unit string) error   { return r.act("start", unit) }
func (r *recordedUnits) Stop(_ context.Context, unit string) error    { return r.act("stop", unit) }
func (r *recordedUnits) Restart(_ context.Context, unit string) error { return r.act("restart", unit) }

// A socket that takes the port anew does so with no API process around —
// the one of 0.8.19 and older holds the port itself — and before the API
// starts on it; otherwise the socket keeps the port while the services
// restart. One that cannot bind is a warning: the API listens itself.
func TestStartPanelOrder(t *testing.T) {
	ctx := context.Background()
	var warned []error
	warn := func(err error) { warned = append(warned, err) }
	r := &recordedUnits{}
	if err := startPanel(ctx, r, false, warn); err != nil || !slices.Equal(r.calls, []string{"restart " + agentService, "restart " + apiService}) {
		t.Fatalf("socket kept: %v %v", r.calls, err)
	}
	r = &recordedUnits{}
	if err := startPanel(ctx, r, true, warn); err != nil || !slices.Equal(r.calls, []string{"stop " + apiService, "restart " + apiSocket, "restart " + agentService, "start " + apiService}) || len(warned) != 0 {
		t.Fatalf("socket afresh: %v %v", r.calls, err)
	}
	r = &recordedUnits{failSocket: true}
	if err := startPanel(ctx, r, true, warn); err != nil || r.calls[len(r.calls)-1] != "start "+apiService || len(warned) != 1 {
		t.Fatalf("socket failing: %v %v %v", r.calls, err, warned)
	}
}

// enablePanel's systemd: the units' states, and what was enabled.
type enabledUnits struct {
	states  map[string]systemd.Status
	enabled []string
}

func (e *enabledUnits) Enable(_ context.Context, unit string) error {
	if agent.APISocketMasked(e.states[unit]) {
		// as systemd answers EnableUnitFiles for a masked unit
		return fmt.Errorf("enable %s: unit file /etc/systemd/system/%s is masked", unit, unit)
	}
	e.enabled = append(e.enabled, unit)
	return nil
}

func (e *enabledUnits) Status(_ context.Context, unit string) (systemd.Status, error) {
	if st, ok := e.states[unit]; ok {
		return st, nil
	}
	return systemd.Status{Unit: unit, LoadState: "loaded", UnitFileState: "enabled"}, nil
}

// mp setup enables the panel's units, a disabled socket of the panel's port
// among them (the API's unit starts it all the same), but leaves one the
// administrator masked as it is — systemd would refuse it, and the setup
// fail before the API's unit — so that the API listens itself, on purpose.
func TestEnablePanelLeavesAMaskedSocket(t *testing.T) {
	ctx := context.Background()
	all := []string{agentService, apiSocket, apiService}
	for _, c := range []struct {
		name   string
		socket systemd.Status
		masked bool
		want   []string
	}{
		{"enabled", systemd.Status{LoadState: "loaded", UnitFileState: "enabled"}, false, all},
		{"disabled", systemd.Status{LoadState: "loaded", UnitFileState: "disabled"}, false, all},
		{"masked", systemd.Status{LoadState: "masked", UnitFileState: "masked"}, true, []string{agentService, apiService}},
		{"masked at runtime", systemd.Status{LoadState: "masked", UnitFileState: "masked-runtime"}, true, []string{agentService, apiService}},
	} {
		e := &enabledUnits{states: map[string]systemd.Status{apiSocket: c.socket}}
		masked, err := enablePanel(ctx, e)
		if err != nil || masked != c.masked || !slices.Equal(e.enabled, c.want) {
			t.Errorf("%s: masked %v, enabled %v, %v", c.name, masked, e.enabled, err)
		}
	}
}

// The template of the accounts' Apaches starts apache2 on the configuration
// the agent writes and checks for that account (confcheck), with the
// runtime directory the configuration names; its parent keeps only the
// capabilities it needs, and no instance of it is enabled by mp setup.
func TestApacheUnitIsTheAgents(t *testing.T) {
	for _, line := range []string{
		"\nConditionPathExists=" + confcheck.ApacheInstanceConf("%i") + "\n",
		"\nExecStart=" + confcheck.ApacheBinary + " -f " + confcheck.ApacheInstanceConf("%i") + " -DFOREGROUND\n",
		"\nExecReload=/bin/kill -USR1 $MAINPID\n",
		"\nRuntimeDirectory=" + strings.TrimPrefix(confcheck.ApacheInstanceRunDir("%i"), "/run/") + "\n",
		"\nType=simple\n", "\nRestart=on-failure\n", "\nNoNewPrivileges=yes\n", "\nProtectSystem=full\n", "\nProtectHome=yes\n", "\nPrivateTmp=yes\n",
		"\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_SETUID CAP_SETGID CAP_KILL CAP_CHOWN CAP_DAC_READ_SEARCH\n",
		"\nWantedBy=multi-user.target\n",
	} {
		if !strings.Contains(apacheUnit, line) {
			t.Errorf("the Apache unit lacks %q", line)
		}
	}
	for _, bad := range []string{"User=", "Group=", "%I", "apache2ctl", "EnvironmentFile", "CAP_SYS_ADMIN", "CAP_DAC_OVERRIDE"} {
		if strings.Contains(apacheUnit, bad) {
			t.Errorf("the Apache unit has %q", bad)
		}
	}
	if login, ok := confcheck.ApacheInstanceLoginOf(apacheUnitName); ok {
		t.Errorf("the template itself reads as the Apache of %q", login)
	}
}

// A new password from mp setup ends the account's sessions, and no others.
func TestResetPasswordEndsTheSessions(t *testing.T) {
	db, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ids := map[string]int64{}
	for _, login := range []string{"admin", "other"} {
		u := &store.User{Login: login, Role: store.RoleAdmin, Status: store.UserActive, PasswordHash: "old"}
		if err := db.CreateUser(t.Context(), u); err != nil {
			t.Fatal(err)
		}
		ids[login] = u.ID
		if err := db.CreateSession(t.Context(), &store.Session{ID: "of " + login, UserID: u.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := resetPassword(t.Context(), db, ids["admin"], "made-up-password"); err != nil {
		t.Fatal(err)
	}
	if u, err := db.GetUserByID(t.Context(), ids["admin"]); err != nil || u.PasswordHash == "old" {
		t.Errorf("the password stays: %v", err)
	}
	if _, err := db.GetSession(t.Context(), "of admin"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a session outlived the new password: %v", err)
	}
	if _, err := db.GetSession(t.Context(), "of other"); err != nil {
		t.Errorf("another account's session: %v", err)
	}
}

// mp setup --hostname gives the panel no name an ordinary account has: the
// setup ends before it changes anything. A database that cannot be asked is
// no reason to end it.
func TestSetupTakesNoNameOfAnAccount(t *testing.T) {
	cfg := &config.Config{DataDir: t.TempDir()}
	var said []string
	step := func(format string, a ...any) { said = append(said, fmt.Sprintf(format, a...)) }
	take := func(opts Options) error { return takeHostname(t.Context(), cfg, opts, step) }
	if err := take(Options{Hostname: "Panel.example.com."}); err != nil || cfg.Web.Hostname != "panel.example.com" || len(said) != 0 {
		t.Fatalf("before the database is there: %v %q %q", err, cfg.Web.Hostname, said)
	}
	db, err := store.Open(t.Context(), cfg.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	bob := &store.User{Login: "bob"}
	if err := db.CreateUser(t.Context(), bob); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateSite(t.Context(), &store.Site{UserID: bob.ID, Domain: "shop.example.com", Aliases: []string{"cp.example.com"}, PHPVersion: "8.4"}); err != nil {
		t.Fatal(err)
	}
	if err := take(Options{Hostname: "cp.example.com"}); err == nil || !strings.Contains(err.Error(), "shop.example.com") || !strings.Contains(err.Error(), "bob") || !strings.Contains(err.Error(), "--shared-name") || cfg.Web.Hostname != "panel.example.com" {
		t.Errorf("an alias of bob's site: %v, the panel is %s", err, cfg.Web.Hostname)
	}
	if err := take(Options{Hostname: "cp2.example.com"}); err != nil || cfg.Web.Hostname != "cp2.example.com" || len(said) != 0 {
		t.Errorf("a name nobody has: %v %q %q", err, cfg.Web.Hostname, said)
	}
	meant := Options{Hostname: "cp.example.com", SharedName: true}
	if err := take(meant); err != nil || cfg.Web.Hostname != "cp.example.com" {
		t.Errorf("a name that is meant: %v %q", err, cfg.Web.Hostname)
	}
	// The panel hears of it only where it was said.
	for _, c := range []struct {
		opts Options
		want string
	}{{Options{Hostname: "cp.example.com"}, "[]"}, {Options{SharedName: true}, "[]"}, {meant, "[bob]"}} {
		if err := shareHostname(t.Context(), cfg, c.opts, db); err != nil {
			t.Fatal(err)
		}
		if known, err := db.NameSharedWith(t.Context(), "cp.example.com", false); err != nil || fmt.Sprint(known) != c.want {
			t.Errorf("%+v: shared with %v %v, want %s", c.opts, known, err, c.want)
		}
	}
	// Setup run again: with the name the panel has, and without one.
	for _, opts := range []Options{{Hostname: "cp.example.com"}, {}} {
		if err := take(opts); err != nil || cfg.Web.Hostname != "cp.example.com" || len(said) != 0 {
			t.Errorf("setup run again with %q: %v %q %q", opts.Hostname, err, cfg.Web.Hostname, said)
		}
	}
	// The database cannot be asked: it is said, and setup goes on.
	cfg.DataDir = t.TempDir()
	if err := os.Mkdir(cfg.DBPath(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := take(Options{Hostname: "shop.example.com"}); err != nil || cfg.Web.Hostname != "shop.example.com" || len(said) != 1 {
		t.Errorf("no database to ask: %v %q %q", err, cfg.Web.Hostname, said)
	}
}

// The setup keeps to the rule for new passwords. The password the
// administrator has already is not a new one: a script that runs the setup
// again with it goes on.
func TestSetupPasswordRule(t *testing.T) {
	had, err := auth.HashPasswordParams("12345678", auth.Params{Memory: 64, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32})
	if err != nil {
		t.Fatal(err)
	}
	admin := &store.User{Login: "admin", PasswordHash: had}
	for _, c := range []struct {
		existing *store.User
		password string
		ok       bool
	}{
		{nil, "", true},
		{nil, "made-up-password", true},
		{nil, "short", false},
		{nil, "12345678", false},
		{nil, "adminadmin", false},
		{admin, "", true},
		{admin, "12345678", true},
		{admin, "87654321", false},
		{admin, "made-up-password", true},
		{&store.User{Login: "admin"}, "12345678", false},
	} {
		if err := newPasswordRefused(c.existing, "admin", c.password); (err == nil) != c.ok {
			t.Errorf("%q, had one: %v: %v", c.password, c.existing != nil, err)
		}
	}
}
