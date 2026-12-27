package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"monopanel/internal/agent/agenttest"
	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// fastpanelRemote is a FASTPANEL server with the account shop: one site, one
// database, all of it whole.
func fastpanelRemote(t *testing.T, hostKeys ...ssh.Signer) *fakeSSH {
	t.Helper()
	rows := buildFastpanelDB(t,
		`INSERT INTO panel_account VALUES (7, 'shop', '/var/www/shop/data', 0, 0)`,
		`INSERT INTO site VALUES (11, 'good.example.com', '/var/www/shop/data/www/good.example.com', 1, 1, NULL, 'active', 0, 7)`,
		`INSERT INTO website_backends VALUES (1, 11, 1, 'php_fpm', '84', 'php', '127.0.0.1', 3025)`,
		`INSERT INTO db VALUES (5, 'good_db', 7)`,
		`INSERT INTO database_user VALUES (9, 'shop_u', 7)`,
		`INSERT INTO datbases_users VALUES (1, 9, 5)`,
	)
	remote := newFakeSSH(t, hostKeys...)
	remote.files[fastpanelDB] = "binary"
	remote.answers["php -r"] = "8.4"
	remote.answers["getent passwd 'shop'"] = "shop:x:1001:1001::/var/www/shop/data:/usr/sbin/nologin\n"
	remote.answers["getent shadow 'shop'"] = "shop:$y$j9T$shophash:19000::::::\n"
	remote.answers["hostname"] = "fp.example.net\n"
	remote.answers["python3 -c"] = rows
	remote.answers["tar -C"] = tarOf(t, map[string]string{"data/www/good.example.com/index.php": "<?php\n"})
	remote.answers["mysqldump "] = "-- dump\nCREATE TABLE a_first (id int);\n" + agenttest.DumpEnd
	mysqlAnswers(remote, "1024")
	return remote
}

// problem is an error answer with its details.
type hostKeyProblem struct {
	Detail string `json:"detail"`
	Errors []struct {
		Location string `json:"location"`
		Value    any    `json:"value"`
	} `json:"errors"`
}

func (p hostKeyProblem) value(location string) string {
	for _, e := range p.Errors {
		if e.Location == location {
			v, _ := e.Value.(string)
			return v
		}
	}
	return ""
}

// A password is given away to whoever answers: the plan and the run ask for
// the source's host key to be confirmed first, and every connection after
// that takes the confirmed key only — the one of the job too, which comes
// later and to a server that may be another one by then.
func TestMigratePasswordWaitsForTheHostKey(t *testing.T) {
	fakeUnixAccounts(t)
	other, _ := newSigner(t)
	remote := fastpanelRemote(t)
	target := newSiteFixture(t)
	target.installDB()

	body := map[string]any{"panel": "fastpanel", "source": "root@" + remote.addr, "password": remote.password, "scope": "user:shop"}
	for _, path := range []string{"/migrate/plan", "/migrate/run"} {
		var p hostKeyProblem
		target.call(http.MethodPost, path, body, http.StatusUnprocessableEntity, &p)
		if p.value(apitypes.MigrationHostKey) != remote.fingerprint || p.value(apitypes.MigrationHostKeyKind) != "ED25519" || !strings.Contains(p.Detail, remote.fingerprint) {
			t.Errorf("%s without a confirmed key: %+v", path, p)
		}
	}
	if sent := remote.sent(); len(sent) != 0 {
		t.Fatalf("the password went to a key nobody confirmed: %d times", len(sent))
	}

	// Another key than the confirmed one: nothing is sent either, and the
	// answer does not offer the new key for confirmation.
	body["host_key"] = ssh.FingerprintSHA256(other.PublicKey())
	for _, path := range []string{"/migrate/plan", "/migrate/run"} {
		var p hostKeyProblem
		target.call(http.MethodPost, path, body, http.StatusBadGateway, &p)
		if !strings.Contains(p.Detail, "answers with the ssh host key "+remote.fingerprint+" (ED25519), not with the confirmed "+ssh.FingerprintSHA256(other.PublicKey())) || len(p.Errors) != 0 {
			t.Errorf("%s with another key confirmed: %+v", path, p)
		}
	}
	if sent := remote.sent(); len(sent) != 0 {
		t.Fatalf("the password went to another key than the confirmed one: %d times", len(sent))
	}

	body["host_key"] = remote.fingerprint
	var plan apitypes.MigrationPlan
	target.call(http.MethodPost, "/migrate/plan", body, http.StatusOK, &plan)
	if !plan.OK || plan.HostKey != remote.fingerprint {
		t.Fatalf("the plan with the key confirmed: host key %q, conflicts %+v", plan.HostKey, plan.Conflicts)
	}

	// The run meets the confirmed key, the job another one.
	remote.mu.Lock()
	remote.swapAt, remote.swapTo = remote.conns+2, other
	sent := len(remote.passwords)
	remote.mu.Unlock()
	var ref struct {
		JobID int64 `json:"job_id"`
	}
	target.call(http.MethodPost, "/migrate/run", body, http.StatusAccepted, &ref)
	job := target.waitJob(ref.JobID)
	if job.Status != store.JobFailed || !strings.Contains(job.Error, "not with the confirmed "+remote.fingerprint) {
		t.Errorf("the job took another server for the source: %s %s", job.Status, job.Error)
	}
	if n := len(remote.sent()); n != sent+1 {
		t.Errorf("the password was sent %d times after the plan, once for the run is all", n-sent)
	}
	if _, err := target.db.GetUserByLogin(target.ctx, "shop"); err == nil {
		t.Error("the job made the account all the same")
	}

	// The same server for all three: the account arrives.
	remote.mu.Lock()
	remote.swapAt = 0
	remote.mu.Unlock()
	target.call(http.MethodPost, "/migrate/run", body, http.StatusAccepted, &ref)
	if job := target.waitJob(ref.JobID); job.Status != store.JobDone || strings.Contains(job.Log, "nobody confirmed") {
		t.Errorf("the move: %s %s\n%s", job.Status, job.Error, job.Log)
	}
}

// A script that signs in with a key says nothing about the host key, and goes
// on working: the key proves itself without leaving this server. The job
// still takes the server the run met and no other, and its log says that
// nobody confirmed it.
func TestMigrateKeyLoginWithoutAHostKey(t *testing.T) {
	fakeUnixAccounts(t)
	other, _ := newSigner(t)
	client, pem := newSigner(t)
	remote := fastpanelRemote(t)
	remote.key = client.PublicKey()
	target := newSiteFixture(t)
	target.installDB()

	// The password next to the key is for a server that refuses the key.
	body := map[string]any{"panel": "fastpanel", "source": "root@" + remote.addr, "key": pem, "password": remote.password, "scope": "user:shop"}
	var plan apitypes.MigrationPlan
	target.call(http.MethodPost, "/migrate/plan", body, http.StatusOK, &plan)
	if plan.HostKey != remote.fingerprint || !hasNote(plan.Bundle.Notes, remote.fingerprint) {
		t.Errorf("the plan does not name the key it met: %q %q", plan.HostKey, plan.Bundle.Notes)
	}

	remote.mu.Lock()
	remote.swapAt, remote.swapTo = remote.conns+2, other
	remote.mu.Unlock()
	var ref struct {
		JobID int64 `json:"job_id"`
	}
	target.call(http.MethodPost, "/migrate/run", body, http.StatusAccepted, &ref)
	job := target.waitJob(ref.JobID)
	if job.Status != store.JobFailed || !strings.Contains(job.Error, "not with the confirmed "+remote.fingerprint) {
		t.Errorf("the job took another server than the run: %s %s", job.Status, job.Error)
	}
	if !strings.Contains(string(job.Payload), remote.fingerprint) || strings.Contains(string(job.Payload), "password_enc") {
		t.Errorf("the job's payload: %s", job.Payload)
	}

	remote.mu.Lock()
	remote.swapAt = 0
	remote.mu.Unlock()
	target.call(http.MethodPost, "/migrate/run", body, http.StatusAccepted, &ref)
	job = target.waitJob(ref.JobID)
	if job.Status != store.JobDone || !strings.Contains(job.Log, "warning: nobody confirmed the source's ssh host key "+remote.fingerprint) {
		t.Errorf("the move: %s %s\n%s", job.Status, job.Error, job.Log)
	}

	// The key is refused: the password would be next, and stays here.
	remote.key = other.PublicKey()
	var p hostKeyProblem
	target.call(http.MethodPost, "/migrate/plan", body, http.StatusUnprocessableEntity, &p)
	if p.value(apitypes.MigrationHostKey) != remote.fingerprint {
		t.Errorf("a refused key with a password behind it: %+v", p)
	}
	if sent := remote.sent(); len(sent) != 0 {
		t.Errorf("the password went to a key nobody confirmed: %d times", len(sent))
	}
	// Without a password there is nothing to confirm: the key is wrong.
	delete(body, "password")
	target.call(http.MethodPost, "/migrate/plan", body, http.StatusBadGateway, &p)
	if !strings.Contains(p.Detail, "rejected the password or key for root") {
		t.Errorf("a refused key: %+v", p)
	}
}

// A move an older version queued with a password names no host key: it asks
// for one instead of sending the password. A MonoPanel source has no ssh
// host key, and is not taken for one that was checked.
func TestMigrateHostKeyElsewhere(t *testing.T) {
	remote := fastpanelRemote(t)
	target := newSiteFixture(t)
	payload, err := target.s.sealMigratePayload(target.ctx, apitypes.MigrationSourceRequest{Panel: "fastpanel", Source: "root@" + remote.addr, Password: remote.password, Scope: "user:shop"}, "shop", "")
	if err != nil {
		t.Fatal(err)
	}
	job, err := target.s.jobs.Enqueue(target.ctx, "migrate.run", payload)
	if err != nil {
		t.Fatal(err)
	}
	if job = target.waitJob(job.ID); job.Status != store.JobFailed || !strings.Contains(job.Error, "--host-key "+remote.fingerprint) || len(remote.sent()) != 0 {
		t.Errorf("a job without a host key: %s %s, passwords sent %d", job.Status, job.Error, len(remote.sent()))
	}

	var p hostKeyProblem
	target.call(http.MethodPost, "/migrate/plan", map[string]any{"source": "https://127.0.0.1:1", "token": "t", "scope": "user:shop", "host_key": remote.fingerprint}, http.StatusUnprocessableEntity, &p)
	if !strings.Contains(p.Detail, "host_key is the ssh host key") {
		t.Errorf("host_key for a MonoPanel source: %+v", p)
	}
	target.call(http.MethodPost, "/migrate/plan", map[string]any{"panel": "fastpanel", "source": "root@" + remote.addr, "password": "x", "scope": "user:shop", "host_key": "MD5:00:11"}, http.StatusUnprocessableEntity, &p)
}

// A move an older version queued with a private key goes on as it would have
// there; its log says which host key it met and that nobody confirmed it.
func TestMigrateKeyLoginOfAnOlderJob(t *testing.T) {
	fakeUnixAccounts(t)
	client, pem := newSigner(t)
	remote := fastpanelRemote(t)
	remote.key = client.PublicKey()
	target := newSiteFixture(t)
	target.installDB()
	payload, err := target.s.sealMigratePayload(target.ctx, apitypes.MigrationSourceRequest{Panel: "fastpanel", Source: "root@" + remote.addr, Key: pem, Scope: "user:shop"}, "shop", "")
	if err != nil {
		t.Fatal(err)
	}
	job, err := target.s.jobs.Enqueue(target.ctx, "migrate.run", payload)
	if err != nil {
		t.Fatal(err)
	}
	if job = target.waitJob(job.ID); job.Status != store.JobDone || !strings.Contains(job.Log, "warning: nobody confirmed the source's ssh host key "+remote.fingerprint) {
		t.Errorf("the move: %s %s\n%s", job.Status, job.Error, job.Log)
	}
}

// A server has a host key of each kind. The one shown is the one ssh shows,
// and any of them can be the confirmed one: people look at whichever file
// ssh-keygen was pointed at.
func TestSSHHostKeyKinds(t *testing.T) {
	ed, _ := newSigner(t)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ssh.NewSignerFromKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := ssh.NewSignerFromKey(rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	stranger, _ := newSigner(t)
	fp := func(s ssh.Signer) string { return ssh.FingerprintSHA256(s.PublicKey()) }

	for _, c := range []struct {
		name      string
		keys      []ssh.Signer
		confirmed string
		shown     string // the key an unconfirmed password gets back
		err       string
	}{
		{name: "nothing confirmed", keys: []ssh.Signer{rs, ec, ed}, shown: fp(ed) + " (ED25519)"},
		{name: "nothing confirmed, no ed25519 there", keys: []ssh.Signer{rs, ec}, shown: fp(ec) + " (ECDSA)"},
		{name: "nothing confirmed, an old server", keys: []ssh.Signer{rs}, shown: fp(rs) + " (RSA)"},
		{name: "ed25519", keys: []ssh.Signer{rs, ec, ed}, confirmed: fp(ed)},
		{name: "ecdsa", keys: []ssh.Signer{rs, ec, ed}, confirmed: fp(ec)},
		{name: "rsa", keys: []ssh.Signer{rs, ec, ed}, confirmed: fp(rs)},
		{name: "a stranger's", keys: []ssh.Signer{rs, ec, ed}, confirmed: fp(stranger), err: "answers with the ssh host key " + fp(ed) + " (ED25519), not with the confirmed " + fp(stranger)},
		{name: "a stranger's, one kind there", keys: []ssh.Signer{ec}, confirmed: fp(stranger), err: "answers with the ssh host key " + fp(ec) + " (ECDSA), not with"},
	} {
		t.Run(c.name, func(t *testing.T) {
			remote := newFakeSSH(t, c.keys...)
			conn, err := dialSSH(t.Context(), "root@"+remote.addr, remote.password, "", c.confirmed)
			if err == nil {
				defer conn.close()
			}
			switch {
			case c.shown != "":
				if err == nil || !strings.Contains(err.Error(), "answers with the ssh host key "+c.shown+", which nobody has confirmed") {
					t.Errorf("got %v", err)
				}
			case c.err != "":
				if err == nil || !strings.Contains(err.Error(), c.err) {
					t.Errorf("got %v", err)
				}
			case err != nil || conn.fingerprint != c.confirmed:
				t.Errorf("the confirmed key was not taken: %v", err)
			}
			want := []string{remote.password}
			if err != nil {
				want = nil
			}
			if got := remote.sent(); !slices.Equal(got, want) {
				t.Errorf("passwords sent: %d", len(got))
			}
		})
	}
}

// certifiedKey is a server's key that shows a host certificate where the
// plain key was agreed on.
type certifiedKey struct {
	ssh.Signer
	cert *ssh.Certificate
}

func (k certifiedKey) PublicKey() ssh.PublicKey {
	return certifiedPublicKey{k.Signer.PublicKey(), k.cert}
}

type certifiedPublicKey struct {
	ssh.PublicKey
	cert *ssh.Certificate
}

func (k certifiedPublicKey) Marshal() []byte { return k.cert.Marshal() }

// A server that answers with something else than the kinds of key it was asked
// for has nothing an administrator could compare, and is not asked again and
// again: one connection, and the answer says what came.
func TestSSHHostKeyOfAnotherKind(t *testing.T) {
	plain, _ := newSigner(t)
	ca, _ := newSigner(t)
	cert := &ssh.Certificate{Key: plain.PublicKey(), CertType: ssh.HostCert, ValidPrincipals: []string{"127.0.0.1"}, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	for name, confirmed := range map[string]string{"nothing confirmed": "", "the plain key confirmed": ssh.FingerprintSHA256(plain.PublicKey())} {
		t.Run(name, func(t *testing.T) {
			remote := newFakeSSH(t, certifiedKey{plain, cert})
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			conn, err := dialSSH(ctx, "root@"+remote.addr, remote.password, "", confirmed)
			if err == nil {
				conn.close()
			}
			var unconfirmed *hostKeyUnconfirmed
			if err == nil || errors.As(err, &unconfirmed) || !strings.Contains(err.Error(), "a kind it was not asked for (ssh-ed25519-cert-v01@openssh.com)") {
				t.Errorf("got %v", err)
			}
			remote.mu.Lock()
			conns := remote.conns
			remote.mu.Unlock()
			if conns != 1 || len(remote.sent()) != 0 {
				t.Errorf("%d connections, %d passwords sent", conns, len(remote.sent()))
			}
		})
	}
}

// turningKey is a host key that is another one from its second signature on:
// a server that shows a different key when the keys of a connection are
// renewed.
type turningKey struct {
	first, then ssh.Signer
	signed      atomic.Bool
}

func (k *turningKey) now() ssh.Signer {
	if k.signed.Load() {
		return k.then
	}
	return k.first
}

func (k *turningKey) PublicKey() ssh.PublicKey { return k.now().PublicKey() }

func (k *turningKey) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	s := k.now()
	k.signed.Store(true)
	return s.Sign(rand, data)
}

// The confirmed key holds for as long as the connection does: a move of many
// gigabytes renews its keys on the way, and the server proves itself each time.
func TestSSHHostKeyHoldsForTheConnection(t *testing.T) {
	first, _ := newSigner(t)
	other, _ := newSigner(t)
	for _, c := range []struct {
		name string
		then ssh.Signer
		ends bool
	}{{"the same key", first, false}, {"another key", other, true}} {
		t.Run(c.name, func(t *testing.T) {
			remote := newFakeSSH(t, &turningKey{first: first, then: c.then})
			remote.mu.Lock()
			remote.rekey = 4096
			remote.mu.Unlock()
			remote.answers["hostname"] = "fp.example.net\n"
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			conn, err := dialSSH(ctx, "root@"+remote.addr, remote.password, "", ssh.FingerprintSHA256(first.PublicKey()))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.close()
			for range 200 { // far more than the 4096 bytes the keys last
				if _, _, err = conn.exec(ctx, "hostname"); err != nil {
					break
				}
			}
			if (err != nil) != c.ends || ctx.Err() != nil {
				t.Errorf("the connection ended with %v (%v), want an end: %v", err, ctx.Err(), c.ends)
			}
		})
	}
}
