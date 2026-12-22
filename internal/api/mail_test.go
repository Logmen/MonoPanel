package api

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"monopanel/internal/store"
)

// mailFixture is a panel with the mail stack installed against the fake agent.
// A certificate for the mail host is stored first: without it the install job
// would go looking for one in real DNS.
func newMailFixture(t *testing.T) *siteFixture {
	t.Helper()
	return newMailFixtureWith(t, nil)
}

// newMailFixtureWith lets a test pick package versions before the install,
// e.g. the dovecot of Debian 13 / Ubuntu 26.04.
func newMailFixtureWith(t *testing.T, versions map[string]string) *siteFixture {
	t.Helper()
	return newMailFixtureOn(t, versions, nil)
}

// newMailFixtureOn lets a test shape the fake host before the install runs.
func newMailFixtureOn(t *testing.T, versions map[string]string, prepare func(*siteFixture)) *siteFixture {
	t.Helper()
	f := newSiteFixture(t)
	f.agent.PackageVersions = versions
	// За фейковым агентом никто портов не занимает: считаем, что слушает наш
	// же postfix — его установка узнаёт по баннеру с именем хоста (prepare
	// может это заменить).
	f.s.SetPortProbe(func(int, bool) (bool, string) { return true, "220 mail.example.com ESMTP" })
	if prepare != nil {
		prepare(f)
	}
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "key.pem")
	if _, err := EnsureSelfSigned(cert, key, []string{"mail.example.com"}); err != nil {
		t.Fatal(err)
	}
	until := time.Now().Add(60 * 24 * time.Hour)
	if err := f.db.UpsertCertificate(f.ctx, &store.Certificate{
		Name: "mail.example.com", Names: []string{"mail.example.com"}, Kind: store.CertKindACME,
		Status: store.CertValid, NotAfter: &until, CertPath: cert, KeyPath: key,
	}); err != nil {
		t.Fatal(err)
	}
	var out struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPost, "/mail/install", map[string]any{"hostname": "mail.example.com"}, http.StatusAccepted, &out)
	if job := f.waitJob(out.JobID); job.Status != store.JobDone {
		t.Fatalf("установка почты: %s %s", job.Status, job.Error)
	}
	return f
}

func TestMailInstallRendersConfiguration(t *testing.T) {
	f := newMailFixture(t)

	main, ok := f.agent.File("/etc/postfix/main.cf")
	if !ok {
		t.Fatalf("main.cf не записан; файлы: %v", f.agent.Files())
	}
	for _, want := range []string{
		"myhostname = mail.example.com",
		"virtual_transport = lmtp:unix:private/dovecot-lmtp",
		"virtual_mailbox_maps = hash:/etc/postfix/monopanel/mailboxes",
		"smtpd_sasl_type = dovecot",
		"smtpd_tls_cert_file = ",
		"smtpd_milters = { unix:/var/spool/postfix/private/monopanel-mailpolicy, default_action=tempfail }, local:/run/opendkim/opendkim.sock",
	} {
		if !strings.Contains(main, want) {
			t.Errorf("main.cf без %q", want)
		}
	}
	// Проверка «отправитель равен логину» нужна только на портах отправки,
	// поэтому она в master.cf, а не в main.cf.
	master, _ := f.agent.File("/etc/postfix/master.cf")
	for _, want := range []string{"smtp         inet", "submission   inet", "smtpd_peername_lookup=no", "smtpd_tls_wrappermode=yes", "submission-header-cleanup", "reject_sender_login_mismatch"} {
		if !strings.Contains(master, want) {
			t.Errorf("master.cf без %q", want)
		}
	}
	dove, ok := f.agent.File("/etc/dovecot/dovecot.conf")
	if !ok {
		t.Fatal("dovecot.conf не записан")
	}
	for _, want := range []string{
		"mail_location = maildir:/var/mail/monopanel/%d/%n",
		"scheme=BLF-CRYPT username_format=%u /etc/dovecot/monopanel/users",
		"unix_listener /var/spool/postfix/private/dovecot-lmtp",
		"ssl = required",
		"port = 993",
		"quota = maildir:User quota",
	} {
		if !strings.Contains(dove, want) {
			t.Errorf("dovecot.conf без %q", want)
		}
	}
	for _, unit := range []string{"postfix.service", "dovecot.service", "opendkim.service"} {
		if f.agent.UnitAction(unit) == "" {
			t.Errorf("%s не перезапускался", unit)
		}
	}
	postmapped := map[string]bool{}
	for _, tool := range f.agent.Tools() {
		if tool.Name == "postmap" && len(tool.Args) == 1 {
			postmapped[filepath.Base(tool.Args[0])] = true
		}
	}
	for _, m := range []string{"domains", "mailboxes", "aliases", "senders"} {
		if !postmapped[m] {
			t.Errorf("карта %s не собрана postmap; вызовы: %v", m, f.agent.Tools())
		}
	}
}

// Порт 25 может держать чужой демон (на dev-хосте это приёмник mail-tester).
// Установка не должна ронять postfix об чужой сокет: она снимает приём почты
// снаружи и говорит об этом.
func TestMailInstallYieldsPort25ToAnotherDaemon(t *testing.T) {
	f := newSiteFixture(t)
	f.s.SetPortProbe(func(port int, _ bool) (bool, string) {
		if port == 25 {
			return true, "220 mail-test.example.org MailTester"
		}
		return true, "220 mail.example.com ESMTP"
	})
	var out struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPost, "/mail/install", map[string]any{"hostname": "mail.example.com"}, http.StatusAccepted, &out)
	if job := f.waitJob(out.JobID); job.Status != store.JobDone {
		t.Fatalf("установка почты: %s %s", job.Status, job.Error)
	}
	master, _ := f.agent.File("/etc/postfix/master.cf")
	if strings.Contains(master, "smtp         inet") {
		t.Error("postfix всё равно пытается занять 25 порт")
	}
	if !strings.Contains(master, "submission   inet") {
		t.Error("отправка через 587 должна остаться")
	}
	var st struct {
		Warnings []string `json:"warnings"`
		Port25   bool     `json:"port25"`
	}
	f.call(http.MethodGet, "/mail", nil, http.StatusOK, &st)
	if st.Port25 {
		t.Error("в настройках приём на 25 порту остался включённым")
	}
	found := false
	for _, w := range st.Warnings {
		if strings.Contains(w, "25") {
			found = true
		}
	}
	if !found {
		t.Errorf("статус не предупреждает про 25 порт: %v", st.Warnings)
	}
}

func TestMailboxAndAliasReachTheMaps(t *testing.T) {
	f := newMailFixture(t)
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "example.com", "user": "alex"}, http.StatusCreated, nil)

	var box struct {
		Mailbox  *store.Mailbox `json:"mailbox"`
		Password string         `json:"password"`
	}
	f.call(http.MethodPost, "/mail/mailboxes", map[string]any{"address": "ivan@example.com", "quota_mb": 512}, http.StatusCreated, &box)
	if box.Password == "" {
		t.Fatal("сгенерированный пароль не вернулся")
	}
	users, _ := f.agent.File("/etc/dovecot/monopanel/users")
	line := ""
	for _, l := range strings.Split(users, "\n") {
		if strings.HasPrefix(l, "ivan@example.com:") {
			line = l
		}
	}
	if line == "" {
		t.Fatalf("ящика нет в passwd-файле:\n%s", users)
	}
	// Формат dovecot: user:password:uid:gid:gecos:home:shell:extra. Поля
	// uid/gid/home приходят из userdb, а хвост с квотой содержит двоеточие —
	// dovecot собирает его обратно, поэтому считать двоеточия нельзя.
	rest, ok := strings.CutPrefix(line, "ivan@example.com:")
	if !ok {
		t.Fatalf("строка не начинается с адреса: %q", line)
	}
	hash, tail, _ := strings.Cut(rest, ":")
	if !strings.HasPrefix(hash, "{BLF-CRYPT}$2") {
		t.Errorf("пароль хранится не bcrypt-схемой dovecot: %q", hash)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(strings.TrimPrefix(hash, "{BLF-CRYPT}")), []byte(box.Password)); err != nil {
		t.Errorf("хеш не совпадает с выданным паролем: %v", err)
	}
	if tail != ":::::userdb_quota_rule=*:storage=512M" {
		t.Errorf("хвост строки passwd-файла: %q", tail)
	}
	boxes, _ := f.agent.File("/etc/postfix/monopanel/mailboxes")
	if !strings.Contains(boxes, "ivan@example.com example.com/ivan/") {
		t.Errorf("ящика нет в карте postfix:\n%s", boxes)
	}

	// Алиас и catch-all: письмо должно уходить в ящик, а отправлять от имени
	// алиаса разрешено тому, куда он ведёт.
	f.call(http.MethodPost, "/mail/aliases", map[string]any{"address": "info@example.com", "destinations": []string{"ivan@example.com"}}, http.StatusCreated, nil)
	f.call(http.MethodPost, "/mail/aliases", map[string]any{"address": "@example.com", "destinations": []string{"ivan@example.com"}}, http.StatusCreated, nil)
	aliases, _ := f.agent.File("/etc/postfix/monopanel/aliases")
	// With the catch-all the mailbox maps to itself: postfix resolves the
	// aliases first, and "@example.com" would take its mail otherwise.
	for _, want := range []string{"info@example.com ivan@example.com", "@example.com ivan@example.com", "\nivan@example.com ivan@example.com\n"} {
		if !strings.Contains(aliases, want) {
			t.Errorf("карта алиасов без %q:\n%s", want, aliases)
		}
	}
	senders, _ := f.agent.File("/etc/postfix/monopanel/senders")
	if !strings.Contains(senders, "info@example.com ivan@example.com") {
		t.Errorf("алиас не попал в sender_login_maps:\n%s", senders)
	}

	// Выключенный ящик исчезает и из карты postfix, и из паролей dovecot:
	// почта на него не принимается, войти в IMAP нельзя.
	f.call(http.MethodPatch, "/mail/mailboxes/ivan@example.com", map[string]any{"active": false}, http.StatusOK, nil)
	users, _ = f.agent.File("/etc/dovecot/monopanel/users")
	boxes, _ = f.agent.File("/etc/postfix/monopanel/mailboxes")
	if strings.Contains(users, "ivan@example.com:") || strings.Contains(boxes, "ivan@example.com ") {
		t.Error("выключенный ящик остался в конфигурации")
	}
}

// Домен-приёмник обрывает список проверок на OK: письмо от отправителя с
// несуществующим доменом должно дойти до него, а не улететь в отказ.
func TestLenientDomainReachesTheAccessMap(t *testing.T) {
	f := newMailFixture(t)
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "example.com", "user": "alex"}, http.StatusCreated, nil)
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "sink.example.com", "user": "alex", "lenient": true}, http.StatusCreated, nil)

	lenient, _ := f.agent.File("/etc/postfix/monopanel/lenient")
	if !strings.Contains(lenient, "sink.example.com OK") {
		t.Errorf("домена-приёмника нет в карте:\n%s", lenient)
	}
	if strings.Contains(lenient, "\nexample.com OK") {
		t.Errorf("обычный домен попал в карту мягких проверок:\n%s", lenient)
	}
	main, _ := f.agent.File("/etc/postfix/main.cf")
	before := strings.Index(main, "check_recipient_access hash:/etc/postfix/monopanel/lenient")
	after := strings.Index(main, "reject_unknown_sender_domain")
	if before < 0 || after < 0 || before > after {
		t.Error("карта приёмников должна стоять перед строгими проверками отправителя")
	}

	// Обратное переключение снимает поблажку.
	f.call(http.MethodPatch, "/mail/domains/sink.example.com", map[string]any{"lenient": false}, http.StatusOK, nil)
	lenient, _ = f.agent.File("/etc/postfix/monopanel/lenient")
	if strings.Contains(lenient, "sink.example.com") {
		t.Errorf("домен остался в карте после выключения:\n%s", lenient)
	}
}

func TestMailDomainRejectsDuplicateAndBadNames(t *testing.T) {
	f := newMailFixture(t)
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "example.com", "user": "alex"}, http.StatusCreated, nil)
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "example.com", "user": "alex"}, http.StatusConflict, nil)
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "не домен", "user": "alex"}, http.StatusUnprocessableEntity, nil)
	// Ящик с адресом уже занятого алиаса перехватил бы чужую почту.
	f.call(http.MethodPost, "/mail/mailboxes", map[string]any{"address": "ivan@example.com"}, http.StatusCreated, nil)
	f.call(http.MethodPost, "/mail/aliases", map[string]any{"address": "ivan@example.com", "destinations": []string{"other@example.com"}}, http.StatusConflict, nil)
	f.call(http.MethodPost, "/mail/mailboxes", map[string]any{"address": "ivan@other.example"}, http.StatusUnprocessableEntity, nil)
}

func TestSplitAddress(t *testing.T) {
	for _, c := range []struct {
		in    string
		local string
		ok    bool
	}{
		{"user@example.com", "user", true},
		{"User@Example.COM", "user", true},
		{"first.last@mail.example.com", "first.last", true},
		{"@example.com", "@", true}, // catch-all
		{"user", "", false},
		{"user@localhost", "", false},
		{"иван@example.com", "", false},
		{"user name@example.com", "", false},
	} {
		local, _, err := splitAddress(c.in)
		if c.ok != (err == nil) {
			t.Errorf("splitAddress(%q): err = %v", c.in, err)
			continue
		}
		if c.ok && local != c.local {
			t.Errorf("splitAddress(%q) = %q, ожидалось %q", c.in, local, c.local)
		}
	}
}

// Ключ DKIM годен, только если TXT-запись собрана из того же ключа, что лежит
// у opendkim: иначе подпись есть, а проверка не проходит.
func TestDKIMKeyMatchesItsRecord(t *testing.T) {
	priv, pub, err := newDKIMKey()
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(priv))
	if block == nil || block.Type != "RSA PRIVATE KEY" {
		t.Fatalf("opendkim ждёт PEM с приватным ключом, получил %v", block)
	}
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	der, err := base64.StdEncoding.DecodeString(pub)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	if !key.PublicKey.Equal(parsed.(*rsa.PublicKey)) {
		t.Error("в TXT-записи оказался чужой открытый ключ")
	}
	if key.N.BitLen() != 2048 {
		t.Errorf("длина ключа %d бит", key.N.BitLen())
	}
}

// Debian 13 and Ubuntu 26.04 ship dovecot 2.4, whose configuration syntax is
// not compatible with 2.3. The panel installs there too, with the 2.4
// template and the 2.4 quota field; a host that moves 2.3 → 2.4 in a release
// upgrade gets the new syntax at the next apply.
func TestMailInstallOnDovecot24(t *testing.T) {
	f := newMailFixtureWith(t, map[string]string{"dovecot-core": "1:2.4.1+dfsg1-6ubuntu1"})
	dove, ok := f.agent.File("/etc/dovecot/dovecot.conf")
	if !ok {
		t.Fatal("dovecot.conf не записан")
	}
	for _, want := range []string{
		"dovecot_config_version = 2.4.0",
		"mail_driver = maildir",
		"mail_path = /var/mail/monopanel/%{user | domain}/%{user | username}",
		"passdb passwd-file {",
		"passwd_file_path = /etc/dovecot/monopanel/users",
		"auth_allow_cleartext = no",
		"ssl_server_cert_file = ",
		"quota \"User quota\" {",
		"unix_listener /var/spool/postfix/private/dovecot-lmtp",
	} {
		if !strings.Contains(dove, want) {
			t.Errorf("dovecot.conf (2.4) без %q", want)
		}
	}
	for _, old := range []string{"mail_location", "disable_plaintext_auth", "ssl_cert = <", "default_fields", "userdb_quota_rule"} {
		if strings.Contains(dove, old) {
			t.Errorf("dovecot.conf (2.4) содержит синтаксис 2.3: %q", old)
		}
	}
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "example.com", "user": "alex"}, http.StatusCreated, nil)
	f.call(http.MethodPost, "/mail/mailboxes", map[string]any{"address": "ivan@example.com", "quota_mb": 512}, http.StatusCreated, nil)
	users, _ := f.agent.File("/etc/dovecot/monopanel/users")
	if !strings.Contains(users, "::::::userdb_quota_storage_size=512M") {
		t.Fatalf("квота в формате 2.4 не записана:\n%s", users)
	}

	// A release upgrade back on a 2.3 host is the reverse case: the apply
	// follows whatever dovecot is installed now.
	f.agent.PackageVersions = map[string]string{"dovecot-core": "1:2.3.21+dfsg1-3"}
	var ref struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPost, "/mail/apply", nil, http.StatusAccepted, &ref)
	if job := f.waitJob(ref.JobID); job.Status != store.JobDone {
		t.Fatalf("mail apply: %s %s", job.Status, job.Error)
	}
	dove, _ = f.agent.File("/etc/dovecot/dovecot.conf")
	if !strings.Contains(dove, "mail_location = maildir:") {
		t.Fatalf("после смены версии dovecot шаблон не сменился:\n%s", dove[:200])
	}
}

// The install stub starts postfix on loopback only, and a reload never
// rebinds its listeners: the install has to restart it. A port that still
// answers on 127.0.0.1 alone is reported as unreachable, not as listening.
func TestMailInstallRestartsPostfixAndSeesLoopbackOnly(t *testing.T) {
	f := newMailFixture(t)
	restarted := false
	for _, c := range f.agent.Calls() {
		if c.Path == "/v1/service" && strings.Contains(string(c.Body), `"postfix.service"`) && strings.Contains(string(c.Body), `"restart"`) {
			restarted = true
		}
	}
	if !restarted {
		t.Fatal("установка не перезапустила postfix — он остался бы на 127.0.0.1")
	}

	c := f.s.loadMailConfig(f.ctx)
	f.s.SetHostIPs(func() []string { return []string{"203.0.113.10"} })
	f.s.SetReach(func(ip string, port int) bool { return ip == "203.0.113.10" && port != 25 && port != 587 })
	missing := missingMailPorts(c, f.s.probePorts(allMailPorts()))
	joined := strings.Join(missing, ", ")
	if !strings.Contains(joined, "25/SMTP (only on 127.0.0.1)") || !strings.Contains(joined, "587/") || strings.Contains(joined, "993") {
		t.Fatalf("loopback-only listeners not reported: %v", missing)
	}
	// Without an outside address there is nothing to compare with.
	f.s.SetHostIPs(func() []string { return nil })
	if missing := missingMailPorts(c, f.s.probePorts(allMailPorts())); len(missing) != 0 {
		t.Fatalf("no outside address, yet ports reported: %v", missing)
	}
}

// A send-only domain is received by another server: this one signs its mail
// and sends it, but does not list it among the domains it receives — mail
// from a site to the domain's own addresses then goes to the real MX instead
// of a mailbox that does not exist here. It takes no mailboxes or aliases,
// cannot be lenient, and a domain with mailboxes cannot turn send-only
// without deleting them first.
func TestMailSendOnlyDomain(t *testing.T) {
	f := newMailFixture(t)
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "shop.example.com", "user": "alex", "send_only": true, "lenient": true}, http.StatusUnprocessableEntity, nil)
	var d store.MailDomain
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "shop.example.com", "user": "alex", "send_only": true}, http.StatusCreated, &d)
	if !d.SendOnly || d.DKIMSelector == "" {
		t.Fatalf("send-only domain: %+v", d)
	}
	domains, _ := f.agent.File("/etc/postfix/monopanel/domains")
	if strings.Contains(domains, "shop.example.com") {
		t.Fatalf("a send-only domain must not be received here:\n%s", domains)
	}
	signing, _ := f.agent.File("/etc/opendkim/SigningTable")
	keys, _ := f.agent.File("/etc/opendkim/KeyTable")
	if !strings.Contains(signing, "*@shop.example.com ") || !strings.Contains(keys, "._domainkey.shop.example.com shop.example.com:") {
		t.Fatalf("a send-only domain must still be signed:\n%s\n%s", signing, keys)
	}
	f.call(http.MethodPost, "/mail/mailboxes", map[string]any{"address": "info@shop.example.com"}, http.StatusUnprocessableEntity, nil)
	f.call(http.MethodPost, "/mail/aliases", map[string]any{"address": "sales@shop.example.com", "destinations": []string{"a@b.example"}}, http.StatusUnprocessableEntity, nil)
	f.call(http.MethodPatch, "/mail/domains/shop.example.com", map[string]any{"lenient": true}, http.StatusUnprocessableEntity, nil)

	// A receiving domain with a mailbox: turning it send-only would strand
	// the mailbox, so the panel asks for it to go first.
	f.call(http.MethodPost, "/mail/domains", map[string]any{"name": "example.com", "user": "alex"}, http.StatusCreated, nil)
	f.call(http.MethodPost, "/mail/mailboxes", map[string]any{"address": "ivan@example.com"}, http.StatusCreated, nil)
	f.call(http.MethodPatch, "/mail/domains/example.com", map[string]any{"send_only": true}, http.StatusConflict, nil)
	f.call(http.MethodDelete, "/mail/mailboxes/ivan@example.com", nil, http.StatusNoContent, nil)
	f.call(http.MethodPatch, "/mail/domains/example.com", map[string]any{"send_only": true}, http.StatusOK, &d)
	if !d.SendOnly {
		t.Fatal("the domain did not turn send-only")
	}
	if domains, _ := f.agent.File("/etc/postfix/monopanel/domains"); strings.Contains(domains, "example.com OK") {
		t.Fatalf("still received here:\n%s", domains)
	}
	// And back: received here again.
	f.call(http.MethodPatch, "/mail/domains/example.com", map[string]any{"send_only": false}, http.StatusOK, &d)
	if domains, _ := f.agent.File("/etc/postfix/monopanel/domains"); !strings.Contains(domains, "example.com OK") || strings.Contains(domains, "shop.example.com") {
		t.Fatalf("receiving domains:\n%s", domains)
	}
}

// The provider's SPF record gets this server added, never replaced.
func TestSPFWith(t *testing.T) {
	for in, want := range map[string]string{
		"v=spf1 include:_spf.yandex.net ~all": "v=spf1 include:_spf.yandex.net a:mail.example.com ~all",
		"v=spf1 include:_spf.google.com -all": "v=spf1 include:_spf.google.com a:mail.example.com -all",
		"v=spf1 a:mail.example.com ~all":      "v=spf1 a:mail.example.com ~all",
		"v=spf1 include:mx.ovh.com":           "v=spf1 include:mx.ovh.com a:mail.example.com",
		"v=spf1 include:spf.allmail.net ?all": "v=spf1 include:spf.allmail.net a:mail.example.com ?all",
	} {
		if got := spfWith(in, "a:mail.example.com"); got != want {
			t.Errorf("spfWith(%q) = %q, want %q", in, got, want)
		}
	}
}

// On EL the same stack goes by other package names, opendkim needs EPEL and
// CodeReady Builder, EL 9 ships a Postfix that knows neither
// compatibility_level 3.6 nor ">=TLSv1.2", EL 10 a Postfix without Berkeley
// DB, and the milter is a loopback port because SELinux keeps smtpd away from
// opendkim's unix socket.
func TestMailInstallOnEL(t *testing.T) {
	for _, tc := range []struct {
		name, osRelease, postfix, maps, mapType, compat, protocols string
	}{
		{"el9", "ID=almalinux\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=9.8\n", "2:3.5.25-3.el9_8", "btree cidr hash lmdb regexp", "hash", "2", "!SSLv2, !SSLv3, !TLSv1, !TLSv1.1"},
		{"el10", "ID=ol\nID_LIKE=fedora\nVERSION_ID=10.1\n", "2:3.8.5-10.el10_2", "cidr lmdb regexp texthash", "lmdb", "3.6", ">=TLSv1.2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withOSRelease(t, tc.osRelease)
			f := newMailFixtureOn(t, map[string]string{"postfix": tc.postfix, "dovecot": "1:2.3.21-19.el10"}, func(f *siteFixture) {
				f.agent.ToolOutput = map[string]string{"postconf": tc.maps}
				f.agent.ToolHook = func(req agentReq) *agentRes {
					if req.Name == "dnf" && len(req.Args) > 1 && req.Args[1] == "repolist" {
						return &agentRes{Output: "repo id      repo name      status\nbaseos   BaseOS   enabled\ncrb    CRB    disabled\ncrb-debuginfo   CRB - Debug   disabled\n"}
					}
					return nil
				}
			})
			// postfix starts once before the first postfix check: the check
			// would make its data directory with the label of /var/lib.
			start, check := -1, -1
			for i, c := range f.agent.Calls() {
				body := string(c.Body)
				if start < 0 && c.Path == "/v1/service" && strings.Contains(body, `"postfix.service"`) && strings.Contains(body, `"start"`) {
					start = i
				}
				if check < 0 && c.Path == "/v1/config/apply" && strings.Contains(body, `"/usr/sbin/postfix","check"`) {
					check = i
				}
			}
			if start < 0 || check < 0 || start > check {
				t.Errorf("postfix started at call %d, first postfix check at %d", start, check)
			}
			pkgs := ""
			for _, tool := range f.agent.Tools() {
				if tool.Name == "dnf" && strings.Contains(strings.Join(tool.Args, " "), "config-manager") {
					t.Errorf("a repository was switched on for good: %v", tool.Args)
				}
				if tool.Name == "postmap" && len(tool.Args) == 1 && !strings.HasPrefix(tool.Args[0], tc.mapType+":/etc/postfix/monopanel/") {
					t.Errorf("postmap %v: want %s: tables", tool.Args, tc.mapType)
				}
			}
			for _, call := range f.agent.Calls() {
				var req struct {
					Action   string   `json:"action"`
					Packages []string `json:"packages"`
				}
				if call.Path == "/v1/pkg" && json.Unmarshal(call.Body, &req) == nil {
					pkgs += " " + strings.Join(req.Packages, " ")
				}
			}
			for _, want := range []string{"dovecot-pigeonhole", "opendkim", "postfix"} {
				if !strings.Contains(pkgs, want) {
					t.Errorf("package %s never asked for: %s", want, pkgs)
				}
			}
			if strings.Contains(pkgs, "dovecot-core") {
				t.Errorf("Debian package names on EL: %s", pkgs)
			}
			main, _ := f.agent.File("/etc/postfix/main.cf")
			for _, want := range []string{
				"compatibility_level = " + tc.compat + "\n",
				"virtual_mailbox_maps = " + tc.mapType + ":/etc/postfix/monopanel/mailboxes",
				"alias_maps = " + tc.mapType + ":/etc/aliases",
				"smtpd_tls_protocols = " + tc.protocols + "\n",
				"smtp_tls_CAfile = /etc/pki/tls/certs/ca-bundle.crt",
				"smtpd_milters = { inet:127.0.0.1:8890, default_action=tempfail }, inet:127.0.0.1:8891\n",
			} {
				if !strings.Contains(main, want) {
					t.Errorf("main.cf lacks %q:\n%s", want, main)
				}
			}
			if tc.mapType == "lmdb" && (strings.Contains(main, "hash:") || strings.Contains(main, "btree:")) {
				t.Errorf("main.cf uses Berkeley DB tables on a Postfix without them:\n%s", main)
			}
			dkim, _ := f.agent.File("/etc/opendkim.conf")
			if !strings.Contains(dkim, "inet:8891@127.0.0.1") {
				t.Errorf("opendkim.conf: want a loopback socket:\n%s", dkim)
			}
			if _, ok := f.agent.File("/etc/default/opendkim"); ok {
				t.Error("/etc/default/opendkim written on EL")
			}
		})
	}
}

// EPEL's opendkim on EL 9 needs two libraries that only CodeReady Builder
// carries. The repository serves that one transaction (--enablerepo) and is
// never switched on: enabled for good, it feeds a plain dnf upgrade with
// packages nobody asked for. Where the install resolves without it (EL 10),
// it is not touched at all.
func TestMailInstallUsesCRBOnlyForTheTransaction(t *testing.T) {
	withOSRelease(t, "ID=almalinux\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=9.8\n")
	f := newMailFixtureOn(t, map[string]string{"postfix": "2:3.5.25-3.el9_8", "dovecot": "1:2.3.16-18.el9"}, func(f *siteFixture) {
		f.agent.ToolOutput = map[string]string{"postconf": "btree hash lmdb"}
		f.agent.MissingPackages = map[string]bool{"opendkim": true, "opendkim-tools": true}
		f.agent.InstallFails = map[string]string{"opendkim": "nothing provides libmilter.so.1.0()(64bit) needed by opendkim"}
		f.agent.ToolHook = func(req agentReq) *agentRes {
			if req.Name != "dnf" {
				return nil
			}
			if len(req.Args) > 1 && req.Args[1] == "repolist" {
				return &agentRes{Output: "repo id      repo name      status\nbaseos   BaseOS   enabled\ncrb-debuginfo   CRB - Debug   disabled\ncrb    CRB    disabled\n"}
			}
			if len(req.Args) > 2 && req.Args[1] == "install" {
				f.agent.MissingPackages = nil // the transaction went through
			}
			return &agentRes{}
		}
	})
	var install []string
	for _, tool := range f.agent.Tools() {
		if tool.Name == "dnf" && len(tool.Args) > 1 && tool.Args[1] == "install" {
			install = tool.Args
		}
		if tool.Name == "dnf" && strings.Contains(strings.Join(tool.Args, " "), "config-manager") {
			t.Errorf("CodeReady Builder switched on for good: %v", tool.Args)
		}
	}
	if got := strings.Join(install, " "); !strings.HasPrefix(got, "-y install --enablerepo=crb ") || !strings.Contains(got, "opendkim") {
		t.Fatalf("install with the repository for one transaction: %q", got)
	}
}

// A fresh install does not start opendkim before the panel's opendkim.conf
// is in place: on the distribution's (EL 10's names a key file that is not
// there) the unit crash-loops into its start limit, and the install's reload
// fails (seen on mp-alma10 with H22's fix pass, where the mail guard's
// package install widened the gap between the two).
func TestMailInstallStartsOpendkimOnThePanelsConfiguration(t *testing.T) {
	old := fixtureOSRelease
	fixtureOSRelease = "ID=almalinux\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=10.0\n"
	defer func() { fixtureOSRelease = old }()
	f := newMailFixtureOn(t, nil, func(f *siteFixture) { f.agent.Dormant = map[string]bool{"opendkim.service": true} })
	conf, restart := -1, -1
	for i, c := range f.agent.Calls() {
		b := string(c.Body)
		if c.Path == "/v1/config/apply" && strings.Contains(b, `"/etc/opendkim.conf"`) && conf < 0 {
			conf = i
		}
		if c.Path == "/v1/service" && strings.Contains(b, "opendkim.service") && strings.Contains(b, "reload-or-restart") && restart < 0 {
			restart = i
		}
	}
	if conf < 0 || (restart >= 0 && restart < conf) {
		t.Fatalf("opendkim (re)started at call %d, its configuration written at %d", restart, conf)
	}
}
