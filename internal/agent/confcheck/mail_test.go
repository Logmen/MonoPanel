package confcheck

import (
	"strings"
	"testing"

	"monopanel/internal/mailpolicy"
)

const (
	mainCf   = "/etc/postfix/main.cf"
	masterCf = "/etc/postfix/master.cf"
	dovecot  = "/etc/dovecot/dovecot.conf"
	dcUsers  = "/etc/dovecot/monopanel/users"
	dcConfD  = "/etc/dovecot/conf.d/90-x.conf"
)

func TestPostfixRefusals(t *testing.T) {
	runRefusals(t, []refusal{
		{"daemon directory", mainCf, "myhostname = mail.example.com\ndaemon_directory = /var/lib/monopanel/bin\n", []string{"daemon_directory", "line 2"}},
		{"command directory", mainCf, "command_directory = /tmp\n", []string{"command_directory"}},
		{"shlib directory", mainCf, "shlib_directory = /tmp\n", []string{"shlib_directory"}},
		{"meta directory", mainCf, "meta_directory = /var/lib/monopanel\n", []string{"meta_directory"}},
		{"queue directory", mainCf, "queue_directory = /etc\n", []string{"queue_directory"}},
		{"data directory", mainCf, "data_directory = /etc/cron.d\n", []string{"data_directory"}},
		{"sendmail path", mainCf, "sendmail_path = /tmp/sendmail\n", []string{"sendmail_path"}},
		{"newaliases path", mainCf, "newaliases_path = /tmp/x\n", []string{"newaliases_path"}},
		{"mail owner root", mainCf, "mail_owner = root\n", []string{"mail_owner"}},
		{"setgid group", mainCf, "setgid_group = root\n", []string{"setgid_group"}},
		{"default privs", mainCf, "default_privs = root\n", []string{"default_privs"}},
		{"import environment", mainCf, "import_environment = MAIL_CONFIG LD_PRELOAD=/tmp/x.so\n", []string{"import_environment"}},
		{"export environment", mainCf, "export_environment = LD_PRELOAD=/tmp/x.so\n", []string{"export_environment"}},
		{"mailbox command", mainCf, "mailbox_command = /bin/sh -c 'id > /tmp/x'\n", []string{"mailbox_command"}},
		{"home mailbox", mainCf, "home_mailbox = .ssh/authorized_keys\n", []string{"home_mailbox"}},
		{"forward path", mainCf, "forward_path = /var/lib/monopanel/fwd/$user\n", []string{"forward_path"}},
		{"command shell", mainCf, "local_command_shell = /tmp/sh\n", []string{"local_command_shell"}},
		{"debugger", mainCf, "debugger_command = /tmp/x\n", []string{"debugger_command"}},
		{"multi instance", mainCf, "multi_instance_wrapper = /tmp/x\n", []string{"multi_instance_wrapper"}},
		{"maillog into cron", mainCf, "maillog_file = /etc/cron.d/postfix\n", []string{"maillog_file"}},
		{"maillog below the panel's dir", mainCf, "maillog_file = /var/log/monopanel/mail.log\n", []string{"maillog_file"}},
		{"maillog prefixes", mainCf, "maillog_file_prefixes = /\n", []string{"maillog_file_prefixes"}},
		{"maillog compressor", mainCf, "maillog_file_compressor = /tmp/x\n", []string{"maillog_file_compressor"}},
		{"aliases elsewhere", mainCf, "alias_maps = hash:/var/lib/monopanel/aliases\n", []string{"alias_maps"}},
		{"alias database elsewhere", mainCf, "alias_database = hash:/tmp/aliases\n", []string{"alias_database"}},
		{"virtual uid root", mainCf, "virtual_uid_maps = static:0\n", []string{"virtual_uid_maps"}},
		{"virtual uid of a sudoer", mainCf, "virtual_uid_maps = static:1000\n", []string{"virtual_uid_maps", "vmail"}},
		{"virtual uid map", mainCf, "virtual_uid_maps = hash:/etc/postfix/monopanel/uids\n", []string{"virtual_uid_maps"}},
		{"virtual gid root", mainCf, "virtual_gid_maps = static:0\n", []string{"virtual_gid_maps"}},
		{"virtual base home", mainCf, "virtual_mailbox_base = /home/ubuntu\n", []string{"virtual_mailbox_base"}},
		{"virtual minimum uid", mainCf, "virtual_minimum_uid = 0\n", []string{"virtual_minimum_uid"}},
		{"session cache elsewhere", mainCf, "smtpd_tls_session_cache_database = btree:/etc/cron.d/x\n", []string{"smtpd_tls_session_cache_database"}},
		{"config directory", mainCf, "config_directory = /tmp\n", []string{"config_directory"}},
		{"in a continuation", mainCf, "smtpd_recipient_restrictions =\n    permit_mynetworks\nmailbox_command = /tmp/x\n", []string{"mailbox_command", "line 3"}},
		{"not a parameter", mainCf, "this is not postfix\n", nil},
		{"master program", masterCf, "evil unix - n n - - /tmp/evil\n", []string{"/tmp/evil"}},
		{"master shell", masterCf, "evil unix - n n - - sh\n", []string{"\"sh\""}},
		{"privileged smtpd", masterCf, "smtp inet n n n - - smtpd\n", []string{"unpriv"}},
		{"pipe as root", masterCf, "evil unix - n n - - pipe flags=R user=root argv=/bin/sh -c id\n", []string{"user=root"}},
		{"pipe without user", masterCf, "evil unix - n n - - pipe argv=/bin/sh -c id\n", []string{"user="}},
		{"pipe as the sudoer", masterCf, "evil unix - n n - - pipe user=ubuntu argv=/bin/sh -c id\n", []string{"user=ubuntu"}},
		{"pipe as a sudo system account", masterCf, "evil unix - n n - - pipe user=sysop argv=/bin/sh -c id\n", []string{"user=sysop", "sudo"}},
		{"pipe group root", masterCf, "evil unix - n n - - pipe user=vmail:root argv=/bin/id\n", []string{"user=vmail:root"}},
		{"pipe as the API", masterCf, "evil unix - n n - - spawn user=monopanel argv=/bin/id\n", []string{"user=monopanel"}},
		{"debugger flag", masterCf, "smtp inet n - n - - smtpd -D\n", []string{"-D"}},
		{"option daemon directory", masterCf, "smtp inet n - n - - smtpd -o daemon_directory=/tmp\n", []string{"daemon_directory"}},
		{"option group", masterCf, "smtp inet n - n - - smtpd\n  -o { import_environment = LD_PRELOAD=/tmp/x.so }\n", []string{"import_environment"}},
		{"option continued", masterCf, "smtp inet n - n - - smtpd\n  -o syslog_name=x\n  -o mailbox_command=/tmp/x\n", []string{"mailbox_command"}},
		{"short master line", masterCf, "smtp inet n - n\n", nil},
		{"dynamicmaps", "/etc/postfix/dynamicmaps.cf", "evil /tmp/evil.so dict_evil_open\n", []string{"dynamicmaps.cf"}},
		{"postfix-files", "/etc/postfix/postfix-files", "$queue_directory:d:root:root:755\n", []string{"postfix-files"}},
		{"sasl", "/etc/postfix/sasl/smtpd.conf", "pwcheck_method: saslauthd\n", []string{"smtpd.conf"}},
		{"maps subdirectory", "/etc/postfix/monopanel/sub/x", "x\n", []string{"monopanel/sub/x"}},
		// Postfix 3.9 initialises OpenSSL with tls_config_file as root; an
		// OpenSSL configuration loads engines and providers of any path.
		{"openssl configuration", mainCf, "tls_config_file = /etc/postfix/monopanel/evil.cnf\n", []string{"tls_config_file"}},
		{"openssl program", mainCf, "openssl_path = /var/www/alex/openssl\n", []string{"openssl_path"}},
		{"sasl configuration path", mainCf, "cyrus_sasl_config_path = /var/www/alex/sasl\n", []string{"cyrus_sasl_config_path"}},
		// Daemons open their tables as root and cidr quotes the lines it
		// cannot parse into the mail log.
		{"table of root's secrets", mainCf, "smtpd_client_restrictions = check_client_access cidr:/etc/shadow\n", []string{"cidr:/etc/shadow"}},
		{"table behind proxy", mainCf, "virtual_alias_maps = proxy:hash:/var/lib/monopanel/x\n", []string{"hash:/var/lib/monopanel/x"}},
		{"table inside unionmap", mainCf, "virtual_alias_maps = unionmap:{hash:/etc/postfix/monopanel/aliases, texthash:/root/x}\n", []string{"texthash:/root/x"}},
		{"table walks up", mainCf, "header_checks = regexp:/etc/postfix/../shadow\n", []string{"regexp:/etc/postfix/../shadow"}},
		{"client library table", mainCf, "virtual_alias_maps = proxy:mysql:/etc/postfix/monopanel/x.cf\n", []string{"mysql"}},
		{"table in a master option", masterCf, "smtp inet n - n - - smtpd -o smtpd_client_restrictions=check_client_access,cidr:/etc/shadow\n", []string{"cidr:/etc/shadow"}},
		// A program running as one of these is a step to root.
		{"pipe as the web server", masterCf, "x unix - n n - - pipe user=www-data argv=/bin/sh -c id\n", []string{"user=www-data"}},
		{"pipe as mysql", masterCf, "x unix - n n - - pipe user=mysql argv=/bin/sh -c id\n", []string{"user=mysql"}},
		{"pipe with the web server's group", masterCf, "x unix - n n - - pipe user=vmail:nginx argv=/bin/id\n", []string{"vmail:nginx"}},
		{"spawn as opendkim", masterCf, "x unix - n n - 0 spawn user=opendkim argv=/bin/id\n", []string{"user=opendkim"}},
		{"vertical tab continuation", mainCf, "myhostname = x\n\vdaemon_directory = /tmp\n", []string{"'\\v'"}},
		// postfix puts the values of other parameters in place before it
		// looks for a table.
		{"table type of another parameter", mainCf, "t = cidr\nsmtpd_client_restrictions = check_client_access ${t}:/etc/shadow\n", []string{"${t}:/etc/shadow", "line 2"}},
		{"table type without braces", mainCf, "t = cidr\nmynetworks = $t:/etc/shadow\n", []string{"$t:/etc/shadow"}},
		{"table type in parentheses", mainCf, "t = cidr\nmynetworks = $(t):/etc/shadow\n", []string{"$(t):/etc/shadow"}},
		{"client table type of another parameter", mainCf, "t = mysql\nvirtual_alias_maps = $t:/etc/postfix/monopanel/x.cf\n", []string{"$t:"}},
		{"table of two halves", mainCf, "a = ci\nb = dr:/etc/shadow\nmynetworks = ${a}${b}\n", []string{"${a}${b}", "line 3"}},
		{"second half of a table", mainCf, "b = dr:/etc/shadow\nmynetworks = ci$b\n", []string{"ci$b"}},
		{"first half of a table", mainCf, "a = x,ci\nmynetworks = smtp:${a}dr:/etc/shadow\n", []string{"smtp:${a}dr:/etc/shadow"}},
		{"path after a separator", mainCf, "a = x,\nmynetworks = y:${a}/etc/shadow\n", []string{"${a}/etc/shadow"}},
		{"list from main.cf in two halves", mainCf, "a = /etc/postfix/main\nmynetworks = ${a}.cf\n", []string{"${a}.cf"}},
		{"table name of another parameter", mainCf, "n = etc/shadow\nmynetworks = cidr:/$n\n", []string{"cidr:/$n"}},
		{"excluded table", mainCf, "mynetworks = !cidr:/etc/shadow\n", []string{"cidr:/etc/shadow"}},
		{"table behind debug", mainCf, "mynetworks = debug:proxy:cidr:/etc/shadow\n", []string{"cidr:/etc/shadow"}},
		// A list takes a file, too, and what the file names in turn.
		{"list from a file", mainCf, "mynetworks = /etc/shadow\n", []string{"file /etc/shadow"}},
		{"list from a file among others", mainCf, "mydestination = localhost, /etc/shadow\n", []string{"file /etc/shadow"}},
		{"list from an excluded file", mainCf, "mynetworks = !/etc/shadow\n", []string{"file /etc/shadow"}},
		{"list from the panel's tables", mainCf, "mynetworks = /etc/postfix/monopanel/x\n", []string{"file /etc/postfix/monopanel/x"}},
		{"list from the panel's tables, spelled out", mainCf, "relay_domains = /etc/postfix/./monopanel//x\n", []string{"monopanel//x"}},
		{"list from the panel's tables by reference", mainCf, "relay_domains = $config_directory/monopanel/x\n", []string{"/etc/postfix/monopanel/x"}},
		{"list from main.cf", mainCf, "mynetworks = /etc/postfix/main.cf\n", []string{"main.cf"}},
		{"list from a file above", mainCf, "mynetworks = /etc/postfix/../shadow\n", []string{"/etc/postfix/../shadow"}},
		{"parameter of the administrator's with a file", mainCf, "x = /etc/shadow\n", []string{"\"x\"", "file /etc/shadow"}},
		{"origin from a file", mainCf, "myorigin = /etc/shadow\n", []string{"myorigin"}},
		{"list in a master option", masterCf, "smtp inet n - n - - smtpd -o mynetworks=/etc/shadow\n", []string{"file /etc/shadow"}},
		{"table type in a master option", masterCf, "smtp inet n - n - - smtpd -o { mynetworks = ${t}:/etc/shadow }\n", []string{"${t}:/etc/shadow"}},
		// The parameters that do take a path do not lend it to a list.
		{"key as a list", mainCf, "smtpd_tls_key_file = /etc/shadow\nmynetworks = $smtpd_tls_key_file\n", []string{"$smtpd_tls_key_file", "line 2"}},
		{"key as a list, in capitals", mainCf, "SMTPD_TLS_KEY_FILE = /etc/shadow\nmynetworks = ${SMTPD_TLS_KEY_FILE}\n", []string{"SMTPD_TLS_KEY_FILE"}},
		{"key through a parameter", mainCf, "x = $smtpd_tls_key_file\n", []string{"$smtpd_tls_key_file"}},
		{"name for people as a list", mainCf, "mail_name = /etc/shadow\nmynetworks = $mail_name\n", []string{"$mail_name"}},
		{"mail as a list", mainCf, "mynetworks = $virtual_mailbox_base\n", []string{"$virtual_mailbox_base"}},
		{"a name like a key's", mainCf, "my_tls_key_file = /etc/shadow\n", []string{"file /etc/shadow"}},
		// The texts of a conditional reference are values themselves.
		{"table in a condition", mainCf, "mynetworks = ${x?cidr:/etc/shadow}\n", []string{"cidr:/etc/shadow"}},
		{"file in a condition", mainCf, "mynetworks = ${x?{a}:{/etc/shadow}}\n", []string{"file /etc/shadow"}},
		{"file in a negative condition", mainCf, "mynetworks = ${x:/etc/shadow}\n", []string{"file /etc/shadow"}},
		{"file in a comparison", mainCf, "mynetworks = ${{$x} == {a} ? {/etc/shadow} : {b}}\n", []string{"file /etc/shadow"}},
		{"table around a condition", mainCf, "mynetworks = c${x?i}dr:/etc/shadow\n", []string{"c${x?i}dr:/etc/shadow"}},
		{"table around nothing", mainCf, "mynetworks = ci${x?}dr:/etc/shadow\n", []string{"ci${x?}dr:/etc/shadow"}},
		{"table type in a condition", mainCf, "mynetworks = ${x?{cidr}:{a}}:/etc/shadow\n", []string{"/etc/shadow"}},
		{"reference in a condition", mainCf, "mynetworks = ${x?$smtpd_tls_key_file}\n", []string{"$smtpd_tls_key_file"}},
		// The host's names stand inside other words: nothing but names.
		{"table as the domain", mainCf, "mydomain = cidr:/etc/shadow\n", []string{"mydomain", "one plain name"}},
		{"separator after the domain", mainCf, "mydomain = a,\n", []string{"mydomain"}},
		{"domain of another parameter", mainCf, "mydomain = $x\n", []string{"mydomain"}},
		{"empty domain before a file", mainCf, "mydomain =\nmynetworks = $mydomain/etc/shadow\n", []string{"$mydomain/etc/shadow"}},
		{"domain as a table type", mainCf, "mydomain = cidr\nmynetworks = $mydomain:/etc/shadow\n", []string{"$mydomain:/etc/shadow"}},
		{"host name in a master option", masterCf, "smtp inet n - n - - smtpd -o myhostname=cidr:/etc/shadow\n", []string{"myhostname"}},
		{"open reference", mainCf, "mynetworks = ${x\n", []string{"mynetworks"}},
		{"lone dollar", mainCf, "mynetworks = a$ b\n", []string{"mynetworks"}},
		{"unknown reference", mainCf, "mynetworks = ${x!/etc/shadow}\n", []string{"${x!/etc/shadow}"}},
		// Paths of parameters of their own.
		{"bounce texts elsewhere", mainCf, "bounce_template_file = /etc/shadow\n", []string{"bounce_template_file"}},
		{"bounce texts by reference", mainCf, "bounce_template_file = $x\n", []string{"bounce_template_file"}},
		{"sasl name walks up", mainCf, "smtpd_sasl_type = cyrus\nsmtpd_sasl_path = ../../var/lib/monopanel/x\n", []string{"smtpd_sasl_path"}},
		{"sasl name by reference", mainCf, "smtp_sasl_path = $x\n", []string{"smtp_sasl_path"}},
		{"log moved elsewhere", mainCf, "maillog_file_rotate_suffix = /../../etc/cron.d/x\n", []string{"maillog_file_rotate_suffix"}},
		{"log moved elsewhere by a word", mainCf, "maillog_file_rotate_suffix = x/../../../etc/cron.d/x\n", []string{"maillog_file_rotate_suffix", "moves the log"}},
		// Accounts and groups a filter may not run with, though the master.cf
		// in place has polkitd and opendkim's group.
		{"pipe as polkit", masterCf, "x unix - n n - - pipe user=polkitd argv=/bin/id\n", []string{"user=polkitd", "what others may ask of root"}},
		{"pipe as a systemd service", masterCf, "x unix - n n - - pipe user=systemd-resolve argv=/bin/id\n", []string{"user=systemd-resolve", "systemd"}},
		{"pipe as phpMyAdmin", masterCf, "x unix - n n - - pipe user=monopanel-pma argv=/bin/id\n", []string{"user=monopanel-pma"}},
		{"pipe as another system account", masterCf, "x unix - n n - - pipe user=mailfilter argv=/bin/id\n", []string{"user=mailfilter", "agent.mail_filter_users"}},
		{"spawn as another system account", masterCf, "x unix - n n - 0 spawn user=mailfilter argv=/bin/id\n", []string{"user=mailfilter"}},
		{"pipe with another account's group", masterCf, "x unix - n n - - pipe user=vmail:mailfilter argv=/bin/id\n", []string{"user=vmail:mailfilter", "is not in"}},
		{"pipe with the host keys' group", masterCf, "x unix - n n - - pipe user=vmail:ssh_keys argv=/bin/id\n", []string{"ssh_keys"}},
		{"pipe with the group of the DKIM keys", masterCf, "x unix - n n - - pipe user=debian-spamd:opendkim argv=/bin/id\n", []string{"group opendkim", "DKIM keys"}},
		{"pipe as a filter with another group", masterCf, "x unix - n n - - pipe user=debian-spamd:postfix argv=/bin/id\n", []string{"user=debian-spamd:postfix"}},
	})
	// The panel's tables and caches, ${data_directory} included.
	pass(t, mainCf, "alias_maps = hash:/etc/aliases\nvirtual_alias_maps = proxy:hash:/etc/postfix/monopanel/aliases\nsmtpd_tls_session_cache_database = btree:${data_directory}/smtpd_scache\npostscreen_cache_map = btree:$data_directory/postscreen_cache\nsmtpd_milters = local:/run/opendkim/opendkim.sock, inet:127.0.0.1:8891\nlocal_recipient_maps = proxy:unix:passwd.byname $alias_maps\ntls_config_file = default\n")
	pass(t, masterCf, "x unix - n n - - pipe flags=DRhu user=vmail:vmail argv=/usr/lib/dovecot/dovecot-lda -f ${sender} -d ${recipient}\n")
}

// What an administrator's own main.cf and master.cf may say: the stock
// values of the distributions, relays, tables and lists of root's own, load
// dependent limits, filters.
func TestPostfixOverridesPass(t *testing.T) {
	for name, content := range map[string]string{
		"names":           "myorigin = /etc/mailname\nmydomain = example.com\nmyhostname = mail.$mydomain\nmydestination = $myhostname, localhost.$mydomain, localhost, $mydomain\n",
		"non-ascii name":  "myhostname = почта.example.com\n",
		"banner":          "smtpd_banner = $myhostname ESMTP $mail_name (Debian/GNU) /$x\nmail_name = Mail/1\nsyslog_name = postfix/$service_name\nrecipient_delimiter = /\n",
		"networks":        "mynetworks = 127.0.0.0/8, !10.1.0.0/16 [::1]/128 /etc/postfix/networks, cidr:/etc/postfix/networks.cidr, !/etc/postfix/not\nrelay_domains = $mydestination, hash:/etc/postfix/relay\n",
		"relay":           "relayhost = [smtp.$mydomain]:587\nsmtp_fallback_relay = $mydomain:25\nsmtp_sasl_password_maps = static:user:pa$$word/x\n",
		"own parameters":  "relay = smtp.example.com\nmua_client = permit_sasl_authenticated, reject\nrelayhost = [$relay]:587\ndefault_transport = smtp:$relay\nsmtpd_client_restrictions = $mua_client\n",
		"directories":     "virtual_alias_maps = hash:$config_directory/virtual\naddress_verify_map = btree:${data_directory}/verify\nvirtual_transport = lmtp:unix:$queue_directory/private/x\nmynetworks = ${config_directory}/networks\n",
		"certificates":    "smtpd_tls_cert_file = /etc/ssl/x.pem\nsmtpd_tls_key_file = $smtpd_tls_cert_file\nsmtp_tls_CAfile = /etc/pki/tls/certs/ca-bundle.crt\nsmtpd_tls_dh1024_param_file = ${config_directory}/dh2048.pem\nsmtpd_tls_chain_files = /etc/ssl/a.pem, /etc/ssl/b.pem\ntlsproxy_tls_cert_file = $smtpd_tls_cert_file\ntlsproxy_client_CApath = /etc/ssl/certs\n",
		"under stress":    "smtpd_timeout = ${stress?{10}:{300}}s\nsmtpd_hard_error_limit = ${stress?{1}:{20}}\nsmtpd_junk_command_limit = ${stress?1}${stress:100}\nsmtpd_client_restrictions = ${stress?{reject}:{permit_mynetworks, $x}}\nmynetworks_style = ${{$compatibility_level} <level {2} ? {subnet} : {host}}\n",
		"maps":            "proxy_read_maps = $local_recipient_maps $mydestination proxy:unix:passwd.byname proxy:$virtual_alias_maps\nvirtual_alias_maps = unionmap:{$x, hash:/etc/postfix/monopanel/aliases}\n",
		"milters":         "smtpd_milters = { unix:/run/x.sock, default_action=accept }, inet:127.0.0.1:11332\nsmtpd_recipient_restrictions = check_policy_service unix:private/policy\nsmtpd_end_of_data_restrictions = check_policy_service { unix:private/quota-status, default_action=DUNNO, timeout=10s }\n",
		"milter macros":   "milter_macro_v = $mail_name $mail_version\nmilter_macro_daemon_name = ORIGINATING/$myhostname\nmilter_macro_defaults = auth_type=TLS, v=$mail_name\nmilter_connect_macros = j {daemon_name} v\n",
		"ciphers":         "tls_high_cipherlist = aNULL:-aNULL:HIGH:@STRENGTH\nsmtpd_tls_mandatory_protocols = !SSLv2, !SSLv3\n",
		"paths":           "bounce_template_file = $config_directory/bounce.cf\nsmtpd_sasl_path = /run/dovecot/auth-client\nmaillog_file_rotate_suffix = %Y%m%d-%H%M%S\ntls_random_source = dev:/dev/urandom\ntls_random_exchange_name = ${data_directory}/prng_exch\n",
		"nothing there":   "relayhost =\nmydomain =\nsmtpd_sasl_path =\nbounce_template_file =\n",
		"dollar in a map": "transport_maps = inline:{ example.com=smtp:[$relay]:25 }\n",
	} {
		t.Run(name, func(t *testing.T) { pass(t, mainCf, content) })
	}
	pass(t, masterCf, "relay unix - - n - - smtp -o syslog_name=postfix/$service_name -o smtp_helo_timeout=5\nsubmission inet n - n - - smtpd -o smtpd_client_restrictions=$mua_client_restrictions\n")
	// The panel's accounts may run a filter, and the account the master.cf in
	// place already names goes on running its own.
	pass(t, masterCf, "x unix - n n - - pipe user=alex argv=/var/www/alex/bin/filter\ny unix - n n - - pipe user=alex:alex argv=/bin/true\n")
	pass(t, masterCf, "spamassassin unix - n n - - pipe\n  flags=Rq user=debian-spamd argv=/usr/bin/spamc -f ${sender}\n")
}

// Root names further accounts for mail filters in config.yaml, but for the
// ones no command may run as.
func TestMailFilterUsers(t *testing.T) {
	Configure(Layout{MailFilterUsers: []string{"mailfilter", "polkitd", "ubuntu", "sysop"}})
	t.Cleanup(func() { Configure(Layout{}) })
	pass(t, masterCf, "x unix - n n - - pipe user=mailfilter argv=/bin/true\ny unix - n n - 0 spawn user=mailfilter:mailfilter argv=/bin/true\n")
	refuse(t, masterCf, "x unix - n n - - pipe user=mailfilter:polkitd argv=/bin/true\n", "polkitd")
	refuse(t, masterCf, "x unix - n n - - pipe user=polkitd argv=/bin/true\n", "polkitd")
	refuse(t, masterCf, "x unix - n n - - pipe user=ubuntu argv=/bin/true\n", "ubuntu")
	refuse(t, masterCf, "x unix - n n - - pipe user=sysop argv=/bin/true\n", "sysop")
}

const dcHead = "first_valid_uid = 990\nlast_valid_uid = 990\n"

func TestDovecotRefusals(t *testing.T) {
	runRefusals(t, []refusal{
		{"executable", dovecot, dcHead + "service imap {\n  executable = /tmp/evil\n}\n", []string{"executable", "line 4"}},
		{"quota-status by another name", dovecot, dcHead + "service quota {\n  executable = quota-status -p postfix\n}\n", []string{"executable"}},
		{"another program of quota-status", dovecot, dcHead + "service quota-status {\n  executable = script -p postfix\n}\n", []string{"executable"}},
		{"more than quota-status", dovecot, dcHead + "service quota-status {\n  executable = quota-status -p postfix -c /tmp/x\n}\n", []string{"executable"}},
		{"its executable by the prefix", dovecot, dcHead + "service quota-status {\n  service_executable = quota-status -p postfix\n}\n", []string{"service_executable"}},
		{"its executable in a listener", dovecot, dcHead + "service quota-status {\n  unix_listener x {\n    executable = quota-status -p postfix\n  }\n}\n", []string{"executable"}},
		{"import environment", dovecot, dcHead + "import_environment = LD_PRELOAD=/tmp/x.so\n", []string{"import_environment"}},
		{"plugin dir", dovecot, dcHead + "mail_plugin_dir = /tmp\n", []string{"mail_plugin_dir"}},
		{"base dir", dovecot, dcHead + "base_dir = /var/lib/monopanel/run\n", []string{"base_dir"}},
		{"dsync command", dovecot, dcHead + "dsync_remote_cmd = /bin/sh -c id\n", []string{"dsync_remote_cmd"}},
		{"doveadm password", dovecot, dcHead + "doveadm_password = secret\n", []string{"doveadm_password"}},
		{"service as root", dovecot, dcHead + "service imap-login {\n  user = root\n}\n", []string{"user = root"}},
		{"service shadow group", dovecot, dcHead + "service auth {\n  extra_groups = shadow\n}\n", []string{"shadow"}},
		{"listener path", dovecot, dcHead + "service auth {\n  unix_listener /etc/cron.d/x {\n    mode = 0600\n  }\n}\n", []string{"/etc/cron.d/x"}},
		{"listener for everybody", dovecot, dcHead + "service auth {\n  unix_listener auth-userdb {\n    mode = 0666\n  }\n}\n", []string{"mode = 0666"}},
		{"listener for the API", dovecot, dcHead + "service doveadm {\n  unix_listener doveadm-server {\n    user = monopanel\n  }\n}\n", []string{"user = monopanel"}},
		{"checkpassword", dovecot, dcHead + "passdb {\n  driver = checkpassword\n  args = /tmp/x\n}\n", []string{"checkpassword"}},
		{"lua passdb 2.4", dovecot, dcHead + "passdb lua {\n  lua_file = /tmp/x.lua\n}\n", []string{"lua"}},
		{"static userdb", dovecot, dcHead + "userdb {\n  driver = static\n  args = uid=1000 gid=1000 home=/home/ubuntu\n}\n", nil},
		{"userdb uid root", dovecot, dcHead + "userdb {\n  driver = passwd-file\n  args = /etc/dovecot/monopanel/users\n  default_fields = uid=0 gid=990 home=/var/mail/monopanel/%d/%n\n}\n", []string{"uid=0"}},
		{"userdb home elsewhere", dovecot, dcHead + "userdb {\n  driver = passwd-file\n  args = /etc/dovecot/monopanel/users\n  default_fields = uid=990 gid=990 home=/home/ubuntu\n}\n", []string{"home=/home/ubuntu"}},
		{"userdb fields 2.4", dovecot, dcHead + "userdb passwd-file {\n  passwd_file_path = /etc/dovecot/monopanel/users\n  fields {\n    uid = 1000\n  }\n}\n", []string{"uid"}},
		{"userdb extra field", dovecot, dcHead + "userdb {\n  driver = passwd-file\n  args = /etc/dovecot/monopanel/users\n  override_fields = first_valid_uid=0\n}\n", []string{"first_valid_uid=0"}},
		{"passwd-file elsewhere", dovecot, dcHead + "passdb {\n  driver = passwd-file\n  args = scheme=BLF-CRYPT /var/lib/monopanel/users\n}\n", []string{"/var/lib/monopanel/users"}},
		{"mbox in the home", dovecot, dcHead + "mail_location = mbox:~/.ssh:INBOX=~/.ssh/authorized_keys\n", []string{"mail_location"}},
		{"maildir elsewhere", dovecot, dcHead + "mail_location = maildir:/home/%u/Maildir\n", []string{"mail_location"}},
		{"mbox driver", dovecot, dcHead + "mail_driver = mbox\n", []string{"mail_driver"}},
		{"mail path elsewhere", dovecot, dcHead + "mail_path = /root/%{user}\n", []string{"mail_path"}},
		{"mail uid root", dovecot, dcHead + "mail_uid = 0\n", []string{"mail_uid"}},
		{"mail uid of a sudoer", dovecot, dcHead + "mail_uid = 1000\n", []string{"mail_uid", "vmail"}},
		{"first valid uid zero", dovecot, "first_valid_uid = 0\nlast_valid_uid = 990\n", []string{"first_valid_uid"}},
		{"no pinned uids", dovecot, "protocols = imap\n", []string{"first_valid_uid"}},
		{"pinned in a section", dovecot, "first_valid_uid = 990\nprotocol imap {\n  last_valid_uid = 990\n}\n", []string{"last_valid_uid"}},
		{"pinned in conf.d", dcConfD, "first_valid_uid = 0\n", []string{"first_valid_uid"}},
		{"log path cron", dovecot, dcHead + "log_path = /etc/cron.d/dovecot\n", []string{"log_path"}},
		{"log path below the panel's dir", dovecot, dcHead + "info_log_path = /var/log/monopanel/dovecot.log\n", []string{"info_log_path"}},
		{"include shadow", dovecot, dcHead + "!include /etc/shadow\n", []string{"/etc/shadow"}},
		{"include the users file", dovecot, dcHead + "!include_try monopanel/users\n", []string{"monopanel/users"}},
		{"include dotdot", dovecot, dcHead + "!include ../x.conf\n", []string{".."}},
		// dovecot globs the path with GLOB_BRACE: each of these reads
		// /var/lib/monopanel/x.conf, the API's own file, as root's
		// configuration.
		{"include through braces", dovecot, dcHead + "!include /etc/dovecot/{..,x}/{..,x}/var/lib/monopanel/x.conf\n", []string{"{..,x}", "glob"}},
		{"include through escaped dots", dovecot, dcHead + "!include_try /etc/dovecot/\\.\\./\\.\\./var/lib/monopanel/x.conf\n", []string{"glob"}},
		{"include through quoted escapes", dovecot, dcHead + "!include \"/etc/dovecot/\\\\.\\\\./\\\\.\\\\./var/lib/monopanel/x.conf\"\n", []string{"glob"}},
		{"include through a wildcard directory", dovecot, dcHead + "!include conf.d/.*/.*/.*/var/lib/monopanel/x.conf\n", []string{".*", "glob"}},
		{"privileged group", dovecot, dcHead + "mail_privileged_group = shadow\n", []string{"shadow"}},
		{"internal user root", dovecot, dcHead + "default_internal_user = root\n", []string{"default_internal_user"}},
		{"value from a file", dovecot, dcHead + "mail_location = </var/lib/monopanel/x\n", []string{"<file"}},
		{"crypto device", dovecot, dcHead + "ssl_crypto_device = pkcs11\n", []string{"ssl_crypto_device"}},
		{"continued key", dovecot, dcHead + "exe\\\ncutable = /tmp/x\n", nil},
		{"unclosed", dovecot, dcHead + "service imap {\n", nil},
		{"users uid", dcUsers, "a@example.com:{BLF-CRYPT}x:0:0::/root::\n", []string{"field 3"}},
		{"users home", dcUsers, "a@example.com:{BLF-CRYPT}x::::/home/ubuntu:::\n", []string{"field 6"}},
		{"users shell", dcUsers, "a@example.com:{BLF-CRYPT}x:::::/bin/sh::\n", []string{"field 7"}},
		{"users extra uid", dcUsers, "a@example.com:{BLF-CRYPT}x::::::userdb_uid=0\n", []string{"userdb_uid=0"}},
		{"users extra mail", dcUsers, "a@example.com:{BLF-CRYPT}x::::::userdb_mail=mbox:/root\n", []string{"userdb_mail"}},
		{"users name", dcUsers, "../../a:{BLF-CRYPT}x::::::\n", nil},
		{"other file", "/etc/dovecot/dovecot-sql", "driver = sqlite\n", []string{"dovecot-sql"}},
		// The passwd-file is the panel's users file and no other: another
		// file's extra fields (userdb_mail_plugin_dir, userdb_system_groups_user)
		// would go unread here.
		{"passwd-file of another name", dovecot, dcHead + "userdb {\n  driver = passwd-file\n  args = /etc/dovecot/evil.conf\n}\n", []string{"/etc/dovecot/evil.conf"}},
		{"passwd-file path 2.4", dovecot, dcHead + "userdb passwd-file {\n  passwd_file_path = /etc/dovecot/conf.d/x.conf\n}\n", []string{"passwd_file_path"}},
		{"passwd-file path at the top", dovecot, dcHead + "userdb_passwd_file_path = /etc/dovecot/x.ext\n", []string{"/etc/dovecot/x.ext"}},
		// dovecot 2.4 spells the settings of a filter with its prefix too, and
		// writes lists as sections.
		{"prefixed driver", dovecot, dcHead + "passdb_driver = checkpassword\n", []string{"checkpassword"}},
		{"prefixed driver in its passdb", dovecot, dcHead + "passdb x {\n  passdb_driver = lua\n}\n", []string{"lua"}},
		{"prefixed service user", dovecot, dcHead + "service imap-login {\n  service_user = root\n}\n", []string{"service_user = root"}},
		{"service user at the top", dovecot, dcHead + "service_user = root\n", []string{"root"}},
		{"prefixed executable", dovecot, dcHead + "service x {\n  service_executable = /bin/sh\n}\n", []string{"service_executable"}},
		{"prefixed listener mode", dovecot, dcHead + "service auth {\n  unix_listener auth-userdb {\n    unix_listener_mode = 0666\n  }\n}\n", []string{"0666"}},
		{"environment as a list", dovecot, dcHead + "import_environment {\n  LD_PRELOAD = /var/www/alex/evil.so\n}\n", []string{"import_environment"}},
		{"extra groups as a list", dovecot, dcHead + "service auth {\n  extra_groups {\n    docker = yes\n  }\n}\n", []string{"docker"}},
		{"access groups as a list", dovecot, dcHead + "mail_access_groups {\n  shadow = yes\n}\n", []string{"shadow"}},
		{"userdb fields at the top", dovecot, dcHead + "userdb_fields {\n  uid = 0\n}\n", []string{"uid"}},
		{"setting by its path", dovecot, dcHead + "service/auth/executable = /bin/sh\n", []string{"service/auth/executable"}},
		{"group of settings", dovecot, dcHead + "group @svc {\n  user = root\n}\n", []string{"groups of settings"}},
		{"group of settings with a name", dovecot, dcHead + "group @svc x {\n  user = root\n}\n", nil},
		{"group reference", dovecot, dcHead + "service auth {\n  @svc = x\n}\n", []string{"@svc"}},
		// str_unescape drops every backslash: the check sees what dovecot does.
		{"escaped dots in a quoted path", dovecot, dcHead + "mail_location = \"maildir:/var/mail/monopanel/\\.\\./\\.\\./etc\"\n", []string{"mail_location"}},
		// An included file goes on inside the section that is open; read on
		// its own it says nothing about what its lines set there.
		{"include inside a passdb", dovecot, dcHead + "passdb {\n  driver = passwd-file\n  !include conf.d/x.conf\n}\n", []string{"!include conf.d/x.conf", "passdb", "line 5"}},
		{"include inside a service", dovecot, dcHead + "service auth {\n  !include_try conf.d/x.conf\n}\n", []string{"!include_try", "service"}},
		{"include inside a listener", dovecot, dcHead + "service auth {\n  unix_listener auth-userdb {\n    mode = 0600\n    !include /etc/dovecot/x.conf\n  }\n}\n", []string{"unix_listener"}},
		{"include inside a section of conf.d", dcConfD, "service auth {\n  !include x.conf\n}\n", []string{"!include x.conf"}},
		// Programs named by other settings than executable.
		{"winbind helper", dovecot, dcHead + "auth_winbind_helper_path = /var/lib/monopanel/x\n", []string{"auth_winbind_helper_path"}},
		{"winbind", dovecot, dcHead + "auth_use_winbind = yes\n", []string{"auth_use_winbind"}},
		{"ntlm", dovecot, dcHead + "auth_mechanisms = plain login NTLM\n", []string{"auth_mechanisms", "helper program"}},
		{"gss-spnego", dovecot, dcHead + "auth_mechanisms = plain, gss-spnego\n", []string{"auth_mechanisms"}},
		{"ntlm as a list", dovecot, dcHead + "auth_mechanisms {\n  plain = yes\n  ntlm = yes\n}\n", []string{"auth_mechanisms ntlm", "line 5"}},
		{"the services' directory", dovecot, dcHead + "libexec_dir = /var/lib/monopanel/bin\n", []string{"libexec_dir"}},
		{"replica over a command", dovecot, dcHead + "plugin {\n  mail_replica = remote:x@example.com\n}\n", []string{"mail_replica", "tcp:"}},
		{"replica of another setting", dovecot, dcHead + "plugin {\n  mail_replica = $x\n}\n", []string{"mail_replica"}},
		{"the replicator's parameters", dovecot, dcHead + "replication_dsync_parameters = -d -l 30 x\n", []string{"replication_dsync_parameters"}},
		{"the director's program", dovecot, dcHead + "director_flush_socket = exec:/tmp/x\n", []string{"director_flush_socket"}},
		{"chroot of a service", dovecot, dcHead + "service lmtp {\n  chroot = /var/lib/monopanel/x\n}\n", []string{"chroot = /var/lib/monopanel/x"}},
		{"chroot of every service", dovecot, dcHead + "service_chroot = /var/www/alex\n", []string{"service_chroot"}},
		{"chroot walks up", dovecot, dcHead + "service lmtp {\n  chroot = ..\n}\n", []string{"chroot = .."}},
		{"chroot of the mail processes", dovecot, dcHead + "mail_chroot = /var/lib/monopanel/x\n", []string{"mail_chroot"}},
		// Whoever answers the userdb lookup of a mail process sets its
		// account and its plugins.
		{"another auth service", dovecot, dcHead + "auth_socket_path = /run/monopanel/x.sock\n", []string{"auth_socket_path", "run directory"}},
		{"another auth service of lmtp", dovecot, dcHead + "protocol lmtp {\n  auth_socket_path = /run/dovecot/../monopanel/x.sock\n}\n", []string{"auth_socket_path"}},
		{"another auth service below dovecot's", dovecot, dcHead + "auth_socket_path = /run/dovecot/a/b\n", []string{"auth_socket_path"}},
		{"lmtp's traffic", dovecot, dcHead + "lmtp_rawlog_dir = /etc/cron.d\n", []string{"lmtp_rawlog_dir"}},
		{"lmtp's proxy traffic", dovecot, dcHead + "protocol lmtp {\n  lmtp_proxy_rawlog_dir = /etc/cron.d\n}\n", []string{"lmtp_proxy_rawlog_dir"}},
		{"doveadm's traffic", dovecot, dcHead + "doveadm_http_rawlog_dir = /etc/cron.d\n", []string{"doveadm_http_rawlog_dir"}},
		// An empty user is no switch at all.
		{"service of nobody", dovecot, dcHead + "service auth {\n  user =\n}\n", []string{"service auth user", "root when it is empty"}},
		{"service of nobody 2.4", dovecot, dcHead + "service_user =\n", []string{"service_user"}},
		// The passwd-file driver takes the first word that begins with a
		// slash, and all that follows, for the path.
		{"passwd-file with an equals sign", dovecot, dcHead + "passdb {\n  driver = passwd-file\n  args = /var/lib/monopanel/users=1\n}\n", []string{"/var/lib/monopanel/users=1", dovecotUsers}},
		{"passwd-file after the panel's", dovecot, dcHead + "passdb {\n  driver = passwd-file\n  args = /etc/dovecot/monopanel/users /x\n}\n", []string{"/etc/dovecot/monopanel/users /x"}},
		{"passwd-file before the panel's", dovecot, dcHead + "userdb {\n  driver = passwd-file\n  args = username_format=%u /x=1 /etc/dovecot/monopanel/users\n}\n", []string{"/x=1"}},
		{"passwd-file after a tab", dovecot, dcHead + "userdb {\n  driver = passwd-file\n  args = username_format=%u\t/x /etc/dovecot/monopanel/users\n}\n", []string{"args"}},
		{"passwd-file option of another name", dovecot, dcHead + "passdb {\n  driver = passwd-file\n  args = blocking=yes /etc/dovecot/monopanel/users\n}\n", []string{"blocking=yes"}},
		{"passwd-file named by another setting", dovecot, dcHead + "passdb {\n  driver = passwd-file\n  args = $x /etc/dovecot/monopanel/users\n}\n", []string{"$x"}},
		{"passwd-file without a path", dovecot, dcHead + "passdb {\n  driver = passwd-file\n  args = scheme=BLF-CRYPT\n}\n", []string{"scheme=BLF-CRYPT"}},
		// dovecot logs the value it cannot use.
		{"ciphers from a file", dovecot, dcHead + "ssl_cipher_list = </etc/shadow\n", []string{"ssl_cipher_list", "<file"}},
		{"protocol from a file", dovecot, dcHead + "ssl_min_protocol = < /etc/shadow\n", []string{"ssl_min_protocol"}},
		{"path from a file", dovecot, dcHead + "ssl_server_cert_file = </etc/shadow\n", []string{"ssl_server_cert_file"}},
		{"ciphers from the key", dovecot, dcHead + "ssl_key = </etc/shadow\nssl_cipher_list = $ssl_key\n", []string{"ssl_cipher_list", "$ssl_key"}},
		{"greeting from the key", dovecot, dcHead + "ssl_key = </etc/shadow\nlogin_greeting = ready $ssl_key\n", []string{"login_greeting"}},
		{"greeting from the key 2.4", dovecot, dcHead + "login_greeting = $SET:ssl_key\n", []string{"$SET:ssl_key"}},
		// Sockets made or handed out by another spelling.
		{"listener by its path setting", dovecot, dcHead + "service auth {\n  unix_listener x {\n    path = /etc/cron.d/x\n  }\n}\n", []string{"path = /etc/cron.d/x"}},
		{"listener by its prefixed path", dovecot, dcHead + "service auth {\n  fifo_listener x {\n    fifo_listener_path = /etc/x\n  }\n}\n", []string{"fifo_listener_path"}},
		{"doveadm for the mail user", dovecot, dcHead + "service doveadm {\n  unix_listener doveadm-server {\n    user = vmail\n  }\n}\n", []string{"user = vmail", "doveadm's server runs as root"}},
		{"doveadm for a group", dovecot, dcHead + "service doveadm {\n  unix_listener doveadm-server {\n    group = postfix\n    mode = 0660\n  }\n}\n", []string{"group = postfix"}},
		{"doveadm among all listeners", dovecot, dcHead + "unix_listener_user = vmail\n", []string{"unix_listener_user"}},
		// dovecot takes the backslashes out of a quoted name.
		{"doveadm in quotes", dovecot, dcHead + "service \"dove\\adm\" {\n  unix_listener doveadm-server {\n    user = vmail\n  }\n}\n", []string{"user = vmail"}},
		{"a listener in quotes", dovecot, dcHead + "service auth {\n  unix_listener \"\\/etc/x\" {\n  }\n}\n", []string{"\"/etc/x\""}},
		// Groups by number and by another setting's name.
		{"group by its number", dovecot, dcHead + "service auth {\n  extra_groups = 999\n}\n", []string{"group 999"}},
		{"access group by its number", dovecot, dcHead + "mail_access_groups = vmail, 27\n", []string{"group 27"}},
		{"the API's group by its number", dovecot, dcHead + "mail_privileged_group = 997\n", []string{"group 997"}},
		{"group of another setting", dovecot, dcHead + "service auth {\n  group = $x\n}\n", []string{"$x"}},
	})
	// A wildcard in the file name stays: it matches no "..".
	pass(t, dovecot, dcHead+"!include_try conf.d/*.conf\n!include /etc/dovecot/monopanel/local.conf\n")
	// So does an include between sections.
	pass(t, dovecot, dcHead+"service auth {\n  user = $default_internal_user\n}\n!include_try conf.d/*.conf\nprotocol imap {\n  mail_max_userip_connections = 5\n}\n")
}

// What an administrator's own template may hold: other login mechanisms,
// certificates beside the panel's, dovecot's own users and directories, the
// mail processes' own files and programs.
func TestDovecotOverridesPass(t *testing.T) {
	for name, content := range map[string]string{
		"mechanisms":         "auth_mechanisms = plain login cram-md5 gssapi oauthbearer\n",
		"mechanisms as list": "auth_mechanisms {\n  plain = yes\n  scram-sha-256 = yes\n}\n",
		"certificates": "ssl_cert = </var/lib/monopanel/ssl/x/fullchain.pem\nssl_key = </var/lib/monopanel/ssl/x/privkey.pem\nssl_alt_cert = </etc/ssl/rsa.pem\nssl_alt_key = < /etc/ssl/rsa.key\n" +
			"ssl_ca = </etc/ssl/ca.pem\nssl_dh = </usr/share/dovecot/dh.pem\nssl_cipher_list = ECDHE+AESGCM:!aNULL\n",
		"certificates 2.4": "ssl_server_cert_file = /etc/ssl/x.pem\nssl_server_dh_file = /usr/share/dovecot/dh.pem\n",
		"other settings":   "mail_plugins = $mail_plugins zlib\nprotocols = $protocols sieve\nauth_worker_max_count = 5\n",
		"service":          "service imap-login {\n  user = $default_login_user\n  group = $default_internal_group\n  chroot = login\n  process_min_avail = 2\n}\nservice stats {\n  chroot =\n  user = $SET:default_internal_user\n}\n",
		"auth socket":      "auth_socket_path = /run/dovecot/auth-userdb\nprotocol lda {\n  auth_socket_path = auth-master\n}\n",
		"as the mail user": "rawlog_dir = /tmp/rawlog/%u\nsendmail_path = /usr/bin/msmtp\nmail_attachment_dir = /srv/attachments\nmail_chroot = /var/mail/monopanel/%d/%n\n",
		"passwd-file":      "passdb {\n  driver = passwd-file\n  args = scheme=CRYPT  username_format=%Ln /etc/dovecot/monopanel/users\n}\nuserdb {\n  driver = passwd-file\n  args = /etc/dovecot//monopanel/users\n}\n",
		"doveadm":          "service doveadm {\n  unix_listener doveadm-server {\n    mode = 0600\n  }\n}\n",
		"quota-status":     "service quota-status {\n  executable = quota-status -p postfix\n  user = vmail\n  client_limit = 1\n  unix_listener /var/spool/postfix/private/quota-status {\n    mode = 0600\n    user = postfix\n    group = postfix\n  }\n}\n",
		"replica":          "plugin {\n  mail_replica = tcp:backup.example.com\n}\n",
		"config":           "service config {\n  unix_listener config {\n    user = vmail\n  }\n}\n",
		"group by number":  "service auth {\n  extra_groups = 113\n}\n",
		"names in quotes":  "service \"auth\" {\n  unix_listener \"auth-userdb\" {\n    user = vmail\n  }\n}\npassdb \"passwd-file\" {\n  passwd_file_path = /etc/dovecot/monopanel/users\n}\n",
		// The panel closes the sockets dovecot opens to everybody.
		"closed listeners": "service lmtp {\n  unix_listener lmtp {\n    mode = 0600\n  }\n}\nservice dns-client {\n  unix_listener dns-client {\n    mode = 0600\n    user = vmail\n  }\n}\n" +
			"service imap-urlauth-login {\n  unix_listener imap-urlauth {\n    mode = 0600\n    user = vmail\n  }\n}\nservice indexer {\n  unix_listener indexer {\n    mode = 0600\n    user = vmail\n  }\n}\n",
	} {
		t.Run(name, func(t *testing.T) { pass(t, dovecot, dcHead+content) })
	}
}

func TestOpenDKIMRefusals(t *testing.T) {
	const conf = "/etc/opendkim.conf"
	const ok = "UserID opendkim\n"
	runRefusals(t, []refusal{
		{"user root", conf, "UserID root\n", []string{"UserID root"}},
		{"no user", conf, "Mode sv\n", []string{"UserID"}},
		{"socket elsewhere", conf, ok + "Socket local:/etc/cron.d/x\n", []string{"Socket"}},
		{"pid elsewhere", conf, ok + "PidFile /etc/passwd\n", []string{"PidFile"}},
		{"lua dataset", conf, ok + "KeyTable lua:/tmp/x.lua\n", []string{"lua:"}},
		{"policy script", conf, ok + "SetupPolicyScript /tmp/x.lua\n", []string{"SetupPolicyScript"}},
		{"report command", conf, ok + "ReportCommand /tmp/x\n", []string{"ReportCommand"}},
		{"defaults daemon options", dkimDefaults, "DAEMON_OPTS=\"-x /tmp/x.conf\"\n", []string{"DAEMON_OPTS"}},
		{"defaults user", dkimDefaults, "USER=root\n", []string{"USER=root"}},
		{"defaults command substitution", dkimDefaults, "SOCKET=$(touch /tmp/x)\n", []string{"SOCKET"}},
		{"defaults backticks", dkimDefaults, "RUNDIR=`id`\n", []string{"RUNDIR"}},
		{"defaults two commands", dkimDefaults, "RUNDIR=/run/opendkim; touch /tmp/x\n", nil},
		{"defaults socket elsewhere", dkimDefaults, "SOCKET=local:/etc/x.sock\n", []string{"SOCKET"}},
		{"defaults bare command", dkimDefaults, "touch /tmp/x\n", nil},
		// config_load reads lines with fgets into about a kilobyte: the rest
		// of a longer line is a line of its own.
		{"long line", conf, ok + "Syslog yes " + strings.Repeat(" ", 1100) + "UserID root\n", []string{"line 2", "bytes"}},
		{"include", conf, ok + "Include /var/www/alex/opendkim.conf\n", []string{"Include"}},
		{"user after a comment sign", conf, "UserID root # opendkim\n", []string{"UserID root"}},
		{"list elsewhere", conf, ok + "InternalHosts /var/www/alex/hosts\n", []string{"line 2", "InternalHosts", "/etc/opendkim"}},
		{"list elsewhere, typed", conf, ok + "SigningTable refile:/etc/shadow\n", []string{"SigningTable"}},
		{"database elsewhere", conf, ok + "KeyTable MDB:/var/www/alex/keys\n", []string{"KeyTable"}},
		{"database elsewhere, by its name", conf, ok + "Domain /var/www/alex/x.db\n", []string{"Domain"}},
		{"list climbing out", conf, ok + "ExternalIgnoreList file:/etc/opendkim/../shadow\n", []string{"ExternalIgnoreList"}},
		{"list of a relative path", conf, ok + "OversignHeaders file:x\n", []string{"OversignHeaders"}},
	})
	for _, set := range []string{
		"KeyTable /etc/opendkim/KeyTable", "KeyTable file:/etc/dkimkeys/table", "SigningTable refile:/etc/opendkim/SigningTable",
		"InternalHosts 127.0.0.1, ::1, 10.0.0.0/8, mail.example.com", "InternalHosts csl:127.0.0.1", "Domain example.com", "OversignHeaders From",
		"KeyFile /etc/dkimkeys/mail.private",
	} {
		pass(t, conf, ok+set+"\n")
	}
	// opendkim cuts every line at its first "#".
	pass(t, conf, "UserID opendkim # the package's account\nSocket local:/run/opendkim/opendkim.sock\n")
}

// The mail policy's file: the JSON the API writes, root's, of the milter's
// group, 0640 — nothing else, and no other owner or mode.
func TestMailPolicyFile(t *testing.T) {
	good := `{"version":1,"hostname":"mail.example.com","delivery_user":"vmail","accounts":{"alice":{"domains":["example.com"]}},"mailboxes":{"info@example.com":"alice"}}`
	if err := Check(mailpolicy.PolicyFile, []byte(good)); err != nil {
		t.Fatalf("the API's policy: %v", err)
	}
	for name, content := range map[string]string{
		"not json":       "accounts = alice\n",
		"unknown field":  `{"version":1,"accounts":{},"mailboxes":{},"exec":"/bin/sh"}`,
		"bad domain":     `{"version":1,"accounts":{"alice":{"domains":["*"]}},"mailboxes":{}}`,
		"bad login":      `{"version":1,"accounts":{"../root":{"domains":[]}},"mailboxes":{}}`,
		"orphan mailbox": `{"version":1,"accounts":{},"mailboxes":{"a@b.example":"bob"}}`,
		"two values":     good + good,
	} {
		if err := Check(mailpolicy.PolicyFile, []byte(content)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := CheckOwnership(mailpolicy.PolicyFile, "root", mailpolicy.User, 0o640); err != nil {
		t.Errorf("root:%s 0640: %v", mailpolicy.User, err)
	}
	if err := CheckOwnership(mailpolicy.PolicyFile, "", mailpolicy.User, 0o640); err != nil {
		t.Errorf("(root):%s 0640: %v", mailpolicy.User, err)
	}
	for _, o := range []struct {
		owner, group string
		mode         uint32
	}{
		{mailpolicy.User, mailpolicy.User, 0o640},
		{"root", "root", 0o644},
		{"root", mailpolicy.User, 0o644},
		{"root", mailpolicy.User, 0o660},
		{"root", mailpolicy.User, 0o600},
		{"root", "monopanel", 0o640},
		{"root", "", 0o640},
	} {
		if err := CheckOwnership(mailpolicy.PolicyFile, o.owner, o.group, o.mode); err == nil {
			t.Errorf("%s:%s %04o accepted", o.owner, o.group, o.mode)
		}
	}
	// The group is the policy's file's alone.
	if err := CheckOwnership("/etc/postfix/monopanel/mailboxes", "root", mailpolicy.User, 0o640); err == nil {
		t.Error("another map of the milter's group accepted")
	}
	// pickup's header table: exactly the panel's.
	if err := Check(mailpolicy.HeaderChecksFile, []byte(mailpolicy.HeaderChecksContent)); err != nil {
		t.Errorf("the panel's header table: %v", err)
	}
	for _, content := range []string{"", "/^Received:/ IGNORE\n", mailpolicy.HeaderChecksContent + "/^X:/ IGNORE\n"} {
		if err := Check(mailpolicy.HeaderChecksFile, []byte(content)); err == nil {
			t.Errorf("header table %q accepted", content)
		}
	}
}
