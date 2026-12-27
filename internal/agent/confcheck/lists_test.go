package confcheck

import (
	"fmt"
	"strings"
	"testing"
)

// The checks keep many of their rules as lists of names, and a name lost
// from one in a merge or a tidy-up is a rule gone without a word. The names
// are written out here once more: each of them is asked for.

func TestListedNamesAreRefused(t *testing.T) {
	for _, c := range []struct{ list, path, content, names string }{
		{"dovecot settings", dovecot, dcHead + "@ = x\n", `executable libexec_dir import_environment mail_plugin_dir base_dir state_dir
			dsync_remote_cmd replication_dsync_parameters director_flush_socket auth_winbind_helper_path auth_use_winbind
			doveadm_password doveadm_api_key ssl_crypto_device sieve_pipe_bin_dir login_proxy_rawlog_dir`},
		{"dovecot login mechanisms", dovecot, dcHead + "auth_mechanisms = plain @\n", "ntlm gss-spnego"},
		{"MySQL options", mysqlConf, "[mysqld]\n@ = x\n", `plugin_load plugin_load_add early_plugin_load plugin_dir init_file init_connect
			init_replica init_slave malloc_lib ledir mysqld basedir chroot lc_messages_dir language keyring_migration_source
			keyring_migration_destination character_sets_dir datadir socket pid_file tmpdir secure_file_priv grant_tables
			log_error general_log_file keyring_file_data`},
		{"PHP settings", phpCLI, "@ = /x\n", `extension_dir auto_prepend_file auto_append_file include_path error_log mail.log sendmail_path
			mail.force_extra_parameters sys_temp_dir upload_tmp_dir session.save_path soap.wsdl_cache_dir opcache.preload
			opcache.preload_user opcache.file_cache opcache.file_cache_only opcache.error_log ffi.enable ffi.preload
			apc.preload_path mysqlnd.debug imap.enable_insecure_rsh unserialize_callback_func output_handler
			zlib.output_handler phar.cache_list sqlite3.extension_dir assert.callback user_dir doc_root
			newrelic.daemon.location newrelic.logfile newrelic.daemon.logfile fpm.config cli.pager cli.prompt mongodb.debug
			grpc.log_filename vld.save_dir datadog.trace.sources_path datadog.appsec.helper_path
			elastic_apm.bootstrap_php_part_file`},
		{"PHP files", phpFPM, "@ = /root/x\n", "opcache.blacklist_filename browscap yaconf.directory sp.configuration_file"},
		{"postfix client tables", mainCf, "transport_maps = @:/etc/postfix/x.cf\n", "ldap memcache mongodb mysql pgsql sqlite"},
		{"postfix tables elsewhere", mainCf, "transport_maps = @:/var/lib/monopanel/x\n", "btree cdb cidr dbm hash lmdb pcre regexp sdbm texthash"},
		{"postfix host names", mainCf, "@ = x:/etc/shadow\n", "myhostname mydomain"},
		{"Sphinx sources", "/etc/sphinxsearch/sphinx.conf", "source x {\n    type = @\n}\n", "odbc mssql"},
	} {
		for _, name := range strings.Fields(c.names) {
			t.Run(c.list+"/"+name, func(t *testing.T) {
				refuse(t, c.path, strings.ReplaceAll(c.content, "@", name), name)
			})
		}
	}
}

// TestPrivilegedGroups names the groups no process of the API's configuration
// is in, whether the host has them or not.
func TestPrivilegedGroups(t *testing.T) {
	c := &checker{l: layout()}
	for _, name := range strings.Fields(`root 0 sudo wheel admin adm docker lxd incus incus-admin shadow disk systemd-journal kvm
		libvirt kmem staff tty sys bin daemon utmp lpadmin crontab ssl-cert ssh_keys mail`) {
		if c.groupAllowed(name) == nil {
			t.Errorf("a process may be in the group %s", name)
		}
	}
	for _, name := range []string{"", "alex", "vmail", "www-data", "nogroup"} {
		if err := c.groupAllowed(name); err != nil {
			t.Errorf("no process may be in the group %q: %v", name, err)
		}
	}
}

// TestPipeDeniedUsers names the accounts that run no mail filter, whether
// the host has them or not.
func TestPipeDeniedUsers(t *testing.T) {
	for _, name := range strings.Fields(`www-data apache nginx mysql dovecot dovenull opendkim polkitd messagebus dbus _apt
		monopanel-mail monopanel-pma systemd-resolve systemd-network`) {
		if pipeDenied(name) == "" {
			t.Errorf("a mail filter may run as %s", name)
		}
	}
	for _, name := range []string{"", "vmail", "alex", "debian-spamd", "nobody"} {
		if why := pipeDenied(name); why != "" {
			t.Errorf("no mail filter may run as %q: %s", name, why)
		}
	}
}

func TestListedNamesPass(t *testing.T) {
	for _, c := range []struct{ list, path, content, names string }{
		{"dovecot certificates and keys", dovecot, dcHead + "@ = </etc/ssl/x.pem\n", `ssl_cert ssl_key ssl_alt_cert ssl_alt_key ssl_ca ssl_dh
			ssl_client_cert ssl_client_key ssl_key_password`},
		{"dovecot service users", dovecot, dcHead + "service x {\n  user = @\n}\n", `$default_internal_user $default_login_user
			$SET:default_internal_user $SET:default_login_user dovecot dovenull vmail`},
		{"dovecot service groups", dovecot, dcHead + "service x {\n  group = @\n}\n", `$default_internal_group $default_internal_user
			$default_login_user $SET:default_internal_group $SET:default_internal_user $SET:default_login_user`},
		{"dovecot traffic logs of the mail processes", dovecot, dcHead + "@ = /var/mail/monopanel/rawlog\n", `rawlog_dir imapc_rawlog_dir
			pop3c_rawlog_dir submission_relay_rawlog_dir`},
		{"postfix tables", mainCf, "transport_maps = @:/etc/postfix/x\n", "btree cdb cidr dbm hash lmdb pcre regexp sdbm texthash"},
		{"postfix directories", mainCf, "transport_maps = regexp:$@/x\n", "config_directory meta_directory data_directory"},
		{"postfix texts", mainCf, "@ = $myhostname a/b $x/$y:$z\n", `smtpd_banner postscreen_greet_banner mail_name mail_version
			mail_release_date syslog_name smtpd_reject_footer postscreen_reject_footer default_rbl_reply
			undisclosed_recipients_header command_expansion_filter execution_directory_expansion_filter
			forward_expansion_filter smtpd_expansion_filter recipient_delimiter milter_macro_v milter_macro_daemon_name
			milter_macro_defaults`},
		{"postfix host names", mainCf, "relayhost = [smtp.$@]:587\n", "myhostname mydomain"},
		{"PHP switches", phpFPM, "xdebug.remote_enable = @\n", `0 off Off no none null false "0"`},
		{"Sphinx sources", "/etc/sphinxsearch/sphinx.conf", "source x {\n    type = @\n}\n", "mysql pgsql xmlpipe xmlpipe2 tsvpipe csvpipe"},
	} {
		for _, name := range strings.Fields(c.names) {
			t.Run(c.list+"/"+name, func(t *testing.T) {
				pass(t, c.path, strings.ReplaceAll(c.content, "@", name))
			})
		}
	}
}

// TestWordsOfPHPIni: the scanner makes 1 or nothing of these words, so none
// of them is the name of an account, and "true" is no way to write off.
func TestWordsOfPHPIni(t *testing.T) {
	for _, w := range strings.Fields("true on yes false off no none null True NULL") {
		if v, ok := iniToken(w); ok {
			t.Errorf("iniToken(%q) = %q, want no name", w, v)
		}
		if v, ok := iniToken(fmt.Sprintf("%q", w)); !ok || v != w {
			t.Errorf("iniToken(%q) in quotes = %q, %v", w, v, ok)
		}
	}
	for _, w := range strings.Fields("true on yes 1 TRUE") {
		if iniOff(w) {
			t.Errorf("iniOff(%q)", w)
		}
	}
}
