package parity

// Certificates, the panel's own TLS and DNS providers for DNS-01 (SSL page).
func init() {
	const page = "routes/ssl/"
	const adminSSL = "only the SSL page uses it, and that page is for administrators"
	register(
		op("certificates-list", cli("ssl list"), web(page)),
		op("certificates-get", cli("ssl show"), web(page)),
		op("certificates-issue", cli("ssl issue"), web(page),
			field("names", arg("hostname")),
			field("key_type", flag("key-type"))),
		op("certificates-import", cli("ssl import"), web(page),
			field("name", arg("hostname")),
			field("certificate", flag("cert")),
			field("private_key", flag("key")),
			field("sites", flag("site"))),
		op("certificates-renew", cli("ssl renew"), web(page)),
		op("certificates-delete", cli("ssl rm"), web(page)),
		op("ssl-panel", cli("ssl panel"), web(page)),
		op("ssl-panel-issue", cli("ssl panel issue"), web(page),
			field("key_type", flag("key-type"))),
		op("ssl-panel-import", cli("ssl panel import"), web(page),
			field("certificate", flag("cert")),
			field("private_key", flag("key"))),
		op("ssl-panel-reset", cli("ssl panel self-signed"), web(page)),
		op("ssl-policy", cli("ssl policy"), web(page)),
		op("ssl-policy-set", cli("ssl policy"), web(page),
			field("post_quantum", flag("pq")),
			field("early_renewal", flag("early-renew"))),
		op("ssl-authorities-list", cli("ssl ca list"), web(page)),
		op("ssl-authorities-create", cli("ssl ca add"), web(page),
			field("directory_url", flag("directory")),
			field("eab_kid", flag("eab-kid")),
			field("eab_hmac_key", flag("eab-hmac-key"))),
		op("ssl-authorities-default", cli("ssl ca default"), web(page),
			field("default", arg("name"))),
		op("ssl-authorities-keys", cli("ssl ca keys"), web(page),
			field("eab_kid", flag("eab-kid")),
			field("eab_hmac_key", flag("eab-hmac-key"))),
		op("ssl-authorities-delete", cli("ssl ca rm"), web(page)),
		op("web-tls", cli("web tls"), web(page), adminPage(adminSSL)),
		op("dns-providers-list", cli("dns-provider list"), web(page)),
		op("dns-provider-types", cli("dns-provider types"), web(page), adminPage(adminSSL)),
		op("dns-providers-create", cli("dns-provider add"), web(page),
			field("credentials", flag("cred"))),
		op("dns-providers-delete", cli("dns-provider rm"), web(page)),
	)
}
