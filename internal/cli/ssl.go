package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"monopanel/internal/acme"
	"monopanel/internal/apitypes"
	"monopanel/internal/client"
	"monopanel/internal/store"
	"monopanel/internal/termsafe"
)

// resolveCert finds the certificate an id or a name means. A name is the
// certificate's record name first — what mp ssl list shows in NAME, and what
// the server's --cert takes — and only then a name the certificate carries
// (store.FindCertificate): a wildcard *.example.com that also carries
// example.com sorts before the record example.com, and used to be shown,
// renewed or deleted in its place. Several certificates carrying the name,
// none of them named so, are refused with their ids (exit code 2). One
// that is not there exits 1, by id or by name, as a missing site or user
// does.
func resolveCert(ctx context.Context, cl *client.Client, ref string) (*store.Certificate, error) {
	name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ref), "."))
	notFound := &exitError{code: 1, msg: T("сертификат не найден: ", "certificate not found: ") + name}
	if id, err := strconv.ParseInt(ref, 10, 64); err == nil {
		c, err := cl.GetCertificate(ctx, id)
		var ae *client.APIError
		if errors.As(err, &ae) && ae.Status == http.StatusNotFound {
			return nil, notFound
		}
		return c, err
	}
	list, err := cl.Certificates(ctx)
	if err != nil {
		return nil, err
	}
	c, candidates := store.FindCertificate(list, ref)
	switch {
	case c != nil:
		return c, nil
	case len(candidates) > 0:
		refs := make([]string, 0, len(candidates))
		for _, c := range candidates {
			refs = append(refs, fmt.Sprintf("#%d %s", c.ID, c.Name))
		}
		return nil, &exitError{code: 2, msg: fmt.Sprintf(T("имя %s есть у нескольких сертификатов: %s — укажите id", "several certificates carry the name %s: %s; give the id"), name, strings.Join(refs, ", "))}
	}
	return nil, notFound
}

// daysLeft is a certificate's expiry for a table: the day in UTC (as every
// other place shows it, store.CertDay) and the whole days left — or that it
// has expired.
func daysLeft(t *time.Time) string {
	if t == nil {
		return "-"
	}
	left := time.Until(*t)
	if left <= 0 {
		return fmt.Sprintf(T("%s (истёк)", "%s (expired)"), store.CertDay(*t))
	}
	return fmt.Sprintf(T("%s (%dд)", "%s (%dd)"), store.CertDay(*t), int(left.Hours()/24))
}

// certKindText names how a certificate came: ordered through ACME by the
// panel, imported, or self-signed.
func certKindText(kind string) string {
	switch kind {
	case store.CertKindACME:
		return T("ACME (выпускает и продлевает панель)", "ACME (the panel issues and renews it)")
	case store.CertKindCustom:
		return T("импортированный", "imported")
	case store.CertKindSelfSigned:
		return T("самоподписанный", "self-signed")
	}
	return kind
}

// keyTypeText names a key type as the Web UI does.
func keyTypeText(k string) string { return acme.KeyTypeText(k) }

// certKeyText is a certificate's key for mp ssl show and list: the key its
// certificate has (the record's type when its file was not read), and, when
// that is below the minimum, what becomes of it — the ordinary renewal
// replaces an ACME one within 30 days of its end, the panel replaces one
// further from it ahead of time, an imported one waits for a stronger
// import.
func certKeyText(c *store.Certificate, long bool) string {
	key := c.LeafKey
	if key == "" {
		key = c.KeyType
	}
	text := keyTypeText(key)
	if !c.BelowMinimum {
		return text
	}
	switch {
	case !long:
		return text + T(" (ниже минимума)", " (below the minimum)")
	case c.RenewsSoon:
		return text + fmt.Sprintf(T(" — ниже минимума (%s): продлится в ближайшие 30 дней с ключом %s", " — below the minimum (%s): renews within 30 days with %s"), acme.Minimum, keyTypeText(c.KeyType))
	case c.EarlyRenewal:
		return text + fmt.Sprintf(T(" — ниже минимума (%s): панель перевыпустит его досрочно", " — below the minimum (%s): the panel reissues it ahead of time"), acme.Minimum)
	case c.Kind == store.CertKindACME:
		return text + fmt.Sprintf(T(" — ниже минимума (%s): перевыпустите его (mp ssl renew %s)", " — below the minimum (%s): reissue it (mp ssl renew %s)"), acme.Minimum, c.Name)
	}
	return text + fmt.Sprintf(T(" — ниже минимума (%s): импортируйте сертификат с ключом не слабее", " — below the minimum (%s): import one with a key at least that strong"), acme.Minimum)
}

// keyTypeFlag is the key type --key-type and --rsa ask for: --rsa is the
// shortcut for RSA-3072; both at once must agree.
func keyTypeFlag(keyType string, rsa bool) (string, error) {
	if !rsa {
		return keyType, nil
	}
	if keyType != "" && !strings.HasPrefix(keyType, "rsa") {
		return "", &exitError{code: 2, msg: fmt.Sprintf(T("--rsa и --key-type %s противоречат друг другу", "--rsa contradicts --key-type %s"), keyType)}
	}
	if keyType == "" {
		keyType = "rsa3072"
	}
	return keyType, nil
}

// keyTypeUsage is the help of --key-type.
func keyTypeUsage() string {
	return fmt.Sprintf(T("ключ: %s (по умолчанию ec384 = ECDSA P-384; минимум — %s)", "key: %s (default ec384 = ECDSA P-384; the minimum is %s)"), strings.Join(acme.KeyTypes, ", "), acme.Minimum)
}

// printCert is mp ssl show without --json: what the record says, what
// serves it, and where its files are. The values are the server's (an
// imported certificate's issuer is anybody's text): no escape sequence of
// theirs reaches the terminal.
func printCert(c *store.Certificate) {
	dash := func(s string) string {
		if s == "" {
			return "-"
		}
		return termsafe.Line(s)
	}
	valid := "-"
	if c.NotAfter != nil {
		valid = daysLeft(c.NotAfter)
		if c.NotBefore != nil {
			valid = store.CertDay(*c.NotBefore) + " — " + valid
		}
	}
	var used []string
	if c.UsedByPanel {
		used = append(used, T("панель (HTTPS-порт)", "the panel (HTTPS port)"))
	}
	used = append(used, c.UsedBySites...)
	usedBy := T("никто", "nothing")
	if len(used) > 0 {
		usedBy = strings.Join(used, ", ")
	}
	renew := T("нет", "no")
	if c.AutoRenew {
		renew = T("да", "yes")
	}
	rows := [][2]string{
		{T("имена", "names"), strings.Join(c.Names, ", ")},
		{T("вид", "kind"), certKindText(c.Kind)},
		{T("статус", "status"), c.Status},
		{T("издатель", "issuer"), c.Issuer},
		{T("серийный номер", "serial"), c.Serial},
		{T("действует", "valid"), valid},
		{T("ключ", "key"), certKeyText(c, true)},
		{T("автопродление", "auto-renew"), renew},
		{T("используют", "used by"), usedBy},
	}
	if c.Kind == store.CertKindACME {
		rows = append(rows, [2]string{T("следующий заказ", "next order"), keyTypeText(c.KeyType)})
		rows = append(rows, [2]string{"ACME", certCAText(c.CA, c.DirectoryURL)})
		if c.DNSProvider != "" {
			rows = append(rows, [2]string{"DNS-01", c.DNSProvider})
		}
	}
	if c.CertPath != "" {
		rows = append(rows, [2]string{T("файлы", "files"), c.CertPath + ", " + c.KeyPath})
	}
	if c.LastError != "" {
		rows = append(rows, [2]string{T("ошибка", "error"), c.LastError})
	}
	width := 0
	for _, r := range rows {
		width = max(width, utf8.RuneCountInString(r[0])+1)
	}
	fmt.Printf("#%d %s\n", c.ID, termsafe.Line(c.Name))
	for _, r := range rows {
		label := r[0] + ":"
		fmt.Printf("%s%s %s\n", label, strings.Repeat(" ", width-utf8.RuneCountInString(label)), dash(r[1]))
	}
}

func sslCmd() *cobra.Command {
	c := &cobra.Command{Use: "ssl", Short: T("TLS-сертификаты (Let's Encrypt, Sectigo и другие ACME)", "TLS certificates (Let's Encrypt, Sectigo and other ACME)")}
	var req apitypes.IssueCertificateRequest
	var rsa, noRenew bool
	var keyType string
	issue := &cobra.Command{Use: "issue <hostname> [hostname...]", Short: T("выпустить сертификат через ACME (HTTP-01 по webroot nginx)", "issue a certificate via ACME (HTTP-01 through the nginx webroot)"), Args: cobra.MinimumNArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		req.Names = args
		if req.KeyType, err = keyTypeFlag(keyType, rsa); err != nil {
			return err
		}
		if noRenew {
			f := false
			req.AutoRenew = &f
		}
		res, err := cl.IssueCertificate(cmd.Context(), req)
		if err != nil {
			return err
		}
		if !g.json {
			fmt.Printf(T("сертификат #%d %s: %s\n", "certificate #%d %s: %s\n"), res.Certificate.ID, res.Certificate.Name, strings.Join(res.Certificate.Names, ", "))
		} else if g.noWait {
			return printJSON(res)
		}
		return followJob(cmd, cl, res.JobID)
	}}
	issue.Flags().StringVar(&req.Email, "email", "", T("e-mail аккаунта ACME (запоминается)", "ACME account e-mail (remembered)"))
	issue.Flags().BoolVar(&req.Staging, "staging", false, T("staging-директория Let's Encrypt (тестовый, недоверенный сертификат)", "Let's Encrypt staging directory (untrusted test certificate)"))
	issue.Flags().StringVar(&req.Directory, "directory", "", T("свой ACME directory URL", "custom ACME directory URL"))
	issue.Flags().StringVar(&req.CA, "ca", "", caUsage())
	issue.Flags().StringVar(&keyType, "key-type", "", keyTypeUsage())
	issue.Flags().BoolVar(&rsa, "rsa", false, T("ключ RSA-3072 вместо ECDSA P-384 (то же, что --key-type rsa3072)", "RSA-3072 key instead of ECDSA P-384 (the same as --key-type rsa3072)"))
	issue.Flags().BoolVar(&noRenew, "no-auto-renew", false, T("не продлевать автоматически", "do not renew automatically"))
	issue.Flags().StringVar(&req.DNS, "dns", "", T("DNS-провайдер для DNS-01 (нужен для wildcard *.example.com)", "DNS provider for DNS-01 (needed for a wildcard *.example.com)"))

	list := &cobra.Command{Use: "list", Short: T("список сертификатов", "list certificates"), RunE: func(cmd *cobra.Command, _ []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		list, err := cl.Certificates(cmd.Context())
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(list)
		}
		rows := make([][]string, 0, len(list))
		for _, c := range list {
			renew := T("нет", "no")
			if c.AutoRenew {
				renew = T("да", "yes")
			}
			rows = append(rows, []string{strconv.FormatInt(c.ID, 10), c.Name, strings.Join(c.Names, ","), c.Status, c.Issuer, certKeyText(c, false), daysLeft(c.NotAfter), renew, firstLine(c.LastError, "")})
		}
		table([]string{"ID", "NAME", "NAMES", "STATUS", "ISSUER", "KEY", "EXPIRES", "AUTO", "ERROR"}, rows)
		return nil
	}}
	show := &cobra.Command{Use: "show <id|hostname>", Short: T("показать сертификат", "show a certificate"), Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		c, err := resolveCert(cmd.Context(), cl, args[0])
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(c)
		}
		printCert(c)
		return nil
	}}
	var all bool
	renew := &cobra.Command{Use: "renew [id|hostname]", Short: T("продлить (перевыпустить) сертификат сейчас (--all — все ACME-сертификаты)", "renew (reissue) a certificate now (--all: every ACME certificate)"), Args: cobra.MaximumNArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		// One certificate named and --all asked for: renewing every one of
		// them would be the surprise (and may run into the CA's rate limits).
		if all && len(args) == 1 {
			return &exitError{code: 2, msg: T("укажите id/hostname или --all, но не то и другое", "specify an id/hostname or --all, not both")}
		}
		cl, err := newClient()
		if err != nil {
			return err
		}
		var targets []*store.Certificate
		skipped := 0
		if all {
			list, err := cl.Certificates(cmd.Context())
			if err != nil {
				return err
			}
			// --all means the ACME ones: an imported certificate is renewed
			// where it was bought, and comes back with mp ssl import.
			for _, c := range list {
				if c.Kind == store.CertKindACME {
					targets = append(targets, c)
				} else {
					skipped++
				}
			}
		} else {
			if len(args) != 1 {
				return &exitError{code: 2, msg: T("укажите id/hostname или --all", "specify an id/hostname or --all")}
			}
			c, err := resolveCert(cmd.Context(), cl, args[0])
			if err != nil {
				return err
			}
			// The one named cannot be renewed: saying nothing and exiting 0
			// would pass for a renewal.
			if c.Kind != store.CertKindACME {
				return &exitError{code: 2, msg: fmt.Sprintf(T("сертификат #%d %s — %s: продлевать можно только ACME-сертификаты; продлённый импортируйте заново (mp ssl import)",
					"certificate #%d %s is %s: only ACME certificates can be renewed; import the renewed one instead (mp ssl import)"), c.ID, c.Name, certKindText(c.Kind))}
			}
			targets = []*store.Certificate{c}
		}
		for _, c := range targets {
			res, err := cl.RenewCertificate(cmd.Context(), c.ID)
			if err != nil {
				return err
			}
			if err := followJob(cmd, cl, res.JobID); err != nil {
				return err
			}
		}
		if all && !g.json {
			if len(targets) == 0 {
				fmt.Printf(T("ACME-сертификатов нет — продлевать нечего (прочих: %d)\n", "no ACME certificates: nothing to renew (others: %d)\n"), skipped)
			} else {
				fmt.Printf(T("ACME-сертификатов: %d (продление заказано), прочих пропущено: %d\n", "ACME certificates: %d (renewal ordered), others skipped: %d\n"), len(targets), skipped)
			}
		}
		return nil
	}}
	renew.Flags().BoolVar(&all, "all", false, T("все ACME-сертификаты", "all ACME certificates"))
	rm := &cobra.Command{Use: "rm <id|hostname>", Short: T("удалить сертификат и его файлы", "delete a certificate and its files"), Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		c, err := resolveCert(cmd.Context(), cl, args[0])
		if err != nil {
			return err
		}
		if err := cl.DeleteCertificate(cmd.Context(), c.ID); err != nil {
			return err
		}
		// Which one went: a name may stand for another certificate than the
		// one a person had in mind (resolveCert says how it is chosen).
		if !g.json {
			fmt.Printf(T("сертификат #%d %s удалён\n", "certificate #%d %s deleted\n"), c.ID, termsafe.Line(c.Name))
		}
		return nil
	}}
	c.AddCommand(issue, sslImportCmd(), list, show, renew, rm, sslPanelCmd(), sslPolicyCmd(), sslCACmd())
	return c
}

func webCmd() *cobra.Command {
	c := &cobra.Command{Use: "web", Short: T("HTTPS-порт панели", "the panel's HTTPS port")}
	tlsCmd := &cobra.Command{Use: "tls", Short: T("какой сертификат отдаёт панель", "which certificate the panel serves"), RunE: func(cmd *cobra.Command, _ []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		info, err := cl.WebTLS(cmd.Context())
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(info)
		}
		// "acme" is any stored certificate of the hostname, issued or
		// imported: /web/tls does not say which (mp ssl panel does).
		src := T("самоподписанный", "self-signed")
		if info.Source == "acme" {
			src = T("сертификат имени панели (выпущенный или импортированный)", "the hostname's certificate (issued or imported)")
		}
		fmt.Printf(T("hostname:   %s\nисточник:   %s\nsubject:    %s\nnames:      %s\nissuer:     %s\nдействует:  %s — %s\nsha256:     %s\n",
			"hostname:   %s\nsource:     %s\nsubject:    %s\nnames:      %s\nissuer:     %s\nvalid:      %s — %s\nsha256:     %s\n"),
			info.Hostname, src, termsafe.Line(info.Certificate.Subject), termsafe.Line(strings.Join(info.Certificate.Names, ", ")), termsafe.Line(info.Certificate.Issuer),
			store.CertDay(info.Certificate.NotBefore), store.CertDay(info.Certificate.NotAfter), info.Certificate.Fingerprint)
		return nil
	}}
	c.AddCommand(tlsCmd)
	return c
}

func dnsProviderCmd() *cobra.Command {
	c := &cobra.Command{Use: "dns-provider", Short: T("DNS-провайдеры для DNS-01 (wildcard-сертификаты)", "DNS providers for DNS-01 (wildcard certificates)")}
	var req apitypes.DNSProviderRequest
	var creds []string
	var credStdin bool
	add := &cobra.Command{Use: "add <name>", Short: T("добавить провайдера (учётные данные шифруются)", "add a provider (credentials are stored encrypted)"), Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		req.Name = args[0]
		req.Credentials = map[string]string{}
		for _, c := range creds {
			k, v, ok := strings.Cut(c, "=")
			if !ok {
				return &exitError{code: 2, msg: T("--cred ожидает KEY=VALUE", "--cred expects KEY=VALUE")}
			}
			req.Credentials[k] = v
		}
		if credStdin {
			if err := readKeyValues(cmd.Context(), "cred-stdin", req.Credentials); err != nil {
				return err
			}
		}
		p, err := cl.DNSProviderCreate(cmd.Context(), req)
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(p)
		}
		fmt.Printf(T("провайдер %s (%s) добавлен; выпуск: mp ssl issue '*.example.com' example.com --dns %s\n",
			"provider %s (%s) added; to issue a certificate: mp ssl issue '*.example.com' example.com --dns %s\n"), p.Name, p.Type, p.Name)
		return nil
	}}
	add.Flags().StringVar(&req.Type, "type", "cloudflare", "cloudflare, hetzner, digitalocean, gandiv5, desec, namecheap, rfc2136")
	// An array, not a slice: a value is taken whole, commas and all (a
	// slice flag would cut "KEY=a,b" into "KEY=a" and a stray "b").
	add.Flags().StringArrayVar(&creds, "cred", nil, T("KEY=VALUE, например CLOUDFLARE_DNS_API_TOKEN=… (ключи типа: mp dns-provider types)", "KEY=VALUE, e.g. CLOUDFLARE_DNS_API_TOKEN=… (a type's keys: mp dns-provider types)"))
	add.Flags().BoolVar(&credStdin, "cred-stdin", false, T("прочитать учётные данные KEY=VALUE из stdin, по одному в строке", "read the KEY=VALUE credentials from stdin, one per line"))
	list := &cobra.Command{Use: "list", Short: T("список", "list the providers"), RunE: func(cmd *cobra.Command, _ []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		ps, err := cl.DNSProviders(cmd.Context())
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(ps)
		}
		rows := make([][]string, 0, len(ps))
		for _, p := range ps {
			rows = append(rows, []string{p.Name, p.Type, p.CreatedAt.Std().Local().Format("2006-01-02")})
		}
		table([]string{"NAME", "TYPE", "CREATED"}, rows)
		return nil
	}}
	types := &cobra.Command{Use: "types", Short: T("поддерживаемые типы и их ключи", "supported types and their keys"), RunE: func(cmd *cobra.Command, _ []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		t, err := cl.DNSProviderTypes(cmd.Context())
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(t)
		}
		for k, v := range t {
			fmt.Printf("%-14s %s\n", k, strings.Join(v, ", "))
		}
		return nil
	}}
	rm := &cobra.Command{Use: "rm <name>", Short: T("удалить", "delete a provider"), Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		return cl.DNSProviderDelete(cmd.Context(), args[0])
	}}
	c.AddCommand(add, list, types, rm)
	return c
}
