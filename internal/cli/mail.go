package cli

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"monopanel/internal/apitypes"
	"monopanel/internal/client"
	"monopanel/internal/store"
	"monopanel/internal/tui"
)

func mailCmd() *cobra.Command {
	c := &cobra.Command{Use: "mail", Short: T("почтовый сервер: домены, ящики, алиасы, DNS, вебпочта", "mail server: domains, mailboxes, aliases, DNS, webmail")}

	status := &cobra.Command{Use: "status", Short: T("состояние почтового сервера", "mail server status"), RunE: func(cmd *cobra.Command, _ []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		st, err := cl.MailStatus(cmd.Context())
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(st)
		}
		if !st.Installed {
			fmt.Println(T("Почтовый сервер не установлен: mp mail install --hostname mail.example.com", "The mail server is not installed: mp mail install --hostname mail.example.com"))
			return nil
		}
		fmt.Printf(T("Сервер:   %s · postfix %s · dovecot %s\n", "Server:   %s · postfix %s · dovecot %s\n"), st.Hostname, st.Versions["postfix"], st.Versions["dovecot"])
		fmt.Printf("TLS:      %s%s\n", st.TLS, until(st))
		fmt.Printf(T("Объекты:  доменов %d · ящиков %d · алиасов %d · лимит письма %d МБ\n", "Objects:  domains %d · mailboxes %d · aliases %d · message size limit %d MB\n"), st.Domains, st.Mailboxes, st.Aliases, st.MaxSizeMB)
		parts := make([]string, 0, len(st.Services))
		for _, s := range st.Services {
			parts = append(parts, strings.TrimSuffix(s.Unit, ".service")+"="+s.ActiveState)
		}
		fmt.Println(T("Сервисы: ", "Services:"), strings.Join(parts, " "))
		open, closed, foreign := []string{}, []string{}, []string{}
		for _, p := range st.Ports {
			label := fmt.Sprintf("%d/%s", p.Port, p.Name)
			switch {
			case p.Managed && p.Open:
				open = append(open, label)
			case p.Managed:
				closed = append(closed, label)
			case p.Open:
				foreign = append(foreign, label+" ("+p.Owner+")")
			}
		}
		fmt.Println(T("Порты:    слушают", "Ports:    listening"), strings.Join(open, " "))
		if st.Listen == "local" {
			fmt.Println(T("          только на localhost (mp mail settings --listen)", "          on localhost only (mp mail settings --listen)"))
		}
		if len(closed) > 0 {
			fmt.Println(T("          не отвечают", "          not responding"), strings.Join(closed, " "))
		}
		for _, f := range foreign {
			fmt.Println(T("          занят другим сервисом:", "          taken by another service:"), f)
		}
		if st.Webmail != "" {
			fmt.Printf(T("Вебпочта: %s (Roundcube %s)\n", "Webmail:  %s (Roundcube %s)\n"), st.WebmailURL, st.Versions["roundcube"])
			if st.WebmailPort > 0 {
				fmt.Printf(T("          сайт %s, порт %d — на имени и сертификате почтового сервера\n", "          site %s, port %d — on the mail server's name and certificate\n"), st.Webmail, st.WebmailPort)
			}
			switch {
			case st.WebmailShared != nil:
				fmt.Println("!", tui.WebmailShared(st.Webmail, st.WebmailUser, st.WebmailOwn, st.WebmailShared))
			case st.WebmailOwn:
				fmt.Printf(T("          аккаунт %s, созданный для неё одной\n", "          account %s, made for it alone\n"), st.WebmailUser)
			case st.WebmailUser != "":
				fmt.Printf(T("          аккаунт %s\n", "          account %s\n"), st.WebmailUser)
			}
		}
		for _, w := range st.Warnings {
			fmt.Println("!", w)
		}
		return nil
	}}

	var install apitypes.MailInstallRequest
	var noPOP3 bool
	inst := &cobra.Command{Use: "install", Short: T("установить postfix, dovecot и opendkim", "install postfix, dovecot and opendkim"), RunE: func(cmd *cobra.Command, _ []string) error {
		if err := checkListen(install.Listen); err != nil {
			return err
		}
		cl, err := newClient()
		if err != nil {
			return err
		}
		if noPOP3 {
			f := false
			install.POP3 = &f
		}
		res, err := cl.MailInstall(cmd.Context(), install)
		if err != nil {
			return err
		}
		return followJob(cmd, cl, res.JobID)
	}}
	inst.Flags().StringVar(&install.Hostname, "hostname", "", T("имя почтового сервера (MX и имя в сертификате); по умолчанию FQDN хоста", "mail server hostname (MX and the name in the certificate); defaults to the host's FQDN"))
	inst.Flags().BoolVar(&install.SharedName, "shared-name", false, sharedNameHelp())
	inst.Flags().BoolVar(&noPOP3, "no-pop3", false, T("не включать POP3", "do not enable POP3"))
	inst.Flags().StringVar(&install.Listen, "listen", "", listenHelp())

	apply := &cobra.Command{Use: "apply", Short: T("перегенерировать конфигурацию postfix и dovecot", "regenerate the postfix and dovecot configuration"), RunE: func(cmd *cobra.Command, _ []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		res, err := cl.MailApply(cmd.Context())
		if err != nil {
			return err
		}
		return followJob(cmd, cl, res.JobID)
	}}

	var set apitypes.MailSettingsRequest
	var pop3, dkim, port25, blockSMTP string
	var rbl []string
	settings := &cobra.Command{Use: "settings", Short: T("показать или изменить настройки сервера", "show or change the server settings"), RunE: func(cmd *cobra.Command, _ []string) error {
		if err := checkListen(set.Listen); err != nil {
			return err
		}
		cl, err := newClient()
		if err != nil {
			return err
		}
		// Without a flag there is nothing to change: the settings are
		// shown, as mp firewall status shows its own, and nothing is sent
		// (an empty PUT would render and reload the mail configuration
		// and answer "settings saved").
		changed := false
		cmd.LocalNonPersistentFlags().VisitAll(func(f *pflag.Flag) { changed = changed || f.Changed })
		if !changed {
			st, err := cl.MailStatus(cmd.Context())
			if err != nil {
				return err
			}
			if g.json {
				return printJSON(st)
			}
			printMailSettings(st)
			return nil
		}
		for flag, dst := range map[string]**bool{"pop3": &set.POP3, "dkim": &set.DKIM, "port25": &set.Port25, "block-direct-smtp": &set.BlockDirectSMTP} {
			raw := map[string]string{"pop3": pop3, "dkim": dkim, "port25": port25, "block-direct-smtp": blockSMTP}[flag]
			if raw == "" {
				continue
			}
			v, err := strconv.ParseBool(raw)
			if err != nil {
				return &exitError{code: 2, msg: "--" + flag + T(": нужно true или false", ": must be true or false")}
			}
			*dst = &v
		}
		if cmd.Flags().Changed("rbl") {
			set.RBL = &rbl
		}
		st, err := cl.MailSettings(cmd.Context(), set)
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(st)
		}
		fmt.Printf(T("настройки сохранены: %s, POP3 %v, DKIM %v, порт 25 %v, %s\n", "settings saved: %s, POP3 %v, DKIM %v, port 25 %v, %s\n"), st.Hostname, st.POP3, st.DKIM, st.Port25, listenText(st.Listen))
		return nil
	}}
	settings.Flags().StringVar(&set.Hostname, "hostname", "", T("имя почтового сервера", "mail server hostname"))
	settings.Flags().BoolVar(&set.SharedName, "shared-name", false, sharedNameHelp())
	settings.Flags().IntVar(&set.MaxSizeMB, "max-size", 0, T("максимальный размер письма, МБ", "maximum message size, MB"))
	settings.Flags().StringVar(&pop3, "pop3", "", T("true|false — предлагать POP3", "true|false — offer POP3"))
	settings.Flags().StringVar(&dkim, "dkim", "", T("true|false — подписывать письма", "true|false — sign messages"))
	settings.Flags().StringVar(&port25, "port25", "", T("true|false — принимать почту на 25 порту", "true|false — accept mail on port 25"))
	settings.Flags().StringVar(&blockSMTP, "block-direct-smtp", "", T("true|false — к порту 25 других серверов подключаются только root и postfix: программы аккаунтов шлют почту через этот сервер, а не в обход почтовой политики. Сайт, который отдаёт почту внешнему релею на порт 25, перестанет её отправлять (порты 465 и 587 открыты)", "true|false — only root and postfix connect to port 25 of other hosts: the accounts' programs send through this server, not past its mail policy. A site that hands its mail to an outside relay on port 25 stops sending (ports 465 and 587 stay open)"))
	settings.Flags().StringSliceVar(&rbl, "rbl", nil, T("чёрные списки для входящих (пустое значение очищает)", "blocklists for incoming mail (an empty value clears them)"))
	settings.Flags().StringVar(&set.Listen, "listen", "", listenHelp())
	var webmailPort int
	settings.Flags().IntVar(&webmailPort, "webmail-port", 0, T("порт для вебпочты на имени почтового сервера (0 — выключить)", "webmail port on the mail server's hostname (0 turns it off)"))
	var sendLimit int
	settings.Flags().IntVar(&sendLimit, "send-limit", 0, T("сколько получателей в час может быть у писем одного аккаунта — со всех его ящиков и сайтов вместе (0 — без ограничения)", "recipients per hour the mail of one account may have, over all its mailboxes and sites (0 — no limit)"))
	var webmailCookies []string
	settings.Flags().StringSliceVar(&webmailCookies, "webmail-cookies", nil, T("какие cookie вебпочта получает кроме двух своих — для плагинов, добавленных вручную (пустое значение очищает)", "cookies the webmail gets besides its own two, for plugins added by hand (an empty value clears them)"))
	settingsRunE := settings.RunE
	settings.RunE = func(cmd *cobra.Command, args []string) error {
		if cmd.Flags().Changed("webmail-port") {
			set.WebmailPort = &webmailPort
		}
		if cmd.Flags().Changed("send-limit") {
			set.SendLimit = &sendLimit
		}
		if cmd.Flags().Changed("webmail-cookies") {
			set.WebmailCookies = &webmailCookies
		}
		return settingsRunE(cmd, args)
	}

	c.AddCommand(status, inst, apply, settings, mailDomainCmd(), mailboxCmd(), mailAliasCmd(), webmailCmd())
	return c
}

// sharedNameHelp is the help of --shared-name, the same for the install and
// the settings.
func sharedNameHelp() string {
	return T("взять --hostname, даже если у обычного аккаунта есть сайт, алиас или почтовый домен с этим именем (без флага — отказ)", "take --hostname although an ordinary account has a site, an alias or a mail domain by that name (refused otherwise)")
}

// listenHelp is the help of --listen, the same for the install and the
// settings.
func listenHelp() string {
	return T("public|local — слушать на всех адресах или только на 127.0.0.1 и ::1 (для сервера, домены которого только отправляют почту: сайты шлют через sendmail и 127.0.0.1:25, порты почты в файрволе не открываются)",
		"public|local — listen on every address or on 127.0.0.1 and ::1 only (for a server whose domains only send: the sites send through sendmail and 127.0.0.1:25, no mail port is opened in the firewall)")
}

// checkListen refuses a --listen the API does not know before anything is
// sent.
func checkListen(v string) error {
	if v != "" && v != "public" && v != "local" {
		return &exitError{code: 2, msg: "--listen" + T(": нужно public или local", ": must be public or local")}
	}
	return nil
}

// listenText says where mail listens, for the terminal.
func listenText(v string) string {
	if v == "local" {
		return T("только localhost", "localhost only")
	}
	return T("на всех адресах", "every address")
}

// printMailSettings is mp mail settings without a flag: the server-wide
// settings as they are, each with the flag that changes it.
func printMailSettings(st *apitypes.MailStatus) {
	if !st.Installed {
		fmt.Println(T("Почтовый сервер не установлен: mp mail install --hostname mail.example.com", "The mail server is not installed: mp mail install --hostname mail.example.com"))
	}
	rbl := strings.Join(st.RBL, ", ")
	if rbl == "" {
		rbl = "—"
	}
	webmail := T("нет (только по домену сайта)", "none (on the site's own domain only)")
	if st.WebmailPort > 0 {
		webmail = strconv.Itoa(st.WebmailPort)
	}
	cookies := strings.Join(st.WebmailCookies, ", ")
	if cookies == "" {
		cookies = T("только Roundcube", "Roundcube's only")
	}
	listen := listenText(st.Listen)
	if st.Listen == "local" {
		listen += T(" — порты почты на 127.0.0.1 и ::1, в файрволе не открыты", " — mail ports on 127.0.0.1 and ::1, not opened in the firewall")
	}
	rows := [][2]string{
		{"--hostname", st.Hostname},
		{"--listen", st.Listen + " (" + listen + ")"},
		{"--pop3", strconv.FormatBool(st.POP3)},
		{"--dkim", strconv.FormatBool(st.DKIM)},
		{"--port25", strconv.FormatBool(st.Port25)},
		{"--max-size", fmt.Sprintf(T("%d МБ", "%d MB"), st.MaxSizeMB)},
		{"--send-limit", sendLimitText(st.SendLimit)},
		{"--rbl", rbl},
		{"--block-direct-smtp", strconv.FormatBool(st.BlockDirectSMTP)},
		{"--webmail-port", webmail},
		{"--webmail-cookies", cookies},
	}
	for _, r := range rows {
		fmt.Printf("%-20s %s\n", r[0], r[1])
	}
}

// sendLimitText says how many recipients an hour an account's mail may have.
func sendLimitText(n int) string {
	if n == 0 {
		return T("0 (без ограничения)", "0 (no limit)")
	}
	return fmt.Sprintf(T("%d получателей в час на аккаунт", "%d recipients an hour per account"), n)
}

// mailName is a domain or an address the way the panel keeps it — lower case,
// without the trailing dot — for what a command says it did: the API takes
// every spelling it accepts when a domain is added, and answers a deletion
// with no body to take the name from.
func mailName(s string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
}

func until(st *apitypes.MailStatus) string {
	if st.CertUntil == nil {
		return ""
	}
	return T(" до ", " until ") + store.CertDay(*st.CertUntil)
}

// mailProofError puts the refusal of a domain that the account has not shown
// to be its own yet into words of its own: the TXT record on lines by
// itself, to copy into the DNS panel. Any other error stays as it is.
func mailProofError(err error, domain string) error {
	var ae *client.APIError
	if !errors.As(err, &ae) {
		return err
	}
	name, value := ae.Value(apitypes.MailProofName), ae.Value(apitypes.MailProofValue)
	if name == "" || value == "" {
		return err
	}
	why := T("в публичном DNS её пока нет", "public DNS does not have it yet")
	switch ae.Value(apitypes.MailProofStatus) {
	case "mismatch":
		why = T("запись есть, но с другим значением", "the record is there, with another value")
	case "unknown":
		why = T("публичный DNS сейчас не ответил", "public DNS did not answer just now")
	}
	return &exitError{code: 2, msg: fmt.Sprintf(T(`домен %s нужно подтвердить TXT-записью: %s. Добавьте её в DNS домена:

  имя:       %s
  значение:  %s

и повторите команду. Новую запись DNS иногда показывает не сразу, а в течение часа. Администратор добавляет домены без записи.`,
		`a TXT record has to show that %s is yours: %s. Add it to the domain's DNS:

  name:   %s
  value:  %s

and run the command again. DNS may take up to an hour to show a new record. An administrator adds domains without one.`), mailName(domain), why, name, value)}
}

func mailDomainCmd() *cobra.Command {
	c := &cobra.Command{Use: "domain", Short: T("почтовые домены", "mail domains")}

	list := &cobra.Command{Use: "list", Short: T("список доменов", "list domains"), RunE: func(cmd *cobra.Command, _ []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		domains, err := cl.MailDomains(cmd.Context())
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(domains)
		}
		rows := make([][]string, 0, len(domains))
		for _, d := range domains {
			state := T("активен", "active")
			if !d.Active {
				state = T("выключен", "disabled")
			}
			if d.Lenient {
				state += T(", приёмник", ", lenient")
			}
			if d.SendOnly {
				state += T(", только отправка", ", send only")
			}
			rows = append(rows, []string{d.Name, d.Login, state, strconv.Itoa(d.Mailboxes), strconv.Itoa(d.Aliases), d.DKIMSelector})
		}
		table([]string{T("ДОМЕН", "DOMAIN"), T("ВЛАДЕЛЕЦ", "OWNER"), T("СОСТОЯНИЕ", "STATE"), T("ЯЩИКОВ", "MAILBOXES"), T("АЛИАСОВ", "ALIASES"), "DKIM"}, rows)
		return nil
	}}

	var req apitypes.MailDomainRequest
	var noDKIM bool
	add := &cobra.Command{Use: "add <domain>", Short: T("добавить домен и выпустить ключ DKIM", "add a domain and issue a DKIM key"), Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		req.Name = args[0]
		if noDKIM {
			f := false
			req.DKIM = &f
		}
		d, err := cl.CreateMailDomain(cmd.Context(), req)
		if err != nil {
			return mailProofError(err, args[0])
		}
		if g.json {
			return printJSON(d)
		}
		fmt.Printf(T("домен %s добавлен\n", "domain %s added\n"), d.Name)
		fmt.Println(T("что прописать в DNS: mp mail domain dns", "what to publish in DNS: mp mail domain dns"), d.Name)
		return nil
	}}
	add.Flags().StringVar(&req.User, "user", "", T("владелец (обязателен для администратора; обычная учётная запись может указать только себя)", "owner (required for an administrator; an ordinary account may name only itself)"))
	add.Flags().BoolVar(&noDKIM, "no-dkim", false, T("не выпускать ключ DKIM", "do not issue a DKIM key"))
	add.Flags().BoolVar(&req.Lenient, "lenient", false, T("домен-приёмник: принимать письма и от криво настроенных отправителей", "lenient domain: accept mail even from badly configured senders"))
	add.Flags().BoolVar(&req.SendOnly, "send-only", false, T("только отправка: почту домена принимает другой сервер (MX у почтового провайдера), здесь — подпись DKIM и отправка писем сайтов", "send only: another server receives the domain's mail (MX at your mail provider); this one signs (DKIM) and sends the sites' mail"))

	var lenient, activeFlag, sendOnly string
	set := &cobra.Command{Use: "set <domain>", Short: T("включить или выключить домен, сделать приёмником или «только отправка»", "enable or disable a domain, make it lenient or send-only"), Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		var patch apitypes.MailDomainUpdateRequest
		for name, raw := range map[string]string{"lenient": lenient, "active": activeFlag, "send-only": sendOnly} {
			if raw == "" {
				continue
			}
			v, err := strconv.ParseBool(raw)
			if err != nil {
				return &exitError{code: 2, msg: "--" + name + T(": нужно true или false", ": must be true or false")}
			}
			switch name {
			case "lenient":
				patch.Lenient = &v
			case "send-only":
				patch.SendOnly = &v
			default:
				patch.Active = &v
			}
		}
		d, err := cl.UpdateMailDomain(cmd.Context(), args[0], patch)
		if err != nil {
			return mailProofError(err, args[0])
		}
		if g.json {
			return printJSON(d)
		}
		fmt.Printf(T("домен %s: активен %v, приём без строгих проверок %v, только отправка %v\n", "domain %s: active %v, lenient %v, send only %v\n"), d.Name, d.Active, d.Lenient, d.SendOnly)
		return nil
	}}
	set.Flags().StringVar(&lenient, "lenient", "", T("true|false — принимать письма без проверок HELO и домена отправителя", "true|false — accept mail without the HELO and sender domain checks"))
	set.Flags().StringVar(&activeFlag, "active", "", "true|false")
	set.Flags().StringVar(&sendOnly, "send-only", "", T("true|false — только отправка: почту домена принимает другой сервер (у домена не должно быть ящиков и алиасов)", "true|false — send only: another server receives the domain's mail (the domain must have no mailboxes or aliases)"))

	rm := &cobra.Command{Use: "rm <domain>", Short: T("удалить домен вместе с ящиками и письмами", "delete a domain along with its mailboxes and messages"), Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		if err := cl.DeleteMailDomain(cmd.Context(), args[0]); err != nil {
			return err
		}
		fmt.Printf(T("домен %s удалён\n", "domain %s deleted\n"), mailName(args[0]))
		return nil
	}}

	dkim := &cobra.Command{Use: "dkim <domain>", Short: T("выпустить новый ключ DKIM", "issue a new DKIM key"), Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		// Whether the domain had a key: a first one (a domain added with
		// --no-dkim) has no previous selector to speak of. Unknown, it is
		// taken for a rotation.
		rotation := true
		if !g.json {
			if list, err := cl.MailDomains(cmd.Context()); err == nil {
				for _, d := range list {
					if d.Name == mailName(args[0]) {
						rotation = d.DKIMSelector != ""
					}
				}
			}
		}
		d, err := cl.MailDKIM(cmd.Context(), args[0])
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(d)
		}
		if !rotation {
			fmt.Printf(T("ключ выпущен, селектор %s: опубликуйте TXT-запись %s._domainkey.%s (mp mail domain dns %s), иначе подпись писем не будет сходиться\n",
				"key issued, selector %s: publish the TXT record %s._domainkey.%s (mp mail domain dns %s), or the signatures will not verify\n"), d.DKIMSelector, d.DKIMSelector, d.Name, d.Name)
			return nil
		}
		// Every key has a selector of its own: the record of the previous one
		// stays valid for the mail signed before the rotation.
		fmt.Printf(T("новый ключ, селектор %s: опубликуйте TXT-запись %s._domainkey.%s (mp mail domain dns %s); запись прежнего селектора можно убрать через несколько дней, когда дойдут письма, подписанные старым ключом\n",
			"new key, selector %s: publish the TXT record %s._domainkey.%s (mp mail domain dns %s); the previous selector's record can go in a few days, once the mail signed with the old key has been delivered\n"), d.DKIMSelector, d.DKIMSelector, d.Name, d.Name)
		return nil
	}}

	dnsCmd := &cobra.Command{Use: "dns <domain>", Short: T("какие записи нужны в DNS и что опубликовано сейчас", "which DNS records are needed and what is published now"), Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		res, err := cl.MailDNS(cmd.Context(), args[0])
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(res)
		}
		rows := make([][]string, 0, len(res.Records))
		// Behind NAT the A and PTR records name no address: the public one
		// they need is the provider's to tell.
		public := T("<публичный адрес сервера>", "<the server's public address>")
		for _, r := range res.Records {
			mark := map[string]string{"ok": "✓", "missing": T("нет", "missing"), "mismatch": "≠", "unknown": "?"}[r.Status]
			name, value := r.Name, r.Value
			if name == "" {
				name = public
			}
			if value == "" {
				value = public
			}
			rows = append(rows, []string{mark, r.Type, name, value})
		}
		table([]string{"", T("ТИП", "TYPE"), T("ИМЯ", "NAME"), T("ЗНАЧЕНИЕ", "VALUE")}, rows)
		if res.BehindNAT {
			fmt.Println(T("\nу сервера только частные адреса, он за NAT: записям A и PTR нужен публичный адрес, который провайдер пробрасывает на него; панель его не видит и не проверяет",
				"\nthe server has private addresses only, it is behind NAT: the A and PTR records need the public address the provider forwards to it; the panel does not see it and does not check it"))
		}
		for _, r := range res.Records {
			if r.Status != "ok" && r.Found != "" {
				fmt.Printf(T("\n%s %s: сейчас %q\n", "\n%s %s: currently %q\n"), r.Type, r.Name, r.Found)
			}
		}
		// What to know about a record whatever its status: an MX that works
		// under another name, DMARC reports to an address that is not here.
		for _, r := range res.Records {
			if r.Warning != "" {
				fmt.Printf("\n! %s %s: %s\n", r.Type, r.Name, r.Warning)
			}
		}
		if res.OK {
			fmt.Println(T("\nвсе обязательные записи на месте", "\nall required records are in place"))
		}
		return nil
	}}

	c.AddCommand(list, add, set, rm, dkim, dnsCmd)
	return c
}

func mailboxCmd() *cobra.Command {
	c := &cobra.Command{Use: "box", Short: T("почтовые ящики", "mailboxes")}
	var domain string
	c.PersistentFlags().StringVar(&domain, "domain", "", T("показывать только этот домен", "show only this domain"))

	list := &cobra.Command{Use: "list", Short: T("список ящиков", "list mailboxes"), RunE: func(cmd *cobra.Command, _ []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		boxes, err := cl.Mailboxes(cmd.Context(), domain)
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(boxes)
		}
		rows := make([][]string, 0, len(boxes))
		for _, b := range boxes {
			quota := T("без лимита", "unlimited")
			if b.QuotaMB > 0 {
				quota = strconv.Itoa(b.QuotaMB) + T(" МБ", " MB")
			}
			state := T("активен", "active")
			if !b.Active {
				state = T("выключен", "disabled")
			}
			rows = append(rows, []string{b.Address, b.Name, quota, humanBytes(uint64(max(b.SizeBytes, 0))), state})
		}
		table([]string{T("АДРЕС", "ADDRESS"), T("ИМЯ", "NAME"), T("КВОТА", "QUOTA"), T("ЗАНЯТО", "USED"), T("СОСТОЯНИЕ", "STATE")}, rows)
		return nil
	}}

	var req apitypes.MailboxRequest
	var addPasswordStdin bool
	addQuota := 1024
	add := &cobra.Command{Use: "add <user@example.com>", Short: T("создать ящик", "create a mailbox"), Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		if err := secretFlag(cmd, "password-stdin", "password", T("Пароль ящика: ", "Mailbox password: "), &req.Password); err != nil {
			return err
		}
		req.Address = args[0]
		// Only a quota given goes to the API, which keeps its own default
		// (1024 MB); 0 is a quota too: no limit.
		if cmd.Flags().Changed("quota") {
			req.QuotaMB = &addQuota
		}
		res, err := cl.CreateMailbox(cmd.Context(), req)
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(res)
		}
		fmt.Printf(T("ящик %s создан\n", "mailbox %s created\n"), res.Mailbox.Address)
		if res.Password != "" {
			fmt.Printf(T("пароль: %s (показывается один раз)\n", "password: %s (shown only once)\n"), res.Password)
		}
		fmt.Println("IMAP: ", res.IMAP)
		fmt.Println("SMTP: ", res.SMTP)
		return nil
	}}
	add.Flags().StringVar(&req.Password, "password", "", T("пароль (пустой — сгенерируется)", "password (generated if empty)"))
	add.Flags().BoolVar(&addPasswordStdin, "password-stdin", false, T("прочитать пароль из stdin", "read the password from stdin"))
	add.Flags().StringVar(&req.Name, "name", "", T("имя владельца ящика", "name of the mailbox owner"))
	add.Flags().IntVar(&addQuota, "quota", addQuota, T("квота в МБ (0 — без ограничения)", "quota in MB (0 — unlimited)"))

	var patch apitypes.MailboxUpdateRequest
	var active, name string
	var quota int
	var setPasswordStdin bool
	set := &cobra.Command{Use: "set <user@example.com>", Short: T("изменить пароль, имя, квоту или состояние", "change the password, name, quota or state"), Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		if err := secretFlag(cmd, "password-stdin", "password", T("Новый пароль ящика: ", "New mailbox password: "), &patch.Password); err != nil {
			return err
		}
		if cmd.Flags().Changed("quota") {
			patch.QuotaMB = &quota
		}
		if cmd.Flags().Changed("name") {
			patch.Name = &name
		}
		if active != "" {
			v, err := strconv.ParseBool(active)
			if err != nil {
				return &exitError{code: 2, msg: T("--active: нужно true или false", "--active: must be true or false")}
			}
			patch.Active = &v
		}
		res, err := cl.UpdateMailbox(cmd.Context(), args[0], patch)
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(res)
		}
		address := mailName(args[0])
		if res.Mailbox != nil {
			address = res.Mailbox.Address
		}
		if res.Password != "" {
			fmt.Printf(T("новый пароль %s: %s\n", "new password for %s: %s\n"), address, res.Password)
		} else {
			fmt.Printf(T("ящик %s изменён\n", "mailbox %s updated\n"), address)
		}
		return nil
	}}
	set.Flags().StringVar(&patch.Password, "password", "", T("новый пароль (без других флагов пароль генерируется)", "new password (with no other flags, one is generated)"))
	set.Flags().BoolVar(&setPasswordStdin, "password-stdin", false, T("прочитать новый пароль из stdin", "read the new password from stdin"))
	set.Flags().StringVar(&name, "name", "", T("имя владельца ящика", "name of the mailbox owner"))
	set.Flags().IntVar(&quota, "quota", 0, T("квота в МБ (0 — без ограничения)", "quota in MB (0 — unlimited)"))
	set.Flags().StringVar(&active, "active", "", "true|false")

	var purge bool
	rm := &cobra.Command{Use: "rm <user@example.com>", Short: T("удалить ящик", "delete a mailbox"), Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		if err := cl.DeleteMailbox(cmd.Context(), args[0], purge); err != nil {
			return err
		}
		fmt.Printf(T("ящик %s удалён\n", "mailbox %s deleted\n"), mailName(args[0]))
		return nil
	}}
	rm.Flags().BoolVar(&purge, "purge", false, T("удалить и письма с диска", "also delete the messages from disk"))

	c.AddCommand(list, add, set, rm)
	return c
}

func mailAliasCmd() *cobra.Command {
	c := &cobra.Command{Use: "alias", Short: T("почтовые алиасы и catch-all", "mail aliases and catch-all")}
	var domain string
	c.PersistentFlags().StringVar(&domain, "domain", "", T("показывать только этот домен", "show only this domain"))

	list := &cobra.Command{Use: "list", Short: T("список алиасов", "list aliases"), RunE: func(cmd *cobra.Command, _ []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		aliases, err := cl.MailAliases(cmd.Context(), domain)
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(aliases)
		}
		rows := make([][]string, 0, len(aliases))
		for _, a := range aliases {
			rows = append(rows, []string{a.Address, strings.Join(a.Destinations(), ", ")})
		}
		table([]string{T("АДРЕС", "ADDRESS"), T("КУДА", "DESTINATIONS")}, rows)
		return nil
	}}

	add := &cobra.Command{Use: "add <info@example.com> <dest> [dest...]", Short: T("создать алиас (@example.com — catch-all)", "create an alias (@example.com — catch-all)"),
		Long: T("Создать алиас или заменить его адреса пересылки. Адрес вида @example.com — catch-all: он забирает почту на адреса домена, которых нет ни среди ящиков, ни среди алиасов. Адреса пересылки — полные адреса user@example.com; повтор сворачивается в один.",
			"Create an alias or replace its destinations. An address like @example.com is a catch-all: it takes the mail for the domain's addresses that are neither a mailbox nor an alias. Destinations are full addresses, user@example.com; a repeat is folded into one."),
		Args: cobra.MinimumNArgs(2), RunE: func(cmd *cobra.Command, args []string) error {
			cl, err := newClient()
			if err != nil {
				return err
			}
			a, err := cl.CreateMailAlias(cmd.Context(), apitypes.MailAliasRequest{Address: args[0], Destinations: args[1:]})
			if err != nil {
				return err
			}
			if g.json {
				return printJSON(a)
			}
			fmt.Printf("%s → %s\n", a.Address, strings.Join(a.Destinations(), ", "))
			return nil
		}}

	rm := &cobra.Command{Use: "rm <info@example.com>", Short: T("удалить алиас", "delete an alias"), Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		if err := cl.DeleteMailAlias(cmd.Context(), args[0]); err != nil {
			return err
		}
		fmt.Printf(T("алиас %s удалён\n", "alias %s deleted\n"), mailName(args[0]))
		return nil
	}}

	c.AddCommand(list, add, rm)
	return c
}

func webmailCmd() *cobra.Command {
	var req apitypes.WebmailRequest
	var port int
	c := &cobra.Command{Use: "webmail <domain>", Short: T("поставить Roundcube отдельным сайтом панели, переустановить или перенести его", "install Roundcube as a separate panel site, reinstall it or move it"), Args: cobra.ExactArgs(1), Long: T(
		`Ставит Roundcube сайтом панели в аккаунт, который создаёт для него одного:
без shell и без пароля. Конфигурацию вебпочты — ключ её сессий и базу с
контактами всех — может прочитать всё, что ещё есть в её аккаунте; --user
называет другой аккаунт, и панель скажет, что в нём ещё есть.

С доменом установленной вебпочты — переустановка и обновление на месте:
база, контакты и настройки остаются, аккаунт, порт и версию PHP называть не
нужно. --own-account переносит её в отдельный аккаунт: адрес, контакты и
настройки остаются, войти всем нужно будет заново. Если перенос прервался,
та же команда продолжает его.`,
		`Installs Roundcube as a panel site in an account the panel makes for it
alone, without a shell and without a password. Whatever else is in its
account can read the webmail's configuration, that is the key of its sessions
and the database with everybody's contacts; --user names another account, and
the panel says what else that one has.

With the domain of the webmail that is there it reinstalls and updates it in
place: the database, the contacts and the settings stay, and the account, the
port and the PHP version need no naming. --own-account moves it into an
account of its own: the address, the contacts and the settings stay, and
everybody signs in once more. The same command goes on with a move that was
interrupted.`), RunE: func(cmd *cobra.Command, args []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		req.Domain = args[0]
		if cmd.Flags().Changed("port") {
			req.Port = &port
		}
		res, err := cl.InstallWebmail(cmd.Context(), req)
		if err != nil {
			return err
		}
		if g.json && g.noWait {
			return printJSON(res)
		}
		if !g.json && res.Shared != nil {
			fmt.Fprintln(os.Stderr, "!", tui.WebmailShared(args[0], res.User, res.Own, res.Shared))
		}
		return followJob(cmd, cl, res.JobID)
	}}
	c.Flags().StringVar(&req.User, "user", "", T("аккаунт для новой вебпочты (по умолчанию панель создаёт отдельный)", "account for a new webmail (by default the panel makes one for it alone)"))
	c.Flags().BoolVar(&req.OwnAccount, "own-account", false, T("перенести установленную вебпочту этого домена в отдельный аккаунт, с контактами и настройками", "move the installed webmail of this domain into an account of its own, with its contacts and settings"))
	c.Flags().StringVar(&req.PHPVersion, "php", "", T("версия PHP (по умолчанию самая новая установленная)", "PHP version (defaults to the newest installed)"))
	c.Flags().IntVar(&port, "port", 0, T("открыть вебпочту ещё и на этом порту почтового хоста (например 2096) — без своей записи в DNS; 0 убирает её с порта", "also serve webmail on this port of the mail host (e.g. 2096) — no DNS record of its own; 0 takes it off its port"))
	return c
}
