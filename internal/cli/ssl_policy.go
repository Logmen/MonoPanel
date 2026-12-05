package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"monopanel/internal/apitypes"
	"monopanel/internal/i18n"
	"monopanel/internal/termsafe"
)

// onOffFlag reads an on/off flag (on, off, true, false, yes, no).
func onOffFlag(name, raw string) (*bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "on", "true", "yes", "1":
		v := true
		return &v, nil
	case "off", "false", "no", "0":
		v := false
		return &v, nil
	}
	return nil, &exitError{code: 2, msg: "--" + name + T(": нужно on или off", ": must be on or off")}
}

// tlsStateText names an endpoint's state as the Web UI does.
func tlsStateText(e apitypes.TLSEndpoint) string {
	switch e.State {
	case "active":
		return T("PQ активен", "PQ active")
	case "off":
		return T("выключен", "off")
	case "unavailable":
		return T("недоступен", "unavailable")
	case "not_installed":
		return T("не установлен", "not installed")
	case "refused":
		return T("отклонён", "refused")
	}
	return e.State
}

// tlsEndpointText names an endpoint.
func tlsEndpointText(name string) string {
	switch name {
	case "nginx":
		return T("nginx (сайты, phpMyAdmin, webmail)", "nginx (sites, phpMyAdmin, webmail)")
	case "smtp":
		return "SMTP (Postfix)"
	case "imap":
		return "IMAP/POP3 (Dovecot)"
	case "panel":
		return T("панель (HTTPS-порт)", "the panel (HTTPS port)")
	case "ssh":
		return "SSH/SFTP (sshd)"
	}
	return name
}

// tlsDetailText is an endpoint's detail in the terminal's language. The
// API's sentence is English; where the endpoint has a reason — the host's
// versions keep it from the hybrid, sshd offers one of its own, the panel's
// list is not applied yet, nginx needs a restart or refuses its
// configuration on reload, sshd was not reloaded after the panel took its
// list back — its reason, version,
// group and upgrade say the same, and the Russian text is made of them (as
// the Web UI does). A refusal or an administrator's setting is the
// service's own words: those stay.
func tlsDetailText(e apitypes.TLSEndpoint) string {
	if !i18n.RU() {
		return e.Detail
	}
	switch {
	case e.State == "off" && e.Reason == "own":
		return fmt.Sprintf(T("сервер сам предлагает %s", "the server's own list offers %s"), e.Group)
	case e.State == "refused" && e.Reason == "pending":
		return T("sshd пока не предлагает гибридного обмена ключами", "sshd offers no hybrid key exchange yet")
	case e.State == "refused" && e.Reason == "restart":
		return T("nginx работает с OpenSSL, с которой был запущен, и не берёт список групп: перезапустите nginx (systemctl restart nginx), затем mp ssl policy --pq on; причину называет mp doctor",
			"nginx runs with the OpenSSL it was started with and does not take the group list: restart nginx (systemctl restart nginx), then mp ssl policy --pq on; mp doctor says why")
	case e.State == "refused" && e.Reason == "not_reloaded":
		return T("sshd не перезагружен после того, как панель убрала свой список обмена ключами, и предлагает этот список, пока его не перезагрузят; следующий старт API или mp ssl policy перезагружает его снова; причину называет mp doctor",
			"sshd was not reloaded after the panel took its key exchange list back, and offers that list until it is; the next start of the API or mp ssl policy reloads it again; mp doctor says why")
	case e.State == "refused" && e.Reason == "reload":
		return T("nginx не принимает свою конфигурацию при перезагрузке, хотя nginx -t её принимает, — и без списка групп панели; причина — в журнале ошибок nginx, не перезапускайте nginx, пока она не устранена; подробности — в mp doctor",
			"nginx refuses its configuration on reload although nginx -t passes, even without the panel's group list; nginx's error log says why, do not restart nginx before that is fixed; mp doctor says more")
	case e.State != "unavailable":
		return e.Detail
	}
	switch e.Reason {
	case "openssl":
		if e.Upgrade != "" {
			return fmt.Sprintf(T("в OpenSSL %s нет ML-KEM (он есть с OpenSSL 3.5); появится с %s", "OpenSSL %s has no ML-KEM (OpenSSL 3.5 brings it); it comes with %s"), e.Version, e.Upgrade)
		}
		return fmt.Sprintf(T("в OpenSSL %s нет ML-KEM (он есть с OpenSSL 3.5)", "OpenSSL %s has no ML-KEM (OpenSSL 3.5 brings it)"), e.Version)
	case "postfix":
		return fmt.Sprintf(T("Postfix %s ищет группы по NID и не может назвать гибрид (умеет Postfix 3.10)", "Postfix %s looks groups up by NID and cannot name a hybrid one (Postfix 3.10 can)"), e.Version)
	case "openssh":
		return fmt.Sprintf(T("OpenSSH %s не знает гибридного обмена ключами (sntrup761x25519 — с 8.5, mlkem768x25519 — с 9.9)", "OpenSSH %s knows no hybrid key exchange (8.5 brings sntrup761x25519, 9.9 mlkem768x25519)"), e.Version)
	case "fips":
		// The kernel's mode or the crypto policy FIPS (a container): the
		// API's sentence names which.
		if p, ok := strings.CutPrefix(e.Detail, "the crypto policy is "); ok {
			p, _, _ = strings.Cut(p, ",")
			return fmt.Sprintf(T("криптополитика %s: X25519 и гибриды с ним там не разрешены", "the crypto policy is %s, where X25519 and its hybrids are not allowed"), p)
		}
		return T("ядро в режиме FIPS: X25519 и гибриды с ним там не разрешены", "the kernel is in FIPS mode, where X25519 and its hybrids are not allowed")
	case "policy":
		return T("так настроен sshd на сервере: ", "the server's sshd settings: ") + e.Detail
	}
	return e.Detail
}

// printTLSPolicy is mp ssl policy without --json.
func printTLSPolicy(p *apitypes.TLSPolicy) {
	onOff := func(v bool) string {
		if v {
			return T("включён", "on")
		}
		return T("выключен", "off")
	}
	fmt.Printf(T("постквантовый обмен ключами: %s\n", "post-quantum key exchange: %s\n"), onOff(p.PostQuantum))
	rows := make([][]string, 0, len(p.Endpoints))
	for _, e := range p.Endpoints {
		rows = append(rows, []string{tlsEndpointText(e.Name), tlsStateText(e), e.Group, termsafe.Line(tlsDetailText(e))})
	}
	table([]string{T("СЛУЖБА", "ENDPOINT"), T("СОСТОЯНИЕ", "STATE"), T("ГРУППА", "GROUP"), T("ПОДРОБНО", "DETAIL")}, rows)
	fmt.Printf(T("\nминимум для сертификатов: %s\n", "\ncertificate minimum: %s\n"), p.Minimum)
	fmt.Printf(T("досрочное продление слабых: %s\n", "early renewal of weak ones: %s\n"), onOff(p.EarlyRenewal))
	if p.BelowMinimum == 0 {
		fmt.Println(T("все сертификаты не слабее минимума", "every certificate meets the minimum"))
		return
	}
	fmt.Printf(T("ниже минимума: %d (досрочно продлит панель: %d, из них ждут неделю после прошлой попытки: %d; продлятся в ближайшие 30 дней: %d, из них не продлились в прошлый раз: %d; импортированных: %d)\n",
		"below the minimum: %d (renewed early by the panel: %d, of which wait a week after the last try: %d; renew within 30 days: %d, of which failed the last try: %d; imported: %d)\n"),
		p.BelowMinimum, p.WaitingEarlyRenewal, p.EarlyFailed, p.RenewSoon, p.RenewSoonFailed, p.ImportedBelowMinimum)
}

// sslPolicyCmd is mp ssl policy: the key exchange and the certificate
// minimum of the whole server.
func sslPolicyCmd() *cobra.Command {
	var pq, early string
	c := &cobra.Command{Use: "policy", Short: T("постквантовый обмен ключами и минимум для сертификатов (--pq on|off, --early-renew on|off)", "post-quantum key exchange and the certificate minimum (--pq on|off, --early-renew on|off)"), RunE: func(cmd *cobra.Command, _ []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		if pq == "" && early == "" {
			p, err := cl.TLSPolicy(cmd.Context())
			if err != nil {
				return err
			}
			if g.json {
				return printJSON(p)
			}
			printTLSPolicy(p)
			return nil
		}
		var req apitypes.TLSPolicyUpdate
		if pq != "" {
			if req.PostQuantum, err = onOffFlag("pq", pq); err != nil {
				return err
			}
		}
		if early != "" {
			if req.EarlyRenewal, err = onOffFlag("early-renew", early); err != nil {
				return err
			}
		}
		res, err := cl.SetTLSPolicy(cmd.Context(), req)
		if err != nil {
			return err
		}
		if res.JobID == 0 {
			if g.json {
				return printJSON(res.Policy)
			}
			printTLSPolicy(&res.Policy)
			return nil
		}
		return followJob(cmd, cl, res.JobID)
	}}
	c.Flags().StringVar(&pq, "pq", "", T("on|off — гибридный постквантовый обмен ключами (X25519MLKEM768) там, где хост его умеет", "on|off — hybrid post-quantum key exchange (X25519MLKEM768) wherever the host can do it"))
	c.Flags().StringVar(&early, "early-renew", "", T("on|off — досрочно перевыпускать ACME-сертификаты ниже минимума, по нескольку в день", "on|off — reissue ACME certificates below the minimum ahead of time, a few a day"))
	return c
}
