package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"monopanel/internal/apitypes"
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
		rows = append(rows, []string{tlsEndpointText(e.Name), tlsStateText(e), e.Group, termsafe.Line(e.Detail)})
	}
	table([]string{T("СЛУЖБА", "ENDPOINT"), T("СОСТОЯНИЕ", "STATE"), T("ГРУППА", "GROUP"), T("ПОДРОБНО", "DETAIL")}, rows)
	fmt.Printf(T("\nминимум для сертификатов: %s\n", "\ncertificate minimum: %s\n"), p.Minimum)
	fmt.Printf(T("досрочное продление слабых: %s\n", "early renewal of weak ones: %s\n"), onOff(p.EarlyRenewal))
	if p.BelowMinimum == 0 {
		fmt.Println(T("все сертификаты не слабее минимума", "every certificate meets the minimum"))
		return
	}
	fmt.Printf(T("ниже минимума: %d (досрочно продлит панель: %d, из них не удалось в прошлый раз: %d; импортированных: %d)\n",
		"below the minimum: %d (renewed early by the panel: %d, of which failed last time: %d; imported: %d)\n"),
		p.BelowMinimum, p.WaitingEarlyRenewal, p.EarlyFailed, p.ImportedBelowMinimum)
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
