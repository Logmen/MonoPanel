package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"monopanel/internal/apitypes"
)

func webhookCmd() *cobra.Command {
	c := &cobra.Command{Use: "webhook", Short: T("webhooks для биллинга и мониторинга (HMAC-SHA256)", "webhooks for billing and monitoring (HMAC-SHA256)")}
	var req apitypes.WebhookRequest
	var events string
	var secretStdin bool
	add := &cobra.Command{Use: "add", Short: T("добавить подписчика", "add a subscriber"), RunE: func(cmd *cobra.Command, _ []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		if err := secretFlag(cmd, "secret-stdin", "secret", T("Секрет HMAC: ", "HMAC secret: "), &req.Secret); err != nil {
			return err
		}
		req.Events = commaList(events)
		h, err := cl.WebhookCreate(cmd.Context(), req)
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(h)
		}
		fmt.Printf(T("webhook %s → %s, события: %s\n", "webhook %s → %s, events: %s\n"), h.ID, h.URL, strings.Join(h.Events, ","))
		// The API returns the secret only when it made one; a secret given
		// with --secret-stdin stays out of the terminal and its logs.
		if h.Secret != "" {
			fmt.Printf(T("секрет для проверки подписи (сгенерирован, показывается один раз): %s\n", "signing secret (generated, shown once): %s\n"), h.Secret)
		} else {
			fmt.Println(T("подпись — вашим секретом", "signed with your secret"))
		}
		return nil
	}}
	add.Flags().StringVar(&req.URL, "url", "", T("адрес приёмника", "receiver URL"))
	add.Flags().StringVar(&req.Secret, "secret", "", T("секрет HMAC (иначе генерируется)", "HMAC secret (generated if omitted)"))
	add.Flags().BoolVar(&secretStdin, "secret-stdin", false, T("прочитать секрет HMAC из stdin", "read the HMAC secret from stdin"))
	add.Flags().StringVar(&events, "events", "*", T("список через запятую: job.failed, site.apply.done, cert.issue.*, backup.run.*, * (имя, которого не бывает у задач, отклоняется)", "comma-separated list: job.failed, site.apply.done, cert.issue.*, backup.run.*, * (a name no job raises is refused)"))
	add.MarkFlagRequired("url")
	list := &cobra.Command{Use: "list", Short: T("список", "list webhooks"), RunE: func(cmd *cobra.Command, _ []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		hs, err := cl.Webhooks(cmd.Context())
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(hs)
		}
		rows := make([][]string, 0, len(hs))
		for _, h := range hs {
			rows = append(rows, []string{h.ID, h.URL, strings.Join(h.Events, ","), h.CreatedAt})
		}
		table([]string{"ID", "URL", "EVENTS", "CREATED"}, rows)
		return nil
	}}
	rm := &cobra.Command{Use: "rm <id>", Short: T("удалить", "delete a webhook"), Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		return cl.WebhookDelete(cmd.Context(), args[0])
	}}
	test := &cobra.Command{Use: "test <id>", Short: T("отправить тестовое событие", "send a test event"), Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		if err := cl.WebhookTest(cmd.Context(), args[0]); err != nil {
			return err
		}
		if g.json {
			return printJSON(map[string]bool{"delivered": true})
		}
		fmt.Println(T("доставлено", "delivered"))
		return nil
	}}
	// Ids before 0.9.14 begin with "-" once in 64, which cobra reads as a
	// flag: say how to give such an id instead of only "unknown flag" — when
	// the flag it did not know is shaped like one and no id came before it,
	// not for a misspelt flag.
	for _, sub := range []*cobra.Command{rm, test} {
		sub.SetFlagErrorFunc(func(c *cobra.Command, err error) error {
			if !dashHookID(err) || len(c.Flags().Args()) > 0 {
				return err
			}
			return fmt.Errorf("%w\n%s", err, fmt.Sprintf(T("id, который начинается с «-», пишется после --: mp webhook %s -- <id>", "an id that begins with \"-\" goes after --: mp webhook %s -- <id>"), c.Name()))
		})
	}
	c.AddCommand(add, list, rm, test)
	return c
}

// dashHookID reports whether the flag pflag did not know was a webhook id of
// 0.9.13 and older read as one: those are 8 base64url characters (6 random
// bytes), the first of them "-" — "-Xabcdef" reads as the shorthands
// "Xabcdef", "--abcdef" as the flag "abcdef".
func dashHookID(err error) bool {
	var ne *pflag.NotExistError
	if !errors.As(err, &ne) {
		return false
	}
	tok := "--" + ne.GetSpecifiedName()
	if sh := ne.GetSpecifiedShortnames(); sh != "" {
		tok = "-" + sh
	}
	if len(tok) != 8 {
		return false
	}
	for _, r := range tok {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}
