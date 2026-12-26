package cli

import (
	"fmt"
	"strconv"

	"github.com/spf13/cobra"

	"monopanel/internal/acme"
	"monopanel/internal/apitypes"
	"monopanel/internal/termsafe"
)

// caUsage is the help of --ca on every command that orders a certificate.
func caUsage() string {
	return T("центр сертификации: letsencrypt или имя добавленного с ключами (mp ssl ca list); без флага — тот, где сертификат продлевается сейчас, для нового — выбранный по умолчанию",
		"certificate authority: letsencrypt or the name of one added with its keys (mp ssl ca list); without the flag, the one the certificate is renewed at now, and the default one for a new certificate")
}

// caName names a CA for a person.
func caName(name string) string {
	if name == "letsencrypt" {
		return "Let's Encrypt"
	}
	return name
}

// sslCACmd manages the certificate authorities that take orders with the
// keys of a subscription (ACME external account binding).
func sslCACmd() *cobra.Command {
	c := &cobra.Command{Use: "ca", Short: T("центры сертификации с ключами подписки (Sectigo и другие, ACME EAB)", "certificate authorities with the keys of a subscription (Sectigo and others, ACME EAB)")}
	list := &cobra.Command{Use: "list", Short: T("список центров сертификации", "list the certificate authorities"), Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		res, err := cl.Authorities(cmd.Context())
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(res)
		}
		yes := func(on bool) string {
			if on {
				return T("да", "yes")
			}
			return ""
		}
		rows := [][]string{{"letsencrypt", acme.LetsEncrypt, "-", yes(res.Default == "letsencrypt"), ""}}
		for _, a := range res.Authorities {
			rows = append(rows, []string{a.Name, a.DirectoryURL, a.EABKeyID, yes(a.Default), strconv.Itoa(len(a.Certificates))})
		}
		table([]string{"NAME", "DIRECTORY", "EAB KEY ID", "DEFAULT", "CERTIFICATES"}, rows)
		return nil
	}}

	var req apitypes.AuthorityRequest
	add := &cobra.Command{Use: "add <name>", Short: T("добавить центр сертификации по ключам подписки (EAB); ключи проверяются сразу и шифруются", "add a certificate authority with the keys of a subscription (EAB); the keys are proved at once and stored encrypted"),
		Example: "  mp ssl ca add sectigo --eab-kid <EAB MAC ID> --eab-hmac-key-stdin\n  mp site tls example.kz --ca sectigo",
		Args:    cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
			if err := secretFlag(cmd, "eab-hmac-key-stdin", "eab-hmac-key", "EAB MAC key: ", &req.EABKey); err != nil {
				return err
			}
			cl, err := newClient()
			if err != nil {
				return err
			}
			req.Name = args[0]
			a, err := cl.AuthorityCreate(cmd.Context(), req)
			if err != nil {
				return err
			}
			if g.json {
				return printJSON(a)
			}
			fmt.Printf(T("центр сертификации %s добавлен: ключи приняты, аккаунт %s\n", "certificate authority %s added: the keys are accepted, the account is %s\n"), a.Name, termsafe.Line(a.AccountURL))
			if a.Default {
				fmt.Println(T("новые сертификаты заказываются у него", "new certificates are ordered from it"))
			}
			fmt.Printf(T("выпуск для сайта: mp site tls <домен> --ca %s\n", "to issue for a site: mp site tls <domain> --ca %s\n"), a.Name)
			return nil
		}}
	add.Flags().StringVar(&req.DirectoryURL, "directory", acme.SectigoDV, T("Server URL — адрес ACME directory центра", "Server URL: the CA's ACME directory"))
	add.Flags().StringVar(&req.EABKeyID, "eab-kid", "", "EAB MAC ID")
	add.Flags().StringVar(&req.EABKey, "eab-hmac-key", "", T("EAB MAC key (виден в списке процессов; лучше --eab-hmac-key-stdin)", "EAB MAC key (visible in the process list; --eab-hmac-key-stdin is better)"))
	add.Flags().Bool("eab-hmac-key-stdin", false, T("прочитать EAB MAC key из stdin", "read the EAB MAC key from stdin"))
	add.Flags().StringVar(&req.Email, "email", "", T("e-mail аккаунта ACME (запоминается)", "ACME account e-mail (remembered)"))
	add.Flags().BoolVar(&req.Default, "default", false, T("заказывать у него новые сертификаты", "order new certificates from it"))
	add.MarkFlagRequired("eab-kid") //nolint:errcheck // the flag is declared above

	var keys apitypes.AuthorityKeysRequest
	set := &cobra.Command{Use: "keys <name>", Short: T("заменить ключи подписки (EAB); новые проверяются сразу", "replace the keys of a subscription (EAB); the new ones are proved at once"), Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		if err := secretFlag(cmd, "eab-hmac-key-stdin", "eab-hmac-key", "EAB MAC key: ", &keys.EABKey); err != nil {
			return err
		}
		cl, err := newClient()
		if err != nil {
			return err
		}
		a, err := cl.AuthorityKeys(cmd.Context(), args[0], keys)
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(a)
		}
		fmt.Printf(T("ключи %s заменены, аккаунт %s\n", "the keys of %s are replaced, the account is %s\n"), a.Name, termsafe.Line(a.AccountURL))
		return nil
	}}
	set.Flags().StringVar(&keys.EABKeyID, "eab-kid", "", "EAB MAC ID")
	set.Flags().StringVar(&keys.EABKey, "eab-hmac-key", "", T("EAB MAC key (виден в списке процессов; лучше --eab-hmac-key-stdin)", "EAB MAC key (visible in the process list; --eab-hmac-key-stdin is better)"))
	set.Flags().Bool("eab-hmac-key-stdin", false, T("прочитать EAB MAC key из stdin", "read the EAB MAC key from stdin"))
	set.Flags().StringVar(&keys.Email, "email", "", T("e-mail аккаунта ACME (запоминается)", "ACME account e-mail (remembered)"))
	set.MarkFlagRequired("eab-kid") //nolint:errcheck // the flag is declared above

	def := &cobra.Command{Use: "default <name>", Short: T("где заказывать новые сертификаты: letsencrypt или имя добавленного центра", "where new certificates are ordered: letsencrypt or the name of an added authority"), Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		res, err := cl.AuthorityDefault(cmd.Context(), args[0])
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(res)
		}
		fmt.Printf(T("новые сертификаты заказываются у %s; выпущенные продлеваются там же, где и раньше\n", "new certificates are ordered from %s; those there are renew where they did\n"), caName(res.Default))
		return nil
	}}
	rm := &cobra.Command{Use: "rm <name>", Short: T("убрать центр сертификации, у которого ничего не заказано", "remove a certificate authority nothing is ordered from"), Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		if err := cl.AuthorityDelete(cmd.Context(), args[0]); err != nil {
			return err
		}
		if !g.json {
			fmt.Printf(T("центр сертификации %s убран\n", "certificate authority %s removed\n"), args[0])
		}
		return nil
	}}
	c.AddCommand(add, list, set, def, rm)
	return c
}

// certCAText says where a certificate is ordered: the authority by the name
// it has in the panel, and the ACME directory.
func certCAText(ca, directory string) string {
	if ca == "" {
		return directory
	}
	return ca + " (" + directory + ")"
}
