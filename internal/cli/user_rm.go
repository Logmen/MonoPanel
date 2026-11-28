package cli

import (
	"fmt"

	"github.com/spf13/cobra"
)

func userRmCmd() *cobra.Command {
	var purge, yes bool
	c := &cobra.Command{Use: "rm <login>", Short: T("удалить пользователя: сайты, базы, почтовые домены с ящиками и письмами, cron, app-сервисы, экземпляры Valkey, сертификаты и unix-аккаунт (--purge удаляет и файлы)", "delete a user: sites, databases, mail domains with their mailboxes and mail, cron, app services, Valkey instances, certificates and the unix account (--purge deletes the files too)"), Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		if !yes {
			// The question names the home the panel has for the account: it
			// lies under www_root, which need not be /var/www.
			u, err := cl.GetUser(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if err := confirm(cmd.Context(), userRmQuestion(u.Login, u.Home, purge)); err != nil {
				return err
			}
		}
		ref, err := cl.DeleteUser(cmd.Context(), args[0], purge)
		if err != nil {
			return err
		}
		return followJob(cmd, cl, ref.JobID)
	}}
	c.Flags().BoolVar(&purge, "purge", false, T("удалить домашний каталог со всеми файлами (почта доменов аккаунта удаляется и без него)", "delete the home directory with all its files (the mail of the account's domains goes without it too)"))
	c.Flags().BoolVarP(&yes, "yes", "y", false, T("не спрашивать подтверждение", "do not ask for confirmation"))
	return c
}

// userRmQuestion is the y/N question before an account goes: what goes with
// it — the mail of its domains too, which is not in the home and so goes
// without --purge as well — and what stays.
func userRmQuestion(login, home string, purge bool) string {
	if home == "" {
		home = "/var/www/" + login
	}
	what := fmt.Sprintf(T("файлы останутся в %s", "the files stay in %s"), home)
	if purge {
		what = fmt.Sprintf(T("ВСЕ файлы в %s будут удалены", "ALL files in %s will be deleted"), home)
	}
	return fmt.Sprintf(T("Удалить пользователя %s вместе с сайтами, базами, почтовыми доменами, ящиками и письмами в них (%s)?", "Delete user %s with their sites, databases, mail domains, mailboxes and the mail in them (%s)?"), login, what)
}
