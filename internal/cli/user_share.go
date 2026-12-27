package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"monopanel/internal/apitypes"
)

// userShareCmd manages shared folders: a folder of one account's site that
// another account reaches over SFTP, without touching anyone's home.
func userShareCmd() *cobra.Command {
	c := &cobra.Command{Use: "share", Short: T("общие папки: каталог сайта другого аккаунта по SFTP", "shared folders: a folder of another account's site over SFTP")}

	list := &cobra.Command{Use: "list <login>", Short: T("общие папки аккаунта", "the account's shared folders"), Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		list, err := cl.ListShares(cmd.Context(), args[0])
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(list)
		}
		rows := make([][]string, 0, len(list))
		for _, st := range list {
			mounted := T("нет", "no")
			if st.Mounted {
				mounted = T("да", "yes")
			}
			php := T("разрешён", "allowed")
			switch {
			case st.Share.NoPHP && st.PHPDenied:
				php = T("запрещён", "denied")
			case st.Share.NoPHP:
				php = T("ещё не запрещён", "not denied yet")
			}
			entry := ""
			if st.Share.Entry {
				entry = T("да", "yes")
			}
			rows = append(rows, []string{st.Share.Name, st.Where, st.Share.Domain + "/" + st.Share.Path, st.Share.OwnerLogin, mounted, php, entry})
		}
		table([]string{"NAME", "IN HOME", "SITE FOLDER", "OWNER", "MOUNTED", "PHP", "ENTRY"}, rows)
		return nil
	}}

	var req apitypes.ShareRequest
	add := &cobra.Command{Use: "add <login>", Short: T("дать аккаунту папку сайта другого аккаунта (--site и --path)", "give the account a folder of another account's site (--site and --path)"), Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		if req.Site == "" || req.Path == "" {
			return &exitError{code: 2, msg: T("нужны --site и --path", "--site and --path are required")}
		}
		st, err := cl.CreateShare(cmd.Context(), args[0], req)
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(st)
		}
		if !st.Mounted && st.JobID > 0 {
			fmt.Printf(T("папка %s → %s смонтируется, когда nginx перестанет выполнять из неё PHP: конфигурация сайта ещё применяется\n", "folder %s → %s is mounted once nginx no longer runs PHP from it: the site's configuration is still being applied\n"), st.Target, st.Share.Login)
			return followJob(cmd, cl, st.JobID)
		}
		mountPoint := st.MountPoint
		if mountPoint == "" {
			mountPoint = st.Where
		}
		fmt.Printf(T("папка %s → %s смонтирована в %s, ACL выданы\n", "folder %s → %s mounted at %s, ACLs granted\n"), st.Target, st.Share.Login, mountPoint)
		if mountPoint != st.Where && st.Where != "" {
			// an account with a shell: its home is its own, no place for a mount point
			fmt.Printf(T("в доме гостя она видна как %s (символьная ссылка)\n", "in the guest's home it is %s (a symlink)\n"), st.Where)
		}
		if st.Share.Entry {
			fmt.Println(T("вход по SFTP теперь начинается в этой папке", "SFTP sign-in now starts inside this folder"))
		}
		if st.Share.NoPHP {
			fmt.Println(T("PHP в этой папке на сайте запрещён: nginx отдаёт её сам, только файлы, и не идёт в ней по символьным ссылкам", "PHP in this folder is denied on the site: nginx serves it by itself, files alone, and follows no symlink in it"))
		} else {
			fmt.Println(T("внимание: файлы .php из этой папки сайт выполнит от имени своего аккаунта; для обмена файлами добавьте --no-php", "note: .php files from this folder run on the site as its account; for file exchange add --no-php"))
		}
		if st.JobID > 0 {
			return followJob(cmd, cl, st.JobID)
		}
		return nil
	}}
	add.Flags().StringVar(&req.Site, "site", "", T("домен сайта, чью папку даём", "domain of the site whose folder is shared"))
	add.Flags().StringVar(&req.Path, "path", "", T("папка внутри docroot сайта, например kaspy или upload/exchange (создаётся, если нет)", "folder inside the site's docroot, e.g. kaspy or upload/exchange (created if missing)"))
	add.Flags().StringVar(&req.Name, "name", "", T("имя папки в доме гостя (по умолчанию последний сегмент пути)", "folder name in the guest's home (default: the last path segment)"))
	add.Flags().BoolVar(&req.NoPHP, "no-php", false, T("не выполнять PHP из этой папки на сайте", "never execute PHP from this folder on the site"))
	add.Flags().BoolVar(&req.Entry, "entry", false, T("точка входа: сессия SFTP начинается в этой папке, а не в доме (у аккаунта одна)", "entry point: the SFTP session starts inside this folder, not the home (one per account)"))
	add.MarkFlagRequired("site")
	add.MarkFlagRequired("path")

	var off bool
	entry := &cobra.Command{Use: "entry <login> <name>", Short: T("точка входа: начинать сессию SFTP в этой папке (--off — снова в доме)", "entry point: start the SFTP session inside this folder (--off: in the home again)"), Args: cobra.ExactArgs(2), RunE: func(cmd *cobra.Command, args []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		st, err := cl.UpdateShare(cmd.Context(), args[0], args[1], apitypes.ShareUpdate{Entry: !off})
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(st)
		}
		if st.Share.Entry {
			fmt.Printf(T("вход %s по SFTP теперь начинается в папке %s\n", "SFTP sign-in of %s now starts inside the folder %s\n"), args[0], args[1])
		} else {
			fmt.Printf(T("вход %s по SFTP снова начинается в доме\n", "SFTP sign-in of %s starts in the home again\n"), args[0])
		}
		return nil
	}}
	entry.Flags().BoolVar(&off, "off", false, T("снова начинать сессию в доме", "start the session in the home again"))

	rm := &cobra.Command{Use: "rm <login> <name>", Short: T("отобрать папку: размонтировать и снять ACL гостя, файлы остаются у сайта", "take the folder away: unmount and drop the guest's ACLs, the files stay with the site"), Args: cobra.ExactArgs(2), RunE: func(cmd *cobra.Command, args []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		st, err := cl.DeleteShare(cmd.Context(), args[0], args[1])
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(st)
		}
		fmt.Printf(T("папка %s у %s отобрана\n", "folder %s taken away from %s\n"), args[1], args[0])
		if st.Share != nil && st.Share.NoPHP {
			fmt.Println(T("запрет PHP снимается вместе с папкой, а файлы гостя остались у сайта: посмотрите, нет ли среди них .php", "the denial of PHP goes with the folder, and the guest's files stay with the site: look for .php among them"))
		}
		if st.JobID > 0 {
			return followJob(cmd, cl, st.JobID)
		}
		return nil
	}}
	c.AddCommand(list, add, entry, rm)
	return c
}
