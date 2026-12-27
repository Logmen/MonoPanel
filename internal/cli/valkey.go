package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

var valkeyPurposes = []string{"cache", "sessions"}

func valkeyPurpose(arg string) (string, error) {
	for _, p := range valkeyPurposes {
		if arg == p {
			return p, nil
		}
	}
	return "", &exitError{code: 2, msg: T("экземпляр: cache или sessions", "instance: cache or sessions")}
}

// valkeyHint says how to connect: sessions go to PHP through the site, the
// cache is configured in the application.
func valkeyHint(st *apitypes.ValkeyStatus) string {
	if st.Instance.Purpose == "sessions" {
		return T("PHP-сессии сайта сюда: mp site set <домен> --sessions valkey (нужно расширение redis ветки PHP сайта: mp php ext enable <версия> redis)", "to move a site's PHP sessions here: mp site set <domain> --sessions valkey (the site's PHP branch needs the redis extension: mp php ext enable <version> redis)")
	}
	return T("подключение без пароля через unix-сокет ", "connect without a password over the unix socket ") + st.Socket + T(" — например, WordPress с Redis Object Cache: WP_REDIS_SCHEME unix, WP_REDIS_PATH ", " — for example, WordPress with Redis Object Cache: WP_REDIS_SCHEME unix, WP_REDIS_PATH ") + st.Socket
}

func valkeyCmd() *cobra.Command {
	c := &cobra.Command{Use: "valkey", Short: T("Valkey аккаунта: отдельные экземпляры для кеша и для PHP-сессий (unix-сокет, только для владельца)", "the account's Valkey: separate instances for the cache and for PHP sessions (a unix socket, for the owner only)")}
	var login string
	var force bool
	c.PersistentFlags().StringVar(&login, "user", "", T("логин владельца (по умолчанию свой аккаунт, чужой — только для администратора; root на сервере указывает всегда; list без него у администратора — все аккаунты)", "the owner's login (your own account by default, another one's for an administrator only; root on the server always gives it; without it list shows every account to an administrator)"))

	list := &cobra.Command{Use: "list", Short: T("экземпляры (администратор без --user видит экземпляры всех аккаунтов)", "list instances (an administrator without --user sees every account's)"), RunE: func(cmd *cobra.Command, _ []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		var res *apitypes.ValkeyList
		if login == "" {
			me, err := cl.Me(cmd.Context())
			if err != nil {
				return err
			}
			// any administrator sees the whole server, as GET /valkey allows
			if me.Role == store.RoleAdmin {
				res, err = cl.ValkeyAll(cmd.Context())
			} else {
				res, err = cl.Valkey(cmd.Context(), me.Login)
			}
			if err != nil {
				return err
			}
		} else if res, err = cl.Valkey(cmd.Context(), login); err != nil {
			return err
		}
		if g.json {
			return printJSON(res)
		}
		if res.Engine == "" {
			fmt.Println(T("Valkey не установлен: mp stack install valkey", "Valkey is not installed: mp stack install valkey"))
		}
		rows := make([][]string, 0, len(res.Instances))
		for _, v := range res.Instances {
			state := v.Instance.Status
			if v.Service != nil {
				state = v.Service.ActiveState + "/" + v.Service.SubState
			}
			rows = append(rows, []string{v.Instance.Login, v.Instance.Purpose, fmt.Sprintf(T("%d МБ", "%d MB"), v.Instance.MemoryMB), state, v.Socket})
		}
		table([]string{"LOGIN", "PURPOSE", "MEMORY", "STATE", "SOCKET"}, rows)
		if res.MaxMemoryMB > 0 {
			fmt.Printf(T("аккаунт задаёт экземпляру не больше %d МБ, администратор — больше с --force\n", "an account gives an instance at most %d MB, an administrator more with --force\n"), res.MaxMemoryMB)
		}
		return nil
	}}

	var memory int
	var forceMemory bool
	add := &cobra.Command{Use: "add <cache|sessions>", Short: T("создать экземпляр или изменить его память и перезапустить", "create an instance, or change its memory and restart it"), Args: cobra.ExactArgs(1), ValidArgs: valkeyPurposes, RunE: func(cmd *cobra.Command, args []string) error {
		purpose, err := valkeyPurpose(args[0])
		if err != nil {
			return err
		}
		owner, err := appOwner(cmd, login)
		if err != nil {
			return err
		}
		cl, err := newClient()
		if err != nil {
			return err
		}
		st, err := cl.ValkeyPut(cmd.Context(), owner, purpose, memory, forceMemory)
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(st)
		}
		state := st.Instance.Status
		if st.Service != nil {
			state = st.Service.ActiveState
		}
		fmt.Printf(T("%s: %s, %d МБ, сокет %s\n%s\n", "%s: %s, %d MB, socket %s\n%s\n"), st.Instance.Name(), state, st.Instance.MemoryMB, st.Socket, valkeyHint(st))
		return nil
	}}
	add.Flags().IntVar(&memory, "memory", 0, T("память в МБ (при создании по умолчанию 128 для кеша, 64 для сессий)", "memory in MB (on creation, 128 for the cache and 64 for sessions by default)"))
	add.Flags().BoolVar(&forceMemory, "force", false, T("администратор: дать экземпляру больше, чем может взять аккаунт (восьмую часть памяти сервера)", "an administrator: give the instance more than an account may take (an eighth of the server's memory)"))

	restart := &cobra.Command{Use: "restart <cache|sessions>", Short: T("перезапустить экземпляр (кеш после этого пуст)", "restart an instance (the cache is empty afterwards)"), Args: cobra.ExactArgs(1), ValidArgs: valkeyPurposes, RunE: func(cmd *cobra.Command, args []string) error {
		purpose, err := valkeyPurpose(args[0])
		if err != nil {
			return err
		}
		owner, err := appOwner(cmd, login)
		if err != nil {
			return err
		}
		cl, err := newClient()
		if err != nil {
			return err
		}
		st, err := cl.ValkeyRestart(cmd.Context(), owner, purpose)
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(st)
		}
		state := st.Instance.Status
		if st.Service != nil {
			state = st.Service.ActiveState
		}
		fmt.Printf("%s: %s\n", st.Instance.Name(), state)
		return nil
	}}

	rm := &cobra.Command{Use: "rm <cache|sessions>", Short: T("остановить и удалить экземпляр вместе с его данными", "stop and delete an instance along with its data"), Args: cobra.ExactArgs(1), ValidArgs: valkeyPurposes, RunE: func(cmd *cobra.Command, args []string) error {
		purpose, err := valkeyPurpose(args[0])
		if err != nil {
			return err
		}
		owner, err := appOwner(cmd, login)
		if err != nil {
			return err
		}
		cl, err := newClient()
		if err != nil {
			return err
		}
		if err := cl.ValkeyDelete(cmd.Context(), owner, purpose, force); err != nil {
			return err
		}
		fmt.Printf(T("%s-%s удалён\n", "%s-%s deleted\n"), owner, purpose)
		return nil
	}}

	rm.Flags().BoolVar(&force, "force", false, T("удалить, даже если к экземпляру подключены клиенты или в нём есть ключи (приложение может пользоваться им напрямую)", "remove it even when clients are connected or it holds keys (an application may use it directly)"))
	c.AddCommand(list, add, restart, rm)
	return c
}
