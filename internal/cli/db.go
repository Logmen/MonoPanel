package cli

import (
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"monopanel/internal/apitypes"
)

func dbCmd() *cobra.Command {
	c := &cobra.Command{Use: "db", Short: T("базы данных MySQL / Percona", "MySQL / Percona databases")}
	engine := &cobra.Command{Use: "engine", Short: T("состояние сервера БД", "database server status"), RunE: func(cmd *cobra.Command, _ []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		st, err := cl.DBEngine(cmd.Context())
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(st)
		}
		if !st.Installed {
			fmt.Println(T("сервер БД не установлен: mp stack install percona   (или mysql)", "the database server is not installed: mp stack install percona   (or mysql)"))
			if st.Instance != nil && st.Instance.LastError != "" {
				fmt.Println(T("последняя ошибка:", "last error:"), st.Instance.LastError)
			}
			return nil
		}
		state := "-"
		if st.Service != nil {
			state = st.Service.ActiveState
		}
		fmt.Printf(T("%s %s · %s · сокет %s · native_password=%v · баз: %d\n", "%s %s · %s · socket %s · native_password=%v · databases: %d\n"), st.Instance.Engine, st.Instance.Version, state, st.Instance.Socket, st.Instance.NativePassword, st.Databases)
		return nil
	}}
	var req apitypes.DatabaseRequest
	var legacy, createPasswordStdin bool
	create := &cobra.Command{Use: "create <name>", Short: T("создать базу <login>_<name> и пользователя с тем же именем (для уже существующей базы владельца — новый пароль её пользователям)", "create the database <login>_<name> and a user with the same name (for the owner's existing database: a new password for its users)"), Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		if err := secretFlag(cmd, "password-stdin", "password", T("Пароль базы: ", "Database password: "), &req.Password); err != nil {
			return err
		}
		req.Name = args[0]
		if cmd.Flags().Changed("legacy-auth") {
			req.LegacyAuth = &legacy
		}
		res, err := cl.CreateDatabase(cmd.Context(), req)
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(res)
		}
		if res.Rekeyed {
			// Not a new database: a site that signs in with the old password
			// stops connecting until its configuration gets the new one.
			fmt.Printf(T("база %s уже была (владелец %s): её пользователям задан новый пароль, старый больше не работает\n", "database %s already existed (owner %s): its users got the new password, the old one no longer works\n"), res.Database.Name, res.Database.Login)
		} else {
			fmt.Printf(T("база %s создана (владелец %s)\n", "database %s created (owner %s)\n"), res.Database.Name, res.Database.Login)
		}
		for _, u := range res.Database.Users {
			fmt.Printf(T("пользователь: %s@%s (%s)\n", "user: %s@%s (%s)\n"), u.Name, u.Host, u.AuthPlugin)
		}
		if res.Database.Site != "" {
			fmt.Printf(T("сайт: %s\n", "site: %s\n"), res.Database.Site)
		} else if req.Site != "" {
			fmt.Printf(T("с сайтом %s база не связана (сайт удалён?): mp db set %s --site %s\n", "the database is not linked with site %s (removed?): mp db set %s --site %s\n"), req.Site, res.Database.Name, req.Site)
		}
		if res.Password != "" {
			fmt.Printf(T("пароль: %s\n", "password: %s\n"), res.Password)
		}
		fmt.Println("DSN:", res.DSN)
		return nil
	}}
	create.Flags().StringVar(&req.User, "user", "", T("владелец (логин); обязателен для администратора, обычная учётная запись может указать только себя", "owner (login); required for an administrator, an ordinary account may name only itself"))
	create.Flags().StringVar(&req.Password, "password", "", T("пароль (иначе генерируется)", "password (generated if omitted)"))
	create.Flags().BoolVar(&createPasswordStdin, "password-stdin", false, T("прочитать пароль из stdin", "read the password from stdin"))
	create.Flags().BoolVar(&req.Remote, "remote", false, T("разрешить подключение и с других хостов (панель пока его не даёт и ответит отказом)", "also allow connections from other hosts (the panel does not offer it yet and refuses)"))
	create.Flags().StringVar(&req.Site, "site", "", T("сайт владельца (домен), к которому относится база: размер сайта её учитывает", "the owner's site (domain) the database belongs to: the site's size counts it"))
	create.Flags().BoolVar(&legacy, "legacy-auth", false, T("mysql_native_password для PHP < 7.4 (по умолчанию определяется по сайтам владельца)", "mysql_native_password for PHP < 7.4 (by default chosen from the owner's sites)"))
	list := &cobra.Command{Use: "list", Short: T("список баз", "list databases"), RunE: func(cmd *cobra.Command, _ []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		list, err := cl.Databases(cmd.Context())
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(list)
		}
		rows := make([][]string, 0, len(list))
		missing, unrecorded := 0, 0
		var recreate []string
		for _, d := range list {
			users := make([]string, 0, len(d.Users)+len(d.Unrecorded))
			for _, u := range d.Users {
				users = append(users, u.Name+"@"+u.Host)
			}
			for _, u := range d.Unrecorded {
				users = append(users, u+"?")
				unrecorded++
			}
			size := humanBytes(uint64(d.SizeBytes))
			if d.Missing {
				size = T("нет в MySQL", "not in MySQL")
				missing++
				// mp db create makes <login>_<name>: a database named
				// otherwise (a migrated one keeps its source's name) it
				// cannot make again.
				if short, ok := strings.CutPrefix(d.Name, d.Login+"_"); ok && short != "" {
					recreate = append(recreate, "mp db create "+short+" --user "+d.Login)
				}
			}
			site := d.Site
			if site == "" {
				site = "-"
			}
			rows = append(rows, []string{d.Name, d.Login, site, strings.Join(users, ","), size, d.Collation})
		}
		table([]string{"DATABASE", "OWNER", "SITE", "ACCOUNTS", "SIZE", "COLLATION"}, rows)
		if missing > 0 {
			msg := T("«нет в MySQL»: база удалена мимо панели; mp db rm <база> убирает запись", "\"not in MySQL\": the database was dropped outside the panel; mp db rm <database> removes the record")
			if len(recreate) > 0 {
				msg += T("; создать заново, пустой: ", "; to make it again, empty: ") + strings.Join(recreate, ", ")
			}
			fmt.Println(msg)
		}
		if unrecorded > 0 {
			fmt.Println(T("«?»: у учётки MySQL есть права на базу, но в панели её нет — mp db passwd, rm и удаление владельца её не трогают; записать: mp db adopt <база> <учётка@хост>", "\"?\": a MySQL account holds privileges on the database without a record in the panel — mp db passwd, rm and the owner's purge leave it alone; record it: mp db adopt <database> <account@host>"))
		}
		return nil
	}}
	rm := &cobra.Command{Use: "rm <name>", Short: T("удалить базу и её пользователей", "delete a database and its users"), Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		return cl.DeleteDatabase(cmd.Context(), args[0])
	}}
	var newPassword string
	var passwdStdin bool
	passwd := &cobra.Command{Use: "passwd <name>", Short: T("сменить пароль пользователя базы", "change the database user's password"), Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		if err := secretFlag(cmd, "password-stdin", "password", T("Новый пароль: ", "New password: "), &newPassword); err != nil {
			return err
		}
		res, err := cl.DatabasePassword(cmd.Context(), args[0], newPassword)
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(res)
		}
		if res.Password != "" {
			fmt.Println(T("новый пароль:", "new password:"), res.Password)
		} else {
			fmt.Println(T("пароль обновлён", "password updated"))
		}
		return nil
	}}
	passwd.Flags().StringVar(&newPassword, "password", "", T("новый пароль (иначе генерируется)", "new password (generated if omitted)"))
	passwd.Flags().BoolVar(&passwdStdin, "password-stdin", false, T("прочитать новый пароль из stdin", "read the new password from stdin"))
	tune := &cobra.Command{Use: "tune", Short: T("перегенерировать zz-monopanel.cnf под этот хост и текущие умолчания панели и перезапустить сервер БД", "regenerate zz-monopanel.cnf for this host and the panel's current defaults, then restart the database server"), RunE: func(cmd *cobra.Command, _ []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		st, err := cl.DBEngineTune(cmd.Context())
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(st)
		}
		state := "?"
		if st.Service != nil {
			state = st.Service.ActiveState
		}
		fmt.Printf(T("конфигурация перезаписана, %s %s: %s\n", "configuration rewritten, %s %s: %s\n"), st.Instance.Engine, st.Instance.Version, state)
		return nil
	}}
	engine.AddCommand(tune)
	adopt := &cobra.Command{Use: "adopt <name> <account>", Short: T("записать в панель учётку MySQL с правами на базу (учётка@хост; MySQL не меняется) — тогда её затрагивают passwd, rm и удаление владельца", "record a MySQL account that holds privileges on the database (account@host; MySQL stays as it is) — then passwd, rm and the owner's purge include it"), Args: cobra.ExactArgs(2), RunE: func(cmd *cobra.Command, args []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		res, err := cl.AdoptDatabaseAccount(cmd.Context(), args[0], args[1])
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(res)
		}
		fmt.Printf(T("учётка %s записана к базе %s: mp db passwd %s задаёт ей пароль, mp db rm %s удалит её вместе с базой\n", "account %s recorded with database %s: mp db passwd %s sets its password, mp db rm %s drops it along with the database\n"), args[1], res.Database.Name, res.Database.Name, res.Database.Name)
		return nil
	}}
	c.AddCommand(engine, create, list, dbSetCmd(), rm, passwd, adopt, dbConfigCmd(), dbPMACmd())
	return c
}

// dbSetCmd changes what the panel records about a database: the site of
// its owner it belongs to.
func dbSetCmd() *cobra.Command {
	var site string
	var noSite bool
	c := &cobra.Command{Use: "set <name>", Short: T("связать базу с сайтом её владельца (--site <домен>) или развязать (--no-site или --site \"\"): размер сайта учитывает базу, больше ничего не меняется", "link the database with a site of its owner (--site <domain>) or unlink it (--no-site or --site \"\"): the site's size counts the database, nothing else changes"),
		Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
			var req apitypes.DatabaseUpdateRequest
			switch {
			case noSite && cmd.Flags().Changed("site") && site != "":
				return &exitError{code: 2, msg: T("--site и --no-site вместе: выберите одно", "--site and --no-site together: pick one")}
			case noSite:
				none := ""
				req.Site = &none
			case cmd.Flags().Changed("site"):
				req.Site = &site
			default:
				return &exitError{code: 2, msg: T("нечего менять: укажите --site <домен> или --no-site", "nothing to change: pass --site <domain> or --no-site")}
			}
			cl, err := newClient()
			if err != nil {
				return err
			}
			res, err := cl.UpdateDatabase(cmd.Context(), args[0], req)
			if err != nil {
				return err
			}
			if g.json {
				return printJSON(res)
			}
			if res.Database.Site != "" {
				fmt.Printf(T("база %s относится к сайту %s\n", "database %s belongs to site %s\n"), res.Database.Name, res.Database.Site)
			} else {
				fmt.Printf(T("база %s ни с каким сайтом не связана\n", "database %s is linked with no site\n"), res.Database.Name)
			}
			return nil
		}}
	c.Flags().StringVar(&site, "site", "", T("сайт владельца базы (домен); пустая строка развязывает", "a site of the database's owner (domain); an empty string unlinks"))
	c.Flags().BoolVar(&noSite, "no-site", false, T("развязать базу с сайтом", "unlink the database from its site"))
	return c
}

// dbConfigCmd shows and changes the MySQL server settings: the panel's values
// for this host and the ones set by the administrator.
func dbConfigCmd() *cobra.Command {
	show := func(cmd *cobra.Command, cfg *apitypes.DBConfig) error {
		if g.json {
			return printJSON(cfg)
		}
		rows := make([][]string, 0, len(cfg.Values))
		for _, v := range cfg.Values {
			src := T("панель", "panel")
			if v.Source == "custom" {
				src = T("задано", "custom")
			}
			rows = append(rows, []string{v.Key, v.Value, src})
		}
		table([]string{"KEY", "VALUE", "SOURCE"}, rows)
		fmt.Printf(T("значения панели рассчитаны на %d МБ памяти; менять: mp db config set key=value, вернуть панельное: mp db config unset key\n",
			"the panel's values are sized for %d MB of memory; change: mp db config set key=value, back to the panel's value: mp db config unset key\n"), cfg.RAMMB)
		return nil
	}
	c := &cobra.Command{Use: "config", Short: T("параметры сервера MySQL (значения панели и заданные вручную)", "MySQL server settings (the panel's values and the ones you set)"), RunE: func(cmd *cobra.Command, _ []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		cfg, err := cl.DBConfig(cmd.Context())
		if err != nil {
			return err
		}
		return show(cmd, cfg)
	}}
	change := func(cmd *cobra.Command, settings map[string]string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		if !g.json {
			// stdout may be a JSON document
			fmt.Fprintln(os.Stderr, T("проверяю конфигурацию и перезапускаю MySQL…", "validating the configuration and restarting MySQL…"))
		}
		cfg, err := cl.DBConfigSet(cmd.Context(), settings)
		if err != nil {
			return err
		}
		return show(cmd, cfg)
	}
	set := &cobra.Command{Use: "set <key=value>...", Short: T("задать параметры и перезапустить MySQL (при ошибке вернутся прежние)", "set parameters and restart MySQL (the previous ones come back on failure)"), Args: cobra.MinimumNArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		settings := map[string]string{}
		for _, a := range args {
			k, v, ok := strings.Cut(a, "=")
			if !ok || strings.TrimSpace(v) == "" {
				return &exitError{code: 2, msg: T("ожидается key=value (пустое значение — key=''): ", "expected key=value (an empty value is key=''): ") + a}
			}
			settings[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
		return change(cmd, settings)
	}}
	unset := &cobra.Command{Use: "unset <key>...", Short: T("вернуть значения панели и перезапустить MySQL", "return to the panel's values and restart MySQL"), Args: cobra.MinimumNArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		settings := map[string]string{}
		for _, k := range args {
			settings[strings.TrimSpace(k)] = ""
		}
		return change(cmd, settings)
	}}
	c.AddCommand(set, unset)
	return c
}

// dbPMACmd is the panel's phpMyAdmin: on its own port with the panel's name
// and certificate, a login form for the databases' users and a one-time
// sign-in into one database (mp db phpmyadmin open).
func dbPMACmd() *cobra.Command {
	c := &cobra.Command{Use: "phpmyadmin", Short: T("phpMyAdmin на своём порту панели: вход пользователем базы или одноразовой ссылкой", "phpMyAdmin on a port of the panel: sign in as a database user or with a one-time link"), RunE: func(cmd *cobra.Command, _ []string) error {
		return pmaStatus(cmd)
	}}
	status := &cobra.Command{Use: "status", Short: T("состояние phpMyAdmin: версия, порт, адрес", "phpMyAdmin's state: release, port, address"), RunE: func(cmd *cobra.Command, _ []string) error {
		return pmaStatus(cmd)
	}}
	var req apitypes.PhpMyAdminInstallRequest
	install := &cobra.Command{Use: "install", Short: T("поставить phpMyAdmin (или перенести на другой порт или версию PHP)", "install phpMyAdmin (or move it to another port or PHP branch)"), RunE: func(cmd *cobra.Command, _ []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		res, err := cl.InstallPhpMyAdmin(cmd.Context(), req)
		if err != nil {
			return err
		}
		return followJob(cmd, cl, res.JobID)
	}}
	install.Flags().IntVar(&req.Port, "port", 0, T("порт на имени и сертификате панели (по умолчанию прежний, для новой установки 2083)", "port on the panel's name and certificate (by default the current one, 2083 for a new install)"))
	install.Flags().StringVar(&req.PHPVersion, "php", "", T("версия PHP его пула (по умолчанию самая новая из подходящих)", "PHP branch of its pool (by default the newest one it runs on)"))
	remove := &cobra.Command{Use: "remove", Short: T("убрать phpMyAdmin: временные учётки, пул, порт и файлы", "remove phpMyAdmin: its temporary accounts, pool, port and files"), RunE: func(cmd *cobra.Command, _ []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		res, err := cl.RemovePhpMyAdmin(cmd.Context())
		if err != nil {
			return err
		}
		return followJob(cmd, cl, res.JobID)
	}}
	open := &cobra.Command{Use: "open <name>", Short: T("одноразовая ссылка: открыть базу в phpMyAdmin сразу с входом (временная учётка только на эту базу)", "one-time link: open the database in phpMyAdmin signed in (a temporary account on this database only)"), Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		res, err := cl.DatabasePhpMyAdmin(cmd.Context(), args[0])
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(res)
		}
		fmt.Println(res.URL)
		fmt.Fprintf(os.Stderr, T("ссылка работает один раз и минуту; временная учётка %s действует до %s или до выхода\n", "the link works once, within a minute; the temporary account %s lasts until %s or until you sign out\n"), res.User, res.Expires.Local().Format("2006-01-02 15:04"))
		return nil
	}}
	c.AddCommand(status, install, remove, open)
	return c
}

func pmaStatus(cmd *cobra.Command) error {
	cl, err := newClient()
	if err != nil {
		return err
	}
	st, err := cl.PhpMyAdmin(cmd.Context())
	if err != nil {
		return err
	}
	if g.json {
		return printJSON(st)
	}
	if !st.Installed {
		fmt.Printf(T("phpMyAdmin не установлен: mp db phpmyadmin install (версия %s)\n", "phpMyAdmin is not installed: mp db phpmyadmin install (release %s)\n"), st.Pinned)
		return nil
	}
	fmt.Printf(T("phpMyAdmin %s · %s · PHP %s\n", "phpMyAdmin %s · %s · PHP %s\n"), st.Version, st.URL, st.PHPVersion)
	if st.Version != st.Pinned {
		fmt.Printf(T("панель ставит %s: mp db phpmyadmin install\n", "this panel installs %s: mp db phpmyadmin install\n"), st.Pinned)
	}
	if st.Sessions > 0 {
		fmt.Printf(T("временных учёток кнопки «открыть»: %d\n", "temporary accounts of the open button: %d\n"), st.Sessions)
	}
	fmt.Println(T("вход: имя и пароль пользователя базы, или mp db phpmyadmin open <база>", "sign in: a database user's name and password, or mp db phpmyadmin open <database>"))
	return nil
}
