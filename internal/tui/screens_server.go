package tui

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"monopanel/internal/acme"
	"monopanel/internal/apitypes"
	"monopanel/internal/client"
	"monopanel/internal/store"
)

// PHP, extensions, databases, SSL, firewall, backups and migration.

func openPHP(m *model, a *area) screen {
	s := &listScreen{screenBase: screenBase{title: a.title},
		cols: []column{{title: T("Ветка", "Version")}, {title: "Upstream"}, {title: T("Состояние", "State")}, {title: T("Пакет", "Package")}, {title: T("Расширений", "Extensions"), right: true}}}
	s.fetch = func(ctx context.Context, cl *client.Client, _ map[string]string) (*result, error) {
		v, err := cl.PHPVersions(ctx)
		if err != nil {
			return nil, err
		}
		installed := map[string]*store.PHPVersion{}
		for _, p := range v.Installed {
			installed[p.Version] = p
		}
		res := &result{info: []string{styleMuted.Render(T("enter — расширения ветки · I — php.ini для всех сайтов сервера", "enter — the branch's extensions · I — php.ini for every site on the server"))}}
		for _, av := range v.Available {
			p := installed[av.Version]
			state, pkg, ext := T("не установлена", "not installed"), "—", "—"
			tn := toneMuted
			if p != nil {
				state, pkg, ext, tn = p.Status, p.PackageVersion, strconv.Itoa(len(p.Extensions)), stateTone(p.Status)
				if p.IsDefault {
					state += T(" · по умолчанию", " · default")
				}
				if p.LastError != "" {
					state += ": " + firstLine(p.LastError, "")
					tn = toneErr
				}
			} else if !av.Available {
				state = T("недоступна: ", "unavailable: ") + av.Note
			}
			res.rows = append(res.rows, row{cells: []string{av.Version, av.Support, state, pkg, ext}, tones: []tone{toneNone, toneMuted, tn},
				vals: map[string]string{"version": av.Version, "installed": tf(p != nil), "available": tf(av.Available)}})
		}
		return res, nil
	}
	ver := []string{"version"}
	s.acts = []*act{
		{path: "php install", key: "i", args: ver, when: func(v map[string]string) bool { return v["installed"] != "true" && v["available"] == "true" }},
		{path: "php remove", key: "d", args: ver, when: func(v map[string]string) bool { return v["installed"] == "true" }},
		{path: "php ext list", key: "e", args: ver, quick: true, when: func(v map[string]string) bool { return v["installed"] == "true" }},
		{path: "php list", quick: true, flags: map[string]string{"available": "=true"}},
	}
	s.open = func(m *model, r row) screen {
		if r.vals["installed"] != "true" {
			return rowPage(m, s, r)
		}
		return phpExtScreen(m, r.vals["version"])
	}
	s.links = []link{{key: "I", label: "php.ini", open: phpIniScreen}, allLink(a)}
	return s
}

func phpExtScreen(m *model, version string) screen {
	s := &listScreen{screenBase: screenBase{title: "PHP " + version}, ctx: map[string]string{"version": version},
		cols: []column{{title: T("Расширение", "Extension")}, {title: T("Состояние", "State")}, {title: ""}}}
	s.fetch = func(ctx context.Context, cl *client.Client, _ map[string]string) (*result, error) {
		st, err := cl.PHPExtensions(ctx, version)
		if err != nil {
			return nil, err
		}
		res := &result{info: []string{styleMuted.Render(T("Расширение включается для всей ветки: php-fpm у версии один, он перезапустится.", "An extension is switched for the whole branch: the version has one php-fpm, and it restarts."))}}
		for _, e := range st.Extensions {
			state, note := T("выключено", "disabled"), ""
			tn := toneMuted
			if e.Enabled {
				state, tn = T("включено", "enabled"), toneOK
			}
			if e.Critical {
				note = T("нужно типовому сайту", "needed by a typical site")
			}
			install := T("включение поставит ", "enabling installs ") + e.Package
			switch {
			case e.BuiltIn:
				note = T("встроено в PHP, не переключается", "built into PHP, cannot be switched")
			case e.Missing != "" && e.Enabled:
				// Switched on, and php-fpm cannot load it: its package was
				// removed and left the ini.
				state, tn, note = T("включено, нет модуля", "enabled, module missing"), toneWarn, fmt.Sprintf(T("нет %s; %s", "%s is not there; %s"), e.Missing, install)
				if e.Package == "" {
					note = fmt.Sprintf(T("нет %s, и ни один пакет его не даёт: выключите", "%s is not there, and no package brings it: switch it off"), e.Missing)
				}
			case e.Missing != "" && e.Package == "":
				state, note = T("нет модуля", "module missing"), fmt.Sprintf(T("нет %s, и ни один пакет его не даёт", "%s is not there, and no package brings it"), e.Missing)
			case !e.Installed:
				state, note = T("не установлено", "not installed"), install
			}
			if e.SharedCache {
				if note != "" {
					note += "; "
				}
				note += T("кэш общий у всех аккаунтов ветки", "its cache is common to all accounts of the branch")
			}
			res.rows = append(res.rows, row{cells: []string{e.Name, state, note}, tones: []tone{toneNone, tn, toneMuted},
				vals: map[string]string{"name": e.Name, "enabled": tf(e.Enabled), "critical": tf(e.Critical), "builtin": tf(e.BuiltIn), "can-enable": tf(phpExtCanEnable(e))}})
		}
		return res, nil
	}
	vn := []string{"version", "name"}
	// What PHP has compiled in has no switch: neither action is offered.
	// One switched on whose module is gone is enabled again, which installs
	// its package; with no package to install, only switched off.
	s.acts = []*act{
		{path: "php ext enable", key: "e", args: vn, quick: true, when: func(v map[string]string) bool {
			return v["builtin"] != "true" && v["can-enable"] == "true"
		}},
		{path: "php ext disable", key: "e", args: vn, when: func(v map[string]string) bool {
			return v["enabled"] == "true" && v["builtin"] != "true" && v["can-enable"] != "true"
		}},
		{path: "php ext list", args: []string{"version"}, quick: true},
	}
	return s
}

// phpExtCanEnable tells whether mp php ext enable does something for an
// extension: one switched off, or one switched on whose module is gone
// and that a package brings back.
func phpExtCanEnable(e apitypes.PHPExtension) bool {
	if e.Missing != "" {
		return e.Package != ""
	}
	return !e.Enabled
}

func phpIniScreen(m *model) screen {
	s := &listScreen{screenBase: screenBase{title: T("php.ini сервера", "Server php.ini")},
		cols: []column{{title: T("Ключ", "Key")}, {title: T("Значение", "Value")}, {title: T("Источник", "Source")}}}
	s.fetch = func(ctx context.Context, cl *client.Client, _ map[string]string) (*result, error) {
		g, err := cl.PHPSettings(ctx)
		if err != nil {
			return nil, err
		}
		res := &result{info: []string{
			styleMuted.Render(T("Глобальный слой: пресет и значения сайта перекрывают его. s — изменить, a — задать новый ключ, u — вернуть значение панели.", "The global layer: a preset and the site's own values override it. s — change, a — set a new key, u — back to the panel's value.")),
			styleMuted.Render(T("Допустимые ключи: ", "Allowed keys: ") + strings.Join(g.Allowed, ", ")),
		}}
		for _, v := range g.Values {
			src := T("панель", "panel")
			if v.Source == "global" {
				src = T("глобально", "global")
			}
			res.rows = append(res.rows, row{cells: []string{v.Key, v.Value, src}, tones: []tone{toneNone, toneNone, toneMuted},
				vals: map[string]string{"key": v.Key, "kv": v.Key + "=" + v.Value, "source": v.Source}})
		}
		return res, nil
	}
	s.acts = []*act{
		{path: "php ini set", key: "s", args: []string{"kv"}, label: T("Изменить значение", "Change the value")},
		{path: "php ini set", key: "a", label: T("Задать ключ", "Set a key")},
		{path: "php ini unset", key: "u", args: []string{"key"}, when: func(v map[string]string) bool { return v["source"] == "global" }},
		{path: "php ini", quick: true},
	}
	return s
}

func openStack(m *model, a *area) screen {
	s := &listScreen{screenBase: screenBase{title: a.title},
		cols: []column{{title: T("Компонент", "Component")}, {title: T("Вид", "Kind")}, {title: T("Версия", "Version")}, {title: T("Состояние", "State")}}}
	s.fetch = func(ctx context.Context, cl *client.Client, _ map[string]string) (*result, error) {
		list, err := cl.Stack(ctx)
		if err != nil {
			return nil, err
		}
		res := &result{info: []string{styleMuted.Render(T("PHP ставится в разделе PHP · m — memcached, x — sphinx, p — реальный IP за прокси, a — ежедневное обновление", "PHP is installed in the PHP area · m — memcached, x — sphinx, p — the real IP behind proxies, a — the daily upgrade"))}}
		for _, c := range list {
			state, ver := T("не установлен", "not installed"), "—"
			tn := toneMuted
			if c.Installed {
				state, ver, tn = T("установлен", "installed"), c.Version, toneOK
				in := c.Instances
				if c.Service != nil && in == nil {
					state += " · " + c.Service.ActiveState
					if c.Service.ActiveState != "active" {
						tn = toneWarn
					}
				}
				// Apache: one per account with sites in apache mode.
				if in != nil && in.Total > 0 {
					state += " · " + fmt.Sprintf(T("запущено %d из %d", "%d of %d running"), in.Running, in.Total)
					if in.Running < in.Total {
						tn = toneWarn
					}
				}
				// While the move of an upgrade onto the accounts' Apaches has
				// not finished, the shared apache2.service (the row's
				// Service) still serves the sites that wait: down, they
				// answer 502, which the doctor calls a failure.
				if in != nil && in.Waiting > 0 {
					state += " · " + fmt.Sprintf(T("сайтов в ожидании переезда: %d", "sites waiting for the move: %d"), in.Waiting)
				}
				if in != nil && c.Service != nil {
					state += " · " + c.Service.Unit + " " + c.Service.ActiveState
					switch {
					case c.Service.ActiveState != "active" && in.Waiting > 0:
						tn = toneErr
					case tn == toneOK:
						tn = toneWarn
					}
				} else if in != nil && in.Waiting > 0 && tn == toneOK {
					tn = toneWarn
				}
			}
			upgrade := ""
			if up := c.Upgrade; up != nil && c.Installed {
				// What the repository offers: a fix that is not installed yet.
				state += " · " + fmt.Sprintf(T("есть обновление: %s → %s", "update available: %s → %s"), up.From, up.To)
				upgrade = up.Component
				if tn == toneOK {
					tn = toneWarn
				}
			}
			if c.Installed && runsReplacedBinary(c) {
				// The old code runs until a restart, which the row's upgrade
				// does after its check, with nothing to install.
				state += " · " + T("работает на заменённом бинарнике", "runs a replaced binary")
				if upgrade == "" {
					upgrade = upgradeComponentOf(c)
				}
				if tn == toneOK {
					tn = toneWarn
				}
			}
			res.rows = append(res.rows, row{cells: []string{c.Name, c.Kind, ver, state}, tones: []tone{toneNone, toneMuted, toneNone, tn},
				vals: map[string]string{"name": c.Name, "installed": tf(c.Installed), "removable": tf(c.Removable), "upgrade": upgrade}})
		}
		return res, nil
	}
	n := []string{"name"}
	s.acts = []*act{
		{path: "stack install", key: "i", args: n, when: func(v map[string]string) bool { return v["installed"] != "true" || v["name"] == "composer" }},
		// As the web UI's "Reinstall": the way to repair a component; the
		// confirmation says what running the installation again does.
		{path: "stack install", key: "i", args: n, label: T("Переустановить", "Reinstall"), when: func(v map[string]string) bool { return v["installed"] == "true" && v["name"] != "composer" }},
		{path: "stack remove", key: "d", args: n, when: func(v map[string]string) bool { return v["installed"] == "true" && v["removable"] == "true" }},
		// The row's component (php for every branch, db for the server), or
		// nginx, PHP and Apache together.
		{path: "stack upgrade", key: "u", args: []string{"upgrade"}, label: T("Обновить", "Upgrade"), when: func(v map[string]string) bool { return v["upgrade"] != "" }},
		{path: "stack upgrade", key: "U", label: T("Обновить nginx, PHP и Apache", "Upgrade nginx, PHP and Apache")},
		{path: "stack list", quick: true},
	}
	s.links = []link{{key: "m", label: "memcached", open: memcachedScreen}, {key: "x", label: "sphinx", open: sphinxScreen}, {key: "p", label: "real-ip", open: realIPScreen}, {key: "a", label: "auto-upgrade", open: autoUpgradeScreen}, allLink(a)}
	return s
}

func memcachedScreen(m *model) screen {
	h := &hubScreen{screenBase: screenBase{title: "memcached"}}
	h.fetch = func(ctx context.Context, cl *client.Client) (*result, error) {
		st, err := cl.MemcachedSettings(ctx)
		if err != nil {
			return nil, err
		}
		state := T("не установлен", "not installed")
		if st.Installed {
			state = T("установлен, 127.0.0.1:11211", "installed, 127.0.0.1:11211")
		}
		info := []string{fmt.Sprintf(T("memcached: %s · память %d МБ · соединений %d", "memcached: %s · memory %d MB · connections %d"), state, st.MemoryMB, st.MaxConnections)}
		info = append(info, serviceAccessLines(ctx, cl, "memcached")...)
		return &result{info: info,
			// name and installed: installing it again says it runs again.
			vals: map[string]string{"memory-mb": strconv.Itoa(st.MemoryMB), "max-conn": strconv.Itoa(st.MaxConnections), "name": "memcached", "installed": tf(st.Installed)}}, nil
	}
	h.entries = []entry{
		{act: &act{path: "stack memcached", label: T("Изменить и применить", "Change and apply"), prefill: same("memory-mb", "max-conn"), only: []string{"memory-mb", "max-conn"}, change: true}, key: "s"},
		{act: accessAct("memcached"), key: "a", when: isInstalled},
		{act: &act{path: "stack install", label: T("Установить memcached", "Install memcached"), args: []string{"=memcached"}}},
		{act: &act{path: "stack memcached", label: T("Показать (mp stack memcached)", "Show (mp stack memcached)"), quick: true, hide: []string{"memory-mb", "max-conn", "allow", "deny"}}},
	}
	return h
}

func isInstalled(v map[string]string) bool { return v["installed"] == "true" }

// accessAct changes who connects to a service the accounts share.
func accessAct(service string) *act {
	return &act{path: "stack " + service, label: T("Кто подключается: добавить или убрать аккаунты", "Who connects: add or remove accounts"), only: []string{"allow", "deny"}, note: func(map[string]string) string {
		return T("Пароля у службы нет: каждый аккаунт из списка читает и меняет всё, что держат в ней остальные. У того, кого убрали, открытые соединения оборвутся, а сайты, которые пользуются службой, начнут получать отказ.", "The service has no password: every account on the list reads and changes everything the others keep in it. One taken off loses its open connections, and its sites that use the service are refused.")
	}}
}

// serviceAccessLines tell who connects to a shared service; nothing when it
// is not installed, or cannot be asked: the screen has more to show.
func serviceAccessLines(ctx context.Context, cl *client.Client, service string) []string {
	a, err := cl.ServiceAccess(ctx, service)
	if err != nil || !a.Installed {
		return nil
	}
	out := []string{fmt.Sprintf(T("Подключаются: %s", "Accounts that connect: %s"), dash(strings.Join(a.Accounts, ", ")))}
	if len(a.Others) > 0 {
		out = append(out, fmt.Sprintf(T("Не подключаются: %s", "Refused: %s"), strings.Join(a.Others, ", ")))
	}
	switch a.Table {
	case apitypes.AccessTableMissing:
		out = append(out, toneErr.render(T("Таблица, которая отказывает остальным, не загружена — подключаются все: systemctl reload-or-restart monopanel-guard", "The table that refuses the others is not loaded, and everybody connects: systemctl reload-or-restart monopanel-guard")))
	case apitypes.AccessTableOutdated:
		out = append(out, toneWarn.render(T("Таблица собрана для других аккаунтов, чем есть сейчас: systemctl reload-or-restart monopanel-guard", "The table was made for other accounts than there are now: systemctl reload-or-restart monopanel-guard")))
	case apitypes.AccessTableUnknown:
		out = append(out, toneWarn.render(T("Не удалось узнать, загружена ли таблица, которая отказывает остальным: ", "Cannot tell whether the table that refuses the others is loaded: ")+a.TableError))
	}
	return out
}

func sphinxScreen(*model) screen {
	h := &hubScreen{screenBase: screenBase{title: "sphinx"}}
	h.fetch = func(ctx context.Context, cl *client.Client) (*result, error) {
		a, err := cl.ServiceAccess(ctx, "sphinx")
		if err != nil {
			return nil, err
		}
		state := T("не установлен", "not installed")
		if a.Installed {
			state = fmt.Sprintf(T("установлен, %s", "installed, %s"), a.Address)
		}
		return &result{info: append([]string{"Sphinx: " + state}, serviceAccessLines(ctx, cl, "sphinx")...),
			vals: map[string]string{"name": "sphinx", "installed": tf(a.Installed)}}, nil
	}
	h.entries = []entry{
		{act: accessAct("sphinx"), key: "a", when: isInstalled},
		{act: &act{path: "stack install", label: T("Установить Sphinx", "Install Sphinx"), args: []string{"=sphinx"}}},
		{act: &act{path: "stack sphinx", label: T("Показать (mp stack sphinx)", "Show (mp stack sphinx)"), quick: true, hide: []string{"allow", "deny"}}},
	}
	return h
}

func realIPScreen(m *model) screen {
	h := &hubScreen{screenBase: screenBase{title: "real-ip"}}
	h.fetch = func(ctx context.Context, cl *client.Client) (*result, error) {
		st, err := cl.RealIP(ctx)
		if err != nil {
			return nil, err
		}
		return &result{info: []string{
			fmt.Sprintf(T("Cloudflare (CF-Connecting-IP): %s", "Cloudflare (CF-Connecting-IP): %s"), yesNo(st.Cloudflare)),
			fmt.Sprintf(T("Свои прокси (X-Forwarded-For): %s", "Own proxies (X-Forwarded-For): %s"), dash(strings.Join(st.From, ", "))),
		}, vals: map[string]string{"cloudflare": tf(st.Cloudflare), "from": joinList(st.From)}}, nil
	}
	h.entries = []entry{
		{act: &act{path: "stack real-ip", label: T("Изменить список своих прокси", "Change the list of own proxies"), prefill: same("from"), only: []string{"from"}, change: true}, key: "s"},
		{act: &act{path: "stack real-ip", label: T("Доверять Cloudflare", "Trust Cloudflare"), flags: map[string]string{"cloudflare": "=true"}, only: []string{"cloudflare"}, quick: true},
			when: func(v map[string]string) bool { return v["cloudflare"] != "true" }},
		{act: &act{path: "stack real-ip", label: T("Перестать доверять Cloudflare", "Stop trusting Cloudflare"), flags: map[string]string{"no-cloudflare": "=true"}, only: []string{"no-cloudflare"}},
			when: func(v map[string]string) bool { return v["cloudflare"] == "true" }},
		{act: &act{path: "stack real-ip", label: T("Очистить список своих прокси", "Clear the list of own proxies"), flags: map[string]string{"clear-from": "=true"}, only: []string{"clear-from"}},
			when: func(v map[string]string) bool { return v["from"] != "" }},
		{act: &act{path: "stack real-ip", label: T("Все параметры", "All the options")}},
	}
	return h
}

func openDatabases(m *model, a *area) screen {
	s := &listScreen{screenBase: screenBase{title: a.title},
		cols: []column{{title: T("База", "Database")}, {title: T("Владелец", "Owner")}, {title: T("Сайт", "Site")}, {title: T("Аккаунты", "Accounts")}, {title: T("Размер", "Size"), right: true}, {title: "Collation"}}}
	s.fetch = func(ctx context.Context, cl *client.Client, _ map[string]string) (*result, error) {
		list, err := cl.Databases(ctx)
		if err != nil {
			return nil, err
		}
		res := &result{}
		for _, d := range list {
			users := make([]string, 0, len(d.Users)+len(d.Unrecorded))
			for _, u := range d.Users {
				users = append(users, u.Name+"@"+u.Host+" ("+u.AuthPlugin+")")
			}
			// Accounts with privileges on the database that the panel has no
			// record of: A records one (mp db adopt).
			for _, u := range d.Unrecorded {
				users = append(users, u+T(" (нет в панели)", " (not in the panel)"))
			}
			size, sizeTone := humanBytes(uint64(d.SizeBytes)), toneNone
			if d.Missing {
				size, sizeTone = T("нет в MySQL", "not in MySQL"), toneWarn
			}
			accTone := toneMuted
			if len(d.Unrecorded) > 0 {
				accTone = toneWarn
			}
			account := ""
			if len(d.Unrecorded) > 0 {
				account = d.Unrecorded[0]
			}
			res.rows = append(res.rows, row{cells: []string{d.Name, d.Login, dash(d.Site), strings.Join(users, ", "), size, d.Collation}, tones: []tone{toneNone, toneNone, toneNone, accTone, sizeTone},
				vals: map[string]string{"name": d.Name, "login": d.Login, "account": account, "site": d.Site}})
		}
		return res, nil
	}
	n := []string{"name"}
	s.acts = []*act{
		{path: "db create", key: "a"},
		{path: "db passwd", key: "p", args: n},
		{path: "db set", key: "s", args: n, prefill: map[string]string{"site": "site"}, change: true, label: T("Сайт базы (связать, развязать)", "The database's site (link, unlink)")},
		{path: "db rm", key: "d", args: n},
		{path: "db adopt", key: "A", args: []string{"name", "account"}, admin: true, when: func(v map[string]string) bool { return v["account"] != "" }},
		{path: "db phpmyadmin open", key: "o", args: n},
		{path: "db list", quick: true},
		{path: "db engine", quick: true},
	}
	s.links = []link{{key: "e", label: T("сервер БД", "server"), open: dbEngineScreen}, {key: "c", label: T("параметры", "settings"), admin: true, open: dbConfigScreen}, {key: "m", label: "phpMyAdmin", open: pmaScreen}, allLink(a)}
	s.empty = T("баз нет — a: создать", "no databases — a: create one")
	return s
}

func dbEngineScreen(m *model) screen {
	h := &hubScreen{screenBase: screenBase{title: T("Сервер БД", "Database server")}}
	h.fetch = func(ctx context.Context, cl *client.Client) (*result, error) {
		st, err := cl.DBEngine(ctx)
		if err != nil {
			return nil, err
		}
		if !st.Installed {
			info := []string{styleWarn.Render(T("Сервер БД не установлен: Расширения → percona или mysql", "The database server is not installed: Extensions → percona or mysql"))}
			if st.Instance != nil && st.Instance.LastError != "" {
				info = append(info, styleErr.Render(T("последняя ошибка: ", "last error: ")+st.Instance.LastError))
			}
			return &result{info: info}, nil
		}
		state := "—"
		if st.Service != nil {
			state = st.Service.ActiveState
		}
		return &result{info: []string{
			fmt.Sprintf("%s %s · %s", st.Instance.Engine, st.Instance.Version, stateTone(state).render(state)),
			fmt.Sprintf(T("Сокет %s · mysql_native_password: %s · баз: %d", "Socket %s · mysql_native_password: %s · databases: %d"), st.Instance.Socket, yesNo(st.Instance.NativePassword), st.Databases),
		}}, nil
	}
	h.entries = []entry{
		{act: &act{path: "db engine tune", note: func(map[string]string) string {
			return T("Значения панели пересчитаются по памяти этого хоста, MySQL перезапустится.", "The panel's values are recalculated for this host's memory and MySQL restarts.")
		}}, key: "t"},
		{label: T("Параметры сервера", "Server settings"), key: "c", admin: true, open: dbConfigScreen},
		{act: &act{path: "db engine", quick: true}},
	}
	return h
}

// pmaScreen is the panel's phpMyAdmin: its state, the install (or a move
// to another port or PHP branch) and the removal; a database opens in it
// from the list of databases (o).
func pmaScreen(m *model) screen {
	h := &hubScreen{screenBase: screenBase{title: "phpMyAdmin"}}
	h.fetch = func(ctx context.Context, cl *client.Client) (*result, error) {
		st, err := cl.PhpMyAdmin(ctx)
		if err != nil {
			return nil, err
		}
		if !st.Installed {
			return &result{info: []string{styleWarn.Render(fmt.Sprintf(T("phpMyAdmin не установлен (версия %s): i — поставить", "phpMyAdmin is not installed (release %s): i — install it"), st.Pinned))},
				vals: map[string]string{"installed": "false"}}, nil
		}
		info := []string{
			fmt.Sprintf("phpMyAdmin %s · %s · PHP %s", st.Version, st.URL, st.PHPVersion),
			styleMuted.Render(T("Вход: имя и пароль пользователя базы; или в списке баз o — открыть базу сразу с входом.", "Sign in: a database user's name and password; or o in the list of databases opens one signed in.")),
		}
		if st.Version != st.Pinned {
			info = append(info, styleWarn.Render(fmt.Sprintf(T("панель ставит %s: i — обновить", "this panel installs %s: i — upgrade"), st.Pinned)))
		}
		if st.Sessions > 0 {
			info = append(info, fmt.Sprintf(T("временных учёток кнопки «открыть»: %d", "temporary accounts of the open button: %d"), st.Sessions))
		}
		return &result{info: info, vals: map[string]string{"installed": "true", "port": strconv.Itoa(st.Port), "php": st.PHPVersion}}, nil
	}
	h.entries = []entry{
		{act: &act{path: "db phpmyadmin install"}, key: "i"},
		{act: &act{path: "db phpmyadmin remove"}, key: "d", when: func(v map[string]string) bool { return v["installed"] == "true" }},
		{act: &act{path: "db phpmyadmin status", quick: true}},
	}
	return h
}

func dbConfigScreen(m *model) screen {
	s := &listScreen{screenBase: screenBase{title: T("Параметры MySQL", "MySQL settings")},
		cols: []column{{title: T("Ключ", "Key")}, {title: T("Значение", "Value")}, {title: T("Источник", "Source")}}}
	s.fetch = func(ctx context.Context, cl *client.Client, _ map[string]string) (*result, error) {
		cfg, err := cl.DBConfig(ctx)
		if err != nil {
			return nil, err
		}
		res := &result{info: []string{
			styleMuted.Render(fmt.Sprintf(T("Значения панели рассчитаны на %d МБ памяти. s — изменить, a — задать ключ, u — вернуть значение панели; MySQL перезапускается, при ошибке возвращаются прежние.", "The panel's values are sized for %d MB of memory. s — change, a — set a key, u — back to the panel's value; MySQL restarts, and the previous values come back on failure."), cfg.RAMMB)),
			styleMuted.Render(T("Допустимые ключи: ", "Allowed keys: ") + strings.Join(cfg.Allowed, ", ")),
		}}
		for _, v := range cfg.Values {
			src := T("панель", "panel")
			if v.Source == "custom" {
				src = T("задано", "custom")
			}
			res.rows = append(res.rows, row{cells: []string{v.Key, v.Value, src}, tones: []tone{toneNone, toneNone, toneMuted},
				vals: map[string]string{"key": v.Key, "kv": v.Key + "=" + v.Value, "source": v.Source}})
		}
		return res, nil
	}
	s.acts = []*act{
		{path: "db config set", key: "s", args: []string{"kv"}, label: T("Изменить значение", "Change the value")},
		{path: "db config set", key: "a", label: T("Задать ключ", "Set a key")},
		{path: "db config unset", key: "u", args: []string{"key"}, when: func(v map[string]string) bool { return v["source"] == "custom" }},
		{path: "db config", quick: true},
	}
	return s
}

func openSSL(m *model, a *area) screen {
	h := &hubScreen{screenBase: screenBase{title: a.title}}
	h.entries = []entry{
		{label: T("Сертификаты", "Certificates"), key: "c", open: certsScreen},
		{label: T("Сертификат панели", "The panel's certificate"), key: "p", open: panelTLSScreen},
		{label: T("Центры сертификации (ключи подписки)", "Certificate authorities (subscription keys)"), key: "a", open: authoritiesScreen},
		{label: T("DNS-провайдеры (DNS-01)", "DNS providers (DNS-01)"), key: "d", open: dnsProvidersScreen},
		{act: &act{path: "ssl issue"}, key: "i"},
		{act: &act{path: "ssl import"}},
		{act: &act{path: "web tls", quick: true}},
		allEntry(a),
	}
	return h
}

func certsScreen(m *model) screen {
	s := &listScreen{screenBase: screenBase{title: T("Сертификаты", "Certificates")},
		cols: []column{{title: "ID", right: true}, {title: T("Имя", "Name")}, {title: "SAN"}, {title: T("Статус", "Status")}, {title: T("Издатель", "Issuer")}, {title: T("Истекает", "Expires")}, {title: T("Авто", "Auto")}, {title: T("Ошибка", "Error")}}}
	s.fetch = func(ctx context.Context, cl *client.Client, _ map[string]string) (*result, error) {
		list, err := cl.Certificates(ctx)
		if err != nil {
			return nil, err
		}
		res := &result{}
		for _, c := range list {
			exp := "—"
			tn := toneNone
			if c.NotAfter != nil {
				// The day in UTC, as everywhere else (store.CertDay); the
				// days left are whole ones, and a certificate past its
				// last day says so instead of "0d".
				left := time.Until(*c.NotAfter)
				days := int(left.Hours() / 24)
				if left <= 0 {
					exp = fmt.Sprintf(T("%s (истёк)", "%s (expired)"), store.CertDay(*c.NotAfter))
				} else {
					exp = fmt.Sprintf(T("%s (%dд)", "%s (%dd)"), store.CertDay(*c.NotAfter), days)
				}
				switch {
				case left <= 0 || days < 7:
					tn = toneErr
				case days < 21:
					tn = toneWarn
				}
			}
			res.rows = append(res.rows, row{cells: []string{strconv.FormatInt(c.ID, 10), c.Name, strings.Join(c.Names, ","), c.Status, c.Issuer, exp, yesNo(c.AutoRenew), firstLine(c.LastError, "")},
				tones: []tone{toneMuted, toneNone, toneMuted, stateTone(c.Status), toneMuted, tn, toneNone, toneErr},
				vals:  map[string]string{"id": strconv.FormatInt(c.ID, 10), "name": c.Name, "kind": c.Kind}})
		}
		return res, nil
	}
	id := []string{"id"}
	s.acts = []*act{
		{path: "ssl issue", key: "a"},
		{path: "ssl import", key: "i"},
		{path: "ssl show", key: "o", args: id, quick: true},
		{path: "ssl renew", key: "R", args: id, quick: true, when: func(v map[string]string) bool { return v["kind"] == store.CertKindACME }},
		{path: "ssl renew", label: T("Продлить все ACME-сертификаты", "Renew every ACME certificate"), flags: map[string]string{"all": "=true"}},
		{path: "ssl rm", key: "d", args: id},
		{path: "ssl list", quick: true},
	}
	s.empty = T("сертификатов нет", "no certificates")
	return s
}

func panelTLSScreen(m *model) screen {
	h := &hubScreen{screenBase: screenBase{title: T("Сертификат панели", "The panel's certificate")}}
	h.fetch = func(ctx context.Context, cl *client.Client) (*result, error) {
		p, err := cl.PanelTLS(ctx)
		if err != nil {
			return nil, err
		}
		// "acme" is any stored certificate of the hostname: the record
		// behind it says whether it was imported or issued (as the Web UI
		// and mp ssl panel tell them apart).
		src := T("самоподписанный", "self-signed")
		switch {
		case p.Source != "acme":
			// the fallback
		case p.Record != nil && p.Record.Kind == store.CertKindCustom:
			src = T("импортированный", "imported")
		case p.Record != nil && p.Record.Kind == store.CertKindACME:
			src = T("выпущенный через ACME", "issued via ACME")
		default:
			src = T("сертификат имени панели (выпущенный или импортированный)", "the hostname's certificate (issued or imported)")
		}
		info := []string{
			fmt.Sprintf(T("Имя панели: %s · отдаётся: %s", "Panel hostname: %s · serving: %s"), dash(p.Hostname), src),
			fmt.Sprintf(T("Subject: %s · издатель: %s", "Subject: %s · issuer: %s"), p.Certificate.Subject, p.Certificate.Issuer),
			fmt.Sprintf(T("Действует: %s — %s", "Valid: %s — %s"), store.CertDay(p.Certificate.NotBefore), store.CertDay(p.Certificate.NotAfter)),
		}
		vals := map[string]string{"record": "false"}
		if p.Record != nil {
			vals["record"] = "true"
			info = append(info, fmt.Sprintf(T("Запись: #%d %s, автопродление: %s", "Record: #%d %s, auto-renew: %s"), p.Record.ID, p.Record.Status, yesNo(p.Record.AutoRenew)))
			if p.Record.LastError != "" {
				info = append(info, styleErr.Render(T("Ошибка: ", "Error: ")+p.Record.LastError))
			}
		}
		if len(p.DNSProviders) > 0 {
			info = append(info, "DNS-01: "+strings.Join(p.DNSProviders, ", "))
		}
		return &result{info: info, vals: vals}, nil
	}
	h.entries = []entry{
		{act: &act{path: "ssl panel issue"}, key: "i"},
		{act: &act{path: "ssl panel import"}, key: "m"},
		{act: &act{path: "ssl panel self-signed"}, key: "s", when: func(v map[string]string) bool { return v["record"] == "true" }},
		{act: &act{path: "ssl panel", quick: true}},
		{act: &act{path: "web tls", quick: true}},
	}
	return h
}

func authoritiesScreen(m *model) screen {
	s := &listScreen{screenBase: screenBase{title: T("Центры сертификации", "Certificate authorities")},
		cols: []column{{title: T("Имя", "Name")}, {title: "Server URL"}, {title: "EAB MAC ID"}, {title: T("По умолчанию", "Default")}, {title: T("Сертификатов", "Certificates"), right: true}}}
	s.fetch = func(ctx context.Context, cl *client.Client, _ map[string]string) (*result, error) {
		res, err := cl.Authorities(ctx)
		if err != nil {
			return nil, err
		}
		out := &result{info: []string{styleMuted.Render(T("Sectigo и другие центры, которые выпускают по подписке: ключи EAB берут там, где она куплена. Let's Encrypt встроен и ключей не требует.", "Sectigo and other CAs that issue for a subscription: the EAB keys come from where it was bought. Let's Encrypt is built in and needs no keys."))}}
		out.rows = append(out.rows, row{cells: []string{"letsencrypt", acme.LetsEncrypt, "—", yesNo(res.Default == "letsencrypt"), ""}, tones: []tone{toneNone, toneMuted, toneMuted, toneNone, toneNone}, vals: map[string]string{"name": "letsencrypt"}})
		for _, a := range res.Authorities {
			out.rows = append(out.rows, row{cells: []string{a.Name, a.DirectoryURL, a.EABKeyID, yesNo(a.Default), strconv.Itoa(len(a.Certificates))}, tones: []tone{toneNone, toneMuted, toneMuted, toneNone, toneNone}, vals: map[string]string{"name": a.Name}})
		}
		return out, nil
	}
	added := func(v map[string]string) bool { return v["name"] != "letsencrypt" }
	s.acts = []*act{
		{path: "ssl ca add", key: "a"},
		{path: "ssl ca default", key: "u", args: []string{"name"}, quick: true},
		{path: "ssl ca keys", key: "e", args: []string{"name"}, when: added},
		{path: "ssl ca rm", key: "d", args: []string{"name"}, when: added},
		{path: "ssl ca list", quick: true},
	}
	return s
}

func dnsProvidersScreen(m *model) screen {
	s := &listScreen{screenBase: screenBase{title: T("DNS-провайдеры", "DNS providers")},
		cols: []column{{title: T("Имя", "Name")}, {title: T("Тип", "Type")}, {title: T("Добавлен", "Added")}}}
	s.fetch = func(ctx context.Context, cl *client.Client, _ map[string]string) (*result, error) {
		list, err := cl.DNSProviders(ctx)
		if err != nil {
			return nil, err
		}
		res := &result{info: []string{styleMuted.Render(T("Для DNS-01: wildcard-сертификаты и хосты, где порт 80 закрыт снаружи. Ключи типов: t.", "For DNS-01: wildcard certificates and hosts whose port 80 is closed from outside. The keys of each type: t."))}}
		for _, p := range list {
			res.rows = append(res.rows, row{cells: []string{p.Name, p.Type, p.CreatedAt.Std().Local().Format("2006-01-02")}, vals: map[string]string{"name": p.Name}})
		}
		return res, nil
	}
	s.acts = []*act{
		{path: "dns-provider add", key: "a"},
		{path: "dns-provider types", key: "t", quick: true},
		{path: "dns-provider rm", key: "d", args: []string{"name"}},
		{path: "dns-provider list", quick: true},
	}
	s.empty = T("провайдеров нет — a: добавить", "no providers — a: add one")
	return s
}

func openFirewall(m *model, a *area) screen {
	h := &hubScreen{screenBase: screenBase{title: a.title}}
	h.fetch = func(ctx context.Context, cl *client.Client) (*result, error) {
		st, err := cl.Firewall(ctx)
		if err != nil {
			return nil, err
		}
		ports := make([]string, 0, len(st.SSHPorts))
		for _, p := range st.SSHPorts {
			ports = append(ports, strconv.Itoa(p))
		}
		var info []string
		if st.Enabled {
			state := styleKey.Render(T("включён", "enabled"))
			missing := st.Table == apitypes.FirewallTableMissing || st.Table == "" && !st.Active
			if missing {
				state += styleErr.Render(T(" (таблица не загружена!)", " (table not loaded!)"))
			}
			info = append(info, fmt.Sprintf(T("nftables: %s · policy drop · всегда открыты: ssh %s, 80, 443, панель %d · правил: %d", "nftables: %s · policy drop · always open: ssh %s, 80, 443, panel %d · rules: %d"), state, strings.Join(ports, ","), st.PanelPort, len(st.Rules)))
			if also := servicePorts(st.ServicePorts); also != "" {
				info = append(info, T("Открыты и для служб: ", "Also open for services: ")+also)
			}
			switch {
			case missing:
				info = append(info, styleErr.Render(T("Таблицы панели в nft нет: сервер сейчас не фильтруется. «Применить» вернёт её.", "The panel's table is not in nft: the host is not filtered now. Apply puts it back.")))
			case st.Table == apitypes.FirewallTableChanged:
				info = append(info, styleWarn.Render(T("Правила таблицы изменены вручную (nft); «Применить» вернёт правила панели.", "The table's rules were changed by hand (nft); Apply brings the panel's back.")))
			case st.Table == apitypes.FirewallTableOutdated:
				info = append(info, styleWarn.Render(T("Загружена таблица с прежними правилами или портами; «Применить» обновит её.", "The table that is loaded has earlier rules or ports; Apply updates it.")))
			case st.Table == apitypes.FirewallTableUnknown:
				info = append(info, styleWarn.Render(T("nft не ответил: цела ли таблица, сказать нельзя.", "nft did not answer: whether the table is as it should be cannot be told.")))
			}
		} else {
			// The panel's table is not loaded: no policy or ports of its to show.
			info = append(info, fmt.Sprintf(T("nftables (таблица панели): %s · правил: %d", "nftables (the panel's table): %s · rules: %d"), styleWarn.Render(T("выключен", "disabled")), len(st.Rules)))
			if st.Firewalld == nil {
				info = append(info, styleWarn.Render(T("firewalld не запущен: панель не знает ничего, что фильтровало бы этот сервер.", "firewalld does not run: the panel knows of nothing that filters this host.")))
			}
		}
		if st.SSHPortsError != "" {
			note := T("без него таблица не загрузится", "the table is not loaded without it")
			if len(st.SSHPorts) > 0 {
				note = T("открыт последний известный", "the last known one stays open")
			}
			info = append(info, styleWarn.Render(fmt.Sprintf(T("порт SSH сейчас узнать нельзя (%s): %s", "the port of SSH cannot be told now (%s): %s"), st.SSHPortsError, note)))
		}
		if fd := st.Firewalld; fd != nil {
			zone := fd.Zone
			if zone == "" {
				zone = "?"
			}
			what := fmt.Sprintf(T("зона %s: службы %s; порты %s", "zone %s: services %s; ports %s"), zone, joinOrDash(fd.Services), joinOrDash(fd.Ports))
			if st.Enabled {
				info = append(info, styleWarn.Render(T("firewalld тоже запущен (", "firewalld runs too (")+what+T("): «Применить» снова остановит его", "): Apply stops it again")))
			} else {
				info = append(info, T("Фильтрует firewalld (", "Filtering is done by firewalld (")+what+T("); «включить» заменит его таблицей панели", "); enable replaces it with the panel's table"))
			}
		}
		for _, sk := range st.Skipped {
			info = append(info, styleErr.Render(fmt.Sprintf(T("правило #%d не попадает в таблицу: %s — удалите и добавьте заново", "rule #%d is left out of the table: %s — delete it and add it again"), sk.ID, sk.Problem)))
		}
		for _, l := range exceptedNotes(st) {
			info = append(info, styleWarn.Render(l))
		}
		for _, r := range st.Restricted {
			only := T("никого", "no one")
			if len(r.Sources) > 0 {
				only = strings.Join(r.Sources, ", ")
			}
			line := T("порт %d закрыт для всех, кроме: %s", "port %d is closed to everyone except: %s")
			switch r.Family {
			case "ipv4":
				line = T("порт %d закрыт для всех адресов IPv4, кроме: %s", "port %d is closed to every IPv4 address except: %s")
			case "ipv6":
				line = T("порт %d закрыт для всех адресов IPv6, кроме: %s", "port %d is closed to every IPv6 address except: %s")
			}
			info = append(info, styleWarn.Render(fmt.Sprintf(line, r.Port, only)))
		}
		if f := st.Fail2ban; f != nil {
			if f.Installed {
				banned := 0
				for _, j := range f.Jails {
					banned += j.Banned
				}
				info = append(info, fmt.Sprintf(T("fail2ban: работает %s · jail: %d · забанено сейчас: %d", "fail2ban: running %s · jails: %d · banned now: %d"), yesNo(f.Running), len(f.Jails), banned))
			} else {
				info = append(info, styleMuted.Render(T("fail2ban не установлен: Расширения → fail2ban", "fail2ban is not installed: Extensions → fail2ban")))
			}
			if len(f.Trusted) > 0 {
				info = append(info, T("Доверенные (fail2ban их не банит): ", "Trusted (fail2ban does not ban them): ")+strings.Join(f.Trusted, ", "))
			}
		} else {
			info = append(info, styleMuted.Render(T("fail2ban не установлен: Расширения → fail2ban", "fail2ban is not installed: Extensions → fail2ban")))
		}
		return &result{info: info, vals: map[string]string{"enabled": tf(st.Enabled)}}, nil
	}
	on := func(v map[string]string) bool { return v["enabled"] == "true" }
	h.entries = []entry{
		{act: &act{path: "firewall enable", quick: true}, key: "e", when: func(v map[string]string) bool { return !on(v) }},
		{act: &act{path: "firewall apply"}, key: "p", when: on},
		{act: &act{path: "firewall disable", note: func(map[string]string) string {
			return T("Таблица nftables будет удалена. firewalld, который остановила панель, запустится снова; если его не было, сервер останется без фильтрации.", "The nftables table is removed. A firewalld the panel had stopped starts again; without one the server is left unfiltered.")
		}}, key: "x", when: on},
		{label: T("Правила", "Rules"), key: "l", open: firewallRulesScreen},
		{label: T("Забаненные адреса (fail2ban)", "Banned addresses (fail2ban)"), key: "b", open: bansScreen},
		{label: T("Доверенные адреса", "Trusted addresses"), key: "t", open: trustedScreen},
		{act: &act{path: "firewall status", quick: true}},
		allEntry(a),
	}
	return h
}

// servicePorts groups the firewall's service ports by service: "mail
// 25,110 · webmail 2096 · http3 udp/443".
func servicePorts(ports []apitypes.ServicePort) string {
	var order []string
	by := map[string][]string{}
	for _, p := range ports {
		v := strconv.Itoa(p.Port)
		if p.Proto == "udp" {
			v = "udp/" + v
		}
		if _, ok := by[p.Service]; !ok {
			order = append(order, p.Service)
		}
		by[p.Service] = append(by[p.Service], v)
	}
	parts := make([]string, 0, len(order))
	for _, svc := range order {
		parts = append(parts, svc+" "+strings.Join(by[svc], ","))
	}
	return strings.Join(parts, " · ")
}

// exceptedNotes words the denies with a source that allows with a source,
// checked before them, let a part of through.
func exceptedNotes(st *apitypes.FirewallStatus) []string {
	byID := map[int64]*store.FirewallRule{}
	for _, r := range st.Rules {
		byID[r.ID] = r
	}
	brief := func(r *store.FirewallRule) string {
		where := T("все порты", "every port")
		if r.Port != "" {
			where = r.Proto + " " + r.Port
		}
		return strings.TrimSpace(r.Source + " " + where)
	}
	var out []string
	for _, e := range st.Excepted {
		d, ok := byID[e.ID]
		if !ok {
			continue
		}
		allows := make([]string, 0, len(e.Allows))
		for _, id := range e.Allows {
			if a, ok := byID[id]; ok {
				allows = append(allows, fmt.Sprintf("#%d (%s)", id, brief(a)))
			}
		}
		out = append(out, fmt.Sprintf(T("deny #%d (%s) действует не на всё: allow %s проверяется раньше и пропускает своё", "deny #%d (%s) does not hold for all of it: allow %s is checked before it and lets its part in"), d.ID, brief(d), strings.Join(allows, ", ")))
	}
	return out
}

func joinOrDash(list []string) string {
	if len(list) == 0 {
		return "—"
	}
	return strings.Join(list, " ")
}

func firewallRulesScreen(m *model) screen {
	s := &listScreen{screenBase: screenBase{title: T("Правила", "Rules")},
		cols: []column{{title: "ID", right: true}, {title: T("Тип", "Kind")}, {title: "Proto"}, {title: T("Порт", "Port")}, {title: T("Источник", "Source")}, {title: T("Комментарий", "Comment")}}}
	s.fetch = func(ctx context.Context, cl *client.Client, _ map[string]string) (*result, error) {
		st, err := cl.Firewall(ctx)
		if err != nil {
			return nil, err
		}
		res := &result{info: []string{styleMuted.Render(T("В порядке проверки: allow с источником, затем все deny, затем открытые порты и allow без источника.", "In the order of checks: allow rules with a source, then every deny, then the open ports and allow rules without a source."))}}
		skipped := map[int64]string{}
		for _, sk := range st.Skipped {
			skipped[sk.ID] = sk.Problem
		}
		excepted := map[int64]string{}
		for _, e := range st.Excepted {
			refs := make([]string, 0, len(e.Allows))
			for _, id := range e.Allows {
				refs = append(refs, "#"+strconv.FormatInt(id, 10))
			}
			excepted[e.ID] = strings.Join(refs, ", ")
		}
		for _, r := range st.Rules {
			tn := toneOK
			if r.Kind == "deny" {
				tn = toneErr
			}
			comment := r.Comment
			if p, ok := skipped[r.ID]; ok {
				tn, comment = toneMuted, T("не в таблице: ", "not in the table: ")+p
			} else if ids, ok := excepted[r.ID]; ok {
				note := fmt.Sprintf(T("часть пропускает allow %s", "partly let through by allow %s"), ids)
				if comment != "" {
					note += " · " + comment
				}
				comment = note
			}
			res.rows = append(res.rows, row{cells: []string{strconv.FormatInt(r.ID, 10), r.Kind, r.Proto, r.Port, r.Source, comment}, tones: []tone{toneMuted, tn},
				vals: map[string]string{"id": strconv.FormatInt(r.ID, 10)}})
		}
		return res, nil
	}
	s.acts = []*act{
		{path: "firewall allow", key: "a"},
		{path: "firewall deny", key: "x"},
		{path: "firewall rm", key: "d", args: []string{"id"}},
	}
	s.empty = T("правил нет", "no rules")
	return s
}

func bansScreen(m *model) screen {
	s := &listScreen{screenBase: screenBase{title: T("Забаненные адреса", "Banned addresses")},
		cols: []column{{title: "IP"}, {title: "Jail"}}}
	s.fetch = func(ctx context.Context, cl *client.Client, _ map[string]string) (*result, error) {
		st, err := cl.Firewall(ctx)
		if err != nil {
			return nil, err
		}
		res := &result{}
		if st.Fail2ban == nil || !st.Fail2ban.Installed {
			res.info = []string{styleMuted.Render(T("fail2ban не установлен: Расширения → fail2ban", "fail2ban is not installed: Extensions → fail2ban"))}
			return res, nil
		}
		for _, j := range st.Fail2ban.Jails {
			res.info = append(res.info, fmt.Sprintf(T("jail %s: забанено сейчас %d, всего %d", "jail %s: banned now %d, total %d"), j.Name, j.Banned, j.Total))
			for _, ip := range j.IPs {
				res.rows = append(res.rows, row{cells: []string{ip, j.Name}, vals: map[string]string{"ip": ip}})
			}
		}
		return res, nil
	}
	s.acts = []*act{
		{path: "firewall ban", key: "a"},
		// Nothing to fill in: the confirmation shows what it does.
		{path: "firewall unban", key: "u", args: []string{"ip"}, quick: true},
	}
	s.empty = T("никто не забанен", "nobody is banned")
	return s
}

func trustedScreen(m *model) screen {
	s := &listScreen{screenBase: screenBase{title: T("Доверенные адреса", "Trusted addresses")}, cols: []column{{title: T("Адрес или сеть", "Address or network")}}}
	s.fetch = func(ctx context.Context, cl *client.Client, _ map[string]string) (*result, error) {
		st, err := cl.Firewall(ctx)
		if err != nil {
			return nil, err
		}
		res := &result{info: []string{styleMuted.Render(T("fail2ban не банит эти адреса (ignoreip), кроме них — loopback.", "fail2ban never bans these addresses (ignoreip), besides loopback."))}}
		if st.Fail2ban != nil {
			for _, ip := range st.Fail2ban.Trusted {
				res.rows = append(res.rows, row{cells: []string{ip}, vals: map[string]string{"ip": ip}})
			}
		}
		return res, nil
	}
	s.acts = []*act{
		{path: "firewall trust", key: "a"},
		{path: "firewall untrust", key: "d", args: []string{"ip"}},
	}
	s.empty = T("доверенных адресов нет", "no trusted addresses")
	return s
}

func openBackups(m *model, a *area) screen {
	h := &hubScreen{screenBase: screenBase{title: a.title}}
	h.entries = []entry{
		{label: T("Репозитории", "Repositories"), key: "t", open: backupTargetsScreen},
		{label: T("Выполненные бэкапы", "Backups that ran"), key: "l", open: func(m *model) screen { return backupRunsScreen(m, "") }},
		{act: &act{path: "backup run"}, key: "b"},
		{act: &act{path: "backup restore"}},
		{act: &act{path: "backup snapshots"}},
		{act: &act{path: "backup target add"}, key: "a"},
		allEntry(a),
	}
	return h
}

func backupTargetsScreen(m *model) screen {
	s := &listScreen{screenBase: screenBase{title: T("Репозитории", "Repositories")},
		cols: []column{{title: "ID", right: true}, {title: T("Цель", "Target")}, {title: T("Тип", "Type")}, {title: T("Репозиторий", "Repository")}, {title: "D/W/M"}, {title: T("Расписание", "Schedule")}, {title: T("Последний запуск", "Last run")}}}
	s.fetch = func(ctx context.Context, cl *client.Client, _ map[string]string) (*result, error) {
		list, err := cl.BackupTargets(ctx)
		if err != nil {
			return nil, err
		}
		res := &result{info: []string{styleMuted.Render(T("enter — снимки репозитория · b — бэкап сейчас · l — выполненные", "enter — the repository's snapshots · b — back up now · l — the runs"))}}
		for _, t := range list {
			last := "—"
			if t.LastRunAt != nil {
				last = when(*t.LastRunAt) + " " + t.LastStatus
			}
			res.rows = append(res.rows, row{cells: []string{strconv.FormatInt(t.ID, 10), t.Name, t.Type, t.Repository, fmt.Sprintf("%d/%d/%d", t.KeepDaily, t.KeepWeekly, t.KeepMonthly), dash(t.Schedule), last},
				tones: []tone{toneMuted, toneNone, toneMuted, toneNone, toneMuted, toneNone, stateTone(t.LastStatus)}, vals: map[string]string{"name": t.Name}})
		}
		return res, nil
	}
	tg := map[string]string{"target": "name"}
	s.acts = []*act{
		{path: "backup target add", key: "a"},
		{path: "backup run", key: "b", flags: tg},
		{path: "backup list", key: "l", flags: tg, quick: true},
		{path: "backup snapshots", flags: tg, quick: true},
		{path: "backup target rm", key: "d", args: []string{"name"}, note: func(map[string]string) string {
			return T("Панель забудет репозиторий; снимки в нём останутся.", "The panel forgets the repository; its snapshots stay in it.")
		}},
		{path: "backup target list", quick: true},
	}
	s.open = func(m *model, r row) screen { return snapshotsScreen(m, r.vals["name"]) }
	s.empty = T("репозиториев нет — a: добавить", "no repositories — a: add one")
	return s
}

func snapshotsScreen(m *model, target string) screen {
	s := &listScreen{screenBase: screenBase{title: T("Снимки ", "Snapshots of ") + target}, ctx: map[string]string{"target": target},
		cols: []column{{title: "ID"}, {title: T("Время", "Time")}, {title: T("Теги", "Tags")}, {title: T("Пути", "Paths")}}}
	s.fetch = func(ctx context.Context, cl *client.Client, _ map[string]string) (*result, error) {
		list, err := cl.BackupSnapshots(ctx, target)
		if err != nil {
			return nil, err
		}
		res := &result{}
		for i := len(list) - 1; i >= 0; i-- {
			sn := list[i]
			tm := sn.Time
			if len(tm) > 19 {
				tm = tm[:19]
			}
			res.rows = append(res.rows, row{cells: []string{sn.ShortID, strings.Replace(tm, "T", " ", 1), strings.Join(sn.Tags, ","), strings.Join(sn.Paths, " ")}, vals: map[string]string{"snapshot": sn.ShortID}})
		}
		return res, nil
	}
	s.acts = []*act{
		{path: "backup restore", key: "R", args: []string{"snapshot"}, flags: map[string]string{"target": "target"}},
		{path: "backup run", key: "b", flags: map[string]string{"target": "target"}},
	}
	s.empty = T("снимков нет", "no snapshots")
	return s
}

func backupRunsScreen(m *model, target string) screen {
	s := &listScreen{screenBase: screenBase{title: T("Выполненные бэкапы", "Backups that ran")},
		cols: []column{{title: "ID", right: true}, {title: T("Цель", "Target")}, {title: "Scope"}, {title: T("Статус", "Status")}, {title: T("Снимок", "Snapshot")}, {title: T("Размер", "Size"), right: true}, {title: T("Файлов", "Files"), right: true}, {title: T("Начат", "Started")}, {title: T("Ошибка", "Error")}}}
	s.fetch = func(ctx context.Context, cl *client.Client, _ map[string]string) (*result, error) {
		targets, err := cl.BackupTargets(ctx)
		if err != nil {
			return nil, err
		}
		names := map[int64]string{}
		for _, t := range targets {
			names[t.ID] = t.Name
		}
		list, err := cl.Backups(ctx, target, 50)
		if err != nil {
			return nil, err
		}
		res := &result{}
		for _, b := range list {
			snap := b.SnapshotID
			if len(snap) > 8 {
				snap = snap[:8]
			}
			tname := names[b.TargetID]
			if tname == "" {
				tname = strconv.FormatInt(b.TargetID, 10)
			}
			res.rows = append(res.rows, row{cells: []string{strconv.FormatInt(b.ID, 10), tname, b.Scope, b.Status, snap, humanBytes(uint64(b.SizeBytes)), strconv.FormatInt(b.Files, 10), when(b.StartedAt.Std()), firstLine(b.Error, "")},
				tones: []tone{toneMuted, toneNone, toneNone, stateTone(b.Status), toneMuted, toneNone, toneNone, toneMuted, toneErr},
				vals:  map[string]string{"snapshot": snap, "target": names[b.TargetID]}})
		}
		return res, nil
	}
	s.acts = []*act{
		{path: "backup restore", key: "R", args: []string{"snapshot"}, flags: map[string]string{"target": "target"}, when: func(v map[string]string) bool { return v["snapshot"] != "" }},
		{path: "backup list", quick: true},
	}
	s.empty = T("бэкапов ещё не было", "no backups yet")
	return s
}

func openMigrate(m *model, a *area) screen {
	h := &hubScreen{screenBase: screenBase{title: a.title}}
	h.info = []string{
		T("Передать: выдать другой панели одноразовый токен на чтение аккаунта (он читает и секреты аккаунта).", "Hand over: issue a one-off token for another panel to read an account (it reads the account's secrets too)."),
		T("Принять: разобрать источник (MonoPanel, FASTPANEL или BitrixVM) — план ничего не меняет — и перенести аккаунт сюда.", "Take: read the source (MonoPanel, FASTPANEL or BitrixVM) — the plan changes nothing — and move the account here."),
	}
	grant := &act{path: "migrate grant", args: []string{"scope"}}
	h.entries = []entry{
		{label: T("Передать аккаунт: выбрать из списка", "Hand over an account: pick from the list"), key: "g", open: func(m *model) screen {
			return usersPicker(m, T("Передать аккаунт", "Hand over an account"), func(m *model, login string) tea.Cmd {
				return m.trigger(grant, map[string]string{"scope": "user:" + login})
			})
		}},
		{act: &act{path: "migrate grant", args: []string{"=user:"}}},
		{act: &act{path: "migrate plan", next: "migrate run"}, key: "p"},
		{act: &act{path: "migrate run"}, key: "m"},
		allEntry(a),
	}
	return h
}
