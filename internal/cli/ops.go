package cli

import (
	"context"
	"fmt"
	"monopanel/internal/termsafe"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/client"
	"monopanel/internal/config"
	"monopanel/internal/store"
)

func cronCmd() *cobra.Command {
	c := &cobra.Command{Use: "cron", Short: T("задания cron пользователей", "users' cron jobs")}
	var login string
	c.PersistentFlags().StringVar(&login, "user", "", T("логин аккаунта (по умолчанию свой, чужой — только для администратора; root на сервере указывает всегда; list без него у администратора — все аккаунты)", "account login (your own by default, another one for an administrator only; root on the server always gives it; without it list shows every account to an administrator)"))
	whose := func() (string, error) {
		if login != "" {
			return login, nil
		}
		cl, err := newClient()
		if err != nil {
			return "", err
		}
		me, err := cl.Me(cmd0.Context())
		if err != nil {
			return "", err
		}
		if me.UserID == 0 {
			return "", &exitError{code: 2, msg: T("укажите --user <login>", "specify --user <login>")}
		}
		return me.Login, nil
	}
	list := &cobra.Command{Use: "list", Short: T("список заданий (администратор без --user видит задания всех аккаунтов)", "list cron jobs (an administrator without --user sees every account's)"), RunE: func(cmd *cobra.Command, _ []string) error {
		cmd0 = cmd
		cl, err := newClient()
		if err != nil {
			return err
		}
		u, all := login, false
		if u == "" {
			me, err := cl.Me(cmd.Context())
			if err != nil {
				return err
			}
			// Every administrator, not only root, gets the whole server here,
			// as GET /cron allows; --user narrows it to one account.
			u, all = me.Login, me.Role == store.RoleAdmin
		}
		var jobs []*store.CronJob
		if all {
			jobs, err = cl.AllCronJobs(cmd.Context())
		} else {
			jobs, err = cl.CronJobs(cmd.Context(), u)
		}
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(jobs)
		}
		rows := make([][]string, 0, len(jobs))
		for _, j := range jobs {
			state := "on"
			if !j.Enabled {
				state = "off"
			}
			row := []string{strconv.FormatInt(j.ID, 10), state, j.Schedule, j.Command, j.Comment}
			if all {
				row = append([]string{j.Login}, row...)
			}
			rows = append(rows, row)
		}
		head := []string{"ID", "STATE", "SCHEDULE", "COMMAND", "COMMENT"}
		if all {
			head = append([]string{"USER"}, head...)
		}
		table(head, rows)
		return nil
	}}
	var req apitypes.CronRequest
	var disabled bool
	add := &cobra.Command{Use: "add", Short: T("добавить задание", "add a cron job"), RunE: func(cmd *cobra.Command, _ []string) error {
		cmd0 = cmd
		cl, err := newClient()
		if err != nil {
			return err
		}
		u, err := whose()
		if err != nil {
			return err
		}
		if disabled {
			f := false
			req.Enabled = &f
		}
		j, err := cl.CronAdd(cmd.Context(), u, req)
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(j)
		}
		fmt.Printf(T("задание #%d добавлено в crontab %s\n", "cron job #%d added to %s's crontab\n"), j.ID, j.Login)
		return nil
	}}
	add.Flags().StringVar(&req.Schedule, "schedule", "", T("расписание, например \"*/5 * * * *\" или @daily", "schedule, e.g. \"*/5 * * * *\" or @daily"))
	add.Flags().StringVar(&req.Command, "command", "", T("команда (PATH начинается с ~/data/bin, где php — ветка PHP сайтов аккаунта, самая новая из них); вместе с комментарием — до 998 байт", "command (PATH starts with ~/data/bin, where php is the PHP branch of the account's sites, the newest of them); at most 998 bytes together with the comment"))
	add.Flags().StringVar(&req.Comment, "comment", "", T("комментарий", "comment"))
	add.Flags().BoolVar(&disabled, "disabled", false, T("создать выключенным", "create it disabled"))
	add.MarkFlagRequired("schedule")
	add.MarkFlagRequired("command")
	for _, action := range []string{"enable", "disable", "rm"} {
		action := action
		c.AddCommand(&cobra.Command{Use: action + " <id>", Short: map[string]string{"enable": T("включить задание", "enable a cron job"), "disable": T("выключить задание", "disable a cron job"), "rm": T("удалить задание", "delete a cron job")}[action], Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
			cmd0 = cmd
			cl, err := newClient()
			if err != nil {
				return err
			}
			u, err := whose()
			if err != nil {
				return err
			}
			id, err := strconv.ParseInt(args[0], 10, 64)
			if err != nil {
				return &exitError{code: 2, msg: T("id должен быть числом", "id must be a number")}
			}
			if action == "rm" {
				return cl.CronDelete(cmd.Context(), u, id)
			}
			on := action == "enable"
			_, err = cl.CronUpdate(cmd.Context(), u, id, apitypes.CronUpdateRequest{Enabled: &on})
			return err
		}})
	}
	var upd apitypes.CronUpdateRequest
	var comment string
	var enableJob, disableJob bool
	set := &cobra.Command{Use: "set <id>", Short: T("изменить расписание, команду, комментарий или состояние задания", "change a cron job's schedule, command, comment or state"), Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		cmd0 = cmd
		cl, err := newClient()
		if err != nil {
			return err
		}
		u, err := whose()
		if err != nil {
			return err
		}
		id, err := strconv.ParseInt(args[0], 10, 64)
		if err != nil {
			return &exitError{code: 2, msg: T("id должен быть числом", "id must be a number")}
		}
		if cmd.Flags().Changed("comment") {
			upd.Comment = &comment
		}
		if enableJob && disableJob {
			return &exitError{code: 2, msg: T("--enable и --disable вместе не задаются", "--enable and --disable cannot be used together")}
		}
		if enableJob || disableJob {
			upd.Enabled = &enableJob
		}
		if upd.Schedule == "" && upd.Command == "" && upd.Comment == nil && upd.Enabled == nil {
			return &exitError{code: 2, msg: T("нечего менять: укажите --schedule, --command, --comment, --enable или --disable", "nothing to change: pass --schedule, --command, --comment, --enable or --disable")}
		}
		j, err := cl.CronUpdate(cmd.Context(), u, id, upd)
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(j)
		}
		fmt.Printf(T("задание #%d изменено: %s %s\n", "cron job #%d changed: %s %s\n"), j.ID, j.Schedule, j.Command)
		return nil
	}}
	set.Flags().StringVar(&upd.Schedule, "schedule", "", T("новое расписание", "new schedule"))
	set.Flags().StringVar(&upd.Command, "command", "", T("новая команда", "new command"))
	set.Flags().StringVar(&comment, "comment", "", T("новый комментарий (пустой — убрать)", "new comment (empty clears it)"))
	set.Flags().BoolVar(&enableJob, "enable", false, T("включить задание", "enable the job"))
	set.Flags().BoolVar(&disableJob, "disable", false, T("выключить задание", "disable the job"))
	c.AddCommand(list, add, set)
	return c
}

var cmd0 *cobra.Command

// servicePortsLine groups the service ports of the firewall status by
// service, in the order the API lists them: "mail 25,110 · webmail 2096 ·
// http3 udp/443".
func servicePortsLine(ports []apitypes.ServicePort) string {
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

// ruleBrief names what a rule matches: "198.51.100.0/24 tcp 54322", "203.0.113.7
// every port".
func ruleBrief(r *store.FirewallRule) string {
	parts := []string{}
	if r.Source != "" {
		parts = append(parts, r.Source)
	}
	if r.Port != "" {
		parts = append(parts, r.Proto+" "+r.Port)
	} else {
		parts = append(parts, T("все порты", "every port"))
	}
	return strings.Join(parts, " ")
}

// exceptedLines words the status's denies with a source that allows with a
// source, checked before them, let a part of through. only, when not 0,
// keeps the lines that name that rule (the deny or one of its allows).
func exceptedLines(st *apitypes.FirewallStatus, only int64) []string {
	byID := map[int64]*store.FirewallRule{}
	for _, r := range st.Rules {
		byID[r.ID] = r
	}
	var out []string
	for _, e := range st.Excepted {
		d, ok := byID[e.ID]
		if !ok || (only != 0 && e.ID != only && !slices.Contains(e.Allows, only)) {
			continue
		}
		allows := make([]string, 0, len(e.Allows))
		for _, id := range e.Allows {
			if a, ok := byID[id]; ok {
				allows = append(allows, fmt.Sprintf("#%d (%s)", id, ruleBrief(a)))
			}
		}
		out = append(out, fmt.Sprintf(T("  deny #%d (%s) действует не на всё: allow %s проверяется раньше и пропускает своё", "  deny #%d (%s) does not hold for all of it: allow %s is checked before it and lets its part in"), d.ID, ruleBrief(d), strings.Join(allows, ", ")))
	}
	return out
}

// listOrDash joins a list with spaces, "—" for an empty one.
func listOrDash(list []string) string {
	if len(list) == 0 {
		return "—"
	}
	return strings.Join(list, " ")
}

// normalizeAddr writes an IP or CIDR the way the API stores it.
func normalizeAddr(v string) (string, bool) {
	v = strings.TrimSpace(v)
	if ip := net.ParseIP(v); ip != nil {
		return ip.String(), true
	}
	if _, n, err := net.ParseCIDR(v); err == nil {
		return n.String(), true
	}
	return "", false
}

// tableMissing: the firewall is on, and the panel's table is not in nft. An
// API older than this mp says only whether it is there.
func tableMissing(st *apitypes.FirewallStatus) bool {
	return st.Table == apitypes.FirewallTableMissing || st.Table == "" && !st.Active
}

// tableNote is what is amiss with the table of an enabled firewall, and the
// command that puts it right; "" for one that is as it should be.
func tableNote(st *apitypes.FirewallStatus) string {
	switch {
	case tableMissing(st):
		return T("таблицы панели в nft нет: сервер сейчас не фильтруется; вернуть её — mp firewall apply", "the panel's table is not in nft: the host is not filtered now; mp firewall apply puts it back")
	case st.Table == apitypes.FirewallTableChanged:
		return T("правила таблицы изменены вручную (nft); вернуть правила панели — mp firewall apply", "the table's rules were changed by hand (nft); mp firewall apply brings the panel's back")
	case st.Table == apitypes.FirewallTableOutdated:
		return T("загружена таблица с прежними правилами или портами; обновить — mp firewall apply", "the table that is loaded has earlier rules or ports; mp firewall apply updates it")
	case st.Table == apitypes.FirewallTableUnknown:
		return T("nft не ответил: цела ли таблица, сказать нельзя", "nft did not answer: whether the table is as it should be cannot be told")
	}
	return ""
}

func firewallCmd() *cobra.Command {
	c := &cobra.Command{Use: "firewall", Short: T("nftables-firewall и fail2ban", "nftables firewall and fail2ban")}
	printStatus := func(st *apitypes.FirewallStatus) error {
		if g.json {
			return printJSON(st)
		}
		ports := make([]string, 0, len(st.SSHPorts))
		for _, p := range st.SSHPorts {
			ports = append(ports, strconv.Itoa(p))
		}
		if st.Enabled {
			state := T("включён", "enabled")
			if tableMissing(st) {
				state += T(" (таблица не загружена!)", " (table not loaded!)")
			}
			fmt.Printf(T("firewall: %s · policy drop · всегда открыты: ssh %s, 80, 443, панель %d\n", "firewall: %s · policy drop · always open: ssh %s, 80, 443, panel %d\n"), state, strings.Join(ports, ","), st.PanelPort)
			if also := servicePortsLine(st.ServicePorts); also != "" {
				fmt.Printf(T("  открыты и для служб: %s\n", "  also open for services: %s\n"), also)
			}
			if note := tableNote(st); note != "" {
				fmt.Println("  " + note)
			}
		} else {
			// Nothing of the panel's table is loaded: its policy and ports
			// would describe a table that is not there.
			fmt.Println(T("firewall (таблица nftables панели): выключен", "firewall (the panel's nftables table): disabled"))
			if st.Firewalld == nil {
				fmt.Println(T("  firewalld не запущен: панель не знает ничего, что фильтровало бы этот сервер (mp firewall enable)", "  firewalld does not run: the panel knows of nothing that filters this host (mp firewall enable)"))
			}
		}
		if st.SSHPortsError != "" {
			if len(st.SSHPorts) > 0 {
				fmt.Printf(T("  порт SSH сейчас узнать нельзя (%s): открыт последний известный\n", "  the port of SSH cannot be told now (%s): the last known one stays open\n"), st.SSHPortsError)
			} else {
				fmt.Printf(T("  порт SSH узнать нельзя (%s): без него таблица не загрузится\n", "  the port of SSH cannot be told (%s): the table is not loaded without it\n"), st.SSHPortsError)
			}
		}
		if fd := st.Firewalld; fd != nil {
			zone := fd.Zone
			if zone == "" {
				zone = "?"
			}
			what := fmt.Sprintf(T("зона %s: службы %s; порты %s", "zone %s: services %s; ports %s"), zone, listOrDash(fd.Services), listOrDash(fd.Ports))
			if st.Enabled {
				fmt.Printf(T("  firewalld тоже запущен (%s): два набора правил фильтруют сервер; mp firewall apply снова остановит его\n", "  firewalld runs too (%s): two rule sets filter the host; mp firewall apply stops it again\n"), what)
			} else {
				fmt.Printf(T("  фильтрует firewalld (%s); mp firewall enable заменит его таблицей панели\n", "  filtering is done by firewalld (%s); mp firewall enable replaces it with the panel's table\n"), what)
			}
		}
		for _, sk := range st.Skipped {
			fmt.Printf(T("  правило #%d не попадает в таблицу: %s (mp firewall rm %d и добавьте заново)\n", "  rule #%d is left out of the table: %s (mp firewall rm %d and add it again)\n"), sk.ID, sk.Problem, sk.ID)
		}
		for _, l := range exceptedLines(st, 0) {
			fmt.Println(l)
		}
		for _, r := range st.Restricted {
			only := T("никого — deny без allow с источником", "no one — a deny with no per-source allow")
			if len(r.Sources) > 0 {
				only = strings.Join(r.Sources, ", ")
			}
			switch r.Family {
			case "ipv4":
				fmt.Printf(T("  порт %d закрыт для всех адресов IPv4, кроме: %s\n", "  port %d is closed to every IPv4 address except: %s\n"), r.Port, only)
			case "ipv6":
				fmt.Printf(T("  порт %d закрыт для всех адресов IPv6, кроме: %s\n", "  port %d is closed to every IPv6 address except: %s\n"), r.Port, only)
			default:
				fmt.Printf(T("  порт %d закрыт для всех, кроме: %s\n", "  port %d is closed to everyone except: %s\n"), r.Port, only)
			}
		}
		rows := make([][]string, 0, len(st.Rules))
		for _, r := range st.Rules {
			rows = append(rows, []string{strconv.FormatInt(r.ID, 10), r.Kind, r.Proto, r.Port, r.Source, r.Comment})
		}
		if len(rows) > 0 {
			table([]string{"ID", "KIND", "PROTO", "PORT", "SOURCE", "COMMENT"}, rows)
		}
		if st.Fail2ban != nil {
			fmt.Printf(T("fail2ban: установлен, running=%v\n", "fail2ban: installed, running=%v\n"), st.Fail2ban.Running)
		} else {
			fmt.Println(T("fail2ban: не установлен (mp stack install fail2ban)", "fail2ban: not installed (mp stack install fail2ban)"))
		}
		// The list is kept while fail2ban is not installed, and applies once it is.
		if len(st.Trusted) > 0 {
			fmt.Printf(T("  доверенные адреса (fail2ban их не банит): %s\n", "  trusted addresses (fail2ban does not ban them): %s\n"), strings.Join(st.Trusted, ", "))
		}
		if st.Fail2ban != nil {
			for _, j := range st.Fail2ban.Jails {
				fmt.Printf("  jail %-16s banned now %d, total %d %s\n", j.Name, j.Banned, j.Total, strings.Join(j.IPs, " "))
			}
		}
		if st.Warning != "" {
			fmt.Println(T("внимание: ", "warning: ") + st.Warning)
		}
		return nil
	}
	status := &cobra.Command{Use: "status", Short: T("состояние", "current state"), RunE: func(cmd *cobra.Command, _ []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		st, err := cl.Firewall(cmd.Context())
		if err != nil {
			return err
		}
		return printStatus(st)
	}}
	for _, action := range []string{"enable", "disable", "apply"} {
		action := action
		c.AddCommand(&cobra.Command{Use: action, Short: map[string]string{"enable": T("включить (policy drop, SSH/80/443/панель открыты)", "enable (policy drop, SSH/80/443/panel open)"), "disable": T("выключить: удалить таблицу и запустить снова firewalld, если его остановила панель", "disable: remove the table, and start firewalld again if the panel had stopped it"), "apply": T("загрузить таблицу включённого firewall заново", "load the table of an enabled firewall again")}[action], RunE: func(cmd *cobra.Command, _ []string) error {
			cl, err := newClient()
			if err != nil {
				return err
			}
			st, err := cl.FirewallAction(cmd.Context(), action)
			if err != nil {
				return err
			}
			return printStatus(st)
		}})
	}
	// ruleAdded says the rule is in, and what the status says of it: allows
	// with a source are checked before every deny, so a deny with a source
	// that such an allow overlaps holds for a part of what it names only.
	ruleAdded := func(ctx context.Context, cl *client.Client, r *store.FirewallRule) error {
		fmt.Printf(T("правило #%d добавлено\n", "rule #%d added\n"), r.ID)
		if r.Source == "" {
			return nil
		}
		if st, err := cl.Firewall(ctx); err == nil {
			for _, l := range exceptedLines(st, r.ID) {
				fmt.Println(l)
			}
		}
		return nil
	}
	var rule apitypes.FirewallRuleRequest
	allow := &cobra.Command{Use: "allow", Short: T("открыть порт, адрес или порт для адреса (--port, --source или оба)", "open a port, an address or a port for an address (--port, --source or both)"), RunE: func(cmd *cobra.Command, _ []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		rule.Kind = "allow"
		r, err := cl.FirewallRuleAdd(cmd.Context(), rule)
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(r)
		}
		return ruleAdded(cmd.Context(), cl, r)
	}}
	allow.Flags().StringVar(&rule.Port, "port", "", T("порт или диапазон N-M (1-65535)", "port or range N-M (1-65535)"))
	allow.Flags().StringVar(&rule.Proto, "proto", "tcp", T("tcp, udp или any", "tcp, udp or any"))
	allow.Flags().StringVar(&rule.Source, "source", "", T("IP или CIDR", "IP or CIDR"))
	allow.Flags().StringVar(&rule.Comment, "comment", "", T("комментарий", "comment"))
	var deny apitypes.FirewallRuleRequest
	denyCmd := &cobra.Command{Use: "deny", Short: T("запретить источник (опционально порт)", "deny a source (optionally a port)"), Long: T(`Запретить источник, порт или порт для источника.

Порядок проверки в цепочке: сначала allow с источником, затем все deny, затем
всегда открытые порты и allow без источника. Поэтому deny на порт без
источника закрывает его для всех, кроме адресов из allow с источником —
так панель или SSH ограничиваются VPN:

  mp firewall allow --port 8443 --source 203.0.113.5
  mp firewall deny  --port 8443

Для SSH и порта панели deny для всех — без источника, от 0.0.0.0/0 или ::/0
либо несколькими сетями вместе — принимается только когда такой allow уже
есть. Отклоняется и deny, в который попадает адрес, с которого вы подключены
(и адрес вашей SSH-сессии), доверенный адрес (mp firewall trust) или адрес
самого сервера: сначала добавьте для него allow. Так нельзя запереть самого
себя.

deny с источником действует и на уже открытые соединения этого адреса; deny
порта для всех их не обрывает.`, `Deny a source, a port or a port for a source.

Order of checks in the chain: allow rules with a source first, then all deny
rules, then the always-open ports and allow rules without a source. A deny on
a port without a source therefore closes it to everyone except the sources
allowed explicitly — that is how the panel or SSH is limited to a VPN:

  mp firewall allow --port 8443 --source 203.0.113.5
  mp firewall deny  --port 8443

For SSH and the panel port a deny for everyone — without a source, from
0.0.0.0/0 or ::/0, or several networks together — is accepted only once an
allow with a source exists. A deny that takes in the address you are connected
from (or your SSH session's), a trusted address (mp firewall trust) or the
server's own is refused: add an allow for it first. You cannot lock yourself
out.

A deny with a source holds for the connections that address has open already;
a deny of a port for everyone does not cut them.`), RunE: func(cmd *cobra.Command, _ []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		deny.Kind = "deny"
		r, err := cl.FirewallRuleAdd(cmd.Context(), deny)
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(r)
		}
		return ruleAdded(cmd.Context(), cl, r)
	}}
	denyCmd.Flags().StringVar(&deny.Port, "port", "", T("порт или диапазон N-M (1-65535)", "port or range N-M (1-65535)"))
	denyCmd.Flags().StringVar(&deny.Proto, "proto", "any", T("tcp, udp или any", "tcp, udp or any"))
	denyCmd.Flags().StringVar(&deny.Source, "source", "", T("IP или CIDR", "IP or CIDR"))
	denyCmd.Flags().StringVar(&deny.Comment, "comment", "", T("комментарий", "comment"))
	rm := &cobra.Command{Use: "rm <id>", Short: T("удалить правило", "delete a rule"), Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		id, err := strconv.ParseInt(args[0], 10, 64)
		if err != nil {
			return &exitError{code: 2, msg: T("id должен быть числом", "id must be a number")}
		}
		return cl.FirewallRuleDelete(cmd.Context(), id)
	}}
	short := map[string]string{
		"ban":     "ban" + T(" адреса", " an address"),
		"unban":   "unban" + T(" адреса", " an address"),
		"trust":   T("доверенный адрес или сеть: fail2ban их не банит (ignoreip), чужие неверные пароли не закрывают с них вход в панель", "trust an address or a network: fail2ban never bans it (ignoreip), other people's wrong passwords do not close the panel's sign-in from it"),
		"untrust": T("убрать адрес из доверенных", "stop trusting an address"),
	}
	for _, action := range []string{"ban", "unban", "trust", "untrust"} {
		action := action
		c.AddCommand(&cobra.Command{Use: action + " <ip>", Short: short[action], Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
			cl, err := newClient()
			if err != nil {
				return err
			}
			st, err := cl.FirewallBan(cmd.Context(), action, args[0])
			if err != nil {
				return err
			}
			if err := printStatus(st); err != nil || g.json || action != "ban" {
				return err
			}
			// Trust is fail2ban's ignoreip: the ban blocks the address anyway.
			if ip, ok := normalizeAddr(args[0]); ok && slices.Contains(st.Trusted, ip) {
				fmt.Printf(T("заметка: %s в доверенных — fail2ban его не банит, но этот бан его блокирует\n", "note: %s is trusted — fail2ban leaves it alone, but this ban blocks it\n"), ip)
			}
			return nil
		}})
	}
	c.AddCommand(status, allow, denyCmd, rm)
	return c
}

func doctorCmd() *cobra.Command {
	return &cobra.Command{Use: "doctor", Short: T("диагностика: сервисы, конфиги, диск, сертификаты, DNS, дрейф", "diagnostics: services, configs, disk, certificates, DNS, drift"), RunE: func(cmd *cobra.Command, _ []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		d, err := cl.Doctor(cmd.Context())
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(d)
		}
		fails := 0
		socketLine := false
		for _, c := range d.Checks {
			mark := map[string]string{"ok": " ok ", "warn": "WARN", "fail": "FAIL"}[c.Status]
			if c.Status == "fail" {
				fails++
			}
			socketLine = socketLine || c.Name == apiSocketCheck
			// A detail is the server's text, an apt-get's or a validator's
			// output among it: one line each, and no escape sequence of
			// theirs reaches the terminal.
			fmt.Printf("[%s] %-32s %s\n", mark, termsafe.Line(c.Name), termsafe.Line(c.Detail))
		}
		// The API judges the socket itself since 0.9.0; mp judges it only
		// for an API that does not.
		if !socketLine {
			if w := apiSocketWarning(cmd.Context(), cl); w != "" {
				fmt.Printf("[WARN] %-32s %s\n", apiSocketCheck, w)
			}
		}
		fmt.Println(termsafe.Line(d.Summary))
		if fails > 0 {
			return &exitError{code: 3}
		}
		return nil
	}}
}

// apiSocketCheck names the doctor's line on the socket of the panel's port.
const apiSocketCheck = "api socket"

// apiSocketWarning is the doctor's word on the socket that keeps the panel's
// port bound while the API restarts, for an API whose doctor does not judge
// it itself (its own "api socket" line, which is judged on the API's host),
// by the API's rule: the API listens on the port itself while the socket
// could hold it — the socket failed or was stopped (the API unit stops it
// before a binary of 0.8.19 or older, as after a self-update that rolled
// back), or it listens elsewhere than web.listen —, enabled or not (the
// API's unit wants it and starts it with itself), so that the port is free
// for any local account during a restart. Nothing when all is well, when
// there is no socket or the administrator masked it (the API listens itself
// on purpose then), when the API does not say where it listens (older than
// 0.9.0), and for a port below ip_unprivileged_port_start, which the
// socket leaves to the API on purpose: no account can take it. config.yaml
// names the port where mp can read it (root on the server), else the
// default one stands.
func apiSocketWarning(ctx context.Context, cl *client.Client) string {
	st, err := cl.Status(ctx)
	if err != nil || st.Panel.ListenVia != apitypes.ListenViaItself {
		return ""
	}
	cfg, err := loadConfig()
	if err != nil {
		cfg = config.Default()
	}
	if _, p, err := net.SplitHostPort(cfg.Web.Listen); err == nil {
		if port, err := strconv.Atoi(p); err == nil && port < unprivilegedPortStart() {
			return ""
		}
	}
	unit := cfg.APISocketUnit()
	sock, err := cl.Service(ctx, unit)
	if err != nil || sock.LoadState == "not-found" || agent.APISocketMasked(*sock) {
		return ""
	}
	state := sock.UnitFileState
	if sock.LoadState != "" && sock.LoadState != "loaded" {
		state = sock.LoadState
	}
	return fmt.Sprintf(T("%s в состоянии %s, но monopanel-api слушает порт сам: сокет упал, был остановлен или слушает не там, где web.listen (monopanel-api.service запускает его вместе с собой — Wants=, — включён он или нет), и пока API перезапускается, порт может занять любой локальный аккаунт. Причина — в journalctl -u monopanel-api -u %s; mp setup возвращает сокет, а systemctl mask %s оставляет порт самому API намеренно",
		"%s is %s, but monopanel-api listens on the port itself: the socket failed, was stopped or listens elsewhere than web.listen (monopanel-api.service wants it, so it starts with the API, enabled or not), and while the API restarts any local account can take the port. See journalctl -u monopanel-api -u %s for why; mp setup brings the socket back, and systemctl mask %s has the API listen on the port itself on purpose"), unit, state, unit, unit)
}

func logsCmd() *cobra.Command {
	var lines int
	c := &cobra.Command{Use: "logs <unit>", Short: T("журнал юнита (без типа — .service): nginx, monopanel-apache@<логин>, php8.4-fpm, monopanel-php8.4-fpm@<логин>, mysql (на EL — mysqld, php84-php-fpm), monopanel-api, fail2ban …", "a unit's journal (no type means .service): nginx, monopanel-apache@<login>, php8.4-fpm, monopanel-php8.4-fpm@<login>, mysql (on EL mysqld, php84-php-fpm), monopanel-api, fail2ban …"), Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		t, err := cl.ServiceLogs(cmd.Context(), args[0], lines)
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(t)
		}
		for _, l := range t.Lines {
			// Log lines carry what visitors and programs wrote.
			fmt.Println(termsafe.Text(l))
		}
		return nil
	}}
	c.Flags().IntVarP(&lines, "lines", "n", 100, T("сколько строк", "number of lines"))
	return c
}

func siteLogsCmd() *cobra.Command {
	var lines int
	var typ string
	c := &cobra.Command{Use: "logs <domain>", Short: T("хвост лога сайта", "tail of a site's log"), Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		t, err := cl.SiteLogs(cmd.Context(), args[0], typ, lines)
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(t)
		}
		if t.Missing {
			// Not "0 bytes": nothing has written the log yet.
			fmt.Fprintf(os.Stderr, T("%s: такого лога пока нет (в него ещё ничего не писали)\n", "%s: no such log yet (nothing has written it)\n"), t.Path)
			return nil
		}
		fmt.Fprintf(os.Stderr, T("%s (%d байт)\n", "%s (%d bytes)\n"), t.Path, t.Size)
		for _, l := range t.Lines {
			// Log lines carry what visitors and programs wrote.
			fmt.Println(termsafe.Text(l))
		}
		return nil
	}}
	c.Flags().IntVarP(&lines, "lines", "n", 100, T("сколько строк", "number of lines"))
	c.Flags().StringVar(&typ, "type", "access", T("access, error, php, slow (php и slow — у сайта с PHP), apache-access, apache-error (у сайта в режиме apache)", "access, error, php, slow (php and slow: a site with PHP), apache-access, apache-error (a site in apache mode)"))
	return c
}

func metricsCmd() *cobra.Command {
	var rng string
	c := &cobra.Command{Use: "metrics", Short: T("метрики хоста (CPU, load, память, диск, сеть)", "host metrics (CPU, load, memory, disk, network)"), RunE: func(cmd *cobra.Command, _ []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		m, err := cl.Metrics(cmd.Context(), rng)
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(m)
		}
		rows := make([][]string, 0, len(m.Points))
		for _, p := range m.Points {
			rows = append(rows, []string{time.Unix(p.TS, 0).Local().Format("01-02 15:04"), fmt.Sprintf("%.1f%%", p.CPU), fmt.Sprintf("%.2f", p.Load1),
				humanBytes(uint64(p.MemUsed)) + "/" + humanBytes(uint64(p.MemTotal)), humanBytes(uint64(p.DiskUsed)) + "/" + humanBytes(uint64(p.DiskTotal)),
				humanBytes(uint64(p.NetRx)), humanBytes(uint64(p.NetTx))})
		}
		if len(rows) == 0 {
			fmt.Println(T("данных пока нет (сэмплер пишет точку раз в минуту)", "no data yet (the sampler records a point once a minute)"))
			return nil
		}
		table([]string{"TIME", "CPU", "LOAD1", "MEM", "DISK", "RX", "TX"}, rows)
		return nil
	}}
	c.Flags().StringVar(&rng, "range", "1h", "1h, 6h, 24h, 7d, 30d")
	return c
}
