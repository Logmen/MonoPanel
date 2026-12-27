// Package cli implements the `mp` command: daemon entry points (api, agent,
// helper) and the operator commands, all thin clients of the REST API.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"monopanel/internal/termsafe"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"monopanel/internal/buildinfo"
	"monopanel/internal/client"
	"monopanel/internal/config"
	"monopanel/internal/i18n"
	"monopanel/internal/tui"
)

type globals struct {
	config   string
	server   string
	token    string
	json     bool
	insecure bool
	noWait   bool
}

var g globals

type exitError struct {
	code int
	msg  string
}

func (e *exitError) Error() string { return e.msg }

// T is the text in the language of the terminal: T("Сайты", "Sites"). The
// language is known once Main has started, so texts live in functions, not in
// package-level vars.
func T(ru, en string) string { return i18n.T(ru, en) }

// Main runs the CLI and returns the process exit code.
func Main(args []string) int {
	i18n.Detect(os.Getenv)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	root := newRoot()
	if err := execute(ctx, root, args); err != nil {
		var ee *exitError
		if errors.As(err, &ee) {
			if ee.msg != "" {
				fmt.Fprintln(os.Stderr, "error:", termsafe.Text(ee.msg))
			}
			return ee.code
		}
		fmt.Fprintln(os.Stderr, "error:", termsafe.Text(err.Error()))
		if errors.Is(err, fs.ErrPermission) {
			if panelSocketRefused(err) {
				fmt.Fprintln(os.Stderr, T("сокет панели открыт root и аккаунтам с shell-доступом (группа monopanel-cli); остальным — --server с токеном в $MP_TOKEN", "the panel socket is open to root and to accounts with shell access (group monopanel-cli); everyone else uses --server with a token in $MP_TOKEN"))
			}
			return 4
		}
		var ae *client.APIError
		if errors.As(err, &ae) {
			switch {
			case ae.Status == 401 || ae.Status == 403:
				return 4
			case ae.Status == 400 || ae.Status == 422:
				return 2
			}
		}
		return 1
	}
	return 0
}

// panelSocketRefused tells that err is mp's connection to the local socket
// of the panel refused for want of permission, which the word on who may use
// that socket explains. The same refusal elsewhere has another cause: the
// API that cannot read its TLS key (its error goes to the journal), fsop
// that cannot read a file in the account's home (its error goes back to the
// API, and on to the file manager or the log tail).
func panelSocketRefused(err error) bool {
	var oe *net.OpError
	return errors.As(err, &oe) && oe.Op == "dial" && oe.Net == "unix"
}

// extraCommands are added by build variants: the demo build (-tags demo)
// brings `monopanel demo`; the released binary has none.
var extraCommands []func() *cobra.Command

func newRoot() *cobra.Command {
	tokenFlagOnce = sync.Once{}
	root := &cobra.Command{
		Use:   "mp",
		Short: T("MonoPanel — панель управления веб-сервером", "MonoPanel — a web hosting control panel"),
		Long: T(`MonoPanel — панель управления веб-сервером (nginx + php-fpm, nginx + Apache, PHP 5.6–8.5, MySQL/Percona 8.4).

Без аргументов в терминале открывается TUI-меню. Команды работают через REST API панели — с теми же
правами и проверками, что и веб-интерфейс: локально — через /run/monopanel/api.sock (root = администратор,
аккаунт с shell-доступом — он сам), удалённо — через --server ($MP_SERVER) с токеном в $MP_TOKEN.

Без API работают только help, completion и version, а от root на сервере — ещё setup (первичная
настройка), config show --local и config set --local (восстановление, когда API не запускается) и
update trust (ключ подписи релизов: самой панели он нарочно недоступен).`, `MonoPanel — a web hosting control panel (nginx + php-fpm, nginx + Apache, PHP 5.6–8.5, MySQL/Percona 8.4).

Without arguments in a terminal it opens the TUI menu. Commands go through the panel's REST API, with the
same rights and checks as the web interface: locally over /run/monopanel/api.sock (root = administrator,
an account with shell access = that account), remotely with --server ($MP_SERVER) and a token in $MP_TOKEN.

Only help, completion and version work without the API, and, as root on the server, also setup (the
initial setup), config show --local and config set --local (recovery when the API does not start) and
update trust (the release signing key, kept out of the panel's reach on purpose).`),
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd())) {
				cl, err := newClient()
				if err != nil {
					return err
				}
				return tui.Run(cmd.Context(), cl, cmd.Root(), tui.Options{Server: g.server, Token: panelToken(), Insecure: g.insecure, Config: g.config})
			}
			return cmd.Help()
		},
	}
	root.Version = buildinfo.String()
	root.SetVersionTemplate("monopanel {{.Version}}\n")
	pf := root.PersistentFlags()
	pf.StringVar(&g.config, "config", "", T("путь к config.yaml (по умолчанию /etc/monopanel/config.yaml или $MONOPANEL_CONFIG)", "path to config.yaml (default /etc/monopanel/config.yaml or $MONOPANEL_CONFIG)"))
	pf.StringVar(&g.server, "server", os.Getenv("MP_SERVER"), T("адрес панели для удалённого доступа, например https://host:8443 ($MP_SERVER)", "panel address for remote access, e.g. https://host:8443 ($MP_SERVER)"))
	// No default from $MP_TOKEN here: cobra prints a flag's default in every
	// --help, and the token would be on screen (and in the console's output).
	// panelToken reads the variable when the flag is not given.
	pf.StringVar(&g.token, "token", "", T("API-токен для --server; надёжнее $MP_TOKEN: командную строку видят все аккаунты машины", "API token for --server; $MP_TOKEN is safer: every account of the machine sees the command line"))
	pf.BoolVar(&g.insecure, "insecure", os.Getenv("MP_INSECURE") == "1", T("не проверять TLS-сертификат панели ($MP_INSECURE=1)", "do not verify the panel's TLS certificate ($MP_INSECURE=1)"))
	pf.BoolVar(&g.json, "json", false, T("машинный вывод JSON", "machine-readable JSON output"))
	pf.BoolVar(&g.noWait, "no-wait", false, T("не ждать завершения задач", "do not wait for jobs to finish"))
	for _, extra := range extraCommands {
		root.AddCommand(extra())
	}
	root.AddCommand(versionCmd(), apiCmd(), agentCmd(), helperCmd(), fsopCmd(), setupCmd(), statusCmd(), userCmd(), jobCmd(), auditCmd(), tokenCmd(), serviceCmd(), stackCmd(), configCmd(), sslCmd(), webCmd(), phpCmd(), siteCmd(), cmsCmd(), dbCmd(), cronCmd(), firewallCmd(), doctorCmd(), selinuxCmd(), logsCmd(), metricsCmd(), backupCmd(), webhookCmd(), filesCmd(), dnsProviderCmd(), appCmd(), valkeyCmd(), updateCmd(), updateRunCmd(), apiSocketSyncCmd(), pruneUnitCopiesCmd(), dbUnsealCmd(), cleanPrivateTmpCmd(), mailCmd(), mailPolicyCmd(), mailGuardCmd(), localGuardCmd(), migrateCmd(), totpCmd(), whoamiCmd(), appExecCmd(), sandboxExecCmd())
	strictArgs(root)
	return root
}

// execute runs mp with args. A word after a command group that names none of
// its commands is refused first: cobra checks that at the root alone and
// prints the group's help otherwise — `mp service list`, `mp config get`
// exited 0 having done nothing, while an unknown command is an error (exit
// 1, docs/04 §2).
func execute(ctx context.Context, root *cobra.Command, args []string) error {
	root.SetArgs(args)
	if err := groupArgs(root, args); err != nil {
		return err
	}
	return root.ExecuteContext(ctx)
}

// groupArgs checks the positional arguments of a command group that does not
// run itself (mp service, mp firewall …): cobra returns its help before it
// gets to the command's Args, so strictArgs' check never runs for one. What
// cobra itself refuses — an unknown command at the root, a bad flag — it is
// left to cobra to say.
func groupArgs(root *cobra.Command, args []string) error {
	cmd, rest, err := root.Find(args)
	if err == nil && cmd != root && !cmd.Runnable() && cmd.HasSubCommands() && cmd.Args != nil {
		// Nothing runs a group: flags parsed here once more change
		// nothing. --help is cobra's, and asks for the help whatever
		// follows.
		cmd.InitDefaultHelpFlag()
		if cmd.ParseFlags(rest) == nil {
			if help, _ := cmd.Flags().GetBool("help"); !help {
				return cmd.ValidateArgs(cmd.Flags().Args())
			}
		}
	}
	// The rest is cobra's: it says what is wrong (an unknown command at the
	// root, a bad flag), prints the help, or runs the command.
	return nil
}

// strictArgs gives every command that leaves Args unset a check of its own.
// cobra accepts any positional arguments below the root: `mp cron list
// alex` listed every account's jobs, `mp update bogus` showed the update
// status, both with exit 0 and the word ignored. A command whose Use names
// no argument takes none; a group takes only the names of its commands. A
// command whose Use does name arguments sets Args itself (TestEveryCommandChecksItsArgs).
func strictArgs(c *cobra.Command) {
	for _, sub := range c.Commands() {
		strictArgs(sub)
	}
	if c.Args != nil || c.DisableFlagParsing || !c.HasParent() {
		return
	}
	switch {
	case c.HasSubCommands():
		c.Args = unknownSubcommand
	case len(strings.Fields(c.Use)) == 1:
		c.Args = noArguments
	}
}

// unknownSubcommand is the root's refusal of a command it does not have, for
// a group: the same words cobra uses at the root, its suggestions too.
func unknownSubcommand(cmd *cobra.Command, args []string) error {
	if len(args) == 0 {
		return nil
	}
	msg := fmt.Sprintf("unknown command %q for %q", args[0], cmd.CommandPath())
	if s := cmd.SuggestionsFor(args[0]); len(s) > 0 {
		msg += "\n\nDid you mean this?\n\t" + strings.Join(s, "\n\t")
	}
	return errors.New(msg)
}

// noArguments refuses a word to a command that takes none; where the command
// names an account with --user, it says so: `mp cron list alex` is a login
// meant for the flag.
func noArguments(cmd *cobra.Command, args []string) error {
	if len(args) == 0 {
		return nil
	}
	msg := fmt.Sprintf(T("%s не принимает аргументов, а получил %q", "%s takes no arguments, got %q"), cmd.CommandPath(), args[0])
	if cmd.Flag("user") != nil {
		msg += T(": аккаунт задаётся флагом --user <login>", ": an account is named with --user <login>")
	}
	return errors.New(msg)
}

func loadConfig() (config.Config, error) { return config.Load(g.config) }

// tokenFlagOnce: a command may make more than one client.
var tokenFlagOnce sync.Once

// warnTokenFlag says what is wrong with a --token on the command line, which
// goes on working: scripts have it.
func warnTokenFlag() {
	switch {
	case g.token == "":
	case g.server == "":
		fmt.Fprintln(os.Stderr, T("внимание: --token относится к --server ($MP_SERVER); без него mp обращается к панели этой машины через сокет, и токен не используется", "warning: --token goes with --server ($MP_SERVER); without it mp asks the panel of this machine over its socket, and the token is not used"))
	default:
		fmt.Fprintln(os.Stderr, T("внимание: пока mp работает, --token виден всем аккаунтам этой машины (ps); передавайте токен в $MP_TOKEN", "warning: while mp runs, every account of this machine sees --token (ps); pass the token in $MP_TOKEN"))
	}
}

// panelToken is the token for --server: the flag, else $MP_TOKEN.
func panelToken() string {
	if g.token != "" {
		return g.token
	}
	return os.Getenv("MP_TOKEN")
}

func newClient() (*client.Client, error) {
	tokenFlagOnce.Do(warnTokenFlag)
	if g.server != "" {
		cl, err := client.NewRemote(g.server, panelToken(), g.insecure)
		if errors.Is(err, client.ErrCleartext) {
			return nil, &exitError{code: 2, msg: fmt.Sprintf(T("%s: без TLS токен и пароли прочтёт любой, кто на пути к панели; нужен https:// (http:// — только для этой же машины: 127.0.0.1, localhost)", "%s: without TLS anybody on the way to the panel reads the token and the passwords; it takes https:// (http:// is for this very machine: 127.0.0.1, localhost)"), g.server)}
		}
		if err != nil {
			return nil, &exitError{code: 2, msg: fmt.Sprintf(T("--server (или $MP_SERVER): %v", "--server (or $MP_SERVER): %v"), err)}
		}
		return cl, nil
	}
	sock, err := apiSocket()
	if err != nil {
		return nil, err
	}
	cl := client.NewUnix(sock)
	cl.SSHClient = sshClient()
	return cl, nil
}

// apiSocket is the panel socket mp talks to without --server.
func apiSocket() (string, error) {
	cfg, err := loadConfig()
	if err != nil {
		if !errors.Is(err, fs.ErrPermission) {
			return "", err
		}
		// config.yaml is root:monopanel 0640; other local users still reach the
		// socket at the default path and are authenticated by their uid.
		cfg = config.Default()
	}
	return cfg.APISocket(), nil
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func table(header []string, rows [][]string) {
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, strings.Join(header, "\t"))
	for _, r := range rows {
		// The cells are the server's values (names, comments, a login a
		// stranger typed): no escape sequence of theirs reaches the terminal,
		// and a tab or a line break cannot shift the columns.
		cells := make([]string, len(r))
		for i, c := range r {
			cells[i] = strings.ReplaceAll(termsafe.Line(c), "\t", " ")
		}
		fmt.Fprintln(w, strings.Join(cells, "\t"))
	}
	w.Flush() //nolint:errcheck // best effort; the caller reports the real failure
}
