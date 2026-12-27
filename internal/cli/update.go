package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/buildinfo"
	"monopanel/internal/config"
	"monopanel/internal/osprofile"
	"monopanel/internal/systemd"
	"monopanel/internal/termsafe"
	"monopanel/internal/updater"
)

func updateCmd() *cobra.Command {
	c := &cobra.Command{Use: "update", Short: T("обновление панели из релизов репозитория", "panel updates from the repository's releases"), RunE: func(cmd *cobra.Command, _ []string) error {
		return showUpdate(cmd, false)
	}}
	c.AddCommand(&cobra.Command{Use: "check", Short: T("спросить репозиторий о новой версии", "ask the repository for a new version"), RunE: func(cmd *cobra.Command, _ []string) error {
		return showUpdate(cmd, true)
	}})

	var version string
	var forceTemplates bool
	apply := &cobra.Command{Use: "apply", Short: T("установить новую версию (панель перезапустится)", "install the new version (the panel restarts)"),
		Long: T(`Устанавливает новую версию: последнюю в канале или заданную --version. Панель перезапустится.

Если в templates_dir есть переопределения шаблонов, перед установкой бинарник новой версии проверяет их своими
шаблонами и моделями данных. Переопределение, которое к новой версии не подходит (например, ссылается на поле,
которого в ней больше нет), останавливает обновление: задача называет файл, строку, поле и тип. Перенесите
переопределение (mp config templates diff <шаблон>) или установите всё равно: --force-templates — тогда то, что
этот шаблон настраивает, не применится, пока переопределение не перенесут. Автоматическое обновление
проверку не пропускает никогда.`, `Installs the new version: the latest in the channel, or the one --version names. The panel restarts.

When templates_dir has template overrides, the new version's binary checks them with its own templates and
data models before the install. An override that does not fit the new version (one that refers to a field it no
longer has, say) stops the update: the job names the file, the line, the field and the type. Port the override
(mp config templates diff <template>) or install anyway with --force-templates — then what the template
configures fails to apply until the override is ported. The automatic update never skips the check.`),
		RunE: func(cmd *cobra.Command, _ []string) error {
			cl, err := newClient()
			if err != nil {
				return err
			}
			ref, err := cl.ApplyUpdate(cmd.Context(), apitypes.UpdateApplyRequest{Version: version, ForceTemplates: forceTemplates})
			if err != nil {
				return err
			}
			if err := followJob(cmd, cl, ref.JobID); err != nil {
				return err
			}
			if !g.json {
				fmt.Fprintln(os.Stderr, T("установка идёт в фоне; проверить: mp update", "installing in the background; to check: mp update"))
			}
			return nil
		}}
	apply.Flags().StringVar(&version, "version", "", T("версия или тег (по умолчанию последняя в канале)", "version or tag (default: the latest in the channel)"))
	apply.Flags().BoolVar(&forceTemplates, "force-templates", false, T("установить, даже если переопределение шаблона не подходит к новой версии", "install even when a template override does not fit the new version"))
	c.AddCommand(apply)

	var req apitypes.UpdateSettingsRequest
	var hours int
	var auto bool
	var tokenStdin bool
	settings := &cobra.Command{Use: "settings", Short: T("репозиторий, канал, токен и расписание проверок", "repository, channel, token and check schedule"), Long: T("Где панель ищет новые версии: репозиторий, канал, токен доступа и расписание проверок; что не задано флагами, остаётся как было.\n\nФлаг --token здесь — токен репозитория с релизами. Свой токен для --server эта команда берёт из $MP_TOKEN.", "Where the panel looks for new versions: the repository, the channel, the access token and the check schedule; whatever no flag sets stays as it is.\n\nThe --token flag here is the release repository's token. For --server, this command takes its own token from $MP_TOKEN."), RunE: func(cmd *cobra.Command, _ []string) error {
		// The API would drop the new token in favour of --clear-token without
		// a word.
		for _, other := range []string{"token", "token-stdin"} {
			if err := apart(cmd, "clear-token", other); err != nil {
				return err
			}
		}
		cl, err := newClient()
		if err != nil {
			return err
		}
		if cmd.Flags().Changed("check-hours") {
			req.CheckHours = &hours
		}
		if cmd.Flags().Changed("auto-apply") {
			req.AutoApply = &auto
		}
		if err := secretFlag(cmd, "token-stdin", "token", T("Токен репозитория: ", "Repository token: "), &req.Token); err != nil {
			return err
		}
		st, err := cl.SetUpdateSettings(cmd.Context(), req)
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(st)
		}
		printUpdate(st)
		if (req.Repo != "" && req.Repo != "-" || req.API != "") && !st.Settings.HasToken && !req.ClearToken {
			fmt.Println(T("Токен:       не задан: при смене репозитория или адреса API сохранённый удаляется. Для приватного репозитория: mp update settings --token-stdin",
				"Token:      none: a change of the repository or of the API address removes the saved one. For a private repository: mp update settings --token-stdin"))
		}
		return nil
	}}
	settings.Flags().StringVar(&req.Repo, "repo", "", T("репозиторий с релизами (owner/name; \"-\" отключить обновления)", "repository with the releases (owner/name; \"-\" turns updates off)"))
	settings.Flags().StringVar(&req.API, "api", "", T("адрес API репозитория (по умолчанию api.github.com; \"-\" вернуть обратно)", "the repository's API address (default api.github.com; \"-\" resets it)"))
	settings.Flags().StringVar(&req.Channel, "channel", "", T("stable или beta", "stable or beta"))
	settings.Flags().StringVar(&req.Token, "token", "", T("токен доступа к репозиторию", "repository access token"))
	settings.Flags().BoolVar(&tokenStdin, "token-stdin", false, T("прочитать токен из stdin, не оставляя его в истории команд", "read the token from stdin, keeping it out of the shell history"))
	settings.Flags().BoolVar(&req.ClearToken, "clear-token", false, T("удалить сохранённый токен", "delete the saved token"))
	settings.Flags().IntVar(&hours, "check-hours", 24, T("как часто проверять обновления (0 — не проверять)", "how often to check for updates (0 — never)"))
	settings.Flags().BoolVar(&auto, "auto-apply", false, T("устанавливать обновления автоматически", "install updates automatically"))
	c.AddCommand(settings)

	var key string
	var restart, clear, off bool
	trust := &cobra.Command{Use: "trust", Short: T("ключ, которым подписаны релизы (пишется в config.yaml)", "the key releases are signed with (written to config.yaml)"), RunE: func(cmd *cobra.Command, _ []string) error {
		for _, pair := range [][2]string{{"key", "clear"}, {"key", "off"}, {"clear", "off"}} {
			if err := apart(cmd, pair[0], pair[1]); err != nil {
				return err
			}
		}
		cfg, err := loadConfig()
		if err != nil {
			return err
		}
		if clear || off {
			cfg.Update.PublicKey = ""
			if off {
				cfg.Update.PublicKey = updater.KeyOff
			}
			// Only the key changes in config.yaml: comments and the other
			// settings stay as they are, and so do its owner and mode.
			if _, err := config.WriteFileKeys(cfg.Path(), map[string]string{config.KeyPublicKey: cfg.Update.PublicKey}, serviceGID(cfg)); err != nil {
				return err
			}
			restoreconFile(cmd.Context(), cfg.Path())
			if off {
				fmt.Println(T("проверка подписи выключена: релизы будут приниматься по контрольной сумме", "signature check switched off: releases will be accepted by their checksum"))
			} else {
				fmt.Println(T("свой ключ убран: релизы проверяются встроенным ключом", "custom key removed: releases are checked against the built-in key"))
			}
			key = "-"
		}
		if key == "" {
			current, source := updater.ReleaseKey(cfg.Update.PublicKey)
			switch source {
			case "":
				fmt.Println(T("проверка подписи выключена (update.public_key: none): релизы принимаются по контрольной сумме", "signature check is off (update.public_key: none): releases are accepted by their checksum"))
			case "builtin":
				fmt.Println(current, T("(встроенный ключ)", "(built-in key)"))
			default:
				fmt.Println(current, T("(из config.yaml)", "(from config.yaml)"))
			}
			return nil
		}
		if key != "-" {
			if _, err := updater.ParsePublicKey(key); err != nil {
				return err
			}
			cfg.Update.PublicKey = key
			if _, err := config.WriteFileKeys(cfg.Path(), map[string]string{config.KeyPublicKey: key}, serviceGID(cfg)); err != nil {
				return err
			}
			restoreconFile(cmd.Context(), cfg.Path())
			fmt.Println(T("ключ сохранён в", "key saved to"), cfg.Path())
		}
		// Both daemons read the key at startup: the API to check a release
		// before downloading it, the agent to check it again before install.
		if !restart {
			fmt.Println(T("применится после перезапуска: systemctl restart monopanel-agent monopanel-api (или --restart)", "takes effect after a restart: systemctl restart monopanel-agent monopanel-api (or --restart)"))
			return nil
		}
		sd, err := systemd.Connect(cmd.Context())
		if err != nil {
			return err
		}
		defer sd.Close()
		for _, unit := range []string{cfg.Update.AgentUnit, cfg.Update.APIUnit} {
			if err := sd.Restart(cmd.Context(), unit); err != nil {
				return err
			}
		}
		fmt.Println(T("панель перезапущена", "panel restarted"))
		return nil
	}}
	trust.Flags().StringVar(&key, "key", "", T("публичный ключ ed25519 в base64 вместо встроенного (без флага — показать текущий)", "ed25519 public key in base64 instead of the built-in one (omit it to see the current one)"))
	trust.Flags().BoolVar(&clear, "clear", false, T("убрать свой ключ и вернуться к встроенному", "remove the custom key and go back to the built-in one"))
	trust.Flags().BoolVar(&off, "off", false, T("выключить проверку подписи и принимать релизы по контрольной сумме", "switch the signature check off and accept releases by their checksum"))
	trust.Flags().BoolVar(&restart, "restart", false, T("перезапустить панель, чтобы ключ начал действовать", "restart the panel so that the key takes effect"))
	c.AddCommand(trust)
	return c
}

func showUpdate(cmd *cobra.Command, refresh bool) error {
	cl, err := newClient()
	if err != nil {
		return err
	}
	var st *apitypes.UpdateStatus
	if refresh {
		st, err = cl.CheckUpdate(cmd.Context())
	} else {
		st, err = cl.UpdateStatus(cmd.Context())
	}
	if err != nil {
		return err
	}
	if g.json {
		return printJSON(st)
	}
	printUpdate(st)
	return nil
}

func printUpdate(st *apitypes.UpdateStatus) {
	fmt.Printf(T("Версия:      %s\n", "Version:    %s\n"), st.Current)
	switch {
	case st.Settings.Repo == "":
		fmt.Println(T("Репозиторий: не настроен (mp update settings --repo owner/name --token-stdin)", "Repository: not configured (mp update settings --repo owner/name --token-stdin)"))
	default:
		where := st.Settings.Repo
		if st.Settings.API != "" {
			where += " @ " + st.Settings.API
		}
		if st.Settings.RepoBuiltIn {
			where += T(", из сборки", ", built-in")
		}
		fmt.Printf(T("Репозиторий: %s (%s)\n", "Repository: %s (%s)\n"), where, st.Settings.Channel)
	}
	if st.Latest != "" {
		when := ""
		if st.PublishedAt != nil {
			when = ", " + st.PublishedAt.Local().Format("2006-01-02")
		}
		if st.Available {
			fmt.Printf(T("Доступна:    %s%s — mp update apply\n", "Available:  %s%s — mp update apply\n"), st.Latest, when)
		} else {
			fmt.Printf(T("Последняя:   %s%s — установлена свежая версия\n", "Latest:     %s%s — up to date\n"), st.Latest, when)
		}
	}
	if st.CheckedAt != nil {
		fmt.Printf(T("Проверено:   %s\n", "Checked:    %s\n"), st.CheckedAt.Local().Format("2006-01-02 15:04"))
	}
	if st.LastError != "" {
		fmt.Printf(T("Ошибка:      %s\n", "Error:      %s\n"), st.LastError)
	}
	if r := st.TemplatesRefused; r != nil {
		fmt.Printf(T("Не установлена: %s — к ней не подходят переопределения шаблонов (%s):\n", "Not installed: %s — template overrides do not fit it (%s):\n"), r.Version, r.At.Local().Format("2006-01-02 15:04"))
		for _, p := range r.Problems {
			fmt.Println("  " + termsafe.Line(p))
		}
		fmt.Println(T("  перенесите их (mp config templates diff <шаблон>) или установите всё равно: mp update apply --force-templates", "  port them (mp config templates diff <template>) or install anyway: mp update apply --force-templates"))
	}
	auto := T("по запросу", "installed on request")
	if st.Settings.AutoApply {
		auto = T("автоматически", "installed automatically")
	}
	every := fmt.Sprintf(T("каждые %d ч", "checked every %d h"), st.Settings.CheckHours)
	if st.Settings.CheckHours == 0 {
		every = T("проверка выключена", "checks off")
	}
	key := T("подпись не проверяется", "no signature check")
	switch st.KeySource {
	case "builtin":
		key = T("подпись: встроенный ключ", "signature: built-in key")
	case "config":
		key = T("подпись: ключ из config.yaml", "signature: key from config.yaml")
	}
	fmt.Printf(T("Обновления:  %s, %s, %s\n", "Updates:    %s, %s, %s\n"), every, auto, key)
	if a := st.LastAttempt; a != nil {
		line := fmt.Sprintf(T("Последняя установка: %s → %s, %s", "Last install: %s → %s, %s"), a.From, a.To, a.Status)
		if a.Error != "" {
			line += ": " + a.Error
		}
		fmt.Println(line)
		if a.Reinstall {
			fmt.Printf(T("  %s уже числится в базе пакетов, а работает прежний бинарник: mp update apply установит её ещё раз, сама панель её не повторит\n",
				"  the package database lists %s already while the previous binary runs: mp update apply installs it once more, the panel does not retry it on its own\n"), a.To)
		}
	}
}

// updateRunCmd installs a staged package and restarts the panel. The agent
// starts it as a transient systemd unit, so it survives the restart it causes;
// it is never meant to be run by hand.
func updateRunCmd() *cobra.Command {
	var pkg, sha, version, from string
	c := &cobra.Command{Use: "update-run", Short: T("установить подготовленный пакет обновления", "install a staged update package"), Hidden: true, RunE: func(cmd *cobra.Command, _ []string) error {
		if os.Geteuid() != 0 {
			return &exitError{code: 4, msg: T("update-run выполняется только от root", "update-run must run as root")}
		}
		cfg, err := loadConfig()
		if err != nil {
			return err
		}
		profile, err := osprofile.Detect()
		if err != nil {
			return err
		}
		return updateInstaller(cfg, profile, pkg, sha, version, from).Run(cmd.Context())
	}}
	c.Flags().StringVar(&pkg, "package", "", T("путь к .deb или .rpm", "path to the .deb or .rpm"))
	c.Flags().StringVar(&sha, "sha256", "", T("ожидаемая контрольная сумма пакета", "expected checksum of the package"))
	c.Flags().StringVar(&version, "version", "", T("устанавливаемая версия", "version being installed"))
	c.Flags().StringVar(&from, "from", buildinfo.Version, T("версия, которую заменяем", "version being replaced"))
	c.MarkFlagRequired("package")
	c.MarkFlagRequired("sha256")
	c.MarkFlagRequired("version")
	return c
}

// updateInstaller is update-run's installer of the package pkg, version to
// over from.
func updateInstaller(cfg config.Config, profile osprofile.Profile, pkg, sha, to, from string) *updater.Installer {
	return &updater.Installer{
		Package: pkg,
		SHA256:  sha,
		To:      to,
		From:    from,
		Dir:     cfg.UpdatesDir(),
		// root's alone: a rollback copies this back as the panel binary
		BackupDir: cfg.AgentUpdatesDir(),
		// the state goes into the API's data directory without following
		// a symlink the API may have left there, and without giving
		// whatever directory it put under the name another mode
		WriteState: writeUpdateState,
		Binary:     panelBinary(),
		// The host's package manager as the agent runs it, its environment
		// included: with apt's alone Ubuntu's needrestart would restart
		// every service the update leaves on an old library, the database
		// server too, unchecked (updater.Packages).
		Packages: profile.Packages(),
		// Not the socket of the panel's port: the package's postinstall
		// has it listening, it keeps the port while both restart, and
		// systemd refuses to restart a socket whose service runs. Should
		// it not listen, the API's restart starts it (the unit wants it).
		Units: []string{cfg.Update.AgentUnit, cfg.Update.APIUnit},
		Ready: panelVersionProbe(cfg),
	}
}

// writeUpdateState writes update-run's state.json into dir, the API's
// DataDir/updates: made (root's 0755) when missing, used as it is otherwise.
func writeUpdateState(dir string, data []byte) error {
	return agent.InstallFileIn(dir, filepath.Base(updater.StateFile(dir)), data, 0o755, 0o644)
}

func panelBinary() string {
	exe, err := os.Executable()
	if err != nil {
		return "/usr/bin/monopanel"
	}
	return exe
}

// panelVersionProbe asks the freshly restarted panel what version it is, over
// the local socket: the update is only done once the new code answers.
func panelVersionProbe(cfg config.Config) func(context.Context) (string, error) {
	sock := cfg.APISocket()
	hc := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		}},
	}
	return func(ctx context.Context) (string, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://panel/api/v1/health", nil)
		if err != nil {
			return "", err
		}
		res, err := hc.Do(req)
		if err != nil {
			return "", err
		}
		defer res.Body.Close()
		var body struct {
			Version string `json:"version"`
		}
		if err := json.NewDecoder(io.LimitReader(res.Body, 1<<16)).Decode(&body); err != nil {
			return "", err
		}
		return body.Version, nil
	}
}
