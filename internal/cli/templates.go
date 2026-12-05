package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"monopanel/internal/buildinfo"
	"monopanel/internal/config"
	"monopanel/internal/render"
	"monopanel/internal/termsafe"
)

// The configuration templates and their overrides. The list goes through
// the API, as everything mp offers; the rest works on the server itself:
// show prints the template this binary carries, diff compares it with the
// override, copy and rm change templates_dir — root's directory, which the
// panel only reads — as root, without the API (the agent has no say in it
// and gets none: an override is root's word on what the panel writes).

// fitText is the FIT column of mp config templates.
func fitText(fit string) string {
	switch fit {
	case "ok":
		return T("подходит", "ok")
	case "misfit":
		return T("НЕ ПОДХОДИТ", "DOES NOT FIT")
	case "base_changed":
		return T("основа изменилась", "base changed")
	case "base_unknown":
		return T("основа неизвестна", "base unknown")
	}
	return "-"
}

func templatesCmd() *cobra.Command {
	c := &cobra.Command{Use: "templates", Short: T("встроенные шаблоны конфигураций и их переопределения", "the built-in configuration templates and their overrides"),
		Long: T(`Встроенные шаблоны конфигураций, их переопределения в templates_dir и подходят ли те к этой версии.

Переопределение заменяет встроенный шаблон целиком и замораживает его на версии, с которой его скопировали:
исправления и новые поля встроенного шаблона до него не доходят, а поле, которое новая версия переименовала,
ломает применение того, что шаблон настраивает. Поэтому переопределение начинают с копии встроенного
(mp config templates copy — первой строкой она помнит, с какой версии снята) и после обновлений сверяют
с ним (mp config templates diff).

Колонка FIT: подходит — переопределение снято со встроенного шаблона этой версии; основа неизвестна —
подходит, но откуда снято, не записано; основа изменилась — подходит, но встроенный шаблон с тех пор
изменился; НЕ ПОДХОДИТ — рендер переопределения падает (причина — ниже таблицы и в mp doctor).`, `The built-in configuration templates, their overrides in templates_dir and whether those fit this version.

An override replaces a built-in template whole and freezes it at the version it was copied from: the built-in's
fixes and new fields never reach it, and a field a new version renamed breaks the apply of what the template
configures. So start an override from a copy of the built-in (mp config templates copy — its first line keeps
the version it was copied from) and compare it with the built-in after updates (mp config templates diff).

The FIT column: ok — copied from this version's built-in; base unknown — it fits, but what it was copied
from is not recorded; base changed — it fits, but the built-in has changed since; DOES NOT FIT — its render
fails (why: below the table and in mp doctor).`),
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
			cl, err := newClient()
			if err != nil {
				return err
			}
			list, err := cl.Templates(cmd.Context())
			if err != nil {
				return err
			}
			if g.json {
				return printJSON(list)
			}
			rows := make([][]string, 0, len(list.Templates))
			overridden := 0
			var problems []string
			for _, t := range list.Templates {
				mark, fit, file := "-", "-", ""
				if t.Override {
					mark, fit, file = T("да", "yes"), fitText(t.Fit), t.Path
					if t.BaseVersion != "" && t.Fit == "base_changed" {
						fit += " (" + t.BaseVersion + ")"
					}
					overridden++
				}
				for _, p := range t.Problems {
					problems = append(problems, termsafe.Line(p)+T(" — mp config templates diff ", " — mp config templates diff ")+t.Name)
				}
				rows = append(rows, []string{t.Name, mark, fit, file})
			}
			table([]string{"TEMPLATE", "OVERRIDE", "FIT", "FILE"}, rows)
			if len(problems) > 0 {
				fmt.Println(T("\nне подходят к этой версии:", "\ndo not fit this version:"))
				for _, p := range problems {
					fmt.Println("  " + p)
				}
			}
			fmt.Printf(T("\nпереопределено %d из %d; своё — mp config templates copy <шаблон> (файл с тем же именем в %s)\n", "\n%d of %d overridden; to override a template: mp config templates copy <template> (a file of the same name in %s)\n"), overridden, len(list.Templates), list.Dir)
			return nil
		}}
	c.AddCommand(templateShowCmd(), templateCopyCmd(), templateDiffCmd(), templateRmCmd(), templateVerifyCmd())
	return c
}

// builtinName checks a template name against the templates this binary
// carries, and suggests one when it is close.
func builtinName(r *render.Renderer, name string) error {
	if _, err := r.Builtin(name); err == nil {
		return nil
	}
	all, _ := r.List()
	var near []string
	for _, n := range all {
		if strings.Contains(n, name) || strings.HasSuffix(n, "/"+filepath.Base(name)) {
			near = append(near, n)
		}
	}
	msg := fmt.Sprintf(T("встроенного шаблона %q нет (список — mp config templates)", "there is no built-in template %q (the list: mp config templates)"), name)
	if len(near) > 0 {
		msg += T("; может быть: ", "; did you mean: ") + strings.Join(near, ", ")
	}
	return &exitError{code: 2, msg: msg}
}

func templateShowCmd() *cobra.Command {
	return &cobra.Command{Use: "show <template>", Short: T("встроенный шаблон этой версии", "this version's built-in template"),
		Long: T("Печатает встроенный шаблон этой версии панели — тот, что действует без переопределения. Работает без API.",
			"Prints this panel version's built-in template — the one in effect without an override. Works without the API."),
		Args: cobra.ExactArgs(1), RunE: func(_ *cobra.Command, args []string) error {
			r := render.New("")
			if err := builtinName(r, args[0]); err != nil {
				return err
			}
			b, _ := r.Builtin(args[0])
			_, err := os.Stdout.Write(b)
			return err
		}}
}

// templatesDir is templates_dir from config.yaml, as root on the server.
func templatesDir(what string) (string, error) {
	cfg, err := loadConfig()
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return "", &exitError{code: 4, msg: fmt.Sprintf(T("%s читает config.yaml: нужен root на сервере", "%s reads config.yaml: run it as root on the server"), what)}
		}
		return "", err
	}
	return cfg.TemplatesDir, nil
}

// asRoot refuses a change of templates_dir to anyone but root: the panel
// only reads the directory, and nothing else writes to it.
func asRoot(what string) error {
	if geteuid() != 0 {
		return &exitError{code: 4, msg: fmt.Sprintf(T("%s пишет в каталог шаблонов (templates_dir), он принадлежит root: запустите от root на сервере", "%s writes to the templates directory (templates_dir), which is root's: run it as root on the server"), what)}
	}
	return nil
}

func templateCopyCmd() *cobra.Command {
	var force bool
	c := &cobra.Command{Use: "copy <template>", Short: T("сделать переопределение из встроенного шаблона", "make an override from the built-in template"),
		Long: T(`Копирует встроенный шаблон этой версии в templates_dir — с этого момента панель рендерит копию. Первая строка копии
— комментарий шаблона, которого нет в готовом файле: {{/* monopanel-base: <шаблон> <версия> sha256:… */ -}}; у файлов,
которые панель пишет как есть, без рендера (nginx/snippets/*, fail2ban/filter-monopanel.conf), — комментарий самого
файла: # monopanel-base: …. По ней mp doctor и mp config templates видят, что встроенный шаблон с тех пор изменился,
а mp config templates diff показывает как. Существующее переопределение не заменяется без --force. Только root
на сервере, без API.

Правка вступает в силу при следующем применении того, что шаблон настраивает (mp mail apply, mp site apply …).`, `Copies this version's built-in template into templates_dir — from then on the panel renders the copy. Its first line is
a template comment that never reaches the rendered file: {{/* monopanel-base: <template> <version> sha256:… */ -}}; for
a file the panel writes as it is, without rendering it (nginx/snippets/*, fail2ban/filter-monopanel.conf), a comment of
the file's own: # monopanel-base: …. By it mp doctor and mp config templates see that the built-in has changed since,
and mp config templates diff shows how. An existing override is not replaced without --force. Root on the server only,
without the API.

A change takes effect at the next apply of what the template configures (mp mail apply, mp site apply …).`),
		Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			if err := asRoot("mp config templates copy"); err != nil {
				return err
			}
			cfg, err := loadConfig()
			if err != nil {
				return err
			}
			r := render.New(cfg.TemplatesDir)
			if err := builtinName(r, name); err != nil {
				return err
			}
			dst := filepath.Join(cfg.TemplatesDir, filepath.FromSlash(name))
			if _, err := os.Lstat(dst); err == nil && !force {
				return &exitError{code: 2, msg: fmt.Sprintf(T("%s уже есть — ваши правки: mp config templates diff %s; заменить копией встроенного: --force", "%s already exists — your changes: mp config templates diff %s; to replace it with a copy of the built-in: --force"), dst, name)}
			}
			body, err := r.CopyOf(name, buildinfo.Version)
			if err != nil {
				return err
			}
			if err := writeOverride(cmd, cfg, dst, body); err != nil {
				return err
			}
			fmt.Printf(T("%s: копия встроенного шаблона %s (%s); правка вступит в силу при следующем применении того, что он настраивает\n", "%s: a copy of the built-in %s (%s); a change takes effect at the next apply of what it configures\n"), dst, name, buildinfo.Version)
			return nil
		}}
	c.Flags().BoolVar(&force, "force", false, T("заменить существующее переопределение", "replace an existing override"))
	return c
}

// overrideUID owns what copy writes: root (tests run as themselves).
var overrideUID = func() int { return 0 }

// chownDir gives a directory copy made its owner; tests see it.
var chownDir = os.Chown

// writeOverride writes an override as copy makes it: the directories on
// the way — templates_dir itself too, when it is not there yet (a
// templates_dir of config.yaml's own) — 0750 root:<service group>, the file
// 0640 root:<service group> — the panel reads it, nobody else needs to —
// through a temporary file and a rename, with the SELinux label of its
// place.
func writeOverride(cmd *cobra.Command, cfg config.Config, dst string, body []byte) error {
	uid, gid := overrideUID(), serviceGID(cfg)
	root := filepath.Clean(cfg.TemplatesDir)
	var made []string
	for d := filepath.Dir(dst); d == root || strings.HasPrefix(d, root+string(filepath.Separator)); d = filepath.Dir(d) {
		if _, err := os.Lstat(d); err == nil {
			break
		}
		made = append(made, d)
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
		return err
	}
	for _, d := range made {
		// 0750 whatever root's umask: under 077 MkdirAll leaves 0700, and
		// the panel would skip the override without a word.
		if err := os.Chmod(d, 0o750); err != nil {
			return err
		}
		if err := chownDir(d, uid, gid); err != nil {
			return err
		}
		restoreconFile(cmd.Context(), d)
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".copy-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(body); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o640); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chown(uid, gid); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), dst); err != nil {
		return err
	}
	restoreconFile(cmd.Context(), dst)
	return nil
}

func templateDiffCmd() *cobra.Command {
	return &cobra.Command{Use: "diff <template>", Short: T("чем переопределение отличается от встроенного шаблона этой версии", "how the override differs from this version's built-in template"),
		Long: T(`Unified diff встроенного шаблона этой версии (---) и переопределения в templates_dir (+++), без строки
monopanel-base. Сначала говорит, с чего снято переопределение: со встроенного шаблона этой версии, с изменившегося
с тех пор (тогда строки «-» — и ваши правки, и то, что встроенный шаблон получил после) или неизвестно с чего.
Переносите свои правки в свежую копию: mp config templates copy <шаблон> --force. Работает без API; читает
config.yaml и templates_dir — root на сервере.`, `A unified diff of this version's built-in template (---) and the override in templates_dir (+++), without its
monopanel-base line. First it says what the override was copied from: this version's built-in, one that has changed
since (then the "-" lines are your changes and what the built-in gained since, both) or nothing recorded. Port your
changes onto a fresh copy: mp config templates copy <template> --force. Works without the API; reads config.yaml
and templates_dir — root on the server.`),
		Args: cobra.ExactArgs(1), RunE: func(_ *cobra.Command, args []string) error {
			name := args[0]
			dir, err := templatesDir("mp config templates diff")
			if err != nil {
				return err
			}
			r := render.New(dir)
			if err := builtinName(r, name); err != nil {
				return err
			}
			p := filepath.Join(dir, filepath.FromSlash(name))
			src, err := os.ReadFile(p)
			switch {
			case errors.Is(err, fs.ErrNotExist):
				return &exitError{code: 2, msg: fmt.Sprintf(T("%s не переопределён (%s нет); встроенный: mp config templates show %s", "%s is not overridden (no %s); the built-in: mp config templates show %s"), name, p, name)}
			case errors.Is(err, fs.ErrPermission):
				return &exitError{code: 4, msg: fmt.Sprintf(T("%s не читается: запустите от root на сервере", "%s cannot be read: run it as root on the server"), p)}
			case err != nil:
				return err
			}
			builtin, _ := r.Builtin(name)
			sum, _ := r.BuiltinSum(name)
			switch b := render.ParseBase(src); {
			case b == nil:
				fmt.Printf(T("# основа неизвестна: в %s нет строки monopanel-base — неизвестно, с какой версии он снят\n", "# base unknown: %s has no monopanel-base line — what it was copied from is not recorded\n"), p)
			case b.SHA256 == sum:
				fmt.Printf(T("# снят со встроенного шаблона этой версии (%s): отличия ниже — ваши правки\n", "# copied from this version's built-in (%s): the differences below are your changes\n"), b.Version)
			default:
				fmt.Printf(T("# снят со встроенного шаблона %s, который с тех пор изменился: отличия ниже — и ваши правки, и изменения встроенного\n", "# copied from the built-in of %s, which has changed since: the differences below are your changes and the built-in's, both\n"), b.Version)
			}
			if ps, err := r.Check(name); err == nil && len(ps) > 0 {
				for _, pr := range ps {
					fmt.Printf(T("# не подходит к этой версии: %s\n", "# does not fit this version: %s\n"), termsafe.Line(pr.String()))
				}
			}
			d := render.Unified(string(builtin), string(render.StripBase(src)), name+" ("+T("встроенный ", "built-in ")+buildinfo.Version+")", p)
			if d == "" {
				fmt.Printf(T("# совпадает со встроенным шаблоном: переопределение ничего не меняет, только замораживает его (mp config templates rm %s)\n", "# the same as the built-in: the override changes nothing and only freezes it (mp config templates rm %s)\n"), name)
				return nil
			}
			fmt.Print(termsafe.Text(d))
			return nil
		}}
}

func templateRmCmd() *cobra.Command {
	return &cobra.Command{Use: "rm <template>", Short: T("удалить переопределение: снова действует встроенный шаблон", "remove the override: the built-in template is in effect again"),
		Long: T("Удаляет переопределение из templates_dir; встроенный шаблон этой версии вступает в силу при следующем применении того, что он настраивает (mp mail apply, mp site apply …). Только root на сервере, без API.",
			"Removes the override from templates_dir; this version's built-in takes effect at the next apply of what it configures (mp mail apply, mp site apply …). Root on the server only, without the API."),
		Args: cobra.ExactArgs(1), RunE: func(_ *cobra.Command, args []string) error {
			name := args[0]
			if err := asRoot("mp config templates rm"); err != nil {
				return err
			}
			cfg, err := loadConfig()
			if err != nil {
				return err
			}
			if err := builtinName(render.New(""), name); err != nil {
				return err
			}
			p := filepath.Join(cfg.TemplatesDir, filepath.FromSlash(name))
			st, err := os.Lstat(p)
			if errors.Is(err, fs.ErrNotExist) {
				return &exitError{code: 2, msg: fmt.Sprintf(T("%s не переопределён (%s нет)", "%s is not overridden (no %s)"), name, p)}
			}
			if err != nil {
				return err
			}
			if st.IsDir() {
				return &exitError{code: 2, msg: fmt.Sprintf(T("%s — каталог, не переопределение", "%s is a directory, not an override"), p)}
			}
			if err := os.Remove(p); err != nil {
				return err
			}
			fmt.Printf(T("%s удалён: встроенный шаблон %s вступит в силу при следующем применении того, что он настраивает\n", "%s removed: the built-in %s takes effect at the next apply of what it configures\n"), p, name)
			return nil
		}}
}

// templateVerifyCmd is the check the update runs with the binary of the
// version it is about to install, before the install: the overrides of a
// directory against this binary's templates and models, as JSON. It needs
// neither the API nor root (the panel's user reads templates_dir) — and
// stays hidden: it answers the updater, not a person.
func templateVerifyCmd() *cobra.Command {
	var dir string
	c := &cobra.Command{Use: "verify", Hidden: true, Short: T("служебная: подходят ли переопределения к этой версии (для обновления)", "internal: whether the overrides fit this version (for the update)"),
		Args: cobra.NoArgs, RunE: func(_ *cobra.Command, _ []string) error {
			if dir == "" {
				return &exitError{code: 2, msg: "--dir is required"}
			}
			list, unused, err := render.New(dir).Overrides()
			if err != nil {
				return err
			}
			rep := render.VerifyReport{Version: buildinfo.Version, Dir: dir, Overrides: list, Unused: unused}
			if rep.Overrides == nil {
				rep.Overrides = []render.Override{}
			}
			if g.json {
				return printJSON(rep)
			}
			for _, o := range rep.Overrides {
				state := "ok"
				if len(o.Problems) > 0 {
					state = strings.Join(o.Problems, "; ")
				}
				fmt.Printf("%s: %s\n", o.Name, state)
			}
			return nil
		}}
	c.Flags().StringVar(&dir, "dir", "", "the templates directory")
	return c
}
