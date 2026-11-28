package cli

import (
	"bufio"
	"fmt"
	"os"
	"regexp"
	"strings"
	"syscall"

	"github.com/spf13/cobra"
)

// appExecCmd starts an app service's command with the variables of the
// account's own environment file. systemd would read an EnvironmentFile= as
// root before it drops to the account, following any symlink the account put
// there — to /etc/shadow, or to another account's .env — and its complaints
// about the lines quote them in the account's journal. The unit runs this as
// the account instead (User= already applied), so the file is read with the
// account's own permissions, and then execs the command in place.
func appExecCmd() *cobra.Command {
	var envFile string
	var expand bool
	c := &cobra.Command{
		Use:    "app-exec --env-file <file> -- <command> [args…]",
		Short:  T("служебная: запуск app-сервиса с его env-файлом", "internal: start an app service with its env file"),
		Hidden: true,
		Args:   cobra.MinimumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			env := os.Environ()
			if envFile != "" {
				vars, err := readEnvFile(envFile)
				if err != nil {
					return err
				}
				env = append(env, vars...) // later entries win, as the file did over Environment=
			}
			if !strings.HasPrefix(args[0], "/") {
				return fmt.Errorf("the command must be an absolute path: %s", args[0])
			}
			if expand {
				args = append(args[:1:1], expandCommand(args[1:], env, func(name string) {
					// What systemd says of the same reference, in the
					// same journal.
					fmt.Fprintf(os.Stderr, "app-exec: referenced but unset environment variable evaluates to an empty string: %s\n", name)
				})...)
			}
			return syscall.Exec(args[0], args, env)
		},
	}
	c.Flags().StringVar(&envFile, "env-file", "", T("файл переменных KEY=VALUE", "file of KEY=VALUE variables"))
	c.Flags().BoolVar(&expand, "expand", false, T("подставить переменные в аргументы команды по правилам ExecStart= systemd", "expand variables in the command's arguments by systemd's ExecStart= rules"))
	return c
}

// expandCommand expands variable references in a command's arguments the
// way systemd expands an ExecStart= line (systemd.service(5), "Command
// lines"), for a unit whose command reaches mp app-exec with its $ escaped
// (render.AppUnit.ExecCommand): systemd expands before the program starts,
// from the unit's environment alone, and a variable of the account's env
// file — read here, later — came out empty. With env holding the file's
// variables too, the command gets what it got when systemd read the file
// itself (before 0.9.0), and what an app with --env variables gets: a word
// that is $NAME alone becomes the variable's value split at whitespace —
// none, one or several words, and none when it is not set or no variable
// name; ${NAME} anywhere in a word becomes the value as it is, "" when it is
// not set (unset is called for it); $$ is a $; any other $ stays.
func expandCommand(words, env []string, unset func(name string)) []string {
	vars := map[string]string{}
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok {
			vars[k] = v // later entries win, as they do for the program
		}
	}
	out := make([]string, 0, len(words))
	for _, w := range words {
		if len(w) == 0 || w[0] != '$' || (len(w) > 1 && (w[1] == '{' || w[1] == '$')) {
			out = append(out, expandWord(w, vars, unset))
			continue
		}
		name := w[1:]
		v, ok := vars[name]
		if !ok || !envNameRe.MatchString(name) {
			if envNameRe.MatchString(name) && unset != nil {
				unset(name)
			}
			continue
		}
		out = append(out, strings.Fields(v)...)
	}
	return out
}

// envNameRe is a variable name as systemd takes one for $NAME.
var envNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// expandWord replaces ${NAME} and $$ within one word (systemd's
// replace_env): an unclosed ${ and a $ before anything else stay as they
// are.
func expandWord(w string, vars map[string]string, unset func(name string)) string {
	var b strings.Builder
	for i := 0; i < len(w); i++ {
		if w[i] != '$' || i+1 >= len(w) {
			b.WriteByte(w[i])
			continue
		}
		switch w[i+1] {
		case '$':
			b.WriteByte('$')
			i++
		case '{':
			end := strings.IndexByte(w[i+2:], '}')
			if end < 0 {
				b.WriteString(w[i:])
				return b.String()
			}
			name := w[i+2 : i+2+end]
			v, ok := vars[name]
			if !ok && unset != nil {
				unset(name)
			}
			b.WriteString(v)
			i += 2 + end
		default:
			b.WriteByte('$')
		}
	}
	return b.String()
}

// readEnvFile reads an environment file the way systemd reads
// EnvironmentFile=: KEY=VALUE lines, # and ; comments, values in single
// quotes taken as they are, in double quotes with \" \\ \$ \` escapes;
// a line without "=" is skipped.
func readEnvFile(p string) ([]string, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		k = strings.TrimSpace(k)
		if !ok || k == "" || strings.ContainsAny(k, " \t") {
			continue
		}
		v = strings.TrimSpace(v)
		switch {
		case len(v) >= 2 && v[0] == '\'' && v[len(v)-1] == '\'':
			v = v[1 : len(v)-1]
		case len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"':
			v = strings.NewReplacer(`\"`, `"`, `\\`, `\`, `\$`, `$`, "\\`", "`").Replace(v[1 : len(v)-1])
		}
		out = append(out, k+"="+v)
	}
	return out, sc.Err()
}
