package cli

import (
	"bufio"
	"fmt"
	"os"
	"regexp"
	"slices"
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
				// The file wins over Environment=, as it did as an
				// EnvironmentFile=: and for every program, not only for the
				// expansion below — getenv() and Node's process.env take
				// the first of two entries with one name, so the earlier
				// one goes.
				env = mergeEnv(env, vars)
			}
			if !strings.HasPrefix(args[0], "/") {
				return fmt.Errorf("the command must be an absolute path: %s", args[0])
			}
			if expand {
				words, unset, invalid := expandCommand(args[1:], env)
				args = append(args[:1:1], words...)
				// What systemd says of the same references, in the same
				// journal.
				if len(unset) > 0 {
					fmt.Fprintf(os.Stderr, "app-exec: referenced but unset environment variable evaluates to an empty string: %s\n", strings.Join(unset, ", "))
				}
				if len(invalid) > 0 {
					fmt.Fprintf(os.Stderr, "app-exec: invalid environment variable name evaluates to an empty string: %s\n", strings.Join(invalid, ", "))
				}
			}
			return syscall.Exec(args[0], args, env)
		},
	}
	c.Flags().StringVar(&envFile, "env-file", "", T("файл переменных KEY=VALUE", "file of KEY=VALUE variables"))
	c.Flags().BoolVar(&expand, "expand", false, T("подставить переменные в аргументы команды по правилам ExecStart= systemd", "expand variables in the command's arguments by systemd's ExecStart= rules"))
	return c
}

// mergeEnv is env with vars added, each name once: of two entries with one
// name the later one is kept, where it stands, and the earlier one goes.
func mergeEnv(env, vars []string) []string {
	all := append(slices.Clip(env), vars...)
	last := map[string]int{}
	for i, kv := range all {
		k, _, _ := strings.Cut(kv, "=")
		last[k] = i
	}
	out := make([]string, 0, len(last))
	for i, kv := range all {
		k, _, _ := strings.Cut(kv, "=")
		if last[k] == i {
			out = append(out, kv)
		}
	}
	return out
}

// expandCommand expands variable references in a command's arguments the
// way systemd expands an ExecStart= line (systemd.service(5), "Command
// lines"; replace_env_argv), for a unit whose command reaches mp app-exec
// with its $ escaped (render.AppUnit.ExecCommand): systemd expands before
// the program starts, from the unit's environment alone, and a variable of
// the account's env file — read here, later — came out empty. With env
// holding the file's variables too, the command gets what it got when
// systemd read the file itself (before 0.9.0), and what an app with --env
// variables gets. A word that is $NAME alone becomes the variable's value
// split into words as systemd splits it (splitUnquoted) — none, one or
// several, and none when it is not set or no variable name; ${NAME} anywhere
// in a word becomes the value as it is (expandWord). It returns the names
// that were not set and those that are no variable names, which systemd
// reports in the unit's journal.
func expandCommand(words, env []string) (out, unset, invalid []string) {
	vars := map[string]string{}
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok {
			vars[k] = v // later entries win, as they do for the program
		}
	}
	report := func(name string, valid bool) {
		list := &unset
		if !valid {
			list = &invalid
		}
		if !slices.Contains(*list, name) {
			*list = append(*list, name)
		}
	}
	out = make([]string, 0, len(words))
	for _, w := range words {
		if len(w) == 0 || w[0] != '$' || (len(w) > 1 && (w[1] == '{' || w[1] == '$')) {
			out = append(out, expandWord(w, vars, report))
			continue
		}
		name := w[1:]
		if !envNameRe.MatchString(name) {
			report(name, false)
			continue
		}
		v, ok := vars[name]
		if !ok {
			report(name, true)
			continue
		}
		out = append(out, splitUnquoted(v)...)
	}
	return out, unset, invalid
}

// envNameRe is a variable name as systemd takes one (env_name_is_valid).
var envNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// expandWord replaces ${NAME} and $$ within one word as systemd does for
// ExecStart= (replace_env_full without its extended syntax): ${NAME} is the
// value, "" when it is not set or NAME is no variable name; $$ is a $; an
// unclosed ${ and a $ before anything else stay as they are. A : before
// the closing brace — ${PORT:-3000}, ${A:+x} — is syntax systemd does not
// take there: it leaves the reference as it is (a shell the command runs
// expands it then, from the environment that has the file's variables), and
// scans on after the colon, so a ${NAME} inside the default is still
// replaced.
func expandWord(w string, vars map[string]string, report func(name string, valid bool)) string {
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
			end := strings.IndexAny(w[i+2:], ":}")
			if end < 0 {
				b.WriteString(w[i:])
				return b.String()
			}
			if w[i+2+end] == ':' {
				b.WriteString(w[i : i+2+end])
				i += 1 + end // the colon is the next byte, an ordinary one
				continue
			}
			name := w[i+2 : i+2+end]
			switch v, ok := vars[name]; {
			case !envNameRe.MatchString(name):
				report(name, false)
			case !ok:
				report(name, true)
			default:
				b.WriteString(v)
			}
			i += 2 + end
		default:
			b.WriteByte('$')
		}
	}
	return b.String()
}

// splitUnquoted splits a variable's value into words as systemd does for a
// $NAME that stands alone (extract_first_word with EXTRACT_UNQUOTE and
// EXTRACT_RELAX): at whitespace, but not within single or double quotes,
// which go; a backslash takes the next character as it is, inside quotes
// too, and a trailing one goes; an unclosed quote runs to the end; a pair
// of quotes with nothing between is an empty word. ARGS=--title "a b" is
// two words, --title and a b.
func splitUnquoted(v string) []string {
	const space = " \t\n\r"
	var out []string
	for i := 0; ; {
		for i < len(v) && strings.IndexByte(space, v[i]) >= 0 {
			i++
		}
		if i >= len(v) {
			return out
		}
		var b strings.Builder
		var quote byte
	word:
		for ; i < len(v); i++ {
			switch c := v[i]; {
			case c == '\\':
				if i+1 < len(v) {
					i++
					b.WriteByte(v[i])
				}
			case quote != 0:
				if c == quote {
					quote = 0
				} else {
					b.WriteByte(c)
				}
			case c == '\'' || c == '"':
				quote = c
			case strings.IndexByte(space, c) >= 0:
				break word
			default:
				b.WriteByte(c)
			}
		}
		out = append(out, b.String())
	}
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
