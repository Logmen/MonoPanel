package api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Чужие панели не умеют отдавать аккаунт по API, поэтому адаптеры читают
// старый сервер так, как это сделал бы администратор: по ssh от root. Всё,
// что здесь есть, — только чтение: cat, ls, tar -c, mysqldump.

// sshTarget is root@host[:port] as people write it.
type sshTarget struct {
	user, host, port string
}

func parseSSHTarget(s string) (sshTarget, error) {
	t := sshTarget{user: "root", port: "22"}
	s = strings.TrimSpace(strings.TrimPrefix(s, "ssh://"))
	if i := strings.LastIndex(s, "@"); i >= 0 {
		t.user, s = s[:i], s[i+1:]
	}
	if h, p, err := net.SplitHostPort(s); err == nil {
		s, t.port = h, p
	}
	t.host = strings.Trim(s, "[]")
	if t.host == "" || t.user == "" || strings.ContainsAny(t.host, " /") {
		return t, fmt.Errorf("the source address must look like root@host or root@host:22, got %q", s)
	}
	return t, nil
}

// sshConn is one authenticated connection; every command runs in its own
// session.
type sshConn struct {
	client      *ssh.Client
	target      sshTarget
	fingerprint string
}

// dialSSH connects with a private key (PEM) and/or a password. The host key
// is not checked against anything — the panel has no known_hosts of its own
// — but its fingerprint is kept and shown, so the administrator can compare
// it with what the old server prints.
func dialSSH(ctx context.Context, target, password, key string) (*sshConn, error) {
	t, err := parseSSHTarget(target)
	if err != nil {
		return nil, err
	}
	var auth []ssh.AuthMethod
	if strings.TrimSpace(key) != "" {
		signer, err := ssh.ParsePrivateKey([]byte(key))
		if err != nil {
			return nil, fmt.Errorf("cannot parse the private key: %w", err)
		}
		auth = append(auth, ssh.PublicKeys(signer))
	}
	if password != "" {
		auth = append(auth, ssh.Password(password), ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
			answers := make([]string, len(questions))
			for i := range answers {
				answers[i] = password
			}
			return answers, nil
		}))
	}
	if len(auth) == 0 {
		return nil, errors.New("ssh access needs a password or a private key")
	}
	c := &sshConn{target: t}
	cfg := &ssh.ClientConfig{
		User:    t.user,
		Auth:    auth,
		Timeout: 20 * time.Second,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			c.fingerprint = ssh.FingerprintSHA256(key)
			return nil
		},
	}
	addr := net.JoinHostPort(t.host, t.port)
	if outbound != nil {
		return nil, fmt.Errorf("the source %s is unreachable: this panel makes no connections of its own", addr)
	}
	d := net.Dialer{Timeout: cfg.Timeout}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("the source %s is unreachable: %w", addr, err)
	}
	conn, chans, reqs, err := ssh.NewClientConn(raw, addr, cfg)
	if err != nil {
		raw.Close() //nolint:errcheck // соединение и так не состоялось
		if strings.Contains(err.Error(), "unable to authenticate") {
			return nil, fmt.Errorf("the source %s rejected the password or key for %s", addr, t.user)
		}
		return nil, fmt.Errorf("ssh %s: %w", addr, err)
	}
	c.client = ssh.NewClient(conn, chans, reqs)
	return c, nil
}

func (c *sshConn) close() {
	if c != nil && c.client != nil {
		c.client.Close() //nolint:errcheck // закрываем на выходе, сказать об ошибке некому
	}
}

// exec runs a command and returns stdout, its exit code and the transport
// error, if any. Stderr rides along in the error text of a failed command.
func (c *sshConn) exec(ctx context.Context, cmd string) (string, int, error) {
	sess, err := c.client.NewSession()
	if err != nil {
		return "", -1, fmt.Errorf("ssh: %w", err)
	}
	defer sess.Close() //nolint:errcheck // сессия одноразовая
	var stdout, stderr bytes.Buffer
	sess.Stdout, sess.Stderr = &stdout, &limitedBuffer{max: 4096, buf: &stderr}
	done := make(chan error, 1)
	go func() { done <- sess.Run(cmd) }()
	select {
	case <-ctx.Done():
		sess.Close() //nolint:errcheck // отмена: результат уже не нужен
		return "", -1, ctx.Err()
	case err = <-done:
	}
	if err != nil {
		var exit *ssh.ExitError
		if errors.As(err, &exit) {
			msg := strings.TrimSpace(stderr.String())
			if msg == "" {
				msg = fmt.Sprintf("exit code %d", exit.ExitStatus())
			}
			return stdout.String(), exit.ExitStatus(), errors.New(msg)
		}
		return stdout.String(), -1, fmt.Errorf("ssh: %w", err)
	}
	return stdout.String(), 0, nil
}

// readFile returns a file's content; a missing file is an error.
func (c *sshConn) readFile(ctx context.Context, path string) (string, error) {
	out, _, err := c.exec(ctx, "cat "+shq(path))
	if err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	return out, nil
}

// exists answers whether a path is there (a file, a directory, a symlink).
func (c *sshConn) exists(ctx context.Context, path string) bool {
	_, code, err := c.exec(ctx, "test -e "+shq(path))
	return err == nil && code == 0
}

// glob lists what a shell pattern expands to, one path per line, sorted.
func (c *sshConn) glob(ctx context.Context, pattern string) []string {
	out, _, _ := c.exec(ctx, "ls -1d "+pattern+" 2>/dev/null")
	var paths []string
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			paths = append(paths, l)
		}
	}
	return paths
}

// stream starts a command and hands its stdout back as a reader. A remote
// failure surfaces as the reader's error instead of a clean EOF: an empty
// mysqldump must not turn into an empty database on this side. The command is
// one tool, never a pipeline: the session has one exit status, and a pipeline
// gives that of its last command.
func (c *sshConn) stream(ctx context.Context, cmd string) (io.ReadCloser, error) {
	sess, err := c.client.NewSession()
	if err != nil {
		return nil, fmt.Errorf("ssh: %w", err)
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		sess.Close() //nolint:errcheck // сессия не понадобилась
		return nil, err
	}
	st := &sshStream{tool: firstWord(cmd), sess: sess, out: stdout, stderr: tailText{max: 2048}, done: make(chan error, 1), closed: make(chan struct{})}
	sess.Stderr = &st.stderr
	if err := sess.Start(cmd); err != nil {
		sess.Close() //nolint:errcheck // команда не запустилась
		return nil, fmt.Errorf("%s: %w", firstWord(cmd), err)
	}
	go func() { st.done <- sess.Wait() }()
	go func() {
		select {
		case <-ctx.Done():
			sess.Close() //nolint:errcheck // отмена: поток обрывается намеренно
		case <-st.closed:
		}
	}()
	return st, nil
}

type sshStream struct {
	tool   string
	sess   *ssh.Session
	out    io.Reader
	stderr tailText
	done   chan error
	closed chan struct{}
	final  error
	ended  bool
	warn   bool
}

func (s *sshStream) Read(p []byte) (int, error) {
	n, err := s.out.Read(p)
	if errors.Is(err, io.EOF) && !s.ended {
		s.ended = true
		s.final = s.outcome(<-s.done)
		select {
		case <-s.closed:
			// Closed here in the middle of the stream: that is why the
			// command ended, not what became of it.
			if s.final != nil {
				s.final = io.ErrClosedPipe
			}
		default:
		}
	}
	if s.final != nil && errors.Is(err, io.EOF) {
		return n, s.final
	}
	return n, err
}

// outcome is the error a finished command stands for: none only for the exit
// status 0, and for tar's 1, files that changed while it read a live site. A
// session that ended without a status (the connection broke, sshd was
// stopped) is a failure too: nobody knows how the tool did.
func (s *sshStream) outcome(werr error) error {
	if werr == nil {
		return nil
	}
	how := "ended without an exit status (" + werr.Error() + ")"
	var exit *ssh.ExitError
	if errors.As(werr, &exit) {
		if exit.Signal() != "" {
			how = "was killed by the signal " + exit.Signal()
		} else if s.warn = s.tool == "tar" && exit.ExitStatus() == tarChanged; s.warn {
			return nil
		} else {
			how = fmt.Sprintf("exited with %d", exit.ExitStatus())
		}
	}
	if said := toolOutput(s.stderr.String()); said != "" {
		how += ": " + said
	}
	return errors.New("on the source " + s.tool + " " + how)
}

func (s *sshStream) changed() bool { return s.warn }

// Close releases the session. The http transport closes a request body
// after sending it, and a session whose channel the remote already closed
// answers EOF — that is not an error worth reporting.
func (s *sshStream) Close() error {
	if s.closed != nil {
		select {
		case <-s.closed:
		default:
			close(s.closed)
		}
	}
	s.sess.Close() //nolint:errcheck // после конца потока сессия уже закрыта
	return nil
}

// limitedBuffer keeps the head of stderr: enough for an error message, not
// enough to hold a runaway process's output in memory.
type limitedBuffer struct {
	max int
	buf *bytes.Buffer
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if room := l.max - l.buf.Len(); room > 0 {
		if len(p) > room {
			l.buf.Write(p[:room])
		} else {
			l.buf.Write(p)
		}
	}
	return len(p), nil
}

// tailText keeps the end of a stream's stderr: a tool says last what it
// failed over.
type tailText struct {
	max int
	buf []byte
}

func (t *tailText) Write(p []byte) (int, error) {
	t.buf = append(t.buf, p...)
	if n := len(t.buf) - t.max; n > 0 {
		t.buf = append(t.buf[:0], t.buf[n:]...)
	}
	return len(p), nil
}

func (t *tailText) String() string { return strings.ToValidUTF8(string(t.buf), "") }

// shq quotes one shell word.
func shq(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func firstWord(cmd string) string {
	f := strings.Fields(cmd)
	if len(f) == 0 {
		return cmd
	}
	return f[0]
}
