package api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync/atomic"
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
	// printed counts what the commands of this connection put into memory,
	// over names the first one that printed too much (exec).
	printed atomic.Int64
	over    atomic.Pointer[string]
}

// sshKeyKind is a kind of host key: as ssh-keygen names it, with the
// algorithms a server proves one with.
type sshKeyKind struct {
	name  string
	algos []string
}

// sshHostKeys are the kinds of host key asked of a source, in the order ssh
// itself prefers them: the fingerprint shown is then the one ssh shows for the
// same server. Host certificates are not asked for: a server that has one has
// the plain key too, and that is what people compare.
var sshHostKeys = []sshKeyKind{
	{"ED25519", []string{ssh.KeyAlgoED25519}},
	{"ECDSA", []string{ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521}},
	{"RSA", []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}},
}

// sshHostKey is the host key a server answered with.
type sshHostKey struct{ fingerprint, kind string }

func (k sshHostKey) String() string { return k.fingerprint + " (" + k.kind + ")" }

// hostKeyUnconfirmed: signing in needs the password, and nobody has confirmed
// the key the server answered with. The password stayed here.
type hostKeyUnconfirmed struct {
	addr string
	key  sshHostKey
}

func (e *hostKeyUnconfirmed) Error() string {
	return fmt.Sprintf("the source %s answers with the ssh host key %s, which nobody has confirmed: the password was not sent. Compare it with what the old server itself prints (ssh-keygen -lf /etc/ssh/ssh_host_%s_key.pub) and repeat the request with it as host_key (mp: --host-key %s)",
		e.addr, e.key, strings.ToLower(e.key.kind), e.key.fingerprint)
}

// errOtherHostKey: the server's key is not the confirmed one.
var errOtherHostKey = errors.New("another ssh host key")

// sshHandshakeTimeout is how long a server may take over the key exchange and
// the sign-in; an old sshd looks the client's name up in DNS meanwhile.
const sshHandshakeTimeout = 90 * time.Second

// dialSSH connects with a private key (PEM) and/or a password. hostKey is the
// fingerprint of the source's host key as an administrator confirmed it: a
// server with another key is not signed in to. Without one a private key still
// signs in, since it proves itself without leaving this server, and the
// fingerprint is kept to be shown. A password would be given away to whoever
// answers, so it is not sent: the error names the key to confirm.
func dialSSH(ctx context.Context, target, password, key, hostKey string) (*sshConn, error) {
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
	held := password != "" && hostKey == "" // the password stays here
	if password != "" && !held {
		auth = append(auth, ssh.Password(password), ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
			answers := make([]string, len(questions))
			for i := range answers {
				answers[i] = password
			}
			return answers, nil
		}))
	}
	if len(auth) == 0 && !held {
		return nil, errors.New("ssh access needs a password or a private key")
	}
	addr := net.JoinHostPort(t.host, t.port)
	if outbound != nil {
		return nil, fmt.Errorf("the source %s is unreachable: this panel makes no connections of its own", addr)
	}
	var other sshHostKey // the first key that was not the confirmed one
	for kinds := sshHostKeys; ; {
		c, met, err := t.dial(ctx, addr, auth, kinds, hostKey)
		switch {
		case err == nil:
			return c, nil
		case errors.Is(err, errOtherHostKey):
			// A server has a key of each kind and answers with the first one
			// asked for; the confirmed one may be another: ask for the rest.
			if other.fingerprint == "" {
				other = met
			}
			kinds = slices.DeleteFunc(slices.Clone(kinds), func(k sshKeyKind) bool { return k.name == met.kind })
			if len(kinds) > 0 {
				continue
			}
		case other.fingerprint != "" && met.fingerprint == "":
			// It has no key of the kinds left.
		case held && met.fingerprint != "" && (len(auth) == 0 || strings.Contains(err.Error(), "unable to authenticate")):
			return nil, &hostKeyUnconfirmed{addr: addr, key: met}
		case strings.Contains(err.Error(), "unable to authenticate"):
			return nil, fmt.Errorf("the source %s rejected the password or key for %s", addr, t.user)
		default:
			return nil, err
		}
		return nil, fmt.Errorf("the source %s answers with the ssh host key %s, not with the confirmed %s, so nothing was sent to it: this is another server, something answers in its place, or the old server's keys were made anew — look at them on the old server itself (ssh-keygen -lf /etc/ssh/ssh_host_%s_key.pub) before confirming this one", addr, other, hostKey, strings.ToLower(other.kind))
	}
}

// dial makes one connection that takes a host key of the given kinds: the one
// with the fingerprint want, or any without one. met is the key the server
// answered with, one of these kinds, and empty when it did not come to that.
// Without a way to sign in it goes no further than that key.
func (t sshTarget) dial(ctx context.Context, addr string, auth []ssh.AuthMethod, kinds []sshKeyKind, want string) (c *sshConn, met sshHostKey, err error) {
	var algos []string
	for _, k := range kinds {
		algos = append(algos, k.algos...)
	}
	refused := errors.New("no way to sign in")
	cfg := &ssh.ClientConfig{
		User:              t.user,
		Auth:              auth,
		Timeout:           20 * time.Second,
		HostKeyAlgorithms: algos,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			got := ssh.FingerprintSHA256(key)
			if met.fingerprint != "" {
				// Asked again when the keys of a long connection are renewed.
				if got != met.fingerprint {
					return errOtherHostKey
				}
				return nil
			}
			i := slices.IndexFunc(kinds, func(k sshKeyKind) bool { return slices.Contains(k.algos, key.Type()) })
			if i < 0 {
				// A certificate, say, in the place of the plain key it was
				// asked for: nothing an administrator could compare.
				return fmt.Errorf("the server answered with a host key of a kind it was not asked for (%s)", shown(key.Type()))
			}
			met = sshHostKey{fingerprint: got, kind: kinds[i].name}
			switch {
			case want != "" && got != want:
				refused = errOtherHostKey
			case len(auth) > 0:
				refused = nil
			}
			return refused
		},
	}
	d := net.Dialer{Timeout: cfg.Timeout}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, met, fmt.Errorf("the source %s is unreachable: %w", addr, err)
	}
	raw.SetDeadline(time.Now().Add(sshHandshakeTimeout)) //nolint:errcheck // a TCP connection takes one; without it the handshake only has no end of its own
	conn, chans, reqs, err := ssh.NewClientConn(raw, addr, cfg)
	if err != nil {
		raw.Close() //nolint:errcheck // соединение и так не состоялось
		if met.fingerprint != "" && refused != nil {
			return nil, met, refused
		}
		return nil, met, fmt.Errorf("ssh %s: %s", addr, said(err.Error()))
	}
	raw.SetDeadline(time.Time{}) //nolint:errcheck // as above
	return &sshConn{client: ssh.NewClient(conn, chans, reqs), target: t, fingerprint: met.fingerprint}, met, nil
}

func (c *sshConn) close() {
	if c != nil && c.client != nil {
		c.client.Close() //nolint:errcheck // закрываем на выходе, сказать об ошибке некому
	}
}

// What the commands of a source may print into this panel's memory: one of
// them, and all of a connection together, since the adapters keep what they
// read (names, rules, certificates) until the move is over. Configuration
// files and lists are far below both; what is large goes to a file (fetchDB)
// or through a stream. Variables, so a test need not send megabytes.
var (
	maxSSHOutput int64 = 16 << 20
	maxSSHTotal  int64 = 128 << 20
)

// exec runs a command and returns stdout, its exit code and the transport
// error, if any. Stderr rides along in the error text of a failed command. A
// command that prints more than it may is an error, and so is the state read
// over this connection then (tooMuch).
func (c *sshConn) exec(ctx context.Context, cmd string) (string, int, error) {
	sess, err := c.client.NewSession()
	if err != nil {
		return "", -1, fmt.Errorf("ssh: %w", err)
	}
	defer sess.Close() //nolint:errcheck // сессия одноразовая
	var stderr bytes.Buffer
	stdout := &cappedOutput{room: min(maxSSHOutput, maxSSHTotal-c.printed.Load()), full: make(chan struct{})}
	sess.Stdout, sess.Stderr = stdout, &limitedBuffer{max: 4096, buf: &stderr}
	done := make(chan error, 1)
	go func() { done <- sess.Run(cmd) }()
	tooMuch := func() (string, int, error) {
		what := firstWord(cmd)
		c.over.CompareAndSwap(nil, &what)
		return "", -1, c.tooMuch()
	}
	select {
	case <-ctx.Done():
		sess.Close() //nolint:errcheck // отмена: результат уже не нужен
		return "", -1, ctx.Err()
	case <-stdout.full:
		// Nobody reads on: the command would wait for that forever.
		sess.Close() //nolint:errcheck // остаток не нужен
		return tooMuch()
	case err = <-done:
	}
	select {
	case <-stdout.full:
		return tooMuch()
	default:
	}
	c.printed.Add(int64(stdout.buf.Len()))
	if err != nil {
		var exit *ssh.ExitError
		if errors.As(err, &exit) {
			msg := said(stderr.String())
			if msg == "" {
				msg = fmt.Sprintf("exit code %d", exit.ExitStatus())
			}
			return stdout.buf.String(), exit.ExitStatus(), errors.New(msg)
		}
		return stdout.buf.String(), -1, fmt.Errorf("ssh: %w", err)
	}
	return stdout.buf.String(), 0, nil
}

// tooMuch is the error of a connection on which a command printed more than
// it may. Most readers take a file they cannot read for one that is not there,
// so whoever builds the account's state asks at the end: a state with holes in
// it is none.
func (c *sshConn) tooMuch() error {
	what := c.over.Load()
	if what == nil {
		return nil
	}
	return fmt.Errorf("the source printed more than the panel takes (%s; %d MB for one command, %d MB in all): not an account's settings", *what, maxSSHOutput>>20, maxSSHTotal>>20)
}

// cappedOutput keeps what a command prints up to room; full is closed when it
// prints more.
type cappedOutput struct {
	room int64
	buf  bytes.Buffer
	full chan struct{}
	over bool
}

func (w *cappedOutput) Write(p []byte) (int, error) {
	if w.over || int64(w.buf.Len()+len(p)) > w.room {
		if !w.over {
			w.over = true
			close(w.full)
		}
		return 0, errors.New("too much output")
	}
	return w.buf.Write(p)
}

// readFile returns a file's content; a missing file is an error.
func (c *sshConn) readFile(ctx context.Context, path string) (string, error) {
	out, _, err := c.exec(ctx, "cat -- "+shq(path))
	if err != nil {
		return "", fmt.Errorf("%s: %w", shown(path), err)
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
	how := "ended without an exit status (" + said(werr.Error()) + ")"
	var exit *ssh.ExitError
	if errors.As(werr, &exit) {
		if exit.Signal() != "" {
			how = "was killed by the signal " + shown(exit.Signal())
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
