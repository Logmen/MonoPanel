package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// RunAsUserRequest runs `monopanel fsop <args>` as a client through the
// privilege-dropping helper.
type RunAsUserRequest struct {
	Login          string   `json:"login"`
	Args           []string `json:"args"`
	StdinBase64    string   `json:"stdin_base64,omitempty"`
	TimeoutSeconds int      `json:"timeout_seconds,omitempty"`
}

// RunAsUserResponse returns exit status and output.
type RunAsUserResponse struct {
	ExitCode     int    `json:"exit_code"`
	StdoutBase64 string `json:"stdout_base64,omitempty"`
	Stderr       string `json:"stderr,omitempty"`
}

// maxHelperOutput is how much of the file helper's output an answer of
// /v1/runas carries. It is held in memory, here and in the API: a directory
// with some 200 000 entries takes this much. The content of a file goes
// through /v1/files/*, which hold none of it.
const maxHelperOutput = 32 << 20

// runAsUser runs monopanel fsop as one of the panel's clients
// (internal/api/ops_files.go and the CMS, webmail and migration code).
func (s *Server) runAsUser(ctx context.Context, req *RunAsUserRequest) (*RunAsUserResponse, error) {
	if !nameRe.MatchString(req.Login) || len(req.Args) == 0 {
		return nil, &Error{Status: http.StatusBadRequest, Message: "login and args are required"}
	}
	if !fsopCommands[req.Args[0]] {
		return nil, notAllowed("fsop "+req.Args[0], "not a file operation the panel runs")
	}
	timeout := 10 * time.Minute
	if req.TimeoutSeconds > 0 {
		timeout = time.Duration(req.TimeoutSeconds) * time.Second
	}
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd, err := s.accountFsop(rctx, req.Login, req.Args...)
	if err != nil {
		return nil, err
	}
	if req.StdinBase64 != "" {
		in, err := base64.StdEncoding.DecodeString(req.StdinBase64)
		if err != nil {
			return nil, &Error{Status: http.StatusBadRequest, Message: "stdin_base64: " + err.Error()}
		}
		cmd.Stdin = bytes.NewReader(in)
	}
	var stdout bytes.Buffer
	stderr := &tailBuffer{max: 64 * 1024}
	out := &limitedWriter{w: &stdout, max: maxHelperOutput}
	cmd.Stdout, cmd.Stderr = out, stderr
	err = cmd.Run()
	if out.full {
		return nil, &Error{Status: http.StatusUnprocessableEntity, Message: fmt.Sprintf("the answer of fsop %s is larger than %d MB", req.Args[0], maxHelperOutput>>20)}
	}
	resp := &RunAsUserResponse{StdoutBase64: base64.StdEncoding.EncodeToString(stdout.Bytes()), Stderr: strings.TrimSpace(stderr.String())}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			resp.ExitCode = ee.ExitCode()
			return resp, nil
		}
		return nil, &Error{Message: "helper: " + err.Error(), Output: stderr.String()}
	}
	return resp, nil
}

// accountFsop is the command that runs monopanel fsop with args as one of the
// panel's clients, through the helper that drops root for good. Only the
// panel's accounts: the helper keeps the account's primary group, and a
// system user or an administrator's account is not the API's to act as.
func (s *Server) accountFsop(ctx context.Context, login string, args ...string) (*exec.Cmd, error) {
	acct, u, err := s.helperUser(login)
	if err != nil {
		return nil, err
	}
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	var groups []string
	if args[0] == "app-paths" {
		// systemd starts an app with the account's other groups, and one of
		// those may be what lets it reach the program. For nothing else: the
		// file manager works with the account's own rights.
		if groups, err = accountGroups(acct); err != nil {
			return nil, err
		}
	}
	cmd := exec.CommandContext(ctx, self, helperArgv(self, u, groups, args)...)
	// Told to stop, and killed only when it does not: a helper that is
	// killed leaves the temporary file of a save behind.
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 5 * time.Second
	return cmd, nil
}

// helperUser is the client login names, as whom the helper may run.
func (s *Server) helperUser(login string) (*user.User, unixUser, error) {
	acct, err := s.panelAccount(login)
	if err != nil {
		if errors.Is(err, errNoAccount) {
			err = &Error{Status: http.StatusBadRequest, Message: "unknown user " + login}
		}
		return nil, unixUser{}, err
	}
	u := unixUser{}
	u.uid, _ = strconv.Atoi(acct.Uid)
	u.gid, _ = strconv.Atoi(acct.Gid)
	if u.uid == 0 || u.gid == 0 {
		return nil, unixUser{}, &Error{Status: http.StatusForbidden, Message: "refusing to run as root"}
	}
	return acct, u, nil
}

// helperArgv is the helper's command line for monopanel fsop args as u, with
// these groups besides its primary one.
func helperArgv(self string, u unixUser, groups, args []string) []string {
	// File operations start nothing; what "run" starts is the client's PHP,
	// which may send mail through postfix's setgid postdrop.
	argv := helperFlags(u, groups, args[0] != "run")
	return append(append(argv, "--", self, "fsop"), args...)
}

// helperFlags are the helper's own arguments; "--" and the program follow.
func helperFlags(u unixUser, groups []string, noNewPrivs bool) []string {
	argv := []string{"helper", "--uid", strconv.Itoa(u.uid), "--gid", strconv.Itoa(u.gid)}
	if len(groups) > 0 {
		argv = append(argv, "--groups", strings.Join(groups, ","))
	}
	if noNewPrivs {
		argv = append(argv, "--no-new-privs")
	}
	return argv
}

// runAs has a plan's program run as the client login instead of root, which
// starts nothing with more rights than it has.
func (s *Server) runAs(plan *toolPlan, login string) error {
	_, u, err := s.helperUser(login)
	if err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	plan.confine = func(_ context.Context, bin string, args []string, _ io.Writer) (*confinedRun, error) {
		return &confinedRun{path: self, args: append(append(helperFlags(u, nil, true), "--", bin), args...), done: func() {}}, nil
	}
	return nil
}

type limitedWriter struct {
	w    *bytes.Buffer
	max  int
	full bool // more came than it takes
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.w.Len()+len(p) > l.max {
		l.full = true
		return 0, errors.New("output too large")
	}
	return l.w.Write(p)
}
