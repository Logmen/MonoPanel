package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// toolOutputMax is how much of a program's output is kept, its end, and
// toolListMax how long a list may be (toolPlan.list): one with every snapshot
// of a repository, each with the names it was made without.
const (
	toolOutputMax = 512 << 10
	toolListMax   = 64 << 20
)

// tool runs one of the allow-listed tools in a shape its policy accepts (see
// toolpolicy.go): the tool, its arguments, its environment and its output
// file are all checked against what the panel sends.
func (s *Server) tool(ctx context.Context, req *ToolRequest) (*ToolResponse, error) {
	plan, err := s.planTool(&toolCall{name: req.Name, args: req.Args, env: req.Env, mode: modeTool, outputFile: req.OutputFile, run: req.Run, idle: req.Idle, check: req.Check})
	if err != nil {
		return nil, err
	}
	defer plan.close()
	if req.Check {
		return &ToolResponse{}, nil
	}
	timeout := 10 * time.Minute
	if req.TimeoutSeconds > 0 {
		timeout = time.Duration(req.TimeoutSeconds) * time.Second
	}
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out := &tailBuffer{max: toolOutputMax}
	if plan.list {
		out.max = toolListMax
	}
	if plan.native != nil {
		code := plan.native(rctx, strings.NewReader(req.Stdin), out)
		return &ToolResponse{ExitCode: code, Output: out.String()}, nil
	}
	bin, err := resolveTool(req.Name)
	if err != nil {
		return nil, &Error{Status: http.StatusBadRequest, Message: err.Error()}
	}
	if plan.prepare != nil {
		if err := plan.prepare(); err != nil {
			return nil, &Error{Message: req.Name + ": " + err.Error()}
		}
	}
	run := planRunner(rctx, plan, bin, req.Stdin, out)
	var code int
	if plan.wrap != nil {
		code, err = plan.wrap(rctx, run, out)
	} else {
		code, err = run(plan.args, nil)
	}
	if err != nil {
		var ae *Error
		if errors.As(err, &ae) {
			// a refusal the wrapper came to (restic restore: the snapshot)
			if ae.Output == "" {
				ae.Output = out.String()
			}
			return nil, ae
		}
		return nil, &Error{Message: req.Name + ": " + err.Error(), Output: out.String()}
	}
	if plan.list && out.cut {
		return nil, &Error{Message: fmt.Sprintf("%s: a list of more than %d MiB", req.Name, toolListMax>>20)}
	}
	return &ToolResponse{ExitCode: code, Output: out.String()}, nil
}

// planRunner runs the plan's program, bin, with the arguments it is given:
// with the plan's environment and files, in its sandbox when the plan has
// one, stdin as its input and its output (unless the plan or the caller take
// stdout) and errors into out.
func planRunner(ctx context.Context, plan *toolPlan, bin, stdin string, out io.Writer) toolRun {
	return func(args []string, stdout io.Writer) (int, error) {
		path, argv, env, files := bin, args, plan.env, plan.files
		if plan.confine != nil {
			c, err := plan.confine(ctx, bin, args, out)
			if err != nil {
				return 0, err
			}
			defer c.done()
			path, argv, env, files = c.path, c.args, append(append([]string{}, plan.env...), c.env...), c.files
		}
		cmd := exec.CommandContext(ctx, path, argv...)
		// English, whatever LANGUAGE the host gives its units (osprofile's
		// aptManager.Env).
		cmd.Env = append(os.Environ(), "LANG=C.UTF-8", "LC_ALL=C.UTF-8", "LANGUAGE=")
		cmd.Env = append(cmd.Env, env...)
		cmd.ExtraFiles = files
		cmd.WaitDelay = 5 * time.Second
		if stdin != "" {
			cmd.Stdin = strings.NewReader(stdin)
		}
		cmd.Stderr = out
		switch {
		case stdout != nil:
			cmd.Stdout = stdout
		case plan.stdout != nil:
			cmd.Stdout = plan.stdout
		default:
			cmd.Stdout = out
		}
		if err := cmd.Start(); err != nil {
			return exitCode(err)
		}
		if plan.started != nil {
			plan.started(cmd.Process)
		}
		if !plan.idle {
			return exitCode(cmd.Wait())
		}
		// Lowered right after the start: the program runs a moment at the
		// agent's priority, which costs nothing next to the minutes of a
		// big tree. Its pid stays its own until Wait reaps it, so nothing
		// else can be lowered by mistake. A priority that cannot be lowered
		// (a seccomp filter of a container) leaves the run as it is, and
		// the output says so once the program is done writing to it.
		lowerErr := lowerToIdle(cmd.Process.Pid)
		code, err := exitCode(cmd.Wait())
		if lowerErr != nil {
			fmt.Fprintf(out, "monopanel-agent: %s ran at its normal priority: %v\n", filepath.Base(path), lowerErr)
		}
		return code, err
	}
}

// lowerToIdle is idlePriority; tests watch it.
var lowerToIdle = idlePriority

// idlePriority puts a process at the lowest CPU priority (nice 19) and into
// the idle I/O class, which reads from the disk only when nobody else does.
// The class takes effect under a scheduler that has classes (BFQ,
// mq-deadline); "none", the usual one of NVMe disks, has none, and nice is
// all there is.
func idlePriority(pid int) error {
	err := unix.Setpriority(unix.PRIO_PROCESS, pid, 19)
	if _, _, errno := unix.Syscall(unix.SYS_IOPRIO_SET, ioprioWhoProcess, uintptr(pid), ioprioClassIdle<<ioprioClassShift); errno != 0 {
		err = errors.Join(err, fmt.Errorf("ioprio_set: %w", errno))
	}
	return err
}

// The ioprio_set(2) constants (linux/ioprio.h), which x/sys/unix does not
// have.
const (
	ioprioWhoProcess = 1
	ioprioClassIdle  = 3
	ioprioClassShift = 13
)

// exitCode turns the result of cmd.Run into the tool's exit status; only a
// failure to run at all is an error.
func exitCode(err error) (int, error) {
	if err == nil {
		return 0, nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), nil
	}
	return 0, err
}

// hasOtherNames reports whether the file has more than one name (a hard link).
func hasOtherNames(st os.FileInfo) bool {
	sys, ok := st.Sys().(*syscall.Stat_t)
	return ok && sys.Nlink > 1
}
