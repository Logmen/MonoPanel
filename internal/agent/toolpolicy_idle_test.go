package agent

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

func withIdle(c toolCall) toolCall {
	c.idle = true
	return c
}

// The measurings of the sites' trees run du at the idle priority, and du
// alone: every other tool that the panel runs is refused the priority in
// a shape the policy accepts without it.
func TestToolPolicyIdleOnlyForDu(t *testing.T) {
	s := policyServer(t, debian13)
	site := filepath.Join(s.cfg.WWWRoot, "alex", "data", "www", "example.com")
	if err := os.MkdirAll(site, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, idle := range []bool{false, true} {
		call := tc(modeTool, "du", "-sb", site)
		call.idle = idle
		plan, err := s.planTool(&call)
		if err != nil {
			t.Fatalf("du (idle %v) refused: %v", idle, err)
		}
		if plan.idle != idle {
			t.Errorf("du asked idle=%v runs idle=%v", idle, plan.idle)
		}
		// A site's tree is measured on its own file system: a mount inside
		// it is not walked. The other measurings stay as they were.
		want := "-sb --dereference-args /proc/self/fd/3"
		if idle {
			want = "-sb --one-file-system --dereference-args /proc/self/fd/3"
		}
		if got := strings.Join(plan.args, " "); got != want {
			t.Errorf("du (idle %v) runs as du %s, want du %s", idle, got, want)
		}
		plan.close()
	}
	plain := []policyCase{
		{"mysql", tc(modeTool, "mysql", "--protocol=socket", "--batch", "--skip-column-names")},
		{"sshd -T", tc(modeTool, "sshd", "-T")},
		{"nft list", tc(modeTool, "nft", "list", "table", "inet", "monopanel")},
		{"journalctl", tc(modeTool, "journalctl", "-u", "nginx.service", "-n", "200", "--no-pager", "-o", "short-iso")},
	}
	mustAccept(t, s, plain)
	var idle []policyCase
	for _, c := range plain {
		idle = append(idle, policyCase{c.name + " idle", withIdle(c.call)})
	}
	// du keeps its other limits at the idle priority.
	idle = append(idle,
		policyCase{"du root idle", withIdle(tc(modeTool, "du", "-sb", "/root"))},
		policyCase{"du human idle", withIdle(tc(modeTool, "du", "-sh", site))},
		policyCase{"du stream idle", withIdle(tc(modeStreamOut, "du", "-sb", site))},
	)
	mustRefuse(t, s, idle)
}

// idlePriority lowers a running process to nice 19 and the idle I/O class.
func TestIdlePriorityLowersTheProcess(t *testing.T) {
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Skipf("no sleep: %v", err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	pid := cmd.Process.Pid
	if err := idlePriority(pid); err != nil {
		if errors.Is(err, unix.EPERM) {
			t.Skipf("the priority cannot be lowered here: %v", err)
		}
		t.Fatal(err)
	}
	if nice := procNice(t, pid); nice != 19 {
		t.Errorf("nice %d, want 19", nice)
	}
	prio, _, errno := unix.Syscall(unix.SYS_IOPRIO_GET, ioprioWhoProcess, uintptr(pid), 0)
	if errno != 0 {
		t.Fatalf("ioprio_get: %v", errno)
	}
	if class := prio >> ioprioClassShift; class != ioprioClassIdle {
		t.Errorf("I/O class %d, want %d (idle)", class, ioprioClassIdle)
	}
}

// procNice reads the nice value of a process from /proc/<pid>/stat.
func procNice(t *testing.T, pid int) int {
	t.Helper()
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		t.Fatal(err)
	}
	// The name in parentheses may hold spaces; the fields after it are
	// state, ppid, … and nice is the 19th field of the line.
	rest := string(b[strings.LastIndexByte(string(b), ')')+2:])
	f := strings.Fields(rest)
	n, err := strconv.Atoi(f[16])
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// A du asked for at the idle priority is lowered while it runs and answers
// as any other du; one asked for without it is left alone.
func TestToolRunsDuIdle(t *testing.T) {
	ctx := context.Background()
	s, cl := testServer(t, t.TempDir())
	s.cfg.WWWRoot = t.TempDir()
	site := filepath.Join(s.cfg.WWWRoot, "alex", "data", "www", "example.com")
	if err := os.MkdirAll(site, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(site, "index.php"), make([]byte, 5000), 0o644); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var lowered []int
	old := lowerToIdle
	lowerToIdle = func(pid int) error {
		mu.Lock()
		lowered = append(lowered, pid)
		mu.Unlock()
		return old(pid)
	}
	t.Cleanup(func() { lowerToIdle = old })
	if _, err := cl.Tool(ctx, &ToolRequest{Name: "du", Args: []string{"-sb", site}}); err != nil {
		t.Skipf("du not available: %v", err)
	}
	if len(lowered) != 0 {
		t.Fatalf("a du without idle was lowered: %v", lowered)
	}
	res, err := cl.Tool(ctx, &ToolRequest{Name: "du", Args: []string{"-sb", site}, Idle: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(lowered) != 1 || lowered[0] <= 0 {
		t.Fatalf("the idle du was not lowered: %v", lowered)
	}
	if n, _ := strconv.Atoi(strings.Fields(res.Output)[0]); res.ExitCode != 0 || n < 5000 {
		t.Fatalf("idle du: %+v", res)
	}
	// Refused before anything runs: another tool at the idle priority.
	if _, err := cl.Tool(ctx, &ToolRequest{Name: "sshd", Args: []string{"-T"}, Idle: true}); agentStatus(err) != 403 {
		t.Fatalf("sshd at the idle priority: %v", err)
	}
}
