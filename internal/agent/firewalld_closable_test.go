package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"monopanel/internal/config"
)

// The ports an administrator comes in by stay open whatever the API asks:
// one sshd answers on, the one config.yaml gives the panel, and every port
// while either is not known. Anything else the panel has left may close.
func TestFirewalldClosable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	c := config.Default()
	c.Web.Listen = "[::]:9443"
	if err := c.Save(path); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	s := policyServer(t, alma9)
	s.cfg = cfg
	var unitsErr error
	s.sshdUnits = func(context.Context) ([]int, []string, error) { return nil, []string{"[::]:2222"}, unitsErr }

	for _, tc := range []struct {
		port int
		says string // "" may close
	}{
		{2222, "sshd answers on it"},
		{9443, "the panel is to listen on [::]:9443"},
		{8443, ""},
		{2096, ""},
	} {
		plan, err := s.planTool(&toolCall{name: "firewall-cmd", mode: modeTool, args: []string{"-q", "--permanent", "--remove-port=" + strconv.Itoa(tc.port) + "/tcp"}})
		if err != nil {
			t.Fatalf("%d: %v", tc.port, err)
		}
		if plan.prepare == nil {
			t.Fatalf("%d: closed without asking sshd and config.yaml", tc.port)
		}
		switch err := plan.prepare(); {
		case tc.says == "" && err != nil:
			t.Errorf("%d: %v", tc.port, err)
		case tc.says != "" && (err == nil || !strings.Contains(err.Error(), tc.says)):
			t.Errorf("%d: %v, want %q", tc.port, err, tc.says)
		}
	}

	unitsErr = errors.New("systemd does not answer")
	if err := s.firewalldClosable(8443); err == nil || !strings.Contains(err.Error(), "which port sshd answers on is not known") {
		t.Errorf("sshd's port not known: %v", err)
	}
	unitsErr = nil
	if err := os.WriteFile(path, []byte("web: ["), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.firewalldClosable(8443); err == nil || !strings.Contains(err.Error(), "which port the panel is to listen on is not known") {
		t.Errorf("config.yaml not readable: %v", err)
	}
}
