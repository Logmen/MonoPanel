// Package nft runs nft for the tables the panel keeps besides its firewall's:
// the guards that decide which local user may connect where. They are loaded
// from what root's own code renders, never from a file or a request.
package nft

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// Command is the nft to run; another one in tests.
var Command = func() string {
	if p, err := exec.LookPath("nft"); err == nil {
		return p
	}
	// A shell of an account has no sbin on its PATH, and neither may a unit.
	return "/usr/sbin/nft"
}

// timeout bounds one run: nft answers at once, but for a kernel that takes
// its time over a module.
const timeout = 30 * time.Second

func run(ctx context.Context, stdin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c := exec.CommandContext(ctx, Command(), args...)
	c.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	if stdin != "" {
		c.Stdin = strings.NewReader(stdin)
	}
	out, err := c.CombinedOutput()
	if err != nil {
		if text := strings.TrimSpace(string(out)); text != "" {
			return string(out), fmt.Errorf("nft: %w: %s", err, text)
		}
		return "", fmt.Errorf("nft: %w", err)
	}
	return string(out), nil
}

// Load loads a ruleset, in one transaction.
func Load(ctx context.Context, ruleset string) error {
	_, err := run(ctx, ruleset, "-f", "-")
	return err
}

// Table is an inet table as nft lists it; ok is false when there is none.
func Table(ctx context.Context, name string) (listing string, ok bool, err error) {
	out, err := run(ctx, "", "list", "table", "inet", name)
	if err != nil {
		if missing(out) {
			return "", false, nil
		}
		return "", false, err
	}
	return out, true, nil
}

// Delete takes an inet table away; one that is not there is no error.
func Delete(ctx context.Context, name string) error {
	if out, err := run(ctx, "", "delete", "table", "inet", name); err != nil && !missing(out) {
		return err
	}
	return nil
}

func missing(out string) bool { return strings.Contains(out, "No such file or directory") }
