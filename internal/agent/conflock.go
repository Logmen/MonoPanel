package agent

import (
	"context"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// A check of a configuration reads the whole of it, not only the files of
// the call that runs it: nginx -t reads every site's, and nginx's master
// reads them again at the reload. Two calls at the same moment would answer
// for each other's files: while one has in place what its check is about to
// refuse, the other's check fails on it, or has passed a moment before and
// the master refuses the reload; and a rollback would put back what was
// there before both. So a call that writes or removes configuration holds
// its lock from before the first write until the new files are in use or the
// old ones back, and one that only has it read — a check alone, a restart —
// waits for that lock as well (lockConf).

// confArea is configuration that only its own daemon reads.
type confArea struct {
	name string
	// trees is where its files are, checks are the programs that check it,
	// units the services that read it.
	trees, checks, units []string
}

// ownConfAreas have a lock each: a restart of these takes minutes on a busy
// host — MySQL writes its buffer pool out, fail2ban bans every address once
// more, Sphinx loads its indexes —, and no site has to wait for that.
var ownConfAreas = []confArea{
	{"mysql", []string{"/etc/mysql/", "/etc/my.cnf.d/"}, []string{"mysqld", "mariadbd"}, []string{"mysql", "mysqld", "mariadb"}},
	{"fail2ban", []string{"/etc/fail2ban/"}, []string{"fail2ban-client"}, []string{"fail2ban"}},
	{"sphinx", []string{"/etc/sphinx/", "/etc/sphinxsearch/", "/etc/default/sphinxsearch"}, nil, []string{"sphinxsearch", "monopanel-sphinx"}},
}

// commonConf is all the other configuration below /etc. The files of a site
// are nginx's, php-fpm's and Apache's, written, checked and reloaded in one
// call; the rest — mail, ssh, the firewall — is done in a moment.
const commonConf = "common"

// commonConfUnits read it, besides php-fpm, nginx and Apache under all their
// names (rootDaemonTrees).
var commonConfUnits = []string{"ssh", "sshd", "postfix", "postfix@-", "dovecot", "opendkim", "monopanel-firewall"}

// confAreasOf names the configurations a call touches that writes or removes
// paths, runs checks and starts, restarts or reloads units, each once and in
// one order for every call. A path outside /etc is no configuration — the
// tree of a mail domain takes minutes to remove —, and neither is what
// another unit reads.
func confAreasOf(paths []string, checks [][]string, units []string) []string {
	var names []string
	add := func(own func(confArea) bool, common bool) {
		if i := slices.IndexFunc(ownConfAreas, own); i >= 0 {
			names = append(names, ownConfAreas[i].name)
		} else if common {
			names = append(names, commonConf)
		}
	}
	for _, p := range paths {
		p = filepath.Clean(p)
		add(func(a confArea) bool {
			return slices.ContainsFunc(a.trees, func(tree string) bool { return strings.HasPrefix(p, tree) })
		}, below(p, "/etc"))
	}
	for _, argv := range checks {
		add(func(a confArea) bool { return len(argv) > 0 && slices.Contains(a.checks, filepath.Base(argv[0])) }, true)
	}
	for _, u := range units {
		name := strings.TrimSuffix(fullUnit(u), ".service")
		php, logs := rootDaemonTrees(fullUnit(u))
		add(func(a confArea) bool { return slices.Contains(a.units, name) }, php || logs || slices.Contains(commonConfUnits, name))
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// confLocks are the locks of the configurations, by name. Each is a channel
// with room for one, which its holder fills: whoever waits for it is served
// in turn, and no longer than its call lasts.
type confLocks struct {
	mu    sync.Mutex
	locks map[string]chan struct{}
}

func (l *confLocks) of(name string) chan struct{} {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.locks[name] == nil {
		if l.locks == nil {
			l.locks = map[string]chan struct{}{}
		}
		l.locks[name] = make(chan struct{}, 1)
	}
	return l.locks[name]
}

// confWaitTold is how long a call waits for a configuration before the log
// says so: a check and a reload are done in seconds, and whoever looks why
// the panel hangs finds the reason there.
const confWaitTold = 15 * time.Second

// lockConf takes the locks of the configurations confAreasOf names and
// returns what releases them.
func (s *Server) lockConf(ctx context.Context, paths []string, checks [][]string, units []string) (release func(), err error) {
	var held []chan struct{}
	release = func() {
		for _, c := range held {
			<-c
		}
	}
	for _, name := range confAreasOf(paths, checks, units) {
		c := s.confLocks.of(name)
		tell := time.AfterFunc(confWaitTold, func() {
			s.log.Warn("a change of the configuration waits for another one, which is still being applied", "configuration", name, "waited", confWaitTold.String())
		})
		select {
		case c <- struct{}{}:
			tell.Stop()
			held = append(held, c)
		case <-ctx.Done():
			tell.Stop()
			release()
			return nil, &Error{Status: http.StatusServiceUnavailable, Message: "another change of the same configuration was still being applied when the call ended", Output: ctx.Err().Error()}
		}
	}
	return release, nil
}
