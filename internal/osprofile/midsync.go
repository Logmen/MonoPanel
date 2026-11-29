package osprofile

import (
	"fmt"
	"strings"
	"time"
)

// MidSyncNote is what a package manager's run that IndexMidSync read at
// every one of its tries met, for the error that ends it: the index files of
// repos did not match their Release file or repomd.xml, at tries over took.
// It names the likely causes without telling one: a mirror in the middle of a
// sync catches up within minutes, which is why the run went again, but a
// caching proxy serving stale index files (apt-cacher-ng, a transparent proxy
// of the network) or a repository whose repomd.xml names files it never
// serves fails the same way and lasts — the administrator of such a host
// looks there, not at the mirror.
func MidSyncNote(repos []string, tries int, took time.Duration) string {
	runs := "1 try"
	if tries > 1 {
		runs = fmt.Sprintf("%d tries over %s", tries, took.Round(time.Second))
	}
	return fmt.Sprintf("the index files of %s did not match their Release file or repomd.xml at %s (a mirror in the middle of a sync, or a proxy serving stale files)",
		strings.Join(repos, ", "), runs)
}
