package mailpolicy

import (
	"bufio"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
)

// Listening are the addresses the TCP sockets with these inodes listen on,
// read from root/proc/net/tcp and tcp6 (root is "/" but in tests): what a
// process listens on, given the sockets it holds (/proc/<pid>/fd). A socket
// that is connected, or somebody else's, is left out. Nil inodes are every
// listening socket of the host.
func Listening(root string, inodes map[uint64]bool) ([]netip.AddrPort, error) {
	var out []netip.AddrPort
	for _, f := range []string{"proc/net/tcp", "proc/net/tcp6"} {
		fh, err := os.Open(filepath.Join(root, f))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, err
		}
		sc := bufio.NewScanner(fh)
		sc.Buffer(make([]byte, 0, 4096), 1<<20)
		for sc.Scan() {
			// 0A is LISTEN.
			if e, ok := procNetLine(sc.Text()); ok && e.state == "0A" && e.inode != 0 && (inodes == nil || inodes[e.inode]) {
				out = append(out, e.local)
			}
		}
		err = sc.Err()
		_ = fh.Close()
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}
