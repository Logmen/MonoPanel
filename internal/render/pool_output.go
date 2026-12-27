package render

import "regexp"

// poolOutputRe is a pool's catch_workers_output, whatever it says.
var poolOutputRe = regexp.MustCompile(`(?m)^[ \t]*catch_workers_output[ \t]*=[^\n]*`)

// PoolOutputOff is a php-fpm configuration whose workers write nothing into
// the master: with catch_workers_output on, as the built-in template had it
// up to 0.8.19 and an override copied from that one has it still, a worker
// of the pool gets root through the master (CVE-2026-129291), and the agent
// writes no such pool.
func PoolOutputOff(conf string) string {
	return poolOutputRe.ReplaceAllString(conf, "catch_workers_output = no")
}
