package api

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"regexp"
	"sync"
)

// A dump is SQL of the source's choosing, and the mysql client that loads it
// runs as root here. Three things keep it to its own database:
//
//   - --binary-mode: the client's own commands (\! runs a shell, source reads
//     a file, tee writes one) stop working in piped input; only the delimiter
//     and charset commands of mysqldump's output remain;
//   - --local-infile=0: LOAD DATA LOCAL INFILE cannot have the client read a
//     file of this host into the database;
//   - the dump is loaded as an account of the database itself, which may do
//     anything inside it and nothing outside (see loadDump): no other
//     database (its grant names this one literally, see grantDB), no CREATE
//     USER, no GRANT, no SET GLOBAL.
//
// dumpFilter adapts what mysqldump writes to that account: a DEFINER naming
// another account (root, often) needs a privilege the account must not have,
// so every DEFINER becomes CURRENT_USER, which is the database's account; the
// session binlog and GTID lines a GTID-enabled source adds need SUPER and do
// nothing for a fresh database, so they are dropped. NO_AUTO_CREATE_USER, which
// a 5.x server writes into the sql_mode of every routine and trigger and MySQL
// 8 refuses the whole dump over, goes too. The filter is not what keeps the
// dump in its database — the account is — so a clause it misses only fails the
// load. Table data passes as it is: a row may hold any of these words.
//
// It also decides whether the dump is whole (verdict): mysqldump ends the
// statement it is in before it reports an error, so a dump cut short by its own
// failure loads without a complaint.

var (
	definerRe = regexp.MustCompile("(?i)\\bDEFINER\\s*=\\s*" +
		"(?:`(?:[^`]|``)*`|'(?:[^'\\\\]|\\\\.)*'|\"(?:[^\"\\\\]|\\\\.)*\"|[A-Za-z0-9_$.-]+)" +
		"\\s*@\\s*" +
		"(?:`(?:[^`]|``)*`|'(?:[^'\\\\]|\\\\.)*'|\"(?:[^\"\\\\]|\\\\.)*\"|[A-Za-z0-9_$.%:-]+)")
	binlogLineRe = regexp.MustCompile(`(?i)^\s*SET\s+@@(?:SESSION\.)?SQL_LOG_BIN\s*=`)
	gtidLineRe   = regexp.MustCompile(`(?i)^\s*SET\s+@@GLOBAL\.GTID_PURGED\s*=`)
	dataLineRe   = regexp.MustCompile(`(?i)^\s*(?:INSERT|REPLACE)\s`)
)

// dumpEndMark begins the last line of a dump, which mysqldump and mariadb-dump
// write only when they dumped everything they were asked for; the date after
// it is an option of theirs.
const dumpEndMark = "-- Dump completed"

// dumpLineMax is the longest line the filter looks into: DDL is short, and a
// longer line is table data (an extended INSERT), passed through untouched.
const dumpLineMax = 64 << 10

type dumpFilter struct {
	// mu: the agent may answer before it took the whole dump (mysql failed),
	// and the http transport still reads here for a moment then.
	mu  sync.Mutex
	r   *bufio.Reader
	buf []byte
	out []byte
	err error
	// long: inside a line longer than dumpLineMax.
	long bool
	// gtid: inside a SET @@GLOBAL.GTID_PURGED that spans lines.
	gtid bool
	// data: the line before was table data; mariadb-dump writes each row on a
	// line of its own below the INSERT.
	data bool
	// last is the beginning of the last line that is not blank, enough of it
	// to know dumpEndMark by.
	last []byte
	// definers counts the DEFINER clauses rewritten, dropped the lines left out.
	definers, dropped int
}

func newDumpFilter(r io.Reader) *dumpFilter {
	return &dumpFilter{r: bufio.NewReaderSize(r, dumpLineMax)}
}

// verdict is why the dump is not whole, nil when the source ended its stream
// well and the last line is mysqldump's own.
func (f *dumpFilter) verdict() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case f.err == nil, errors.Is(f.err, io.ErrClosedPipe):
		return errDumpUnread
	case !errors.Is(f.err, io.EOF):
		return f.err
	case !bytes.HasPrefix(f.last, []byte(dumpEndMark)):
		return errDumpCut
	}
	return nil
}

var (
	errDumpUnread = errors.New("mysql stopped reading before the end of the dump")
	errDumpCut    = errors.New("the source's dump breaks off before its last line (" + dumpEndMark + "): mysqldump failed there or the connection was lost; a MonoPanel source has the reason in its log (journalctl -u monopanel-api)")
)

func (f *dumpFilter) Read(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for len(f.out) == 0 && f.err == nil {
		chunk, err := f.r.ReadSlice('\n')
		partial := errors.Is(err, bufio.ErrBufferFull)
		if err != nil && !partial {
			f.err = err
		}
		if len(chunk) > 0 {
			if !f.long && len(bytes.TrimSpace(chunk)) > 0 {
				f.last = append(f.last[:0], chunk[:min(len(chunk), len(dumpEndMark))]...)
			}
			f.buf = append(f.buf[:0], chunk...)
			f.out = f.line(f.buf, partial)
		}
	}
	if len(f.out) == 0 {
		return 0, f.err
	}
	n := copy(p, f.out)
	f.out = f.out[n:]
	return n, nil
}

// line filters one line, or one piece of a line too long to look into.
func (f *dumpFilter) line(l []byte, partial bool) []byte {
	if f.long || partial {
		f.long = partial
		return l
	}
	if f.gtid {
		f.gtid = !bytes.HasSuffix(bytes.TrimRight(l, " \t\r\n"), []byte(";"))
		return nil
	}
	f.data = dataLineRe.Match(l) || f.data && bytes.HasPrefix(l, []byte("("))
	switch {
	case f.data:
		return l
	case binlogLineRe.Match(l):
		f.dropped++
		return nil
	case gtidLineRe.Match(l):
		f.dropped++
		f.gtid = !bytes.HasSuffix(bytes.TrimRight(l, " \t\r\n"), []byte(";"))
		return nil
	}
	if n := len(definerRe.FindAllIndex(l, -1)); n > 0 {
		f.definers += n
		l = definerRe.ReplaceAll(l, []byte("DEFINER=CURRENT_USER"))
	}
	if bytes.Contains(l, []byte("NO_AUTO_CREATE_USER")) {
		for _, r := range [][2]string{{"NO_AUTO_CREATE_USER,", ""}, {",NO_AUTO_CREATE_USER", ""}, {"'NO_AUTO_CREATE_USER'", "''"}} {
			l = bytes.ReplaceAll(l, []byte(r[0]), []byte(r[1]))
		}
	}
	return l
}
