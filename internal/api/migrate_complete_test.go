package api

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/agent/agenttest"
	"monopanel/internal/store"
)

// A move takes a stream for the whole of a home or a database only when the
// tool on the source ended well. mysqldump that dies on a broken view leaves
// valid SQL behind, tar that could not read a directory a well-formed archive:
// neither may arrive as "moved".

const brokenView = "mysqldump: Couldn't execute 'SHOW FIELDS FROM `m_view`': View 'shopdb.m_view' references invalid table(s) (1356)"

// homeDir is where the files of gnuTar lie in a home.
const homeDir = "./data/www/"

// longDump is a dump longer than what the source keeps back, without its last
// line.
func longDump() string {
	return "-- MySQL dump 10.13  Distrib 8.4.11-11\n" + strings.Repeat("INSERT INTO `a_first` VALUES (1,'"+strings.Repeat("x", 90)+"');\n", 2000)
}

// gnuTar is an archive as GNU tar writes it: filled up to records of 10240
// bytes behind the end mark. Without end it stops where the end mark begins,
// between two members. Its files lie in dir and hold zeros, as the mark does.
func gnuTar(t *testing.T, end bool, dir string, sizes ...int) string {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for i, n := range sizes {
		if err := tw.WriteHeader(&tar.Header{Name: dir + "f" + string(rune('a'+i)), Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(n)}); err != nil {
			t.Fatal(err)
		}
		tw.Write(make([]byte, n)) //nolint:errcheck // a bytes.Buffer
	}
	if err := tw.Flush(); err != nil {
		t.Fatal(err)
	}
	if end {
		buf.Write(make([]byte, 1024))
		buf.Write(make([]byte, (10240-buf.Len()%10240)%10240))
	}
	return buf.String()
}

// sourceWithDatabase is a panel that gives the account alex away, with the
// database shopdb; the token is the grant for it.
func sourceWithDatabase(t *testing.T) (*siteFixture, string) {
	t.Helper()
	f := newSiteFixture(t)
	owner, err := f.db.GetUserByLogin(f.ctx, "alex")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.CreateDatabase(f.ctx, &store.Database{UserID: owner.ID, Name: "shopdb", Charset: "utf8mb4", Collation: "utf8mb4_0900_ai_ci"}); err != nil {
		t.Fatal(err)
	}
	var grant struct {
		Token string `json:"token"`
	}
	f.call(http.MethodPost, "/migrate/grant", map[string]any{"scope": "user:alex", "hours": 1, "current_password": "secret-password"}, http.StatusCreated, &grant)
	return f, grant.Token
}

// What the source's answer looks like from outside: to a receiver of 0.9.16 or
// older (no trailers asked for) and to this one.
func TestMigrationSourceTellsAFailedTool(t *testing.T) {
	const dumpPath, filesPath = "/migrate/dump?scope=user:alex&db=shopdb", "/migrate/files?scope=user:alex&part=home"
	f, token := sourceWithDatabase(t)
	var journal bytes.Buffer
	f.s.log = slog.New(slog.NewTextHandler(&journal, nil))
	get := func(path string, trailers bool) (*http.Response, string, error) {
		t.Helper()
		req, _ := http.NewRequestWithContext(f.ctx, http.MethodGet, f.ts.URL+"/api/v1"+path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		if trailers {
			req.Header.Set("TE", "trailers")
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		return res, string(body), err
	}
	whole := longDump() + agenttest.DumpEnd
	archive := gnuTar(t, true, homeDir, 300<<10, 5000)
	for _, c := range []struct {
		name, tool, path, out string
		end                   agent.StreamResponse
		// how the answer ends: whole, cut (after a 200), refused (502)
		want string
	}{
		{"a whole dump", "mysqldump", dumpPath, whole, agent.StreamResponse{}, "whole"},
		{"a short dump", "mysqldump", dumpPath, "-- MySQL dump\n" + agenttest.DumpEnd, agent.StreamResponse{}, "whole"},
		{"mysqldump dies late", "mysqldump", dumpPath, longDump(), agent.StreamResponse{ExitCode: 2, Output: brokenView}, "cut"},
		{"mysqldump dies right after the first byte went out", "mysqldump", dumpPath, strings.Repeat("-", 2*10240+1), agent.StreamResponse{ExitCode: 2, Output: brokenView}, "cut"},
		{"mysqldump goes on past the error (force)", "mysqldump", dumpPath, whole, agent.StreamResponse{ExitCode: 2, Output: brokenView}, "cut"},
		{"mysqldump dies at once", "mysqldump", dumpPath, "-- MySQL dump\n", agent.StreamResponse{ExitCode: 2, Output: brokenView}, "refused"},
		{"mysqldump cannot start", "mysqldump", dumpPath, "", agent.StreamResponse{ExitCode: 2, Output: brokenView}, "refused"},
		{"a whole archive", "tar", filesPath, archive, agent.StreamResponse{}, "whole"},
		{"files changed under tar", "tar", filesPath, archive, agent.StreamResponse{ExitCode: 1}, "whole"},
		{"tar cannot read a file", "tar", filesPath, archive, agent.StreamResponse{ExitCode: 2, Output: brokenView}, "cut"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f.agent.StreamOutput[c.tool], f.agent.StreamExit[c.tool] = c.out, c.end
			for _, trailers := range []bool{false, true} {
				journal.Reset()
				res, body, err := get(c.path, trailers)
				if c.want == "refused" {
					if res.StatusCode != http.StatusBadGateway || !strings.Contains(body, "(1356)") {
						t.Errorf("trailers %v: %s %s", trailers, res.Status, body)
					}
					continue
				}
				if res.StatusCode != http.StatusOK {
					t.Fatalf("trailers %v: %s %s", trailers, res.Status, body)
				}
				if c.want == "whole" {
					if err != nil || body != c.out {
						t.Errorf("trailers %v: %d of %d bytes, %v", trailers, len(body), len(c.out), err)
					}
					if got := res.Trailer.Get("X-Exit-Code"); trailers && got != string(rune('0'+c.end.ExitCode)) || !trailers && got != "" {
						t.Errorf("trailers %v: exit code %q", trailers, got)
					}
					continue
				}
				// The end mark never leaves, and the answer has no clean end —
				// or the trailer that says why.
				if len(body) == 0 || len(body) > len(c.out)-10240 || strings.Contains(body, "Dump completed") {
					t.Errorf("trailers %v: %d of %d bytes went out", trailers, len(body), len(c.out))
				}
				if !trailers && err == nil {
					t.Error("a clean end of a failed stream")
				}
				if trailers && (err != nil || res.Trailer.Get("X-Exit-Code") != "2" || !strings.Contains(res.Trailer.Get("X-Error"), "(1356)")) {
					t.Errorf("trailer: %v, %v", res.Trailer, err)
				}
				if !strings.Contains(journal.String(), "(1356)") {
					t.Errorf("the source's log: %s", journal.String())
				}
			}
		})
	}
}

// A mail domain no message ever came to has no directory: the answer is an
// archive of nothing, not a failure.
func TestMigrationSourceOfAMailDomainWithoutMail(t *testing.T) {
	f, token := sourceWithDatabase(t)
	owner, _ := f.db.GetUserByLogin(f.ctx, "alex")
	if err := f.db.CreateMailDomain(f.ctx, &store.MailDomain{UserID: owner.ID, Name: "new.example.org", Active: true}); err != nil {
		t.Fatal(err)
	}
	f.agent.StreamOutput["tar"], f.agent.StreamExit["tar"] = "", agent.StreamResponse{ExitCode: 2, Output: "tar: no such directory"}
	src := &migrateHTTP{base: f.ts.URL + "/api/v1", token: token, http: http.DefaultClient}
	read := func() error {
		body, err := src.files(f.ctx, migrateFilesRequest{scope: "user:alex", part: "mail", domain: "new.example.org"})
		if err != nil {
			return err
		}
		defer body.Close()
		clean, _, done := migrateTar(body, true, mailBase+"/new.example.org")
		_, err = io.Copy(io.Discard, clean)
		<-done
		return err
	}
	if err := read(); err != nil {
		t.Errorf("no directory: %v", err)
	}
	// A mail store moved to another disk with a symlink the agent does not
	// go through: whether there is mail is not known, and tar has to say so.
	f.agent.StatLinks[mailBase] = "/srv/mail"
	if err := read(); err == nil {
		t.Error("the mail could not be got at, and nobody says so")
	}
	delete(f.agent.StatLinks, mailBase)
	f.agent.Stat[mailBase+"/new.example.org"] = true
	if err := read(); err == nil {
		t.Error("tar failed on a directory that is there, and nobody says so")
	}
}

// Both halves together: what the tool on the source says ends up in the error
// of the job here, with the name of what is incomplete.
func TestMigrationBetweenPanelsFailsWithItsTools(t *testing.T) {
	fakeUnixAccounts(t)
	for _, c := range []struct {
		name, tool, out string
		end             agent.StreamResponse
		status          string
		errs, log       []string
		never           string
	}{
		{"mysqldump dies late", "mysqldump", longDump(), agent.StreamResponse{ExitCode: 2, Output: brokenView}, store.JobFailed,
			[]string{"account alex2 moved incompletely", "INCOMPLETE here", "database shopdb (on the source mysqldump exited with 2: " + brokenView + ")", "mp user rm alex2 --purge"},
			[]string{"database shopdb: INCOMPLETE here", "on the source mysqldump exited with 2: " + brokenView}, "database shopdb moved"},
		{"mysqldump dies at once", "mysqldump", "", agent.StreamResponse{ExitCode: 2, Output: brokenView}, store.JobFailed,
			[]string{"INCOMPLETE here", "database shopdb (", brokenView}, []string{"mysqldump exited with 2: " + brokenView}, "database shopdb moved"},
		{"tar cannot read a file", "tar", gnuTar(t, true, homeDir, 300<<10), agent.StreamResponse{ExitCode: 2, Output: "tar: ./data/www/x: Cannot open: Input/output error"}, store.JobFailed,
			[]string{"the home of alex did not arrive whole", "on the source tar exited with 2: tar: ./data/www/x: Cannot open: Input/output error", "no databases and no sites", "mp user rm alex2 --purge"}, nil, "home: files unpacked"},
		{"files changed under tar", "tar", gnuTar(t, true, homeDir, 300<<10), agent.StreamResponse{ExitCode: 1}, store.JobDone,
			nil, []string{"home: files unpacked", "warning: home: some files changed", "database shopdb moved together with its accounts"}, "INCOMPLETE"},
		{"all is well", "tar", gnuTar(t, true, homeDir, 300<<10), agent.StreamResponse{}, store.JobDone,
			nil, []string{"home: files unpacked", "database shopdb moved together with its accounts"}, "warning: home"},
	} {
		t.Run(c.name, func(t *testing.T) {
			source, token := sourceWithDatabase(t)
			source.agent.StreamOutput[c.tool], source.agent.StreamExit[c.tool] = c.out, c.end
			target := newSiteFixture(t)
			target.installDB()
			var ref struct {
				JobID int64 `json:"job_id"`
			}
			target.call(http.MethodPost, "/migrate/run", map[string]any{"source": source.ts.URL, "token": token, "scope": "user:alex", "as": "alex2"}, http.StatusAccepted, &ref)
			job := target.waitJob(ref.JobID)
			checkMoveJob(t, job, c.status, c.errs, c.log, c.never)
		})
	}
}

// checkMoveJob compares a finished move with what a test expects of it.
func checkMoveJob(t *testing.T, job *store.Job, status string, errs, log []string, never string) {
	t.Helper()
	if job.Status != status {
		t.Errorf("job: %s, want %s: %s\n%s", job.Status, status, job.Error, job.Log)
	}
	for _, want := range errs {
		if !strings.Contains(job.Error, want) {
			t.Errorf("the job's error lacks %q: %s", want, job.Error)
		}
	}
	for _, want := range log {
		if !strings.Contains(job.Log, want) {
			t.Errorf("the job's log lacks %q:\n%s", want, job.Log)
		}
	}
	if never != "" && strings.Contains(job.Log, never) {
		t.Errorf("the job's log says %q:\n%s", never, job.Log)
	}
}

// A source of 0.9.16 or older ends every stream cleanly, whatever its tool
// did, and says nothing in a trailer: the end marks decide.
func TestMigrationFromAnOldSourceNeedsTheEndMarks(t *testing.T) {
	half := gnuTar(t, true, homeDir, 5000)[:3000]
	cut, whole, empty := gnuTar(t, false, homeDir, 5000, 4096), gnuTar(t, true, homeDir, 5000, 4096), ""
	for _, c := range []struct {
		name       string
		home       *string
		dump       string
		dumpBreaks bool
		status     string
		errs, log  []string
		never      string
	}{
		{"whole streams", &whole, "CREATE TABLE t (id int);\n", false, store.JobDone, nil, []string{"home: files unpacked", "database evil_db moved together with its accounts", "the source did not take its token back", "mp token revoke <id> on the source"}, "INCOMPLETE"},
		{"a dump without its last line", &whole, "CREATE TABLE a_first (id int);\n", true, store.JobFailed,
			[]string{"moved incompletely", "INCOMPLETE here", "database evil_db"}, []string{"database evil_db: INCOMPLETE here", "breaks off before its last line (-- Dump completed)"}, "its token"}, // the next try needs it
		{"an empty dump", &whole, "", true, store.JobFailed, []string{"INCOMPLETE here", "database evil_db"}, nil, "database evil_db moved"},
		{"the last line only as data", &whole, "INSERT INTO `t` VALUES ('\\n-- Dump completed on 2026-12-22');\n", true, store.JobFailed, []string{"INCOMPLETE here"}, nil, "database evil_db moved"},
		{"an archive cut between two members", &cut, "", false, store.JobFailed, []string{"the home of evil did not arrive whole", "breaks off before its end"}, nil, "home: files unpacked"},
		{"an archive cut inside a member", &half, "", false, store.JobFailed, []string{"the home of evil did not arrive whole", "breaks off before its end"}, nil, "home: files unpacked"},
		{"no archive at all", &empty, "", false, store.JobFailed, []string{"the home of evil did not arrive whole", "sent nothing in place of an archive"}, nil, "home: files unpacked"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newMigrationTarget(t)
			src := newFakeMonoPanel(t)
			src.plan, src.state = evilBundle(t, false, false), evilBundle(t, false, true)
			src.home, src.dump, src.dumpBreaks = c.home, c.dump, c.dumpBreaks
			var ref struct {
				JobID int64 `json:"job_id"`
			}
			f.call(http.MethodPost, "/migrate/run", src.request(), http.StatusAccepted, &ref)
			checkMoveJob(t, f.waitJob(ref.JobID), c.status, c.errs, c.log, c.never)
		})
	}
}

// Several databases that failed: all are named, with the reason of the first.
func TestFailedDatabasesNamesThemAll(t *testing.T) {
	var f failedDatabases
	f.add("a", errors.New("one\nreason"))
	if got := f.String(); got != "database a (one / reason)" {
		t.Error(got)
	}
	f.add("b", errors.New("another"))
	if got := f.String(); got != "databases a, b (a: one / reason)" {
		t.Error(got)
	}
}

// A stream that stops because of this server is not put down to the source,
// which is still sending: its log has nothing, and the move does not wait for
// what it sends next.
func TestMigrationDoesNotBlameTheSourceForThisServer(t *testing.T) {
	for _, c := range []struct{ tool, path, sent, says, err string }{
		{"tar", "/api/v1/migrate/files", gnuTar(t, true, homeDir, 300<<10)[:200<<10], "tar: No space left on device", "the home of evil did not arrive whole: tar: tar: No space left on device"},
		{"mysql", "/api/v1/migrate/dump", longDump(), "ERROR 1114 (HY000) at line 3: The table 'a_first' is full", "database evil_db (mysql: ERROR 1114"},
	} {
		t.Run(c.tool, func(t *testing.T) {
			f := newMigrationTarget(t)
			f.agent.StreamQuits[c.tool] = c.says
			src := newFakeMonoPanel(t)
			src.plan, src.state = evilBundle(t, false, false), evilBundle(t, false, true)
			slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != c.path {
					src.ts.Config.Handler.ServeHTTP(w, r)
					return
				}
				io.WriteString(w, c.sent) //nolint:errcheck // test double
				w.(http.Flusher).Flush()
				<-r.Context().Done() // the rest takes its time
			}))
			t.Cleanup(slow.Close)
			req := src.request()
			req["source"] = slow.URL
			var ref struct {
				JobID int64 `json:"job_id"`
			}
			f.call(http.MethodPost, "/migrate/run", req, http.StatusAccepted, &ref)
			checkMoveJob(t, f.waitJob(ref.JobID), store.JobFailed, []string{c.err}, nil, "the source broke the stream off")
		})
	}
}

// The same over ssh: a session closed here ends its command, which says
// nothing about the command.
func TestSSHStreamClosedHere(t *testing.T) {
	remote := newFakeSSH(t)
	hold := make(chan struct{})
	t.Cleanup(func() { close(hold) })
	remote.handler = func(string) (string, int) { <-hold; return "", 0 }
	body, err := remote.dial(t.Context()).stream(t.Context(), "tar -cf - www")
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan error, 1)
	go func() {
		_, err := io.ReadAll(body)
		got <- err
	}()
	time.Sleep(50 * time.Millisecond) // the read waits for the command
	body.Close()
	if err := <-got; !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("the read ended with %v", err)
	}
}

// Over ssh the exit status of the tool itself decides: no pipeline hides it,
// and an archive that is whole but lacks what tar could not read is a failure.
func TestMigrationFromFastpanelFailsWithItsTools(t *testing.T) {
	fakeUnixAccounts(t)
	rows := buildFastpanelDB(t,
		`INSERT INTO panel_account VALUES (7, 'shop', '/var/www/shop/data', 0, 0)`,
		`INSERT INTO site VALUES (11, 'good.example.com', '/var/www/shop/data/www/good.example.com', 1, 1, NULL, 'active', 0, 7)`,
		`INSERT INTO website_backends VALUES (1, 11, 1, 'php_fpm', '84', 'php', '127.0.0.1', 3025)`,
		`INSERT INTO db VALUES (5, 'good_db', 7)`,
		`INSERT INTO database_user VALUES (9, 'shop_u', 7)`,
		`INSERT INTO datbases_users VALUES (1, 9, 5)`,
	)
	archive := tarOf(t, map[string]string{"data/www/good.example.com/index.php": "<?php\n"})
	dump := "-- dump\nCREATE TABLE a_first (id int);\n"
	for _, c := range []struct {
		name      string
		tarCode   int
		dumpOut   string
		dumpCode  int
		status    string
		errs, log []string
		never     string
	}{
		{"whole streams", 0, dump + agenttest.DumpEnd, 0, store.JobDone, nil, []string{"home: files unpacked", "database good_db moved"}, "warning: home"},
		{"mysqldump fails", 0, dump, 2, store.JobFailed, []string{"INCOMPLETE here", "database good_db (on the source mysqldump exited with 2: fake: exit 2)", "mp user rm shop --purge"},
			[]string{"database good_db: INCOMPLETE here", "on the source mysqldump exited with 2: fake: exit 2"}, "database good_db moved"},
		{"no mysqldump there", 0, "", 127, store.JobFailed, []string{"INCOMPLETE here", "database good_db"}, []string{"on the source mysqldump exited with 127"}, "database good_db moved"},
		{"mysqldump writes no last line", 0, dump, 0, store.JobFailed, []string{"INCOMPLETE here", "database good_db"}, []string{"breaks off before its last line"}, "database good_db moved"},
		{"tar misses a directory", 2, dump + agenttest.DumpEnd, 0, store.JobFailed, []string{"the home of shop did not arrive whole", "on the source tar exited with 2: fake: exit 2"}, nil, "home: files unpacked"},
		{"files changed under tar", 1, dump + agenttest.DumpEnd, 0, store.JobDone, nil, []string{"home: files unpacked", "warning: home: some files changed", "database good_db moved"}, "INCOMPLETE"},
	} {
		t.Run(c.name, func(t *testing.T) {
			remote := newFakeSSH(t)
			remote.files[fastpanelDB] = "binary"
			remote.answers["php -r"] = "8.4"
			remote.answers["getent passwd 'shop'"] = "shop:x:1001:1001::/var/www/shop/data:/usr/sbin/nologin\n"
			remote.answers["getent shadow 'shop'"] = "shop:$y$j9T$shophash:19000::::::\n"
			remote.answers["hostname"] = "fp.example.net\n"
			mysqlAnswers(remote, "1024")
			base := remote.handler
			remote.handler = func(cmd string) (string, int) {
				switch {
				case strings.HasPrefix(cmd, "python3 "):
					return rows, 0
				case strings.HasPrefix(cmd, "tar "):
					// A shell's "tar … || [ $? -eq 1 ]" and "mysqldump … | sed"
					// answer with the status of what comes last.
					if strings.Contains(cmd, "|| [ $? -eq 1 ]") && c.tarCode == 1 {
						return archive, 0
					}
					return archive, c.tarCode
				case strings.HasPrefix(cmd, "mysqldump "):
					if strings.Contains(cmd, " | sed ") {
						return c.dumpOut, 0
					}
					return c.dumpOut, c.dumpCode
				}
				return base(cmd)
			}
			target := newSiteFixture(t)
			target.installDB()
			var mu sync.Mutex
			var sql []string
			target.agent.ToolHook = func(req agent.ToolRequest) *agent.ToolResponse {
				if req.Name == "mysql" {
					mu.Lock()
					sql = append(sql, req.Stdin)
					mu.Unlock()
				}
				return nil
			}
			var ref struct {
				JobID int64 `json:"job_id"`
			}
			target.call(http.MethodPost, "/migrate/run", map[string]any{"panel": "fastpanel", "source": "root@" + remote.addr, "password": remote.password, "host_key": remote.fingerprint, "scope": "user:shop"}, http.StatusAccepted, &ref)
			job := target.waitJob(ref.JobID)
			checkMoveJob(t, job, c.status, c.errs, c.log, c.never)
			mu.Lock()
			defer mu.Unlock()
			// Whatever became of the dump, its account has its own sign-in back.
			if all := strings.Join(sql, "\n"); strings.Contains(all, "CREATE USER 'shop_u'") && !strings.Contains(all, "ALTER USER 'shop_u'@'localhost' IDENTIFIED WITH mysql_native_password AS") {
				t.Errorf("the account keeps auth_socket:\n%s", all)
			}
			// The site is here even when its database is not whole.
			if _, err := target.db.GetSiteByDomain(target.ctx, "good.example.com"); (err == nil) != (c.tarCode != 2) {
				t.Errorf("site: %v", err)
			}
		})
	}
}

// The filter's own reading of the end of an archive: zeros of a file, taken or
// left out, are no end mark, and what follows the mark is only padding.
func TestMigrateTarEnd(t *testing.T) {
	run := func(r io.Reader) ([]byte, error) {
		clean, st, done := migrateTar(r, false, "/var/www/u")
		out, err := io.ReadAll(clean)
		<-done
		if (err == nil) != (st.err == nil) {
			t.Errorf("the reader says %v, the filter %v", err, st.err)
		}
		return out, err
	}
	for name, c := range map[string]struct {
		in   string
		want string
	}{
		"whole":                         {gnuTar(t, true, homeDir, 4096), ""},
		"whole, no padding":             {gnuTar(t, false, homeDir, 4096) + strings.Repeat("\x00", 1024), ""},
		"empty archive":                 {agenttest.EmptyTar, ""},
		"no end mark":                   {gnuTar(t, false, homeDir, 4096), "breaks off"},
		"half an end mark":              {gnuTar(t, false, homeDir, 4096) + strings.Repeat("\x00", 512), "breaks off"},
		"cut in the data":               {gnuTar(t, true, homeDir, 4096)[:2000], "breaks off"},
		"cut in a header":               {gnuTar(t, true, homeDir, 4096)[:100], "breaks off"},
		"nothing":                       {"", "sent nothing"},
		"not an archive":                {strings.Repeat("x", 1024), "the source's archive: "},
		"a member left out, whole":      {gnuTar(t, true, "/etc/", 4096), ""},
		"a member left out, no end":     {gnuTar(t, false, "/etc/", 4096), "breaks off"},
		"an end mark and then a header": {agenttest.EmptyTar + gnuTar(t, true, homeDir, 10), ""},
	} {
		out, err := run(iotest.DataErrReader(strings.NewReader(c.in)))
		if c.want == "" {
			if err != nil || len(out) < 1024 || len(bytes.Trim(out[len(out)-1024:], "\x00")) != 0 {
				t.Errorf("%s: %v, %d bytes", name, err, len(out))
			}
		} else if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}
