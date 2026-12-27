package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"

	"monopanel/internal/apitypes"
	"monopanel/internal/client"
	"monopanel/internal/termsafe"
)

func filesCmd() *cobra.Command {
	c := &cobra.Command{Use: "files", Short: T("файлы клиентов (выполняются от имени клиента через helper)", "clients' files (operations run as the client through the helper)")}
	var user string
	c.PersistentFlags().StringVar(&user, "user", "", T("владелец файлов (обязателен для администратора; обычная учётная запись может указать только себя)", "owner of the files (required for an administrator; an ordinary account may name only itself)"))
	ls := &cobra.Command{Use: "ls [path]", Short: T("список каталога (пути относительно домашнего каталога)", "list a directory (paths are relative to the home directory)"), Args: cobra.MaximumNArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		p := "/"
		if len(args) == 1 {
			p = args[0]
		}
		l, err := cl.FilesList(cmd.Context(), user, p)
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(l)
		}
		rows := make([][]string, 0, len(l.Entries))
		for _, e := range l.Entries {
			name := e.Name
			if e.Type == "dir" {
				name += "/"
			} else if e.Type == "symlink" {
				name += " -> " + e.Target
			}
			mtime := e.ModTime
			if len(mtime) > 16 {
				mtime = mtime[:16]
			}
			rows = append(rows, []string{e.Mode, humanBytes(uint64(e.Size)), mtime, name})
		}
		fmt.Fprintf(os.Stderr, "%s:%s (%s)\n", l.User, l.Path, l.Home)
		table([]string{"MODE", "SIZE", "MTIME", "NAME"}, rows)
		return nil
	}}
	op := func(name, short string, nargs cobra.PositionalArgs, build func(args []string) apitypes.FileOpRequest) *cobra.Command {
		return &cobra.Command{Use: name, Short: short, Args: nargs, RunE: func(cmd *cobra.Command, args []string) error {
			cl, err := newClient()
			if err != nil {
				return err
			}
			req := build(args)
			req.User = user
			res, err := cl.FilesOp(cmd.Context(), req)
			if err != nil {
				return err
			}
			if g.json {
				return printJSON(res)
			}
			switch {
			case res.Extract != nil:
				fmt.Println(extractSummary(res.Extract))
			case res.Value != nil:
				fmt.Println(*res.Value)
			}
			return nil
		}}
	}
	mkdir := op("mkdir <path>", T("создать каталог", "create a directory"), cobra.ExactArgs(1), func(a []string) apitypes.FileOpRequest { return apitypes.FileOpRequest{Op: "mkdir", Path: a[0]} })
	var force bool
	touch := op("touch <path>", T("создать пустой файл (если файл уже есть — ошибка; --force его опустошает)", "create an empty file (an existing one is an error; --force empties it)"), cobra.ExactArgs(1), func(a []string) apitypes.FileOpRequest {
		return apitypes.FileOpRequest{Op: "touch", Path: a[0], Force: force}
	})
	touch.Flags().BoolVar(&force, "force", false, T("опустошить существующий файл", "empty an existing file"))
	rm := op("rm <path>...", T("удалить файлы или каталоги", "delete files or directories"), cobra.MinimumNArgs(1), func(a []string) apitypes.FileOpRequest {
		return apitypes.FileOpRequest{Op: "rm", Path: a[0], Paths: a[1:]}
	})
	mv := op("mv <src> <dst>", T("переместить/переименовать", "move or rename"), cobra.ExactArgs(2), func(a []string) apitypes.FileOpRequest {
		return apitypes.FileOpRequest{Op: "mv", Path: a[0], Dest: a[1]}
	})
	chmod := op("chmod <mode> <path>", T("права, например 644", "change permissions, for example 644"), cobra.ExactArgs(2), func(a []string) apitypes.FileOpRequest {
		return apitypes.FileOpRequest{Op: "chmod", Mode: a[0], Path: a[1]}
	})
	extract := op("extract <archive> <dest>", T("распаковать zip / tar.gz", "extract a zip / tar.gz"), cobra.ExactArgs(2), func(a []string) apitypes.FileOpRequest {
		return apitypes.FileOpRequest{Op: "extract", Path: a[0], Dest: a[1]}
	})
	size := op("size <path>", T("размер каталога в байтах", "directory size in bytes"), cobra.ExactArgs(1), func(a []string) apitypes.FileOpRequest { return apitypes.FileOpRequest{Op: "size", Path: a[0]} })
	var getForce bool
	get := &cobra.Command{Use: "get <remote> [local]", Short: T("скачать файл (local по умолчанию — имя файла, '-' = stdout)", "download a file (local defaults to the file name, '-' = stdout)"), Args: cobra.RangeArgs(1, 2), RunE: func(cmd *cobra.Command, args []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		f, err := onceThereIsAPlace(cmd.Context(), func() (*client.Download, error) {
			return cl.FileDownload(cmd.Context(), user, args[0])
		}, func() bool { return true })
		if err != nil {
			return err
		}
		defer f.Close() //nolint:errcheck // the panel's answer
		local := args[0][strings.LastIndex(args[0], "/")+1:]
		if len(args) == 2 {
			local = args[1]
		}
		if local == "-" {
			_, err = io.Copy(os.Stdout, f)
			return downloadBroke(err)
		}
		// The name may be the account's choice (.bashrc, .ssh/…): an existing
		// local file is replaced only when asked.
		err = saveDownload(local, f, getForce)
		if errors.Is(err, fs.ErrExist) {
			return &exitError{code: 2, msg: fmt.Sprintf(T("%s уже есть: укажите другое имя или --force", "%s already exists: name another file or use --force"), local)}
		}
		return downloadBroke(err)
	}}
	get.Flags().BoolVar(&getForce, "force", false, T("перезаписать существующий локальный файл", "overwrite an existing local file"))
	put := &cobra.Command{Use: "put <local> <remote>", Short: T("загрузить файл ('-' = stdin; пустой локальный файл опустошает удалённый)", "upload a file ('-' = stdin; an empty local file empties the remote one)"), Args: cobra.ExactArgs(2), RunE: func(cmd *cobra.Command, args []string) error {
		cl, err := newClient()
		if err != nil {
			return err
		}
		src, size, err := uploadSource(args[0])
		if err != nil {
			return err
		}
		defer func() { src.Close() }() //nolint:errcheck // read-only
		if size == 0 && args[0] == "-" {
			// A closed stdin (the TUI, a script) must not empty the file.
			return &exitError{code: 2, msg: T("на stdin пусто; опустошить файл: mp files touch --force", "nothing on stdin; to empty a file: mp files touch --force")}
		}
		var res *apitypes.FileOpResult
		if size == 0 {
			// A forced touch, which panels before 0.9.18 take as well: they
			// refuse an empty upload.
			res, err = cl.FilesOp(cmd.Context(), apitypes.FileOpRequest{User: user, Op: "touch", Path: args[1], Force: true})
		} else {
			send := &touchedReader{r: src}
			res, err = onceThereIsAPlace(cmd.Context(), func() (*apitypes.FileOpResult, error) {
				return cl.FileUpload(cmd.Context(), user, args[1], send, size)
			}, func() bool {
				if !send.touched.Load() {
					return true // refused before it was sent, as an upload that asks first is
				}
				// A small file went out along with the question: once more
				// from its beginning, which stdin and a pipe do not have.
				if st, err := os.Stat(args[0]); args[0] == "-" || err != nil || !st.Mode().IsRegular() {
					return false
				}
				f, n, err := uploadSource(args[0])
				if err != nil {
					return false
				}
				src.Close() //nolint:errcheck // read-only
				src, size, send = f, n, &touchedReader{r: f}
				return true
			})
		}
		if err != nil {
			return err
		}
		if g.json {
			return printJSON(res)
		}
		if res.Value != nil {
			size = *res.Value
		}
		fmt.Printf(T("загружено %s байт → %s\n", "uploaded %s bytes → %s\n"), strconv.FormatInt(max(size, 0), 10), args[1])
		return nil
	}}
	c.AddCommand(ls, mkdir, touch, rm, mv, chmod, extract, size, get, put)
	return c
}

// placeAgain is how soon a transfer the panel has no place for asks again: the
// panel itself keeps it waiting for some seconds each time.
var placeAgain = 2 * time.Second

// onceThereIsAPlace runs a file transfer, and again for as long as the panel
// has too many of them running: a script that moves many files side by side
// gets through, only later. It says so once. again tells whether another try
// has anything to send.
func onceThereIsAPlace[R any](ctx context.Context, transfer func() (R, error), again func() bool) (R, error) {
	for told := false; ; told = true {
		res, err := transfer()
		var busy *client.APIError
		if !errors.As(err, &busy) || busy.RetryAfter == 0 || !again() {
			return res, err
		}
		if !told {
			fmt.Fprintf(os.Stderr, T("жду своей очереди: %s\n", "waiting for a turn: %s\n"), termsafe.Line(busy.Error()))
		}
		select {
		case <-ctx.Done():
			return res, err
		case <-time.After(min(placeAgain, busy.RetryAfter)):
		}
	}
}

// touchedReader is what an upload sends, and knows whether any of it was read.
// It hides that its source can be closed: net/http closes what it is given,
// sent or not.
type touchedReader struct {
	r       io.Reader
	touched atomic.Bool
}

func (t *touchedReader) Read(p []byte) (int, error) {
	t.touched.Store(true)
	return t.r.Read(p)
}

// saveDownload writes a file that comes from the panel to the local name:
// next to it first, so that one that breaks off leaves nothing that looks
// like the file. With force an existing one is replaced and keeps its mode;
// without, it is an error (fs.ErrExist).
func saveDownload(local string, f *client.Download, force bool) error {
	if force {
		// /dev/null, a pipe, a file in a directory this user makes none in:
		// what cannot be replaced is written into.
		st, err := os.Stat(local)
		if err == nil && !st.IsDir() && (!st.Mode().IsRegular() || unix.Access(filepath.Dir(local), unix.W_OK) != nil) {
			// It is there; the kernel guards a FIFO or a file somebody left
			// in /tmp only against those who would create it.
			out, err := os.OpenFile(local, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
			if err != nil {
				return err
			}
			if _, err := io.Copy(out, f); err != nil {
				out.Close() //nolint:errcheck // the copy's error is the one that counts
				return err
			}
			return out.Close()
		}
	}
	_, err := saveFile(local, f, save{perm: 0o644, size: f.Size, exclusive: !force})
	return err
}

// downloadBroke says what an end before the end means.
func downloadBroke(err error) error {
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return errors.New(T("скачивание оборвалось: файл пришёл не целиком", "the download broke off: the file did not come whole"))
	}
	return err
}

// uploadSource opens what mp files put sends: a file with its size, or what
// comes from stdin ("-") or a pipe, whose size is -1, 0 when nothing comes.
func uploadSource(name string) (io.ReadCloser, int64, error) {
	in := io.NopCloser(stdin)
	if name != "-" {
		f, err := os.Open(name)
		if err != nil {
			return nil, 0, err
		}
		st, err := f.Stat()
		if err == nil && st.IsDir() {
			err = checkRegular(name, st)
		}
		if err != nil {
			f.Close() //nolint:errcheck // read-only
			return nil, 0, err
		}
		if st.Mode().IsRegular() {
			// As long as it is now: what a log grows by meanwhile is not sent.
			return struct {
				io.Reader
				io.Closer
			}{io.LimitReader(f, st.Size()), f}, st.Size(), nil
		}
		in = f
	}
	r := bufio.NewReader(in)
	size := int64(-1)
	if _, err := r.Peek(1); errors.Is(err, io.EOF) {
		size = 0
	} else if err != nil {
		in.Close() //nolint:errcheck // read-only
		return nil, 0, err
	}
	return struct {
		io.Reader
		io.Closer
	}{r, in}, size, nil
}

// extractSummary is the line mp files extract prints: what was made, and the
// links and special entries of the archive it never makes.
func extractSummary(x *apitypes.FileExtract) string {
	line := fmt.Sprintf(T("распаковано файлов: %d, каталогов: %d", "files extracted: %d, directories: %d"), x.Files, x.Dirs)
	if x.SkippedLinks > 0 {
		line += fmt.Sprintf(T("; пропущено ссылок: %d (символьные и жёсткие ссылки из архива не создаются)", "; links skipped: %d (symbolic and hard links of an archive are never created)"), x.SkippedLinks)
	}
	if x.SkippedOther > 0 {
		line += fmt.Sprintf(T("; пропущено особых записей: %d (устройства, каналы)", "; special entries skipped: %d (devices, FIFOs)"), x.SkippedOther)
	}
	return line
}
