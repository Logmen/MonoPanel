package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/danielgtaylor/huma/v2"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

type filesListInput struct {
	User string `query:"user" doc:"owner login (admins; users see their own home, and naming another one is refused)"`
	Path string `query:"path" default:"/"`
}

type filesListOutput struct {
	Body apitypes.FileList
}

type filesOpInput struct {
	Body apitypes.FileOpRequest
}

type filesOpOutput struct {
	Body apitypes.FileOpResult
}

// filesOwner resolves which client's home an operation targets.
func (s *Server) filesOwner(ctx context.Context, login string) (*store.User, error) {
	p := principalFrom(ctx)
	if p.Role != store.RoleAdmin {
		if namesOtherAccount(p, login) {
			return nil, errForOtherAccount()
		}
		login = p.Login
	}
	if login == "" {
		return nil, huma.Error422UnprocessableEntity("user is required")
	}
	u, err := s.db.GetUserByLogin(ctx, login)
	if errors.Is(err, store.ErrNotFound) {
		return nil, huma.Error404NotFound("user not found")
	}
	if err != nil {
		return nil, err
	}
	if u.UnixUID == nil {
		return nil, huma.Error422UnprocessableEntity("user has no unix account")
	}
	return u, nil
}

// fsop runs a file operation as the account and returns what it printed. It
// is held in memory: the content of a file of any size goes through
// file_transfers.go.
func (s *Server) fsop(ctx context.Context, u *store.User, stdin []byte, args ...string) ([]byte, error) {
	req := &agent.RunAsUserRequest{Login: u.Login, Args: args}
	if len(stdin) > 0 {
		req.StdinBase64 = base64.StdEncoding.EncodeToString(stdin)
	}
	res, err := s.agent.RunAsUser(ctx, req)
	if err != nil {
		return nil, huma.Error502BadGateway(err.Error())
	}
	out, _ := base64.StdEncoding.DecodeString(res.StdoutBase64)
	if res.ExitCode != 0 {
		return nil, huma.Error422UnprocessableEntity(helperWords(res.Stderr))
	}
	return out, nil
}

// fsopPath is a path as the file helper takes it. With a dash in front it
// would be an option of the helper's; it lies below the home either way.
func fsopPath(p string) string {
	if strings.HasPrefix(p, "-") {
		return "/" + p
	}
	return p
}

// auditPaths is how many paths of one operation the journal names.
const auditPaths = 50

// fileOpDetails is what the journal says about a file operation besides its
// first path: the other ones, where it went, which mode it set.
func fileOpDetails(b *apitypes.FileOpRequest) map[string]any {
	switch b.Op {
	case "mv", "extract":
		return map[string]any{"dest": b.Dest}
	case "chmod":
		return map[string]any{"mode": b.Mode}
	case "rm":
		if len(b.Paths) > 0 {
			all := append([]string{b.Path}, b.Paths...)
			return map[string]any{"count": len(all), "paths": all[:min(len(all), auditPaths)]}
		}
	}
	return nil
}

func (s *Server) registerFiles() {
	s.registerFileTransfers()
	huma.Register(s.api, huma.Operation{
		OperationID: "files-list", Method: http.MethodGet, Path: "/files", Summary: "List a directory in a client's home (runs as the client)", Tags: []string{"files"}, Security: secured,
	}, func(ctx context.Context, in *filesListInput) (*filesListOutput, error) {
		u, err := s.filesOwner(ctx, in.User)
		if err != nil {
			return nil, err
		}
		out, err := s.fsop(ctx, u, nil, "list", fsopPath(in.Path))
		if err != nil {
			return nil, err
		}
		var entries []apitypes.FileEntry
		if err := json.Unmarshal(out, &entries); err != nil {
			return nil, err
		}
		if entries == nil {
			entries = []apitypes.FileEntry{}
		}
		return &filesListOutput{Body: apitypes.FileList{User: u.Login, Home: u.Home, Path: in.Path, Entries: entries}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "files-op", Method: http.MethodPost, Path: "/files/op", Summary: "mkdir, touch, rm, mv, chmod, extract or size", Tags: []string{"files"}, Security: secured,
	}, func(ctx context.Context, in *filesOpInput) (*filesOpOutput, error) {
		u, err := s.filesOwner(ctx, in.Body.User)
		if err != nil {
			return nil, err
		}
		var args []string
		file, dest := fsopPath(in.Body.Path), fsopPath(in.Body.Dest)
		switch in.Body.Op {
		case "mkdir", "size":
			args = []string{in.Body.Op, file}
		case "touch":
			// Создание идёт через O_EXCL и не затирает существующий файл;
			// force опустошает.
			if in.Body.Force {
				args = []string{"write", file}
			} else {
				args = []string{"touch", file}
			}
		case "rm":
			args = []string{"rm", file}
			for _, p := range in.Body.Paths {
				args = append(args, fsopPath(p))
			}
		case "mv", "extract":
			if in.Body.Dest == "" {
				return nil, huma.Error422UnprocessableEntity("dest is required")
			}
			args = []string{in.Body.Op, file, dest}
		case "chmod":
			if in.Body.Mode == "" {
				return nil, huma.Error422UnprocessableEntity("mode is required")
			}
			args = []string{"chmod", in.Body.Mode, file}
		default:
			return nil, huma.Error422UnprocessableEntity("unknown op")
		}
		entry := store.AuditEntry{Actor: principalFrom(ctx).Login, Action: "files." + in.Body.Op, Target: u.Login + ":" + in.Body.Path, IP: requestInfo(ctx).IP, Details: fileOpDetails(&in.Body)}
		out, err := s.fsop(ctx, u, nil, args...)
		if err != nil {
			// These two may have done a part of it before they failed.
			if in.Body.Op == "rm" || in.Body.Op == "extract" {
				entry.Result = "error"
				s.db.Audit(ctx, entry)
			}
			return nil, err
		}
		res := apitypes.FileOpResult{OK: true}
		switch in.Body.Op {
		case "size":
			n, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
			if err != nil {
				return nil, huma.Error502BadGateway("size: unexpected output of the file helper: " + strings.TrimSpace(string(out)))
			}
			res.Value = &n
		case "extract":
			// Nothing here for SELinux: the account's process made the files,
			// labelled after their directory, and it takes no labels from an
			// archive.
			var x apitypes.FileExtract
			if err := json.Unmarshal(out, &x); err != nil {
				return nil, huma.Error502BadGateway("extract: unexpected output of the file helper: " + err.Error())
			}
			n := int64(x.Files)
			res.Value, res.Extract = &n, &x
		}
		s.db.Audit(ctx, entry)
		return &filesOpOutput{Body: res}, nil
	})
}
