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

func (s *Server) registerFiles() {
	s.registerFileTransfers()
	huma.Register(s.api, huma.Operation{
		OperationID: "files-list", Method: http.MethodGet, Path: "/files", Summary: "List a directory in a client's home (runs as the client)", Tags: []string{"files"}, Security: secured,
	}, func(ctx context.Context, in *filesListInput) (*filesListOutput, error) {
		u, err := s.filesOwner(ctx, in.User)
		if err != nil {
			return nil, err
		}
		out, err := s.fsop(ctx, u, nil, "list", in.Path)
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
		switch in.Body.Op {
		case "mkdir", "size":
			args = []string{in.Body.Op, in.Body.Path}
		case "touch":
			// Создание идёт через O_EXCL и не затирает существующий файл;
			// force опустошает.
			if in.Body.Force {
				args = []string{"write", in.Body.Path}
			} else {
				args = []string{"touch", in.Body.Path}
			}
		case "rm":
			args = append([]string{"rm", in.Body.Path}, in.Body.Paths...)
		case "mv", "extract":
			if in.Body.Dest == "" {
				return nil, huma.Error422UnprocessableEntity("dest is required")
			}
			args = []string{in.Body.Op, in.Body.Path, in.Body.Dest}
		case "chmod":
			if in.Body.Mode == "" {
				return nil, huma.Error422UnprocessableEntity("mode is required")
			}
			args = []string{"chmod", in.Body.Mode, in.Body.Path}
		default:
			return nil, huma.Error422UnprocessableEntity("unknown op")
		}
		out, err := s.fsop(ctx, u, nil, args...)
		if err != nil {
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
		s.db.Audit(ctx, store.AuditEntry{Actor: principalFrom(ctx).Login, Action: "files." + in.Body.Op, Target: u.Login + ":" + in.Body.Path, IP: requestInfo(ctx).IP})
		return &filesOpOutput{Body: res}, nil
	})
}
