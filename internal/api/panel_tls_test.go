package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// browserGroups makes Go's client send what browsers do: the key shares of the
// hybrid and of X25519. Its own defaults send P-384 beside the hybrid instead
// (Go 1.27.5 and later).
var browserGroups = []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}

// panelHandshake dials a TLS listener with the client's groups (nil: Go's
// defaults, X25519MLKEM768 first) and says which one won.
func panelHandshake(t *testing.T, addr string, groups []tls.CurveID) (tls.CurveID, error) {
	t.Helper()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &tls.Config{InsecureSkipVerify: true, CurvePreferences: groups}) //nolint:gosec // a test of the key exchange
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	return conn.ConnectionState().CurveID, nil
}

// The panel's own HTTPS port offers the hybrid first, as Go does by
// default, to every client that has it — and still X25519 to one that has
// not. mp ssl policy --pq off takes it away for the next connection, with
// no restart.
func TestPanelListenerKeyExchange(t *testing.T) {
	f := newSiteFixture(t)
	if err := f.s.tls.Reload(); err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", f.s.panelTLSConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
				buf := make([]byte, 1)
				_, _ = c.Read(buf)
			}()
		}
	}()
	addr := ln.Addr().String()

	f.s.tlsPQ.Store(true)
	for _, client := range [][]tls.CurveID{nil, browserGroups} {
		if g, err := panelHandshake(t, addr, client); err != nil || g != tls.X25519MLKEM768 {
			t.Fatalf("PQ on, a client of %v: %v %v", client, g, err)
		}
	}
	if g, err := panelHandshake(t, addr, []tls.CurveID{tls.X25519}); err != nil || g != tls.X25519 {
		t.Fatalf("PQ on, a client without it: %v %v", g, err)
	}
	f.s.tlsPQ.Store(false)
	if g, err := panelHandshake(t, addr, nil); err != nil || g != tls.CurveP384 {
		t.Fatalf("PQ off, Go's own client: %v %v", g, err)
	}
	if g, err := panelHandshake(t, addr, browserGroups); err != nil || g != tls.X25519 {
		t.Fatalf("PQ off: %v %v", g, err)
	}
	if _, err := panelHandshake(t, addr, []tls.CurveID{tls.X25519MLKEM768}); err == nil {
		t.Fatal("PQ off still takes the hybrid")
	}
}

// Only panelTLSConfig sets CurvePreferences, and only on its PQ-off copy: a
// TLS client or server elsewhere in the panel that named its groups would
// leave X25519MLKEM768 out (Go's defaults have it first).
func TestCurvePreferencesOnlyInPanelTLS(t *testing.T) {
	root := filepath.Join("..", "..")
	fset := token.NewFileSet()
	var found []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "web", "site", "dist", "testdata", ".dev":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			return err
		}
		for _, decl := range file.Decls {
			fn, _ := decl.(*ast.FuncDecl)
			ast.Inspect(decl, func(n ast.Node) bool {
				var where token.Pos
				switch x := n.(type) {
				case *ast.KeyValueExpr:
					if id, ok := x.Key.(*ast.Ident); ok && id.Name == "CurvePreferences" {
						where = x.Pos()
					}
				case *ast.SelectorExpr:
					if x.Sel.Name == "CurvePreferences" {
						where = x.Pos()
						if fn != nil && fn.Name.Name == "panelTLSConfig" {
							if id, ok := x.X.(*ast.Ident); ok && id.Name == "classical" {
								return true // the PQ-off copy
							}
						}
					}
				}
				if where.IsValid() {
					found = append(found, fset.Position(where).String())
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(found) > 0 {
		t.Fatalf("CurvePreferences set outside panelTLSConfig's PQ-off copy (it would leave X25519MLKEM768 out): %s", strings.Join(found, ", "))
	}
}

// The migration's SSH client leaves the key exchange to x/crypto/ssh,
// whose list puts mlkem768x25519-sha256 first: a source that offers only
// the hybrid is reached.
func TestMigrationSSHKeyExchange(t *testing.T) {
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(edPriv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		Config: ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
		PasswordCallback: func(c ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			if c.User() == "root" && string(pw) == "source-password" {
				return nil, nil
			}
			return nil, errors.New("denied")
		},
	}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				conn, chans, reqs, err := ssh.NewServerConn(nc, cfg)
				if err != nil {
					nc.Close()
					return
				}
				defer conn.Close()
				go ssh.DiscardRequests(reqs)
				for ch := range chans {
					ch.Reject(ssh.Prohibited, "no") //nolint:errcheck // test
				}
			}()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, err := dialSSH(ctx, fmt.Sprintf("root@%s", ln.Addr()), "source-password", "", ssh.FingerprintSHA256(signer.PublicKey()))
	if err != nil {
		t.Fatalf("a source with mlkem768x25519-sha256 alone: %v", err)
	}
	c.close()
	src, err := os.ReadFile("migrate_ssh.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(src), "KeyExchanges") {
		t.Error("the migration's SSH client names its key exchanges: keep x/crypto's list (ML-KEM first) or put mlkem768x25519-sha256 first")
	}
}
