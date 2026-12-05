package render

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The registry (registry.go) is what the check of an override and the
// update's check before an install hold a template to, so it has to be what
// the panel renders: each call of Render and RenderSet in the panel's code
// is read, its template name and the type of its data worked out from the
// code around it, and held against the registry. A call site whose name or
// data the test cannot work out fails it too: write the name as a string
// (or a variable set from strings in the same function, or the result of a
// function that returns strings) and the data as a
// render.<Type>{…} literal, a variable of such a type, or the result of a
// function that returns one.
func TestRegistryMatchesTheCallSites(t *testing.T) {
	src := loadPackage(t, filepath.Join("..", "api"))
	osp := loadPackage(t, filepath.Join("..", "osprofile"))
	calls := 0
	for _, fd := range src.funcs {
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || (sel.Sel.Name != "Render" && sel.Sel.Name != "RenderSet") || !isRendererField(sel.X) || len(call.Args) < 2 {
				return true
			}
			calls++
			at := src.fset.Position(call.Pos()).String()
			names := src.names(call.Args[0], fd, osp, 0)
			typ := src.dataType(call.Args[1], fd)
			if len(names) == 0 || typ == "" {
				t.Errorf("%s: cannot work out the template (%v) or the type of its data (%q); see the test's comment", at, names, typ)
				return true
			}
			for _, name := range names {
				m, ok := models[name]
				switch {
				case !ok:
					t.Errorf("%s: %s is rendered, but the registry (registry.go) does not list it", at, name)
				case "render."+typ != m.data.String():
					t.Errorf("%s: %s is rendered with render.%s, the registry says %s", at, name, typ, m.data)
				case sel.Sel.Name == "RenderSet" && len(m.set) == 0:
					t.Errorf("%s: %s is rendered with a set, the registry lists none", at, name)
				}
			}
			return true
		})
	}
	if calls < 25 {
		t.Fatalf("found only %d calls of Render and RenderSet: the test no longer finds them", calls)
	}
}

// isRendererField: s.render (the Server's renderer).
func isRendererField(x ast.Expr) bool {
	sel, ok := x.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "render"
}

type pkgSrc struct {
	fset   *token.FileSet
	funcs  []*ast.FuncDecl
	byName map[string][]*ast.FuncDecl
}

func loadPackage(t *testing.T, dir string) *pkgSrc {
	t.Helper()
	p := &pkgSrc{fset: token.NewFileSet(), byName: map[string][]*ast.FuncDecl{}}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".go") && !strings.HasSuffix(e.Name(), "_test.go") {
			files = append(files, e.Name())
		}
	}
	sort.Strings(files)
	for _, name := range files {
		f, err := parser.ParseFile(p.fset, filepath.Join(dir, name), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Body != nil {
				p.funcs = append(p.funcs, fd)
				p.byName[fd.Name.Name] = append(p.byName[fd.Name.Name], fd)
			}
		}
	}
	return p
}

// names are the template names an expression can hold.
func (p *pkgSrc) names(e ast.Expr, fd *ast.FuncDecl, osp *pkgSrc, depth int) []string {
	if depth > 3 {
		return nil
	}
	switch x := e.(type) {
	case *ast.BasicLit:
		if s, err := strconv.Unquote(x.Value); err == nil {
			return []string{s}
		}
	case *ast.SelectorExpr:
		// render.SiteUpstreamTemplate and the like
		if id, ok := x.X.(*ast.Ident); ok && id.Name == "render" {
			if x.Sel.Name == "SiteUpstreamTemplate" {
				return []string{SiteUpstreamTemplate}
			}
			return nil
		}
		// sx.Template, where sx := osprofile.Sphinx(…): the strings that
		// function's layouts give the field.
		if id, ok := x.X.(*ast.Ident); ok {
			if fn := assignedCall(fd, id.Name, "osprofile"); fn != "" {
				return osp.fieldStrings(fn, x.Sel.Name)
			}
		}
	case *ast.Ident:
		var out []string
		for _, v := range assignedValues(fd, x.Name) {
			out = append(out, p.names(v, fd, osp, depth+1)...)
		}
		// A parameter: what the function's callers pass there.
		if i := paramIndex(fd, x.Name); i >= 0 {
			for _, caller := range p.funcs {
				ast.Inspect(caller.Body, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok || calleeName(call) != fd.Name.Name || i >= len(call.Args) {
						return true
					}
					out = append(out, p.names(call.Args[i], caller, osp, depth+1)...)
					return true
				})
			}
		}
		return out
	case *ast.CallExpr:
		// dovecotTemplate(c): what the function's return statements give.
		var out []string
		for _, f := range p.byName[calleeName(x)] {
			ast.Inspect(f.Body, func(n ast.Node) bool {
				if _, ok := n.(*ast.FuncLit); ok {
					return false
				}
				if r, ok := n.(*ast.ReturnStmt); ok && len(r.Results) > 0 {
					out = append(out, p.names(r.Results[0], f, osp, depth+1)...)
				}
				return true
			})
		}
		return out
	}
	return nil
}

// dataType is the render type (without the package) an expression holds.
func (p *pkgSrc) dataType(e ast.Expr, fd *ast.FuncDecl) string {
	switch x := e.(type) {
	case *ast.UnaryExpr:
		return p.dataType(x.X, fd)
	case *ast.CompositeLit:
		return renderType(x.Type)
	case *ast.CallExpr:
		for _, f := range p.byName[calleeName(x)] {
			if f.Type.Results != nil && len(f.Type.Results.List) > 0 {
				return renderType(f.Type.Results.List[0].Type)
			}
		}
	case *ast.Ident:
		if t := paramType(fd, x.Name); t != nil {
			return renderType(t)
		}
		for _, v := range assignedValues(fd, x.Name) {
			if t := p.dataType(v, fd); t != "" {
				return t
			}
		}
		if t := declaredType(fd, x.Name); t != nil {
			return renderType(t)
		}
	}
	return ""
}

// renderType: render.X → X.
func renderType(e ast.Expr) string {
	if s, ok := e.(*ast.StarExpr); ok {
		e = s.X
	}
	if sel, ok := e.(*ast.SelectorExpr); ok {
		if id, ok := sel.X.(*ast.Ident); ok && id.Name == "render" {
			return sel.Sel.Name
		}
	}
	return ""
}

func calleeName(call *ast.CallExpr) string {
	switch f := call.Fun.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		return f.Sel.Name
	}
	return ""
}

// assignedValues are the values the function gives a variable: x := v,
// x = v, var x = v (one value per name).
func assignedValues(fd *ast.FuncDecl, name string) []ast.Expr {
	var out []ast.Expr
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch s := n.(type) {
		case *ast.AssignStmt:
			if len(s.Lhs) != len(s.Rhs) {
				// x, err := f(): the call's first result
				if len(s.Rhs) == 1 {
					if id, ok := s.Lhs[0].(*ast.Ident); ok && id.Name == name {
						out = append(out, s.Rhs[0])
					}
				}
				return true
			}
			for i, l := range s.Lhs {
				if id, ok := l.(*ast.Ident); ok && id.Name == name {
					out = append(out, s.Rhs[i])
				}
			}
		case *ast.ValueSpec:
			for i, n := range s.Names {
				if n.Name == name && i < len(s.Values) {
					out = append(out, s.Values[i])
				}
			}
		}
		return true
	})
	return out
}

// declaredType is the type of var x T in the function.
func declaredType(fd *ast.FuncDecl, name string) ast.Expr {
	var out ast.Expr
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		if s, ok := n.(*ast.ValueSpec); ok && s.Type != nil {
			for _, n := range s.Names {
				if n.Name == name {
					out = s.Type
				}
			}
		}
		return true
	})
	return out
}

func paramIndex(fd *ast.FuncDecl, name string) int {
	i := 0
	for _, f := range fd.Type.Params.List {
		for _, n := range f.Names {
			if n.Name == name {
				return i
			}
			i++
		}
	}
	return -1
}

func paramType(fd *ast.FuncDecl, name string) ast.Expr {
	for _, f := range fd.Type.Params.List {
		for _, n := range f.Names {
			if n.Name == name {
				return f.Type
			}
		}
	}
	return nil
}

// assignedCall is the function of package pkg a variable is set from
// (x := pkg.F(…)), "" when it is not.
func assignedCall(fd *ast.FuncDecl, name, pkg string) string {
	for _, v := range assignedValues(fd, name) {
		if call, ok := v.(*ast.CallExpr); ok {
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == pkg {
					return sel.Sel.Name
				}
			}
		}
	}
	return ""
}

// fieldStrings are the string values the function's composite literals
// give the field (Template: "sphinx/sphinx3.conf.tmpl").
func (p *pkgSrc) fieldStrings(fn, field string) []string {
	var out []string
	for _, fd := range p.byName[fn] {
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			kv, ok := n.(*ast.KeyValueExpr)
			if !ok {
				return true
			}
			if id, ok := kv.Key.(*ast.Ident); ok && id.Name == field {
				if lit, ok := kv.Value.(*ast.BasicLit); ok {
					if s, err := strconv.Unquote(lit.Value); err == nil {
						out = append(out, s)
					}
				}
			}
			return true
		})
	}
	return out
}
