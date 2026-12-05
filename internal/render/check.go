package render

import (
	"fmt"
	"path"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"text/template"
	"text/template/parse"
)

// Problem is a place where a template does not fit this version: it does
// not parse, asks its data for a field the panel's model does not have, or
// calls a block nothing defines. Each would fail the render, and so the
// apply of what the template configures, every time.
type Problem struct {
	File string // the template file, e.g. mail/main.cf.tmpl
	Line int    // 0 when the parser gives none
	Msg  string
}

func (p Problem) String() string {
	if p.Line > 0 {
		return fmt.Sprintf("%s:%d: %s", p.File, p.Line, p.Msg)
	}
	return p.File + ": " + p.Msg
}

// Check reads the template name as Render reads it (an override in place of
// the built-in, the same for every file of its set) and checks it against
// the model the panel renders it with, without data: each field chain must
// exist on that type — inside range and with on the element's type, in a
// block called with {{ template }} on the type handed to it. A map, an
// interface or a variable whose type cannot be followed is not looked into:
// the check never fails a template that renders. A file the panel does not
// render as a template of its own (a preset, a snippet) is checked through
// the templates that read it.
func (r *Renderer) Check(name string) ([]Problem, error) {
	if _, err := r.builtin(name); err != nil {
		return nil, err
	}
	var out []Problem
	for _, root := range rootsOf(name) {
		ps, err := r.checkRoot(root)
		if err != nil {
			return nil, err
		}
		out = append(out, ps...)
	}
	return dedupe(out), nil
}

// checkRoot checks a template the panel renders, with its set.
func (r *Renderer) checkRoot(root string) ([]Problem, error) {
	m := models[root]
	set, err := expand(m.set)
	if err != nil {
		return nil, err
	}
	c := &checker{funcs: r.funcs, files: map[string]string{}, seen: map[string]bool{}}
	var t *template.Template
	for i, name := range append([]string{root}, set...) {
		src, _, err := r.Source(name)
		if err != nil {
			return nil, err
		}
		base := path.Base(name)
		c.files[base] = name
		if i == 0 {
			t = template.New(base).Funcs(r.funcs).Option("missingkey=error")
		} else {
			t = t.New(base)
		}
		if _, err := t.Parse(string(src)); err != nil {
			c.out = append(c.out, parseProblem(name, err))
			return c.out, nil
		}
	}
	c.set = t.Lookup(path.Base(root))
	if c.set == nil || c.set.Tree == nil {
		return []Problem{{File: root, Msg: "defines nothing to render"}}, nil
	}
	c.walk(c.set.Tree, c.set.Root, m.data, vars{"$": m.data})
	return c.out, nil
}

var parseLine = regexp.MustCompile(`^template: [^:]*:(\d+):\s*(.*)$`)

// parseProblem turns a parse error into a Problem with the line it names.
func parseProblem(name string, err error) Problem {
	msg := err.Error()
	if m := parseLine.FindStringSubmatch(msg); m != nil {
		n, _ := strconv.Atoi(m[1])
		return Problem{File: name, Line: n, Msg: "does not parse: " + m[2]}
	}
	return Problem{File: name, Msg: "does not parse: " + strings.TrimPrefix(msg, "template: ")}
}

func dedupe(in []Problem) []Problem {
	seen := map[Problem]bool{}
	var out []Problem
	for _, p := range in {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// vars are the template variables in scope and their types (nil: unknown).
type vars map[string]reflect.Type

func (v vars) copy() vars {
	out := make(vars, len(v))
	for k, t := range v {
		out[k] = t
	}
	return out
}

type checker struct {
	set   *template.Template
	funcs template.FuncMap
	files map[string]string // a file's base name (the parse name) → its template name
	seen  map[string]bool   // block + type already walked: a recursive block ends
	out   []Problem
}

var stringType = reflect.TypeFor[string]()

// report adds a problem at node n of tree.
func (c *checker) report(tree *parse.Tree, n parse.Node, msg string) {
	p := Problem{File: tree.ParseName, Msg: msg}
	if loc, _ := tree.ErrorContext(n); loc != "" {
		// name:line:col
		parts := strings.Split(loc, ":")
		if len(parts) >= 3 {
			p.Line, _ = strconv.Atoi(parts[len(parts)-2])
			p.File = strings.Join(parts[:len(parts)-2], ":")
		}
	}
	if full, ok := c.files[p.File]; ok {
		p.File = full
	}
	c.out = append(c.out, p)
}

// walk checks a node with dot of type dot.
func (c *checker) walk(tree *parse.Tree, node parse.Node, dot reflect.Type, vs vars) {
	switch n := node.(type) {
	case *parse.ListNode:
		if n == nil {
			return
		}
		for _, x := range n.Nodes {
			c.walk(tree, x, dot, vs)
		}
	case *parse.ActionNode:
		t := c.pipe(tree, n.Pipe, dot, vs)
		declare(n.Pipe, t, vs)
	case *parse.IfNode:
		in := vs.copy()
		t := c.pipe(tree, n.Pipe, dot, in)
		declare(n.Pipe, t, in)
		c.walk(tree, n.List, dot, in)
		c.walk(tree, n.ElseList, dot, vs.copy())
	case *parse.WithNode:
		in := vs.copy()
		t := c.pipe(tree, n.Pipe, dot, in)
		declare(n.Pipe, t, in)
		c.walk(tree, n.List, t, in)
		c.walk(tree, n.ElseList, dot, vs.copy())
	case *parse.RangeNode:
		in := vs.copy()
		key, elem := rangeTypes(c.pipe(tree, n.Pipe, dot, in))
		switch len(n.Pipe.Decl) {
		case 1:
			in[n.Pipe.Decl[0].Ident[0]] = elem
		case 2:
			in[n.Pipe.Decl[0].Ident[0]], in[n.Pipe.Decl[1].Ident[0]] = key, elem
		}
		c.walk(tree, n.List, elem, in)
		c.walk(tree, n.ElseList, dot, vs.copy())
	case *parse.TemplateNode:
		var t reflect.Type
		if n.Pipe != nil {
			t = c.pipe(tree, n.Pipe, dot, vs.copy())
		}
		block := c.set.Lookup(n.Name)
		if block == nil || block.Tree == nil {
			c.report(tree, n, fmt.Sprintf("template %q is not defined", n.Name))
			return
		}
		key := n.Name + "\x00" + typeKey(t)
		if c.seen[key] {
			return
		}
		c.seen[key] = true
		c.walk(block.Tree, block.Root, t, vars{"$": t})
	}
}

// declare gives the variables a pipeline declares (or assigns) its type.
func declare(p *parse.PipeNode, t reflect.Type, vs vars) {
	if p == nil {
		return
	}
	for _, d := range p.Decl {
		name := d.Ident[0]
		if p.IsAssign {
			if was, ok := vs[name]; ok && was != t {
				t = nil // assigned another type: no longer followed
			}
		}
		vs[name] = t
	}
}

func typeKey(t reflect.Type) string {
	if t == nil {
		return "?"
	}
	return t.PkgPath() + "." + t.String()
}

// rangeTypes are the key and element types range gives over a value of
// type t (nil: unknown).
func rangeTypes(t reflect.Type) (key, elem reflect.Type) {
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == nil {
		return nil, nil
	}
	switch t.Kind() {
	case reflect.Slice, reflect.Array:
		return reflect.TypeFor[int](), t.Elem()
	case reflect.Map:
		return t.Key(), t.Elem()
	case reflect.Chan:
		return t.Elem(), nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return t, t
	}
	return nil, nil
}

// pipe is the type of a pipeline's value: its last command's.
func (c *checker) pipe(tree *parse.Tree, p *parse.PipeNode, dot reflect.Type, vs vars) reflect.Type {
	if p == nil {
		return nil
	}
	var t reflect.Type
	for _, cmd := range p.Cmds {
		t = c.command(tree, cmd, dot, vs)
	}
	return t
}

// command is the type of a command's value; its arguments are checked too.
func (c *checker) command(tree *parse.Tree, cmd *parse.CommandNode, dot reflect.Type, vs vars) reflect.Type {
	if len(cmd.Args) == 0 {
		return nil
	}
	for _, a := range cmd.Args[1:] {
		c.node(tree, a, dot, vs)
	}
	if id, ok := cmd.Args[0].(*parse.IdentifierNode); ok {
		return c.funcResult(id.Ident)
	}
	return c.node(tree, cmd.Args[0], dot, vs)
}

// node is the type of an operand.
func (c *checker) node(tree *parse.Tree, n parse.Node, dot reflect.Type, vs vars) reflect.Type {
	switch n := n.(type) {
	case *parse.DotNode:
		return dot
	case *parse.FieldNode:
		return c.chain(tree, n, dot, n.Ident, "")
	case *parse.VariableNode:
		t, ok := vs[n.Ident[0]]
		if !ok {
			return nil
		}
		return c.chain(tree, n, t, n.Ident[1:], n.Ident[0])
	case *parse.ChainNode:
		return c.chain(tree, n, c.node(tree, n.Node, dot, vs), n.Field, "")
	case *parse.PipeNode:
		return c.pipe(tree, n, dot, vs.copy())
	case *parse.IdentifierNode:
		return c.funcResult(n.Ident)
	case *parse.StringNode:
		return stringType
	case *parse.BoolNode:
		return reflect.TypeFor[bool]()
	}
	return nil
}

// funcResult is the type a function returns: the builtins' by their
// definition, the panel's own (join, indent, default) by reflection; nil
// where it depends on the arguments (and, or, index, slice, call).
func (c *checker) funcResult(name string) reflect.Type {
	switch name {
	case "not", "eq", "ne", "lt", "le", "gt", "ge":
		return reflect.TypeFor[bool]()
	case "len":
		return reflect.TypeFor[int]()
	case "print", "printf", "println", "html", "js", "urlquery":
		return stringType
	}
	if f, ok := c.funcs[name]; ok {
		if ft := reflect.TypeOf(f); ft.Kind() == reflect.Func && ft.NumOut() > 0 {
			return ft.Out(0)
		}
	}
	return nil
}

// chain follows field names from type t and reports the first that does
// not exist. from is the variable the chain starts at ("$x"), for the
// message.
func (c *checker) chain(tree *parse.Tree, n parse.Node, t reflect.Type, names []string, from string) reflect.Type {
	for i, name := range names {
		if t == nil {
			return nil
		}
		next, ok := step(t, name)
		if !ok {
			msg := fmt.Sprintf("field .%s does not exist in %s", name, t)
			if len(names) > 1 || from != "" {
				msg += " (" + from + "." + strings.Join(names[:i+1], ".") + ")"
			}
			c.report(tree, n, msg)
			return nil
		}
		t = next
	}
	return t
}

// step is the type of field (or method) name of a value of type t, as
// text/template looks it up: a method of the value or of its address first,
// then a field of the struct it points to. A map with string keys gives
// its element type; an interface, or a map with other keys, is not followed
// (nil, true).
func step(t reflect.Type, name string) (reflect.Type, bool) {
	if m, ok := t.MethodByName(name); ok {
		return result(m.Type), true
	}
	if t.Kind() != reflect.Pointer {
		if m, ok := reflect.PointerTo(t).MethodByName(name); ok {
			return result(m.Type), true
		}
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.Struct:
		f, ok := t.FieldByName(name)
		if !ok || !f.IsExported() {
			return nil, false
		}
		return f.Type, true
	case reflect.Map:
		if t.Key().Kind() == reflect.String {
			return t.Elem(), true
		}
		return nil, true
	case reflect.Interface:
		return nil, true
	}
	return nil, false
}

func result(ft reflect.Type) reflect.Type {
	if ft.NumOut() == 0 {
		return nil
	}
	return ft.Out(0)
}
