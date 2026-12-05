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
	// Undefined: a block called that nothing defines — found where it is
	// called, down to whichever file of the set no longer defines it.
	Undefined bool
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
	if isStatic(name) {
		if src, override, err := r.Source(name); err == nil && override {
			out = append(out, staticProblems(name, src)...)
		}
	}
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
	c := newChecker(nil, r.funcs)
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
	return c.run(m.data), nil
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

// vars are the template variables in scope, each a cell that holds the
// type the walk knows it by (nil: unknown). A nested scope (copy) shares
// the cells of its enclosing one: an assignment ($x = …) inside if, with or
// range changes the variable of the scope that declared it, as
// text/template does, while a declaration ($x := …) makes a new one that
// lives to the end of its block.
type vars map[string]*cell

type cell struct{ t reflect.Type }

func (v vars) copy() vars {
	out := make(vars, len(v))
	for k, c := range v {
		out[k] = c
	}
	return out
}

func (v vars) declare(name string, t reflect.Type) { v[name] = &cell{t} }

// assign gives a variable another value of type t. The block it happens in
// may not run, or run again: from here on the variable may hold either
// type, and two types make it unknown.
func (v vars) assign(name string, t reflect.Type) {
	if c, ok := v[name]; ok && c.t != t {
		c.t = nil
	}
}

// cells are the variables of a scope, for loop to see them change.
func (v vars) cells() []*cell {
	out := make([]*cell, 0, len(v))
	for _, c := range v {
		out = append(out, c)
	}
	return out
}

type checker struct {
	set   *template.Template
	funcs template.FuncMap
	files map[string]string // a file's base name (the parse name) → its template name
	seen  map[string]bool   // block + type already walked: a recursive block ends
	quiet int               // > 0: a walk that only settles the variables (loop) and reports nothing
	out   []Problem
}

func newChecker(set *template.Template, funcs template.FuncMap) *checker {
	return &checker{set: set, funcs: funcs, files: map[string]string{}, seen: map[string]bool{}}
}

// run checks the template the checker was made with against data.
func (c *checker) run(data reflect.Type) []Problem {
	c.walk(c.set.Tree, c.set.Root, data, vars{"$": &cell{data}})
	return c.out
}

var stringType = reflect.TypeFor[string]()

// report adds a problem at node n of tree.
func (c *checker) report(tree *parse.Tree, n parse.Node, msg string) {
	if c.quiet > 0 {
		return
	}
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
		// What it declares lives to the end of the enclosing block.
		c.pipe(tree, n.Pipe, dot, vs)
	case *parse.IfNode:
		// The variables the condition declares are seen by both branches.
		in := vs.copy()
		c.pipe(tree, n.Pipe, dot, in)
		c.walk(tree, n.List, dot, in.copy())
		c.walk(tree, n.ElseList, dot, in.copy())
	case *parse.WithNode:
		in := vs.copy()
		t := c.pipe(tree, n.Pipe, dot, in)
		c.walk(tree, n.List, t, in.copy())
		c.walk(tree, n.ElseList, dot, in.copy())
	case *parse.RangeNode:
		// The variables the pipeline declares hold the value ranged over
		// (what the else branch sees: nothing to range over); in the body,
		// each iteration's index and element.
		in := vs.copy()
		key, elem := rangeTypes(c.pipe(tree, n.Pipe, dot, in))
		vals := []reflect.Type{elem}
		if len(n.Pipe.Decl) == 2 {
			vals = []reflect.Type{key, elem}
		}
		body := func() vars {
			b := in.copy()
			for i, d := range n.Pipe.Decl {
				if n.Pipe.IsAssign {
					b.assign(d.Ident[0], vals[i])
				} else {
					b.declare(d.Ident[0], vals[i])
				}
			}
			return b
		}
		c.loop(tree, n.List, elem, in, body)
		c.walk(tree, n.ElseList, dot, in.copy())
	case *parse.TemplateNode:
		var t reflect.Type
		if n.Pipe != nil {
			t = c.pipe(tree, n.Pipe, dot, vs)
		}
		block := c.set.Lookup(n.Name)
		if block == nil || block.Tree == nil {
			c.report(tree, n, fmt.Sprintf("template %q is not defined", n.Name))
			if c.quiet == 0 {
				c.out[len(c.out)-1].Undefined = true
			}
			return
		}
		// A block has variables of its own: a quiet walk, which only
		// settles the caller's, has no reason to go in.
		if c.quiet > 0 {
			return
		}
		key := n.Name + "\x00" + typeKey(t)
		if c.seen[key] {
			return
		}
		c.seen[key] = true
		c.walk(block.Tree, block.Root, t, vars{"$": &cell{t}})
	}
}

// loop walks the body of a range. A variable of an enclosing scope that the
// body assigns holds, from the second iteration on, what the previous one
// gave it — the element of the last iteration seen by the first lines of the
// next: the body is walked quietly until the enclosing variables settle, and
// then once to report. They only ever go from a type to unknown, so that
// ends.
func (c *checker) loop(tree *parse.Tree, list *parse.ListNode, elem reflect.Type, outer vars, body func() vars) {
	if list == nil {
		return
	}
	if assigns(list) {
		cells := outer.cells()
		for {
			before := make([]reflect.Type, len(cells))
			for i, cl := range cells {
				before[i] = cl.t
			}
			c.quiet++
			c.walk(tree, list, elem, body())
			c.quiet--
			changed := false
			for i, cl := range cells {
				changed = changed || cl.t != before[i]
			}
			if !changed {
				break
			}
		}
	}
	c.walk(tree, list, elem, body())
}

// assigns tells whether a list assigns a variable anywhere in it (not in
// the blocks it calls: they have variables of their own).
func assigns(n parse.Node) bool {
	switch n := n.(type) {
	case *parse.ListNode:
		if n == nil {
			return false
		}
		for _, x := range n.Nodes {
			if assigns(x) {
				return true
			}
		}
	case *parse.ActionNode:
		return assigns(n.Pipe)
	case *parse.IfNode:
		return assigns(n.Pipe) || assigns(n.List) || assigns(n.ElseList)
	case *parse.WithNode:
		return assigns(n.Pipe) || assigns(n.List) || assigns(n.ElseList)
	case *parse.RangeNode:
		return assigns(n.Pipe) || assigns(n.List) || assigns(n.ElseList)
	case *parse.TemplateNode:
		return assigns(n.Pipe)
	case *parse.PipeNode:
		if n == nil {
			return false
		}
		if n.IsAssign {
			return true
		}
		for _, cmd := range n.Cmds {
			for _, a := range cmd.Args {
				if assigns(a) {
					return true
				}
			}
		}
	case *parse.ChainNode:
		return assigns(n.Node)
	}
	return false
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

// pipe is the type of a pipeline's value: its last command's. The
// variables it declares go into vs, those it assigns change there.
func (c *checker) pipe(tree *parse.Tree, p *parse.PipeNode, dot reflect.Type, vs vars) reflect.Type {
	if p == nil {
		return nil
	}
	var t reflect.Type
	for _, cmd := range p.Cmds {
		t = c.command(tree, cmd, dot, vs)
	}
	for _, d := range p.Decl {
		if p.IsAssign {
			vs.assign(d.Ident[0], t)
		} else {
			vs.declare(d.Ident[0], t)
		}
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
		v, ok := vs[n.Ident[0]]
		if !ok {
			return nil
		}
		return c.chain(tree, n, v.t, n.Ident[1:], n.Ident[0])
	case *parse.ChainNode:
		return c.chain(tree, n, c.node(tree, n.Node, dot, vs), n.Field, "")
	case *parse.PipeNode:
		// A parenthesized pipeline's variables are the action's, as
		// text/template keeps them.
		return c.pipe(tree, n, dot, vs)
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
