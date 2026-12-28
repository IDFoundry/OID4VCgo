// Command experimental lists what a Go module declares experimental: the
// packages and the declarations whose documentation has a paragraph that
// starts with "Experimental:". COMPATIBILITY.md leaves those out of what
// a v1 release keeps compatible, so the release tooling leaves them out
// of its API comparison (gate.py and report.py, which run this).
//
// A package comment marks the whole package. A declaration's comment
// marks that declaration, and a type's marks its fields and methods too.
// The output is JSON: the import paths of the marked packages, and for
// each other package with marked declarations their names, a method's
// and a field's after its type's ("Type.Name").
//
// Usage: go run .gitlab/scripts/releasecompat/experimental/main.go MODULE_DIR
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// marks is what a module declares experimental.
type marks struct {
	Packages     []string            `json:"packages"`
	Declarations map[string][]string `json:"declarations"`
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: experimental MODULE_DIR")
		os.Exit(2)
	}
	found, err := scan(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, "experimental:", err)
		os.Exit(1)
	}
	out, err := json.MarshalIndent(found, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, "experimental:", err)
		os.Exit(1)
	}
	fmt.Println(string(out))
}

var moduleLine = regexp.MustCompile(`(?m)^module\s+(\S+)\s*(?://.*)?$`)

// scan reads the non-test Go files of the module in dir, but not those
// of a module nested in it.
func scan(dir string) (marks, error) {
	found := marks{Packages: []string{}, Declarations: map[string][]string{}}
	mod, err := os.ReadFile(filepath.Join(dir, "go.mod"))
	if err != nil {
		return found, err
	}
	m := moduleLine.FindSubmatch(mod)
	if m == nil {
		return found, errors.New("go.mod names no module")
	}
	module := strings.Trim(string(m[1]), `"`)
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			return nil
		}
		if p != dir {
			name := d.Name()
			if name == "testdata" || name == "vendor" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
				return filepath.SkipDir
			}
			if _, err := os.Stat(filepath.Join(p, "go.mod")); err == nil {
				return filepath.SkipDir
			}
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		importPath := module
		if rel != "." {
			importPath = path.Join(module, filepath.ToSlash(rel))
		}
		whole, names, err := scanPackage(p)
		if err != nil {
			return err
		}
		switch {
		case whole:
			found.Packages = append(found.Packages, importPath)
		case len(names) > 0:
			found.Declarations[importPath] = names
		}
		return nil
	})
	sort.Strings(found.Packages)
	return found, err
}

// scanPackage reports whether the package in dir is marked, and
// otherwise which of its declarations are. A command has no importable
// declarations, so it has neither.
func scanPackage(dir string) (whole bool, names []string, err error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, nil, err
	}
	set := map[string]bool{}
	fset := token.NewFileSet()
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.ParseComments|parser.SkipObjectResolution)
		if err != nil {
			return false, nil, err
		}
		if f.Name.Name == "main" {
			continue
		}
		if marked(f.Doc) {
			whole = true
		}
		for _, decl := range f.Decls {
			declared(decl, set)
		}
	}
	for name := range set {
		names = append(names, name)
	}
	sort.Strings(names)
	return whole, names, nil
}

// marker matches a paragraph that starts with "Experimental:", as
// "Deprecated:" starts one by Go's convention.
var marker = regexp.MustCompile(`(?:\A|\n\n)Experimental:`)

func marked(doc *ast.CommentGroup) bool {
	return doc != nil && marker.MatchString(doc.Text())
}

// declared adds the names decl marks to set.
func declared(decl ast.Decl, set map[string]bool) {
	switch d := decl.(type) {
	case *ast.FuncDecl:
		if !marked(d.Doc) {
			return
		}
		name := d.Name.Name
		if d.Recv != nil && len(d.Recv.List) == 1 {
			name = typeName(d.Recv.List[0].Type) + "." + name
		}
		set[name] = true
	case *ast.GenDecl:
		for _, spec := range d.Specs {
			switch s := spec.(type) {
			case *ast.ValueSpec:
				if marked(d.Doc) || marked(s.Doc) {
					for _, n := range s.Names {
						set[n.Name] = true
					}
				}
			case *ast.TypeSpec:
				if marked(d.Doc) || marked(s.Doc) {
					set[s.Name.Name] = true
					continue
				}
				members(s, set)
			}
		}
	}
}

// members adds the marked fields of a struct type, and the marked
// methods of an interface type, to set.
func members(s *ast.TypeSpec, set map[string]bool) {
	var list *ast.FieldList
	switch t := s.Type.(type) {
	case *ast.StructType:
		list = t.Fields
	case *ast.InterfaceType:
		list = t.Methods
	}
	if list == nil {
		return
	}
	for _, field := range list.List {
		if !marked(field.Doc) {
			continue
		}
		for _, n := range field.Names {
			set[s.Name.Name+"."+n.Name] = true
		}
		if len(field.Names) == 0 {
			set[s.Name.Name+"."+typeName(field.Type)] = true
		}
	}
}

// typeName is the name of a receiver's or an embedded field's type,
// without its pointer, type arguments or package.
func typeName(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.StarExpr:
		return typeName(t.X)
	case *ast.IndexExpr:
		return typeName(t.X)
	case *ast.IndexListExpr:
		return typeName(t.X)
	case *ast.SelectorExpr:
		return t.Sel.Name
	case *ast.Ident:
		return t.Name
	}
	return ""
}
