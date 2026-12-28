package main

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func write(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, contents := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestScan: a marked package is listed whole, and of another package
// the declarations its comments mark: functions, methods, types,
// constants, variables, fields and interface methods.
func TestScan(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{
		"go.mod": "module example.com/kit\n\ngo 1.23\n",
		"whole/doc.go": `// Package whole is new.
//
// Experimental: this package may change. See COMPATIBILITY.md.
package whole
`,
		"whole/more.go": "package whole\n\n// Stable isn't marked itself.\nfunc Stable() {}\n",
		"part/part.go": `// Package part is stable, in part.
package part

// Stable stays.
func Stable() {}

// New is new.
//
// Experimental: see COMPATIBILITY.md.
func New() {}

// T is stable.
type T struct {
	// Kept stays.
	Kept int

	// Added is new.
	//
	// Experimental: see COMPATIBILITY.md.
	Added, Also int

	// Experimental: see COMPATIBILITY.md.
	Embedded
}

// Embedded is stable.
type Embedded struct{}

// Try is new.
//
// Experimental: see COMPATIBILITY.md.
func (t *T) Try() {}

// Keep stays.
func (t T) Keep() {}

// G is stable.
type G[K comparable, V any] struct{}

// Experimental: see COMPATIBILITY.md.
func (g *G[K, V]) Try() {}

// Whole is new, with its fields and methods.
//
// Experimental: see COMPATIBILITY.md.
type Whole struct {
	Field int
}

// I is stable.
type I interface {
	Keep()

	// Experimental: see COMPATIBILITY.md.
	Try()
}

// Limit is new.
//
// Experimental: see COMPATIBILITY.md.
const Limit = 1

const (
	// Kept stays.
	Kept = 1

	// Experimental: see COMPATIBILITY.md.
	One, Two = 1, 2
)

// The errors of the new part.
//
// Experimental: see COMPATIBILITY.md.
var (
	ErrOne error
	ErrTwo error
)

// Mentioned says that New is marked
// Experimental: at the start of a line, which marks nothing.
func Mentioned() {}

// Inline is stable. Experimental: in a sentence marks nothing.
func Inline() {}
`,
		"part/part_test.go": `// Experimental: a test file's comment marks nothing.
package part
`,
		"cmd/tool/main.go": `// Command tool is no importable package.
//
// Experimental: see COMPATIBILITY.md.
package main

func main() {}
`,
		"part/testdata/x.go": `// Experimental: see COMPATIBILITY.md.
package x
`,
		"nested/go.mod": "module example.com/kit/nested\n\ngo 1.23\n",
		"nested/nested.go": `// Experimental: another module's.
package nested
`,
		".hidden/h.go": `// Experimental: see COMPATIBILITY.md.
package h
`,
	})
	got, err := scan(root)
	if err != nil {
		t.Fatal(err)
	}
	want := marks{
		Packages: []string{"example.com/kit/whole"},
		Declarations: map[string][]string{"example.com/kit/part": {
			"ErrOne", "ErrTwo", "G.Try", "I.Try", "Limit", "New", "One", "T.Added", "T.Also", "T.Embedded", "T.Try", "Two", "Whole",
		}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("scan =\n%+v\nwant\n%+v", got, want)
	}
}

func TestScanNeedsAModule(t *testing.T) {
	if _, err := scan(t.TempDir()); err == nil {
		t.Error("a directory without go.mod was scanned")
	}
	root := t.TempDir()
	write(t, root, map[string]string{"go.mod": "go 1.23\n"})
	if _, err := scan(root); err == nil {
		t.Error("a go.mod that names no module was scanned")
	}
	write(t, root, map[string]string{"go.mod": "module example.com/kit\n", "bad/bad.go": "package\n"})
	if _, err := scan(root); err == nil {
		t.Error("a file that doesn't parse was passed over")
	}
}

// TestRepositoryMarkersStartAParagraph: every "Experimental:" in a
// comment of this repository's Go modules starts a paragraph, so scan
// sees it. One written in a sentence would leave its declaration inside
// the compatibility check without saying so.
func TestRepositoryMarkersStartAParagraph(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", "..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "COMPATIBILITY.md")); err != nil {
		t.Fatalf("%s isn't the repository root: %v", root, err)
	}
	fset := token.NewFileSet()
	seen := 0
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if p != root && (name == "testdata" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") ||
				name == "audit" || name == "node_modules" || name == "build") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, p, nil, parser.ParseComments|parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		for _, group := range f.Comments {
			text := group.Text()
			if !strings.Contains(text, "Experimental:") {
				continue
			}
			seen++
			if !marker.MatchString(text) {
				t.Errorf("%s: \"Experimental:\" doesn't start a paragraph of its comment", fset.Position(group.Pos()))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen == 0 {
		t.Error("found no \"Experimental:\" comment: the walk missed the packages COMPATIBILITY.md names")
	}
}
