package sqlstore_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"

	"go.idfoundry.dev/oid4vcgo/sealing"
	"go.idfoundry.dev/oid4vcgo/sqlstore"
)

// A record corpus is one record of every kind a DB stores, written
// through the stores as an application writes them, with what the
// writer read back. Reading a corpus with another version of this
// module is the test of what COMPATIBILITY.md promises for stored
// records, in both directions: a release reads what the releases before
// it stored, and replicas of two successive releases share a store.
//
// TestRecordCorpus
//
//   - writes a corpus and reads it back, on every run;
//   - reads each corpus kept in testdata/records, one directory per
//     release that wrote it;
//   - with OID4VCGO_RECORDS_WRITE set to a directory, writes a corpus
//     there and does nothing else;
//   - with OID4VCGO_RECORDS_READ set to a directory, reads the corpus
//     there and does nothing else.
//
// .gitlab/scripts/record-corpus.sh runs the last two in two checkouts,
// the release before and the candidate, so each reads what the other
// wrote.
//
// A corpus is a directory of SQL dumps, one per kind of database
// (corpusDatabases), and expected.json: for each database, each kind of
// record and each key, the record's fields as the writer read them
// back. The dump has the schema as the writer's Migrate left it, so a
// reader's Migrate upgrades it first, as a deployment's does.
//
// Adding to it: a new store gets a corpusKind, and a new field of a
// record is set where the kind writes it. Either makes a corpus that
// the release before can't read in full, since it doesn't know the
// field or the store, so raise corpusLevel with it: a reader passes
// over what a corpus of a later level has that it doesn't know, and
// holds a corpus of its own level or an earlier one to every field.
// Raise it only for something the release before may safely not see.
// COMPATIBILITY.md has a record's new format read by one minor release
// before a later one writes it.
//
// Level 2 adds a verified credential's ValidFrom and ValidUntil. Status
// is checked before a result is stored, and a result read without them
// is held to the stricter rule if it's checked again
// (verifier.StatusPolicy.ReferenceOptionalWithin).
//
// Level 3 adds a verifier transaction's ResponseKeyRef,
// ResponseEncryptionKey, Secret and ResponseKeyCallsLeft, and the
// transaction that has them:
// one of a request whose response decryption key is held elsewhere. A
// release from before them refuses such a record, and none is written
// unless verifier.TransactionsConfig.ResponseKeys is set, which that
// release doesn't have.
const corpusLevel = 3

// corpusFile is expected.json.
type corpusFile struct {
	// Level is the writer's corpusLevel.
	Level int `json:"level"`
	// Records is database → kind → key → the record's fields.
	Records map[string]map[string]map[string]any `json:"records"`
}

// corpusDatabase is one way a deployment configures its DB, which
// decides how its records are encoded.
type corpusDatabase struct {
	name string
	// sealed and bound are Options.Sealer and Options.SealContext.
	sealed, bound bool
}

var corpusDatabases = []corpusDatabase{
	{name: "plain"},
	{name: "sealed", sealed: true},
	{name: "bound", sealed: true, bound: true},
}

// corpusSealer is the corpus's sealer: an AES-256-GCM key anyone can
// derive, for records that hold nothing.
func corpusSealer() sealing.Sealer {
	key := sha256.Sum256([]byte("oid4vcgo record corpus"))
	s, err := sealing.AESGCMSealer(key[:])
	if err != nil {
		panic(err)
	}
	return s
}

func (c corpusDatabase) options() sqlstore.Options {
	var opts sqlstore.Options
	if c.sealed {
		opts.Sealer = corpusSealer()
	}
	if c.bound {
		opts.SealContext = "corpus-tenant"
	}
	return opts
}

// corpusTime is when the corpus's records were made, and corpusExpiry
// when they lapse: far enough ahead that a corpus kept for years is
// still read.
var (
	corpusTime   = time.Date(2026, 12, 28, 9, 30, 0, 0, time.UTC)
	corpusExpiry = time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
)

// corpusKind is one kind of record: how an application writes it and
// reads it back.
type corpusKind struct {
	name string
	// sealedOnly is a kind only a DB with a Sealer stores.
	sealedOnly bool
	// write stores the kind's records in d and returns their keys.
	write func(ctx context.Context, d *sqlstore.DB, c corpusDatabase) ([]string, error)
	// read returns the records of keys as d's stores give them. It may
	// consume them: it reads a copy of the corpus.
	read func(ctx context.Context, d *sqlstore.DB, c corpusDatabase, keys []string) (map[string]any, error)
}

func TestRecordCorpus(t *testing.T) {
	if dir := os.Getenv("OID4VCGO_RECORDS_WRITE"); dir != "" {
		writeCorpus(t, dir)
		return
	}
	if dir := os.Getenv("OID4VCGO_RECORDS_READ"); dir != "" {
		readCorpus(t, dir)
		return
	}
	t.Run("own", func(t *testing.T) {
		dir := t.TempDir()
		writeCorpus(t, dir)
		readCorpus(t, dir)
	})
	kept, err := filepath.Glob(filepath.Join("testdata", "records", "*", "expected.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(kept) == 0 {
		t.Error("testdata/records holds no corpus of an earlier release")
	}
	for _, expected := range kept {
		dir := filepath.Dir(expected)
		t.Run(filepath.Base(dir), func(t *testing.T) { readCorpus(t, dir) })
	}
}

// writeCorpus writes a corpus to dir: each database's dump, and what
// reading a copy of it gave.
func writeCorpus(t *testing.T, dir string) {
	t.Helper()
	ctx := context.Background()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	file := corpusFile{Level: corpusLevel, Records: map[string]map[string]map[string]any{}}
	for _, c := range corpusDatabases {
		path := filepath.Join(t.TempDir(), c.name+".db")
		d, raw := openCorpusDB(t, path, c)
		if err := d.Migrate(ctx); err != nil {
			t.Fatalf("%s: Migrate: %v", c.name, err)
		}
		keys := map[string][]string{}
		for _, kind := range corpusKinds {
			if kind.sealedOnly && !c.sealed {
				continue
			}
			written, err := kind.write(ctx, d, c)
			if err != nil {
				t.Fatalf("%s: write %s: %v", c.name, kind.name, err)
			}
			if len(written) == 0 {
				t.Fatalf("%s: write %s: wrote no record", c.name, kind.name)
			}
			keys[kind.name] = written
		}
		dump := dumpSQLite(t, raw)
		if err := os.WriteFile(filepath.Join(dir, c.name+".sql"), dump, 0o600); err != nil {
			t.Fatal(err)
		}
		// What the writer reads back, from a copy: reading consumes
		// some records.
		file.Records[c.name] = readCorpusDatabase(t, ctx, "the corpus just written", dump, c, keys, nil)
	}
	out, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "expected.json"), append(out, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

// readCorpus reads the corpus in dir and holds each record to what its
// writer read back.
func readCorpus(t *testing.T, dir string) {
	t.Helper()
	ctx := context.Background()
	raw, err := os.ReadFile(filepath.Join(dir, "expected.json"))
	if err != nil {
		t.Fatal(err)
	}
	var file corpusFile
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("%s: expected.json: %v", dir, err)
	}
	if file.Level < 1 || len(file.Records) == 0 {
		t.Fatalf("%s: expected.json has level %d and %d databases", dir, file.Level, len(file.Records))
	}
	// A corpus of a later level may hold what this version doesn't know.
	later := file.Level > corpusLevel
	known := map[string]bool{}
	for _, c := range corpusDatabases {
		known[c.name] = true
		expected, ok := file.Records[c.name]
		if !ok {
			// A database this corpus's writer didn't have yet.
			continue
		}
		dump, err := os.ReadFile(filepath.Join(dir, c.name+".sql"))
		if err != nil {
			t.Fatal(err)
		}
		keys := map[string][]string{}
		for kind, records := range expected {
			for key := range records {
				keys[kind] = append(keys[kind], key)
			}
			sort.Strings(keys[kind])
		}
		got := readCorpusDatabase(t, ctx, dir, dump, c, keys, func(kind string) {
			if !later {
				t.Errorf("%s: %s: the corpus has records of kind %q, which this version doesn't read", dir, c.name, kind)
			}
		})
		for kind, records := range expected {
			for key, want := range records {
				have, ok := got[kind][key]
				if !ok {
					if _, read := got[kind]; read {
						t.Errorf("%s: %s: %s %q wasn't read", dir, c.name, kind, key)
					}
					continue
				}
				for _, difference := range corpusDifferences(want, have, later) {
					t.Errorf("%s: %s: %s %q: %s", dir, c.name, kind, key, difference)
				}
			}
		}
	}
	for name := range file.Records {
		if !known[name] && !later {
			t.Errorf("%s: the corpus has a database %q, which this version doesn't read", dir, name)
		}
	}
}

// readCorpusDatabase restores dump, the database c of the corpus that
// where names, upgrades its schema and reads the records of keys, by
// kind. unknown is called for a kind of keys this version has no reader
// for.
func readCorpusDatabase(t *testing.T, ctx context.Context, where string, dump []byte, c corpusDatabase, keys map[string][]string, unknown func(kind string)) map[string]map[string]any {
	t.Helper()
	path := filepath.Join(t.TempDir(), c.name+".db")
	restoreSQLite(t, path, dump)
	d, _ := openCorpusDB(t, path, c)
	if err := d.Migrate(ctx); err != nil {
		t.Fatalf("%s: %s: Migrate: %v", where, c.name, err)
	}
	if err := d.CheckSchema(ctx); err != nil {
		t.Fatalf("%s: %s: CheckSchema after Migrate: %v", where, c.name, err)
	}
	readers := map[string]corpusKind{}
	for _, kind := range corpusKinds {
		readers[kind.name] = kind
	}
	got := map[string]map[string]any{}
	names := make([]string, 0, len(keys))
	for kind := range keys {
		names = append(names, kind)
	}
	sort.Strings(names)
	for _, name := range names {
		kind, ok := readers[name]
		if !ok {
			if unknown != nil {
				unknown(name)
			}
			continue
		}
		records, err := kind.read(ctx, d, c, keys[name])
		if err != nil {
			t.Errorf("%s: %s: read %s: %v", where, c.name, name, err)
			continue
		}
		got[name] = records
	}
	return got
}

func openCorpusDB(t *testing.T, path string, c corpusDatabase) (*sqlstore.DB, *sql.DB) {
	t.Helper()
	raw, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	d, err := sqlstore.New(raw, sqlstore.SQLite, c.options())
	if err != nil {
		t.Fatal(err)
	}
	return d, raw
}

// dumpSQLite writes db's schema and rows as SQL statements, one a
// line, in a stable order: text a reviewer can read and git can diff.
// The tables come first, then their rows, then the indexes and
// triggers, so that restoring the rows fires no trigger.
func dumpSQLite(t *testing.T, db *sql.DB) []byte {
	t.Helper()
	var out bytes.Buffer
	schema, err := db.Query(`SELECT type, name, sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' ORDER BY type, name`)
	if err != nil {
		t.Fatal(err)
	}
	var tables, rest []string
	for schema.Next() {
		var kind, name, statement string
		if err := schema.Scan(&kind, &name, &statement); err != nil {
			t.Fatal(err)
		}
		statement = strings.Join(strings.Fields(statement), " ") + ";\n"
		if kind == "table" {
			tables = append(tables, name)
			out.WriteString(statement)
		} else {
			rest = append(rest, statement)
		}
	}
	if err := schema.Err(); err != nil {
		t.Fatal(err)
	}
	_ = schema.Close()
	for _, table := range tables {
		rows, err := db.Query(`SELECT * FROM "` + table + `" ORDER BY 1, 2`)
		if err != nil {
			// A table of one column.
			if rows, err = db.Query(`SELECT * FROM "` + table + `" ORDER BY 1`); err != nil {
				t.Fatal(err)
			}
		}
		columns, err := rows.Columns()
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			values := make([]any, len(columns))
			targets := make([]any, len(columns))
			for i := range values {
				targets[i] = &values[i]
			}
			if err := rows.Scan(targets...); err != nil {
				t.Fatal(err)
			}
			literals := make([]string, len(values))
			for i, v := range values {
				literals[i] = sqlLiteral(t, v)
			}
			fmt.Fprintf(&out, "INSERT INTO \"%s\" VALUES (%s);\n", table, strings.Join(literals, ", "))
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		_ = rows.Close()
	}
	for _, statement := range rest {
		out.WriteString(statement)
	}
	return out.Bytes()
}

// sqlLiteral is v, a value SQLite gave, as the literal that stores it
// in the same storage class.
func sqlLiteral(t *testing.T, v any) string {
	t.Helper()
	switch v := v.(type) {
	case nil:
		return "NULL"
	case int64:
		return fmt.Sprint(v)
	case float64:
		return fmt.Sprintf("%v", v)
	case bool:
		if v {
			return "1"
		}
		return "0"
	case string:
		return "'" + strings.ReplaceAll(v, "'", "''") + "'"
	case []byte:
		return "X'" + hex.EncodeToString(v) + "'"
	case time.Time:
		return "'" + v.Format(time.RFC3339Nano) + "'"
	default:
		t.Fatalf("a %T in a row", v)
		return ""
	}
}

// restoreSQLite runs dump's statements in a new database at path.
func restoreSQLite(t *testing.T, path string, dump []byte) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	for number, line := range strings.Split(strings.TrimSpace(string(dump)), "\n") {
		if _, err := db.Exec(line); err != nil {
			t.Fatalf("restore: statement %d (%.60s): %v", number+1, line, err)
		}
	}
}

// corpusFields is v's fields as expected.json holds them: structs and
// maps as objects by field name and key, slices as arrays, times as
// UTC instants, byte strings in hex, and the values an encoder
// withholds, secrets and private keys, spelled out. The corpus holds
// nothing that is secret.
func corpusFields(v any) any {
	return fieldsOf(reflect.ValueOf(v))
}

func fieldsOf(v reflect.Value) any {
	if !v.IsValid() {
		return nil
	}
	if v.CanInterface() {
		switch x := v.Interface().(type) {
		case time.Time:
			if x.IsZero() {
				return ""
			}
			return x.UTC().Format(time.RFC3339Nano)
		case time.Duration:
			return x.String()
		case fapi.Secret:
			return x.Reveal()
		case json.RawMessage:
			var compact bytes.Buffer
			if err := json.Compact(&compact, x); err != nil {
				return "invalid JSON: " + hex.EncodeToString(x)
			}
			return compact.String()
		case []byte:
			return hex.EncodeToString(x)
		case *ecdh.PrivateKey:
			if x == nil {
				return nil
			}
			return hex.EncodeToString(x.Bytes())
		case *ecdh.PublicKey:
			if x == nil {
				return nil
			}
			return hex.EncodeToString(x.Bytes())
		case *ecdsa.PrivateKey:
			if x == nil {
				return nil
			}
			scalar, err := x.Bytes()
			if err != nil {
				return "unreadable key: " + err.Error()
			}
			return hex.EncodeToString(scalar)
		}
	}
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if v.IsNil() {
			return nil
		}
		return fieldsOf(v.Elem())
	case reflect.Struct:
		out := map[string]any{}
		for i := 0; i < v.NumField(); i++ {
			if field := v.Type().Field(i); field.IsExported() {
				out[field.Name] = fieldsOf(v.Field(i))
			}
		}
		return out
	case reflect.Map:
		out := map[string]any{}
		for _, key := range v.MapKeys() {
			out[fmt.Sprint(key.Interface())] = fieldsOf(v.MapIndex(key))
		}
		return out
	case reflect.Slice, reflect.Array:
		out := make([]any, v.Len())
		for i := range out {
			out[i] = fieldsOf(v.Index(i))
		}
		return out
	case reflect.Bool:
		return v.Bool()
	case reflect.String:
		return v.String()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return fmt.Sprint(v.Int())
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return fmt.Sprint(v.Uint())
	case reflect.Float32, reflect.Float64:
		return fmt.Sprint(v.Float())
	}
	return fmt.Sprintf("a %s", v.Type())
}

// corpusDifferences lists where have, as this version read a record,
// differs from want, as its writer did. Every field the writer read
// must be there with its value. A field only this version has is one
// it added since. With later, the corpus is of a later level, and a
// field only the writer has is one this version doesn't know.
func corpusDifferences(want, have any, later bool) []string {
	// Through JSON, as want came: numbers are strings already.
	raw, err := json.Marshal(have)
	if err != nil {
		return []string{err.Error()}
	}
	var decoded any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return []string{err.Error()}
	}
	var out []string
	compareFields("", want, decoded, later, &out)
	return out
}

func compareFields(path string, want, have any, later bool, out *[]string) {
	if path == "" {
		path = "the record"
	}
	switch w := want.(type) {
	case map[string]any:
		h, ok := have.(map[string]any)
		if !ok {
			*out = append(*out, fmt.Sprintf("%s was %v and is now %v", path, want, have))
			return
		}
		for _, name := range sortedKeys(w) {
			value, ok := h[name]
			if !ok {
				if !later {
					*out = append(*out, fmt.Sprintf("%s.%s, which was %v, is gone", path, name, w[name]))
				}
				continue
			}
			compareFields(path+"."+name, w[name], value, later, out)
		}
	case []any:
		h, ok := have.([]any)
		if !ok || len(h) != len(w) {
			*out = append(*out, fmt.Sprintf("%s was %v and is now %v", path, want, have))
			return
		}
		for i := range w {
			compareFields(fmt.Sprintf("%s[%d]", path, i), w[i], h[i], later, out)
		}
	default:
		if !reflect.DeepEqual(want, have) {
			*out = append(*out, fmt.Sprintf("%s was %v and is now %v", path, want, have))
		}
	}
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
