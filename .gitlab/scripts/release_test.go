package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestPublishVerifiesTagAndRelease(t *testing.T) {
	const ref = "1234567890abcdef1234567890abcdef12345678"
	const tag = "sqlstore/v1.2.3"
	const good = `{"commit":{"id":"` + ref + `"}}`
	const wrong = `{"commit":{"id":"other"}}`
	for _, tc := range []struct {
		name, release, tag, created string
		post, wantError             bool
	}{
		{"new", "", "", good, true, false},
		{"tag already present", "", good, good, true, false},
		{"already released", good, good, "", false, false},
		{"existing tag differs", "", wrong, "", false, true},
		{"existing tag lacks commit", "", "{}", "", false, true},
		{"existing release differs", wrong, good, "", false, true},
		{"release without tag", good, "", "", false, true},
		{"creation returned different commit", "", "", wrong, true, true},
		{"creation omitted commit", "", "", "{}", true, true},
		{"unreadable creation response", "", "", "{", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			posts := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body string
				switch r.Method + " " + r.URL.EscapedPath() {
				case "GET /projects/1/releases/sqlstore%2Fv1.2.3":
					body = tc.release
				case "GET /projects/1/repository/tags/sqlstore%2Fv1.2.3":
					body = tc.tag
				case "POST /projects/1/releases":
					posts++
					var request map[string]string
					if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request["tag_name"] != tag || request["ref"] != ref {
						t.Errorf("unexpected creation request %v, %v", request, err)
					}
					w.WriteHeader(http.StatusCreated)
					body = tc.created
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
				}
				if body == "" {
					http.NotFound(w, r)
					return
				}
				fmt.Fprint(w, body)
			}))
			defer srv.Close()
			api := gitlabAPI{base: srv.URL, project: "1", client: srv.Client()}
			err := api.publish(tag, ref, "release notes")
			if (err != nil) != tc.wantError || (posts == 1) != tc.post {
				t.Errorf("publish returned %v, made %d POSTs", err, posts)
			}
		})
	}
}

func TestReleaseRetriesUseEachComponentsMainCommit(t *testing.T) {
	t.Chdir(t.TempDir())
	doGit := func(args ...string) string {
		t.Helper()
		out, err := git(args...)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(out))
	}
	write := func(path, contents string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	doGit("init", "-b", "main")
	doGit("config", "user.name", "Release test")
	doGit("config", "user.email", "release@example.test")
	doGit("config", "commit.gpgsign", "false")
	write(".release-manifest.json", `{"oid4vcgo":"1.0","sqlstore":"1.0"}`)
	if err := os.Mkdir("sqlstore", 0700); err != nil {
		t.Fatal(err)
	}
	write("CHANGELOG.md", "## [1.1] Root release")
	write("sqlstore/CHANGELOG.md", "## [1.1] SQL release")
	doGit("add", ".")
	doGit("commit", "-m", "chore: initialize versions")
	doGit("switch", "-c", "release-root")
	write(".release-manifest.json", `{"oid4vcgo":"1.1","sqlstore":"1.0"}`)
	doGit("commit", "-am", "chore: release root")
	doGit("switch", "main")
	doGit("merge", "--no-ff", "release-root", "-m", "chore: merge reviewed root release")
	root := doGit("rev-parse", "HEAD")
	write(".release-manifest.json", "{\n  \"sqlstore\": \"1.1\",\n  \"oid4vcgo\": \"1.1\"\n}")
	doGit("commit", "-am", "chore: release sqlstore")
	sql := doGit("rev-parse", "HEAD")
	write("CHANGELOG.md", "## [1.1] Later wording")
	write("sqlstore/CHANGELOG.md", "## [1.1] Later wording")
	doGit("commit", "-am", "docs: ordinary main change")
	history := strings.Fields(doGit("log", "--first-parent", "--format=%H", "HEAD", "--", ".release-manifest.json"))
	for component, want := range map[string]string{"oid4vcgo": root, "sqlstore": sql} {
		got, err := versionCommit(history, component, "1.1")
		if err != nil || got != want {
			t.Errorf("%s: version commit %q, %v, want %q", component, got, err, want)
		}
	}
	if _, err := versionCommit(history, "sqlstore", "9.9"); err == nil {
		t.Error("found a revision for an unknown version")
	}
	// Simulate a pipeline that published root before SQL failed. An ordinary
	// later main pipeline can finish SQL and safely rerun both checks.
	released := map[string]string{}
	posts := map[string]int{}
	targets := map[string]string{"v1.1": root, "sqlstore/v1.1": sql}
	notes := map[string]string{"v1.1": "## [1.1] Root release", "sqlstore/v1.1": "## [1.1] SQL release"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			var request map[string]string
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Error(err)
				return
			}
			tag, ref := request["tag_name"], request["ref"]
			if request["description"] != notes[tag] {
				t.Errorf("%s published notes %q", tag, request["description"])
			}
			if targets[tag] != ref {
				t.Errorf("%s creation at %q, want %q", tag, ref, targets[tag])
			}
			posts[tag]++
			if tag == "sqlstore/v1.1" && posts[tag] == 1 {
				http.Error(w, "retry later", http.StatusServiceUnavailable)
				return
			}
			released[tag] = ref
			w.WriteHeader(http.StatusCreated)
			fmt.Fprintf(w, `{"commit":{"id":%q}}`, ref)
			return
		}
		for tag, ref := range released {
			if r.URL.Path == "/projects/1/releases/"+tag || r.URL.Path == "/projects/1/repository/tags/"+tag {
				fmt.Fprintf(w, `{"commit":{"id":%q}}`, ref)
				return
			}
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	t.Setenv("CI_API_V4_URL", srv.URL)
	t.Setenv("CI_JOB_TOKEN", "test")
	t.Setenv("CI_PROJECT_ID", "1")
	t.Setenv("CI_COMMIT_SHA", doGit("rev-parse", "HEAD"))
	if err := run(false); err == nil {
		t.Fatal("SQL creation failure was lost")
	}
	for range 2 {
		if err := run(false); err != nil {
			t.Fatal(err)
		}
	}
	if posts["v1.1"] != 1 || posts["sqlstore/v1.1"] != 2 {
		t.Errorf("creation attempts after retries: %v", posts)
	}
}

func TestLocalDryRunPreviewsUncommittedNotes(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("CI_COMMIT_SHA", "")
	if err := os.Mkdir("sqlstore", 0700); err != nil {
		t.Fatal(err)
	}
	for path, data := range map[string]string{
		".release-manifest.json": `{"oid4vcgo":"1.2","sqlstore":"1.0"}`,
		"CHANGELOG.md":           "## [1.2] Root release",
		"sqlstore/CHANGELOG.md":  "## [1.0] SQL release",
	} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := run(true); err != nil {
		t.Fatal(err)
	}
}
