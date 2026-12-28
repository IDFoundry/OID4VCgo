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

// The jobs of a pipeline in which both conformance suites passed.
const conformancePassed = `[{"name":"conformance-oid4vci","stage":"test","status":"success"},{"name":"conformance-oid4vp","stage":"test","status":"success"}]`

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
				case "GET /projects/1/pipelines":
					body = `[{"id":7,"status":"success","source":"web"}]`
				case "GET /projects/1/pipelines/7/jobs":
					body = conformancePassed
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
			// The pipeline's own commit: its jobs passed for this one to run.
			api := gitlabAPI{base: srv.URL, project: "1", commit: ref, client: srv.Client()}
			err := api.publish(tag, ref, "release notes")
			if (err != nil) != tc.wantError || (posts == 1) != tc.post {
				t.Errorf("publish returned %v, made %d POSTs", err, posts)
			}
		})
	}
}

func TestPublishRequiresGreenPipelineOnTheReleaseCommit(t *testing.T) {
	const ref = "1234567890abcdef1234567890abcdef12345678"
	const current = "fedcba0987654321fedcba0987654321fedcba09"
	const tag = "v1.2.3"
	job := func(name, stage, status string, allowFailure bool) string {
		return fmt.Sprintf(`{"name":%q,"stage":%q,"status":%q,"allow_failure":%v}`, name, stage, status, allowFailure)
	}
	jobs := func(jobs ...string) string { return "[" + strings.Join(jobs, ",") + "]" }
	passed := job("test", "test", "success", false)
	const failed = `[{"id":7,"status":"failed","source":"push","web_url":"https://example.test/-/pipelines/7"}]`
	for _, tc := range []struct {
		name     string
		commit   string // the pipeline's own
		released bool
		// The API's answers for ref's pipelines and pipeline 7's jobs; ""
		// is HTTP 500 for the pipelines, and for the jobs a request that
		// shouldn't be made.
		pipelines, jobs string
		published       bool // the release created
		wantError       string
	}{
		{"the release commit's own pipeline", ref, false, "", "", true, ""},
		{"already released", current, true, "", "", false, ""},
		{"passed", current, false, `[{"id":7,"status":"success","source":"push"}]`, "", true, ""},
		{"the newest push pipeline counts", current, false,
			`[{"id":3,"status":"failed","source":"push"},{"id":9,"status":"success","source":"push"}]`, "", true, ""},
		{"only a schedule ran", current, false, `[{"id":7,"status":"success","source":"schedule"}]`, "", false, "no push pipeline"},
		{"no pipeline", current, false, `[]`, "", false, "no push pipeline"},
		{"a test failed", current, false, failed,
			jobs(job("lint", "check", "success", false), job("test", "test", "failed", false), job("release", "release", "skipped", false)),
			false, "test failed"},
		{"only the release failed", current, false, failed,
			jobs(passed, job("interop-waltid", "test", "failed", true), job("release", "release", "failed", false), job("badges", "badges", "failed", false)),
			true, ""},
		{"still running", current, false, `[{"id":7,"status":"running","source":"push"}]`,
			jobs(passed, job("sqlstore", "test", "running", false)), false, "sqlstore running"},
		{"canceled", current, false, `[{"id":7,"status":"canceled","source":"push"}]`,
			jobs(passed, job("fips", "test", "canceled", false)), false, "fips canceled"},
		{"pipelines unavailable", current, false, "", "", false, "HTTP 500"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			posts := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					if r.URL.Path != "/projects/1/releases" {
						t.Errorf("unexpected POST %s", r.URL)
					}
					posts++
					w.WriteHeader(http.StatusCreated)
					fmt.Fprintf(w, `{"commit":{"id":%q}}`, ref)
					return
				}
				switch r.URL.Path {
				case "/projects/1/releases/" + tag, "/projects/1/repository/tags/" + tag:
					if !tc.released {
						http.NotFound(w, r)
						return
					}
					fmt.Fprintf(w, `{"commit":{"id":%q}}`, ref)
				case "/projects/1/pipelines/99/jobs":
					fmt.Fprint(w, conformancePassed)
				case "/projects/1/pipelines":
					if r.Header.Get("JOB-TOKEN") != "" {
						t.Error("the pipelines were read with the job token")
					}
					// The conformance suites' pipelines are listed on any
					// ref, once the push pipeline has passed.
					if q := r.URL.Query(); q.Get("sha") == ref && !q.Has("ref") {
						fmt.Fprint(w, `[{"id":99,"status":"success","source":"web"}]`)
						return
					}
					if q := r.URL.Query(); q.Get("sha") != ref || q.Get("ref") != "main" {
						t.Errorf("pipelines listed for %s", r.URL.RawQuery)
					}
					if tc.pipelines == "" {
						http.Error(w, "down", http.StatusInternalServerError)
						return
					}
					fmt.Fprint(w, tc.pipelines)
				case "/projects/1/pipelines/7/jobs":
					if tc.jobs == "" {
						t.Error("the jobs were listed although the pipeline's status decides")
						http.NotFound(w, r)
						return
					}
					fmt.Fprint(w, tc.jobs)
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			api := gitlabAPI{base: srv.URL, project: "1", token: "job", commit: tc.commit, branch: "main", client: srv.Client()}
			err := api.publish(tag, ref, "release notes")
			if (err == nil) != (tc.wantError == "") || (err != nil && !strings.Contains(err.Error(), tc.wantError)) {
				t.Errorf("publish returned %v, want an error containing %q", err, tc.wantError)
			}
			if (posts == 1) != tc.published {
				t.Errorf("publish created the release %d times, want published %v", posts, tc.published)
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
	write(".release-manifest.json", `{"oid4vcgo":"1.0","sqlstore":"1.0","svglogo":"0.0.0"}`)
	if err := os.Mkdir("sqlstore", 0700); err != nil {
		t.Fatal(err)
	}
	write("CHANGELOG.md", "## [1.1] Root release")
	write("sqlstore/CHANGELOG.md", "## [1.1] SQL release")
	write("go.mod", "module example.test/kit\n")
	write("sqlstore/go.mod", "module example.test/kit/sqlstore\n")
	doGit("add", ".")
	doGit("commit", "-m", "chore: initialize versions")
	initial := doGit("rev-parse", "HEAD")
	doGit("switch", "-c", "release-root")
	write(".release-manifest.json", `{"oid4vcgo":"1.1","sqlstore":"1.0","svglogo":"0.0.0"}`)
	doGit("commit", "-am", "chore: release root")
	doGit("switch", "main")
	doGit("merge", "--no-ff", "release-root", "-m", "chore: merge reviewed root release")
	root := doGit("rev-parse", "HEAD")
	write(".release-manifest.json", "{\n  \"sqlstore\": \"1.1\",\n  \"oid4vcgo\": \"1.1\",\n  \"svglogo\": \"0.0.0\"\n}")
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
	// later main pipeline can finish SQL and safely rerun both checks, each
	// release commit's own pipeline having passed its checks (here, failed
	// in its release job alone).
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
		switch r.URL.Path {
		case "/projects/1/pipelines":
			// The conformance suites passed on main before the root
			// release merged: the commit both releases share their code with.
			if q := r.URL.Query(); !q.Has("ref") {
				if q.Get("sha") == initial {
					fmt.Fprint(w, `[{"id":6,"status":"success","source":"web"}]`)
				} else {
					fmt.Fprint(w, `[]`)
				}
				return
			}
			if q := r.URL.Query(); (q.Get("sha") != root && q.Get("sha") != sql) || q.Get("ref") != "main" {
				t.Errorf("pipelines listed for %s", r.URL.RawQuery)
			}
			fmt.Fprint(w, `[{"id":5,"status":"failed","source":"push"}]`)
			return
		case "/projects/1/pipelines/6/jobs":
			fmt.Fprint(w, conformancePassed)
			return
		case "/projects/1/pipelines/5/jobs":
			fmt.Fprint(w, `[{"name":"test","stage":"test","status":"success"},{"name":"release","stage":"release","status":"failed"}]`)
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
	t.Setenv("CI_COMMIT_BRANCH", "main")
	if err := run(false); err == nil {
		t.Fatal("SQL creation failure was lost")
	}
	for range 2 {
		if err := run(false); err != nil {
			t.Fatal(err)
		}
	}
	if posts["v1.1"] != 1 || posts["sqlstore/v1.1"] != 2 || len(posts) != 2 {
		t.Errorf("creation attempts after retries: %v", posts)
	}
}

func TestLocalDryRunPreviewsUncommittedNotes(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("CI_COMMIT_SHA", "")
	for _, dir := range []string{"sqlstore", "svglogo"} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for path, data := range map[string]string{
		".release-manifest.json": `{"oid4vcgo":"1.2","sqlstore":"1.0","svglogo":"0.1.0"}`,
		"CHANGELOG.md":           "## [1.2] Root release",
		"sqlstore/CHANGELOG.md":  "## [1.0] SQL release",
		"svglogo/CHANGELOG.md":   "## 0.1.0 (2026-12-28)\n\nThe first release",
		"go.mod":                 "module example.test/kit\n",
		"sqlstore/go.mod":        "module example.test/kit/sqlstore\n",
		"svglogo/go.mod":         "module example.test/kit/svglogo\n",
	} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := run(true); err != nil {
		t.Fatal(err)
	}
}

// A component the manifest has at 0.0.0 has no release yet: nothing of
// it is read or tagged, and the others are released as ever. A manifest
// that leaves a component out is still an error.
func TestReleaseLeavesAComponentWithNoReleaseYet(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("CI_COMMIT_SHA", "")
	if err := os.Mkdir("sqlstore", 0700); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		".release-manifest.json": `{"oid4vcgo":"1.2","sqlstore":"1.0","svglogo":"0.0.0"}`,
		"CHANGELOG.md":           "## [1.2] Root release",
		"sqlstore/CHANGELOG.md":  "## [1.0] SQL release",
		"go.mod":                 "module example.test/kit\n",
		"sqlstore/go.mod":        "module example.test/kit/sqlstore\n",
	}
	for path, data := range files {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	// svglogo has no directory here: a run that read its changelog or
	// its go.mod would fail.
	if err := run(true); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(".release-manifest.json", []byte(`{"oid4vcgo":"1.2","sqlstore":"1.0"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run(true); err == nil || !strings.Contains(err.Error(), "no version for svglogo") {
		t.Errorf("a manifest without svglogo: %v", err)
	}
	if err := os.WriteFile(".release-manifest.json", []byte(`{"oid4vcgo":"1.2","sqlstore":"1.0","svglogo":"0.1.0"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run(true); err == nil || !strings.Contains(err.Error(), "svglogo/v0.1.0") {
		t.Errorf("a first release without its changelog: %v", err)
	}
}

// A module's path names its major version from v2 on, so a version is
// released only under a major version the path names.
func TestCheckMajorVersion(t *testing.T) {
	const plain, v2 = "module example.test/kit\n\ngo 1.27.5\n", "// The module.\nmodule example.test/kit/v2 // v2\n"
	for _, tc := range []struct {
		gomod, version string
		ok             bool
	}{
		{plain, "0.111.0", true},
		{plain, "1.0.0", true},
		{plain, "1.24.3", true},
		{plain, "2.0.0", false},
		{plain, "10.0.0", false},
		{"module \"example.test/kit\"\n", "1.0.0", true},
		{"module example.test/kit/sqlstore\n", "0.34.0", true},
		{"module example.test/kit/sqlstore\n", "2.0.0", false},
		{"module example.test/kit/v2\n", "2.3.0", true},
		{"module example.test/kit/v2/sqlstore\n", "2.0.0", false},
		{"module example.test/kit/v2\n", "1.9.0", false},
		{"module example.test/kit/v2\n", "3.0.0", false},
		{"module example.test/kit/v1\n", "1.0.0", false},
		{"module example.test/kit/v12\n", "12.0.0", true},
		{plain, "", false},
		{plain, "v1.0.0", false},
		{plain, "-1.0.0", false},
		{"go 1.27.5\n", "1.0.0", false},
		{"", "1.0.0", false},
	} {
		err := checkMajorVersion([]byte(tc.gomod), tc.version)
		if (err == nil) != tc.ok {
			t.Errorf("%q as %q: %v, want ok=%v", strings.TrimSpace(tc.gomod), tc.version, err, tc.ok)
		}
	}
	if err := checkMajorVersion([]byte(v2), "2.0.0"); err != nil {
		t.Errorf("a module line with a comment after it: %v", err)
	}
}

// A release whose version the module path doesn't name is refused before
// anything is tagged: v2.0.0 is what a breaking change after v1.0.0
// computes.
func TestReleaseRefusesAMajorVersionTheModulePathDoesNotName(t *testing.T) {
	for name, versions := range map[string]string{
		"the library": `{"oid4vcgo":"2.0.0","sqlstore":"0.34.0","svglogo":"0.0.0"}`,
		"sqlstore":    `{"oid4vcgo":"1.4.0","sqlstore":"2.0.0","svglogo":"0.0.0"}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			t.Setenv("CI_COMMIT_SHA", "")
			if err := os.Mkdir("sqlstore", 0700); err != nil {
				t.Fatal(err)
			}
			for path, data := range map[string]string{
				".release-manifest.json": versions,
				"CHANGELOG.md":           "## [2.0.0] Root release\n## [1.4.0] Root release",
				"sqlstore/CHANGELOG.md":  "## [2.0.0] SQL release\n## [0.34.0] SQL release",
				"go.mod":                 "module example.test/kit\n",
				"sqlstore/go.mod":        "module example.test/kit/sqlstore\n",
			} {
				if err := os.WriteFile(path, []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
			}
			err := run(true)
			if err == nil || !strings.Contains(err.Error(), "v2.0.0: module example.test/kit") || !strings.Contains(err.Error(), "v0 or v1 only") {
				t.Errorf("run = %v, want v2.0.0 refused for its module path", err)
			}
		})
	}
}

func TestPublishRequiresConformanceOnTheReleaseCode(t *testing.T) {
	const ref = "1234567890abcdef1234567890abcdef12345678"
	const before = "abcdefabcdefabcdefabcdefabcdefabcdefabcd" // main before the release merged
	const tag = "v1.2.3"
	jobs := func(statuses ...string) string {
		var all []string
		for i := 0; i+1 < len(statuses); i += 2 {
			all = append(all, fmt.Sprintf(`{"name":%q,"stage":"test","status":%q}`, statuses[i], statuses[i+1]))
		}
		return "[" + strings.Join(all, ",") + "]"
	}
	const vci, vp = "conformance-oid4vci", "conformance-oid4vp"
	const pushOnly = `[{"id":9,"status":"running","source":"push"}]`
	push := jobs("test", "success", "release", "running")
	for _, tc := range []struct {
		name     string
		released bool
		// The API's answers: each commit's pipelines, newest first (none
		// is HTTP 500), and each pipeline's jobs (none is HTTP 500).
		pipelines map[string]string
		jobs      map[string]string
		published bool
		wantError string
	}{
		{"passed on the release commit", false,
			map[string]string{ref: `[{"id":9},{"id":7},{"id":1}]`},
			map[string]string{"9": push, "7": jobs(vci, "success", vp, "success", "conformance-newer-suite", "failed")},
			true, ""},
		{"passed before the release merged", false,
			map[string]string{ref: pushOnly, before: `[{"id":7}]`},
			map[string]string{"9": push, "7": conformancePassed},
			true, ""},
		{"each suite passed in a pipeline of its own", false,
			map[string]string{ref: `[{"id":8},{"id":7}]`},
			map[string]string{"8": jobs(vci, "success", vp, "failed"), "7": jobs(vci, "failed", vp, "success")},
			true, ""},
		{"a suite failed", false,
			map[string]string{ref: pushOnly, before: `[{"id":7}]`},
			map[string]string{"9": push, "7": jobs(vci, "success", vp, "failed")},
			false, "no passing run of conformance-oid4vp on the code of " + ref + " (looked at " + ref + ", " + before + ")"},
		{"a suite still running", false,
			map[string]string{ref: `[{"id":7}]`, before: `[]`},
			map[string]string{"7": jobs(vci, "running", vp, "success")},
			false, "no passing run of conformance-oid4vci on"},
		{"the suites never ran", false,
			map[string]string{ref: pushOnly, before: `[{"id":3,"source":"schedule"}]`},
			map[string]string{"9": push, "3": jobs("fuzz", "success")},
			false, "no passing run of conformance-oid4vci and conformance-oid4vp on"},
		{"already released", true, nil, nil, false, ""},
		{"pipelines unavailable", false, nil, nil, false, "HTTP 500"},
		{"jobs unavailable", false, map[string]string{ref: `[{"id":7}]`}, nil, false, "HTTP 500"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			posts := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					posts++
					w.WriteHeader(http.StatusCreated)
					fmt.Fprintf(w, `{"commit":{"id":%q}}`, ref)
					return
				}
				if r.URL.Path == "/projects/1/releases/"+tag || r.URL.Path == "/projects/1/repository/tags/"+tag {
					if !tc.released {
						http.NotFound(w, r)
						return
					}
					fmt.Fprintf(w, `{"commit":{"id":%q}}`, ref)
					return
				}
				if tc.released {
					t.Errorf("unexpected request %s for a version already released", r.URL)
				}
				if r.Header.Get("JOB-TOKEN") != "" {
					t.Error("the pipelines were read with the job token")
				}
				var body string
				var found bool
				if r.URL.Path == "/projects/1/pipelines" {
					if r.URL.Query().Has("ref") {
						t.Errorf("the conformance pipelines were listed for one ref: %s", r.URL.RawQuery)
					}
					body, found = tc.pipelines[r.URL.Query().Get("sha")]
				} else if id, ok := strings.CutPrefix(r.URL.Path, "/projects/1/pipelines/"); ok {
					body, found = tc.jobs[strings.TrimSuffix(id, "/jobs")]
				}
				if !found {
					http.Error(w, "down", http.StatusInternalServerError)
					return
				}
				fmt.Fprint(w, body)
			}))
			defer srv.Close()
			api := gitlabAPI{base: srv.URL, project: "1", token: "job", commit: ref, branch: "main", client: srv.Client(),
				sameCode: func(revision string) ([]string, error) { return []string{revision, before}, nil }}
			err := api.publish(tag, ref, "release notes")
			if (err == nil) != (tc.wantError == "") || (err != nil && !strings.Contains(err.Error(), tc.wantError)) {
				t.Errorf("publish returned %v, want an error containing %q", err, tc.wantError)
			}
			if (posts == 1) != tc.published {
				t.Errorf("publish created the release %d times, want published %v", posts, tc.published)
			}
		})
	}
}

func TestSameCodeCommits(t *testing.T) {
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
	// A release merge request as release-prep.sh and its review leave it,
	// merged into main; code also changes the code when it's set.
	release := func(version, code string) (merge, branch string) {
		t.Helper()
		doGit("switch", "-c", "release-"+version)
		write(".release-manifest.json", `{"oid4vcgo":"`+version+`"}`)
		for _, path := range []string{"CHANGELOG.md", "UPGRADING.md", "sqlstore/CHANGELOG.md", "sqlstore/README.md", "svglogo/CHANGELOG.md"} {
			write(path, version)
		}
		if code != "" {
			write("code.go", code)
		}
		doGit("add", ".")
		doGit("commit", "-m", "chore: release "+version)
		branch = doGit("rev-parse", "HEAD")
		doGit("switch", "main")
		doGit("merge", "--no-ff", "release-"+version, "-m", "merge the release of "+version)
		return doGit("rev-parse", "HEAD"), branch
	}
	same := func(revision string, want ...string) {
		t.Helper()
		got, err := sameCodeCommits(revision)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) == 0 || got[0] != revision {
			t.Fatalf("the commits with the code of %s don't start with it: %v", revision, got)
		}
		wanted := map[string]bool{revision: true}
		for _, commit := range want {
			wanted[commit] = true
		}
		for _, commit := range got {
			if !wanted[commit] {
				t.Errorf("%s counted as having the code of %s", commit, revision)
			}
			delete(wanted, commit)
		}
		for commit := range wanted {
			t.Errorf("%s not counted as having the code of %s", commit, revision)
		}
	}
	doGit("init", "-b", "main")
	doGit("config", "user.name", "Release test")
	doGit("config", "user.email", "release@example.test")
	doGit("config", "commit.gpgsign", "false")
	for _, dir := range []string{"sqlstore", "svglogo"} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	write("code.go", "package one")
	doGit("add", ".")
	doGit("commit", "-m", "feat: the first code")
	write("code.go", "package two")
	doGit("commit", "-am", "fix: the code the release has")
	before := doGit("rev-parse", "HEAD")

	// The release commit, its branch's head and main before the merge have
	// one code; the commit before them another.
	merge, branch := release("1.1", "")
	same(merge, branch, before)

	// A release branch that also changed code: only its head has the
	// release's code, and main before the merge (the last release) doesn't.
	merge2, branch2 := release("1.2", "package three")
	same(merge2, branch2)

	for paths, want := range map[string]bool{
		"":                 true,
		"CHANGELOG.md\x00": true,
		".release-manifest.json\x00UPGRADING.md\x00sqlstore/CHANGELOG.md\x00sqlstore/README.md\x00svglogo/CHANGELOG.md\x00": true,
		"svglogo/README.md\x00":       false,
		"CHANGELOG.md\x00code.go\x00": false,
		"docs/CHANGELOG.md\x00":       false,
		"README.md\x00":               false,
	} {
		if got := onlyReleaseFiles(paths); got != want {
			t.Errorf("onlyReleaseFiles(%q) = %v, want %v", paths, got, want)
		}
	}
}
