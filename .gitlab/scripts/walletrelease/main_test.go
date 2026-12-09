package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const sha = "0123456789abcdef0123456789abcdef01234567"

func TestCommitFromNotes(t *testing.T) {
	for notes, want := range map[string]string{
		"Built from [idfoundry/oid4vcgo@0123456](https://gitlab.com/idfoundry/oid4vcgo/-/commit/" + sha + ").": sha,
		"Built from [IDFoundry/OID4VCgo@0123456](https://github.com/IDFoundry/OID4VCgo/commit/" + sha + ").":   sha,
		"Built from https://example.com/idfoundry/oid4vcgo/-/commit/" + sha:                                    "",
		"no commit": "",
	} {
		if got := commitFromNotes(notes); got != want {
			t.Errorf("commitFromNotes(%q) = %q, want %q", notes, got, want)
		}
	}
}

func TestVersionPattern(t *testing.T) {
	for v, ok := range map[string]bool{"1.2.3": true, "0.47.0-rc.1": true, "v1.2.3": false, "1.2": false, "1.2.3/../x": false} {
		if versionPattern.MatchString(v) != ok {
			t.Errorf("version %q: want %v", v, ok)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want int
	}{
		{"0.49.0", "0.48.0", 1}, {"0.48.0", "0.48.0", 0}, {"0.9.0", "0.10.0", -1},
		{"1.0.0", "1.0.0-rc.1", 1}, {"1.0.0-rc.1", "1.0.0-rc.2", -1}, {"10.0.0", "9.99.99", 1},
	} {
		if got := compareVersions(tc.a, tc.b); got != tc.want {
			t.Errorf("compareVersions(%s, %s) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

// fakeGitLab serves the package repository's releases, tags, generic
// packages and Maven packages (uploaded to the project, read through its
// group too).
type fakeGitLab struct {
	mu       sync.Mutex
	releases []map[string]any
	files    map[string][]byte
	maven    map[string][]byte
}

func (f *fakeGitLab) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := r.URL.EscapedPath()
	write := r.Method != http.MethodGet
	if write && r.Header.Get("PRIVATE-TOKEN") != "secret" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	switch {
	case strings.HasPrefix(p, "/api/projects/g%2Fp/packages/maven/"):
		name := strings.TrimPrefix(p, "/api/projects/g%2Fp/packages/maven/")
		if r.Method == http.MethodPut {
			if _, ok := f.maven[name]; ok {
				http.Error(w, "duplicate", http.StatusBadRequest)
				return
			}
			b, _ := io.ReadAll(r.Body)
			f.maven[name] = b
			w.WriteHeader(http.StatusOK)
			return
		}
		f.serveMaven(w, r, name)
	case strings.HasPrefix(p, "/api/groups/g/-/packages/maven/") && !write:
		f.serveMaven(w, r, strings.TrimPrefix(p, "/api/groups/g/-/packages/maven/"))
	case strings.HasPrefix(p, "/api/projects/g%2Fp/packages/generic/Pkg/"):
		name := strings.TrimPrefix(p, "/api/projects/g%2Fp/packages/generic/Pkg/")
		if r.Method == http.MethodPut {
			if _, ok := f.files[name]; ok {
				http.Error(w, "duplicate", http.StatusForbidden)
				return
			}
			b, _ := io.ReadAll(r.Body)
			f.files[name] = b
			w.WriteHeader(http.StatusCreated)
			return
		}
		b, ok := f.files[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	case p == "/api/projects/g%2Fp/releases" && r.Method == http.MethodPost:
		var rel map[string]any
		_ = json.NewDecoder(r.Body).Decode(&rel)
		f.releases = append([]map[string]any{rel}, f.releases...)
		w.WriteHeader(http.StatusCreated)
	case p == "/api/projects/g%2Fp/releases":
		_ = json.NewEncoder(w).Encode(f.releases)
	case strings.HasPrefix(p, "/api/projects/g%2Fp/releases/"), strings.HasPrefix(p, "/api/projects/g%2Fp/repository/tags/"):
		tag := p[strings.LastIndex(p, "/")+1:]
		for _, rel := range f.releases {
			if rel["tag_name"] == tag {
				w.WriteHeader(http.StatusOK)
				return
			}
		}
		http.NotFound(w, r)
	default:
		http.Error(w, "unexpected "+r.Method+" "+p, http.StatusTeapot)
	}
}

func (f *fakeGitLab) serveMaven(w http.ResponseWriter, r *http.Request, name string) {
	b, ok := f.maven[name]
	if !ok {
		http.NotFound(w, r)
		return
	}
	_, _ = w.Write(b)
}

func testConfig(t *testing.T, f *fakeGitLab) config {
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return config{apiBase: srv.URL + "/api", project: "g/p", pkg: "Pkg", token: "secret", client: srv.Client()}
}

func TestReleaseFlow(t *testing.T) {
	f := &fakeGitLab{files: map[string][]byte{}}
	c := testConfig(t, f)

	// Before any GitLab release, the previous release is WALLET_PREVIOUS.
	if _, err := c.previousCommit(); err == nil {
		t.Fatal("previousCommit without a release or WALLET_PREVIOUS")
	}
	c.previous = "none"
	if got, err := c.previousCommit(); err != nil || got != "" {
		t.Fatalf("previousCommit with none = %q, %v", got, err)
	}
	c.previous = "0.9.0@" + sha
	if got, err := c.previousCommit(); err != nil || got != sha {
		t.Fatalf("previousCommit = %q, %v", got, err)
	}
	if err := c.checkNew("0.9.0"); err == nil {
		t.Fatal("checkNew accepted the previous release's version")
	}
	if err := c.checkNew("0.8.1"); err == nil {
		t.Fatal("checkNew accepted an earlier version")
	}
	if err := c.checkNew("1.0.0"); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	zip := []byte("framework")
	if err := os.WriteFile(filepath.Join(dir, "Mobile.xcframework.zip"), zip, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(zip)
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(hex.EncodeToString(sum[:])+"  Mobile.xcframework.zip\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	notes := filepath.Join(t.TempDir(), "notes.md")
	newSHA := strings.Repeat("a", 40)
	if err := os.WriteFile(notes, []byte("Built from https://gitlab.com/idfoundry/oid4vcgo/-/commit/"+newSHA+"."), 0o600); err != nil {
		t.Fatal(err)
	}

	unauth := c
	unauth.token = ""
	if err := unauth.publish("1.0.0", newSHA, notes, dir); err == nil {
		t.Fatal("published without a token")
	}
	// A rerun after the files were uploaded skips them.
	if err := c.upload("1.0.0", "SHA256SUMS", filepath.Join(dir, "SHA256SUMS")); err != nil {
		t.Fatal(err)
	}
	if err := c.publish("1.0.0", newSHA, notes, dir); err != nil {
		t.Fatal(err)
	}
	if err := c.checkPublished("1.0.0", dir); err != nil {
		t.Fatal(err)
	}
	if got, err := c.latestCommit("1.0.0"); err != nil || got != newSHA {
		t.Fatalf("latestCommit = %q, %v", got, err)
	}
	if _, err := c.latestCommit("0.9.0"); err == nil {
		t.Fatal("latestCommit accepted a version that isn't the latest")
	}
	c.previous = ""
	if got, err := c.previousCommit(); err != nil || got != newSHA {
		t.Fatalf("previousCommit after a GitLab release = %q, %v", got, err)
	}
	if err := c.checkNew("1.0.0"); err == nil {
		t.Fatal("checkNew accepted a released version")
	}

	// A file already published with other content is refused.
	if err := os.WriteFile(filepath.Join(dir, "Mobile.xcframework.zip"), []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := c.publish("1.0.0", newSHA, notes, dir); err == nil || !strings.Contains(err.Error(), "other content") {
		t.Fatalf("publish over other content: %v", err)
	}
	if err := c.checkPublished("1.0.0", dir); err == nil {
		t.Fatal("checkPublished accepted a different file")
	}
}

func TestMavenFlow(t *testing.T) {
	f := &fakeGitLab{maven: map[string][]byte{}}
	c := testConfig(t, f)
	dir := t.TempDir()
	for name, body := range map[string]string{
		"oid4vcwallet-1.0.0.aar":         "aar",
		"oid4vcwallet-1.0.0-sources.jar": "sources",
		"oid4vcwallet-1.0.0.pom":         "pom",
		"oid4vcwallet-1.0.0.module":      "module",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	unauth := c
	unauth.token = ""
	if err := unauth.publishMaven("1.0.0", "dev.idfoundry", "oid4vcwallet", dir); err == nil {
		t.Fatal("published to the Maven registry without a token")
	}
	// A rerun after a file was uploaded skips it.
	if err := c.put(c.projectURL("/packages/maven/dev/idfoundry/oid4vcwallet/1.0.0/oid4vcwallet-1.0.0.pom"),
		filepath.Join(dir, "oid4vcwallet-1.0.0.pom")); err != nil {
		t.Fatal(err)
	}
	if err := c.publishMaven("1.0.0", "dev.idfoundry", "oid4vcwallet", dir); err != nil {
		t.Fatal(err)
	}
	if got := string(f.maven["dev/idfoundry/oid4vcwallet/1.0.0/oid4vcwallet-1.0.0.aar"]); got != "aar" {
		t.Fatalf("the registry's AAR is %q", got)
	}
	if err := c.publishMaven("1.0.0", "dev.idfoundry", "oid4vcwallet", dir); err != nil {
		t.Fatalf("rerun: %v", err)
	}

	// A file already published with other content is refused.
	if err := os.WriteFile(filepath.Join(dir, "oid4vcwallet-1.0.0.aar"), []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := c.publishMaven("1.0.0", "dev.idfoundry", "oid4vcwallet", dir); err == nil || !strings.Contains(err.Error(), "other content") {
		t.Fatalf("publishMaven over other content: %v", err)
	}
}
