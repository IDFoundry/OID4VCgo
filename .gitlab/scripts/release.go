// Command release creates the GitLab release, and with it the tag, for each
// version .release-manifest.json names that isn't released yet. The release
// job runs it on every main pipeline, so merging a release merge request
// (from .gitlab/scripts/release-prep.sh) releases its versions, and a run
// with nothing new does nothing.
//
// Each release tags the first main commit carrying its version and takes its
// notes from the version's section of the component's CHANGELOG.md. It
// authenticates with the job's own CI_JOB_TOKEN: no stored token.
//
// Usage (from the repository root): go run .gitlab/scripts/release.go [-dry-run]
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"
)

type component struct {
	name      string // key in .release-manifest.json
	tagPrefix string
	changelog string
}

var components = []component{
	{name: "oid4vcgo", tagPrefix: "v", changelog: "CHANGELOG.md"},
	{name: "sqlstore", tagPrefix: "sqlstore/v", changelog: "sqlstore/CHANGELOG.md"},
}

func main() {
	dryRun := flag.Bool("dry-run", false, "print what would be released without calling the API")
	flag.Parse()
	if err := run(*dryRun); err != nil {
		fmt.Fprintln(os.Stderr, "release:", err)
		os.Exit(1)
	}
}

func run(dryRun bool) error {
	raw, err := os.ReadFile(".release-manifest.json")
	if err != nil {
		return err
	}
	var manifest map[string]string
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return fmt.Errorf(".release-manifest.json: %w", err)
	}

	api := gitlabAPI{
		base:    os.Getenv("CI_API_V4_URL"),
		project: os.Getenv("CI_PROJECT_ID"),
		token:   os.Getenv("CI_JOB_TOKEN"),
		client:  &http.Client{Timeout: 30 * time.Second},
	}
	ref := os.Getenv("CI_COMMIT_SHA")
	if !dryRun && (api.base == "" || api.project == "" || api.token == "" || ref == "") {
		return errors.New("CI_API_V4_URL, CI_PROJECT_ID, CI_JOB_TOKEN and CI_COMMIT_SHA must be set (run in CI, or pass -dry-run)")
	}

	// A local dry-run also previews uncommitted release notes. CI always has
	// a commit and reads the manifest history and the reviewed changelog.
	var history []string
	if ref != "" {
		history, err = manifestHistory(ref)
		if err != nil {
			return err
		}
	}
	for _, c := range components {
		version, ok := manifest[c.name]
		if !ok || version == "" {
			return fmt.Errorf(".release-manifest.json has no version for %s", c.name)
		}
		tag := c.tagPrefix + version
		var changelog []byte
		revision := "the reviewed release commit"
		if ref == "" {
			changelog, err = os.ReadFile(c.changelog)
		} else {
			revision, err = versionCommit(history, c.name, version)
			if err == nil {
				changelog, err = git("show", revision+":"+c.changelog)
			}
		}
		if err != nil {
			return fmt.Errorf("%s: %w", tag, err)
		}
		notes, err := changelogSection(changelog, c.changelog, version)
		if err != nil {
			return fmt.Errorf("%s: %w", tag, err)
		}
		if dryRun {
			fmt.Printf("%s: would release at %s with notes:\n%s\n\n", tag, revision, notes)
			continue
		}
		if err := api.publish(tag, revision, notes); err != nil {
			return fmt.Errorf("%s: %w", tag, err)
		}
		fmt.Printf("%s: release verified at %s\n", tag, revision)
	}
	return nil
}

func git(args ...string) ([]byte, error) {
	out, err := exec.Command("git", args...).Output()
	if err != nil {
		return nil, fmt.Errorf("git %s: %w", strings.Join(args, " "), err)
	}
	return out, nil
}

// history lists first-parent commits that changed the manifest, newest first.
// The other component can change several times while this version stays current.
func versionCommit(history []string, component, version string) (string, error) {
	var revision string
	for _, commit := range history {
		raw, err := git("show", commit+":.release-manifest.json")
		if err != nil {
			return "", err
		}
		var manifest map[string]string
		if err := json.Unmarshal(raw, &manifest); err != nil {
			return "", fmt.Errorf("manifest at %s: %w", commit, err)
		}
		if manifest[component] != version {
			break
		}
		revision = commit
	}
	if revision == "" {
		return "", fmt.Errorf("no main commit found for %s version %s", component, version)
	}
	return revision, nil
}

func manifestHistory(ref string) ([]string, error) {
	shallow, err := git("rev-parse", "--is-shallow-repository")
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(string(shallow)) != "false" {
		return nil, errors.New("release version lookup requires full Git history")
	}
	history, err := git("log", "--first-parent", "--format=%H", ref, "--", ".release-manifest.json")
	return strings.Fields(string(history)), err
}

// changelogSection returns the body of the "## [version]" (or "## version")
// section of a CHANGELOG.md, up to the next "## " heading, trimmed.
func changelogSection(raw []byte, path, version string) (string, error) {
	var b strings.Builder
	in := false
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "## ") {
			if in {
				break
			}
			heading := strings.TrimPrefix(line, "## ")
			if strings.HasPrefix(heading, "["+version+"]") || strings.HasPrefix(heading, version+" ") {
				in = true
				b.WriteString(line + "\n")
			}
			continue
		}
		if in {
			b.WriteString(line + "\n")
		}
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	if !in {
		return "", fmt.Errorf("%s has no section for %s", path, version)
	}
	return strings.TrimSpace(b.String()), nil
}

type gitlabAPI struct {
	base, project, token string
	client               *http.Client
}

func (a gitlabAPI) releaseURL(tag string) string {
	u := fmt.Sprintf("%s/projects/%s/releases", a.base, url.PathEscape(a.project))
	if tag != "" {
		u += "/" + url.PathEscape(tag)
	}
	return u
}

func (a gitlabAPI) do(method, u string, body any) (int, []byte, error) {
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, u, r)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("JOB-TOKEN", a.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, out, err
}

// Both the tag and release endpoints identify the target commit in commit.id.
func checkRevision(body []byte, want string) error {
	var object struct {
		Commit struct {
			ID string `json:"id"`
		} `json:"commit"`
	}
	if err := json.Unmarshal(body, &object); err != nil {
		return fmt.Errorf("decode commit: %w", err)
	}
	if object.Commit.ID != want {
		return fmt.Errorf("commit %q, expected %s", object.Commit.ID, want)
	}
	return nil
}

func (a gitlabAPI) existsAt(endpoint, ref string) (bool, error) {
	status, body, err := a.do(http.MethodGet, endpoint, nil)
	switch {
	case err != nil:
		return false, err
	case status == http.StatusOK:
		return true, checkRevision(body, ref)
	case status == http.StatusNotFound:
		return false, nil
	default:
		return false, fmt.Errorf("HTTP %d: %s", status, body)
	}
}

func (a gitlabAPI) publish(tag, ref, notes string) error {
	released, err := a.existsAt(a.releaseURL(tag), ref)
	if err != nil {
		return fmt.Errorf("checking release: %w", err)
	}
	tagURL := fmt.Sprintf("%s/projects/%s/repository/tags/%s", a.base, url.PathEscape(a.project), url.PathEscape(tag))
	tagged, err := a.existsAt(tagURL, ref)
	if err != nil {
		return fmt.Errorf("checking tag: %w", err)
	}
	if released {
		if !tagged {
			return errors.New("release exists but its tag is missing")
		}
		return nil
	}
	// GitLab uses ref only when creating a new tag. Check the POST response
	// as well, since a tag could have appeared after the lookup.
	status, body, err := a.do(http.MethodPost, a.releaseURL(""), map[string]string{
		"name":        tag,
		"tag_name":    tag,
		"ref":         ref,
		"description": notes,
	})
	if err != nil {
		return err
	}
	if status != http.StatusCreated {
		return fmt.Errorf("creating release: HTTP %d: %s", status, body)
	}
	return checkRevision(body, ref)
}
