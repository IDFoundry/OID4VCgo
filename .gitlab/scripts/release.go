// Command release creates the GitLab release, and with it the tag, for each
// version .release-manifest.json names that isn't released yet. The release
// job runs it on every main pipeline, so merging a release merge request
// (from .gitlab/scripts/release-prep.sh) releases its versions, and a run
// with nothing new does nothing.
//
// Each release tags the first main commit carrying its version and takes its
// notes from the version's section of the component's CHANGELOG.md. A version
// another commit than the pipeline's own introduced (a release an earlier
// pipeline didn't make) is tagged only once that commit's own push pipeline
// on the branch has passed every job before the release stage, read from the
// public API. It authenticates with the job's own CI_JOB_TOKEN: no stored
// token.
//
// No version is tagged before both OIDF conformance suites have passed on
// its code: on the release commit, or on a commit that differs from it in
// the release's own files alone (main before the merge, or the release
// branch's head, where the suites run before a release merges).
//
// No version is tagged under a major version its module's path doesn't
// name (checkMajorVersion): v2.0.0 of a module without a /v2 path, say.
//
// A component the manifest has at 0.0.0 has no release yet, and gets
// none until release-prep.sh gives it a version.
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
	"regexp"
	"strconv"
	"strings"
	"time"
)

type component struct {
	name      string // key in .release-manifest.json
	tagPrefix string
	changelog string
	gomod     string // the released module's go.mod
}

var components = []component{
	{name: "oid4vcgo", tagPrefix: "v", changelog: "CHANGELOG.md", gomod: "go.mod"},
	{name: "sqlstore", tagPrefix: "sqlstore/v", changelog: "sqlstore/CHANGELOG.md", gomod: "sqlstore/go.mod"},
	{name: "svglogo", tagPrefix: "svglogo/v", changelog: "svglogo/CHANGELOG.md", gomod: "svglogo/go.mod"},
}

// unreleased is the version .release-manifest.json gives a component
// before its first release.
const unreleased = "0.0.0"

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
		base:     os.Getenv("CI_API_V4_URL"),
		project:  os.Getenv("CI_PROJECT_ID"),
		token:    os.Getenv("CI_JOB_TOKEN"),
		commit:   os.Getenv("CI_COMMIT_SHA"),
		branch:   os.Getenv("CI_COMMIT_BRANCH"),
		sameCode: sameCodeCommits,
		client:   &http.Client{Timeout: 30 * time.Second},
	}
	ref := api.commit
	if !dryRun && (api.base == "" || api.project == "" || api.token == "" || ref == "" || api.branch == "") {
		return errors.New("CI_API_V4_URL, CI_PROJECT_ID, CI_JOB_TOKEN, CI_COMMIT_SHA and CI_COMMIT_BRANCH must be set (run in CI, or pass -dry-run)")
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
		if version == unreleased {
			fmt.Printf("%s: no release yet\n", c.name)
			continue
		}
		tag := c.tagPrefix + version
		var changelog, gomod []byte
		revision := "the reviewed release commit"
		if ref == "" {
			if changelog, err = os.ReadFile(c.changelog); err == nil {
				gomod, err = os.ReadFile(c.gomod)
			}
		} else {
			revision, err = versionCommit(history, c.name, version)
			if err == nil {
				changelog, err = git("show", revision+":"+c.changelog)
			}
			if err == nil {
				gomod, err = git("show", revision+":"+c.gomod)
			}
		}
		if err == nil {
			err = checkMajorVersion(gomod, version)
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

var (
	modulePath  = regexp.MustCompile(`(?m)^module\s+"?([^\s"]+)"?\s*(?://.*)?$`)
	majorSuffix = regexp.MustCompile(`/v([0-9]+)$`)
)

// checkMajorVersion refuses a version whose major version the module path
// in gomod doesn't name. Go names a module's major version in its path from
// v2 on, so a path without a /vN suffix has the versions v0 and v1 only: a
// v2.0.0 tag of it is one nobody can require, and the module proxy keeps
// every tag it has seen. A breaking change after v1.0.0 computes such a
// version (release-prep.sh refuses it first).
func checkMajorVersion(gomod []byte, version string) error {
	m := modulePath.FindSubmatch(gomod)
	if m == nil {
		return errors.New("go.mod names no module")
	}
	module := string(m[1])
	major, _, _ := strings.Cut(version, ".")
	n, err := strconv.Atoi(major)
	if err != nil || n < 0 {
		return fmt.Errorf("version %q has no major version", version)
	}
	if suffix := majorSuffix.FindStringSubmatch(module); suffix != nil {
		if suffix[1] != major || n < 2 {
			return fmt.Errorf("module %s is released as v%s only, not as %s", module, suffix[1], version)
		}
		return nil
	}
	if n > 1 {
		return fmt.Errorf("module %s is released as v0 or v1 only, not as %s: Go names a later major version in the module path (%s/v%d)", module, version, module, n)
	}
	return nil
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

// The files a release merge request changes: those release-prep.sh writes,
// and sqlstore's version table. A commit whose tree differs from a release
// commit's in these alone has the release's code.
var releaseFiles = map[string]bool{
	".release-manifest.json": true,
	"CHANGELOG.md":           true,
	"UPGRADING.md":           true,
	"sqlstore/CHANGELOG.md":  true,
	"sqlstore/README.md":     true,
	"svglogo/CHANGELOG.md":   true,
}

// How far back sameCodeCommits looks: the release branch's head and main
// before the merge are a release commit's parents.
const sameCodeDepth = 20

// sameCodeCommits lists revision, then those of its nearest ancestors whose
// tree differs from its own in the release files alone.
func sameCodeCommits(revision string) ([]string, error) {
	out, err := git("rev-list", fmt.Sprintf("--max-count=%d", sameCodeDepth), revision)
	if err != nil {
		return nil, err
	}
	var commits []string
	for _, commit := range strings.Fields(string(out)) {
		if commit != revision {
			changed, err := git("diff", "--name-only", "--no-renames", "-z", commit, revision)
			if err != nil {
				return nil, err
			}
			if !onlyReleaseFiles(string(changed)) {
				continue
			}
		}
		commits = append(commits, commit)
	}
	if len(commits) == 0 || commits[0] != revision {
		return nil, fmt.Errorf("git rev-list %s doesn't start with it", revision)
	}
	return commits, nil
}

// onlyReleaseFiles reports whether each of the NUL-terminated paths is a
// release file.
func onlyReleaseFiles(paths string) bool {
	for _, path := range strings.Split(strings.TrimSuffix(paths, "\x00"), "\x00") {
		if path != "" && !releaseFiles[path] {
			return false
		}
	}
	return true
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
	// The pipeline's own commit and branch. A version another commit
	// introduced is released only once that commit's own pipeline on the
	// branch has passed (requireGreenPipeline).
	commit, branch string
	// The commits with a release commit's code, itself first, on any of
	// which the conformance suites may have passed (requireConformance).
	// Unset, a release commit stands alone.
	sameCode func(revision string) ([]string, error)
	client   *http.Client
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
	// This pipeline's jobs tested its own commit. A version another main
	// commit introduced (a release an earlier pipeline didn't make) is
	// tagged only once that commit's own pipeline has passed its checks.
	if ref != a.commit {
		if err := a.requireGreenPipeline(ref); err != nil {
			return err
		}
	}
	if err := a.requireConformance(ref); err != nil {
		return err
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

// pipeline and pipelineJob are what the pipelines API lists of each.
type pipeline struct {
	ID     int64  `json:"id"`
	Status string `json:"status"`
	Source string `json:"source"`
	WebURL string `json:"web_url"`
}

type pipelineJob struct {
	Name         string `json:"name"`
	Stage        string `json:"stage"`
	Status       string `json:"status"`
	AllowFailure bool   `json:"allow_failure"`
}

// The stages after the checks, whose jobs publish the pipeline's results:
// the release itself and the badges. One of them failing is what a later
// pipeline comes to finish, not a reason to withhold the release.
var publishingStages = map[string]bool{"release": true, "badges": true}

// requireGreenPipeline requires revision's push pipeline on the branch to
// have passed every job before the release stage that isn't allowed to
// fail, as a release commit's own pipeline has before its release job
// runs. It reads the pipelines from the public API without the job token,
// as .gitlab/scripts/badges reads the job list: a job token can't list
// pipelines or jobs (of the Pipelines API it may call the metadata
// endpoint alone), and the project and its pipelines are public.
func (a gitlabAPI) requireGreenPipeline(revision string) error {
	u := fmt.Sprintf("%s/projects/%s/pipelines?sha=%s&ref=%s&per_page=100",
		a.base, url.PathEscape(a.project), url.QueryEscape(revision), url.QueryEscape(a.branch))
	var pipelines []pipeline
	if err := a.getPublic(u, &pipelines); err != nil {
		return fmt.Errorf("listing the pipelines of %s: %w", revision, err)
	}
	var push *pipeline
	for i := range pipelines {
		if p := &pipelines[i]; p.Source == "push" && (push == nil || p.ID > push.ID) {
			push = p
		}
	}
	if push == nil {
		return fmt.Errorf("%s has no push pipeline on %s to have passed; not released", revision, a.branch)
	}
	if push.Status == "success" {
		return nil
	}
	jobs, err := a.pipelineJobs(push.ID)
	if err != nil {
		return fmt.Errorf("listing the jobs of pipeline %d: %w", push.ID, err)
	}
	var notPassed []string
	for _, j := range jobs {
		if j.Status != "success" && !j.AllowFailure && !publishingStages[j.Stage] {
			notPassed = append(notPassed, j.Name+" "+j.Status)
		}
	}
	if len(notPassed) == 0 {
		return nil
	}
	return fmt.Errorf("the pipeline of %s (%s, %s) has not passed: %s; not released until it does (retry its failed jobs, and it releases, or prepare a new version)",
		revision, push.WebURL, push.Status, strings.Join(notPassed, ", "))
}

// The jobs of a SCHEDULE=conformance pipeline that run the OIDF conformance
// suites.
var conformanceJobs = []string{"conformance-oid4vci", "conformance-oid4vp"}

// requireConformance requires each conformance suite to have passed on
// revision's code: in a pipeline of revision itself, or of a commit that
// differs from it in the release files alone, as main before the release
// merged and the release branch's head do. The suites run in pipelines of
// their own (SCHEDULE=conformance), so the release commit's push pipeline
// doesn't show them. Each suite counts by its own job, whatever else its
// pipeline ran, and on any ref: the commit decides what was tested. Read
// from the public API, as requireGreenPipeline reads.
func (a gitlabAPI) requireConformance(revision string) error {
	commits := []string{revision}
	if a.sameCode != nil {
		var err error
		if commits, err = a.sameCode(revision); err != nil {
			return fmt.Errorf("listing the commits with the code of %s: %w", revision, err)
		}
	}
	passed := map[string]bool{}
	for _, commit := range commits {
		u := fmt.Sprintf("%s/projects/%s/pipelines?sha=%s&order_by=id&sort=desc&per_page=100",
			a.base, url.PathEscape(a.project), url.QueryEscape(commit))
		var pipelines []pipeline
		if err := a.getPublic(u, &pipelines); err != nil {
			return fmt.Errorf("listing the pipelines of %s: %w", commit, err)
		}
		for _, p := range pipelines {
			jobs, err := a.pipelineJobs(p.ID)
			if err != nil {
				return fmt.Errorf("listing the jobs of pipeline %d: %w", p.ID, err)
			}
			for _, j := range jobs {
				if j.Status == "success" {
					passed[j.Name] = true
				}
			}
			if missingJobs(passed) == nil {
				return nil
			}
		}
	}
	return fmt.Errorf("no passing run of %s on the code of %s (looked at %s); not released until there is one: run the conformance suites on one of those commits (a pipeline with SCHEDULE=conformance), then retry this job",
		strings.Join(missingJobs(passed), " and "), revision, strings.Join(commits, ", "))
}

// missingJobs lists the conformance jobs not among passed.
func missingJobs(passed map[string]bool) []string {
	var missing []string
	for _, name := range conformanceJobs {
		if !passed[name] {
			missing = append(missing, name)
		}
	}
	return missing
}

// pipelineJobs lists the pipeline's jobs (the latest attempt of each).
func (a gitlabAPI) pipelineJobs(id int64) ([]pipelineJob, error) {
	var all []pipelineJob
	for page := 1; ; page++ {
		u := fmt.Sprintf("%s/projects/%s/pipelines/%d/jobs?per_page=100&page=%d", a.base, url.PathEscape(a.project), id, page)
		var jobs []pipelineJob
		if err := a.getPublic(u, &jobs); err != nil {
			return nil, err
		}
		all = append(all, jobs...)
		if len(jobs) < 100 {
			return all, nil
		}
	}
}

// getPublic reads a public API resource into v, without the job token.
func (a gitlabAPI) getPublic(u string, v any) error {
	resp, err := a.client.Get(u)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, body)
	}
	if err := json.Unmarshal(body, v); err != nil {
		return fmt.Errorf("decode: %w", err)
	}
	return nil
}
