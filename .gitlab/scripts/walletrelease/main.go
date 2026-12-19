// Command walletrelease makes the GitLab API calls of a wallet library
// release (the wallet-swift-release jobs): checking the version, finding
// the commit the previous release was built from, uploading the release
// files to the package repository's generic package registry, creating
// the release, and checking what was published. For the Kotlin library
// it also publishes the Maven package (the AAR, its sources jar, POM and
// Gradle module metadata) to the package repository's Maven registry,
// with the artifact's maven-metadata.xml listing every version there.
//
// Reads go to the public package repository without a token. Writes
// (publish) use WALLET_TOKEN, the package repository's project access
// token, which only the publishing job sees.
//
// Usage (from the repository root):
//
//	go run ./.gitlab/scripts/walletrelease previous-commit
//	go run ./.gitlab/scripts/walletrelease check-new -version 1.2.3
//	go run ./.gitlab/scripts/walletrelease latest-commit -version 1.2.3
//	go run ./.gitlab/scripts/walletrelease publish -version 1.2.3 -ref SHA -notes FILE -assets DIR
//	go run ./.gitlab/scripts/walletrelease check-published -version 1.2.3 -assets DIR
//	go run ./.gitlab/scripts/walletrelease maven -version 1.2.3 -assets DIR
//
// -project (the package repository, group/name) and -package (the
// generic package's name) apply to each; -maven-group and
// -maven-artifact name the Maven package.
//
// The previous release is the package repository's latest. Until it has
// one (the releases before were made on GitHub), WALLET_PREVIOUS names
// it: VERSION@COMMIT, the latest GitHub release and the OID4VCgo commit
// its notes name, or "none" for a package never released before. A new
// version must be greater than the previous one.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

var (
	versionPattern = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`)
	// The commit a release was built from, as its notes name it: OID4VCgo
	// on GitLab, or on GitHub for the releases made there.
	commitPattern = regexp.MustCompile(`(?:gitlab\.com/idfoundry/oid4vcgo/-/commit/|github\.com/IDFoundry/OID4VCgo/commit/)([0-9a-f]{40})`)
	shaPattern    = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

type config struct {
	apiBase  string // GitLab API v4
	project  string // group/name
	pkg      string
	previous string // WALLET_PREVIOUS
	token    string
	client   *http.Client
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: walletrelease previous-commit|check-new|latest-commit|publish|check-published|maven [flags]")
		os.Exit(2)
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	c := config{
		apiBase:  envOr("CI_API_V4_URL", "https://gitlab.com/api/v4"),
		token:    os.Getenv("WALLET_TOKEN"),
		previous: os.Getenv("WALLET_PREVIOUS"),
		client:   &http.Client{Timeout: 5 * time.Minute},
	}
	fs.StringVar(&c.project, "project", "idfoundry/oid4vcgo-wallet-swift", "the package repository")
	fs.StringVar(&c.pkg, "package", "OID4VCWallet", "the generic package's name")
	version := fs.String("version", "", "the release's version: 1.2.3, no v")
	ref := fs.String("ref", "", "publish: the package repository commit to tag")
	notes := fs.String("notes", "", "publish: the release notes (Markdown file)")
	assets := fs.String("assets", "", "publish, check-published, maven: the directory of release files")
	mavenGroup := fs.String("maven-group", "dev.idfoundry", "maven: the package's group ID")
	mavenArtifact := fs.String("maven-artifact", "oid4vcwallet", "maven: the package's artifact ID")
	_ = fs.Parse(os.Args[2:])

	needVersion := cmd != "previous-commit"
	if needVersion && !versionPattern.MatchString(*version) {
		fail(fmt.Errorf("not a version: %q", *version))
	}
	var err error
	switch cmd {
	case "previous-commit":
		var sha string
		sha, err = c.previousCommit()
		if err == nil {
			fmt.Println(sha)
		}
	case "check-new":
		err = c.checkNew(*version)
	case "latest-commit":
		var sha string
		sha, err = c.latestCommit(*version)
		if err == nil {
			fmt.Println(sha)
		}
	case "publish":
		err = c.publish(*version, *ref, *notes, *assets)
	case "check-published":
		err = c.checkPublished(*version, *assets)
	case "maven":
		err = c.publishMaven(*version, *mavenGroup, *mavenArtifact, *assets)
		if err == nil {
			err = c.publishMavenMetadata(*version, *mavenGroup, *mavenArtifact, time.Now())
		}
	default:
		err = fmt.Errorf("unknown command %q", cmd)
	}
	if err != nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "walletrelease:", err)
	os.Exit(1)
}

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

type release struct {
	TagName     string `json:"tag_name"`
	Description string `json:"description"`
}

func (c config) projectURL(rest string) string {
	return c.apiBase + "/projects/" + url.PathEscape(c.project) + rest
}

// fileURL is where a release file is in the generic package registry.
func (c config) fileURL(version, name string) string {
	return c.projectURL("/packages/generic/" + url.PathEscape(c.pkg) + "/" + url.PathEscape(version) + "/" + url.PathEscape(name))
}

// get returns the status and body of a GET, with the token only when
// asked for (reads of the public repository go without).
func (c config) do(method, u string, body io.Reader, contentType string, auth bool) (int, []byte, error) {
	req, err := http.NewRequest(method, u, body)
	if err != nil {
		return 0, nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if auth {
		if c.token == "" {
			return 0, nil, errors.New("WALLET_TOKEN is not set")
		}
		req.Header.Set("PRIVATE-TOKEN", c.token)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	return resp.StatusCode, b, err
}

// exists reports whether a GET finds u (200) or not (404).
func (c config) exists(u string) (bool, error) {
	status, body, err := c.do(http.MethodGet, u, nil, "", false)
	if err != nil {
		return false, err
	}
	switch status {
	case http.StatusOK:
		return true, nil
	case http.StatusNotFound:
		return false, nil
	}
	return false, fmt.Errorf("GET %s: %d %s", u, status, truncate(body))
}

func (c config) latestGitLabRelease() (*release, error) {
	u := c.projectURL("/releases?per_page=1&order_by=released_at&sort=desc")
	status, body, err := c.do(http.MethodGet, u, nil, "", false)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %d %s", u, status, truncate(body))
	}
	var rs []release
	if err := json.Unmarshal(body, &rs); err != nil {
		return nil, fmt.Errorf("releases: %w", err)
	}
	if len(rs) == 0 {
		return nil, nil
	}
	return &rs[0], nil
}

// previousRelease is the latest release's version and the commit it was
// built from: the package repository's latest release, or before there
// is one, WALLET_PREVIOUS. Both "" for a package never released.
func (c config) previousRelease() (version, commit string, err error) {
	r, err := c.latestGitLabRelease()
	if err != nil {
		return "", "", err
	}
	if r != nil {
		sha := commitFromNotes(r.Description)
		if sha == "" {
			return "", "", fmt.Errorf("release %s's notes name no commit", r.TagName)
		}
		return r.TagName, sha, nil
	}
	switch v, sha, _ := strings.Cut(c.previous, "@"); {
	case c.previous == "none":
		return "", "", nil
	case versionPattern.MatchString(v) && shaPattern.MatchString(sha):
		return v, sha, nil
	}
	return "", "", fmt.Errorf("%s has no release yet: set WALLET_PREVIOUS to the latest earlier release, VERSION@COMMIT (or none), not %q", c.project, c.previous)
}

func (c config) previousCommit() (string, error) {
	_, sha, err := c.previousRelease()
	return sha, err
}

func commitFromNotes(notes string) string {
	m := commitPattern.FindStringSubmatch(notes)
	if m == nil {
		return ""
	}
	return m[1]
}

// checkNew fails if the version is already released, or tagged, or isn't
// greater than the previous release's.
func (c config) checkNew(version string) error {
	for _, u := range []string{
		c.projectURL("/releases/" + url.PathEscape(version)),
		c.projectURL("/repository/tags/" + url.PathEscape(version)),
	} {
		found, err := c.exists(u)
		if err != nil {
			return err
		}
		if found {
			return fmt.Errorf("%s already has %s", c.project, version)
		}
	}
	prev, _, err := c.previousRelease()
	if err != nil {
		return err
	}
	if prev != "" && compareVersions(version, prev) <= 0 {
		return fmt.Errorf("%s isn't greater than the previous release, %s", version, prev)
	}
	return nil
}

// compareVersions orders two versions versionPattern accepts: by major,
// minor and patch, then a release above its pre-releases, which compare
// as strings.
func compareVersions(a, b string) int {
	ca, pa, _ := strings.Cut(a, "-")
	cb, pb, _ := strings.Cut(b, "-")
	na, nb := strings.Split(ca, "."), strings.Split(cb, ".")
	for i := range 3 {
		if d := compareNumbers(na[i], nb[i]); d != 0 {
			return d
		}
	}
	switch {
	case pa == pb:
		return 0
	case pa == "":
		return 1
	case pb == "":
		return -1
	}
	return strings.Compare(pa, pb)
}

func compareNumbers(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}

// latestCommit checks the version is the package repository's latest
// release and returns the commit it was built from.
func (c config) latestCommit(version string) (string, error) {
	r, err := c.latestGitLabRelease()
	if err != nil {
		return "", err
	}
	if r == nil {
		return "", fmt.Errorf("%s has no release", c.project)
	}
	if r.TagName != version {
		return "", fmt.Errorf("%s's latest release is %s, not %s", c.project, r.TagName, version)
	}
	sha := commitFromNotes(r.Description)
	if sha == "" {
		return "", fmt.Errorf("release %s's notes name no commit", version)
	}
	return sha, nil
}

// releaseFiles lists the directory's files, sorted.
func releaseFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.Type().IsRegular() {
			names = append(names, e.Name())
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("no files in %s", dir)
	}
	sort.Strings(names)
	return names, nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// publishedSHA256 is the SHA-256 of the registry's copy of a file, ""
// when there's none.
func (c config) publishedSHA256(version, name string) (string, error) {
	return c.sha256At(c.fileURL(version, name))
}

// sha256At is the SHA-256 of what an anonymous GET of u returns, ""
// when it finds nothing.
func (c config) sha256At(u string) (string, error) {
	status, body, err := c.do(http.MethodGet, u, nil, "", false)
	if err != nil {
		return "", err
	}
	switch status {
	case http.StatusNotFound:
		return "", nil
	case http.StatusOK:
		sum := sha256.Sum256(body)
		return hex.EncodeToString(sum[:]), nil
	}
	return "", fmt.Errorf("GET %s: %d %s", u, status, truncate(body))
}

// publish uploads each file in the assets directory to the generic
// package registry (skipping one already there with the same content,
// so a failed run can be rerun; the registry refuses to replace a
// file) and creates the release, tagging ref, with a link to each.
func (c config) publish(version, ref, notesPath, dir string) error {
	if !shaPattern.MatchString(ref) {
		return fmt.Errorf("-ref must be a commit SHA, not %q", ref)
	}
	notes, err := os.ReadFile(notesPath)
	if err != nil {
		return err
	}
	names, err := releaseFiles(dir)
	if err != nil {
		return err
	}
	type link struct {
		Name     string `json:"name"`
		URL      string `json:"url"`
		LinkType string `json:"link_type"`
	}
	var links []link
	for _, name := range names {
		path := filepath.Join(dir, name)
		want, err := fileSHA256(path)
		if err != nil {
			return err
		}
		have, err := c.publishedSHA256(version, name)
		if err != nil {
			return err
		}
		switch have {
		case want:
			fmt.Printf("%s is already published\n", name)
		case "":
			if err := c.upload(version, name, path); err != nil {
				return err
			}
			fmt.Printf("uploaded %s\n", name)
		default:
			return fmt.Errorf("%s %s is already published with other content", version, name)
		}
		linkType := "other"
		if strings.HasSuffix(name, ".zip") {
			linkType = "package"
		}
		links = append(links, link{Name: name, URL: c.fileURL(version, name), LinkType: linkType})
	}
	payload, err := json.Marshal(map[string]any{
		"tag_name":    version,
		"ref":         ref,
		"name":        c.pkg + " " + version,
		"description": string(notes),
		"assets":      map[string]any{"links": links},
	})
	if err != nil {
		return err
	}
	u := c.projectURL("/releases")
	status, body, err := c.do(http.MethodPost, u, bytes.NewReader(payload), "application/json", true)
	if err != nil {
		return err
	}
	if status != http.StatusCreated {
		return fmt.Errorf("POST %s: %d %s", u, status, truncate(body))
	}
	fmt.Printf("released %s %s at %s\n", c.project, version, ref)
	return nil
}

func (c config) upload(version, name, path string) error {
	return c.put(c.fileURL(version, name), path)
}

func (c config) put(u, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return c.putBody(u, f)
}

func (c config) putBody(u string, r io.Reader) error {
	status, body, err := c.do(http.MethodPut, u, r, "application/octet-stream", true)
	if err != nil {
		return err
	}
	if status != http.StatusCreated && status != http.StatusOK {
		return fmt.Errorf("PUT %s: %d %s", u, status, truncate(body))
	}
	return nil
}

// checkPublished downloads each file, as anyone would, and compares it
// with the one built.
func (c config) checkPublished(version, dir string) error {
	names, err := releaseFiles(dir)
	if err != nil {
		return err
	}
	for _, name := range names {
		want, err := fileSHA256(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		have, err := c.publishedSHA256(version, name)
		if err != nil {
			return err
		}
		if have != want {
			return fmt.Errorf("published %s is %q, built %q", name, have, want)
		}
		fmt.Printf("%s: OK\n", name)
	}
	return nil
}

// mavenPath is a Maven package version's directory in a Maven
// repository: dev/idfoundry/oid4vcwallet/1.2.3.
func mavenPath(group, artifact, version string) string {
	return mavenArtifactPath(group, artifact) + "/" + url.PathEscape(version)
}

// mavenArtifactPath is a Maven artifact's directory, which holds its
// versions and its maven-metadata.xml: dev/idfoundry/oid4vcwallet.
func mavenArtifactPath(group, artifact string) string {
	var parts []string
	for _, p := range strings.Split(group, ".") {
		parts = append(parts, url.PathEscape(p))
	}
	return strings.Join(append(parts, url.PathEscape(artifact)), "/")
}

// publishMaven uploads each file in the directory to the package
// repository's Maven registry, as version of group:artifact (skipping
// one already there with the same content, so a failed run can be
// rerun; the registry refuses to replace a file), then downloads each,
// as an app's build would, from the group's Maven endpoint, which apps
// name as their repository, and compares it with the one built.
func (c config) publishMaven(version, group, artifact, dir string) error {
	names, err := releaseFiles(dir)
	if err != nil {
		return err
	}
	namespace, _, ok := strings.Cut(c.project, "/")
	if !ok {
		return fmt.Errorf("-project must be group/name, not %q", c.project)
	}
	path := mavenPath(group, artifact, version)
	upload := c.projectURL("/packages/maven/" + path + "/")
	download := c.apiBase + "/groups/" + url.PathEscape(namespace) + "/-/packages/maven/" + path + "/"
	for _, name := range names {
		want, err := fileSHA256(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		have, err := c.sha256At(upload + url.PathEscape(name))
		if err != nil {
			return err
		}
		switch have {
		case want:
			fmt.Printf("%s is already in the Maven registry\n", name)
		case "":
			if err := c.put(upload+url.PathEscape(name), filepath.Join(dir, name)); err != nil {
				return err
			}
			fmt.Printf("uploaded %s to the Maven registry\n", name)
		default:
			return fmt.Errorf("%s %s is already in the Maven registry with other content", version, name)
		}
	}
	for _, name := range names {
		want, err := fileSHA256(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		have, err := c.sha256At(download + url.PathEscape(name))
		if err != nil {
			return err
		}
		if have != want {
			return fmt.Errorf("the Maven registry's %s is %q, built %q", name, have, want)
		}
		fmt.Printf("%s in the Maven registry: OK\n", name)
	}
	return nil
}

// mavenMetadata is an artifact's maven-metadata.xml, the version list
// Gradle and Maven read to resolve a dynamic version (1.+,
// latest.release) and dependency update tools read to find a newer one.
type mavenMetadata struct {
	XMLName    xml.Name `xml:"metadata"`
	GroupID    string   `xml:"groupId"`
	ArtifactID string   `xml:"artifactId"`
	Versioning struct {
		Latest      string   `xml:"latest"`
		Release     string   `xml:"release"`
		Versions    []string `xml:"versions>version"`
		LastUpdated string   `xml:"lastUpdated"`
	} `xml:"versioning"`
}

// sameVersions reports whether two metadata list the same artifact and
// versions, whenever they were written.
func (m mavenMetadata) sameVersions(o mavenMetadata) bool {
	return m.GroupID == o.GroupID && m.ArtifactID == o.ArtifactID &&
		m.Versioning.Latest == o.Versioning.Latest && m.Versioning.Release == o.Versioning.Release &&
		slices.Equal(m.Versioning.Versions, o.Versioning.Versions)
}

// newMavenMetadata lists the versions, oldest first, and the newest as
// both latest and release (none is a snapshot).
func newMavenMetadata(group, artifact string, versions []string, now time.Time) mavenMetadata {
	vs := slices.Clone(versions)
	slices.SortFunc(vs, compareVersions)
	vs = slices.Compact(vs)
	m := mavenMetadata{GroupID: group, ArtifactID: artifact}
	m.Versioning.Versions = vs
	if len(vs) > 0 {
		m.Versioning.Latest = vs[len(vs)-1]
		m.Versioning.Release = vs[len(vs)-1]
	}
	m.Versioning.LastUpdated = now.UTC().Format("20060102150405")
	return m
}

func (m mavenMetadata) marshal() ([]byte, error) {
	b, err := xml.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), append(b, '\n')...), nil
}

// mavenVersions lists the versions of the Maven package the registry
// holds (GitLab's package list, which a public project shows without a
// token).
func (c config) mavenVersions(name string) ([]string, error) {
	var versions []string
	for page := 1; ; page++ {
		u := c.projectURL("/packages?package_type=maven&package_name=" + url.QueryEscape(name) +
			"&per_page=100&page=" + fmt.Sprint(page))
		status, body, err := c.do(http.MethodGet, u, nil, "", false)
		if err != nil {
			return nil, err
		}
		if status != http.StatusOK {
			return nil, fmt.Errorf("GET %s: %d %s", u, status, truncate(body))
		}
		var pkgs []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Status  string `json:"status"`
		}
		if err := json.Unmarshal(body, &pkgs); err != nil {
			return nil, fmt.Errorf("packages: %w", err)
		}
		for _, p := range pkgs {
			// The name filter matches partly; the versionless package
			// holding maven-metadata.xml has no version.
			if p.Name == name && p.Status == "default" && versionPattern.MatchString(p.Version) {
				versions = append(versions, p.Version)
			}
		}
		if len(pkgs) < 100 {
			return versions, nil
		}
	}
}

// publishMavenMetadata writes the artifact's maven-metadata.xml, listing
// each version in the registry and this one, unless the registry's
// already lists the same versions, and checks what the group's Maven
// endpoint serves. GitLab keeps the file an upload sends, and generates
// none itself, so without it only a fixed version resolves.
func (c config) publishMavenMetadata(version, group, artifact string, now time.Time) error {
	namespace, _, _ := strings.Cut(c.project, "/")
	dir := mavenArtifactPath(group, artifact)
	versions, err := c.mavenVersions(strings.ReplaceAll(group, ".", "/") + "/" + artifact)
	if err != nil {
		return err
	}
	want := newMavenMetadata(group, artifact, append(versions, version), now)
	download := c.apiBase + "/groups/" + url.PathEscape(namespace) + "/-/packages/maven/" + dir + "/maven-metadata.xml"
	have, found, err := c.mavenMetadataAt(download)
	if err != nil {
		return err
	}
	if found && have.sameVersions(want) {
		fmt.Printf("maven-metadata.xml already lists %s\n", strings.Join(want.Versioning.Versions, ", "))
		return nil
	}
	b, err := want.marshal()
	if err != nil {
		return err
	}
	if err := c.putBody(c.projectURL("/packages/maven/"+dir+"/maven-metadata.xml"), bytes.NewReader(b)); err != nil {
		return err
	}
	fmt.Printf("uploaded maven-metadata.xml listing %s\n", strings.Join(want.Versioning.Versions, ", "))
	have, found, err = c.mavenMetadataAt(download)
	if err != nil {
		return err
	}
	if !found || !have.sameVersions(want) || have.Versioning.LastUpdated != want.Versioning.LastUpdated {
		return fmt.Errorf("the Maven registry's maven-metadata.xml isn't the one uploaded")
	}
	fmt.Println("maven-metadata.xml in the Maven registry: OK")
	return nil
}

// mavenMetadataAt reads a maven-metadata.xml as an app's build would.
func (c config) mavenMetadataAt(u string) (mavenMetadata, bool, error) {
	var m mavenMetadata
	status, body, err := c.do(http.MethodGet, u, nil, "", false)
	if err != nil {
		return m, false, err
	}
	switch status {
	case http.StatusNotFound:
		return m, false, nil
	case http.StatusOK:
		if err := xml.Unmarshal(body, &m); err != nil {
			return m, false, fmt.Errorf("%s: %w", u, err)
		}
		return m, true, nil
	}
	return m, false, fmt.Errorf("GET %s: %d %s", u, status, truncate(body))
}

func truncate(b []byte) string {
	const n = 500
	if len(b) > n {
		return string(b[:n]) + "…"
	}
	return string(b)
}
