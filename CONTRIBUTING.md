# Contributing

OID4VCgo implements OpenID4VCI 1.0 and OpenID4VP 1.0 under the HAIP 1.0
profile — a conformance-first library, not a best-effort implementation.
Its design decisions trace back to specific requirements in OID4VCI,
OID4VP, HAIP, or a spec HAIP pulls in (FAPI 2.0 Security Profile Final,
the attestation/status-list/SD-JWT-VC Internet-Drafts HAIP pins — see
[SPECIFICATIONS.md](SPECIFICATIONS.md) for the exact versions), and its
real correctness bar is the OpenID Foundation conformance suite, not just
this repo's own unit tests — see [FAPIgo's own CONTRIBUTING.md](https://github.com/IDFoundry/FAPIgo/blob/main/CONTRIBUTING.md)
for how that plays out in practice on the sister library this one builds on.

**Open an issue before writing a PR**, for anything beyond a trivial fix (a
typo, an obviously-wrong comment). A change that looks reasonable in
isolation can conflict with a spec requirement, an existing design rule
(see [ARCHITECTURE.md](ARCHITECTURE.md)), or conformance-suite behavior
that isn't obvious from the code alone — discussing the approach first
avoids a PR, and the work behind it, being reworked or rejected after the
fact.

## What "conformance-first" means here

- Every design rule in [ARCHITECTURE.md](ARCHITECTURE.md) exists for a
  reason — read it before changing package structure, adding a shared
  abstraction across roles, or relaxing a validation.
- A change to `issuer`, `wallet`, `verifier`, `credential`, `attestation`,
  or `statuslist` that touches actual protocol behavior should be checked
  against the relevant spec section (OID4VCI, OID4VP, or HAIP's override
  of either) and against the real OIDF HAIP conformance suite (see
  `conformance/`) before it's proposed as done. "It passes the Go test
  suite" isn't the same claim as "it's HAIP conformant."
- `proximity`, `mdocdcapi`, `identifierlist` and `internal/readerauth`
  implement ISO protocols no OIDF test plan covers. Their bar is the ISO
  text, the standards' own test vectors reproduced byte for byte (ISO/IEC
  18013-5 Annex D for `proximity`; Annex D.6's structure for
  `identifierlist`), and interoperability with an independent
  implementation (Multipaz; Safari for `org-iso-mdoc`). Say in the PR
  which of these a change was checked against.
- Describe ISO/IEC requirements in your own words and cite the edition
  and clause. Check source comments as well as documentation for quoted
  standards text before opening a PR. CI and release preparation run
  `python3 .gitlab/scripts/isocomments/check.py` on tracked Go comments.
  For a local release review, pass `--reference /path/to/licensed.pdf` to
  compare against a privately held edition with `pdftotext`. The check
  reports file locations. Inspect the flagged paragraphs and paraphrase
  any copied prose. Keep reference documents out of source control.
- A change that depends on FAPIgo behavior belonging to `server`/`client`/
  `keys`/`storage` (not this repo) — most notably Wallet Attestation client
  authentication — belongs in FAPIgo itself; see ARCHITECTURE.md for the
  current split.

## Commit messages

PRs are usually merged as regular merge commits, so every commit lands
in history exactly as written — **every commit message, not just the PR
title,** must follow [Conventional Commits](https://www.conventionalcommits.org/):
`fix: …`, `feat: …`, `feat!: …`/`fix!: …` for a breaking change (with a
scope, `fix(issuer)!: …`: the `!` follows the scope), or another
standard type (`docs:`, `chore:`, `test:`, `refactor:`, `ci:`) for anything
that shouldn't bump the version at all. The release tooling reads these to compute the next version and
`CHANGELOG.md` entry (see "Releasing" below). Only `feat`, `fix`, `perf`
and `revert` commits, and any breaking change, release anything or
appear in the changelog. The library is v1:
[COMPATIBILITY.md](COMPATIBILITY.md) says what every v1 release keeps,
and so what counts as breaking. Design a change to fit it: a new
production check that fixes neither a vulnerability nor a violation of
a specification is opt-in, for example. `sqlstore` and `svglogo` are
still 0.x, where a breaking `feat!:`/`fix!:` bumps `0.x.0`, not straight
to `1.0.0`: that jump is a deliberate, manual decision, as the library's
was, not something a commit message alone should trigger.

Once a component is at v1.0.0, don't mark a commit to it as breaking.
The version such a commit computes is the next major one, and a Go
module is released under a new major version only from a new import
path, so CI's `api-compat` job fails the merge request, as it does one
that changes the Go API incompatibly. A change COMPATIBILITY.md allows in
a minor release (a stricter check that fixes a vulnerability or a
violation of a specification) is a plain `fix:` with its entry in
UPGRADING.md.

A package or a declaration that COMPATIBILITY.md leaves out says so in
its documentation, in a paragraph that starts with `Experimental:` (as
`Deprecated:` starts one). The release tooling reads those paragraphs,
and leaves what the release before marked out of its API comparison.

A change a caller has to act on also gets an entry in
[UPGRADING.md](UPGRADING.md): what to change, grouped by role. In the
library that is a stricter check or a change to something experimental;
in `sqlstore` and `svglogo`, any breaking change. The guide is grouped by
release, newest first, one `## vA → vB` section per library release
with a `### <Topic>` subsection per change; a change merged before its
release is named goes under `## Unreleased` at the top (create the
heading if it's missing), which release preparation renames to the
released range. Keep a subsection's heading stable once it's merged:
other documents link to it.
When a Go declaration changes incompatibly, name the old declaration in
inline code, for example `oid4vci.JWK.D`. Release preparation links the
API comparison to the section containing that name. Qualify it with its
full import path if two packages share a name.

## Before you open a PR

- `gofmt -l .`, `go vet ./...`, `go build ./...`, `go test -race ./...`,
  `golangci-lint run ./...` (config in `.golangci.yml`), and
  `govulncheck ./...` all need to be clean — this is what `ci.yml` and
  `govulncheck.yml` enforce on every PR. `examples/passport-vdc` is its
  own Go module: run `go vet`, `go test` and `golangci-lint` there too
  (CI's `examples` job).
- `.github/scripts/lint.sh` runs CI's gofmt and golangci-lint checks in
  every module (root, `mobile`, `sqlstore`, `svglogo`,
  `examples/passport-vdc`)
  under the Go version in their `go.mod` and the golangci-lint release
  CI pins (`.gitlab-ci.yml`'s `GOLANGCI_LINT_VERSION`, which `ci.yml`'s
  lint steps pin too), building that linter once into a cache. Use it rather
  than a locally installed golangci-lint or gofmt: one built for, or
  run under, another Go release can disagree with CI or fail to load
  packages at all.
- Run `govulncheck ./...` in the root, `mobile`, `sqlstore`, `svglogo`
  and `examples/passport-vdc` modules under the Go version in their `go.mod`
  (`GOTOOLCHAIN=go<version from go.mod> govulncheck ./...`), as CI does:
  that's the oldest Go they may be built with, and the mobile module's
  standard library ships inside the Swift and Kotlin packages. A
  standard-library finding is fixed by raising the `go` directive in all
  five `go.mod` files to a Go release that has the fix; a finding in a
  dependency, by upgrading that dependency.
- The npm and Gradle files under `interop/` and `mobile/android` pin
  test drivers' and build tools' dependencies, which govulncheck doesn't
  read but the OSV database covers (the OpenSSF Scorecard reports what
  it finds there). Clear an advisory against one by raising the
  version: an `overrides` entry in the driver's `package.json`, or a
  line in `mobile/android/gradle/build-tool-versions.txt`. Only where no
  version clears it, record it in an `osv-scanner.toml` beside the
  pinning file, with the reason and a date on which it lapses.
- `mobile` is its own Go module too. Run `go vet ./...`,
  `go test -race ./...` and `go test -race -tags mobiletest ./...` there,
  and `golangci-lint run --build-tags mobiletest ./...` (CI's `mobile`
  job). CI also runs `mobile-ios` (the Swift package's tests, the demo
  app's build and the release layout, on macOS) and `mobile-android`
  (instrumented tests on an emulator, the demo app and the release
  layout); see [`mobile/README.md`](mobile/README.md) to run them
  locally. A change to the gomobile API updates
  [`mobile/ABI.md`](mobile/ABI.md), and an incompatible one bumps
  `ABIVersion`.
- `sqlstore` is its own module as well: run `go vet ./...` and
  `go test -race ./...` there, with `SQLSTORE_POSTGRES_DSN` set to
  test against PostgreSQL too (see [`sqlstore/README.md`](sqlstore/README.md);
  CI's `sqlstore` job).
- `svglogo` is its own module too: run `go vet ./...` and
  `go test -race ./...` there (CI's `svglogo` job). It draws SVG logos
  for `walletflow`, and is a module so that the library requires no SVG
  parser or rasterizer: the root `go.mod` names neither it nor them,
  and that job fails if it does.
- A change to what a store keeps (a record's field, a new store, a
  migration) goes into `sqlstore`'s record corpus
  (`sqlstore/record_corpus_test.go`): its test writes one record of
  every kind and reads back the corpora in `sqlstore/testdata/records`,
  which earlier releases wrote. CI's `record-compat` job has the latest
  release and the change read each other's records
  (`.gitlab/scripts/record-corpus.sh`).
- For a schema migration, include its strongest PostgreSQL table lock in
  the upgrade notes. Record the row count and elapsed time of a representative
  rehearsal for a scan or index build. State which earlier release can still
  run after the migration commits.
- A protocol change also runs the interop workflows on its PR
  (`polaris-interop.yml`, `eudi-interop.yml`, `waltid-interop.yml`,
  `multipaz-interop.yml`, `credo-interop.yml`, `eudiplo-interop.yml`,
  `protocolsoup-interop.yml`), and GitLab's `interop-pcaf` job;
  run `interop/*/run.sh` locally to see a failure before CI does.
  CI's `wire-compat` job also pairs the latest release with the change,
  each as issuer and Verifier to the other's wallet
  (`.gitlab/scripts/cross-version.sh`).
- Include tests for the behavior you're changing, not just the happy path.

## Security review of releases

One maintainer can author, review with AI assistance, and merge a change.
See [the security policy](SECURITY.md#release-governance) for the review model
and how adopters can review security changes between tags.
Before merging a security-sensitive change, identify its human reviewers
and any AI assistance in its PR or private advisory. Record an author review
when the author is the sole reviewer. Link the completed reviews in the
release evidence.

## Reporting a security issue

Don't open a public issue or PR for a vulnerability — see
[SECURITY.md](SECURITY.md) for private disclosure.

## Releasing

Releases go through a merge request like any other change:

1. From a clean, up-to-date `main`, run
   `.gitlab/scripts/release-prep.sh` (add `--push` to push the branch
   and open the merge request with `glab`). For each component with
   releasable commits since its last tag — the library (`vX.Y.Z`, all
   but `examples/`, `mobile/`, `sqlstore/` and `svglogo/`), `sqlstore`
   (`sqlstore/vX.Y.Z`, `sqlstore/` only) and `svglogo`
   (`svglogo/vX.Y.Z`, `svglogo/` only) — it works out the next version
   and changelog section with [git-cliff](https://git-cliff.org)
   (`cliff.toml`), adds the section to the top of the component's
   `CHANGELOG.md`, records the version in `.release-manifest.json`, and
   commits that on a `release/` branch. The script fetches a pinned
   git-cliff itself. A component the manifest has at `0.0.0` has no
   release yet, and its first is `0.1.0`. `--release-as sqlstore=1.0.0` names a component's
   version by hand: for a 1.0.0, which no commit message computes (the
   library's was made this way), and for a commit marked as breaking
   whose change COMPATIBILITY.md allows in a minor release.
2. Review each component's compatibility report in the merge request
   description. Release preparation uses a pinned Go `apidiff` to compare
   importable packages under the host platform's default build tags. Each
   revision is loaded as an external consumer would load it, with its
   published dependency requirements. The report also links breaking
   commits to the upgrade sections they changed. Check any migration link
   marked for review. Local preparation prints the description file and
   the command to open the merge request with it. For a component at
   v1.0.0 or later, preparation stops if the comparison finds an
   incompatible change outside what the release before declared
   experimental, or if the next version is a major one that the module's
   path can't be released under.
3. Review the changelog sections (edit them in the merge request if
   needed: a change that repeats a breaking-change note, say). Update
   `sqlstore/README.md`'s version table in the same merge request when
   `sqlstore` releases.
4. Run both OIDF conformance suites on the merge request's head, or on
   `main` as it is before the merge (a pipeline with the variable
   `SCHEDULE` set to `conformance`: see
   [conformance/README.md](conformance/README.md#oidf-certification)),
   and merge once `conformance-oid4vci` and `conformance-oid4vp` have
   both passed.
5. The `release` job in that `main` pipeline, once everything else has
   passed, tags the merge commit that introduced each component version
   and creates its GitLab release from the `CHANGELOG.md` section
   (`.gitlab/scripts/release.go`). It releases a version only if both
   conformance suites have passed on its code: on the merge commit, or
   on a commit that differs from it in the release's own files alone
   (`.release-manifest.json`, the three `CHANGELOG.md`s, `UPGRADING.md`
   and `sqlstore/README.md`), as the merge request's head and `main`
   before the merge do. Without such a run the job fails and names the
   commits it looked at; run the suites on one of them and retry the
   job. It never tags a major version the module's path doesn't name
   (v2.0.0 of a module without a `/v2` path). A retry checks each tag and release
   against that component’s original commit. A later `main` pipeline
   finishes a release an earlier one didn't make (its `release` job
   failed, say) only if the release commit's own push pipeline passed
   every job before the release stage; if that pipeline failed, retry
   its failed jobs so that it releases, or prepare a new version. The
   job authenticates with its own token and reads pipelines from the
   public API.

After a release that changed what is stored (it added a migration, or
raised the record corpus's level), keep its records for later releases
to read: `.gitlab/scripts/record-corpus.sh keep vX.Y.Z` writes them to
`sqlstore/testdata/records/vX.Y.Z` with the release's own code. Keep
v1.0.0's whatever it changed.

The Swift and Kotlin wallet libraries (`mobile/`) release separately;
see AGENTS.md.
