#!/usr/bin/env bash
# Checks what COMPATIBILITY.md promises for stored records, between the
# latest release and this checkout, with sqlstore's TestRecordCorpus
# (sqlstore/record_corpus_test.go): each side writes one record of every
# kind a DB stores, and the other reads them.
#
#   - This checkout reads what the release stored: an upgrade.
#   - The release reads what this checkout stores: replicas of both
#     sharing a store while a deployment upgrades, or a rollback.
#
# Each side runs its own copy of the test, so a release from before the
# test existed has nothing to run and the check passes.
#
# Exit status: 0 when both directions pass; 1 when one fails and the
# release is v1.0.0 or later; 3 when one fails and the release is before
# v1.0.0, where COMPATIBILITY.md isn't in force yet (CI shows that as a
# warning).
#
# With "keep TAG", writes TAG's corpus to sqlstore/testdata/records/TAG
# instead, where TestRecordCorpus reads it on every run from then on.
# Keep the corpus of v1.0.0, and of each later release that changes what
# is stored: one that adds a migration or raises corpusLevel.
#
# Usage: .gitlab/scripts/record-corpus.sh [keep TAG]
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"
here=$PWD
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# corpus_test DIR VARIABLE CORPUS: run DIR's TestRecordCorpus with
# VARIABLE naming CORPUS, under the Go version DIR's sqlstore names.
corpus_test() {
	(
		cd "$1/sqlstore"
		GOTOOLCHAIN="go$(awk '$1 == "go" { print $2; exit }' go.mod)" GOWORK=off \
			env "$2=$3" go test -count=1 -run '^TestRecordCorpus$' .
	)
}

# checkout TAG DIR: TAG's files in DIR.
checkout() {
	mkdir -p "$2"
	git archive "$1" | tar -x -C "$2"
}

has_test() { [[ -f "$1/sqlstore/record_corpus_test.go" ]]; }

if [[ "${1:-}" == keep ]]; then
	tag=${2:?usage: $0 keep TAG}
	checkout "$tag" "$work/release"
	if ! has_test "$work/release"; then
		echo "record-corpus: $tag has no sqlstore/record_corpus_test.go to write its corpus with" >&2
		exit 1
	fi
	kept="$here/sqlstore/testdata/records/$tag"
	if [[ -e "$kept" ]]; then
		echo "record-corpus: $kept exists already" >&2
		exit 1
	fi
	corpus_test "$work/release" OID4VCGO_RECORDS_WRITE "$kept"
	corpus_test "$here" OID4VCGO_RECORDS_READ "$kept"
	echo "record-corpus: kept $tag's corpus in sqlstore/testdata/records/$tag"
	exit 0
fi
[[ $# -eq 0 ]] || { echo "usage: $0 [keep TAG]" >&2; exit 2; }

tag=$(git tag --list 'v[0-9]*' | sort -V | tail -n 1)
if [[ -z "$tag" ]]; then
	echo "record-corpus: no release to compare with."
	exit 0
fi
checkout "$tag" "$work/release"
if ! has_test "$work/release"; then
	echo "record-corpus: $tag is from before the record corpus test: nothing to compare."
	exit 0
fi

failed=0
echo "record-corpus: $tag writes its records"
corpus_test "$work/release" OID4VCGO_RECORDS_WRITE "$work/of-release"
echo "record-corpus: this checkout reads them"
corpus_test "$here" OID4VCGO_RECORDS_READ "$work/of-release" || failed=1
echo "record-corpus: this checkout writes its records"
corpus_test "$here" OID4VCGO_RECORDS_WRITE "$work/of-checkout"
echo "record-corpus: $tag reads them"
corpus_test "$work/release" OID4VCGO_RECORDS_READ "$work/of-checkout" || failed=1

if [[ $failed -eq 0 ]]; then
	echo "record-corpus: $tag and this checkout read each other's records."
	exit 0
fi
if [[ "$tag" == v0.* ]]; then
	echo "record-corpus: $tag and this checkout don't read each other's records. Before v1.0.0 that is" >&2
	echo "allowed, with an entry in UPGRADING.md saying what an upgrade has to do." >&2
	exit 3
fi
echo "record-corpus: $tag and this checkout don't read each other's records, which COMPATIBILITY.md promises" >&2
echo "from v1.0.0: a release reads what earlier releases stored, and a record's new format is read by one" >&2
echo "minor release before a later one writes it." >&2
exit 1
