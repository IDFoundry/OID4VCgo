"""Check a change against what each Go component's latest release keeps compatible.

From v1.0.0 a component's releases keep the Go API of the ones before
(COMPATIBILITY.md). A change to a component at v1.0.0 or later therefore
fails this check if it

  - changes that API incompatibly, outside what the release declared
    experimental, or
  - has a commit marked as breaking, which release preparation would turn
    into the next major version: one this module's path can't be released
    under.

A component before v1.0.0 isn't compared, since a release of it may
change its API, unless --always asks for the findings: they are printed
and the check passes.

Usage (from the repository root, with the release tags fetched):
  python3 .gitlab/scripts/releasecompat/gate.py [--commits BASE..HEAD] [--always] [--apidiff BINARY]
"""

import argparse
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from report import POLICY, api_changes, consumer, covered, enforced, experimental, output, refusal, source_dir, version


@dataclass(frozen=True)
class Component:
    """A released Go module: release-prep.sh's components, with its git-cliff path arguments."""
    name: str
    directory: str
    prefix: str
    include: tuple = ()
    exclude: tuple = ()

    def releases(self, paths):
        """Whether a commit that changed paths is one of this component's."""
        if self.include:
            return any(path.startswith(self.include) for path in paths)
        return any(not path.startswith(self.exclude) for path in paths)


COMPONENTS = (
    Component("oid4vcgo", ".", "v", exclude=("examples/", "mobile/", "sqlstore/", "svglogo/")),
    Component("sqlstore", "sqlstore", "sqlstore/v", include=("sqlstore/",)),
    Component("svglogo", "svglogo", "svglogo/v", include=("svglogo/",)),
)

# The apidiff release-prep.sh compares releases with.
APIDIFF = "golang.org/x/exp/cmd/apidiff@v0.0.0-20260908205506-85c1c2202aba"


def install_apidiff(directory):
    """Build the pinned apidiff into directory, and return its path."""
    env = {k: v for k, v in os.environ.items() if k != "GOFLAGS"}
    subprocess.run(["go", "install", APIDIFF], env=dict(env, GOWORK="off", GOBIN=str(directory)), check=True)
    return Path(directory) / "apidiff"


def latest_release(prefix):
    """The component's highest release tag, or None before its first."""
    tags = []
    for tag in output("git", "tag", "--list", prefix + "[0-9]*").split():
        try:
            tags.append((version(tag), tag))
        except ValueError:
            continue
    return max(tags)[1] if tags else None


def marked_breaking(message):
    """Whether a commit message marks a breaking change, as Conventional Commits has it.

    The "!" before the subject's colon, or a "BREAKING CHANGE:" (or
    "BREAKING-CHANGE:") line. This takes any such line for the footer it
    usually is, so it may name a commit that git-cliff wouldn't.
    """
    subject, _, body = message.partition("\n")
    if re.match(r"^[A-Za-z]+(\([^)]*\))?!:", subject):
        return True
    return re.search(r"^BREAKING[ -]CHANGE:", body, re.M) is not None


def breaking_commits(commits, component):
    """The (sha, subject) of each commit of the range that releases in component and is marked breaking."""
    found = []
    for sha in output("git", "rev-list", "--no-merges", "--reverse", commits).split():
        message = output("git", "show", "-s", "--format=%B", sha)
        paths = output("git", "diff-tree", "--no-commit-id", "--name-only", "-r", "--root", sha).splitlines()
        if component.releases(paths) and marked_breaking(message):
            found.append((sha, message.partition("\n")[0]))
    return found


def compare(component, tag, candidate, apidiff, env):
    """The incompatible API changes since tag: (those to what a v1 keeps, those to what tag declared experimental)."""
    with tempfile.TemporaryDirectory() as tmp:
        scratch = Path(tmp)
        old = consumer(tag, component.directory, scratch / "old", env)
        new = consumer(candidate, component.directory, scratch / "new", env)
        changes = [(package, change) for package, change, _ in api_changes(apidiff, old, new, scratch, env)]
        marks = experimental(source_dir(scratch / "old", component.directory), env)
    breaks = [c for c in changes if covered(*c, marks)]
    return breaks, [c for c in changes if c not in breaks]


def verdict(component, tag, breaks, exempt, breaking):
    """What to print for one component, and whether it fails the check."""
    lines = [f"{component.name}: compared with {tag}: {len(breaks)} incompatible API change(s)"
             + (f", and {len(exempt)} to what {tag} declared experimental" if exempt else "") + "."]
    if not enforced(tag):
        lines += [f"  {package}: {change}" for package, change in breaks]
        lines += [f"  marked breaking: {sha[:9]} {subject}" for sha, subject in breaking]
        if breaks or breaking:
            lines.append(f"  {component.name} is before v1.0.0, where a release may change its API: this doesn't fail.")
        return lines, False
    failed = False
    if breaks:
        failed = True
        lines.append(refusal(tag, breaks))
    if breaking:
        failed = True
        lines.append(f"{component.name} is at {tag}, and a commit marked as breaking would make its next release "
                     f"a new major version, which this module's import path can't be released under:")
        lines += [f"  {sha[:9]} {subject}" for sha, subject in breaking]
        lines.append(f"Take the \"!\" and the BREAKING CHANGE footer out of the commit message. A change {POLICY} "
                     "allows in a minor release (a stricter check that fixes a vulnerability or a violation of a "
                     "specification) is a plain fix, with its entry in UPGRADING.md.")
    return lines, failed


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--commits", help="the change's commits, as a git revision range")
    parser.add_argument("--always", action="store_true", help="compare a component before v1.0.0 too, without failing")
    parser.add_argument("--apidiff", type=Path, help="an apidiff binary, instead of building the pinned one")
    args = parser.parse_args()
    candidate = output("git", "rev-parse", "HEAD").strip()
    env = dict(os.environ, GOWORK="off", GOFLAGS="-mod=mod")
    failed = False
    with tempfile.TemporaryDirectory() as tools:
        apidiff = args.apidiff.resolve() if args.apidiff else None
        for component in COMPONENTS:
            tag = latest_release(component.prefix)
            if tag is None:
                print(f"{component.name}: no release to compare with.")
                continue
            if not enforced(tag) and not args.always:
                print(f"{component.name}: {tag} is before v1.0.0, where a release may change its API: nothing to check.")
                continue
            if apidiff is None:
                apidiff = install_apidiff(tools)
            breaks, exempt = compare(component, tag, candidate, apidiff, env)
            breaking = breaking_commits(args.commits, component) if args.commits else []
            lines, fails = verdict(component, tag, breaks, exempt, breaking)
            print("\n".join(lines))
            failed = failed or fails
    if failed:
        sys.exit(1)


if __name__ == "__main__":
    main()
