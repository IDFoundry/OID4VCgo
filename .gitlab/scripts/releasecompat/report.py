"""Build the compatibility section of a Go component's release MR.

With --check, also refuse the release when the component is at v1.0.0 or
later and its Go API changed incompatibly outside what the released
version declared experimental (COMPATIBILITY.md).
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

PROJECT = "https://gitlab.com/idfoundry/oid4vcgo"
GUIDE = "UPGRADING.md"
POLICY = "COMPATIBILITY.md"
# Lists the packages and declarations a module's comments mark "Experimental:".
EXPERIMENTAL = Path(__file__).resolve().parent / "experimental" / "main.go"


def output(*args, cwd=None, env=None):
    return subprocess.check_output(args, cwd=cwd, env=env, text=True)


def version(tag):
    """The (major, minor, patch) a release tag names, after its component's prefix."""
    found = re.search(r"(?:^|/)v(\d+)\.(\d+)\.(\d+)$", tag)
    if not found:
        raise ValueError(f"{tag} isn't a release tag")
    return tuple(int(part) for part in found.groups())


def enforced(tag):
    """Whether the release tag names is one whose Go API later releases keep: v1.0.0 or later."""
    return version(tag)[0] >= 1


def experimental(module_dir, env):
    """What the module in module_dir declares experimental: (packages, {package: declarations})."""
    marks = json.loads(output("go", "run", str(EXPERIMENTAL), str(module_dir), env=env))
    return set(marks["packages"]), {package: set(names) for package, names in marks["declarations"].items()}


def covered(package, change, marks):
    """Whether an API change is to what a v1 release keeps: none of what marks declares experimental.

    A marked type covers its fields and methods, which apidiff names "T.Field",
    "T.Method" or "(*T).Method".
    """
    packages, declarations = marks
    if package in packages:
        return False
    symbol = re.sub(r"^\(\*?([^)]*)\)", r"\1", change.partition(":")[0].strip())
    return not any(symbol == name or symbol.startswith(name + ".") for name in declarations.get(package, ()))


def released(tag):
    """Whether tag exists: a component's first release has none before it."""
    return subprocess.run(["git", "rev-parse", "--quiet", "--verify", f"refs/tags/{tag}"],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0


def first_release(platform, count):
    """The section for a component with no release to compare with."""
    return "\n".join(["### First release", "", "**Public Go API**", "",
                      f"No earlier release to compare with. The importable package count on {platform} "
                      f"with default build tags is {count}."])


def source_dir(scratch, directory):
    """Where consumer(ref, directory, scratch, env) unpacks the module's files."""
    return scratch / "source" / directory


def consumer(ref, directory, scratch, env):
    """Load this revision as a dependency, so its development replaces do not apply."""
    source = scratch / "source"
    source.mkdir(parents=True)
    archive = scratch / "source.tar"
    subprocess.run(["git", "archive", "-o", archive, ref, "--", directory], check=True)
    subprocess.run(["tar", "-xf", archive, "-C", source], check=True)
    archive.unlink()
    module_dir = source / directory
    module = json.loads(output("go", "mod", "edit", "-json", module_dir / "go.mod", env=env))
    path = module["Module"]["Path"]
    work = scratch / "consumer"
    work.mkdir()
    (work / "go.mod").write_text(
        f"module example.invalid/release-review\n\ngo {module['Go']}\n\n"
        f"require {path} v0.0.0\nreplace {path} => {json.dumps(str(module_dir))}\n"
    )
    template = "{{if .Module}}{{.Module.Path}} {{.ImportPath}} {{.Name}}{{end}}"
    listing = output("go", "list", "-find", "-f", template, path + "/...", cwd=work, env=env)
    packages = {}
    for line in listing.splitlines():
        if line.strip():
            owner, package, name = line.split()
            if owner == path and name != "main" and "internal" not in package.split("/"):
                packages[package] = name
    return work, packages


def api_changes(tool, old, new, scratch, env):
    before, old_packages = old
    after, new_packages = new
    for package, name in sorted(old_packages.items()):
        if package not in new_packages:
            yield package, "package removed", [package]
            continue
        snapshot = scratch / "package.api"
        subprocess.run([tool, "-w", snapshot, package], cwd=before, env=env, check=True)
        report = output(tool, "-incompatible", snapshot, package, cwd=after, env=env)
        for line in report.splitlines():
            change = line.removeprefix("- ")
            symbol = change.partition(":")[0]
            yield package, change, [f"{package}.{symbol}", f"{name}.{symbol}"]


def sections(guide):
    """Return (first line, last line, title, inline code) for each Markdown section."""
    lines = guide.splitlines()
    headings = []
    fence = ""
    for number, line in enumerate(lines, start=1):
        marker = re.match(r"^ {0,3}(`{3,}|~{3,})(.*)$", line)
        if marker and not fence:
            fence = marker[1]
        elif marker and marker[1].startswith(fence) and not marker[2].strip():
            fence = ""
        elif not fence and (heading := re.match(r"^#{2,6}\s+(.+)", line)):
            headings.append((number, heading[1].strip()))
    result = []
    for index, (start, title) in enumerate(headings):
        end = headings[index + 1][0] - 1 if index + 1 < len(headings) else len(lines)
        inline = set(re.findall(r"(?<!`)`([^`\n]+)`(?!`)", "\n".join(lines[start - 1:end])))
        result.append((start, end, title, inline))
    return result


def guide_link(ref, section=None):
    url = f"{PROJECT}/-/blob/{ref}/{GUIDE}"
    if section is None:
        return f"[Upgrade guide]({url})"
    start, _, title, _ = section
    label = title.replace("[", r"\[").replace("]", r"\]")
    return f"[{label}]({url}?plain=1#L{start})"


def migration_sections(commit):
    diff = output("git", "show", "--format=", "--no-ext-diff", "--unified=0", commit, "--", GUIDE)
    additions = []
    for first, count in re.findall(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", diff, re.M):
        start, length = int(first), int(count or "1")
        if length:
            additions.append((start, start + length - 1))
    if not additions:
        return []
    return [s for s in sections(output("git", "show", f"{commit}:{GUIDE}"))
            if any(start <= s[1] and end >= s[0] for start, end in additions)]


def render(tag, candidate, platform, counts, changes, releases, guide, exempt=frozenset()):
    """exempt holds the (package, change) pairs that are to what tag declared experimental."""
    lines = [f"### Changes since `{tag}`", "", "**Public Go API**", "",
             f"The importable package count on {platform} with default build tags "
             f"is {counts[0]} at the tag and {counts[1]} at the candidate.", ""]
    for package, change, identifiers in changes:
        link = "Migration link needs review. " + guide_link(candidate)
        for identifier in identifiers:
            matches = [s for s in guide if identifier in s[3]]
            if len(matches) == 1:
                link = guide_link(candidate, matches[0])
                break
        note = ""
        if (package, change) in exempt:
            note = f" Experimental in `{tag}`: outside [the compatibility promise]({PROJECT}/-/blob/{candidate}/{POLICY})."
        lines.append(f"- `{package}` — `{change}`. {link}{note}")
    if not changes:
        lines.append("No incompatible changes to importable Go packages.")
    lines.extend(["", "**Breaking commits and migrations**", ""])
    breaking = [commit for release in releases for commit in release["commits"] if commit["breaking"]]
    for commit in breaking:
        sha = commit["id"]
        title = commit["message"].splitlines()[0]
        title = title.replace("[", r"\[").replace("]", r"\]")
        links = [guide_link(sha, s) for s in migration_sections(sha)]
        if links:
            migration = " · ".join(links)
        else:
            note = " ".join((commit.get("breaking_description") or "").split())
            migration = (note + " " if note else "") + "Review migration instructions in the " + guide_link(candidate) + "."
        lines.append(f"- [{title}]({PROJECT}/-/commit/{sha}) — {migration}")
    if not breaking:
        lines.append("No commits marked as breaking.")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("directory", choices=[".", "sqlstore", "svglogo"])
    parser.add_argument("context", type=Path, help="the component's git-cliff --context JSON")
    parser.add_argument("apidiff", type=Path)
    parser.add_argument("--check", action="store_true",
                        help="fail if the tag is v1.0.0 or later and its API changed incompatibly "
                             "outside what it declared experimental")
    args = parser.parse_args()
    candidate = output("git", "rev-parse", "HEAD").strip()
    env = dict(os.environ, GOWORK="off", GOFLAGS="-mod=mod")
    platform = "/".join(output("go", "env", "GOOS", "GOARCH", env=env).splitlines())
    with tempfile.TemporaryDirectory() as tmp:
        scratch = Path(tmp)
        if not released(args.tag):
            print(first_release(platform, len(consumer(candidate, args.directory, scratch / "new", env)[1])))
            return
        old = consumer(args.tag, args.directory, scratch / "old", env)
        new = consumer(candidate, args.directory, scratch / "new", env)
        changes = list(api_changes(args.apidiff.resolve(), old, new, scratch, env))
        # What the released version declared experimental, not what the candidate now does.
        marks = experimental(source_dir(scratch / "old", args.directory), env)
    exempt = {(package, change) for package, change, _ in changes if not covered(package, change, marks)}
    guide = sections(output("git", "show", f"{candidate}:{GUIDE}"))
    print(render(args.tag, candidate, platform, (len(old[1]), len(new[1])), changes,
                 json.loads(args.context.read_text()), guide, exempt))
    breaks = [(package, change) for package, change, _ in changes if (package, change) not in exempt]
    if args.check and enforced(args.tag) and breaks:
        sys.exit(refusal(args.tag, breaks))


def refusal(tag, breaks):
    """Why a release, or a change, that breaks a v1 component's API is refused."""
    lines = [f"{tag} keeps its Go API in every later release of its major version ({POLICY}), and this breaks it:"]
    lines += [f"  {package}: {change}" for package, change in breaks]
    lines.append("Make the change compatible (add beside what exists, deprecate what it replaces), "
                 "or keep it for the next major version, which has an import path of its own.")
    return "\n".join(lines)


if __name__ == "__main__":
    main()
