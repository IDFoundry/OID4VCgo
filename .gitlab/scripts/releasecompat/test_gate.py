import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from gate import APIDIFF, COMPONENTS, breaking_commits, latest_release, marked_breaking, verdict
from report import covered, enforced, experimental, refusal, render, version

ROOT, SQLSTORE, SVGLOGO = COMPONENTS


class RulesTest(unittest.TestCase):
    def test_a_release_tag_names_its_version_after_the_components_prefix(self):
        self.assertEqual(version("v0.111.0"), (0, 111, 0))
        self.assertEqual(version("sqlstore/v1.2.3"), (1, 2, 3))
        for tag in ("v1.2", "1.2.3", "v1.2.3-rc.1", "release-v1.2.3", "sqlstore/1.2.3", "xv1.2.3"):
            with self.assertRaises(ValueError, msg=tag):
                version(tag)

    def test_the_api_is_kept_from_v1(self):
        self.assertFalse(enforced("v0.111.0"))
        self.assertFalse(enforced("sqlstore/v0.34.0"))
        self.assertTrue(enforced("v1.0.0"))
        self.assertTrue(enforced("sqlstore/v2.4.1"))

    def test_breaking_marks(self):
        for message in (
            "fix!: refuse it",
            "fix(issuer)!: refuse it",
            "refactor(api)!: rename it",
            "Feat!: add it",
            "fix: refuse it\n\nBody.\n\nBREAKING CHANGE: it is refused",
            "fix: refuse it\n\nBREAKING-CHANGE: it is refused",
        ):
            self.assertTrue(marked_breaking(message), message)
        for message in (
            "fix: refuse it",
            "fix(issuer): refuse it!",
            "docs: say what a fix!: subject does",
            "fix: refuse it\n\nThis is no BREAKING CHANGE: nothing accepted it.",
            "fix: refuse it\n\nbreaking change: lower case is no footer",
            "Merge branch 'fix!' into 'main'",
        ):
            self.assertFalse(marked_breaking(message), message)

    def test_a_change_to_what_the_release_declared_experimental_is_not_covered(self):
        marks = ({"example.com/kit/proximity"},
                 {"example.com/kit/verifier": {"MdocRequest", "Transactions.BeginMdoc", "Config.Mdoc", "Limit"}})
        for package, change in (
            ("example.com/kit/proximity", "Session: removed"),
            ("example.com/kit/proximity", "package removed"),
            ("example.com/kit/verifier", "MdocRequest: removed"),
            ("example.com/kit/verifier", "MdocRequest.DocType: changed from string to []string"),
            ("example.com/kit/verifier", "(*MdocRequest).Check: removed"),
            ("example.com/kit/verifier", "(*Transactions).BeginMdoc: changed from func() to func(int)"),
            ("example.com/kit/verifier", "Transactions.BeginMdoc: removed"),
            ("example.com/kit/verifier", "Config.Mdoc: removed"),
            ("example.com/kit/verifier", "Limit: changed from 1 to 2"),
        ):
            self.assertFalse(covered(package, change, marks), change)
        for package, change in (
            ("example.com/kit/verifier", "Config: old is comparable, new is not"),
            ("example.com/kit/verifier", "Config.Mdocs: removed"),
            ("example.com/kit/verifier", "MdocRequests: removed"),
            ("example.com/kit/verifier", "(*Transactions).Begin: changed from func() to func(int)"),
            ("example.com/kit/verifier", "Transactions: removed"),
            ("example.com/kit/verifier", "package removed"),
            ("example.com/kit/proximity/nfc", "Tag: removed"),
            ("example.com/kit/issuer", "MdocRequest: removed"),
        ):
            self.assertTrue(covered(package, change, marks), change)

    def test_before_v1_findings_are_reported_and_pass(self):
        breaks = [("example.com/kit", "Key: removed")]
        lines, failed = verdict(ROOT, "v0.111.0", breaks, [], [("0123456789abcdef", "fix!: remove Key")])
        self.assertFalse(failed)
        text = "\n".join(lines)
        self.assertIn("1 incompatible API change(s)", text)
        self.assertIn("example.com/kit: Key: removed", text)
        self.assertIn("marked breaking: 012345678 fix!: remove Key", text)
        self.assertIn("before v1.0.0", text)
        lines, failed = verdict(ROOT, "v0.111.0", [], [], [])
        self.assertEqual((lines, failed), (["oid4vcgo: compared with v0.111.0: 0 incompatible API change(s)."], False))

    def test_from_v1_an_api_break_fails(self):
        breaks = [("example.com/kit", "Key: removed")]
        lines, failed = verdict(ROOT, "v1.2.0", breaks, [], [])
        self.assertTrue(failed)
        text = "\n".join(lines)
        self.assertIn("v1.2.0 keeps its Go API", text)
        self.assertIn("example.com/kit: Key: removed", text)
        self.assertEqual(refusal("v1.2.0", breaks), lines[1])

    def test_from_v1_a_commit_marked_breaking_fails(self):
        lines, failed = verdict(SQLSTORE, "sqlstore/v1.0.0", [], [], [("0123456789abcdef", "fix(sqlstore)!: refuse it")])
        self.assertTrue(failed)
        text = "\n".join(lines)
        self.assertIn("012345678 fix(sqlstore)!: refuse it", text)
        self.assertIn("new major version", text)
        self.assertIn("UPGRADING.md", text)

    def test_from_v1_changes_to_experimental_declarations_pass(self):
        exempt = [("example.com/kit/proximity", "Session: removed")]
        lines, failed = verdict(ROOT, "v1.2.0", [], exempt, [])
        self.assertFalse(failed)
        self.assertEqual(lines, ["oid4vcgo: compared with v1.2.0: 0 incompatible API change(s), "
                                 "and 1 to what v1.2.0 declared experimental."])

    def test_the_report_names_what_was_experimental(self):
        changes = [("example.com/kit/proximity", "Session: removed", ["proximity.Session"]),
                   ("example.com/kit/issuer", "Key: removed", ["issuer.Key"])]
        text = render("v1.2.0", "head", "linux/amd64", (2, 2), changes, [], [],
                      exempt={("example.com/kit/proximity", "Session: removed")})
        experimental_line, covered_line = [line for line in text.splitlines() if line.startswith("- `")]
        self.assertIn("Experimental in `v1.2.0`", experimental_line)
        self.assertIn("head/COMPATIBILITY.md", experimental_line)
        self.assertNotIn("Experimental", covered_line)

    def test_components_are_release_preps(self):
        script = (Path(__file__).resolve().parents[1] / "release-prep.sh").read_text()
        rows = re.findall(r'^\t"(\w+)\|([^|"]+)\|([^|"]+)\|([^"]+)"$', script, re.M)
        self.assertEqual(len(rows), len(COMPONENTS))
        for component, (name, prefix, changelog, paths) in zip(COMPONENTS, rows):
            self.assertEqual((component.name, component.prefix), (name, prefix))
            self.assertEqual(component.directory, str(Path(changelog).parent))
            arguments = paths.split()
            self.assertEqual({arguments[i] for i in range(0, len(arguments), 2)},
                             {"--include-path"} if component.include else {"--exclude-path"})
            self.assertEqual(tuple(p.removesuffix("**") for p in arguments[1::2]),
                             component.include or component.exclude)
        self.assertEqual(re.findall(r"go install (golang\.org/x/exp/cmd/apidiff@\S+)", script), [APIDIFF])


class RepositoryTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.addCleanup(os.chdir, Path.cwd())
        self.root = Path(temporary.name)
        os.chdir(self.root)
        self.git("init", "-q")

    def git(self, *args):
        return subprocess.check_output(
            ["git", "-c", "user.name=Release Test", "-c", "user.email=release@example.invalid",
             "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", *args], text=True
        ).strip()

    def commit(self, message, *paths):
        for path in paths:
            p = Path(path)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(p.read_text() + "x\n" if p.exists() else "x\n")
        self.git("add", ".")
        self.git("commit", "-qm", message)
        return self.git("rev-parse", "HEAD")

    def test_the_latest_release_is_the_highest_version_of_the_components_tags(self):
        self.assertIsNone(latest_release("v"))
        self.commit("feat: first", "a.go")
        for tag in ("v0.9.0", "v0.10.0", "v0.10.1", "sqlstore/v0.34.0", "sqlstore/v1.0.0", "v0.10.0-rc.1", "vnext"):
            self.git("tag", tag)
        self.assertEqual(latest_release("v"), "v0.10.1")
        self.assertEqual(latest_release("sqlstore/v"), "sqlstore/v1.0.0")
        self.assertIsNone(latest_release("mobile/v"))
        # A component before its first release.
        self.assertIsNone(latest_release(SVGLOGO.prefix))

    def test_a_breaking_commit_counts_for_the_components_it_releases_in(self):
        base = self.commit("feat: first", "a.go", "sqlstore/db.go", "mobile/m.go", "examples/x/x.go", "svglogo/render.go")
        mobile = self.commit("feat(mobile)!: mobile only", "mobile/m.go")
        logo = self.commit("fix(svglogo)!: svglogo only", "svglogo/render.go")
        example = self.commit("fix!: example only", "examples/x/x.go")
        sql = self.commit("fix(sqlstore)!: sqlstore only", "sqlstore/db.go")
        plain = self.commit("fix: root, not breaking", "a.go")
        both = self.commit("feat!: root and sqlstore", "a.go", "sqlstore/db.go")
        footer = self.commit("fix: root with a footer\n\nBREAKING CHANGE: it is refused", "verifier/v.go", "mobile/m.go")
        self.git("checkout", "-q", "-b", "side", base)
        self.commit("fix!: on a side branch", "b.go")
        self.git("checkout", "-q", "-")
        self.git("merge", "-q", "--no-ff", "-m", "Merge branch 'side!: x'", "side")
        commits = f"{base}..HEAD"
        side = self.git("rev-parse", "side")
        # The side branch's commit and the footer one were made in the same second, in either order.
        self.assertEqual({sha for sha, _ in breaking_commits(commits, ROOT)}, {both, footer, side})
        self.assertEqual(breaking_commits(commits, SQLSTORE),
                         [(sql, "fix(sqlstore)!: sqlstore only"), (both, "feat!: root and sqlstore")])
        self.assertNotIn(mobile, [sha for sha, _ in breaking_commits(commits, ROOT)])
        self.assertNotIn(example, [sha for sha, _ in breaking_commits(commits, ROOT)])
        self.assertEqual(breaking_commits(commits, SVGLOGO), [(logo, "fix(svglogo)!: svglogo only")])
        self.assertEqual(breaking_commits(f"{plain}..{plain}", ROOT), [])

    def test_experimental_reads_a_modules_marks(self):
        files = {
            "go.mod": "module example.com/kit\n\ngo 1.23\n",
            "kit.go": "package kit\n\n// New is new.\n//\n// Experimental: see COMPATIBILITY.md.\nfunc New() {}\n",
            "proximity/doc.go": "// Package proximity is new.\n//\n// Experimental: it may change.\npackage proximity\n",
        }
        for name, contents in files.items():
            p = Path(name)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(contents)
        env = dict(os.environ, GOWORK="off", GOFLAGS="-mod=mod", GOPROXY="off")
        self.assertEqual(experimental(self.root, env),
                         ({"example.com/kit/proximity"}, {"example.com/kit": {"New"}}))


if __name__ == "__main__":
    unittest.main()
