import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from report import api_changes, consumer, first_release, migration_sections, released, render, sections


class ReleaseReportTest(unittest.TestCase):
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
             "-c", "commit.gpgsign=false", *args], text=True
        ).strip()

    def commit(self):
        self.git("add", ".")
        self.git("commit", "-qm", "fixture")
        return self.git("rev-parse", "HEAD")

    def test_breaking_commit_links_to_updated_range_heading(self):
        guide = Path("UPGRADING.md")
        guide.write_text("# Upgrading\n\n## v0.1.0 → v0.2.0\n\nOld instructions.\n")
        self.commit()
        guide.write_text(guide.read_text().replace("Old", "New") + "\n```sh\n## Example\n```\n")
        sha = self.commit()
        self.assertEqual([s[2] for s in migration_sections(sha)], ["v0.1.0 → v0.2.0"])
        commits = [{"commits": [{"id": sha, "message": "require consent", "breaking": True}]}]
        text = render("v0.1.0", sha, "linux/amd64", (1, 1), [], commits, sections(guide.read_text()))
        self.assertIn("No incompatible changes", text)
        self.assertIn(f"[require consent](https://gitlab.com/idfoundry/oid4vcgo/-/commit/{sha})", text)
        self.assertIn(f"{sha}/UPGRADING.md?plain=1#L3", text)

    def test_declarations_link_to_their_migration(self):
        guide = sections("# Upgrading\n## Issuer keys\nMigrate `issuer.Key.D` and `issuer.Key.Key`.\n")
        changes = [("example.com/issuer", n + ": removed", ["issuer." + n]) for n in ("Key.D", "Key.Key")]
        text = render("v0.1.0", "head", "linux/amd64", (1, 1), changes, [], guide)
        self.assertEqual(text.count("head/UPGRADING.md?plain=1#L2"), 2)
        self.assertIn("No commits marked as breaking", text)

    def test_ambiguous_migration_is_visible_for_review(self):
        guide = sections("## One\n`pkg.Key`\n## Two\n`pkg.Key`\n")
        text = render("v0.1.0", "head", "linux/amd64", (1, 1),
                      [("example.com/pkg", "Key: removed", ["pkg.Key"])], [], guide)
        self.assertIn("Migration link needs review", text)

    def test_a_component_without_a_tag_has_a_first_release(self):
        Path("a.go").write_text("package a\n")
        self.commit()
        self.git("-c", "tag.gpgsign=false", "tag", "sqlstore/v0.34.0")
        self.assertTrue(released("sqlstore/v0.34.0"))
        # A branch of the name isn't the tag, and nor is a tag it starts.
        self.git("branch", "svglogo/v0.0.0")
        for tag in ("svglogo/v0.0.0", "sqlstore/v0.34", "v0.34.0"):
            self.assertFalse(released(tag), tag)
        section = first_release("linux/arm64", 1)
        self.assertTrue(section.startswith("### First release\n"))
        self.assertIn("No earlier release to compare with.", section)
        self.assertIn("on linux/arm64 with default build tags is 1.", section)

    def test_comparisons_use_only_the_released_modules_importable_packages(self):
        files = {
            "go.mod": "module example.com/kit\n\ngo 1.23\n",
            "lib.go": "package kit\n",
            "jobs/release/main.go": "package main\nfunc main() {}\n",
            "internal/one/priv.go": "package one\n",
            "util/internal/two/priv.go": "package two\n",
            "cmd/library.go": "package library\n",
            "sqlstore/go.mod": "module example.com/kit/sqlstore\n\ngo 1.23\n",
            "sqlstore/db.go": "package sqlstore\n",
        }
        for name, contents in files.items():
            p = Path(name)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(contents)
        sha = self.commit()
        env = dict(os.environ, GOWORK="off", GOFLAGS="-mod=mod", GOPROXY="off")
        _, root = consumer(sha, ".", self.root / "old", env)
        _, sql = consumer(sha, "sqlstore", self.root / "new", env)
        self.assertEqual(root, {"example.com/kit": "kit", "example.com/kit/cmd": "library"})
        self.assertEqual(sql, {"example.com/kit/sqlstore": "sqlstore"})
        removed = list(api_changes(None, (None, root), (None, {}), self.root, env))
        self.assertEqual({row[0] for row in removed}, set(root))
        self.assertTrue(all(row[1] == "package removed" for row in removed))


if __name__ == "__main__":
    unittest.main()
