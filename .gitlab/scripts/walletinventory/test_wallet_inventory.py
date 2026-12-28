"""Tests for wallet-inventory.py's account of the modules a release builds.

The script itself runs only when a wallet SDK is released, so a module
it can't account for would otherwise first fail a release build."""
import importlib.util
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("wallet_inventory", ROOT / ".gitlab/scripts/wallet-inventory.py")
inventory = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inventory)

REVISION = "0123456789abcdef0123456789abcdef01234567"


class ModulesTest(unittest.TestCase):
    def test_modules_built_from_this_repository_are_listed_at_the_source_revision(self):
        for row in (
            "go.idfoundry.dev/oid4vcgo/mobile||",
            "go.idfoundry.dev/oid4vcgo|v0.0.0|..|",
            "go.idfoundry.dev/oid4vcgo/svglogo|v0.0.0|../svglogo|",
            "go.idfoundry.dev/oid4vcgo||",  # a main module of a workspace
        ):
            name = row.split("|")[0]
            self.assertEqual(inventory.module_version(row, REVISION), (name, REVISION), row)

    def test_other_modules_keep_their_versions(self):
        self.assertEqual(
            inventory.module_version("golang.org/x/mobile|v0.0.0-20260101000000-abcdefabcdef|", REVISION),
            ("golang.org/x/mobile", "v0.0.0-20260101000000-abcdefabcdef"))

    def test_an_unaccounted_replacement_is_refused(self):
        for row in (
            "go.idfoundry.dev/fapigo|v0.104.0|../../fapigo|",  # another module, from a directory
            "go.idfoundry.dev/oid4vcgo|v0.0.0|../elsewhere|",  # ours, from another directory
            "go.idfoundry.dev/oid4vcgo/svglogo|v0.0.0|..|",  # ours, from another module's directory
            "go.idfoundry.dev/oid4vcgo||../elsewhere|",  # ours, unversioned, from another directory
            "github.com/fxamacker/cbor/v2|v2.9.0|github.com/fork/cbor/v2|v2.9.1",  # by another module
        ):
            with self.assertRaises(ValueError, msg=row):
                inventory.module_version(row, REVISION)

    def test_every_replacement_in_mobile_go_mod_is_accounted_for(self):
        go_mod = (ROOT / "mobile/go.mod").read_text()
        replaced = dict(re.findall(r"^\s*(?:replace\s+)?(\S+)\s+=>\s+(\S+)\s*$", go_mod, re.M))
        self.assertEqual(go_mod.count("=>"), len(replaced), "a replace directive in a form this test doesn't read")
        self.assertEqual(replaced, {name: path for name, path in inventory.LOCAL_MODULES.items() if path})


if __name__ == "__main__":
    unittest.main()
