import unittest

from check import Reference, findings


class CommentReviewTest(unittest.TestCase):
    def test_quoted_prose_and_clause_citation(self):
        prose = "violet notebooks keep the afternoon appointments"
        source = f'// ISO/IEC 18013-5:2021 §8.\n// “{prose}”\n'
        self.assertEqual(list(findings("example.go", source)), [1])
        self.assertEqual(list(findings("example.go", '// ISO/IEC 18013-5:2021 §8 uses "code".')), [])

    def test_private_comparison_flags_unquoted_runs(self):
        prose = "twelve silver notebooks record the afternoon appointments beside the little garden gate"
        reference = Reference(prose)
        self.assertEqual(list(findings("example.go", "// " + prose, reference)), [1])
        self.assertEqual(list(findings("example.go", "// A brief original summary.", reference)), [])
