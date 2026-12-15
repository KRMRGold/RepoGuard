import tempfile
import unittest
from pathlib import Path

from action_runner import boolean, checkout, classify, failure


class ActionAdapterTests(unittest.TestCase):
    def test_policy(self):
        for policy in ("never", "findings", "incomplete", "any"):
            self.assertTrue(failure(policy, "failed", 0, False))
        self.assertFalse(failure("never", "findings", 1, False))
        self.assertTrue(failure("findings", "incomplete", 1, True))
        self.assertTrue(failure("incomplete", "incomplete", 0, True))
        self.assertFalse(failure("findings", "incomplete", 0, True))
        self.assertTrue(failure("any", "findings", 1, False))
        with self.assertRaises(ValueError):
            failure("high", "no-matches", 0, False)

    def test_coverage(self):
        report = {"surfaces": {"working_tree": {"status": "no-matches"}},
                  "findings": [], "commit_emails": {"with_non_noreply_address": 0}}
        self.assertEqual(classify(report, False), ("no-matches", 0, False))
        self.assertEqual(classify(report, True), ("incomplete", 0, True))
        report["commit_emails"]["with_non_noreply_address"] = 1
        self.assertEqual(classify(report, False), ("findings", 1, False))
        report["surfaces"]["working_tree"]["status"] = "failed"
        self.assertEqual(classify(report, False), ("failed", 1, False))

    def test_scope(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / ".git").mkdir()
            self.assertEqual(checkout(root, "."), root.resolve())
            for invalid in ("../other", str(root.resolve()), "missing"):
                with self.assertRaises((ValueError, OSError)):
                    checkout(root, invalid)

    def test_boolean(self):
        self.assertTrue(boolean("true"))
        self.assertFalse(boolean("false"))
        with self.assertRaises(ValueError):
            boolean("yes")


if __name__ == "__main__":
    unittest.main()
