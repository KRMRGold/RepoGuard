import tempfile
import unittest
from pathlib import Path

from action_runner import boolean, categories, checkout, classify, failure, job_summary
from repoguard.__main__ import inspect_decoded_text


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

    def test_binary_skips_do_not_gate_review_but_other_gaps_do(self):
        report = {"surfaces": {"file_history": {"status": "partial", "skipped": 1}},
                  "findings": [], "commit_emails": {"with_non_noreply_address": 0},
                  "skipped": [{"reason": "binary file", "path": "logo.png"}]}
        status, count, incomplete = classify(report, False)
        self.assertEqual((status, count), ("incomplete", 0))
        self.assertFalse(incomplete)
        self.assertFalse(failure("review", status, count, incomplete, 0))
        report["skipped"] = [{"reason": "Git LFS pointer; referenced file was not inspected",
                              "path": "data.bin"}]
        status, count, incomplete = classify(report, False)
        self.assertTrue(incomplete)
        self.assertTrue(failure("review", status, count, incomplete, 0))

    def test_scope(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / ".git").mkdir()
            self.assertEqual(checkout(root, "."), root.resolve())
            for invalid in ("../other", str(root.resolve()), "missing"):
                with self.assertRaises((ValueError, OSError)):
                    checkout(root, invalid)

    def test_categories(self):
        self.assertEqual(categories("possible-email, private-key-marker"), ("possible-email", "private-key-marker"))
        for bad in ("", "all,possible-email", "unknown", "possible-email,possible-email"):
            with self.assertRaises(ValueError):
                categories(bad)
        content = "contact: fixture@example.invalid\\npassword = synthetic-value"
        self.assertEqual([item["category"] for item in inspect_decoded_text(content, None, ("possible-email",))], ["possible-email"])

    def test_safe_summary(self):
        report = {"findings": [{"category": "possible-email", "path": "PRIVATE_PATH"},
                               {"category": "UNTRUSTED_CATEGORY"}],
                  "commit_emails": {"with_non_noreply_address": 2},
                  "skipped": [{"reason": "binary file", "path": "PRIVATE_PATH"}, {"reason": "UNTRUSTED_REASON"}],
                  "surfaces": {"staged_gitleaks": {"status": "failed", "checked": 0, "findings": 0, "skipped": 0,
                                                   "reason": "Gitleaks unavailable"}}}
        summary = job_summary(report, "failed", 4, True)
        for expected in ("Binary file (not text): 1", "Other scan limitation: 1", "Gitleaks unavailable", "shallow", "Git identity metadata (informational): 2"):
            self.assertIn(expected, summary)
        for forbidden in ("PRIVATE_PATH", "UNTRUSTED_CATEGORY", "UNTRUSTED_REASON"):
            self.assertNotIn(forbidden, summary)

    def test_summary_prioritizes_credentials_and_separates_identity(self):
        report = {
            "findings": [{"category": "possible-email"}, {"category": "gitleaks-secret"},
                         {"category": "private-key-marker"}, {"category": "possible-secret"}],
            "commit_emails": {"with_non_noreply_address": 3},
            "skipped": [],
            "surfaces": {"tracked_generated_files": {"status": "found", "checked": 5, "findings": 2, "skipped": 0}},
        }
        summary = job_summary(report, "findings", 7, False)
        self.assertLess(summary.index("Gitleaks credential matches"), summary.index("Email-shaped text"))
        self.assertIn("Git identity metadata (informational): 3", summary)
        self.assertIn("Tracked generated paths: 2", summary)
        self.assertIn("Review credential matches first", summary)

    def test_boolean(self):
        self.assertTrue(boolean("true"))
        self.assertFalse(boolean("false"))
        with self.assertRaises(ValueError):
            boolean("yes")


if __name__ == "__main__":
    unittest.main()
