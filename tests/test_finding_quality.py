import json
import unittest
from collections import Counter
from action_runner import failure, job_summary
from repoguard.__main__ import inspect_text
from repoguard.email_review import commit_email_report
from repoguard.finding_quality import disposition_counts


class FindingQualityTests(unittest.TestCase):
    def test_friend_examples_and_mixed_real_shaped_values(self):
        content = b'''token = "test-key"
secret = google_secret_manager_secret.fixture.secret_id
token = process.env.FIXTURE_TOKEN
email = example@example.com
email = robot@fixture.iam.gserviceaccount.com
password = "synthetic-long-value-not-a-placeholder"
token = "test-key" + "another-value"
email = example@example.com and someone@private-domain.invalidx
'''
        matches = inspect_text(content)
        by_line = {item["line"]: item["disposition"] for item in matches}
        self.assertEqual(by_line, {1: "known-placeholder", 2: "known-placeholder", 3: "known-placeholder",
                                   4: "known-placeholder", 5: "informational", 6: "needs-review",
                                   7: "needs-review", 8: "needs-review"})
        for value in ("test-key", "synthetic-long-value", "someone@", "fixture.iam"):
            self.assertNotIn(value, json.dumps(matches))
        self.assertEqual(sum(disposition_counts(matches).values()), len(matches))

    def test_identity_metadata_counts(self):
        raw = b"0"*40 + b"\0fixture@example.invalid\0fixture@example.invalid\0" + b"1"*40 + b"\0robot@fixture.iam.gserviceaccount.com\0robot@fixture.iam.gserviceaccount.com\0"
        report = commit_email_report(raw)
        self.assertEqual(report["with_non_noreply_address"], 2)
        self.assertEqual(report["example_only_commits"], 1)
        self.assertEqual(report["service_identity_commits"], 1)
        self.assertEqual(report["other_identity_commits"], 0)
        self.assertNotIn("fixture@", json.dumps(report))

    def test_action_review_policy_and_untrusted_labels(self):
        self.assertFalse(failure("review", "findings", 5, False, 0))
        self.assertTrue(failure("review", "findings", 5, False, 1))
        self.assertTrue(failure("review", "incomplete", 0, True, 0))
        self.assertTrue(failure("review", "failed", 0, False, 0))
        report = {"findings": [{"category": "possible-secret", "disposition": "known-placeholder"},
                               {"category": "gitleaks-secret", "disposition": "UNTRUSTED"}],
                  "commit_emails": {"with_non_noreply_address": 0}, "surfaces": {}, "skipped": []}
        summary = job_summary(report, "findings", 2, False)
        self.assertIn("Recognized example or reference | 1", summary)
        self.assertIn("Likely exposure (unverified) | 1", summary)
        self.assertNotIn("UNTRUSTED", summary)
