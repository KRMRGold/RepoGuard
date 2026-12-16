import json
import unittest
from collections import Counter
from action_runner import failure, job_summary
from repoguard.__main__ import inspect_text
from repoguard.email_review import commit_email_report
from repoguard.finding_quality import annotate_report, disposition_counts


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

    # Benign shapes that appear constantly in real repositories.  None of
    # these may count as likely exposure or needs review, or the Action's
    # review gate becomes noise people learn to ignore.
    BENIGN_LINES = (
        'api_key = "your-api-key-here"',
        '"api_key": "your-api-key-here",',
        "'password': 'changeme',",
        'token = "REPLACE_ME"',
        'secret = "<your-secret-here>"',
        'API_KEY=xxxxxxxxxxxxxxxx',
        'password = "************"',
        'token = "dummy-token-value"',
        'api_key = "example-api-key-123"',
        'secret = "not-a-real-secret"',
        'token = "insert-token-here"',
        'api_key = "test-key"  # replace with your own',
        'client = Client(api_key="your-api-key")',
        'api_key = "${API_KEY}"',
        'api_key = os.environ["API_KEY"]',
        'api_key = os.getenv("API_KEY")',
        'const token = process.env.apiToken;',
        'const apiKey = import.meta.env.VITE_API_KEY;',
        'token: ${{secrets.GITHUB_TOKEN}}',
        'password: ${DB_PASSWORD}',
        'password: ${DB_PASSWORD:-changeme}',
        'secret = settings.SECRET_KEY',
        'password = req.body.password',
        'token = response.data.access_token',
        'api_key = get_api_key()',
        'token = await fetch_token()',
        'secret = config["secret"]',
        'token = cancellationTokenSource.Token;',
        'const token = ++premoveRunToken;',
        "api_key := os.Getenv(\"API_KEY\")",
        "'password' => env('DB_PASSWORD'),",
        'secret = undefined',
        'token: Optional[str] = None',
        'password: SecretStr',
        'password: !vault |',
        'remote = "git@github.com:owner/repo.git"',
        'from = "noreply@github.com"',
        'support = "support@company.com"',
        'security = "security@company.com"',
        'img = "logo@2x.png"',
        'placeholder = "name@company.com"',
        'placeholder = "your@email.com"',
        'Copyright (c) 2020 Jane Dev <jane@janedev.io>',
        'path = "/home/runner/work/repo/repo"',
        'path = "/home/ubuntu/app"',
        'path = "/Users/Shared/project"',
        'path = "/home/username/project"',
        '- Arrow/Home/End movement follows the visual board',
        'HEADER = "-----BEGIN PRIVATE KEY-----"',
        '{"api_key": "example-api-key-123", "password": "REPLACE_ME"}',
        'Set token = "insert-token-here" in your config.',
        'line = line ? line + " " + token : token;',
        'const options = { token: tokenValue };',
    )

    # Credential-shaped literals and disguised values that must stay in
    # review even though they resemble the benign shapes above.
    REVIEW_LINES = (
        'api_key = "sk-proj-9f8e7d6c5b4a3210fedcba98"',
        'password = "correcthorsebatterystaple"',
        '"api_key": "a1b2c3d4e5f6a7b8c9d0e1f2",',
        'secret_key = "django-insecure-9f8e7d6c5b4a3210"',
        'secret_key_base: 9f8e7d6c5b4a3210fedcba9876543210',
        'token = "ghp_1234567890abcdefghijklmnopqrstuv"',
        'password: hunter2hunter2',
        'DB_PASSWORD=Tr0ub4dor&3xtraLong',
        'token = "test-key" + "another-value"',
        'api_key = f"sk-{suffix}-1234567890"',
        'password = "your-password-is-hunter2"',
        'secret = decrypt("aGVsbG9Xb3JsZEhlbGxvV29ybGRIZWxsbw==")',
        'TOKEN=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart',
        'password: ${DB_PASSWORD:-hunter2hunter}',
        'secret = "fake-but-actually-the-prod-one-123"',
        'token = "REPLACE_ME_WITH_REAL_TOKEN_123"',
        'api_key = get_key("sk-proj-1234567890abcdef")',
        '"password": "hunter2hunter2", "token": "test-key"',
        'email = "alex.personal@gmail.com"',
        'path = "/home/alexsmith/project"',
        'private_key = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC"',
    )

    def test_benign_repository_shapes_do_not_gate_review(self):
        for line in self.BENIGN_LINES:
            with self.subTest(line=line):
                for finding in inspect_text(line.encode()):
                    self.assertIn(finding["disposition"],
                                  ("known-placeholder", "informational"))

    def test_credential_shaped_literals_stay_in_review(self):
        for line in self.REVIEW_LINES:
            with self.subTest(line=line):
                findings = inspect_text(line.encode())
                self.assertTrue(findings)
                self.assertTrue(any(
                    finding["disposition"] in ("likely-exposure", "needs-review")
                    for finding in findings))

    def test_private_key_marker_needs_key_material(self):
        isolated = inspect_text(b'HEADER = "-----BEGIN PRIVATE KEY-----"')
        self.assertEqual(isolated[0]["disposition"], "known-placeholder")
        with_body = inspect_text(
            b"-----BEGIN PRIVATE KEY-----\n"
            b"MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7fixture\n"
            b"-----END PRIVATE KEY-----\n")
        self.assertEqual(with_body[0]["disposition"], "likely-exposure")

    def test_generic_gitleaks_match_corroborated_by_placeholder(self):
        report = {"findings": [
            {"category": "possible-secret", "path": ".env.example", "line": 1,
             "disposition": "known-placeholder"},
            {"category": "gitleaks-secret", "path": ".env.example", "line": 1,
             "rule_id": "generic-api-key", "disposition": "likely-exposure"},
            {"category": "gitleaks-secret", "path": ".env.example", "line": 2,
             "rule_id": "generic-api-key", "disposition": "likely-exposure"},
            {"category": "gitleaks-secret", "path": ".env.example", "line": 1,
             "rule_id": "aws-access-token", "disposition": "likely-exposure"},
        ]}
        annotate_report(report)
        self.assertEqual(
            [item["disposition"] for item in report["findings"]],
            ["known-placeholder", "known-placeholder",
             "likely-exposure", "likely-exposure"])
