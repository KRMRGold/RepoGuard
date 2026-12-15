import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from security_checks import add_history_gitleaks, add_trivy, normalize_trivy, stage_index


class HostedSecurityTests(unittest.TestCase):
    def test_normalize_only_failure_and_redacted_fields(self):
        raw = {"SchemaVersion": 2, "Results": [
            {"Target": "package-lock.json", "Packages": [{"Name": "demo"}],
             "Vulnerabilities": [{"VulnerabilityID": "CVE-2025-12345", "Severity": "HIGH",
                                  "PkgName": "demo", "InstalledVersion": "1.0", "FixedVersion": "1.1",
                                  "Description": "DO_NOT_EXPORT"}]},
            {"Target": "Dockerfile", "Class": "config", "Misconfigurations": [
                {"ID": "DS001", "Severity": "MEDIUM", "Status": "FAIL", "Message": "DO_NOT_EXPORT"},
                {"ID": "DS002", "Status": "PASS"}]}]}
        findings, packages, configs = normalize_trivy(raw, Path("/tmp/input"))
        self.assertEqual((len(findings), packages, configs), (2, 1, 1))
        self.assertEqual(findings[0]["id"], "CVE-2025-12345")
        self.assertEqual(findings[0]["severity"], "HIGH")
        self.assertNotIn("DO_NOT_EXPORT", json.dumps(findings))
        with self.assertRaises(ValueError):
            normalize_trivy({}, Path("/tmp/input"))

    def test_historical_adapter_success_and_failure(self):
        report = {"findings": [], "surfaces": {}}
        with patch("security_checks.scan_gitleaks", return_value={"status": "complete", "findings": [
            {"category": "gitleaks-secret", "path": "old.txt", "line": 1, "evidence": "[REDACTED]"}]}), \
                patch("security_checks.git", return_value=b"2\n"):
            add_history_gitleaks(report, Path("."))
        self.assertEqual(report["findings"][0]["category"], "historical-gitleaks-secret")
        self.assertEqual(report["surfaces"]["historical_gitleaks"]["checked"], 2)
        with patch("security_checks.scan_gitleaks", return_value={"status": "missing", "findings": []}):
            add_history_gitleaks(report, Path("."))
        self.assertEqual(report["surfaces"]["historical_gitleaks"]["status"], "failed")

    def test_stage_only_tracked_supported_regular_index_blobs(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "repo"
            root.mkdir()
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / "package-lock.json").write_text('{"lockfileVersion":3}', encoding="utf-8")
            (root / "unrelated.js").write_text("not executed", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "package-lock.json", "unrelated.js"], check=True)
            (root / "package-lock.json").write_text("unstaged modification", encoding="utf-8")
            (root / "untracked.yaml").write_text("untracked", encoding="utf-8")
            dest = Path(folder) / "stage"
            dest.mkdir()
            self.assertEqual(stage_index(root, dest), (1, 0))
            self.assertEqual((dest / "package-lock.json").read_text(), '{"lockfileVersion":3}')
            self.assertEqual(sorted(p.name for p in dest.iterdir()), ["package-lock.json"])

    def test_missing_trivy_is_failed_not_clean(self):
        report = {"findings": [], "surfaces": {}}
        with patch("security_checks.shutil.which", return_value=None):
            add_trivy(report, Path("."))
        self.assertEqual(report["surfaces"]["dependency_vulnerabilities"]["status"], "failed")
        self.assertEqual(report["surfaces"]["configuration_findings"]["status"], "failed")
