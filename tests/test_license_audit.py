import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from repoguard.license_audit import audit_licenses, normalize
from security_checks import stage_index


def fixture(files, errors=None):
    return {"headers": [{"tool_name": "scancode-toolkit", "tool_version": "33.0.0",
                         "errors": errors or []}], "files": files}


class LicenseAuditTests(unittest.TestCase):
    def test_scancode_evidence_not_a_permission_verdict(self):
        raw = fixture([
            {"type": "file", "path": "COPYING", "detected_license_expression_spdx": "GPL-3.0-only",
             "copyrights": [{"copyright": "PRIVATE COPY"}], "license_detections": [
                 {"matches": [{"start_line": 1, "end_line": 20}]}]},
            {"type": "file", "path": "dual.js", "detected_license_expression_spdx": "MIT OR Apache-2.0"},
            {"type": "file", "path": "package.json", "package_data": [
                {"name": "demo", "version": "1.0", "declared_license_expression_spdx": "MIT"}]},
            {"type": "file", "path": "unknown.png", "scan_errors": ["PRIVATE ERROR"]},
        ])
        version, rows, missing, error = normalize(raw, {"COPYING", "dual.js", "package.json", "unknown.png", "omitted"})
        self.assertEqual((version, missing, error), ("33.0.0", 1, False))
        self.assertEqual(rows[0]["license_locations"], [{"start_line": 1, "end_line": 20}])
        self.assertEqual(rows[1]["detected_license"], "MIT OR Apache-2.0")
        self.assertEqual(rows[2]["package_declarations"][0]["declared_license"], "MIT")
        self.assertIsNone(rows[3]["detected_license"])
        self.assertTrue(rows[3]["scan_error"])
        self.assertNotIn("PRIVATE", json.dumps(rows))

    def test_unexpected_paths_rejected(self):
        with self.assertRaises(ValueError):
            normalize(fixture([{"type": "file", "path": "../escape"}]), {"file"})
        with self.assertRaises(ValueError):
            normalize(fixture([{"type": "file", "path": "file"}]*2), {"file"})

    def test_missing_scanner_is_not_clean(self):
        with patch("repoguard.license_audit.shutil.which", return_value=None):
            self.assertEqual(audit_licenses(".")["status"], "failed")

    def test_read_only_staged_snapshot_and_adapter(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "repo"
            root.mkdir()
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / "LICENSE").write_text("original", encoding="utf-8")
            (root / "image.bin").write_bytes(b"\x00binary")
            (root / "lfs").write_bytes(b"version https://git-lfs.github.com/spec/v1\n")
            subprocess.run(["git", "-C", str(root), "add", "."], check=True)
            (root / "LICENSE").write_text("unstaged", encoding="utf-8")
            (root / "untracked").write_text("untracked", encoding="utf-8")
            index = (root / ".git" / "index").read_bytes()
            original_run = subprocess.run

            def fake_scancode(command, **kwargs):
                if command[0] != "/trusted/scancode":
                    return original_run(command, **kwargs)
                stage = Path(command[-1])
                self.assertEqual((stage / "LICENSE").read_text(), "original")
                self.assertEqual((stage / "image.bin").read_bytes(), b"\x00binary")
                self.assertFalse((stage / "untracked").exists())
                self.assertFalse((stage / "lfs").exists())
                Path(command[-2]).write_text(json.dumps(fixture([
                    {"type": "file", "path": "LICENSE", "detected_license_expression_spdx": "MIT"},
                    {"type": "file", "path": "image.bin"},
                ])), encoding="utf-8")
                return subprocess.CompletedProcess(command, 0)

            with patch("repoguard.license_audit.shutil.which", return_value="/trusted/scancode"), \
                 patch("repoguard.license_audit.subprocess.run", side_effect=fake_scancode):
                report = audit_licenses(root)
            self.assertEqual((report["status"], report["staged"], report["skipped"]), ("partial", 2, 1))
            self.assertEqual((root / ".git" / "index").read_bytes(), index)
            self.assertEqual((root / "LICENSE").read_text(), "unstaged")

    def test_invalid_output_is_not_clean(self):
        with self.assertRaises(ValueError):
            normalize({}, set())
