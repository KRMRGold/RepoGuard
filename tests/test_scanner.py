import io
import json
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch
from repoguard.__main__ import LFS_HEADER, git, inspect_text, main, scan

class ScannerTests(unittest.TestCase):
    def test_account_review_groups_credential_findings(self):
        audit = {
            "exiftool_status": "disabled",
            "scope": "synthetic account fixture",
            "limitations": [],
            "repositories": [{
                "repository": "example",
                "report": {"findings": [
                    {"category": "possible-secret", "path": "settings.txt", "line": 1},
                    {"category": "possible-email", "path": "README.md", "line": 2},
                ]},
            }],
        }
        output = io.StringIO()
        args = ["repoguard", "audit-account", "fixture", "--review", "--json", "--no-state"]
        with patch("sys.argv", args), patch("repoguard.__main__.audit_account", return_value=audit), redirect_stdout(output):
            self.assertEqual(main(), 1)
        groups = json.loads(output.getvalue())["groups"]
        self.assertEqual([(group["category"], group["path"]) for group in groups],
                         [("possible-secret", "settings.txt")])

    def test_redaction(self):
        value = "synthetic-example-value"
        result = inspect_text(("password = " + value).encode())
        self.assertTrue(result)
        self.assertNotIn(value, repr(result))
    def test_email(self):
        self.assertEqual(inspect_text(b"test@example.invalid")[0]["category"], "possible-email")
    def test_clean(self):
        self.assertEqual(inspect_text(b"hello world"), [])
    def test_binary(self):
        self.assertIsNone(inspect_text(b"abc\x00def"))
    def test_invalid_encoding(self):
        self.assertIsNone(inspect_text(b"\xff"))

    def test_vendor_origin(self):
        from repoguard.__main__ import origin
        self.assertEqual(origin("vendor/example.js"), "third-party candidate")
        self.assertEqual(origin("src/example.js"), "project")

    def test_history(self):
        import tempfile
        import subprocess
        from pathlib import Path
        from repoguard.__main__ import scan
        with tempfile.TemporaryDirectory() as folder:
            def run(*args):
                subprocess.run(["git", "-C", folder, *args], check=True, capture_output=True)
            run("init")
            run("config", "user.name", "Fixture")
            run("config", "user.email", "fixture@example.invalid")
            path = Path(folder) / "example.txt"
            path.write_text("password = synthetic-example-value", encoding="utf-8")
            run("add", ".")
            run("commit", "-m", "fixture")
            path.write_text("clean", encoding="utf-8")
            run("add", ".")
            run("commit", "-m", "clean")
            self.assertFalse(scan(folder)["findings"])
            report = scan(folder, history=True)
            self.assertTrue(any(x["origin"] == "history" for x in report["findings"]))
            self.assertNotIn("synthetic-example-value", repr(report))


class LocalReviewTests(unittest.TestCase):
    address = "owner+fixture@example.invalid"
    replacement = "contact@example.invalid"

    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.repo = self.make_repo("first")

    def make_repo(self, name):
        root = self.folder / name
        root.mkdir()
        git(root, "init", "--initial-branch=main", "--template=")
        git(root, "config", "user.name", "Fixture")
        git(root, "config", "user.email", "fixture@example.invalid")
        return root

    def write(self, name, data):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        git(self.repo, "add", "--", name)
        return path

    def cli(self, *args, **responses):
        stdout = io.StringIO()
        stdin = io.StringIO()
        stdout.isatty = stdin.isatty = lambda: responses.get("terminal", False)
        with (patch("sys.argv", ["repoguard", *map(str, args)]),
              patch("sys.stdin", stdin),
              patch("repoguard.email_review.getpass.getpass", side_effect=responses.get("emails", [])),
              patch("builtins.input", side_effect=responses.get("confirm", [])),
              redirect_stdout(stdout)):
            code = main()
        return code, stdout.getvalue()

    def test_scan_shows_coverage_and_hints(self):
        self.write("tests/example.cs", b'CancellationToken cancellationToken = "placeholder-value";\n')
        code, output = self.cli("scan", self.repo)
        self.assertEqual(code, 1)
        self.assertIn("Tracked working-tree text | found matches | 1 checked", output)
        self.assertIn("Historical file contents | outside this scan", output)
        self.assertIn("Commit author and committer emails | outside this scan", output)
        self.assertIn("test or fixture path, possible cancellation-token variable", output)
        self.assertLess(output.index("Triage hints"), output.index("Finding groups"))
        self.assertNotIn("placeholder-value", output)

    def test_cleanup_plan_ranks_concrete_file_actions_and_preserves_redaction(self):
        self.write("README.md", f"Contact: {self.address}\n".encode())
        self.write("settings.txt", b"-----BEGIN PRIVATE KEY-----\n"
                   b"MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7fixture\n"
                   b"-----END PRIVATE KEY-----\n")
        self.write("tests/example.txt", b"token = fixture-placeholder")
        self.write("cache.pyc", b"\0fixture")
        git(self.repo, "commit", "-m", "synthetic fixtures")
        code, stdout = self.cli("plan-cleanup", self.repo, "--history", "--json")
        self.assertEqual(code, 1, stdout)
        self.assertNotIn(self.address, stdout)
        self.assertNotIn("fixture-placeholder", stdout)
        plan = json.loads(stdout)
        self.assertEqual(plan["schema_version"], 1)
        self.assertEqual(plan["actions"][0]["priority"], "first")
        actions = {action["action"]: action for action in plan["actions"]}
        self.assertEqual(actions["review-email"]["locations"][0]["path"], "README.md")
        self.assertEqual(actions["check-fixture"]["priority"], "later")
        self.assertEqual(actions["review-generated-paths"]["locations"][0]["path"], "cache.pyc")
        self.assertIn("review-commit-emails", actions)
        self.assertEqual(plan["coverage"]["working_tree"]["skipped"], 1)

    def test_address_review_reveals_exact_values_only_after_terminal_selection(self):
        self.write("README.md", f"Contact: {self.address}\n".encode())
        git(self.repo, "commit", "-m", "fixture", overrides={"GIT_AUTHOR_EMAIL": self.address})
        code, output = self.cli("review-addresses", self.repo, "--history")
        self.assertEqual(code, 2)
        self.assertNotIn(self.address, output)
        code, output = self.cli("review-addresses", self.repo, "--history", terminal=True, confirm=[""])
        self.assertEqual(code, 0)
        self.assertIn("commit author fields", output)
        self.assertNotIn(self.address, output)
        code, output = self.cli("review-addresses", self.repo, "--history", terminal=True, confirm=["reveal 1", ""])
        self.assertEqual(code, 0)
        self.assertIn(f"Address 1 | {self.address}", output)

    def test_address_review_reuses_preview_edit_and_verifies_targeted_cleanup(self):
        original = f"Contact: {self.address}\r\n".encode()
        path = self.write("README.md", original)
        git(self.repo, "commit", "-m", "fixture")
        code, output = self.cli("review-addresses", self.repo, terminal=True, emails=[self.replacement],
                                confirm=["fix 1", "all", "apply"])
        self.assertEqual(code, 0, output)
        self.assertNotIn(self.address, output)
        self.assertNotIn(self.replacement, output)
        self.assertIn("file rescan found 0 remaining exact matches", output)
        self.assertEqual(path.read_bytes(), f"Contact: {self.replacement}\r\n".encode())
        self.assertIn(self.address.encode(), git(self.repo, "show", ":README.md"))
        code, after = self.cli("find-email", self.repo, "--current-only", "--json", emails=[self.address])
        self.assertEqual(code, 0, after)

    def test_scan_groups_recurring_history_and_expands_blob_locations(self):
        for version in range(3):
            self.write("settings.txt", f"revision {version}\npassword = fixture-placeholder\n".encode())
            git(self.repo, "commit", "-m", "synthetic fixture")
        self.write("different.txt", b"revision 2\npassword = fixture-placeholder\n")
        code, output = self.cli("scan", self.repo, "--history", "--json")
        self.assertEqual(code, 1, output)
        report = json.loads(output)
        group = next(g for g in report["groups"] if g["path"] == "settings.txt")
        self.assertEqual(group["counts"], {"current": 1, "history": 3, "staged": 0})
        other = next(g for g in report["groups"] if g["path"] == "different.txt")
        self.assertEqual(other["counts"]["history"], 0)
        self.assertEqual(len(group["finding_indexes"]), 3)
        code, output = self.cli("scan", self.repo, "--history", "--expand", group["id"])
        self.assertEqual(code, 1, output)
        self.assertIn("Same flagged line in historical blob", output)
        self.assertEqual(output.count(" | history | possible-secret | blob "), 2)
        self.assertNotIn("different.txt", output)
        self.assertNotIn("fixture-placeholder", output)

    def test_scan_limits_groups_and_details_expand_all(self):
        self.write("one.txt", b"contact=first@example.invalid")
        self.write("two.txt", b"contact=second@example.invalid")
        code, summary = self.cli("scan", self.repo, "--limit", 1)
        self.assertEqual(code, 1)
        self.assertIn("1 shown of 2", summary)
        code, detailed = self.cli("scan", self.repo, "--details", "--limit", 1)
        self.assertEqual(code, 1)
        self.assertIn("2 shown of 2", detailed)
        self.assertIn("one.txt:1 | project | possible-email", detailed)
        self.assertIn("two.txt:1 | project | possible-email", detailed)

    def test_scan_reports_generated_paths_separately_from_unreadable_content(self):
        self.write("__pycache__/fixture.pyc", b"\0")
        self.write(".venv/example.txt", b"ordinary text")
        (self.repo / "untracked.pyc").write_bytes(b"\0")
        code, output = self.cli("scan", self.repo, "--json")
        self.assertEqual(code, 1)
        data = json.loads(output)
        self.assertEqual(data["surfaces"]["working_tree"]["findings"], 0)
        self.assertEqual(data["surfaces"]["working_tree"]["skipped"], 1)
        self.assertEqual(data["surfaces"]["tracked_generated_files"]["checked"], 2)
        self.assertEqual({item["kind"] for item in data["generated_files"]}, {"Python bytecode", "Python virtual environment"})
        self.assertNotIn("untracked.pyc", output)
        _, summary = self.cli("scan", self.repo)
        self.assertIn("Generated file cleanup", summary)
        self.assertIn("Skipped | working tree | 1 | binary file", summary)

    def test_scan_gitleaks_reports_only_staged_bytes_and_its_coverage(self):
        path = self.write("example.txt", b"synthetic-staged-content")
        path.write_bytes(b"ordinary unsaved contents")
        self.write("pointer.dat", LFS_HEADER + b"\noid sha256:" + b"a" * 64 + b"\nsize 100\n")

        def detect(folder, staged_directory):
            self.assertTrue(staged_directory)
            self.assertEqual((Path(folder) / "0.blob").read_bytes(), b"synthetic-staged-content")
            self.assertFalse((Path(folder) / "1.blob").exists())
            return {"status": "complete", "findings": [{"category": "gitleaks-secret", "path": "0.blob",
                                                       "line": 1, "evidence": "[REDACTED]"}]}

        with (patch("repoguard.__main__.shutil.which", return_value="gitleaks.exe"),
              patch("repoguard.__main__.scan_gitleaks", side_effect=detect)):
            code, output = self.cli("scan", self.repo, "--gitleaks", "--json")
        self.assertEqual(code, 1, output)
        report = json.loads(output)
        staged = report["surfaces"]["staged_gitleaks"]
        self.assertEqual((staged["status"], staged["checked"], staged["findings"], staged["skipped"]), ("partial", 1, 1, 1))
        self.assertEqual(report["findings"][0]["origin"], "index")
        self.assertEqual(report["findings"][0]["path"], "example.txt")
        self.assertEqual(report["groups"][0]["counts"]["staged"], 1)
        self.assertNotIn("synthetic-staged-content", output)

    def test_scan_reports_missing_gitleaks_and_preserves_local_findings(self):
        self.write("contact.txt", self.address.encode())
        with patch("repoguard.__main__.shutil.which", return_value=None):
            code, output = self.cli("scan", self.repo, "--gitleaks", "--json")
        self.assertEqual(code, 2, output)
        report = json.loads(output)
        self.assertEqual(report["surfaces"]["staged_gitleaks"]["reason"], "Gitleaks unavailable")
        self.assertEqual(report["surfaces"]["working_tree"]["findings"], 1)

    def test_scan_gitleaks_handles_an_empty_index_without_calling_detector(self):
        with (patch("repoguard.__main__.shutil.which", return_value="gitleaks.exe"),
              patch("repoguard.__main__.scan_gitleaks") as detector):
            code, output = self.cli("scan", self.repo, "--gitleaks", "--json")
        self.assertEqual(code, 0, output)
        self.assertEqual(json.loads(output)["surfaces"]["staged_gitleaks"]["status"], "empty")
        detector.assert_not_called()

    def test_scan_gitleaks_rejects_results_for_an_index_changed_during_scan(self):
        self.write("contact.txt", self.address.encode())

        def detect(*args, **kwargs):
            self.write("second.txt", b"staged while checking")
            return {"status": "complete", "findings": []}

        with (patch("repoguard.__main__.shutil.which", return_value="gitleaks.exe"),
              patch("repoguard.__main__.scan_gitleaks", side_effect=detect)):
            code, output = self.cli("scan", self.repo, "--gitleaks", "--json")
        self.assertEqual(code, 2, output)
        report = json.loads(output)
        self.assertEqual(report["surfaces"]["staged_gitleaks"]["reason"], "Git index changed during verification")
        self.assertEqual(report["surfaces"]["working_tree"]["findings"], 1)

    def test_scan_lists_distinct_skips_and_clear_status(self):
        self.write("text.txt", b"ordinary text")
        initial = scan(self.repo)
        self.assertEqual(initial["surfaces"]["working_tree"]["status"], "no-matches")
        self.write("binary.dat", b"\0")
        self.write("encoding.txt", b"\xff")
        self.write("large.txt", b"x" * 257)
        self.write("pointer.dat", LFS_HEADER + b"\noid sha256:" + b"a" * 64 + b"\nsize 100\n")
        self.write("missing.txt", b"removed locally").unlink()
        with patch("repoguard.__main__.LIMIT", 256):
            report = scan(self.repo)
        self.assertEqual(report["surfaces"]["working_tree"]["status"], "partial")
        self.assertEqual({row["reason"] for row in report["skipped"]}, {
            "binary file", "invalid UTF-8 or unsupported text encoding", "file exceeds the 256-byte limit",
            "Git LFS pointer; referenced file was not inspected", "tracked file missing from working tree",
        })

    def test_scan_reports_git_ownership_failure_without_raw_diagnostics(self):
        failure = subprocess.CalledProcessError(128, "git", stderr=b"fatal: dubious ownership at private@example.invalid")
        with patch("repoguard.__main__.git", side_effect=failure):
            code, output = self.cli("scan", self.repo, "--json")
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(output)["surfaces"]["working_tree"]["reason"], "Git rejected the repository ownership")
        self.assertNotIn("private@example.invalid", output)

    def test_scan_history_reports_commit_email_coverage(self):
        self.write("text.txt", b"ordinary text")
        git(self.repo, "commit", "-m", "fixture")
        code, output = self.cli("scan", self.repo, "--history", "--json")
        self.assertEqual(code, 1)
        report = json.loads(output)
        self.assertEqual(report["surfaces"]["file_history"]["status"], "no-matches")
        self.assertEqual(report["surfaces"]["commit_emails"]["checked"], 1)
        self.assertEqual(report["surfaces"]["commit_emails"]["findings"], 1)
        self.assertNotIn("fixture@example.invalid", output)

    def test_find_email_reports_current_files_history_and_commit_roles_across_repos(self):
        path = self.write("old.txt", f"mailto:{self.address}.\n".encode())
        git(self.repo, "commit", "-m", "fixture", overrides={"GIT_AUTHOR_EMAIL": self.address})
        oid = git(self.repo, "rev-parse", "HEAD").decode().strip()
        path.write_text("removed from current copy", encoding="utf-8")
        other = self.make_repo("second")
        (other / "contact.txt").write_text(f"contact={self.address.upper()}\nnot-{self.address}\n{self.address}.extra\n",
                                          encoding="utf-8")
        git(other, "add", "--", "contact.txt")
        code, output = self.cli("find-email", self.repo, "--also", other, "--json", emails=[self.address])
        self.assertEqual(code, 1)
        first, second = [item["report"] for item in json.loads(output)["repositories"]]
        self.assertEqual(first["surfaces"]["working_tree"]["status"], "no-matches")
        self.assertEqual(first["findings"][0]["origin"], "history")
        self.assertEqual(first["commit_emails"]["matches"], [{"commit": oid, "roles": ["author"]}])
        self.assertEqual([(r["line"], r["match_count"]) for r in second["findings"]], [(1, 1)])
        self.assertNotIn(self.address.casefold(), output.casefold())

    def test_find_email_continues_past_an_invalid_repository(self):
        self.write("contact.txt", self.address.encode())
        code, output = self.cli("find-email", self.folder / "missing", "--also", self.repo,
                                "--current-only", "--json", emails=[self.address])
        self.assertEqual(code, 2)
        failed, complete = json.loads(output)["repositories"]
        self.assertIn("error", failed)
        self.assertEqual(complete["report"]["surfaces"]["working_tree"]["findings"], 1)
        self.assertEqual(complete["report"]["surfaces"]["commit_emails"]["status"], "outside-scope")

    def test_edit_email_previews_and_changes_only_the_selected_working_tree_line(self):
        data = f"\ufefffirst {self.address} {self.address}\r\nother {self.address}\r\n".encode()
        path = self.write("contact.txt", data)
        staged = git(self.repo, "show", ":contact.txt")
        code, output = self.cli("edit-email", self.repo, "--file", "contact.txt", "--line", 1,
                                emails=[self.address, self.replacement], confirm=["apply"])
        self.assertEqual(code, 0)
        self.assertIn("contact.txt:1", output)
        self.assertIn("first [searched email] [searched email]", output)
        self.assertIn("first [replacement email] [replacement email]", output)
        self.assertIn("remaining exact matches", output)
        self.assertNotIn(self.address, output)
        self.assertNotIn(self.replacement, output)
        self.assertEqual(path.read_bytes(), f"\ufefffirst {self.replacement} {self.replacement}\r\nother {self.address}\r\n".encode())
        self.assertEqual(git(self.repo, "show", ":contact.txt"), staged)

    def test_edit_email_refuses_to_write_without_confirmation(self):
        path = self.write("contact.txt", self.address.encode())
        code, output = self.cli("edit-email", self.repo, "--file", "contact.txt", "--line", 1,
                                emails=[self.address, ""], confirm=["cancel"])
        self.assertEqual(code, 1)
        self.assertIn("Edit cancelled", output)
        self.assertEqual(path.read_bytes(), self.address.encode())

    def test_edit_email_refuses_a_file_changed_after_preview(self):
        path = self.write("contact.txt", self.address.encode())

        def changed(prompt):
            path.write_bytes(b"concurrent edit")
            return "apply"

        code, output = self.cli("edit-email", self.repo, "--file", "contact.txt", "--line", 1,
                                emails=[self.address, self.replacement], confirm=changed)
        self.assertEqual(code, 2)
        self.assertIn("File changed after preview", output)
        self.assertEqual(path.read_bytes(), b"concurrent edit")

    def test_edit_email_refuses_untracked_files_before_asking_for_input(self):
        path = self.repo / "private.txt"
        path.write_bytes(self.address.encode())
        code, output = self.cli("edit-email", self.repo, "--file", "private.txt", "--line", 1)
        self.assertEqual(code, 2)
        self.assertIn("Choose the exact path of a tracked", output)
        self.assertEqual(path.read_bytes(), self.address.encode())

    def test_review_email_applies_only_selected_lines_across_repositories(self):
        first = self.write("contact.txt", f"{self.address}\r\n{self.address}\r\n".encode())
        other = self.make_repo("second")
        second = other / "contact.txt"
        second.write_bytes(self.address.encode())
        git(other, "add", "--", "contact.txt")
        old_index = git(self.repo, "ls-files", "-s")
        other_index = git(other, "ls-files", "-s")
        code, output = self.cli("review-email", self.repo, "--also", other,
                                emails=[self.address, self.replacement], confirm=["1,3", "apply"])
        self.assertEqual(code, 0, output)
        self.assertEqual(first.read_bytes(), f"{self.replacement}\r\n{self.address}\r\n".encode())
        self.assertEqual(second.read_bytes(), self.replacement.encode())
        self.assertEqual(git(self.repo, "ls-files", "-s"), old_index)
        self.assertEqual(git(other, "ls-files", "-s"), other_index)
        self.assertEqual(output.count("Applied |"), 2)
        self.assertNotIn(self.address, output)
        self.assertNotIn(self.replacement, output)

    def test_review_email_checks_all_selected_files_before_writing(self):
        first = self.write("a.txt", self.address.encode())
        second = self.write("b.txt", self.address.encode())

        def reply(prompt):
            if prompt.startswith("Select"):
                return "all"
            second.write_bytes(b"edited externally")
            return "apply"

        code, output = self.cli("review-email", self.repo, emails=[self.address, self.replacement], confirm=reply)
        self.assertEqual(code, 2, output)
        self.assertIn("File changed after preview", output)
        self.assertEqual(first.read_bytes(), self.address.encode())
        self.assertEqual(second.read_bytes(), b"edited externally")
        self.assertFalse(list(self.repo.glob(".repoguard-edit-*")))

    def test_review_email_reports_an_interrupted_batch(self):
        first = self.write("a.txt", self.address.encode())
        second = self.write("b.txt", self.address.encode())
        import os

        original = os.replace

        def replace(src, dst):
            if dst == second:
                raise PermissionError("synthetic permission failure")
            original(src, dst)

        with patch("repoguard.__main__.os.replace", side_effect=replace):
            code, output = self.cli("review-email", self.repo, emails=[self.address, ""], confirm=["all", "apply"])
        self.assertEqual(code, 2, output)
        self.assertIn("files written: 1 of 2", output)
        self.assertEqual(first.read_bytes(), b"")
        self.assertEqual(second.read_bytes(), self.address.encode())
        self.assertFalse(list(self.repo.glob(".repoguard-edit-*")))

    def test_intentional_email_is_visible_and_applies_only_to_one_repository(self):
        first = self.write("contact.txt", self.address.encode())
        other = self.make_repo("second")
        path = other / "contact.txt"
        path.write_bytes(self.address.encode())
        git(other, "add", "--", "contact.txt")
        with patch("repoguard.__main__.email_intent_key_path", return_value=self.folder / "email.key"):
            code, output = self.cli("mark-email", self.repo, emails=[self.address])
            self.assertEqual(code, 0, output)
            self.assertNotIn(self.address.encode(), git(self.repo, "config", "--local", "--list"))
            code, output = self.cli("find-email", self.repo, "--also", other, "--json", "--current-only", emails=[self.address])
            self.assertEqual(code, 1)
            self.assertEqual([item["intentional_address"] for item in json.loads(output)["repositories"]], [True, False])
            code, output = self.cli("review-email", self.repo, "--also", other, emails=[self.address, self.replacement],
                                    confirm=["all", "apply"])
            self.assertEqual(code, 0, output)
            self.assertIn("Intentional | contact.txt:1", output)
            self.assertEqual(first.read_bytes(), self.address.encode())
            self.assertEqual(path.read_bytes(), self.replacement.encode())
            self.assertEqual(self.cli("unmark-email", self.repo, emails=[self.address])[0], 0)
            code, output = self.cli("review-email", self.repo, emails=[self.address], confirm=[""])
            self.assertEqual(code, 1)
            self.assertIn("1 | contact.txt:1", output)

    def test_history_preview_reports_direct_and_descendant_impacts_and_refs(self):
        path = self.write("contact.txt", b"clean")
        git(self.repo, "commit", "-m", "unaffected base")
        base = git(self.repo, "rev-parse", "HEAD").decode().strip()
        git(self.repo, "branch", "unaffected")
        git(self.repo, "tag", "noncommit", git(self.repo, "rev-parse", "HEAD:contact.txt").decode().strip())
        git(self.repo, "commit", "--allow-empty", "-m", "identity match", overrides={"GIT_COMMITTER_EMAIL": self.address})
        identity = git(self.repo, "rev-parse", "HEAD").decode().strip()
        self.write("contact.txt", self.address.encode())
        git(self.repo, "commit", "-m", "text match")
        content = git(self.repo, "rev-parse", "HEAD").decode().strip()
        git(self.repo, "tag", "-a", "leak", "-m", "synthetic annotation")
        self.write("contact.txt", b"clean again")
        git(self.repo, "commit", "-m", "clean descendant")
        tip = git(self.repo, "rev-parse", "HEAD").decode().strip()
        refs_before = git(self.repo, "show-ref")
        code, output = self.cli("preview-email-history", self.repo, "--json", emails=[self.address])
        self.assertEqual(code, 1, output)
        self.assertNotIn(self.address, output)
        report = json.loads(output)["repositories"][0]
        self.assertEqual(report["status"], "complete")
        self.assertEqual(report["commits_checked"], 4)
        self.assertEqual(report["commits"], [
            {"commit": identity, "file_match": False, "identity_roles": ["committer"], "descendant_only": False},
            {"commit": content, "file_match": True, "identity_roles": [], "descendant_only": False},
            {"commit": tip, "file_match": False, "identity_roles": [], "descendant_only": True},
        ])
        self.assertEqual({item["ref"]: item["tip_commit"] for item in report["refs"]},
                         {"refs/heads/main": tip, "refs/tags/leak": content})
        self.assertNotIn(base, [item["commit"] for item in report["commits"]])
        self.assertEqual(git(self.repo, "show-ref"), refs_before)
        self.assertEqual(path.read_bytes(), b"clean again")

    def test_history_preview_exposes_skipped_blobs_even_with_no_matches(self):
        self.write("binary.dat", b"\0image")
        git(self.repo, "commit", "-m", "binary fixture")
        code, output = self.cli("preview-email-history", self.repo, "--json", emails=[self.address])
        self.assertEqual(code, 1, output)
        report = json.loads(output)["repositories"][0]
        self.assertEqual(report["status"], "partial")
        self.assertEqual(report["coverage"]["file_history"]["skipped"], 1)
        self.assertFalse(report["commits"])
