import io
import json
import shutil
import struct
import tarfile
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest.mock import patch
from repoguard.__main__ import (
    LFS_HEADER,
    PUBLISH_REF,
    PublishError,
    git,
    prepare_snapshot,
    publish_snapshot,
    publish_transport,
    revalidate_publication,
    review_publication,
    safe_path,
    snapshot_members,
    staged_preview,
    verify_staged,
)


class PublicationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        key_path = Path(self.temp.name) / "review.key"
        self.enterContext(patch("repoguard.__main__.publication_key_path", return_value=key_path))
        self.root = Path(self.temp.name) / "candidate"
        self.root.mkdir()
        git(self.root, "init", "--template=", "--initial-branch=main")
        self.file = self.root / "example.txt"
        self.file.write_text("ordinary text", encoding="utf-8")
        git(self.root, "add", "--all")

    def test_staged_not_working_tree(self):
        self.file.write_text("email: example@example.invalid", encoding="utf-8")
        report = verify_staged(self.root, False, False)
        self.assertEqual(report["findings"], [])
        git(self.root, "add", "--all")
        changed = verify_staged(self.root, False, False)
        self.assertNotEqual(report["index_digest"], changed["index_digest"])
        self.assertTrue(any(f["category"] == "possible-email" for f in changed["findings"]))

    def test_generated_artifact(self):
        (self.root / "cache.pyc").write_bytes(b"\x00")
        git(self.root, "add", "--all")
        report = verify_staged(self.root, False, False)
        self.assertTrue(any(f["category"] == "generated-artifact" for f in report["findings"]))
        self.assertTrue(report["skipped"])

    def test_lfs_pointer_is_a_coverage_gap(self):
        (self.root / "asset.bin").write_bytes(LFS_HEADER + b"\r\noid sha256:" + b"a" * 64 + b"\r\nsize 1000\r\n")
        git(self.root, "add", "--all")
        report = verify_staged(self.root, False, False)
        self.assertEqual(report["checked"], 1)
        self.assertEqual(report["skipped"], [{"path": safe_path("asset.bin"),
                                              "reason": "Git LFS pointer; referenced file was not inspected"}])

    def test_unmapped_external_finding_is_a_coverage_gap(self):
        finding = {"category": "gitleaks-secret", "path": "unrecognized.blob", "line": 1}
        with patch("repoguard.__main__.scan_gitleaks", return_value={"status": "complete", "findings": [finding]}):
            report = verify_staged(self.root, use_exiftool=False)
        self.assertIn("could not be mapped", report["skipped"][0]["reason"])

    @unittest.skipUnless(shutil.which("gitleaks"), "Gitleaks required for integration test")
    def test_real_gitleaks_maps_redacted_finding_to_staged_file(self):
        relative = "nested/example.git.txt"
        fixture = self.root / relative
        fixture.parent.mkdir()
        marker = "gh" + "p_" + "Y7m3Qv9Tp2Kd8Ns4Rx6Jc5Wa1Bz0FgLeHuUi"
        fixture.write_text(f'example = "{marker}"\n', encoding="utf-8")
        git(self.root, "add", "--all")
        fixture.write_text("unstaged replacement", encoding="utf-8")
        report = verify_staged(self.root, use_exiftool=False)
        self.assertEqual(report["gitleaks_status"], "complete")
        hits = [item for item in report["findings"] if item["category"] == "gitleaks-secret"]
        self.assertTrue(any(
            item["path"] == safe_path(relative) and item["line"] == 1
            and item["evidence"] == "[REDACTED]"
            and item.get("disposition") == "likely-exposure" for item in hits))
        self.assertNotIn(marker, json.dumps(report))
        self.assertFalse(report["skipped"])

    @unittest.skipUnless(shutil.which("exiftool"), "ExifTool required for integration test")
    def test_real_exiftool_reads_staged_embedded_metadata(self):
        def chunk(kind, data):
            return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

        png_header = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
        image = self.root / "image.png"
        value = b"Fixture-only author"
        image.write_bytes(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", png_header)
                          + chunk(b"tEXt", b"Author\0" + value)
                          + chunk(b"IDAT", zlib.compress(b"\0\0\0\0")) + chunk(b"IEND", b""))
        git(self.root, "add", "--all")
        image.unlink()
        report = verify_staged(self.root, use_gitleaks=False)
        self.assertEqual(report["metadata"], {"eligible": 1, "completed": 1, "failed": 0})
        finding = next(item for item in report["findings"] if item["category"] == "embedded-PNG:Author")
        self.assertIn(value.decode(), staged_preview(self.root, finding))
        self.assertNotIn(value.decode(), json.dumps(report))

    def test_review_invalidated_by_index_change(self):
        manifest = Path(self.temp.name) / "review.json"
        with patch("repoguard.__main__.scan_gitleaks", return_value={"status": "complete", "findings": []}), patch("repoguard.__main__.shutil.which", return_value="mock-exiftool"), patch("builtins.input", return_value="s"):
            self.assertEqual(review_publication(self.root, manifest), 0)
            self.assertTrue(revalidate_publication(self.root, manifest)["review_valid"])
            self.file.write_text("changed text", encoding="utf-8")
            git(self.root, "add", "--all")
            self.assertFalse(revalidate_publication(self.root, manifest)["review_valid"])

    def test_edited_review_decision_fails_integrity_check(self):
        manifest = Path(self.temp.name) / "review.json"
        self.file.write_text("fixture@example.invalid\nsecond@example.invalid\n", encoding="utf-8")
        git(self.root, "add", "--all")
        with patch("repoguard.__main__.scan_gitleaks", return_value={"status": "complete", "findings": []}), patch("repoguard.__main__.shutil.which", return_value="mock-exiftool"), patch("builtins.input", side_effect=["i", "s"]):
            self.assertEqual(review_publication(self.root, manifest), 0)
            saved = json.loads(manifest.read_text(encoding="utf-8"))
            self.assertEqual(len(saved["decisions"]), 1)
            decision = saved["decisions"][0]
            self.assertEqual([item["line"] for item in decision["findings"]], [1, 2])
            self.assertTrue(revalidate_publication(self.root, manifest)["review_valid"])
            decision["decision"] = "false-positive"
            manifest.write_text(json.dumps(saved), encoding="utf-8")
            self.assertFalse(revalidate_publication(self.root, manifest)["review_valid"])


class PublishTests(unittest.TestCase):
    def setUp(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.source = folder / "candidate"
        self.remote = folder / "remote repository.git"
        self.manifest = folder / "review.json"
        for path in (self.source, self.remote):
            path.mkdir()
        git(self.remote, "init", "--bare", "--template=", "--initial-branch=main")
        git(self.source, "init", "--initial-branch=main", "--template=")
        git(self.source, "config", "user.name", "Publish Fixture")
        git(self.source, "config", "user.email", "fixture@example.invalid")
        self.file = self.source / "hello.txt"
        self.file.write_text("reviewed contents", encoding="utf-8")
        git(self.source, "add", "--all")
        self.enterContext(patch("repoguard.__main__.publication_key_path", return_value=folder / "review.key"))
        self.enterContext(patch("repoguard.__main__.scan_gitleaks", return_value={"status": "complete", "findings": []}))
        self.enterContext(patch("repoguard.__main__.shutil.which", return_value="mock-exiftool"))
        self.enterContext(patch("builtins.print"))
        with patch("builtins.input", return_value="s"):
            self.assertEqual(review_publication(self.source, self.manifest), 0)

    def publish(self):
        return publish_snapshot(self.source, self.manifest, str(self.remote))

    def seed_destination(self):
        fixture = self.remote.parent / "seed"
        fixture.mkdir()
        git(fixture, "init", "--initial-branch=main", "--template=")
        git(fixture, "config", "user.name", "Fixture")
        git(fixture, "config", "user.email", "fixture@example.invalid")
        (fixture / "other.txt").write_text("already published", encoding="utf-8")
        git(fixture, "add", "--all")
        git(fixture, "commit", "-m", "existing commit")
        git(fixture, "push", str(self.remote), "HEAD:" + PUBLISH_REF)
        return git(fixture, "rev-parse", "HEAD").strip()

    def test_confirmation_required_before_contact(self):
        with patch("builtins.input", return_value="no"), patch("repoguard.__main__.publish_transport") as transport:
            self.assertEqual(self.publish(), 1)
            transport.assert_not_called()
        self.assertEqual(git(self.remote, "for-each-ref"), b"")

    def test_publishes_exact_stage_and_identity_without_local_refs(self):
        self.file.write_text("working copy only", encoding="utf-8")
        expected_tree = git(self.source, "write-tree").strip()
        self.assertEqual(git(self.source, "for-each-ref"), b"")
        with patch("builtins.input", return_value="publish"):
            self.assertEqual(self.publish(), 0)
        self.assertEqual(git(self.remote, "show", PUBLISH_REF + ":hello.txt"), b"reviewed contents")
        self.assertEqual(git(self.remote, "show", "-s", "--format=%T%n%P%n%ae%n%ce", PUBLISH_REF).splitlines(),
                         [expected_tree, b"", b"fixture@example.invalid", b"fixture@example.invalid"])
        self.assertEqual(git(self.source, "for-each-ref"), b"")
        self.assertEqual(git(self.source, "remote"), b"")

    def test_refuses_nonempty_destination(self):
        existing = self.seed_destination()
        with patch("builtins.input", return_value="publish"):
            with self.assertRaisesRegex(PublishError, "already has advertised refs"):
                self.publish()
        self.assertEqual(git(self.remote, "rev-parse", PUBLISH_REF).strip(), existing)

    def test_concurrent_ref_creation_is_not_overwritten(self):
        def competing_push(root, destination, *args):
            if "push" in args:
                inserted.append(self.seed_destination())
            return publish_transport(root, destination, *args)

        inserted = []
        with patch("builtins.input", return_value="publish"), patch("repoguard.__main__.publish_transport", side_effect=competing_push):
            with self.assertRaisesRegex(PublishError, "Push failed"):
                self.publish()
        self.assertEqual(git(self.remote, "rev-parse", PUBLISH_REF).strip(), inserted[0])

    def test_identity_change_after_confirmation_blocks_publication(self):
        def change_identity(prompt):
            git(self.source, "config", "user.email", "changed@example.invalid")
            return "publish"

        with patch("builtins.input", side_effect=change_identity), patch("repoguard.__main__.publish_transport") as transport:
            with self.assertRaisesRegex(PublishError, "identity changed"):
                self.publish()
            transport.assert_not_called()

    def test_staged_change_after_confirmation_blocks_publication(self):
        def change_index(prompt):
            self.file.write_text("different staged content", encoding="utf-8")
            git(self.source, "add", "--all")
            return "publish"

        with patch("builtins.input", side_effect=change_index), patch("repoguard.__main__.publish_transport") as transport:
            with self.assertRaisesRegex(PublishError, "complete review"):
                self.publish()
            transport.assert_not_called()


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve() / "source"
        self.root.mkdir()
        self.destination = Path(folder.name) / "snapshot"
        git(self.root, "init", "--template=")
        git(self.root, "config", "user.name", "Fixture")
        git(self.root, "config", "user.email", "fixture@example.invalid")

    def commit(self):
        git(self.root, "add", "--all")
        git(self.root, "commit", "-m", "snapshot fixture")
        return git(self.root, "rev-parse", "HEAD").decode("ascii").strip()

    def test_snapshot_uses_the_reported_commit_and_archive_attributes(self):
        (self.root / ".gitattributes").write_text(
            "local.txt export-ignore\nrevision.txt export-subst\n", encoding="utf-8"
        )
        (self.root / "local.txt").write_text("local only", encoding="utf-8")
        (self.root / "revision.txt").write_text("$Format:%H$", encoding="utf-8")
        commit = self.commit()

        result = prepare_snapshot(self.root, self.destination)

        self.assertEqual(result["source_commit"], commit)
        self.assertEqual(git(self.destination, "show", ":revision.txt"), commit.encode("ascii"))
        self.assertFalse((self.destination / "local.txt").exists())
        self.assertEqual(result["omitted_paths"], [safe_path("local.txt")])
        self.assertEqual(git(self.destination, "for-each-ref"), b"")
        self.assertEqual(git(self.destination, "remote"), b"")
        self.assertEqual(git(self.root, "status", "--porcelain"), b"")

    def test_snapshot_rejects_source_commit_change_before_writing(self):
        source_file = self.root / "example.txt"
        source_file.write_text("first revision", encoding="utf-8")
        self.commit()

        def advance_source_during_archive(root, *args, **kwargs):
            if root == self.root and args[0] == "archive":
                source_file.write_text("second revision", encoding="utf-8")
                self.commit()
            return git(root, *args, **kwargs)

        with patch("repoguard.__main__.git", side_effect=advance_source_during_archive):
            with self.assertRaisesRegex(ValueError, "Source changed"):
                prepare_snapshot(self.root, self.destination)
        self.assertFalse(self.destination.exists())

    def test_snapshot_preserves_archive_bytes_with_text_attributes(self):
        git(self.root, "config", "core.autocrlf", "false")
        (self.root / ".gitattributes").write_text("example.txt text eol=lf export-subst\n", encoding="utf-8")
        path = self.root / "example.txt"
        path.write_bytes(b"$Format:first%x0d$\nsecond\n")
        commit = self.commit()

        data = git(self.root, "archive", "--format=tar", commit)
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            with archive.extractfile("example.txt") as archived:
                expected = archived.read()

        prepare_snapshot(self.root, self.destination)
        self.assertIn(b"\r\n", expected)
        self.assertEqual(git(self.destination, "show", ":example.txt"), expected)

    def test_source_size_limit_prevents_destination_creation(self):
        (self.root / "example.txt").write_text("contents", encoding="utf-8")
        self.commit()
        with patch("repoguard.__main__.SNAPSHOT_BYTES", 1):
            with self.assertRaisesRegex(ValueError, "Source exceeds"):
                prepare_snapshot(self.root, self.destination)
        self.assertFalse(self.destination.exists())

    def test_archive_output_limit_prevents_destination_creation(self):
        (self.root / "example.txt").write_text("contents", encoding="utf-8")
        self.commit()
        with patch("repoguard.__main__.ARCHIVE_BYTES", 1):
            with self.assertRaisesRegex(ValueError, "output exceeds"):
                prepare_snapshot(self.root, self.destination)
        self.assertFalse(self.destination.exists())

    def test_archive_path_collisions_across_case_and_unicode(self):
        for first, second in (("Photo.txt", "photo.txt"), ("a/one.txt", "A/two.txt"),
                              ("caf\u00e9.txt", "cafe\u0301.txt"), ("one", "one/nested.txt")):
            with self.subTest(first=first, second=second):
                with self.assertRaisesRegex(ValueError, "collide"):
                    snapshot_members([tarfile.TarInfo(first), tarfile.TarInfo(second)])
