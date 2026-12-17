import argparse
import shutil
import hashlib
import hmac
import secrets
import tempfile
import json
import os
import re
import stat
import subprocess
import sys
import tarfile
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from urllib.parse import urlsplit

from .finding_quality import annotate_report, text_disposition, LABELS, SECRET_KEYWORD
from .cleanup import cleanup_plan, print_cleanup_plan
from .email_history import preview_history
from .email_review import AddressInventory, commit_email_report, email_pattern, exact_email_findings, read_email, replace_email_lines
from .report_triage import (build_finding_groups, generated_kind, print_finding_line, print_generated_files,
                            print_grouped_findings, print_skipped_paths)

LIMIT = 2_000_000
SNAPSHOT_BYTES = 64 * 1024 * 1024
SNAPSHOT_ENTRIES = 10_000
ARCHIVE_BYTES = 80 * 1024 * 1024
LFS_HEADER = b"version https://git-lfs.github.com/spec/v1"
RULES = {
    "possible-email": re.compile(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}"),
    # Case-sensitive on purpose: real paths are /home/<user> and
    # /Users/<user>, while prose such as "arrows/Home/End" is not a path.
    # The username charset excludes regex punctuation so scanner source and
    # documentation about paths do not flag themselves.
    "local-home-path": re.compile(
        r"(?:[A-Za-z]:[\\/][Uu]sers[\\/]|/home/|/Users/)"
        r"(?:[A-Za-z0-9._-]+|<[^<>\s]+>|\{[^}\s]+\}|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|%[A-Za-z_][A-Za-z0-9_]*%)"),
    "possible-secret": re.compile(
        SECRET_KEYWORD + r"""["']?\s*(?::=|=>|[:=])\s*[A-Za-z]{0,2}["']?[^\s"']{6,}""", re.I),
    "private-key-marker": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
}
# Retina asset names (logo@2x.png) and similar file references are shaped
# like email addresses but their "TLD" is a file extension, never a domain.
EMAIL_ASSET_SUFFIXES = frozenset({
    "png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "bmp", "tiff",
    "avif", "css", "js", "json", "html", "txt", "md",
})

def credential_context(line):
    # Hints only: never suppress a match based on syntax or path.
    if re.search(r"\b(?:os\.getenv|os\.environ|process\.env|Environment\.GetEnvironmentVariable)\b", line):
        return "environment-reference-candidate"
    if re.search(r"\bCancellationToken\b|\bcancellationToken\b", line):
        return "cancellation-token-candidate"
    return "unclassified"

def inspect_text(data, key=None):
    if b"\x00" in data:
        return None
    try:
        content = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return inspect_decoded_text(content, key)


def inspect_decoded_text(content, key, categories=None):
    findings = []
    lines = content.splitlines()
    for i, line in enumerate(lines, 1):
        for category, pattern in RULES.items():
            if categories is not None and category not in categories:
                continue
            matches = list(pattern.finditer(line))
            if category == "local-home-path":
                urls = list(re.finditer(r"https?://[^\s\"\x27<>]+", line, re.I))
                matches = [m for m in matches if not any(u.start() <= m.start() and m.end() <= u.end() for u in urls)]
            if category == "possible-email":
                matches = [m for m in matches
                           if m.group().rsplit(".", 1)[-1].casefold() not in EMAIL_ASSET_SUFFIXES
                           and not re.fullmatch(r"\d+x", m.group().rsplit("@", 1)[-1].split(".")[0])]
            if not matches:
                continue
            item = {"category": category, "line": i, "evidence": "[REDACTED]"}
            item["disposition"], item["disposition_reason"] = text_disposition(category, line, matches)
            if category == "private-key-marker":
                # A header string in code or docs is not a key.  Only call it
                # a likely exposure when key material actually follows:
                # base64 body lines, an END marker, or an escaped body on
                # the same line (JSON-encoded PEM).
                following = lines[i:i + 6]
                body = re.search(r"[A-Za-z0-9+/=]{40,}", line[matches[0].end():])
                if not (body or any(
                        re.fullmatch(r"[A-Za-z0-9+/=]{40,}", text.strip())
                        or "END" in text and "PRIVATE KEY" in text
                        for text in following)):
                    item["disposition"] = "known-placeholder"
                    item["disposition_reason"] = "isolated-marker-no-key-body"
            if category == "possible-secret":
                item["context"] = credential_context(line)
            if key:
                # Group only identical complete matched lines, not just similar syntax.
                item["expression_id"] = hmac.new(key, json.dumps([category, line], ensure_ascii=True).encode(), hashlib.sha256).hexdigest()
                item["preview"] = {"possible-secret": "Credential-like assignment: [REDACTED]",
                    "possible-email": "Email-shaped text: [REDACTED]",
                    "local-home-path": "Local home-directory path: [REDACTED]",
                    "private-key-marker": "Private-key header marker"}[category]
                item["match_count"] = len(matches)
            findings.append(item)
    return findings

def local_key(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(path, "xb", opener=lambda name, flags: os.open(name, flags, 0o600)) as handle:
            handle.write(secrets.token_bytes(32))
    except FileExistsError:
        pass
    key = path.read_bytes()
    if len(key) != 32:
        raise ValueError("Invalid local fingerprint key")
    return key

def git_environment():
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0",
               GIT_NO_LAZY_FETCH="1", GIT_NO_REPLACE_OBJECTS="1")
    return env


def git_command(root, args):
    return ["git", "--no-pager", "-c", "core.fsmonitor=false", "-c",
            "core.hooksPath=" + os.devnull, "-C", str(root), *args]


def git(root, *args, input_data=None, overrides=None, output_limit=None):
    env = git_environment()
    env.update(overrides or {})
    command = git_command(root, args)
    if output_limit is None:
        return subprocess.run(command, env=env, input=input_data, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, check=True, timeout=30).stdout
    with subprocess.Popen(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
        with ThreadPoolExecutor(max_workers=1) as worker:
            result = worker.submit(process.stdout.read, output_limit + 1)
            try:
                data = result.result(timeout=30)
                if len(data) > output_limit:
                    raise ValueError("Git output exceeds snapshot size limit")
                if process.wait(timeout=2):
                    raise subprocess.CalledProcessError(process.returncode, command)
                return data
            finally:
                if process.poll() is None:
                    process.kill()

def safe_path(name):
    for pattern in RULES.values():
        name = pattern.sub("[REDACTED]", name)
    return json.dumps(name, ensure_ascii=True)[1:-1]

def blob_digest(data):
    return hashlib.sha256(data).digest()

def origin(path):
    return "third-party candidate" if any(p.lower() in {"vendor", "third_party", "node_modules"} for p in path.replace("\\", "/").split("/")[:-1]) else "project"

def inspect_embedded(data, executable, preview=False):
    # No checkout, repository configuration, or metadata writes.
    with tempfile.TemporaryDirectory(prefix="repoguard-meta-") as folder:
        path = Path(folder) / "input"
        path.write_bytes(data)
        p = subprocess.run([executable, "-config", "", "-j", "-G1",
            "-GPS:all", "-SerialNumber", "-OwnerName", "-Artist", "-Author",
            "-Creator", "-Software", "-CreateDate", "-ModifyDate", str(path)],
            cwd=folder, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=15, check=True)
        records = json.loads(p.stdout)
        if len(records) != 1 or any(k.endswith(":Error") or k == "Error" for k in records[0]):
            raise ValueError("Metadata inspection incomplete")
        if preview:
            return {k: v for k, v in records[0].items() if k != "SourceFile" and not k.endswith((":Warning", ":Error"))}
        return [{"category": "embedded-" + safe_path(k), "line": 0,
                 "evidence": "[REDACTED]"} for k in sorted(records[0])
                if k != "SourceFile" and not k.endswith((":Warning", ":Error"))]

class ScanGap(ValueError):
    """A safe, specific coverage reason that can be printed without raw errors."""


def git_problem(error):
    if isinstance(error, ScanGap):
        return str(error)
    if isinstance(error, (subprocess.TimeoutExpired, TimeoutError)):
        return "Git timed out"
    if isinstance(error, subprocess.CalledProcessError):
        message = (error.stderr or b"").lower()
        for phrase, explanation in (
            (b"dubious ownership", "Git rejected the repository ownership"),
            (b"not a git repository", "Git did not recognize the repository"),
            (b"permission denied", "Git was denied access"),
            (b"bad config", "Git could not read the repository configuration"),
            (b"index file", "Git could not read the index"),
        ):
            if phrase in message:
                return explanation
        return f"Git exited with status {error.returncode}"
    if isinstance(error, FileNotFoundError):
        return "Repository or Git executable unavailable"
    if isinstance(error, OSError):
        return "Filesystem access failed"
    return "Unexpected Git or text data"


def repository_root(root):
    root = Path(root).resolve(strict=True)
    if not root.is_dir() or not (root / ".git").exists():
        raise ScanGap("Select the root of a local Git checkout")
    return root


def tracked_file(root, name):
    relative = PurePosixPath(name)
    if (not relative.parts or relative.is_absolute() or ".." in relative.parts
            or any(part.casefold() == ".git" or ":" in part or "\\" in part for part in relative.parts)):
        raise ScanGap("unsafe or unsupported path")
    path = root
    for part in relative.parts:
        path = path / part
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 1024:
            raise ScanGap("symlink or filesystem reparse point")
    if not stat.S_ISREG(info.st_mode) or not path.resolve().is_relative_to(root):
        raise ScanGap("not a regular file inside this checkout")
    return path, info


def file_version(info):
    # Windows path and handle stat calls can report different ctime values for the same file.
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)


def read_tracked_file(root, name):
    path, info = tracked_file(root, name)
    if info.st_size > LIMIT:
        raise ScanGap(f"file exceeds the {LIMIT}-byte limit")
    with path.open("rb") as handle:
        if file_version(info) != file_version(os.fstat(handle.fileno())):
            raise ScanGap("file changed while being opened")
        data = handle.read(LIMIT + 1)
        if file_version(info) != file_version(os.fstat(handle.fileno())):
            raise ScanGap("file changed while being read")
    return path, info, data


def text_for_scan(data):
    if len(data) > LIMIT:
        raise ScanGap(f"file exceeds the {LIMIT}-byte limit")
    if data.split(b"\n", 1)[0].rstrip(b"\r") == LFS_HEADER:
        raise ScanGap("Git LFS pointer; referenced file was not inspected")
    if b"\0" in data:
        raise ScanGap("binary file")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ScanGap("invalid UTF-8 or unsupported text encoding") from error


def finding_path(name, pattern=None):
    return safe_path(pattern.sub("[REDACTED]", name) if pattern else name)


def location_hint(name):
    parts = PurePosixPath(name.casefold()).parts
    if parts and (set(parts[:-1]) & {"test", "tests", "fixtures", "e2e", "__tests__"}
                  or re.search(r"^test_|(?:_test|\.test|\.spec)\.", parts[-1])):
        return {"location_hint": "test-or-fixture-path"}
    return {}


def scan_working_tree(root, add_file, skipped, pattern, on_path=None):
    paths = sorted(set(git(root, "ls-files", "-z").split(b"\0")) - {b""})
    for file_id, raw in enumerate(paths, 1):
        name = os.fsdecode(raw)
        display = finding_path(name, pattern)
        if on_path:
            on_path(name, display)
        try:
            _, _, data = read_tracked_file(root, name)
            add_file(data, {"file_id": file_id, "path": display, "origin": origin(name), **location_hint(name)}, name=name)
        except FileNotFoundError:
            skipped.append({"file_id": file_id, "path": display, "reason": "tracked file missing from working tree"})
        except (OSError, ScanGap) as error:
            skipped.append({"file_id": file_id, "path": display,
                            "reason": str(error) if isinstance(error, ScanGap) else "could not read file"})


def scan_file_history(root, add_file, skipped, pattern, exiftool, metadata, findings):
    # Git supplies one representative path per reachable blob.
    entries = git(root, "rev-list", "--objects", "--all").splitlines()
    names = dict((oid, os.fsdecode(name)) for oid, _, name in (entry.partition(b" ") for entry in entries))
    oids = git(root, "rev-list", "--objects", "--all", "--no-object-names").splitlines()
    if not oids:
        return
    if any(not re.fullmatch(rb"[0-9a-f]{40}|[0-9a-f]{64}", oid) for oid in oids):
        raise ScanGap("Git returned an invalid historical object identifier")
    unique_oids = dict.fromkeys(oids)
    inventory = git(root, "cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)",
                    input_data=b"\n".join(unique_oids) + b"\n").splitlines()
    if len(inventory) != len(unique_oids):
        raise ScanGap("Git returned an incomplete historical object inventory")
    for entry in inventory:
        raw_oid, kind, *length = entry.split()
        oid = raw_oid.decode("ascii")
        name = names.get(raw_oid) or "blob:" + oid
        item = {"path": finding_path(name, pattern), "blob": oid, "origin": "history", **location_hint(name)}
        if kind == b"missing":
            skipped.append({**item, "reason": "historical Git object unavailable"})
            continue
        if kind != b"blob":
            continue
        try:
            if int(length[0]) > LIMIT:
                raise ScanGap(f"historical blob exceeds the {LIMIT}-byte limit")
            data = git(root, "cat-file", "blob", oid)
            if exiftool and data.startswith((b"\xff\xd8\xff", b"\x89PNG", b"%PDF-", b"II*\x00", b"MM\x00*")):
                metadata["eligible"] += 1
                try:
                    findings.extend({**item, **match} for match in inspect_embedded(data, exiftool))
                    metadata["completed"] += 1
                except (OSError, ValueError, subprocess.SubprocessError):
                    metadata["failed"] += 1
                    skipped.append({**item, "reason": "embedded metadata inspection incomplete", "scope": "metadata"})
            add_file(data, item, name=name)
        except (OSError, ScanGap, subprocess.SubprocessError) as error:
            skipped.append({**item, "reason": git_problem(error)})


def coverage_status(enabled, checked, findings, skipped, error=None):
    if not enabled:
        status = "outside-scope"
    elif error:
        status = "failed"
    elif skipped:
        status = "partial"
    elif findings:
        status = "found"
    else:
        status = "no-matches" if checked else "empty"
    return {"status": status, "checked": checked, "findings": findings, "skipped": skipped, "reason": error}


def scan(root, history=False, history_only=False, exiftool=None, key=None, *,
         commit_emails=False, email=None, continue_on_error=False, triage=False, addresses=None, categories=None):
    root = repository_root(root)
    if categories is not None and (not categories or not set(categories) <= RULES.keys()):
        raise ValueError("Unknown or empty text categories")
    pattern = email_pattern(email) if email is not None else None
    findings, skipped, current = [], [], {}
    checked = {"working_tree": 0, "file_history": 0}
    metadata = {"eligible": 0, "completed": 0, "failed": 0}
    historical_duplicates = 0
    generated_files, tracked_paths = [], 0

    def note_path(name, display):
        nonlocal tracked_paths
        tracked_paths += 1
        if kind := generated_kind(name):
            generated_files.append({"path": display, "kind": kind})

    def add_file(data, item, *, name=None):
        nonlocal historical_duplicates
        historical = item["origin"] == "history"
        # Without history, inspect current supported media before text decoding.
        # With history, the existing historical collector covers committed media.
        if exiftool and not history and not historical and len(data) <= LIMIT and data.startswith(
                (b"\xff\xd8\xff", b"\x89PNG", b"%PDF-", b"II*\x00", b"MM\x00*")):
            metadata["eligible"] += 1
            try:
                findings.extend({**item, **match} for match in inspect_embedded(data, exiftool))
                metadata["completed"] += 1
            except (OSError, ValueError, subprocess.SubprocessError):
                metadata["failed"] += 1
                skipped.append({**item, "reason": "embedded metadata inspection incomplete", "scope": "metadata"})
        text = text_for_scan(data)
        if addresses is not None:
            addresses.add_text(text, item)
        matches = exact_email_findings(text, pattern) if pattern else inspect_decoded_text(text, key, categories)
        checked["file_history" if historical else "working_tree"] += 1
        digest = blob_digest(data) if matches and not pattern else None
        for match in matches:
            lookup = (name, digest, match["category"], match["line"])
            if historical and digest and lookup in current:
                historical_duplicates += 1
                for existing in current[lookup]:
                    existing.setdefault("historical_blobs", []).append(item["blob"])
            else:
                finding = {**item, **match}
                findings.append(finding)
                if not historical and digest:
                    current.setdefault(lookup, []).append(finding)

    surfaces = {}
    for name, enabled, collect in (
        ("working_tree", not history_only, lambda: scan_working_tree(root, add_file, skipped, pattern,
                                                                     note_path if triage else None)),
        ("file_history", history, lambda: scan_file_history(root, add_file, skipped, pattern, exiftool, metadata, findings)),
    ):
        error = None
        findings_before, skipped_before = len(findings), len(skipped)
        if enabled:
            try:
                collect()
            except (OSError, ValueError, subprocess.SubprocessError) as failure:
                if not continue_on_error:
                    raise
                error = git_problem(failure)
        text_findings = sum(not item["category"].startswith("embedded-") for item in findings[findings_before:])
        skipped_files = sum(item.get("scope") != "metadata" for item in skipped[skipped_before:])
        surfaces[name] = coverage_status(enabled, checked[name], text_findings + (historical_duplicates if name == "file_history" else 0), skipped_files, error)

    identity = {"checked": 0, "with_non_noreply_address": 0, "matches": []}
    identity_error = None
    if commit_emails:
        try:
            identity = commit_email_report(git(root, "log", "--all", "--no-show-signature", "--no-notes",
                                               "--no-decorate", "-z", "--format=%H%x00%ae%x00%ce"), pattern,
                                           on_email=addresses.add_commit if addresses is not None else None)
        except (OSError, ValueError, subprocess.SubprocessError) as failure:
            identity_error = git_problem(failure)
    count = len(identity["matches"]) if pattern else identity["with_non_noreply_address"]
    surfaces["commit_emails"] = coverage_status(commit_emails, identity["checked"], count, 0, identity_error)
    metadata_hits = sum(item["category"].startswith("embedded-") for item in findings)
    surfaces["embedded_metadata"] = coverage_status(bool(exiftool and (history or not history_only)),
                                                    metadata["completed"], metadata_hits, metadata["failed"],
                                                    surfaces["file_history" if history else "working_tree"]["reason"] if exiftool else None)
    sources = [label for enabled, label in ((not history_only, "tracked working-tree text"),
                                           (history, "reachable historical blobs"),
                                           (commit_emails, "reachable commit email fields")) if enabled]
    report = {"metadata": metadata, "checked": checked["working_tree"], "history_checked": checked["file_history"],
            "historical_duplicates": historical_duplicates, "findings": findings, "skipped": skipped,
            "coverage": "; ".join(sources), "surfaces": surfaces, "commit_emails": identity,
            "rules": ["exact-email"] if pattern else [rule for rule in RULES if categories is None or rule in categories],
            "limitations": ["Historical paths are representative. Unreachable objects and commit messages are outside this scan.",
                            "Untracked files, signatures, and GitHub pages are outside this local scan."]}
    if triage:
        report["generated_files"] = generated_files
        surfaces["tracked_generated_files"] = coverage_status(not history_only, tracked_paths, len(generated_files), 0,
                                                               surfaces["working_tree"]["reason"])
    return report

def inspect_commit_metadata(root):
    # Count distinct identities by role; do not expose identity values.
    raw = git(root, "log", "--all", "--format=%an%x00%ae%x00%cn%x00%ce", "-z")
    fields = raw.split(b"\x00")
    if fields[-1:] == [b""]:
        fields.pop()
    if len(fields) % 4:
        raise ValueError("Unexpected commit metadata format")
    identities = set()
    for offset in range(0, len(fields), 4):
        for role, value in zip(("author-name", "author-email", "committer-name", "committer-email"), fields[offset:offset+4]):
            if value:
                identities.add((role, value))
    return [{"category": "commit-" + role, "path": "[commit metadata]",
             "line": 0, "blob": hashlib.sha256(role.encode() + b"\x00" + value).hexdigest(),
             "evidence": "[REDACTED]"} for role, value in sorted(identities)]

def scan_gitleaks(root, staged_directory=False):
    executable = shutil.which("gitleaks")
    if not executable:
        return {"status": "missing", "findings": []}
    try:
        with tempfile.TemporaryDirectory(prefix="repoguard-detector-") as folder:
            config = Path(folder) / "trusted.toml"
            config.write_text("[extend]\nuseDefault = true\n", encoding="utf-8")
            ignore = Path(folder) / "empty.ignore"
            ignore.touch()
            output = Path(folder) / "report.json"
            env = {k: v for k, v in os.environ.items()
                   if not k.upper().startswith(("GIT_", "GITLEAKS_"))}
            env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                       GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1",
                       GIT_TERMINAL_PROMPT="0")
            process = subprocess.run([executable, "dir" if staged_directory else "git", "--config", str(config),
                "--gitleaks-ignore-path", str(ignore), "--ignore-gitleaks-allow",
                "--redact=100", "--report-format", "json", "--report-path", str(output),
                "--exit-code", "10", *([] if staged_directory else ["--log-opts=--all"]), "--no-banner",
                str(Path(root).resolve())], cwd=folder, env=env,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=300)
            if process.returncode not in (0, 10) or not output.exists():
                return {"status": "failed", "findings": []}
            records = json.loads(output.read_text(encoding="utf-8")) or []
            if not isinstance(records, list):
                raise ValueError("Unexpected detector output")
            findings = [{"category": "gitleaks-secret", "path": str(x["File"]) if staged_directory else safe_path(str(x["File"])),
                         "line": int(x["StartLine"]), "evidence": "[REDACTED]"}
                        for x in records]
            for finding, record in zip(findings, records):
                rule = record.get("RuleID", "")
                if isinstance(rule, str) and re.fullmatch(r"[a-zA-Z0-9_-]{1,100}", rule):
                    finding["rule_id"] = rule
                commit = record.get("Commit", "")
                if not staged_directory and isinstance(commit, str) and re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit):
                    finding["commit"] = commit
                finding["disposition"] = "likely-exposure"
            if process.returncode == 10 and not findings:
                raise ValueError("Missing findings")
            return {"status": "complete", "findings": findings}
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        return {"status": "failed", "findings": []}

def audit_account(owner, selected=None, use_gitleaks=False, use_exiftool=False, key=None):
    exiftool = shutil.which("exiftool") if use_exiftool else None
    # Public GitHub API only; no credentials or target code execution.
    import urllib.request
    if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})", owner):
        raise ValueError("Invalid GitHub account")
    reports = []
    page = 1
    while True:
        url = f"https://api.github.com/users/{owner}/repos?type=owner&per_page=100&page={page}"
        request = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json", "User-Agent": "RepoGuard"})
        with urllib.request.urlopen(request, timeout=30) as response:
            repos = json.load(response)
        if not isinstance(repos, list):
            raise ValueError("Unexpected GitHub response")
        for repo in repos:
            name = repo["name"]
            if selected and name.casefold() != selected.casefold():
                continue
            if repo.get("private") or not re.fullmatch(r"[A-Za-z0-9_.-]+", name) or name in {".", ".."}:
                continue
            with tempfile.TemporaryDirectory(prefix="repoguard-") as folder:
                try:
                    git(folder, "-c", "credential.helper=", "-c", "protocol.file.allow=never",
                        "clone", "--no-checkout", "--no-recurse-submodules",
                        "--", f"https://github.com/{owner}/{name}.git", "repo")
                    report = scan(Path(folder) / "repo", history=True, history_only=True, exiftool=exiftool, key=key)
                    try:
                        report["findings"].extend(inspect_commit_metadata(Path(folder) / "repo"))
                        report["commit_metadata_status"] = "complete"
                    except (OSError, ValueError, subprocess.SubprocessError):
                        report["commit_metadata_status"] = "failed"
                        report["skipped"].append({"path": "[commit metadata]", "reason": "metadata inspection incomplete"})
                    if use_gitleaks:
                        detector = scan_gitleaks(Path(folder) / "repo")
                        report["gitleaks_status"] = detector["status"]
                        report["findings"].extend(detector["findings"])
                    reports.append({"repository": safe_path(name), "report": report})
                except (OSError, ValueError, subprocess.SubprocessError):
                    reports.append({"repository": safe_path(name), "error": "Repository inspection incomplete"})
        if len(repos) < 100:
            break
        page += 1
    if selected and not reports:
        raise ValueError("Selected public repository not found")
    return {"exiftool_status": "enabled" if exiftool else "missing" if use_exiftool else "disabled", "scope": "public owned repositories; reachable cloned Git blobs and commit identities",
            "repositories": reports,
            "limitations": ["No private repositories, issues, releases or profile inspected; commit messages and signatures not checked",
                            "No working-tree checkout; no target code executed"]}

def review_groups(result):
    groups = {}
    for entry in result["repositories"]:
        for finding in entry.get("report", {}).get("findings", []):
            if finding["category"] not in {"possible-secret", "private-key-marker", "gitleaks-secret"}:
                continue
            key = (entry["repository"], finding["path"], finding["category"])
            group = groups.setdefault(key, {"repository": key[0], "path": key[1],
                "category": key[2], "matches": 0, "lines": set(), "contexts": {}})
            group["matches"] += 1
            context = finding.get("context", "unclassified")
            if finding["category"] == "possible-secret" and any(p.lower() in {"tests", "test", "fixtures"} for p in finding["path"].replace("\\", "/").split("/")[:-1]):
                context = "test-file-candidate:" + context
            group["contexts"][context] = group["contexts"].get(context, 0) + 1
            group["lines"].add(finding["line"])
    return [{**g, "lines": sorted(g["lines"])} for g in sorted(groups.values(),
        key=lambda g: (g["category"] != "gitleaks-secret", -g["matches"], g["repository"], g["path"]))]

def compare_audit(result, state_path):
    # Track observations, not approvals. Never persist raw evidence or paths.
    path = Path(state_path).expanduser()
    previous = set()
    reviews = {}
    if path.exists():
        state = json.loads(path.read_text(encoding="utf-8"))
        if state.get("schema") != 1 or not isinstance(state.get("seen"), list):
            raise ValueError("Invalid audit state")
        previous = set(state["seen"])
        reviews = state.get("reviews", {})
    current = set()
    for entry in result["repositories"]:
        for finding in entry.get("report", {}).get("findings", []):
            identity = [entry["repository"], finding["category"], finding["path"],
                        finding.get("blob", ""), finding["line"]]
            fingerprint = hashlib.sha256(json.dumps(identity, ensure_ascii=True).encode()).hexdigest()
            current.add(fingerprint)
            finding["previously_seen"] = fingerprint in previous
            finding["fingerprint"] = fingerprint
            finding["review_status"] = reviews.get(fingerprint, "unreviewed")
    # Preserve previous observations even when coverage is incomplete.
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                     delete=False) as handle:
        temporary = Path(handle.name)
        json.dump({"schema": 1, "seen": sorted(previous | current), "reviews": reviews}, handle)
    try:
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)
    return {"new": len(current - previous), "previously_seen": len(current & previous),
            "baseline": not bool(previous)}

def record_review(path, fingerprint, status):
    path = Path(path).expanduser()
    state = json.loads(path.read_text(encoding="utf-8"))
    if state.get("schema") != 1 or fingerprint not in state["seen"]:
        raise ValueError("Unknown observation")
    state.setdefault("reviews", {})[fingerprint] = status
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as handle:
        temporary = Path(handle.name)
        json.dump(state, handle)
    try:
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)

def grouped_queue(result):
    groups = {}
    for entry in result["repositories"]:
        for f in entry.get("report", {}).get("findings", []):
            if f.get("review_status", "unreviewed") not in {"unreviewed", "requires-action"}:
                continue
            key = (entry["repository"], f["category"], f["path"], f.get("expression_id") or f.get("fingerprint") or str(len(groups)))
            groups.setdefault(key, []).append(f)
    output = []
    for (repo, category, path, expression), members in groups.items():
        ids = sorted({f["fingerprint"] for f in members if "fingerprint" in f})
        output.append({"repository": repo, "category": category, "path": path,
                       "count": len(members), "fingerprints": ids,
                       "preview": members[0].get("preview", "No structural preview available"),
                       "context": members[0].get("context", "unclassified"),
                       "group_id": hashlib.sha256(json.dumps(ids).encode()).hexdigest(),
                       "lines": sorted({f["line"] for f in members})})
    priority = {"gitleaks-secret": 0, "private-key-marker": 0, "possible-secret": 1, "local-home-path": 2, "possible-email": 2}
    return sorted(output, key=lambda g: (priority.get(g["category"], 3), -g["count"], g["repository"], g["path"]))

def save_cache(path, result):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as handle:
        temporary = Path(handle.name)
        json.dump(result, handle)
    try:
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)

def interactive_review(result, state_path):
    groups = grouped_queue(result)
    members = {f.get("fingerprint"): f for x in result["repositories"]
               for f in x.get("report", {}).get("findings", [])}
    choices = {"i": "intentional", "f": "false-positive", "a": "requires-action"}
    print("Offline review: cached observations, not a fresh scan.")
    print("Groups may contain distinct exposures. Inspect each member before bulk classification.")
    for index, group in enumerate(groups, 1):
        print(f"\nGroup {index}/{len(groups)} | {group['repository']} | {group['category']} | {group['path']}")
        ids = group["fingerprints"]
        print(group["preview"])
        print(f"Context: {group['context']} | Historical observations: {len(ids)} | Lines: {group['lines']}")
        print("Use l to list individual member locations.")
        while True:
            try:
                answer = input("Enter member number + i/f/a, all + i/f/a, l to list, s to skip, q to quit: ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                return
            if answer == "l":
                for n, fingerprint in enumerate(ids, 1):
                    f = members[fingerprint]
                    print(f"  {n}: line {f['line']} | {f.get('blob', 'no blob')} | {f.get('review_status', 'unreviewed')}")
                continue
            if answer == "q":
                return
            if answer == "s":
                break
            parts = answer.split()
            if len(parts) != 2 or parts[1] not in choices:
                print("Invalid choice.")
                continue
            if parts[0] == "all":
                try:
                    confirmed = input(f"Classify all {len(ids)} displayed members? Type yes: ")
                except (EOFError, KeyboardInterrupt):
                    return
                if confirmed != "yes":
                    continue
                selected = ids
            elif parts[0].isdigit() and 1 <= int(parts[0]) <= len(ids):
                selected = [ids[int(parts[0])-1]]
            else:
                print("Invalid member.")
                continue
            state = json.loads(state_path.read_text(encoding="utf-8"))
            if state.get("schema") != 1 or not set(selected).issubset(state["seen"]):
                raise ValueError("Unknown observation")
            state.setdefault("reviews", {}).update({f: choices[parts[1]] for f in selected})
            save_cache(state_path, state)
            print(f"Saved {len(selected)} local decisions.")
            if parts[0] == "all":
                break

def effective_git(root, *args):
    return subprocess.run(git_command(root, args), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          check=True, timeout=15).stdout.decode("utf-8").strip()


def identity_preflight(root):
    root = Path(root).resolve(strict=True)
    effective_git(root, "rev-parse", "--show-toplevel")
    identities = {}
    for role in ("AUTHOR", "COMMITTER"):
        try:
            value = effective_git(root, "var", "GIT_" + role + "_IDENT")
            match = re.fullmatch(r".* <([^<>]+)> \d+ [+-]\d{4}", value)
            email = match.group(1) if match else ""
            status = ("github-noreply" if re.fullmatch(r"[^@\s]+@users\.noreply\.github\.com", email, re.I)
                      else "review-email" if email else "unknown")
        except subprocess.SubprocessError:
            status = "unavailable"
        identities[role.lower()] = status
    overrides = [name for name in ("GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL",
                 "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL", "EMAIL") if name in os.environ]
    try:
        explicit = effective_git(root, "config", "--bool", "--get", "user.useConfigOnly") == "true"
    except subprocess.SubprocessError:
        explicit = False
    return {"identities": identities, "environment_overrides": overrides,
            "use_config_only": explicit,
            "limitations": ["Identity check only; names, history, content and remote settings are not verified.",
                            "Noreply syntax does not prove ownership or anonymity."]}

def snapshot_members(tar):
    members, paths, explicit = [], {}, set()
    size = 0
    for member in tar:
        if not (member.isfile() or member.isdir()):
            raise ValueError("Unsupported archive entry")
        path = PurePosixPath(member.name)
        if not path.parts or path.is_absolute() or any(
            part == ".." or part.casefold() == ".git"
            or part.endswith((".", " ")) or PureWindowsPath(part).is_reserved()
            or re.search(r'[<>:"\\|?*\x00-\x1f]', part)
            for part in path.parts
        ):
            raise ValueError("Unsupported archive path")
        for parent in reversed(path.parents[:-1]):
            key = unicodedata.normalize("NFC", parent.as_posix().casefold())
            if paths.setdefault(key, (parent, True)) != (parent, True):
                raise ValueError("Archive paths collide")
        key = unicodedata.normalize("NFC", path.as_posix().casefold())
        entry = (path, member.isdir())
        if key in explicit or paths.setdefault(key, entry) != entry:
            raise ValueError("Archive paths collide")
        explicit.add(key)
        size += member.size
        if len(members) >= SNAPSHOT_ENTRIES or size > SNAPSHOT_BYTES:
            raise ValueError("Archive exceeds snapshot limits")
        members.append(member)
    return members


def prepare_snapshot(root, destination):
    import io
    root = Path(root).resolve(strict=True)
    destination = Path(destination).resolve()
    if destination == root or destination.is_relative_to(root) or destination.exists():
        raise ValueError("Destination must be new and outside source")
    if Path(os.fsdecode(git(root, "rev-parse", "--show-toplevel").strip())).resolve() != root:
        raise ValueError("Select repository root")
    head_args = ("rev-parse", "--verify", "HEAD^{commit}")
    def source_dirty():
        try:
            drivers = git(root, "config", "--includes", "--name-only", "--get-regexp", r"^filter\..*\.(clean|process)$")
        except subprocess.CalledProcessError as error:
            if error.returncode != 1:
                raise
        else:
            if drivers:
                raise ValueError("Snapshot preparation requires a source without configured external Git clean filters")
        return git(root, "status", "--porcelain", "--untracked-files=normal").strip()

    source_commit = git(root, *head_args).decode("ascii").strip()
    if source_dirty():
        raise ValueError("Source has uncommitted or untracked changes")
    tree = git(root, "ls-tree", "-r", "-l", "-z", source_commit, output_limit=16 * 1024 * 1024)
    tracked, size = set(), 0
    for entry in tree.split(b"\0"):
        if not entry:
            continue
        header, name = entry.split(b"\t", 1)
        mode, _, _, length = header.split()
        if mode not in {b"100644", b"100755"}:
            raise ValueError("Submodules and symlinks require separate review")
        tracked.add(os.fsdecode(name))
        size += int(length)
        if len(tracked) > SNAPSHOT_ENTRIES or size > SNAPSHOT_BYTES:
            raise ValueError("Source exceeds snapshot limits")
    archive = git(root, "archive", "--format=tar", source_commit, output_limit=ARCHIVE_BYTES)
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as tar:
        members = snapshot_members(tar)
        if source_dirty() or git(root, *head_args).decode("ascii").strip() != source_commit:
            raise ValueError("Source changed during snapshot preparation")
        destination.mkdir()
        # Leave a partial destination for explicit inspection if writing it fails.
        tar.extractall(destination, filter="data", members=members)
        git(destination, "init", "--initial-branch=main", "--template=")
        entries, archived = [], set()
        for member in members:
            if not member.isfile():
                continue
            with tar.extractfile(member) as blob:
                oid = git(destination, "hash-object", "-w", "--no-filters", "--stdin", input_data=blob.read()).strip()
            mode = b"100755" if member.mode & 0o111 else b"100644"
            entries.append(mode + b" " + oid + b" 0\t" + os.fsencode(member.name) + b"\0")
            archived.add(member.name)
        git(destination, "update-index", "-z", "--index-info", input_data=b"".join(entries))
        report = scan(destination)
    return {"destination": str(destination), "source_commit": source_commit,
            "omitted_paths": [safe_path(name) for name in sorted(tracked - archived)],
            "report": report, "limitations": ["No commit or push performed.",
            "Git archive honors export-ignore and export-subst attributes.",
            "LFS pointers, embedded metadata, licenses and omitted files require review."]}

def verify_staged(root, use_gitleaks=True, use_exiftool=True, *, detector_only=False):
    """Inspect immutable index blobs, not working-tree bytes."""
    root = Path(root).resolve(strict=True)
    if Path(os.fsdecode(git(root, "rev-parse", "--show-toplevel").strip())).resolve() != root:
        raise ValueError("Select repository root")
    index = git(root, "ls-files", "--stage", "-z")
    findings, skipped = [], []
    metadata = {"eligible": 0, "completed": 0, "failed": 0}
    exiftool = shutil.which("exiftool") if use_exiftool and not detector_only else None
    with tempfile.TemporaryDirectory(prefix="repoguard-index-") as folder:
        mapping = {}
        checked = _inspect_index(root, index, Path(folder), findings, skipped, metadata, exiftool, mapping,
                                 detector_only=detector_only)
        if detector_only and not mapping:
            external = {"status": "complete", "findings": []}
        else:
            external = scan_gitleaks(folder, staged_directory=True) if use_gitleaks else {"status": "disabled", "findings": []}
        for finding in external["findings"]:
            finding["path"] = mapping.get(Path(finding["path"].replace("\\", "/")).name, "[unmapped detector path]")
            if finding["path"] == "[unmapped detector path]":
                skipped.append({"path": finding["path"], "reason": "Detector finding could not be mapped to an index entry"})
        findings.extend(sorted(external["findings"], key=lambda item: (item["path"], item["line"])))
    if git(root, "ls-files", "--stage", "-z") != index:
        raise ValueError("Index changed during verification")
    if detector_only:
        return {"checked": len(mapping) if external["status"] == "complete" else 0,
                "findings": findings, "skipped": skipped, "gitleaks_status": external["status"]}
    return {"checked": checked, "findings": findings, "skipped": skipped,
            "index_digest": hashlib.sha256(index).hexdigest(),
            "gitleaks_status": external["status"], "metadata": metadata,
            "exiftool_status": "available" if exiftool else "missing" if use_exiftool else "disabled",
            "limitations": ["Index only; history, identity and remote not checked.",
                            "External scanners cover supported staged blobs within size limit.",
                            "No findings does not establish publication safety."]}


def _inspect_index(root, index, folder, findings, skipped, metadata, exiftool, mapping, *, detector_only=False):
    checked = 0
    for entry in index.split(b"\0"):
        if not entry:
            continue
        header, name = entry.split(b"\t", 1)
        mode, oid, stage = header.decode("ascii").split()
        path = os.fsdecode(name)
        display = safe_path(path)
        if not detector_only:
            if generated_kind(path):
                findings.append({"path": display, "category": "generated-artifact", "line": 0})
            filename = path.lower().split("/")[-1]
            if filename == ".env" or filename.startswith(".env."):
                findings.append({"path": display, "category": "environment-file-review", "line": 0})
        if stage != "0" or mode not in {"100644", "100755"} or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", oid):
            skipped.append({"path": display, "reason": "Unsupported or unresolved index entry"})
            continue
        if int(git(root, "cat-file", "-s", oid)) > LIMIT:
            skipped.append({"path": display, "reason": "Blob exceeds size limit"})
            continue
        data = git(root, "cat-file", "blob", oid)
        if data.split(b"\n", 1)[0].rstrip(b"\r") == LFS_HEADER:
            skipped.append({"path": display, "reason": "Git LFS pointer; referenced file was not inspected"})
            continue
        # Flat synthetic filenames avoid traversal, collisions and repository-supplied config.
        synthetic = str(len(mapping)) + ".blob"
        mapping[synthetic] = display
        (folder / synthetic).write_bytes(data)
        if detector_only:
            continue
        if data.startswith((b"\xff\xd8\xff", b"\x89PNG", b"%PDF-", b"II*\x00", b"MM\x00*")):
            metadata["eligible"] += 1
            try:
                if not exiftool:
                    raise ValueError("ExifTool unavailable")
                findings.extend({"path": display, **match} for match in inspect_embedded(data, exiftool))
                metadata["completed"] += 1
            except (OSError, ValueError, subprocess.SubprocessError):
                metadata["failed"] += 1
                skipped.append({"path": display, "reason": "Metadata inspection incomplete"})
        matches = inspect_text(data)
        if matches is None:
            skipped.append({"path": display, "reason": "Binary or invalid UTF-8"})
            continue
        checked += 1
        findings.extend({"path": display, **match} for match in matches)
    return checked


def terminal_text(value):
    return "".join(c if c.isprintable() or c == "\t" else ascii(c)[1:-1] for c in value)


def staged_preview(root, item, index=None):
    # Resolve redacted display paths only when uniquely matched.
    if index is None:
        index = git(root, "ls-files", "--stage", "-z")
    matches = []
    for entry in index.split(b"\0"):
        if not entry:
            continue
        header, raw = entry.split(b"\t", 1)
        mode, oid, stage = header.decode("ascii").split()
        if safe_path(os.fsdecode(raw)) == item["path"] and stage == "0" and mode in {"100644", "100755"}:
            matches.append(oid)
    if len(matches) != 1:
        return "Source preview unavailable"
    if item["category"].startswith("embedded-"):
        executable = shutil.which("exiftool")
        if not executable or int(git(root, "cat-file", "-s", matches[0])) > LIMIT:
            return "Metadata preview unavailable"
        try:
            values = inspect_embedded(git(root, "cat-file", "blob", matches[0]), executable, preview=True)
            return "\n".join(terminal_text(json.dumps({k: v}, ensure_ascii=False)) for k, v in values.items() if "embedded-" + safe_path(k) == item["category"]) or "Metadata value unavailable"
        except (OSError, ValueError, subprocess.SubprocessError):
            return "Metadata preview unavailable"
    if not item.get("line"):
        return "Source preview unavailable"
    if int(git(root, "cat-file", "-s", matches[0])) > LIMIT:
        return "Source preview unavailable"
    lines = git(root, "cat-file", "blob", matches[0]).decode("utf-8", errors="replace").splitlines()
    n = item["line"]
    # Explicit local preview only; never include source in saved reports.
    if n > len(lines):
        return "Source preview unavailable"
    return "\n".join(f"{'>' if i == n else ' '} {i}: {terminal_text(lines[i-1])}" for i in range(max(1, n-2), min(len(lines), n+2)+1))


def publication_review_groups(report):
    groups = {}
    for item in report["findings"]:
        groups.setdefault((item["path"], item["category"]), []).append(item)
    return list(groups.values())


def publication_key_path():
    return Path.home() / ".repoguard" / "publication-review.key"


def review_signature(record, key):
    payload = {name: value for name, value in record.items() if name != "signature"}
    data = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def signed_review(record):
    if not isinstance(record, dict) or record.get("schema") != 3:
        return False
    signature = record.get("signature")
    if not isinstance(signature, str) or not re.fullmatch(r"[0-9a-f]{64}", signature):
        return False
    try:
        key = publication_key_path().read_bytes()
    except FileNotFoundError:
        return False
    return len(key) == 32 and hmac.compare_digest(signature, review_signature(record, key))


def review_publication(root, manifest):
    root = Path(root).resolve(strict=True)
    manifest = Path(manifest).expanduser().resolve()
    if manifest.is_relative_to(root):
        raise ValueError("Review manifest must be outside candidate")
    index = git(root, "ls-files", "--stage", "-z")
    report = verify_staged(root)
    if hashlib.sha256(index).hexdigest() != report["index_digest"]:
        raise ValueError("Index changed before review")
    print("Local review: source previews may contain private information; do not share terminal output.")
    print("Gitleaks:", report["gitleaks_status"], "| ExifTool:", report["exiftool_status"], "| Metadata:", report["metadata"])
    for gap in report["skipped"]:
        print("Coverage gap:", json.dumps(gap, ensure_ascii=True))
    decisions = []
    groups = publication_review_groups(report)
    if manifest.exists():
        previous = json.loads(manifest.read_text(encoding="utf-8"))
        if not signed_review(previous) or previous.get("report") != report:
            raise ValueError("Review differs; use a new manifest")
        decisions = previous["decisions"]
        if len(decisions) > len(groups) or any(d.get("findings") != groups[i] or d.get("decision") not in {"intentional", "false-positive", "requires-action"} for i, d in enumerate(decisions)):
            raise ValueError("Invalid saved decisions")
    def save():
        if git(root, "ls-files", "--stage", "-z") != index:
            raise ValueError("Index changed during review")
        complete = (len(decisions) == len(groups) and report["checked"] > 0
                    and not report["skipped"] and report["gitleaks_status"] == "complete"
                    and report["exiftool_status"] == "available" and not report["metadata"]["failed"]
                    and all(d["decision"] != "requires-action" for d in decisions))
        record = {"schema": 3, "index_digest": report["index_digest"], "report": report,
                  "decisions": decisions, "review_complete": complete,
                  "limitations": ["Local review record only; not authorization to publish."]}
        record["signature"] = review_signature(record, local_key(publication_key_path()))
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=manifest.parent, delete=False) as handle:
            temporary = Path(handle.name)
            json.dump(record, handle, indent=2)
        os.replace(temporary, manifest)
        return complete
    while True:
        if len(decisions) == len(groups):
            choice = input("All groups reviewed. [u] undo last, [s] save and finish: ").strip().lower()
            if choice == "s":
                break
            if choice == "u" and decisions:
                decisions.pop()
                save()
            continue
        group = groups[len(decisions)]
        item = group[0]
        print(json.dumps({"path": item["path"], "category": item["category"],
                          "lines": [x["line"] for x in group], "count": len(group)}, ensure_ascii=True))
        for finding in group:
            print(staged_preview(root, finding, index))
        if item["category"] == "generated-artifact":
            print("Generated file: consider excluding it from tracking and rebuilding the snapshot.")
        choice = input("[i] intentional, [f] false positive, [a] action required, [v] show exact local source, [u] undo, [q] save and quit: ").strip().lower()
        if choice == "v":
            print("Local source preview may contain private information. Do not share terminal output.")
            for finding in group:
                print(staged_preview(root, finding, index))
        elif choice == "u" and decisions:
            decisions.pop()
            save()
        elif choice == "q":
            save()
            return 1
        elif choice in {"i", "f", "a"}:
            if item["category"] == "generated-artifact" and choice == "f":
                print("Generated artifact detected by filename; choose intentional or action required.")
                continue
            decisions.append({"findings": group, "decision": {"i": "intentional", "f": "false-positive", "a": "requires-action"}[choice]})
            save()
    complete = save()
    print("Review saved. " + ("Index review complete." if complete else "Unresolved findings or coverage gaps remain."))
    return 0 if complete else 1


def revalidate_publication(root, manifest):
    record = json.loads(Path(manifest).read_text(encoding="utf-8"))
    if not signed_review(record):
        return {"review_valid": False, "index_digest": None,
                "limitations": ["Review integrity could not be verified. Run a new review."]}
    report = verify_staged(root)
    groups = publication_review_groups(report)
    decisions = record.get("decisions", [])
    valid = (record.get("review_complete") is True
             and record.get("index_digest") == report["index_digest"]
             and record.get("report") == report and len(decisions) == len(groups)
             and all(d.get("findings") == g and d.get("decision") in {"intentional", "false-positive"}
                     for d, g in zip(decisions, groups))
             and report["checked"] > 0 and not report["skipped"]
             and report["gitleaks_status"] == "complete"
             and report["exiftool_status"] == "available" and not report["metadata"]["failed"])
    return {"review_valid": valid, "index_digest": report["index_digest"],
            "limitations": ["Local review validation only; identity, history and remote not verified."]}


PUBLISH_REF = "refs/heads/main"


class PublishError(ValueError):
    pass


def snapshot_index(root, manifest):
    if not (root / ".git").is_dir() or git(root, "remote") or git(root, "for-each-ref"):
        raise PublishError("Select an independent snapshot without refs or remotes.")
    if git(root, "symbolic-ref", "HEAD").strip().decode("ascii") != PUBLISH_REF:
        raise PublishError("The snapshot must have an unborn main branch.")
    index = git(root, "ls-files", "--stage", "-z")
    review = revalidate_publication(root, manifest)
    if not review["review_valid"] or hashlib.sha256(index).hexdigest() != review["index_digest"]:
        raise PublishError("A complete review of the current staged files is required.")
    return index


def publication_identity(root):
    identities = {}
    for role in ("AUTHOR", "COMMITTER"):
        value = effective_git(root, "var", "GIT_" + role + "_IDENT")
        match = re.fullmatch(r"([^<>\r\n]+) <([^<>\s]+)> \d+ [+-]\d{4}", value)
        if match is None or not all(part.isprintable() for part in match.groups()):
            raise PublishError("Configure a valid Git author and committer identity first.")
        identities["GIT_" + role + "_NAME"], identities["GIT_" + role + "_EMAIL"] = match.groups()
    return identities


def publication_destination(value, root):
    if not value or not value.isprintable():
        raise PublishError("Specify a plain HTTPS repository URL or an absolute local bare repository path.")
    if value.startswith("https://"):
        url = urlsplit(value)
        if (re.fullmatch(r"[a-zA-Z0-9.-]+", url.netloc)
                and not url.query and not url.fragment
                and all(re.fullmatch(r"[a-zA-Z0-9_.-]+", part) and part not in {".", ".."}
                        for part in url.path.split("/")[1:])
                and url.path and "?" not in value and "#" not in value):
            return value
        raise PublishError("Use a plain HTTPS repository URL without credentials or parameters.")
    path = Path(value)
    if not path.is_absolute():
        raise PublishError("Specify a plain HTTPS repository URL or an absolute local bare repository path.")
    path = path.resolve(strict=True)
    if not str(path).isprintable():
        raise PublishError("The resolved destination contains unsupported characters.")
    if path == root or path.is_relative_to(root) or root.is_relative_to(path):
        raise PublishError("Select a destination separate from the snapshot.")
    if git(path, "rev-parse", "--is-bare-repository").strip() != b"true":
        raise PublishError("The local destination must be a bare Git repository.")
    if Path(os.fsdecode(git(path, "rev-parse", "--absolute-git-dir").strip())).resolve() != path:
        raise PublishError("Select the bare repository itself.")
    return str(path)


def publish_transport(root, destination, *args):
    env = git_environment()
    if destination.startswith("https://"):
        # Use the user's normal credential helpers without consulting snapshot config.
        del env["GIT_CONFIG_GLOBAL"]
        del env["GIT_CONFIG_NOSYSTEM"]
    env["GCM_INTERACTIVE"] = "Never"
    config = ("-c", "protocol.allow=never", "-c", "protocol.https.allow=always",
              "-c", "protocol.file.allow=always", "-c", "http.followRedirects=false",
              "-c", "http.sslVerify=true", "-c", "remote.repoguard.mirror=false")
    return subprocess.run(git_command(root, (*config, *args)), env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, check=True, timeout=120).stdout


def publication_tree(root, transport, index):
    copied, size = {}, 0
    rows = index.split(b"\0")[:-1]
    if not rows or len(rows) > SNAPSHOT_ENTRIES:
        raise PublishError("The reviewed tree exceeds snapshot file limits or is empty.")
    for entry in rows:
        header, _ = entry.split(b"\t", 1)
        mode, oid, stage = header.split()
        if mode not in {b"100644", b"100755"} or stage != b"0" or not re.fullmatch(rb"[a-f0-9]{40}|[a-f0-9]{64}", oid):
            raise PublishError("An unsupported entry is present in the reviewed tree.")
        if oid not in copied:
            data = git(root, "cat-file", "blob", oid.decode("ascii"), output_limit=LIMIT)
            actual = git(transport, "hash-object", "-w", "--no-filters", "--stdin", input_data=data).strip()
            if actual != oid:
                raise PublishError("A reviewed blob changed while creating the publication tree.")
            copied[oid] = len(data)
        size += copied[oid]
        if size > SNAPSHOT_BYTES:
            raise PublishError("The reviewed tree exceeds snapshot byte limits.")
    git(transport, "update-index", "-z", "--index-info", input_data=index)
    if git(transport, "ls-files", "--stage", "-z") != index:
        raise PublishError("The publication tree index differs from the reviewed index.")
    return git(transport, "write-tree").decode("ascii").strip()


def publish_snapshot(root, manifest, remote):
    root = Path(root).resolve(strict=True)
    manifest = Path(manifest).resolve(strict=True)
    if manifest.is_relative_to(root):
        raise PublishError("The review manifest must be outside the snapshot.")
    index = snapshot_index(root, manifest)
    identity = publication_identity(root)
    destination = publication_destination(remote, root)
    file_count = index.count(b"\0")
    print(f"Create {PUBLISH_REF} at {destination} from {file_count} staged files.")
    for role in ("AUTHOR", "COMMITTER"):
        print(f"{role.title()} {identity['GIT_' + role + '_NAME']} <{identity['GIT_' + role + '_EMAIL']}>")
    if input("Type publish to check the destination and push this reviewed snapshot: ").strip() != "publish":
        print("Publication cancelled.")
        return 1

    if snapshot_index(root, manifest) != index or publication_identity(root) != identity:
        raise PublishError("The reviewed index or Git identity changed after preview.")

    with tempfile.TemporaryDirectory(prefix="repoguard-publish-") as folder:
        transport = Path(folder)
        object_format = git(root, "rev-parse", "--show-object-format").decode("ascii").strip()
        if object_format not in {"sha1", "sha256"}:
            raise PublishError("Unsupported Git object format.")
        git(transport, "init", "--bare", "--template=", "--object-format=" + object_format)
        git(transport, "config", "--local", "remote.repoguard.url", destination)
        git(transport, "config", "--local", "remote.repoguard.pushurl", destination)

        def run(*args):
            return publish_transport(transport, destination, *args)

        def destination_has_refs():
            if not destination.startswith("https://") and git(destination, "for-each-ref").strip():
                return True
            return bool(run("ls-remote", "repoguard").strip())

        expected_url = os.fsencode(destination)
        for options in ((), ("--push",)):
            if run("remote", "get-url", "--all", *options, "repoguard").splitlines() != [expected_url]:
                raise PublishError("Git rewrites or adds destinations. Check your Git configuration.")
        if destination_has_refs():
            raise PublishError("The destination already has advertised refs.")

        tree = publication_tree(root, transport, index)
        if git(root, "ls-files", "--stage", "-z") != index or publication_identity(root) != identity:
            raise PublishError("The reviewed index or Git identity changed before commit creation.")
        commit = git(transport, "-c", "commit.gpgsign=false", "commit-tree", tree,
                     "-m", "Publish reviewed snapshot", overrides=identity).decode("ascii").strip()
        recorded = git(transport, "show", "-s", "--format=%T%n%P%n%an%n%ae%n%cn%n%ce", commit).decode("utf-8").splitlines()
        expected = [tree, "", *(identity[key] for key in ("GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL"))]
        if recorded != expected:
            raise PublishError("The publication commit does not match the reviewed tree and identity.")
        if destination_has_refs():
            raise PublishError("The destination acquired refs during preparation.")
        try:
            run("-c", "push.pushOption=", "push", "--no-verify", "--no-follow-tags", "--no-signed",
                "--recurse-submodules=no", "--force-with-lease=" + PUBLISH_REF + ":", "repoguard", commit + ":" + PUBLISH_REF)
            advertised = set(run("ls-remote", "repoguard").splitlines())
        except (OSError, subprocess.SubprocessError) as error:
            raise PublishError("Push failed or verification was interrupted. Check the destination before retrying.") from error
        advertised.discard((commit + "\tHEAD").encode("ascii"))
        if advertised != {(commit + "\t" + PUBLISH_REF).encode("ascii")}:
            raise PublishError("The destination changed during publication. Check its refs before retrying.")
    print(f"Published and verified {commit} at {destination} {PUBLISH_REF}.")
    return 0


def scan_exit_code(report):
    if any(item["status"] == "failed" for item in report["surfaces"].values()):
        return 2
    return int(any(item["findings"] or item["skipped"] for item in report["surfaces"].values()))


def add_staged_gitleaks(report, root, enabled):
    surface = coverage_status(False, 0, 0, 0)
    report["surfaces"]["staged_gitleaks"] = surface
    if not enabled:
        return
    if not shutil.which("gitleaks"):
        surface.update(coverage_status(True, 0, 0, 0, "Gitleaks unavailable"))
        return
    report["limitations"].append("Gitleaks checks eligible staged blobs with synthetic filenames. Filename-specific rules may have reduced coverage.")
    try:
        result = verify_staged(root, use_exiftool=False, detector_only=True)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        reason = "Git index changed during verification" if str(error) == "Index changed during verification" else git_problem(error)
        surface.update(coverage_status(True, 0, 0, 0, reason))
        return
    report["findings"].extend({**item, "origin": "index"} for item in result["findings"])
    report["skipped"].extend({**item, "origin": "index"} for item in result["skipped"])
    reason = {"missing": "Gitleaks unavailable", "failed": "Gitleaks did not complete"}.get(result["gitleaks_status"])
    surface.update(coverage_status(True, result["checked"], len(result["findings"]), len(result["skipped"]), reason))


def print_scan_report(report, *, limit=20, details=False, expand=()):
    labels = {
        "working_tree": "Tracked working-tree text",
        "file_history": "Historical file contents",
        "commit_emails": "Commit author and committer emails",
        "embedded_metadata": "Embedded metadata (history or current files)",
        "tracked_generated_files": "Tracked generated paths",
        "staged_gitleaks": "Gitleaks | staged index",
    }
    statuses = {
        "found": "found matches",
        "no-matches": "checked with no matches",
        "empty": "no items in scope",
        "outside-scope": "outside this scan",
        "partial": "partially checked",
        "failed": "failed",
    }
    for name, area in report["surfaces"].items():
        status = statuses[area["status"]]
        if area["status"] == "outside-scope":
            print(f"{labels[name]} | {status}")
            continue
        detail = f"{area['checked']} checked | matches: {area['findings']} | skipped: {area['skipped']}"
        if name == "staged_gitleaks":
            detail = f"{area['checked']} blobs submitted | matches: {area['findings']} | skipped: {area['skipped']}"
        if name == "commit_emails":
            match_label = "commits with the exact address" if report["rules"] == ["exact-email"] else "commits with an address outside GitHub noreply"
            detail = f"{area['checked']} commits checked | {area['findings']} {match_label}"
        suffix = f" | {area['reason']}" if area["reason"] else ""
        print(f"{labels[name]} | {status} | {detail}{suffix}")
    if "dispositions" in report:
        print("Finding triage (not confirmed exposures) | " + " | ".join(f"{LABELS[name]}: {count}" for name, count in report["dispositions"].items()))
    print("Text rules | " + ", ".join(report["rules"]))
    if "groups" in report:
        print_grouped_findings(report, limit, details=details, expand=expand)
        if not expand:
            print_generated_files(report["generated_files"], details=details)
    else:
        for item in report["findings"]:
            print_finding_line(item)
    for match in report["commit_emails"]["matches"]:
        print(f"{match['commit']} | commit email | {', '.join(match['roles'])}")
    if not expand:
        print_skipped_paths(report["skipped"], details=details or "groups" not in report)
    if report["historical_duplicates"] and not expand:
        print(f"Historical matches also listed in current files | {report['historical_duplicates']}")
    if report["rules"] != ["exact-email"]:
        print("Pattern matches need review. A test file or variable name is a hint.")
    for limit in report["limitations"]:
        print("Scope limit | " + limit)


def find_email(repositories, address, *, current_only=False, structured=False):
    pattern = email_pattern(address)
    results = []
    exit_code = 0
    roots = dict.fromkeys(Path(path).expanduser().absolute() for path in repositories)
    for root in roots:
        label = finding_path(str(root), pattern)
        try:
            root = repository_root(root)
            report = scan(root, history=not current_only, commit_emails=not current_only,
                          email=address, continue_on_error=True)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            reason = git_problem(error)
            results.append({"repository": label, "error": reason})
            exit_code = 2
            if not structured:
                print(f"Repository | {label} | failed | {reason}")
            continue
        intentional = False
        if not all(area["status"] in {"failed", "outside-scope"} for area in report["surfaces"].values()):
            try:
                intentional = is_intentional_email(root, address)
            except (OSError, ValueError, subprocess.SubprocessError):
                intentional = None
        results.append({"repository": label, "intentional_address": intentional, "report": report})
        exit_code = max(exit_code, scan_exit_code(report))
        if not structured:
            note = " | intentional address" if intentional else " | intentional-address status unavailable" if intentional is None else ""
            print(f"Repository | {label}{note}")
            print_scan_report(report)
            print()
    if structured:
        print(json.dumps({"repositories": results}, indent=2))
    return exit_code


EMAIL_INTENT_CONFIG = "repoguard.intentionalEmail"


def email_intent_key_path():
    return Path.home() / ".repoguard" / "email-review.key"


def email_intent_values(root):
    try:
        return git(root, "config", "--local", "--get-all", EMAIL_INTENT_CONFIG).splitlines()
    except subprocess.CalledProcessError as error:
        if error.returncode == 1:
            return []
        raise


def email_intent_id(address, key):
    if len(key) != 32:
        raise ScanGap("Local email review key is invalid")
    return hmac.new(key, address.casefold().encode("utf-8"), hashlib.sha256).hexdigest().encode("ascii")


def read_email_intent_key():
    try:
        return email_intent_key_path().read_bytes()
    except FileNotFoundError as error:
        raise ScanGap("The local key for intentional email labels is missing") from error


def is_intentional_email(root, address):
    values = email_intent_values(root)
    return bool(values and email_intent_id(address, read_email_intent_key()) in values)


def mark_intentional_email(root, address, *, remove=False):
    root = repository_root(root)
    values = email_intent_values(root)
    if remove and not values:
        print("This repository has no intentional email entries.")
        return 0
    key_path = email_intent_key_path()
    key = read_email_intent_key() if values else local_key(key_path)
    token = email_intent_id(address, key)
    if remove and token in values:
        git(root, "config", "--local", "--fixed-value", "--unset-all", EMAIL_INTENT_CONFIG, token.decode("ascii"))
    elif not remove and token not in values:
        git(root, "config", "--local", "--add", EMAIL_INTENT_CONFIG, token.decode("ascii"))
    print("Intentional email label removed for this repository." if remove else "Email marked intentional for this repository.")
    return 0


def require_tracked_text(root, name):
    raw = git(root, "--literal-pathspecs", "ls-files", "--stage", "-z", "--", name)
    entries = raw.split(b"\0")[:-1]
    if len(entries) == 1:
        header, stored_name = entries[0].split(b"\t", 1)
        mode, _, stage = header.split()
        if os.fsdecode(stored_name) == name and mode in {b"100644", b"100755"} and stage == b"0":
            return
    raise ScanGap("Choose the exact path of a tracked, non-conflicted text file")


@dataclass
class EmailEdit:
    root: Path
    name: str
    path: Path
    info: os.stat_result
    original: bytes
    updated: bytes
    lines: list


def prepare_email_edit(root, name, lines, pattern, replacement, expected_digest=None):
    require_tracked_text(root, name)
    path, info, data = read_tracked_file(root, name)
    if info.st_nlink != 1:
        raise ScanGap("Choose a file with a single filesystem link")
    if not info.st_mode & stat.S_IWUSR:
        raise ScanGap("Choose a writable working-tree file")
    if expected_digest is not None and blob_digest(data) != expected_digest:
        raise ScanGap("A selected file changed after the search; run the review again")
    updated, changed = replace_email_lines(text_for_scan(data), pattern, replacement, lines)
    updated_bytes = updated.encode("utf-8")
    if len(updated_bytes) > LIMIT:
        raise ScanGap("The edit would exceed the supported text size")
    return EmailEdit(root, name, path, info, data, updated_bytes, changed)


def print_email_edit(edit, pattern, replacement):
    for line, original_line, count in edit.lines:
        print(f"{finding_path(edit.name, pattern)}:{line} | exact occurrences on this line: {count}")
        before = pattern.sub("[searched email]", original_line)
        after = pattern.sub("[replacement email]" if replacement else "", original_line)
        print("- " + safe_path(before)[:200])
        print("+ " + safe_path(after)[:200])


def check_email_edit(edit):
    require_tracked_text(edit.root, edit.name)
    _, info, current = read_tracked_file(edit.root, edit.name)
    if (file_version(info) != file_version(edit.info) or info.st_nlink != edit.info.st_nlink
            or info.st_mode != edit.info.st_mode or current != edit.original):
        raise ScanGap("File changed after preview; run the email edit again")


def apply_email_edits(edits, pattern):
    with ExitStack() as cleanup:
        staged = []
        for edit in edits:
            check_email_edit(edit)
            with tempfile.NamedTemporaryFile(dir=edit.path.parent, prefix=".repoguard-edit-", delete=False) as handle:
                temporary = Path(handle.name)
                cleanup.callback(temporary.unlink, missing_ok=True)
                handle.write(edit.updated)
                handle.flush()
                os.fsync(handle.fileno())
            temporary.chmod(stat.S_IMODE(edit.info.st_mode))
            staged.append((edit, temporary))
        for edit, _ in staged:
            check_email_edit(edit)
        applied = 0
        for edit, temporary in staged:
            try:
                check_email_edit(edit)
                os.replace(temporary, edit.path)
                applied += 1
                _, _, result = read_tracked_file(edit.root, edit.name)
                if result != edit.updated:
                    raise ScanGap("File content changed before the rescan completed")
                remaining = sum(item["match_count"] for item in exact_email_findings(text_for_scan(result), pattern))
                print(f"Applied | {finding_path(str(edit.path), pattern)} | file rescan found {remaining} remaining exact matches")
            except (OSError, ValueError, subprocess.SubprocessError, KeyboardInterrupt):
                if applied:
                    print(f"Batch interrupted | files written: {applied} of {len(staged)}")
                raise


def choose_email_replacement(pattern):
    replacement = read_email("Replacement email (hidden, Enter to remove): ", allow_empty=True)
    if pattern.fullmatch(replacement):
        raise ScanGap("Choose a different replacement address")
    return replacement


def edit_email(root, file, line):
    root = repository_root(root)
    name = Path(file).as_posix()
    require_tracked_text(root, name)
    pattern = email_pattern(read_email("Email to replace (hidden): "))
    replacement = choose_email_replacement(pattern)
    edit = prepare_email_edit(root, name, [line], pattern, replacement)
    print_email_edit(edit, pattern, replacement)
    if input("Type apply to edit this line in the working tree: ").strip() != "apply":
        print("Edit cancelled.")
        return 1
    apply_email_edits([edit], pattern)
    return 0


def local_review_roots(repositories, pattern):
    seen = set()
    for requested in repositories:
        label = finding_path(str(Path(requested).expanduser().absolute()), pattern)
        try:
            root = repository_root(requested)
        except (OSError, ValueError) as error:
            yield None, label, git_problem(error)
            continue
        if root not in seen:
            seen.add(root)
            yield root, label, None


def list_email_choices(root, address, pattern):
    matches, skipped = [], []
    intentional = is_intentional_email(root, address)

    def collect(data, item, *, name):
        rows = exact_email_findings(text_for_scan(data), pattern)
        if rows:
            digest = blob_digest(data)
            matches.extend((root, name, digest, {**item, **row}) for row in rows)

    scan_working_tree(root, collect, skipped, pattern)
    return matches, skipped, intentional


def parse_email_selection(answer, total):
    if answer == "all":
        return range(total)
    parts = [item.strip() for item in answer.split(",")]
    if any(not re.fullmatch(r"[0-9]{1,9}", part) or not 1 <= int(part) <= total for part in parts):
        raise ScanGap("Choose match numbers separated by commas, or type all")
    return dict.fromkeys(int(part) - 1 for part in parts)


def review_email(repositories, address):
    pattern = email_pattern(address)
    choices, incomplete = [], False
    for root, label, error in local_review_roots(repositories, pattern):
        try:
            if error:
                raise ScanGap(error)
            matches, skipped, intentional = list_email_choices(root, address, pattern)
        except (OSError, ValueError, subprocess.SubprocessError) as failure:
            print(f"{label} | review unavailable | {git_problem(failure)}")
            incomplete = True
            continue
        print(f"Repository | {label} | matching lines: {len(matches)} | files skipped: {len(skipped)}")
        for match in matches:
            _, _, _, finding = match
            if intentional:
                prefix = "Intentional"
            else:
                choices.append(match)
                prefix = str(len(choices))
            print(f"{prefix} | {finding['path']}:{finding['line']} | occurrences: {finding['match_count']}")
        for gap in skipped:
            print(f"SKIPPED {gap['path']} | {gap['reason']}")
    if not choices:
        print("There are no selectable current-file matches.")
        return 2 if incomplete else 0
    answer = input("Select match numbers separated by commas, type all, or Enter to cancel: ").strip().lower()
    if not answer:
        print("Edit cancelled.")
        return 1
    groups = {}
    for index in parse_email_selection(answer, len(choices)):
        root, name, digest, finding = choices[index]
        groups.setdefault((root, name, digest), []).append(finding["line"])
    if len(groups) > 25:
        raise ScanGap("Choose at most 25 files per batch")
    replacement = choose_email_replacement(pattern)
    edits = [prepare_email_edit(root, name, lines, pattern, replacement, expected_digest=digest)
             for (root, name, digest), lines in groups.items()]
    for edit in edits:
        print(f"Preview | {finding_path(str(edit.root), pattern)}")
        print_email_edit(edit, pattern, replacement)
    if input(f"Type apply to edit {len(edits)} selected files: ").strip() != "apply":
        print("Edit cancelled.")
        return 1
    apply_email_edits(edits, pattern)
    return 2 if incomplete else 0


def preview_email_history(repositories, address, *, structured=False):
    pattern = email_pattern(address)
    results, exit_code = [], 0
    for root, label, error in local_review_roots(repositories, pattern):
        try:
            if error:
                raise ScanGap(error)
            ref_args = ("for-each-ref", "--format=%(refname) %(objectname)")
            original_refs = git(root, *ref_args)
            report = scan(root, history=True, history_only=True, commit_emails=True,
                          email=address, continue_on_error=True)
            preview = preview_history(root, report, git, lambda value: finding_path(value, pattern))
            if original_refs != git(root, *ref_args):
                preview.update(status="partial", reason="Local refs changed during the preview")
        except (OSError, ValueError, subprocess.SubprocessError) as failure:
            preview = {"status": "failed", "reason": git_problem(failure)}
        results.append({"repository": label, **preview})
        exit_code = max(exit_code, 2 if preview["status"] == "failed" else
                        int(preview["status"] == "partial" or bool(preview["commits"])))
        if structured:
            continue
        print(f"Repository | {label} | history preview: {preview['status']}")
        if preview["status"] == "failed":
            print(preview["reason"])
            continue
        print(f"Commits checked: {preview['commits_checked']} | commit IDs that would change: {len(preview['commits'])}")
        if preview["shallow"]:
            print("Coverage gap | shallow checkout")
        if preview.get("reason"):
            print("Coverage gap | " + preview["reason"])
        for scope, coverage in preview["coverage"].items():
            if coverage["status"] in {"partial", "failed"}:
                explanation = coverage["reason"] or f"{coverage['skipped']} items skipped"
                print(f"Coverage gap | {scope} | {explanation}")
        for commit in preview["commits"]:
            reasons = ["file contents"] if commit["file_match"] else []
            reasons.extend(role + " email" for role in commit["identity_roles"])
            print(f"{commit['commit']} | {', '.join(reasons) or 'descendant of affected commit'}")
        for ref in preview["refs"]:
            print(f"{ref['ref']} | affected tip {ref['tip_commit']}")
    if structured:
        print(json.dumps({"repositories": results}, indent=2))
    return exit_code



def review_addresses(root, *, history=False, limit=20):
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise ScanGap("Open a local terminal to review exact addresses")
    root = repository_root(root)
    addresses = AddressInventory(RULES["possible-email"])
    report = scan(root, history=history, commit_emails=history, addresses=addresses, continue_on_error=True)
    for scope, coverage in report["surfaces"].items():
        if coverage["status"] in {"failed", "partial", "outside-scope"}:
            print(f"{scope.replace('_', ' ')} | {coverage['status']}"
                  + (f" | {coverage['reason']}" if coverage["reason"] else ""))
    entries = addresses.sorted_entries()
    if not entries:
        print("No addresses found in the checked content.")
        return scan_exit_code(report)
    shown = entries[:limit]
    print(f"Addresses | {len(shown)} shown of {len(entries)} | masked until revealed")
    for number, item in enumerate(shown, 1):
        sources = ", ".join(f"{scope}: {count}" for scope, count in item["counts"].items())
        print(f"{number} | {sources}")
        for example in item["examples"]:
            print(f"  {example}")
    while True:
        answer = input("Type reveal N, fix N, or Enter to close: ").strip().lower()
        if not answer or answer == "q":
            return 0
        command = re.fullmatch(r"(reveal|fix) ([0-9]{1,9})", answer)
        if not command or not 1 <= int(command[2]) <= len(shown):
            print("Choose a displayed address number.")
            continue
        item = shown[int(command[2]) - 1]
        if command[1] == "reveal":
            print(f"Address {command[2]} | {terminal_text(item['value'])}")
        else:
            return review_email([root], item["value"])


def main():
    parser = argparse.ArgumentParser(description="Manual local privacy inspection prototype")
    email_commands = ("find-email", "edit-email", "review-email", "mark-email", "unmark-email", "preview-email-history")
    parser.add_argument("command", choices=["scan", "licenses", "plan-cleanup", "review-addresses", *email_commands, "audit-account", "preflight", "prepare", "verify", "review-publication", "revalidate", "publish"])
    parser.add_argument("repository")
    parser.add_argument("--json", action="store_true", help="Print structured JSON")
    parser.add_argument("--history", action="store_true", help="Include reachable file history and commit emails")
    parser.add_argument("--commit-emails", action="store_true", help="Include commit emails without reading historical file contents")
    parser.add_argument("--category", action="append", choices=tuple(RULES), help="Select a built-in text rule; repeat for multiple rules (scan only)")
    parser.add_argument("--also", action="append", default=[], help="Add another local repository to email search, review or history preview")
    parser.add_argument("--current-only", action="store_true", help="Limit find-email to tracked working-tree text")
    parser.add_argument("--file", help="Tracked repository-relative path for edit-email")
    parser.add_argument("--line", type=int, help="One-based line to preview and edit")
    parser.add_argument("--review", action="store_true", help="Group potential credential findings by repository and path")
    parser.add_argument("--repo", help="Limit account audit to one named public repository")
    parser.add_argument("--limit", type=int, default=20, help="Maximum review groups displayed")
    display = parser.add_mutually_exclusive_group()
    display.add_argument("--details", action="store_true", help="Expand all scan finding groups and skipped paths")
    display.add_argument("--expand", action="append", default=[], metavar="GROUP", help="Expand a scan finding group")
    detector = parser.add_mutually_exclusive_group()
    detector.add_argument("--gitleaks", dest="gitleaks", action="store_true", help="Check staged blobs with scan or commit history with audit-account")
    detector.add_argument("--no-gitleaks", dest="gitleaks", action="store_false", help="Explicitly skip Gitleaks")
    parser.set_defaults(gitleaks=None)
    state = parser.add_mutually_exclusive_group()
    state.add_argument("--state", help="Override local observation state file")
    state.add_argument("--no-state", action="store_true", help="Do not read or update observation history")
    parser.add_argument("--exiftool", action="store_true", help="Opt in to local embedded metadata parsing")
    parser.add_argument("--full", action="store_true", help="Show all observations, including previously seen")
    parser.add_argument("--queue", action="store_true", help="Show unresolved observations")
    parser.add_argument("--mark", nargs=2, metavar=("FINGERPRINT", "STATUS"), help="Record a local review decision without scanning")
    parser.add_argument("--cached", action="store_true", help="Review last saved audit without network access")
    parser.add_argument("--interactive", action="store_true", help="Review cached groups interactively")
    parser.add_argument("--snapshot", action="store_true", help="Prepare committed snapshot only")
    parser.add_argument("--output", help="New destination directory")
    parser.add_argument("--manifest", help="New local publication review file outside candidate")
    parser.add_argument("--remote", help="Explicit empty destination for publish")
    args = parser.parse_args()
    if args.category and args.command != "scan":
        parser.error("--category requires scan")
    if (args.details or args.expand) and (args.command != "scan" or args.json):
        parser.error("--details and --expand require the text output of scan")
    if args.also and args.command not in {"find-email", "review-email", "preview-email-history"}:
        parser.error("--also requires find-email, review-email, or preview-email-history")
    if args.current_only and args.command != "find-email":
        parser.error("--current-only requires find-email")
    if args.command != "edit-email" and (args.file is not None or args.line is not None):
        parser.error("--file and --line require edit-email")
    if args.command not in {"scan", "plan-cleanup"} and args.commit_emails:
        parser.error("--commit-emails requires scan or plan-cleanup")
    if args.command in (*email_commands, "review-addresses"):
        if args.command == "edit-email" and (not args.file or not args.line or args.line < 1 or args.json):
            parser.error("edit-email requires --file and a positive --line in a terminal")
        if args.json and args.command in {"review-email", "mark-email", "unmark-email", "review-addresses"}:
            parser.error("Use this email command interactively")
        try:
            if args.command == "review-addresses":
                if args.limit < 1:
                    parser.error("--limit must be positive")
                return review_addresses(args.repository, history=args.history, limit=args.limit)
            if args.command == "edit-email":
                return edit_email(args.repository, args.file, args.line)
            address = read_email("Exact email (hidden): ")
            repositories = [args.repository, *args.also]
            if args.command == "find-email":
                return find_email(repositories, address, current_only=args.current_only, structured=args.json)
            if args.command == "review-email":
                return review_email(repositories, address)
            if args.command == "preview-email-history":
                return preview_email_history(repositories, address, structured=args.json)
            return mark_intentional_email(args.repository, address, remove=args.command == "unmark-email")
        except (ValueError, EOFError, KeyboardInterrupt) as error:
            message = str(error) if isinstance(error, ValueError) else "Operation interrupted"
            print(message)
            return 2
        except (OSError, subprocess.SubprocessError) as error:
            print("Operation incomplete | " + git_problem(error))
            return 2
    if args.command == "publish":
        if not args.manifest or not args.remote or args.snapshot or args.output:
            parser.error("publish requires --manifest and --remote")
        try:
            return publish_snapshot(args.repository, args.manifest, args.remote)
        except PublishError as error:
            print(error)
            return 2
        except (OSError, ValueError, EOFError, TypeError, KeyError, subprocess.SubprocessError):
            print("Publication could not be completed. Check the snapshot and destination before retrying.")
            return 2
    if args.remote:
        parser.error("--remote requires publish")
    if args.command == "revalidate":
        if not args.manifest:
            parser.error("revalidate requires --manifest")
        try:
            result = revalidate_publication(args.repository, args.manifest)
        except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
            print("Review validation incomplete.")
            return 2
        print(json.dumps(result, indent=2))
        return 0 if result["review_valid"] else 1
    if args.command == "review-publication":
        if not args.manifest:
            parser.error("review-publication requires --manifest")
        try:
            return review_publication(args.repository, args.manifest)
        except (OSError, ValueError, EOFError, subprocess.SubprocessError):
            print("Publication review incomplete; no authorization granted.")
            return 2
    if args.manifest:
        parser.error("--manifest requires review-publication, revalidate, or publish")
    if args.command == "prepare":
        if not args.snapshot or not args.output:
            parser.error("prepare requires --snapshot and --output")
        try:
            result = prepare_snapshot(args.repository, args.output)
        except (OSError, ValueError, tarfile.TarError, subprocess.SubprocessError):
            print("Snapshot preparation incomplete; inspect destination if created. Source unchanged.")
            return 2
        print(json.dumps(result, indent=2))
        return 1 if result["report"]["findings"] or result["report"]["skipped"] else 0
    if args.snapshot or args.output:
        parser.error("Snapshot options require prepare")
    if args.command == "licenses":
        if args.history or args.gitleaks is not None or args.exiftool:
            parser.error("licenses scans the staged snapshot with ScanCode only")
        from repoguard.license_audit import audit_licenses, print_license_report
        report = audit_licenses(args.repository)
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print_license_report(report)
        return 2 if report["status"] == "failed" else 1 if report["status"] != "complete" else 0
    if args.command == "verify":
        try:
            report = verify_staged(args.repository, args.gitleaks is not False)
        except (OSError, ValueError, subprocess.SubprocessError):
            print("Staged verification incomplete.")
            return 2
        print(json.dumps(report, indent=2))
        return 1 if report["findings"] or report["skipped"] or not report["checked"] or report["gitleaks_status"] != "complete" or report["exiftool_status"] != "available" else 0
    if args.command == "preflight":
        try:
            report = identity_preflight(args.repository)
        except (OSError, ValueError, subprocess.SubprocessError):
            print("Identity preflight incomplete.")
            return 2
        print(json.dumps(report, indent=2))
        return 0 if all(v == "github-noreply" for v in report["identities"].values()) and not report["environment_overrides"] and report["use_config_only"] else 1
    if args.interactive:
        if args.json or args.no_state or args.mark or args.command != "audit-account":
            parser.error("Interactive review requires local account state and text output")
        args.cached = True
        args.queue = True
    state_path = Path(args.state or Path.home() / ".repoguard" / "audit-state.json").expanduser()
    cache_path = state_path.with_name(state_path.name + ".last-report.json")
    if args.cached and (args.no_state or args.command != "audit-account" or not args.queue or args.mark):
        parser.error("--cached requires a state-enabled account queue")
    if args.mark:
        if args.command != "audit-account" or args.no_state or args.mark[1] not in {"unreviewed", "intentional", "false-positive", "requires-action"}:
            parser.error("Invalid review decision")
        try:
            record_review(args.state or Path.home() / ".repoguard" / "audit-state.json", *args.mark)
        except (OSError, ValueError, KeyError, TypeError):
            print("Review not saved; invalid or missing state.")
            return 2
        print("Local review decision saved.")
        return 0
    if args.limit < 1:
        parser.error("--limit must be positive")
    if args.command != "audit-account" and (args.review or args.repo or args.state or args.no_state or args.full):
        parser.error("Account review options require audit-account")
    try:
        if args.command == "audit-account":
            args.gitleaks = args.gitleaks is not False
            if args.cached:
                result = json.loads(cache_path.read_text(encoding="utf-8"))
                if result.get("owner") != args.repository.casefold() or result.get("selected") != args.repo:
                    raise ValueError("Cached scope differs")
                reviews = json.loads(state_path.read_text(encoding="utf-8")).get("reviews", {})
                for x in result["repositories"]:
                    for f in x.get("report", {}).get("findings", []):
                        f["review_status"] = reviews.get(f.get("fingerprint"), "unreviewed")
                if not args.json:
                    print("Cached audit; not a fresh scan.")
            else:
                result = audit_account(args.repository, args.repo, args.gitleaks, args.exiftool, None if args.no_state else local_key(state_path.with_name(state_path.name + ".key")))
                result.update(owner=args.repository.casefold(), selected=args.repo)
            if not args.json:
                print("ExifTool:", result["exiftool_status"])
            detector_status = {x["repository"]: x.get("report", {}).get("gitleaks_status", "failed") for x in result["repositories"]} if args.gitleaks else {}
            result["gitleaks_status"] = detector_status
            if not args.no_state and not args.cached:
                result["observations"] = compare_audit(result, state_path)
                save_cache(cache_path, result)
                if not args.json:
                    observation = result["observations"]
                    print(f"New observations: {observation['new']} | Previously seen: {observation['previously_seen']}")
                    print("Previously seen does not mean reviewed or safe.")
            if not args.gitleaks:
                result["limitations"].append("Gitleaks explicitly disabled")
                if not args.json:
                    print("Gitleaks: explicitly disabled")
            if args.gitleaks and not args.json:
                print("Gitleaks findings:", sum(f["category"] == "gitleaks-secret" for x in result["repositories"] for f in x.get("report", {}).get("findings", [])))
                print(f"Gitleaks completed: {sum(v == 'complete' for v in detector_status.values())}/{len(detector_status)}")
                for name, status in detector_status.items():
                    if status != "complete":
                        print(f"Gitleaks incomplete: {name} | {status}")
            if not args.json:
                totals = {k: sum(x.get("report", {}).get("metadata", {}).get(k, 0) for x in result["repositories"]) for k in ("eligible", "completed", "failed")}
                print("ExifTool coverage:", totals)
                statuses = {}
                for x in result["repositories"]:
                    for f in x.get("report", {}).get("findings", []):
                        status = f.get("review_status", "unreviewed")
                        statuses[status] = statuses.get(status, 0) + 1
                print("Review status:", statuses)
            if args.interactive:
                interactive_review(result, state_path)
                return 0
            if args.queue:
                queue = grouped_queue(result)
                if args.json:
                    print(json.dumps({"queue": queue, "coverage": result}, indent=2))
                else:
                    print(f"Unresolved groups: {len(queue)} | Observations: {sum(g['count'] for g in queue)} | Showing: {min(args.limit, len(queue))}")
                    for f in queue[:args.limit]:
                        print(f"{f['group_id']} | {f['repository']} | {f['category']} | {f['path']} | {f['count']} observations | lines: {f['lines'][:10]}")
                    print("Groups are related locations, not verified identical exposures. Use --json --queue for members and coverage.")
            elif args.review:
                groups = review_groups(result)
                if args.json:
                    print(json.dumps({"groups": groups, "observations": result.get("observations"), "gitleaks_status": detector_status, "scope": result["scope"], "limitations": result["limitations"], "failed": [x["repository"] for x in result["repositories"] if "error" in x], "skipped": sum(len(x.get("report", {}).get("skipped", [])) for x in result["repositories"])}, indent=2))
                else:
                    print(f"Credential review groups: {len(groups)} | Showing: {min(args.limit, len(groups))}")
                    for g in groups[:args.limit]:
                        lines = ", ".join(map(str, g["lines"][:5]))
                        hints = ", ".join(f"{k}: {v}" for k, v in sorted(g["contexts"].items()))
                        print(f"{g['repository']}/{g['path']} | {g['category']} | {g['matches']} matches | lines: {lines} | context: {hints}")
                    print(f"Failed repositories: {sum('error' in x for x in result['repositories'])} | Skipped objects: {sum(len(x.get('report', {}).get('skipped', [])) for x in result['repositories'])}")
                    print("Grouped by representative path, not confirmed identical secrets. Other finding categories omitted. Use --json for all review groups.")
            elif args.json:
                print(json.dumps(result, indent=2))
            else:
                reports = result["repositories"]
                complete = [x for x in reports if "report" in x]
                print(f"Repositories discovered: {len(reports)} | Scanned: {len(complete)} | Failed: {len(reports)-len(complete)}")
                print("Commit metadata completed:", sum(x["report"].get("commit_metadata_status") == "complete" for x in complete), "/", len(reports), sep="")
                print(f"Historical blobs checked: {sum(x['report']['history_checked'] for x in complete)}")
                print(f"Findings: {sum(len(x['report']['findings']) for x in complete)} | Skipped objects: {sum(len(x['report']['skipped']) for x in complete)}")
                for x in reports:
                    if "error" in x:
                        print(f"{x['repository']} | INCOMPLETE")
                        continue
                    report = x["report"]
                    counts = {}
                    for finding in report["findings"]:
                        if not args.full and finding.get("previously_seen"):
                            continue
                        category = finding["category"]
                        counts[category] = counts.get(category, 0) + 1
                    if counts or report["skipped"]:
                        summary = ", ".join(f"{k}: {v}" for k, v in sorted(counts.items())) or ("no new findings" if not args.full and not args.no_state else "no pattern matches")
                        print(f"{x['repository']} | {summary} | skipped: {len(report['skipped'])}")
                if not args.full and not args.no_state:
                    print("Repository summaries show new observations and coverage gaps only; use --full for all findings.")
                print("Scope: " + result["scope"])
                for limitation in result["limitations"]:
                    print("Limit: " + limitation)
                print("No findings does not establish safety. Use --json for complete locations and coverage.")
            return 1 if any(v != "complete" for v in detector_status.values()) or any("error" in x or x["report"]["findings"] or x["report"]["skipped"] for x in result["repositories"]) else 0
        exiftool = shutil.which("exiftool") if args.exiftool else None
        report = scan(args.repository, history=args.history, exiftool=exiftool,
                      commit_emails=args.history or args.commit_emails,
                      continue_on_error=True, triage=True, categories=args.category)
        if args.exiftool and not exiftool:
            report["surfaces"]["embedded_metadata"] = coverage_status(True, 0, 0, 0, "ExifTool unavailable")
        add_staged_gitleaks(report, args.repository, args.gitleaks is True)
        annotate_report(report)
        report["groups"] = build_finding_groups(report["findings"])
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        reason = git_problem(error)
        if args.json:
            print(json.dumps({"status": "failed", "reason": reason}))
        else:
            print("Scan failed | " + reason)
        return 2
    if args.command == "plan-cleanup":
        plan = cleanup_plan(report)
        if args.json:
            print(json.dumps(plan, indent=2))
        else:
            print_cleanup_plan(plan, args.limit)
    elif args.json:
        print(json.dumps(report, indent=2))
    else:
        if set(args.expand) - {group["id"] for group in report["groups"]}:
            print("A finding group was unavailable. Use the group ID from a scan with the same repository and options.")
            return 2
        print_scan_report(report, limit=args.limit, details=args.details, expand=args.expand)
    return scan_exit_code(report)

if __name__ == "__main__":
    raise SystemExit(main())
