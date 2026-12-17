"""Bounded hosted security adapters. Never execute or install target dependencies."""
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import tempfile

from repoguard.__main__ import git, safe_path, scan_gitleaks

MAX_FILE = 4 * 1024 * 1024
MAX_TOTAL = 64 * 1024 * 1024
MAX_FILES = 5000
SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}
MANIFESTS = {
    "package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock",
    "pnpm-lock.yaml", "bun.lock", "pipfile", "pipfile.lock", "pyproject.toml",
    "poetry.lock", "uv.lock", "go.mod", "go.sum", "cargo.toml", "cargo.lock",
    "gemfile", "gemfile.lock", "composer.json", "composer.lock",
    "packages.lock.json", "project.assets.json", "pom.xml", "gradle.lockfile",
    "mix.lock", "pubspec.lock", "package.resolved", "conan.lock",
}
CONFIG_SCANNERS = "dockerfile,kubernetes,cloudformation,azure-arm"


def coverage(report, key, checked, count, skipped=0, error=None):
    report["surfaces"][key] = {
        "status": "failed" if error else "partial" if skipped else
                  "found" if count else "no-matches" if checked else "empty",
        "checked": checked, "findings": count, "skipped": skipped,
        "reason": error or "",
    }


def add_history_gitleaks(report, root):
    result = scan_gitleaks(root)
    if result["status"] != "complete":
        coverage(report, "historical_gitleaks", 0, 0,
                 error="Historical Gitleaks unavailable" if result["status"] == "missing"
                 else "Historical Gitleaks did not complete")
        return
    findings = [{**item, "category": "historical-gitleaks-secret", "origin": "history"}
                for item in result["findings"]]
    report["findings"].extend(findings)
    try:
        checked = int(git(root, "rev-list", "--all", "--count").strip())
    except (OSError, ValueError, subprocess.SubprocessError):
        coverage(report, "historical_gitleaks", 0, len(findings), skipped=1)
        return
    coverage(report, "historical_gitleaks", checked, len(findings))


def candidate(path):
    name = path.name.lower()
    # Do not stage arbitrary source, executable, binary or archive files.
    return (name in MANIFESTS or
            (name.startswith("requirements") and name.endswith(".txt")) or
            name == "dockerfile" or name.startswith("dockerfile.") or
            name.endswith((".dockerfile", ".yaml", ".yml", ".json", ".csproj", ".fsproj")))


def stage_index(root, dest, *, all_regular=False):
    """Export bounded regular index blobs without filters, symlinks or checkout scripts."""
    raw = git(root, "ls-files", "--stage", "-z", output_limit=8 * 1024 * 1024)
    count = total = skipped = 0
    paths = set()
    for entry in raw.split(b"\0"):
        if not entry:
            continue
        header, name = entry.split(b"\t", 1)
        mode, oid, stage = header.split()
        try:
            label = name.decode("utf-8")
        except UnicodeDecodeError:
            skipped += 1
            continue
        path = PurePosixPath(label)
        if not all_regular and not candidate(path):
            continue
        if (path.is_absolute() or "\\" in label or any(
                part in {"", ".", ".."} or part.lower() == ".git" or
                (all_regular and (":" in part or part.endswith((" ", ".")) or
                                  re.fullmatch(r"(?i)(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?", part)))
                for part in label.split("/")) or
                mode not in {b"100644", b"100755"} or stage != b"0" or
                not re.fullmatch(rb"[0-9a-f]{40}|[0-9a-f]{64}", oid) or
                path.as_posix() in paths or count >= MAX_FILES):
            skipped += 1
            continue
        paths.add(path.as_posix())
        try:
            size = int(git(root, "cat-file", "-s", oid.decode("ascii")).strip())
            if size > MAX_FILE or size + total > MAX_TOTAL:
                skipped += 1
                continue
            data = git(root, "cat-file", "blob", oid.decode("ascii"), output_limit=MAX_FILE)
            if data.startswith(b"version https://git-lfs.github.com/spec/v1") or (not all_regular and b"\0" in data):
                skipped += 1
                continue
            if not all_regular:
                data.decode("utf-8")
            output = dest.joinpath(*path.parts)
            output.parent.mkdir(parents=True, exist_ok=True)
            with output.open("xb") as file:
                file.write(data)
            count += 1
            total += len(data)
        except (OSError, ValueError, subprocess.SubprocessError):
            skipped += 1
    return count, skipped


def clean_target(value, stage):
    path = Path(str(value))
    if path.is_absolute():
        try:
            path = path.relative_to(stage)
        except ValueError:
            return "[unmapped target]"
    if ".." in path.parts:
        return "[unmapped target]"
    return safe_path(str(path))


def normalized_id(value):
    # Omit arbitrary scanner-controlled text and keep only recognizable advisory/check IDs.
    value = str(value or "")
    return value if re.fullmatch(
        r"(?:CVE-\d{4}-\d{4,}|GHSA-[a-z0-9-]{10,30}|[A-Z][A-Z0-9_-]{1,20}-\d{1,12}|AVD-[A-Z0-9-]{1,50})",
        value) else "[unclassified ID]"


def normalize_trivy(raw, stage):
    if not isinstance(raw, dict) or raw.get("SchemaVersion") != 2:
        raise ValueError("Unexpected Trivy schema")
    results = raw.get("Results") or []
    if not isinstance(results, list):
        raise ValueError("Unexpected Trivy results")
    findings = []
    packages = configs = 0
    for result in results:
        path = clean_target(result.get("Target", ""), stage)
        packages += len(result.get("Packages") or [])
        vulns = result.get("Vulnerabilities") or []
        checks = result.get("Misconfigurations") or []
        if result.get("Class") == "config" or checks:
            configs += 1
        for records, category, id_field in (
                (vulns, "dependency-vulnerability", "VulnerabilityID"),
                (checks, "configuration-finding", "ID")):
            for item in records:
                if category == "configuration-finding" and item.get("Status") != "FAIL":
                    continue
                severity = item.get("Severity", "UNKNOWN")
                finding = {
                    "category": category, "path": path, "line": 0,
                    "origin": "staged", "evidence": "[REDACTED]",
                    "severity": severity if severity in SEVERITIES else "UNKNOWN",
                    "id": normalized_id(item.get(id_field)),
                }
                if category == "dependency-vulnerability":
                    # Package and version strings may contain identifying data; redact as paths.
                    for field, key in (("PkgName", "package"), ("InstalledVersion", "installed_version"),
                                       ("FixedVersion", "fixed_version")):
                        finding[key] = safe_path(str(item.get(field, ""))[:200])
                findings.append(finding)
    return findings, packages, configs


def add_trivy(report, root):
    executable = shutil.which("trivy")
    surfaces = ("dependency_vulnerabilities", "configuration_findings")
    if not executable:
        for key in surfaces:
            coverage(report, key, 0, 0, error="Trivy unavailable")
        return
    try:
        with tempfile.TemporaryDirectory(prefix="repoguard-trivy-") as folder:
            base = Path(folder)
            stage = base / "input"
            stage.mkdir()
            count, skipped = stage_index(root, stage)
            if not count:
                for key in surfaces:
                    coverage(report, key, 0, 0, skipped=skipped)
                return
            output = base / "report.json"
            env = {k: v for k, v in os.environ.items()
                   if k in {"PATH", "LANG", "LC_ALL", "SSL_CERT_FILE", "SSL_CERT_DIR"}}
            env["HOME"] = folder
            # Fresh trusted configuration, no project ignore policies, no target dependency installation.
            # Exclude Terraform/Helm/Ansible; remote module resolution is not safe on untrusted input.
            result = subprocess.run([
                executable, "--config", "", "--cache-dir", str(base / "cache"),
                "--timeout", "5m", "fs", "--scanners", "vuln,misconfig",
                "--misconfig-scanners", CONFIG_SCANNERS, "--offline-scan",
                "--skip-version-check", "--disable-telemetry", "--skip-check-update",
                "--ignorefile", "", "--include-dev-deps", "--list-all-pkgs",
                "--include-non-failures", "--exit-code", "0", "--format", "json",
                "--output", str(output), str(stage)
            ], cwd=base, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=360, check=False)
            if result.returncode != 0 or output.stat().st_size > 64 * 1024 * 1024:
                raise ValueError("Trivy did not complete")
            findings, packages, configs = normalize_trivy(json.loads(output.read_text(encoding="utf-8")), stage)
            report["findings"].extend(findings)
            coverage(report, surfaces[0], packages, sum(f["category"] == "dependency-vulnerability" for f in findings), skipped)
            coverage(report, surfaces[1], configs, sum(f["category"] == "configuration-finding" for f in findings), skipped)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.SubprocessError):
        for key in surfaces:
            coverage(report, key, 0, 0, error="Trivy did not complete")
